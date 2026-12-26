use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{HashLayer, LayeredWorldHash, hash_to_hex};

use crate::error::InspectorError;
use crate::protocol::{
    SerializedLayeredWorldHash, deserialize_json, deserialize_ron, serialize_json, serialize_ron,
};
use crate::registry::{ComponentSnapshot, EntitySnapshot, FieldSnapshot};

pub const MAX_TOP_ENTITY_DIFFS: usize = 5;

pub const DEFAULT_REPRO_PRE_TICKS: u64 = 60;

pub const DEFAULT_REPRO_POST_TICKS: u64 = 10;

pub const REPRO_SLICE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCheckpoint {
    pub tick: u64,
    pub hash: LayeredWorldHash,
}

impl ReplayCheckpoint {
    #[must_use]
    pub const fn new(tick: u64, hash: LayeredWorldHash) -> Self {
        Self { tick, hash }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDivergence {
    pub layer: String,
    pub expected_hash: String,
    pub actual_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityComponentDiff {
    pub entity_bits: u64,
    pub component: String,
    #[serde(default)]
    pub field: String,
    pub expected_value: String,
    pub actual_value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceReport {
    pub search_start_tick: u64,
    pub search_end_tick: u64,
    pub first_divergent_tick: u64,
    pub first_divergent_subsystem: String,
    pub replay_evaluations: usize,
    pub divergent_layers: Vec<LayerDivergence>,
    pub expected: SerializedLayeredWorldHash,
    pub actual: SerializedLayeredWorldHash,
    #[serde(default)]
    pub input_window: Vec<String>,
    #[serde(default)]
    pub top_entity_diffs: Vec<EntityComponentDiff>,
}

impl DivergenceReport {
    #[must_use]
    pub fn from_hashes(
        search_start_tick: u64,
        search_end_tick: u64,
        first_divergent_tick: u64,
        replay_evaluations: usize,
        expected: &LayeredWorldHash,
        actual: &LayeredWorldHash,
    ) -> Self {
        let diffs = expected.diff_layers(actual);
        let first_divergent_subsystem = diffs
            .first()
            .map(|diff| diff.layer.as_str())
            .unwrap_or("world_hash")
            .to_owned();
        let divergent_layers = diffs
            .into_iter()
            .map(|diff| LayerDivergence {
                layer: diff.layer.as_str().to_owned(),
                expected_hash: hash_to_hex(&diff.expected),
                actual_hash: hash_to_hex(&diff.actual),
            })
            .collect();

        Self {
            search_start_tick,
            search_end_tick,
            first_divergent_tick,
            first_divergent_subsystem,
            replay_evaluations,
            divergent_layers,
            expected: SerializedLayeredWorldHash::from_layered(expected),
            actual: SerializedLayeredWorldHash::from_layered(actual),
            input_window: Vec::new(),
            top_entity_diffs: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_input_window(mut self, input_window: Vec<String>) -> Self {
        self.input_window = input_window;
        self
    }

    #[must_use]
    pub fn with_top_entity_diffs(mut self, mut diffs: Vec<EntityComponentDiff>) -> Self {
        diffs.sort();
        diffs.truncate(MAX_TOP_ENTITY_DIFFS);
        self.top_entity_diffs = diffs;
        self
    }

    #[must_use]
    pub fn with_top_n_entity_diffs(
        mut self,
        mut diffs: Vec<EntityComponentDiff>,
        max_diffs: usize,
    ) -> Self {
        diffs.sort();
        diffs.truncate(max_diffs);
        self.top_entity_diffs = diffs;
        self
    }

    #[must_use]
    pub fn repro_window(&self) -> ReproSliceWindow {
        self.repro_window_with_padding(DEFAULT_REPRO_PRE_TICKS, DEFAULT_REPRO_POST_TICKS)
    }

    #[must_use]
    pub fn repro_window_with_padding(&self, pre_ticks: u64, post_ticks: u64) -> ReproSliceWindow {
        let start_tick = self
            .first_divergent_tick
            .saturating_sub(pre_ticks)
            .max(self.search_start_tick);
        let end_tick = self
            .first_divergent_tick
            .saturating_add(post_ticks)
            .min(self.search_end_tick);
        ReproSliceWindow {
            start_tick,
            end_tick,
            first_divergent_tick: self.first_divergent_tick,
        }
    }

    #[must_use]
    pub fn export_minimal_repro_slice<I, E, A>(
        &self,
        config: &ReproSliceConfig,
        entity_diff_summary: EntityDiffSummary,
        mut describe_input: I,
        mut expected_hash_at: E,
        mut actual_hash_at: A,
    ) -> MinimalReproSlice
    where
        I: FnMut(u64) -> String,
        E: FnMut(u64) -> Option<LayeredWorldHash>,
        A: FnMut(u64) -> Option<LayeredWorldHash>,
    {
        let window = self.repro_window_with_padding(config.pre_ticks, config.post_ticks);
        let mut frames = Vec::with_capacity(window.frame_count() as usize);
        let mut anchor_checkpoint_hash = None;

        for tick in window.start_tick..=window.end_tick {
            let expected_hash =
                expected_hash_at(tick).map(|h| SerializedLayeredWorldHash::from_layered(&h));
            let actual_hash =
                actual_hash_at(tick).map(|h| SerializedLayeredWorldHash::from_layered(&h));
            if tick == window.start_tick {
                anchor_checkpoint_hash = expected_hash.clone();
            }
            frames.push(ReproSliceFrame {
                tick,
                input_summary: describe_input(tick),
                expected_hash,
                actual_hash,
            });
        }

        let divergent_subsystems: Vec<String> = self
            .divergent_layers
            .iter()
            .map(|layer| layer.layer.clone())
            .collect();

        let mut metadata = ReproSliceMetadata {
            schema_version: REPRO_SLICE_SCHEMA_VERSION,
            scenario_id: config.scenario_id.clone(),
            seed: config.seed,
            fixed_dt_micros: config.fixed_dt_micros,
            original_start_tick: self.search_start_tick,
            original_end_tick: self.search_end_tick,
            slice_start_tick: window.start_tick,
            slice_end_tick: window.end_tick,
            first_divergent_tick: self.first_divergent_tick,
            first_divergent_subsystem: self.first_divergent_subsystem.clone(),
            divergent_subsystems,
            anchor_checkpoint_hash,
            slice_digest: String::new(),
        };

        let digest = compute_repro_slice_digest(&metadata, self, &entity_diff_summary, &frames);
        metadata.slice_digest = digest;

        MinimalReproSlice {
            metadata,
            report: self.clone(),
            entity_diff_summary,
            frames,
        }
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        render_divergence_markdown(self, None, None)
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

#[must_use]
pub fn format_input_window<F>(first_divergent_tick: u64, mut describe_tick: F) -> Vec<String>
where
    F: FnMut(u64) -> String,
{
    let start_tick = first_divergent_tick.saturating_sub(5);
    (start_tick..=first_divergent_tick)
        .map(|tick| format!("tick={tick}: {}", describe_tick(tick)))
        .collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityDiffSummary {
    pub total_diff_count: usize,
    pub affected_entity_count: usize,
    pub diff_counts_by_component: BTreeMap<String, usize>,
    pub top_diffs: Vec<EntityComponentDiff>,
}

#[must_use]
pub fn compute_top_entity_diffs(
    expected: &[EntitySnapshot],
    actual: &[EntitySnapshot],
) -> Vec<EntityComponentDiff> {
    compute_top_n_entity_diffs(expected, actual, MAX_TOP_ENTITY_DIFFS)
}

#[must_use]
pub fn compute_top_n_entity_diffs(
    expected: &[EntitySnapshot],
    actual: &[EntitySnapshot],
    max_diffs: usize,
) -> Vec<EntityComponentDiff> {
    let mut diffs = collect_all_entity_diffs(expected, actual);
    diffs.sort();
    diffs.truncate(max_diffs);
    diffs
}

#[must_use]
pub fn summarize_top_n_entity_diffs(
    expected: &[EntitySnapshot],
    actual: &[EntitySnapshot],
    max_diffs: usize,
) -> EntityDiffSummary {
    let mut diffs = collect_all_entity_diffs(expected, actual);
    diffs.sort();

    let total_diff_count = diffs.len();
    let mut affected_entities = BTreeSet::new();
    let mut diff_counts_by_component: BTreeMap<String, usize> = BTreeMap::new();
    for diff in &diffs {
        affected_entities.insert(diff.entity_bits);
        *diff_counts_by_component
            .entry(diff.component.clone())
            .or_insert(0) += 1;
    }

    diffs.truncate(max_diffs);
    EntityDiffSummary {
        total_diff_count,
        affected_entity_count: affected_entities.len(),
        diff_counts_by_component,
        top_diffs: diffs,
    }
}

fn collect_all_entity_diffs(
    expected: &[EntitySnapshot],
    actual: &[EntitySnapshot],
) -> Vec<EntityComponentDiff> {
    let expected_map: BTreeMap<u64, &EntitySnapshot> =
        expected.iter().map(|e| (e.entity_bits, e)).collect();
    let actual_map: BTreeMap<u64, &EntitySnapshot> =
        actual.iter().map(|e| (e.entity_bits, e)).collect();

    let mut all_entity_bits: BTreeSet<u64> = BTreeSet::new();
    for &bits in expected_map.keys() {
        all_entity_bits.insert(bits);
    }
    for &bits in actual_map.keys() {
        all_entity_bits.insert(bits);
    }

    let mut diffs = Vec::new();
    for entity_bits in all_entity_bits {
        match (expected_map.get(&entity_bits), actual_map.get(&entity_bits)) {
            (Some(exp_ent), Some(act_ent)) => {
                collect_component_diffs(entity_bits, exp_ent, act_ent, &mut diffs);
            }
            (Some(exp_ent), None) => {
                diffs.push(EntityComponentDiff {
                    entity_bits,
                    component: "<entity>".to_owned(),
                    field: "presence".to_owned(),
                    expected_value: format!(
                        "present({})",
                        exp_ent.name.as_deref().unwrap_or("unnamed")
                    ),
                    actual_value: "missing".to_owned(),
                });
            }
            (None, Some(act_ent)) => {
                diffs.push(EntityComponentDiff {
                    entity_bits,
                    component: "<entity>".to_owned(),
                    field: "presence".to_owned(),
                    expected_value: "missing".to_owned(),
                    actual_value: format!(
                        "present({})",
                        act_ent.name.as_deref().unwrap_or("unnamed")
                    ),
                });
            }
            (None, None) => {}
        }
    }

    diffs
}

fn collect_component_diffs(
    entity_bits: u64,
    expected: &EntitySnapshot,
    actual: &EntitySnapshot,
    out: &mut Vec<EntityComponentDiff>,
) {
    let exp_comps: BTreeMap<&str, &ComponentSnapshot> = expected
        .components
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();
    let act_comps: BTreeMap<&str, &ComponentSnapshot> = actual
        .components
        .iter()
        .map(|c| (c.name.as_str(), c))
        .collect();

    let mut comp_names: BTreeMap<&str, ()> = BTreeMap::new();
    for &name in exp_comps.keys() {
        comp_names.insert(name, ());
    }
    for &name in act_comps.keys() {
        comp_names.insert(name, ());
    }

    for comp_name in comp_names.into_keys() {
        match (exp_comps.get(comp_name), act_comps.get(comp_name)) {
            (Some(exp_comp), Some(act_comp)) => {
                collect_field_diffs(entity_bits, comp_name, exp_comp, act_comp, out);
            }
            (Some(_), None) => {
                out.push(EntityComponentDiff {
                    entity_bits,
                    component: comp_name.to_owned(),
                    field: "<component>".to_owned(),
                    expected_value: "present".to_owned(),
                    actual_value: "missing".to_owned(),
                });
            }
            (None, Some(_)) => {
                out.push(EntityComponentDiff {
                    entity_bits,
                    component: comp_name.to_owned(),
                    field: "<component>".to_owned(),
                    expected_value: "missing".to_owned(),
                    actual_value: "present".to_owned(),
                });
            }
            (None, None) => {}
        }
    }
}

fn collect_field_diffs(
    entity_bits: u64,
    comp_name: &str,
    expected: &ComponentSnapshot,
    actual: &ComponentSnapshot,
    out: &mut Vec<EntityComponentDiff>,
) {
    let exp_fields: BTreeMap<&str, &FieldSnapshot> = expected
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f))
        .collect();
    let act_fields: BTreeMap<&str, &FieldSnapshot> =
        actual.fields.iter().map(|f| (f.name.as_str(), f)).collect();

    let mut field_names: BTreeMap<&str, ()> = BTreeMap::new();
    for &name in exp_fields.keys() {
        field_names.insert(name, ());
    }
    for &name in act_fields.keys() {
        field_names.insert(name, ());
    }

    for field_name in field_names.into_keys() {
        match (exp_fields.get(field_name), act_fields.get(field_name)) {
            (Some(exp_f), Some(act_f)) if exp_f.value != act_f.value => {
                out.push(EntityComponentDiff {
                    entity_bits,
                    component: comp_name.to_owned(),
                    field: field_name.to_owned(),
                    expected_value: format_field_value(&exp_f.value),
                    actual_value: format_field_value(&act_f.value),
                });
            }
            (Some(exp_f), None) => {
                out.push(EntityComponentDiff {
                    entity_bits,
                    component: comp_name.to_owned(),
                    field: field_name.to_owned(),
                    expected_value: format_field_value(&exp_f.value),
                    actual_value: "missing".to_owned(),
                });
            }
            (None, Some(act_f)) => {
                out.push(EntityComponentDiff {
                    entity_bits,
                    component: comp_name.to_owned(),
                    field: field_name.to_owned(),
                    expected_value: "missing".to_owned(),
                    actual_value: format_field_value(&act_f.value),
                });
            }
            _ => {}
        }
    }
}

fn format_field_value(value: &SerializedFieldValue) -> String {
    match value {
        SerializedFieldValue::Bool(v) => v.to_string(),
        SerializedFieldValue::I32(v) => v.to_string(),
        SerializedFieldValue::I64(v) => v.to_string(),
        SerializedFieldValue::U32(v) => v.to_string(),
        SerializedFieldValue::U64(v) => v.to_string(),
        SerializedFieldValue::Usize(v) => v.to_string(),
        SerializedFieldValue::F32(v) => format!("{v:.6}"),
        SerializedFieldValue::F64(v) => format!("{v:.6}"),
        SerializedFieldValue::String(v) => format!("{v:?}"),
        SerializedFieldValue::Vec2([x, y]) => format!("[{x:.6}, {y:.6}]"),
        SerializedFieldValue::Vec3([x, y, z]) => format!("[{x:.6}, {y:.6}, {z:.6}]"),
        SerializedFieldValue::Quat([x, y, z, w]) => {
            format!("[{x:.6}, {y:.6}, {z:.6}, {w:.6}]")
        }
        SerializedFieldValue::Enum { variant, fields } => {
            if fields.is_empty() {
                variant.clone()
            } else {
                let parts: Vec<String> = fields
                    .iter()
                    .map(|(k, v)| format!("{k}: {}", format_field_value(v)))
                    .collect();
                format!("{variant} {{ {} }}", parts.join(", "))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ReplayBisector;

impl ReplayBisector {
    pub fn bisect_against_checkpoints<F>(
        checkpoints: &[ReplayCheckpoint],
        mut actual_at_tick: F,
    ) -> Result<Option<DivergenceReport>, InspectorError>
    where
        F: FnMut(u64) -> LayeredWorldHash,
    {
        Self::try_bisect_against_checkpoints(checkpoints, |tick| Ok(actual_at_tick(tick)))
    }

    pub fn try_bisect_against_checkpoints<F>(
        checkpoints: &[ReplayCheckpoint],
        mut actual_at_tick: F,
    ) -> Result<Option<DivergenceReport>, InspectorError>
    where
        F: FnMut(u64) -> Result<LayeredWorldHash, InspectorError>,
    {
        if checkpoints.is_empty() {
            return Err(InspectorError::BisectValidation {
                message: "checkpoints slice must not be empty".to_owned(),
            });
        }
        for pair in checkpoints.windows(2) {
            if pair[0].tick >= pair[1].tick {
                return Err(InspectorError::BisectValidation {
                    message: format!(
                        "checkpoints must be strictly ascending by tick: {} >= {}",
                        pair[0].tick, pair[1].tick
                    ),
                });
            }
        }

        let search_start_tick = checkpoints[0].tick;
        let last_idx = checkpoints.len() - 1;
        let search_end_tick = checkpoints[last_idx].tick;

        let mut evaluations: usize = 1;
        let last_actual = actual_at_tick(search_end_tick)?;
        if last_actual == checkpoints[last_idx].hash {
            return Ok(None);
        }

        let mut lo: usize = 0;
        let mut hi: usize = last_idx;
        let mut hi_actual = last_actual;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_checkpoint = checkpoints[mid];
            let mid_actual = actual_at_tick(mid_checkpoint.tick)?;
            evaluations += 1;

            if mid_actual == mid_checkpoint.hash {
                lo = mid + 1;
            } else {
                hi = mid;
                hi_actual = mid_actual;
            }
        }

        let first = checkpoints[lo];
        Ok(Some(DivergenceReport::from_hashes(
            search_start_tick,
            search_end_tick,
            first.tick,
            evaluations,
            &first.hash,
            &hi_actual,
        )))
    }

    pub fn bisect_tick_range<E, A>(
        start_tick: u64,
        end_tick: u64,
        mut expected_at_tick: E,
        mut actual_at_tick: A,
    ) -> Result<Option<DivergenceReport>, InspectorError>
    where
        E: FnMut(u64) -> LayeredWorldHash,
        A: FnMut(u64) -> LayeredWorldHash,
    {
        Self::try_bisect_tick_range(
            start_tick,
            end_tick,
            |tick| Ok(expected_at_tick(tick)),
            |tick| Ok(actual_at_tick(tick)),
        )
    }

    pub fn try_bisect_tick_range<E, A>(
        start_tick: u64,
        end_tick: u64,
        mut expected_at_tick: E,
        mut actual_at_tick: A,
    ) -> Result<Option<DivergenceReport>, InspectorError>
    where
        E: FnMut(u64) -> Result<LayeredWorldHash, InspectorError>,
        A: FnMut(u64) -> Result<LayeredWorldHash, InspectorError>,
    {
        if start_tick > end_tick {
            return Err(InspectorError::BisectValidation {
                message: format!(
                    "invalid tick range: start_tick ({start_tick}) > end_tick ({end_tick})"
                ),
            });
        }

        let mut evaluations: usize = 1;
        let end_expected = expected_at_tick(end_tick)?;
        let end_actual = actual_at_tick(end_tick)?;
        if end_expected == end_actual {
            return Ok(None);
        }

        let mut lo = start_tick;
        let mut hi = end_tick;
        let mut hi_expected = end_expected;
        let mut hi_actual = end_actual;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_expected = expected_at_tick(mid)?;
            let mid_actual = actual_at_tick(mid)?;
            evaluations += 1;

            if mid_expected == mid_actual {
                lo = mid + 1;
            } else {
                hi = mid;
                hi_expected = mid_expected;
                hi_actual = mid_actual;
            }
        }

        Ok(Some(DivergenceReport::from_hashes(
            start_tick,
            end_tick,
            lo,
            evaluations,
            &hi_expected,
            &hi_actual,
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproSliceWindow {
    pub start_tick: u64,
    pub end_tick: u64,
    pub first_divergent_tick: u64,
}

impl ReproSliceWindow {
    #[must_use]
    pub const fn frame_count(&self) -> u64 {
        if self.end_tick >= self.start_tick {
            self.end_tick - self.start_tick + 1
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproSliceConfig {
    pub scenario_id: String,
    pub seed: u64,
    pub fixed_dt_micros: u64,
    pub pre_ticks: u64,
    pub post_ticks: u64,
}

impl Default for ReproSliceConfig {
    fn default() -> Self {
        Self {
            scenario_id: "unnamed_scenario".to_owned(),
            seed: 0,
            fixed_dt_micros: 16_667,
            pre_ticks: DEFAULT_REPRO_PRE_TICKS,
            post_ticks: DEFAULT_REPRO_POST_TICKS,
        }
    }
}

impl ReproSliceConfig {
    #[must_use]
    pub fn new(scenario_id: impl Into<String>) -> Self {
        Self {
            scenario_id: scenario_id.into(),
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    #[must_use]
    pub const fn with_fixed_dt_micros(mut self, fixed_dt_micros: u64) -> Self {
        self.fixed_dt_micros = fixed_dt_micros;
        self
    }

    #[must_use]
    pub const fn with_padding(mut self, pre_ticks: u64, post_ticks: u64) -> Self {
        self.pre_ticks = pre_ticks;
        self.post_ticks = post_ticks;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproSliceMetadata {
    pub schema_version: u32,
    pub scenario_id: String,
    pub seed: u64,
    pub fixed_dt_micros: u64,
    pub original_start_tick: u64,
    pub original_end_tick: u64,
    pub slice_start_tick: u64,
    pub slice_end_tick: u64,
    pub first_divergent_tick: u64,
    pub first_divergent_subsystem: String,
    pub divergent_subsystems: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_checkpoint_hash: Option<SerializedLayeredWorldHash>,
    pub slice_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproSliceFrame {
    pub tick: u64,
    pub input_summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<SerializedLayeredWorldHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_hash: Option<SerializedLayeredWorldHash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproReplayVerification {
    pub reproduced: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_first_divergent_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_first_divergent_subsystem: Option<String>,
    pub matches_expected_tick: bool,
    pub matches_expected_subsystem: bool,
    pub replay_evaluations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalReproSlice {
    pub metadata: ReproSliceMetadata,
    pub report: DivergenceReport,
    pub entity_diff_summary: EntityDiffSummary,
    pub frames: Vec<ReproSliceFrame>,
}

impl MinimalReproSlice {
    pub fn verify_integrity(&self) -> Result<(), InspectorError> {
        if self.metadata.schema_version != REPRO_SLICE_SCHEMA_VERSION {
            return Err(InspectorError::BisectValidation {
                message: format!(
                    "unsupported repro slice schema_version: expected {}, got {}",
                    REPRO_SLICE_SCHEMA_VERSION, self.metadata.schema_version
                ),
            });
        }
        if self.metadata.slice_start_tick > self.metadata.slice_end_tick {
            return Err(InspectorError::BisectValidation {
                message: format!(
                    "invalid repro slice window: start ({}) > end ({})",
                    self.metadata.slice_start_tick, self.metadata.slice_end_tick
                ),
            });
        }
        if self.metadata.first_divergent_tick < self.metadata.slice_start_tick
            || self.metadata.first_divergent_tick > self.metadata.slice_end_tick
        {
            return Err(InspectorError::BisectValidation {
                message: format!(
                    "first_divergent_tick ({}) lies outside slice window [{}, {}]",
                    self.metadata.first_divergent_tick,
                    self.metadata.slice_start_tick,
                    self.metadata.slice_end_tick
                ),
            });
        }

        let expected_len =
            (self.metadata.slice_end_tick - self.metadata.slice_start_tick + 1) as usize;
        if self.frames.len() != expected_len {
            return Err(InspectorError::BisectValidation {
                message: format!(
                    "repro slice frame count mismatch: expected {expected_len}, got {}",
                    self.frames.len()
                ),
            });
        }

        for (offset, frame) in self.frames.iter().enumerate() {
            let expected_tick = self.metadata.slice_start_tick + (offset as u64);
            if frame.tick != expected_tick {
                return Err(InspectorError::BisectValidation {
                    message: format!(
                        "non-contiguous frame tick at index {offset}: \
                         expected {expected_tick}, got {}",
                        frame.tick
                    ),
                });
            }
            if let Some(ref exp_hash) = frame.expected_hash {
                let _ = exp_hash.to_layered()?;
            }
            if let Some(ref act_hash) = frame.actual_hash {
                let _ = act_hash.to_layered()?;
            }
        }

        if let Some(ref anchor) = self.metadata.anchor_checkpoint_hash {
            let _ = anchor.to_layered()?;
        }
        let _ = self.report.expected.to_layered()?;
        let _ = self.report.actual.to_layered()?;

        let recomputed = compute_repro_slice_digest(
            &self.metadata,
            &self.report,
            &self.entity_diff_summary,
            &self.frames,
        );
        if recomputed != self.metadata.slice_digest {
            return Err(InspectorError::BisectValidation {
                message: "repro slice digest mismatch: fixture was modified or corrupted"
                    .to_owned(),
            });
        }

        Ok(())
    }

    pub fn verify_replay<A>(
        &self,
        actual_at_tick: A,
    ) -> Result<ReproReplayVerification, InspectorError>
    where
        A: FnMut(u64) -> LayeredWorldHash,
    {
        self.verify_integrity()?;

        let mut checkpoints = Vec::new();
        for frame in &self.frames {
            if let Some(ref serialized) = frame.expected_hash {
                checkpoints.push(ReplayCheckpoint::new(frame.tick, serialized.to_layered()?));
            }
        }
        if checkpoints.is_empty() {
            return Err(InspectorError::BisectValidation {
                message:
                    "repro slice contains no expected_hash checkpoints for replay verification"
                        .to_owned(),
            });
        }

        match ReplayBisector::bisect_against_checkpoints(&checkpoints, actual_at_tick)? {
            Some(observed) => Ok(ReproReplayVerification {
                reproduced: true,
                matches_expected_tick: observed.first_divergent_tick
                    == self.metadata.first_divergent_tick,
                matches_expected_subsystem: observed.first_divergent_subsystem
                    == self.metadata.first_divergent_subsystem,
                observed_first_divergent_tick: Some(observed.first_divergent_tick),
                observed_first_divergent_subsystem: Some(observed.first_divergent_subsystem),
                replay_evaluations: observed.replay_evaluations,
            }),
            None => Ok(ReproReplayVerification {
                reproduced: false,
                observed_first_divergent_tick: None,
                observed_first_divergent_subsystem: None,
                matches_expected_tick: false,
                matches_expected_subsystem: false,
                replay_evaluations: 1,
            }),
        }
    }

    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        render_divergence_markdown(
            &self.report,
            Some(&self.metadata),
            Some(&self.entity_diff_summary),
        )
    }
}

fn compute_repro_slice_digest(
    metadata: &ReproSliceMetadata,
    report: &DivergenceReport,
    summary: &EntityDiffSummary,
    frames: &[ReproSliceFrame],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"unbound-repro-slice-v1");
    hasher.update(&metadata.schema_version.to_le_bytes());
    hash_str(&mut hasher, &metadata.scenario_id);
    hasher.update(&metadata.seed.to_le_bytes());
    hasher.update(&metadata.fixed_dt_micros.to_le_bytes());
    hasher.update(&metadata.original_start_tick.to_le_bytes());
    hasher.update(&metadata.original_end_tick.to_le_bytes());
    hasher.update(&metadata.slice_start_tick.to_le_bytes());
    hasher.update(&metadata.slice_end_tick.to_le_bytes());
    hasher.update(&metadata.first_divergent_tick.to_le_bytes());
    hash_str(&mut hasher, &metadata.first_divergent_subsystem);
    hasher.update(&(metadata.divergent_subsystems.len() as u64).to_le_bytes());
    for sub in &metadata.divergent_subsystems {
        hash_str(&mut hasher, sub);
    }
    hash_opt_layered(&mut hasher, metadata.anchor_checkpoint_hash.as_ref());

    hash_layered(&mut hasher, &report.expected);
    hash_layered(&mut hasher, &report.actual);
    hasher.update(&(summary.total_diff_count as u64).to_le_bytes());
    hasher.update(&(summary.affected_entity_count as u64).to_le_bytes());
    hasher.update(&(summary.diff_counts_by_component.len() as u64).to_le_bytes());
    for (comp, count) in &summary.diff_counts_by_component {
        hash_str(&mut hasher, comp);
        hasher.update(&(*count as u64).to_le_bytes());
    }
    hasher.update(&(summary.top_diffs.len() as u64).to_le_bytes());
    for diff in &summary.top_diffs {
        hasher.update(&diff.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &diff.component);
        hash_str(&mut hasher, &diff.field);
        hash_str(&mut hasher, &diff.expected_value);
        hash_str(&mut hasher, &diff.actual_value);
    }

    hasher.update(&(frames.len() as u64).to_le_bytes());
    for frame in frames {
        hasher.update(&frame.tick.to_le_bytes());
        hash_str(&mut hasher, &frame.input_summary);
        hash_opt_layered(&mut hasher, frame.expected_hash.as_ref());
        hash_opt_layered(&mut hasher, frame.actual_hash.as_ref());
    }

    hash_to_hex(hasher.finalize().as_bytes())
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_layered(hasher: &mut blake3::Hasher, layered: &SerializedLayeredWorldHash) {
    hash_str(hasher, &layered.ecs_hash);
    hash_str(hasher, &layered.physics_hash);
    hash_str(hasher, &layered.nav_hash);
    hash_str(hasher, &layered.input_hash);
    hash_str(hasher, &layered.rng_clock_hash);
    hash_str(hasher, &layered.animation_hash);
    hash_str(hasher, &layered.world_hash);
}

fn hash_opt_layered(hasher: &mut blake3::Hasher, layered: Option<&SerializedLayeredWorldHash>) {
    match layered {
        Some(h) => {
            hasher.update(&[1]);
            hash_layered(hasher, h);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn render_divergence_markdown(
    report: &DivergenceReport,
    metadata: Option<&ReproSliceMetadata>,
    summary: Option<&EntityDiffSummary>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Divergence Diagnostic Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(
        out,
        "- Search Window: `[{}, {}]`",
        report.search_start_tick, report.search_end_tick
    );
    let _ = writeln!(
        out,
        "- First Divergent Tick (`T*`): `{}`",
        report.first_divergent_tick
    );
    let _ = writeln!(
        out,
        "- First Divergent Subsystem: `{}`",
        report.first_divergent_subsystem
    );
    let _ = writeln!(out, "- Bisect Evaluations: `{}`", report.replay_evaluations);
    let _ = writeln!(
        out,
        "- Divergent Subsystems Count: `{}`",
        report.divergent_layers.len()
    );

    if let Some(meta) = metadata {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Minimal Repro Slice");
        let _ = writeln!(out, "- Schema Version: `{}`", meta.schema_version);
        let _ = writeln!(out, "- Scenario ID: `{}`", meta.scenario_id);
        let _ = writeln!(out, "- Seed: `{}`", meta.seed);
        let _ = writeln!(out, "- Fixed dt (us): `{}`", meta.fixed_dt_micros);
        let _ = writeln!(
            out,
            "- Slice Window: `[{}, {}]` ({} ticks)",
            meta.slice_start_tick,
            meta.slice_end_tick,
            meta.slice_end_tick
                .saturating_sub(meta.slice_start_tick)
                .saturating_add(1)
        );
        let _ = writeln!(out, "- Slice Digest: `{}`", meta.slice_digest);
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## Layered World Hash Comparison (`T* = {}`)",
        report.first_divergent_tick
    );
    let _ = writeln!(out, "| Layer | Status | Expected | Actual |");
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for layer in HashLayer::ALL {
        let exp = report.expected.layer_hex(layer);
        let act = report.actual.layer_hex(layer);
        let status = if exp == act { "MATCH" } else { "DIVERGED" };
        let _ = writeln!(
            out,
            "| `{}` | {status} | `{exp}` | `{act}` |",
            layer.as_str()
        );
    }
    let world_status = if report.expected.world_hash == report.actual.world_hash {
        "MATCH"
    } else {
        "DIVERGED"
    };
    let _ = writeln!(
        out,
        "| `world_hash` | {world_status} | `{}` | `{}` |",
        report.expected.world_hash, report.actual.world_hash
    );

    let diffs_to_render: &[EntityComponentDiff] = match summary {
        Some(s) => &s.top_diffs,
        None => &report.top_entity_diffs,
    };

    let _ = writeln!(out);
    let _ = writeln!(out, "## Top-N Entity Component Field Diffs");
    if let Some(s) = summary {
        let _ = writeln!(
            out,
            "- Total Diffs: `{}` across `{}` entity(s) (showing `{}`)",
            s.total_diff_count,
            s.affected_entity_count,
            s.top_diffs.len()
        );
        if !s.diff_counts_by_component.is_empty() {
            let breakdown: Vec<String> = s
                .diff_counts_by_component
                .iter()
                .map(|(comp, count)| format!("`{comp}`: {count}"))
                .collect();
            let _ = writeln!(out, "- Diffs By Component: {}", breakdown.join(", "));
        }
    }
    if diffs_to_render.is_empty() {
        let _ = writeln!(out, "_No entity-level component diffs captured._");
    } else {
        let _ = writeln!(
            out,
            "| Entity Bits | Component | Field | Expected | Actual |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
        for diff in diffs_to_render {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | `{}` |",
                diff.entity_bits,
                diff.component,
                diff.field,
                diff.expected_value,
                diff.actual_value
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "## Input Window (`[T*-5, T*]`)");
    if report.input_window.is_empty() {
        let _ = writeln!(out, "_No input window attached._");
    } else {
        for line in &report.input_window {
            let _ = writeln!(out, "- `{line}`");
        }
    }

    out
}
