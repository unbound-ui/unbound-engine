use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use unbound_engine_core::{Blake3Hasher, HashLayer, LayeredWorldHash, hash_to_hex, hex_to_hash};
use unbound_engine_input::{ActionValue, REPLAY_MAGIC, ReplayDeltaFrame, ReplayFile};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::replay_diff::ReplayTimeline;
use crate::stress::ExternalCommandRunner;
use crate::{EXIT_OK, HubError};

pub const MAX_TOP_ENTITY_DIFFS: usize = 5;
pub const DEFAULT_REPRO_PRE_TICKS: u64 = 60;
pub const DEFAULT_REPRO_POST_TICKS: u64 = 10;
pub const REPRO_SLICE_SCHEMA_VERSION: u32 = 1;
pub const BISECT_REPORT_JSON_SCHEMA_VERSION: u64 = 1;

pub const BISECT_REPORT_JSON_FILE_NAME: &str = "bisect-report.json";
pub const BISECT_REPORT_MD_FILE_NAME: &str = "bisect-report.md";
pub const MINIMAL_REPRO_SLICE_FILE_NAME: &str = "minimal-repro-slice.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerializedLayeredWorldHash {
    pub ecs_hash: String,
    pub physics_hash: String,
    pub nav_hash: String,
    pub input_hash: String,
    pub rng_clock_hash: String,
    pub animation_hash: String,
    pub world_hash: String,
}

impl SerializedLayeredWorldHash {
    #[must_use]
    pub fn from_layered(layered: &LayeredWorldHash) -> Self {
        Self {
            ecs_hash: hash_to_hex(&layered.ecs_hash),
            physics_hash: hash_to_hex(&layered.physics_hash),
            nav_hash: hash_to_hex(&layered.nav_hash),
            input_hash: hash_to_hex(&layered.input_hash),
            rng_clock_hash: hash_to_hex(&layered.rng_clock_hash),
            animation_hash: hash_to_hex(&layered.animation_hash),
            world_hash: hash_to_hex(&layered.world_hash),
        }
    }

    pub fn to_layered(&self) -> Result<LayeredWorldHash, String> {
        let ecs = parse_hex32("ecs_hash", &self.ecs_hash)?;
        let physics = parse_hex32("physics_hash", &self.physics_hash)?;
        let nav = parse_hex32("nav_hash", &self.nav_hash)?;
        let input = parse_hex32("input_hash", &self.input_hash)?;
        let rng_clock = parse_hex32("rng_clock_hash", &self.rng_clock_hash)?;
        let animation = parse_hex32("animation_hash", &self.animation_hash)?;
        let expected_world = parse_hex32("world_hash", &self.world_hash)?;

        let layered = LayeredWorldHash::from_layers(ecs, physics, nav, input, rng_clock, animation);
        if layered.world_hash != expected_world {
            return Err(format!(
                "world_hash mismatch: expected {}, recomputed {}",
                self.world_hash,
                hash_to_hex(&layered.world_hash)
            ));
        }
        Ok(layered)
    }

    #[must_use]
    pub fn layer_hex(&self, layer: HashLayer) -> &str {
        match layer {
            HashLayer::Ecs => &self.ecs_hash,
            HashLayer::Physics => &self.physics_hash,
            HashLayer::Nav => &self.nav_hash,
            HashLayer::Input => &self.input_hash,
            HashLayer::RngClock => &self.rng_clock_hash,
            HashLayer::Animation => &self.animation_hash,
        }
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("animation_hash", JsonValue::string(&self.animation_hash)),
            ("ecs_hash", JsonValue::string(&self.ecs_hash)),
            ("input_hash", JsonValue::string(&self.input_hash)),
            ("nav_hash", JsonValue::string(&self.nav_hash)),
            ("physics_hash", JsonValue::string(&self.physics_hash)),
            ("rng_clock_hash", JsonValue::string(&self.rng_clock_hash)),
            ("world_hash", JsonValue::string(&self.world_hash)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            ecs_hash: require_str(map, "ecs_hash")?,
            physics_hash: require_str(map, "physics_hash")?,
            nav_hash: require_str(map, "nav_hash")?,
            input_hash: require_str(map, "input_hash")?,
            rng_clock_hash: require_str(map, "rng_clock_hash")?,
            animation_hash: require_str(map, "animation_hash")?,
            world_hash: require_str(map, "world_hash")?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BisectCheckpoint {
    pub tick: u64,
    pub hash: LayeredWorldHash,
}

impl BisectCheckpoint {
    #[must_use]
    pub const fn new(tick: u64, hash: LayeredWorldHash) -> Self {
        Self { tick, hash }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerDivergence {
    pub layer: String,
    pub expected_hash: String,
    pub actual_hash: String,
}

impl LayerDivergence {
    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("actual_hash", JsonValue::string(&self.actual_hash)),
            ("expected_hash", JsonValue::string(&self.expected_hash)),
            ("layer", JsonValue::string(&self.layer)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            layer: require_str(map, "layer")?,
            expected_hash: require_str(map, "expected_hash")?,
            actual_hash: require_str(map, "actual_hash")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntityComponentDiff {
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub expected_value: String,
    pub actual_value: String,
}

impl EntityComponentDiff {
    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("actual_value", JsonValue::string(&self.actual_value)),
            ("component", JsonValue::string(&self.component)),
            ("entity_bits", JsonValue::U64(self.entity_bits)),
            ("expected_value", JsonValue::string(&self.expected_value)),
            ("field", JsonValue::string(&self.field)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            entity_bits: require_u64(map, "entity_bits")?,
            component: require_str(map, "component")?,
            field: opt_str(map, "field")?.unwrap_or_default(),
            expected_value: require_str(map, "expected_value")?,
            actual_value: require_str(map, "actual_value")?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntityDiffSummary {
    pub total_diff_count: usize,
    pub affected_entity_count: usize,
    pub diff_counts_by_component: BTreeMap<String, usize>,
    pub top_diffs: Vec<EntityComponentDiff>,
}

impl EntityDiffSummary {
    #[must_use]
    pub fn from_diffs(mut diffs: Vec<EntityComponentDiff>, max_diffs: usize) -> Self {
        diffs.sort();
        let total_diff_count = diffs.len();
        let mut entities = BTreeSet::new();
        let mut diff_counts_by_component: BTreeMap<String, usize> = BTreeMap::new();
        for diff in &diffs {
            entities.insert(diff.entity_bits);
            *diff_counts_by_component
                .entry(diff.component.clone())
                .or_insert(0) += 1;
        }
        diffs.truncate(max_diffs);
        Self {
            total_diff_count,
            affected_entity_count: entities.len(),
            diff_counts_by_component,
            top_diffs: diffs,
        }
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        let counts_obj = JsonValue::object(
            self.diff_counts_by_component
                .iter()
                .map(|(k, &v)| (k.as_str(), JsonValue::usize(v))),
        );
        JsonValue::object([
            (
                "affected_entity_count",
                JsonValue::usize(self.affected_entity_count),
            ),
            ("diff_counts_by_component", counts_obj),
            (
                "top_diffs",
                JsonValue::Array(
                    self.top_diffs
                        .iter()
                        .map(EntityComponentDiff::to_json_value)
                        .collect(),
                ),
            ),
            ("total_diff_count", JsonValue::usize(self.total_diff_count)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let counts_map = map
            .get("diff_counts_by_component")
            .ok_or_else(|| String::from("missing `diff_counts_by_component`"))?
            .as_object()?;
        let mut diff_counts_by_component = BTreeMap::new();
        for (k, v) in counts_map {
            let count = v.as_u64()? as usize;
            diff_counts_by_component.insert(k.clone(), count);
        }
        let top_arr = map
            .get("top_diffs")
            .ok_or_else(|| String::from("missing `top_diffs`"))?
            .as_array()?;
        let mut top_diffs = Vec::with_capacity(top_arr.len());
        for item in top_arr {
            top_diffs.push(EntityComponentDiff::from_json_value(item)?);
        }
        Ok(Self {
            total_diff_count: require_u64(map, "total_diff_count")? as usize,
            affected_entity_count: require_u64(map, "affected_entity_count")? as usize,
            diff_counts_by_component,
            top_diffs,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergenceReport {
    pub search_start_tick: u64,
    pub search_end_tick: u64,
    pub first_divergent_tick: u64,
    pub first_divergent_subsystem: String,
    pub replay_evaluations: usize,
    pub divergent_layers: Vec<LayerDivergence>,
    pub expected: SerializedLayeredWorldHash,
    pub actual: SerializedLayeredWorldHash,
    pub input_window: Vec<String>,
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
        render_divergence_markdown(self, None, None, None)
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, String> {
        let parsed = ParsedJson::parse(input)?;
        Self::from_json_value(&parsed)
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("actual", self.actual.to_json_value()),
            (
                "divergent_layers",
                JsonValue::Array(
                    self.divergent_layers
                        .iter()
                        .map(LayerDivergence::to_json_value)
                        .collect(),
                ),
            ),
            ("expected", self.expected.to_json_value()),
            (
                "first_divergent_subsystem",
                JsonValue::string(&self.first_divergent_subsystem),
            ),
            (
                "first_divergent_tick",
                JsonValue::U64(self.first_divergent_tick),
            ),
            (
                "input_window",
                JsonValue::Array(self.input_window.iter().map(JsonValue::string).collect()),
            ),
            (
                "replay_evaluations",
                JsonValue::usize(self.replay_evaluations),
            ),
            ("search_end_tick", JsonValue::U64(self.search_end_tick)),
            ("search_start_tick", JsonValue::U64(self.search_start_tick)),
            (
                "top_entity_diffs",
                JsonValue::Array(
                    self.top_entity_diffs
                        .iter()
                        .map(EntityComponentDiff::to_json_value)
                        .collect(),
                ),
            ),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let layers_arr = map
            .get("divergent_layers")
            .ok_or_else(|| String::from("missing `divergent_layers`"))?
            .as_array()?;
        let mut divergent_layers = Vec::with_capacity(layers_arr.len());
        for item in layers_arr {
            divergent_layers.push(LayerDivergence::from_json_value(item)?);
        }
        let top_diffs = match map.get("top_entity_diffs") {
            Some(ParsedJson::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(EntityComponentDiff::from_json_value(item)?);
                }
                out
            }
            None | Some(ParsedJson::Null) => Vec::new(),
            Some(_) => return Err(String::from("`top_entity_diffs` must be an array")),
        };
        Ok(Self {
            search_start_tick: require_u64(map, "search_start_tick")?,
            search_end_tick: require_u64(map, "search_end_tick")?,
            first_divergent_tick: require_u64(map, "first_divergent_tick")?,
            first_divergent_subsystem: require_str(map, "first_divergent_subsystem")?,
            replay_evaluations: require_u64(map, "replay_evaluations")? as usize,
            divergent_layers,
            expected: SerializedLayeredWorldHash::from_json_value(
                map.get("expected")
                    .ok_or_else(|| String::from("missing `expected`"))?,
            )?,
            actual: SerializedLayeredWorldHash::from_json_value(
                map.get("actual")
                    .ok_or_else(|| String::from("missing `actual`"))?,
            )?,
            input_window: opt_string_vec(map, "input_window")?,
            top_entity_diffs: top_diffs,
        })
    }
}

#[must_use]
pub fn format_input_window<F>(first_divergent_tick: u64, mut describe_tick: F) -> Vec<String>
where
    F: FnMut(u64) -> String,
{
    let start_tick = first_divergent_tick.saturating_sub(5);
    (start_tick..=first_divergent_tick)
        .map(|tick| format!("tick {tick}: {}", describe_tick(tick)))
        .collect()
}

#[derive(Debug, Clone, Copy, Default)]
pub struct HeadlessReplayBisector;

impl HeadlessReplayBisector {
    pub fn bisect_against_checkpoints<F>(
        checkpoints: &[BisectCheckpoint],
        mut actual_at_tick: F,
    ) -> Result<Option<DivergenceReport>, String>
    where
        F: FnMut(u64) -> LayeredWorldHash,
    {
        Self::try_bisect_against_checkpoints(checkpoints, |tick| Ok(actual_at_tick(tick)))
    }

    pub fn try_bisect_against_checkpoints<F>(
        checkpoints: &[BisectCheckpoint],
        mut actual_at_tick: F,
    ) -> Result<Option<DivergenceReport>, String>
    where
        F: FnMut(u64) -> Result<LayeredWorldHash, String>,
    {
        if checkpoints.is_empty() {
            return Err(String::from("checkpoints slice must not be empty"));
        }
        for pair in checkpoints.windows(2) {
            if pair[0].tick >= pair[1].tick {
                return Err(format!(
                    "checkpoints must be strictly ascending by tick: {} >= {}",
                    pair[0].tick, pair[1].tick
                ));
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
    ) -> Result<Option<DivergenceReport>, String>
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
    ) -> Result<Option<DivergenceReport>, String>
    where
        E: FnMut(u64) -> Result<LayeredWorldHash, String>,
        A: FnMut(u64) -> Result<LayeredWorldHash, String>,
    {
        if start_tick > end_tick {
            return Err(format!(
                "invalid tick range: start_tick ({start_tick}) > end_tick ({end_tick})"
            ));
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

    /// Two-stage headless bisect:
    /// 1. `O(log K)` checkpoint search via `try_bisect_against_checkpoints`.
    /// 2. `O(log N)` fine-grained tick search via `try_bisect_tick_range` within the narrowed
    ///    interval `(last_matched_checkpoint_tick + 1)..=first_divergent_checkpoint_tick`.
    pub fn try_bisect_two_stage<C, E, A>(
        checkpoints: &[BisectCheckpoint],
        actual_at_checkpoint: C,
        expected_at_tick: E,
        actual_at_tick: A,
    ) -> Result<Option<DivergenceReport>, String>
    where
        C: FnMut(u64) -> Result<LayeredWorldHash, String>,
        E: FnMut(u64) -> Result<LayeredWorldHash, String>,
        A: FnMut(u64) -> Result<LayeredWorldHash, String>,
    {
        let Some(coarse) = Self::try_bisect_against_checkpoints(checkpoints, actual_at_checkpoint)?
        else {
            return Ok(None);
        };

        let coarse_tick = coarse.first_divergent_tick;
        let coarse_idx = checkpoints
            .binary_search_by_key(&coarse_tick, |cp| cp.tick)
            .unwrap_or(0);
        if coarse_idx == 0 {
            return Ok(Some(coarse));
        }

        let prev_matched_tick = checkpoints[coarse_idx - 1].tick;
        if coarse_tick <= prev_matched_tick.saturating_add(1) {
            return Ok(Some(coarse));
        }

        let range_start = prev_matched_tick.saturating_add(1);
        let range_end = coarse_tick;
        match Self::try_bisect_tick_range(range_start, range_end, expected_at_tick, actual_at_tick)?
        {
            Some(mut fine) => {
                fine.search_start_tick = coarse.search_start_tick;
                fine.search_end_tick = coarse.search_end_tick;
                fine.replay_evaluations = fine
                    .replay_evaluations
                    .saturating_add(coarse.replay_evaluations);
                Ok(Some(fine))
            }
            None => Ok(Some(coarse)),
        }
    }

    pub fn try_bisect_two_stage_pair<C, P>(
        checkpoints: &[BisectCheckpoint],
        actual_at_checkpoint: C,
        mut pair_at_tick: P,
    ) -> Result<Option<DivergenceReport>, String>
    where
        C: FnMut(u64) -> Result<LayeredWorldHash, String>,
        P: FnMut(u64) -> Result<(LayeredWorldHash, LayeredWorldHash), String>,
    {
        let Some(coarse) = Self::try_bisect_against_checkpoints(checkpoints, actual_at_checkpoint)?
        else {
            return Ok(None);
        };

        let coarse_tick = coarse.first_divergent_tick;
        let coarse_idx = checkpoints
            .binary_search_by_key(&coarse_tick, |cp| cp.tick)
            .unwrap_or(0);
        if coarse_idx == 0 {
            return Ok(Some(coarse));
        }

        let prev_matched_tick = checkpoints[coarse_idx - 1].tick;
        if coarse_tick <= prev_matched_tick.saturating_add(1) {
            return Ok(Some(coarse));
        }

        let range_start = prev_matched_tick.saturating_add(1);
        let range_end = coarse_tick;

        let mut evaluations: usize = 1;
        let (end_expected, end_actual) = pair_at_tick(range_end)?;
        if end_expected == end_actual {
            return Ok(Some(coarse));
        }

        let mut lo = range_start;
        let mut hi = range_end;
        let mut hi_expected = end_expected;
        let mut hi_actual = end_actual;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (mid_expected, mid_actual) = pair_at_tick(mid)?;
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
            coarse.search_start_tick,
            coarse.search_end_tick,
            lo,
            evaluations.saturating_add(coarse.replay_evaluations),
            &hi_expected,
            &hi_actual,
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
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
            scenario_id: String::from("unnamed_scenario"),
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

#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub anchor_checkpoint_hash: Option<SerializedLayeredWorldHash>,
    pub slice_digest: String,
}

impl ReproSliceMetadata {
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mut entries: Vec<(&'static str, JsonValue)> = vec![
            (
                "divergent_subsystems",
                JsonValue::Array(
                    self.divergent_subsystems
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            ("fixed_dt_micros", JsonValue::U64(self.fixed_dt_micros)),
            (
                "first_divergent_subsystem",
                JsonValue::string(&self.first_divergent_subsystem),
            ),
            (
                "first_divergent_tick",
                JsonValue::U64(self.first_divergent_tick),
            ),
            ("original_end_tick", JsonValue::U64(self.original_end_tick)),
            (
                "original_start_tick",
                JsonValue::U64(self.original_start_tick),
            ),
            ("scenario_id", JsonValue::string(&self.scenario_id)),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("seed", JsonValue::U64(self.seed)),
            ("slice_digest", JsonValue::string(&self.slice_digest)),
            ("slice_end_tick", JsonValue::U64(self.slice_end_tick)),
            ("slice_start_tick", JsonValue::U64(self.slice_start_tick)),
        ];
        if let Some(ref anchor) = self.anchor_checkpoint_hash {
            entries.push(("anchor_checkpoint_hash", anchor.to_json_value()));
        }
        JsonValue::object(entries)
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let schema_version_u64 = require_u64(map, "schema_version")?;
        let schema_version = u32::try_from(schema_version_u64)
            .map_err(|_| format!("`schema_version` out of u32 range: {schema_version_u64}"))?;
        let anchor_checkpoint_hash = match map.get("anchor_checkpoint_hash") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(SerializedLayeredWorldHash::from_json_value(v)?),
        };
        Ok(Self {
            schema_version,
            scenario_id: require_str(map, "scenario_id")?,
            seed: require_u64(map, "seed")?,
            fixed_dt_micros: require_u64(map, "fixed_dt_micros")?,
            original_start_tick: require_u64(map, "original_start_tick")?,
            original_end_tick: require_u64(map, "original_end_tick")?,
            slice_start_tick: require_u64(map, "slice_start_tick")?,
            slice_end_tick: require_u64(map, "slice_end_tick")?,
            first_divergent_tick: require_u64(map, "first_divergent_tick")?,
            first_divergent_subsystem: require_str(map, "first_divergent_subsystem")?,
            divergent_subsystems: opt_string_vec(map, "divergent_subsystems")?,
            anchor_checkpoint_hash,
            slice_digest: require_str(map, "slice_digest")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproSliceFrame {
    pub tick: u64,
    pub input_summary: String,
    pub expected_hash: Option<SerializedLayeredWorldHash>,
    pub actual_hash: Option<SerializedLayeredWorldHash>,
}

impl ReproSliceFrame {
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let mut entries: Vec<(&'static str, JsonValue)> = vec![
            ("input_summary", JsonValue::string(&self.input_summary)),
            ("tick", JsonValue::U64(self.tick)),
        ];
        if let Some(ref exp) = self.expected_hash {
            entries.push(("expected_hash", exp.to_json_value()));
        }
        if let Some(ref act) = self.actual_hash {
            entries.push(("actual_hash", act.to_json_value()));
        }
        JsonValue::object(entries)
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let expected_hash = match map.get("expected_hash") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(SerializedLayeredWorldHash::from_json_value(v)?),
        };
        let actual_hash = match map.get("actual_hash") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(SerializedLayeredWorldHash::from_json_value(v)?),
        };
        Ok(Self {
            tick: require_u64(map, "tick")?,
            input_summary: require_str(map, "input_summary")?,
            expected_hash,
            actual_hash,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproReplayVerification {
    pub reproduced: bool,
    pub observed_first_divergent_tick: Option<u64>,
    pub observed_first_divergent_subsystem: Option<String>,
    pub matches_expected_tick: bool,
    pub matches_expected_subsystem: bool,
    pub replay_evaluations: usize,
}

impl ReproReplayVerification {
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.reproduced && self.matches_expected_tick && self.matches_expected_subsystem
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "matches_expected_subsystem",
                JsonValue::Bool(self.matches_expected_subsystem),
            ),
            (
                "matches_expected_tick",
                JsonValue::Bool(self.matches_expected_tick),
            ),
            (
                "observed_first_divergent_subsystem",
                self.observed_first_divergent_subsystem
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "observed_first_divergent_tick",
                self.observed_first_divergent_tick
                    .map_or(JsonValue::Null, JsonValue::U64),
            ),
            (
                "replay_evaluations",
                JsonValue::usize(self.replay_evaluations),
            ),
            ("reproduced", JsonValue::Bool(self.reproduced)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            reproduced: require_bool(map, "reproduced")?,
            observed_first_divergent_tick: opt_u64(map, "observed_first_divergent_tick")?,
            observed_first_divergent_subsystem: opt_str(map, "observed_first_divergent_subsystem")?,
            matches_expected_tick: require_bool(map, "matches_expected_tick")?,
            matches_expected_subsystem: require_bool(map, "matches_expected_subsystem")?,
            replay_evaluations: require_u64(map, "replay_evaluations")? as usize,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinimalReproSlice {
    pub metadata: ReproSliceMetadata,
    pub report: DivergenceReport,
    pub entity_diff_summary: EntityDiffSummary,
    pub frames: Vec<ReproSliceFrame>,
}

impl MinimalReproSlice {
    pub fn verify_integrity(&self) -> Result<(), String> {
        if self.metadata.schema_version != REPRO_SLICE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported repro slice schema_version: expected {}, got {}",
                REPRO_SLICE_SCHEMA_VERSION, self.metadata.schema_version
            ));
        }
        if self.metadata.slice_start_tick > self.metadata.slice_end_tick {
            return Err(format!(
                "invalid repro slice window: start ({}) > end ({})",
                self.metadata.slice_start_tick, self.metadata.slice_end_tick
            ));
        }
        if self.metadata.first_divergent_tick < self.metadata.slice_start_tick
            || self.metadata.first_divergent_tick > self.metadata.slice_end_tick
        {
            return Err(format!(
                "first_divergent_tick ({}) lies outside slice window [{}, {}]",
                self.metadata.first_divergent_tick,
                self.metadata.slice_start_tick,
                self.metadata.slice_end_tick
            ));
        }

        let expected_len =
            (self.metadata.slice_end_tick - self.metadata.slice_start_tick + 1) as usize;
        if self.frames.len() != expected_len {
            return Err(format!(
                "repro slice frame count mismatch: expected {expected_len}, got {}",
                self.frames.len()
            ));
        }

        for (offset, frame) in self.frames.iter().enumerate() {
            let expected_tick = self.metadata.slice_start_tick + (offset as u64);
            if frame.tick != expected_tick {
                return Err(format!(
                    "non-contiguous frame tick at index {offset}: expected {expected_tick}, got {}",
                    frame.tick
                ));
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
            return Err(String::from(
                "repro slice digest mismatch: fixture was modified or corrupted",
            ));
        }

        Ok(())
    }

    pub fn verify_replay<A>(&self, mut actual_at_tick: A) -> Result<ReproReplayVerification, String>
    where
        A: FnMut(u64) -> LayeredWorldHash,
    {
        self.try_verify_replay(|tick| Ok(actual_at_tick(tick)))
    }

    pub fn try_verify_replay<A>(&self, actual_at_tick: A) -> Result<ReproReplayVerification, String>
    where
        A: FnMut(u64) -> Result<LayeredWorldHash, String>,
    {
        self.verify_integrity()?;

        let mut checkpoints = Vec::new();
        for frame in &self.frames {
            if let Some(ref serialized) = frame.expected_hash {
                checkpoints.push(BisectCheckpoint::new(frame.tick, serialized.to_layered()?));
            }
        }
        if checkpoints.is_empty() {
            return Err(String::from(
                "repro slice contains no expected_hash checkpoints for replay verification",
            ));
        }

        match HeadlessReplayBisector::try_bisect_against_checkpoints(&checkpoints, actual_at_tick)?
        {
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

    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, String> {
        let parsed = ParsedJson::parse(input)?;
        Self::from_json_value(&parsed)
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        render_divergence_markdown(
            &self.report,
            Some(&self.metadata),
            Some(&self.entity_diff_summary),
            None,
        )
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "entity_diff_summary",
                self.entity_diff_summary.to_json_value(),
            ),
            (
                "frames",
                JsonValue::Array(
                    self.frames
                        .iter()
                        .map(ReproSliceFrame::to_json_value)
                        .collect(),
                ),
            ),
            ("metadata", self.metadata.to_json_value()),
            ("report", self.report.to_json_value()),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let frames_arr = map
            .get("frames")
            .ok_or_else(|| String::from("missing `frames`"))?
            .as_array()?;
        let mut frames = Vec::with_capacity(frames_arr.len());
        for item in frames_arr {
            frames.push(ReproSliceFrame::from_json_value(item)?);
        }
        Ok(Self {
            metadata: ReproSliceMetadata::from_json_value(
                map.get("metadata")
                    .ok_or_else(|| String::from("missing `metadata`"))?,
            )?,
            report: DivergenceReport::from_json_value(
                map.get("report")
                    .ok_or_else(|| String::from("missing `report`"))?,
            )?,
            entity_diff_summary: EntityDiffSummary::from_json_value(
                map.get("entity_diff_summary")
                    .ok_or_else(|| String::from("missing `entity_diff_summary`"))?,
            )?,
            frames,
        })
    }
}

/// Computes the deterministic BLAKE3 digest of a `MinimalReproSlice`.
///
/// The byte layout is intentionally identical to `unbound_engine_inspector::bisect::compute_repro_slice_digest`
/// (`"unbound-repro-slice-v1"`) so exported slices are 100% interoperable across L2 and L3.
#[must_use]
pub fn compute_repro_slice_digest(
    metadata: &ReproSliceMetadata,
    report: &DivergenceReport,
    summary: &EntityDiffSummary,
    frames: &[ReproSliceFrame],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(b"unbound-repro-slice-v1");
    hasher.write_bytes(&metadata.schema_version.to_le_bytes());
    hash_str(&mut hasher, &metadata.scenario_id);
    hasher.write_bytes(&metadata.seed.to_le_bytes());
    hasher.write_bytes(&metadata.fixed_dt_micros.to_le_bytes());
    hasher.write_bytes(&metadata.original_start_tick.to_le_bytes());
    hasher.write_bytes(&metadata.original_end_tick.to_le_bytes());
    hasher.write_bytes(&metadata.slice_start_tick.to_le_bytes());
    hasher.write_bytes(&metadata.slice_end_tick.to_le_bytes());
    hasher.write_bytes(&metadata.first_divergent_tick.to_le_bytes());
    hash_str(&mut hasher, &metadata.first_divergent_subsystem);
    hasher.write_bytes(&(metadata.divergent_subsystems.len() as u64).to_le_bytes());
    for sub in &metadata.divergent_subsystems {
        hash_str(&mut hasher, sub);
    }
    hash_opt_layered(&mut hasher, metadata.anchor_checkpoint_hash.as_ref());

    hash_layered(&mut hasher, &report.expected);
    hash_layered(&mut hasher, &report.actual);
    hasher.write_bytes(&(summary.total_diff_count as u64).to_le_bytes());
    hasher.write_bytes(&(summary.affected_entity_count as u64).to_le_bytes());
    hasher.write_bytes(&(summary.diff_counts_by_component.len() as u64).to_le_bytes());
    for (comp, count) in &summary.diff_counts_by_component {
        hash_str(&mut hasher, comp);
        hasher.write_bytes(&(*count as u64).to_le_bytes());
    }
    hasher.write_bytes(&(summary.top_diffs.len() as u64).to_le_bytes());
    for diff in &summary.top_diffs {
        hasher.write_bytes(&diff.entity_bits.to_le_bytes());
        hash_str(&mut hasher, &diff.component);
        hash_str(&mut hasher, &diff.field);
        hash_str(&mut hasher, &diff.expected_value);
        hash_str(&mut hasher, &diff.actual_value);
    }

    hasher.write_bytes(&(frames.len() as u64).to_le_bytes());
    for frame in frames {
        hasher.write_bytes(&frame.tick.to_le_bytes());
        hash_str(&mut hasher, &frame.input_summary);
        hash_opt_layered(&mut hasher, frame.expected_hash.as_ref());
        hash_opt_layered(&mut hasher, frame.actual_hash.as_ref());
    }

    hash_to_hex(&hasher.finalize())
}

fn hash_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_bytes(&(value.len() as u64).to_le_bytes());
    hasher.write_bytes(value.as_bytes());
}

fn hash_layered(hasher: &mut Blake3Hasher, layered: &SerializedLayeredWorldHash) {
    hash_str(hasher, &layered.ecs_hash);
    hash_str(hasher, &layered.physics_hash);
    hash_str(hasher, &layered.nav_hash);
    hash_str(hasher, &layered.input_hash);
    hash_str(hasher, &layered.rng_clock_hash);
    hash_str(hasher, &layered.animation_hash);
    hash_str(hasher, &layered.world_hash);
}

fn hash_opt_layered(hasher: &mut Blake3Hasher, layered: Option<&SerializedLayeredWorldHash>) {
    match layered {
        Some(h) => {
            hasher.write_bytes(&[1]);
            hash_layered(hasher, h);
        }
        None => {
            hasher.write_bytes(&[0]);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmBisectSummary {
    pub first_divergent_tick: u64,
    pub first_divergent_subsystem: String,
    pub divergent_layers: Vec<String>,
    pub replay_evaluations: usize,
    pub slice_start_tick: u64,
    pub slice_end_tick: u64,
    pub slice_digest: String,
    pub verified_repro: bool,
    pub flaky_or_unverified: bool,
    pub bisect_report_json_path: String,
    pub bisect_report_md_path: String,
    pub minimal_repro_slice_path: String,
}

impl QaFarmBisectSummary {
    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "bisect_report_json_path",
                JsonValue::string(&self.bisect_report_json_path),
            ),
            (
                "bisect_report_md_path",
                JsonValue::string(&self.bisect_report_md_path),
            ),
            (
                "divergent_layers",
                JsonValue::Array(
                    self.divergent_layers
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "first_divergent_subsystem",
                JsonValue::string(&self.first_divergent_subsystem),
            ),
            (
                "first_divergent_tick",
                JsonValue::U64(self.first_divergent_tick),
            ),
            (
                "flaky_or_unverified",
                JsonValue::Bool(self.flaky_or_unverified),
            ),
            (
                "minimal_repro_slice_path",
                JsonValue::string(&self.minimal_repro_slice_path),
            ),
            (
                "replay_evaluations",
                JsonValue::usize(self.replay_evaluations),
            ),
            ("slice_digest", JsonValue::string(&self.slice_digest)),
            ("slice_end_tick", JsonValue::U64(self.slice_end_tick)),
            ("slice_start_tick", JsonValue::U64(self.slice_start_tick)),
            ("verified_repro", JsonValue::Bool(self.verified_repro)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        Ok(Self {
            first_divergent_tick: require_u64(map, "first_divergent_tick")?,
            first_divergent_subsystem: require_str(map, "first_divergent_subsystem")?,
            divergent_layers: opt_string_vec(map, "divergent_layers")?,
            replay_evaluations: require_u64(map, "replay_evaluations")? as usize,
            slice_start_tick: require_u64(map, "slice_start_tick")?,
            slice_end_tick: require_u64(map, "slice_end_tick")?,
            slice_digest: require_str(map, "slice_digest")?,
            verified_repro: require_bool(map, "verified_repro")?,
            flaky_or_unverified: require_bool(map, "flaky_or_unverified")?,
            bisect_report_json_path: require_str(map, "bisect_report_json_path")?,
            bisect_report_md_path: require_str(map, "bisect_report_md_path")?,
            minimal_repro_slice_path: require_str(map, "minimal_repro_slice_path")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmBisectOptions {
    pub expected_path: PathBuf,
    pub actual_path: PathBuf,
    pub out_dir: PathBuf,
    pub scenario_id: Option<String>,
    pub seed: Option<u64>,
    pub pre_ticks: u64,
    pub post_ticks: u64,
    pub bisect_cmd: Option<String>,
}

impl QaFarmBisectOptions {
    #[must_use]
    pub fn new(expected_path: PathBuf, actual_path: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            expected_path,
            actual_path,
            out_dir,
            scenario_id: None,
            seed: None,
            pre_ticks: DEFAULT_REPRO_PRE_TICKS,
            post_ticks: DEFAULT_REPRO_POST_TICKS,
            bisect_cmd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QaFarmBisectReport {
    pub schema_version: u64,
    pub scenario_id: String,
    pub seed: u64,
    pub expected_replay_path: String,
    pub actual_replay_path: String,
    pub diverged: bool,
    pub verified_repro: bool,
    pub flaky_or_unverified: bool,
    pub slice_digest: Option<String>,
    pub bisect_report_json_path: String,
    pub bisect_report_md_path: String,
    pub minimal_repro_slice_path: Option<String>,
    pub report: Option<DivergenceReport>,
    pub entity_diff_summary: Option<EntityDiffSummary>,
    pub verification: Option<ReproReplayVerification>,
}

impl QaFarmBisectReport {
    #[must_use]
    pub fn to_summary(&self) -> Option<QaFarmBisectSummary> {
        let report = self.report.as_ref()?;
        let slice_digest = self.slice_digest.as_ref()?;
        let minimal_repro_slice_path = self.minimal_repro_slice_path.as_ref()?;
        let window = report.repro_window();
        Some(QaFarmBisectSummary {
            first_divergent_tick: report.first_divergent_tick,
            first_divergent_subsystem: report.first_divergent_subsystem.clone(),
            divergent_layers: report
                .divergent_layers
                .iter()
                .map(|l| l.layer.clone())
                .collect(),
            replay_evaluations: report.replay_evaluations,
            slice_start_tick: window.start_tick,
            slice_end_tick: window.end_tick,
            slice_digest: slice_digest.clone(),
            verified_repro: self.verified_repro,
            flaky_or_unverified: self.flaky_or_unverified,
            bisect_report_json_path: self.bisect_report_json_path.clone(),
            bisect_report_md_path: self.bisect_report_md_path.clone(),
            minimal_repro_slice_path: minimal_repro_slice_path.clone(),
        })
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    pub fn from_json_str(input: &str) -> Result<Self, String> {
        let parsed = ParsedJson::parse(input)?;
        Self::from_json_value(&parsed)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = vec![format!(
            "qa-farm bisect: scenario={} seed={} diverged={} verified_repro={} flaky_or_unverified={}",
            self.scenario_id,
            self.seed,
            self.diverged,
            self.verified_repro,
            self.flaky_or_unverified
        )];
        if let Some(ref rep) = self.report {
            lines.push(format!(
                "  first_divergent_tick={} first_divergent_subsystem={} evaluations={} window=[{}, {}]",
                rep.first_divergent_tick,
                rep.first_divergent_subsystem,
                rep.replay_evaluations,
                rep.search_start_tick,
                rep.search_end_tick
            ));
        }
        if let Some(ref digest) = self.slice_digest {
            lines.push(format!("  slice_digest={digest}"));
        }
        lines.push(format!("  report_json={}", self.bisect_report_json_path));
        lines.push(format!("  report_md={}", self.bisect_report_md_path));
        if let Some(ref slice_path) = self.minimal_repro_slice_path {
            lines.push(format!("  minimal_repro_slice={slice_path}"));
        }
        lines.join("\n")
    }

    pub(crate) fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            (
                "actual_replay_path",
                JsonValue::string(&self.actual_replay_path),
            ),
            (
                "bisect_report_json_path",
                JsonValue::string(&self.bisect_report_json_path),
            ),
            (
                "bisect_report_md_path",
                JsonValue::string(&self.bisect_report_md_path),
            ),
            ("command", JsonValue::string("qa-farm bisect")),
            ("diverged", JsonValue::Bool(self.diverged)),
            (
                "entity_diff_summary",
                self.entity_diff_summary
                    .as_ref()
                    .map_or(JsonValue::Null, EntityDiffSummary::to_json_value),
            ),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "expected_replay_path",
                JsonValue::string(&self.expected_replay_path),
            ),
            (
                "flaky_or_unverified",
                JsonValue::Bool(self.flaky_or_unverified),
            ),
            (
                "minimal_repro_slice_path",
                self.minimal_repro_slice_path
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            (
                "report",
                self.report
                    .as_ref()
                    .map_or(JsonValue::Null, DivergenceReport::to_json_value),
            ),
            ("scenario_id", JsonValue::string(&self.scenario_id)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("seed", JsonValue::U64(self.seed)),
            (
                "slice_digest",
                self.slice_digest
                    .as_ref()
                    .map_or(JsonValue::Null, JsonValue::string),
            ),
            ("status", JsonValue::string("ok")),
            (
                "verification",
                self.verification
                    .as_ref()
                    .map_or(JsonValue::Null, ReproReplayVerification::to_json_value),
            ),
            ("verified_repro", JsonValue::Bool(self.verified_repro)),
        ])
    }

    pub(crate) fn from_json_value(value: &ParsedJson) -> Result<Self, String> {
        let map = value.as_object()?;
        let report = match map.get("report") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(DivergenceReport::from_json_value(v)?),
        };
        let entity_diff_summary = match map.get("entity_diff_summary") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(EntityDiffSummary::from_json_value(v)?),
        };
        let verification = match map.get("verification") {
            None | Some(ParsedJson::Null) => None,
            Some(v) => Some(ReproReplayVerification::from_json_value(v)?),
        };
        Ok(Self {
            schema_version: require_u64(map, "schema_version")?,
            scenario_id: require_str(map, "scenario_id")?,
            seed: require_u64(map, "seed")?,
            expected_replay_path: require_str(map, "expected_replay_path")?,
            actual_replay_path: require_str(map, "actual_replay_path")?,
            diverged: require_bool(map, "diverged")?,
            verified_repro: require_bool(map, "verified_repro")?,
            flaky_or_unverified: require_bool(map, "flaky_or_unverified")?,
            slice_digest: opt_str(map, "slice_digest")?,
            bisect_report_json_path: require_str(map, "bisect_report_json_path")?,
            bisect_report_md_path: require_str(map, "bisect_report_md_path")?,
            minimal_repro_slice_path: opt_str(map, "minimal_repro_slice_path")?,
            report,
            entity_diff_summary,
            verification,
        })
    }
}

struct ProbeTickResponse {
    expected_hash: Option<LayeredWorldHash>,
    actual_hash: LayeredWorldHash,
    input_summary: Option<String>,
    entity_diffs: Vec<EntityComponentDiff>,
}

struct ExternalBisectProbe {
    program: String,
    extra_args: Vec<String>,
    scenario_id: String,
    seed: u64,
    expected_path: PathBuf,
    actual_path: PathBuf,
    cache: BTreeMap<u64, ProbeTickResponse>,
}

impl ExternalBisectProbe {
    fn from_command_line(
        raw_cmd: &str,
        scenario_id: &str,
        seed: u64,
        expected_path: &Path,
        actual_path: &Path,
    ) -> Result<Self, HubError> {
        let parsed = ExternalCommandRunner::parse_command_line(raw_cmd).map_err(|msg| {
            HubError::QaFarmBisectFailed {
                code: "INVALID_BISECT_CMD",
                report: msg,
            }
        })?;
        Ok(Self {
            program: parsed.program,
            extra_args: parsed.extra_args,
            scenario_id: scenario_id.to_owned(),
            seed,
            expected_path: expected_path.to_path_buf(),
            actual_path: actual_path.to_path_buf(),
            cache: BTreeMap::new(),
        })
    }

    fn probe_tick(
        &mut self,
        tick: u64,
        include_entity_diffs: bool,
        use_cache: bool,
        verify_replay_mode: bool,
    ) -> Result<&ProbeTickResponse, String> {
        if use_cache && !include_entity_diffs && self.cache.contains_key(&tick) {
            return self
                .cache
                .get(&tick)
                .ok_or_else(|| String::from("internal cache lookup failed"));
        }

        let response = self.invoke(tick, include_entity_diffs, verify_replay_mode)?;
        self.cache.insert(tick, response);
        self.cache
            .get(&tick)
            .ok_or_else(|| String::from("internal cache insert failed"))
    }

    fn invoke(
        &self,
        tick: u64,
        include_entity_diffs: bool,
        verify_replay_mode: bool,
    ) -> Result<ProbeTickResponse, String> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.extra_args)
            .arg("--scenario")
            .arg(&self.scenario_id)
            .arg("--seed")
            .arg(self.seed.to_string())
            .arg("--expected")
            .arg(&self.expected_path)
            .arg("--actual")
            .arg(&self.actual_path)
            .arg("--tick")
            .arg(tick.to_string());
        if include_entity_diffs {
            cmd.arg("--entity-diffs");
        }
        if verify_replay_mode {
            cmd.arg("--verify-replay");
        }

        let output = cmd.output().map_err(|err| {
            format!(
                "failed to spawn bisect probe `{}` at tick {tick}: {err}",
                self.program
            )
        })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "bisect probe `{}` exited with {} at tick {tick}: {}",
                self.program,
                output.status,
                stderr.trim()
            ));
        }

        let stdout = String::from_utf8(output.stdout).map_err(|err| {
            format!("bisect probe output at tick {tick} is not valid UTF-8: {err}")
        })?;
        parse_probe_tick_response(&stdout, tick)
    }
}

fn parse_probe_tick_response(raw: &str, expected_tick: u64) -> Result<ProbeTickResponse, String> {
    let parsed = ParsedJson::parse(raw.trim())?;
    let map = parsed.as_object()?;
    if let Some(tick) = opt_u64(map, "tick")?
        && tick != expected_tick
    {
        return Err(format!(
            "bisect probe tick mismatch: requested {expected_tick}, got {tick}"
        ));
    }
    let actual_val = map
        .get("actual_hash")
        .ok_or_else(|| String::from("bisect probe JSON missing `actual_hash`"))?;
    let actual_hash = SerializedLayeredWorldHash::from_json_value(actual_val)?.to_layered()?;
    let expected_hash = match map.get("expected_hash") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(SerializedLayeredWorldHash::from_json_value(v)?.to_layered()?),
    };
    let input_summary = opt_str(map, "input_summary")?;
    let entity_diffs = match map.get("entity_diffs") {
        None | Some(ParsedJson::Null) => Vec::new(),
        Some(ParsedJson::Array(items)) => {
            let mut diffs = Vec::with_capacity(items.len());
            for item in items {
                diffs.push(EntityComponentDiff::from_json_value(item)?);
            }
            diffs
        }
        Some(_) => return Err(String::from("bisect probe `entity_diffs` must be an array")),
    };
    Ok(ProbeTickResponse {
        expected_hash,
        actual_hash,
        input_summary,
        entity_diffs,
    })
}

pub fn run_qa_farm_bisect(options: &QaFarmBisectOptions) -> Result<QaFarmBisectReport, HubError> {
    let expected_timeline =
        ReplayTimeline::load_from_path(&options.expected_path).map_err(|err| {
            HubError::QaFarmBisectFailed {
                code: "EXPECTED_REPLAY_UNREADABLE",
                report: format!(
                    "failed to load expected replay `{}`: {err}",
                    normalize_display_path(&options.expected_path)
                ),
            }
        })?;
    let actual_timeline = ReplayTimeline::load_from_path(&options.actual_path).map_err(|err| {
        HubError::QaFarmBisectFailed {
            code: "ACTUAL_REPLAY_UNREADABLE",
            report: format!(
                "failed to load actual replay `{}`: {err}",
                normalize_display_path(&options.actual_path)
            ),
        }
    })?;

    let expected_inputs = load_replay_input_map(&options.expected_path);
    let actual_inputs = load_replay_input_map(&options.actual_path);

    let expected_layered = extract_layered_map(&expected_timeline)?;
    let actual_layered = extract_layered_map(&actual_timeline)?;

    let common_ticks: Vec<u64> = expected_layered
        .keys()
        .copied()
        .filter(|tick| actual_layered.contains_key(tick))
        .collect();
    if common_ticks.is_empty() {
        return Err(HubError::QaFarmBisectFailed {
            code: "NO_OVERLAPPING_CHECKPOINTS",
            report: String::from(
                "expected and actual replays share no overlapping layered checkpoints",
            ),
        });
    }

    let checkpoints: Vec<BisectCheckpoint> = common_ticks
        .iter()
        .map(|&tick| BisectCheckpoint::new(tick, expected_layered[&tick]))
        .collect();

    let scenario_id = options
        .scenario_id
        .clone()
        .or_else(|| {
            expected_timeline
                .metadata
                .as_ref()
                .map(|m| m.map_id.clone())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| String::from("unnamed_scenario"));
    let seed = options
        .seed
        .or_else(|| expected_timeline.metadata.as_ref().map(|m| m.seed))
        .unwrap_or(0);
    let tick_hz = expected_timeline
        .metadata
        .as_ref()
        .map(|m| m.tick_hz)
        .filter(|&hz| hz > 0)
        .unwrap_or(60);
    let fixed_dt_micros = 1_000_000_u64.saturating_add(u64::from(tick_hz) / 2) / u64::from(tick_hz);

    fs::create_dir_all(&options.out_dir).map_err(|err| HubError::Io {
        path: normalize_display_path(&options.out_dir),
        message: err.to_string(),
    })?;

    let expected_display = normalize_display_path(&options.expected_path);
    let actual_display = normalize_display_path(&options.actual_path);
    let report_json_path = options.out_dir.join(BISECT_REPORT_JSON_FILE_NAME);
    let report_md_path = options.out_dir.join(BISECT_REPORT_MD_FILE_NAME);
    let slice_json_path = options.out_dir.join(MINIMAL_REPRO_SLICE_FILE_NAME);

    let mut external_probe = match options.bisect_cmd.as_deref() {
        Some(raw) => Some(ExternalBisectProbe::from_command_line(
            raw,
            &scenario_id,
            seed,
            &options.expected_path,
            &options.actual_path,
        )?),
        None => None,
    };

    let divergence_opt = if let Some(ref mut probe) = external_probe {
        HeadlessReplayBisector::try_bisect_two_stage_pair(
            &checkpoints,
            |tick| {
                actual_layered
                    .get(&tick)
                    .copied()
                    .ok_or_else(|| format!("missing actual layered hash at checkpoint tick {tick}"))
            },
            |tick| {
                if let (Some(&exp), Some(&act)) =
                    (expected_layered.get(&tick), actual_layered.get(&tick))
                {
                    return Ok((exp, act));
                }
                let resp = probe.probe_tick(tick, false, true, false)?;
                let exp = match expected_layered.get(&tick).copied().or(resp.expected_hash) {
                    Some(h) => h,
                    None => {
                        return Err(format!(
                            "bisect probe did not return `expected_hash` at tick {tick}"
                        ));
                    }
                };
                let act = actual_layered
                    .get(&tick)
                    .copied()
                    .unwrap_or(resp.actual_hash);
                Ok((exp, act))
            },
        )
        .map_err(|msg| HubError::QaFarmBisectFailed {
            code: "BISECT_EXECUTION_FAILED",
            report: msg,
        })?
    } else {
        HeadlessReplayBisector::try_bisect_against_checkpoints(&checkpoints, |tick| {
            actual_layered
                .get(&tick)
                .copied()
                .ok_or_else(|| format!("missing actual layered hash at checkpoint tick {tick}"))
        })
        .map_err(|msg| HubError::QaFarmBisectFailed {
            code: "BISECT_EXECUTION_FAILED",
            report: msg,
        })?
    };

    let Some(mut report) = divergence_opt else {
        let no_div_report = QaFarmBisectReport {
            schema_version: BISECT_REPORT_JSON_SCHEMA_VERSION,
            scenario_id,
            seed,
            expected_replay_path: expected_display,
            actual_replay_path: actual_display,
            diverged: false,
            verified_repro: false,
            flaky_or_unverified: false,
            slice_digest: None,
            bisect_report_json_path: normalize_display_path(&report_json_path),
            bisect_report_md_path: normalize_display_path(&report_md_path),
            minimal_repro_slice_path: None,
            report: None,
            entity_diff_summary: None,
            verification: None,
        };
        let md = render_no_divergence_markdown(&no_div_report);
        fs::write(&report_json_path, no_div_report.to_json_string()).map_err(|err| {
            HubError::Io {
                path: normalize_display_path(&report_json_path),
                message: err.to_string(),
            }
        })?;
        fs::write(&report_md_path, md).map_err(|err| HubError::Io {
            path: normalize_display_path(&report_md_path),
            message: err.to_string(),
        })?;
        return Ok(no_div_report);
    };

    // Collect optional entity diffs at T* when an external bisect probe is available.
    let entity_diffs = if let Some(ref mut probe) = external_probe {
        match probe.probe_tick(report.first_divergent_tick, true, false, false) {
            Ok(resp) => resp.entity_diffs.clone(),
            Err(err) => {
                return Err(HubError::QaFarmBisectFailed {
                    code: "BISECT_ENTITY_DIFF_FAILED",
                    report: err,
                });
            }
        }
    } else {
        Vec::new()
    };

    let entity_diff_summary =
        EntityDiffSummary::from_diffs(entity_diffs.clone(), MAX_TOP_ENTITY_DIFFS);
    report = report.with_top_entity_diffs(entity_diffs);

    let input_window = format_input_window(report.first_divergent_tick, |tick| {
        describe_tick_input(
            tick,
            &expected_inputs,
            &actual_inputs,
            external_probe.as_ref(),
        )
    });
    report = report.with_input_window(input_window);

    let slice_config = ReproSliceConfig::new(&scenario_id)
        .with_seed(seed)
        .with_fixed_dt_micros(fixed_dt_micros)
        .with_padding(options.pre_ticks, options.post_ticks);

    // Pre-populate slice window hashes (always guaranteeing T* has both expected & actual).
    let window = report.repro_window_with_padding(slice_config.pre_ticks, slice_config.post_ticks);
    let mut expected_window_hashes: BTreeMap<u64, LayeredWorldHash> = BTreeMap::new();
    let mut actual_window_hashes: BTreeMap<u64, LayeredWorldHash> = BTreeMap::new();
    for (&tick, &hash) in expected_layered.range(window.start_tick..=window.end_tick) {
        expected_window_hashes.insert(tick, hash);
    }
    for (&tick, &hash) in actual_layered.range(window.start_tick..=window.end_tick) {
        actual_window_hashes.insert(tick, hash);
    }
    if let Ok(exp_t) = report.expected.to_layered() {
        expected_window_hashes.insert(report.first_divergent_tick, exp_t);
    }
    if let Ok(act_t) = report.actual.to_layered() {
        actual_window_hashes.insert(report.first_divergent_tick, act_t);
    }
    if let Some(ref probe) = external_probe {
        for (&tick, resp) in probe.cache.range(window.start_tick..=window.end_tick) {
            if let Some(exp) = resp.expected_hash {
                expected_window_hashes.entry(tick).or_insert(exp);
            }
            actual_window_hashes.entry(tick).or_insert(resp.actual_hash);
        }
    }

    let slice = report.export_minimal_repro_slice(
        &slice_config,
        entity_diff_summary.clone(),
        |tick| {
            describe_tick_input(
                tick,
                &expected_inputs,
                &actual_inputs,
                external_probe.as_ref(),
            )
        },
        |tick| expected_window_hashes.get(&tick).copied(),
        |tick| actual_window_hashes.get(&tick).copied(),
    );

    // Mandatory self-check #1: integrity + BLAKE3 slice_digest verification.
    slice
        .verify_integrity()
        .map_err(|msg| HubError::QaFarmBisectFailed {
            code: "SLICE_INTEGRITY_FAILED",
            report: msg,
        })?;

    // Mandatory self-check #2: independent replay verification against the exported slice.
    let verification = if let Some(ref mut probe) = external_probe {
        slice
            .try_verify_replay(|tick| {
                let resp = probe.invoke(tick, false, true)?;
                Ok(resp.actual_hash)
            })
            .map_err(|msg| HubError::QaFarmBisectFailed {
                code: "SLICE_REPLAY_VERIFY_FAILED",
                report: msg,
            })?
    } else {
        let reloaded_actual =
            ReplayTimeline::load_from_path(&options.actual_path).map_err(|err| {
                HubError::QaFarmBisectFailed {
                    code: "SLICE_REPLAY_VERIFY_FAILED",
                    report: format!("failed to reload actual replay for verification: {err}"),
                }
            })?;
        let reloaded_map = extract_layered_map(&reloaded_actual)?;
        slice
            .try_verify_replay(|tick| {
                reloaded_map.get(&tick).copied().ok_or_else(|| {
                    format!("reloaded actual replay missing layered hash at tick {tick}")
                })
            })
            .map_err(|msg| HubError::QaFarmBisectFailed {
                code: "SLICE_REPLAY_VERIFY_FAILED",
                report: msg,
            })?
    };

    let verified_repro = verification.is_verified();
    let flaky_or_unverified = !verified_repro;

    // Persist minimal-repro-slice.json and verify JSON round-trip integrity.
    let slice_json = slice.to_json_string();
    fs::write(&slice_json_path, &slice_json).map_err(|err| HubError::Io {
        path: normalize_display_path(&slice_json_path),
        message: err.to_string(),
    })?;
    let reloaded_slice = MinimalReproSlice::from_json_str(&slice_json).map_err(|msg| {
        HubError::QaFarmBisectFailed {
            code: "SLICE_ROUNDTRIP_FAILED",
            report: format!("minimal repro slice JSON round-trip failed: {msg}"),
        }
    })?;
    reloaded_slice
        .verify_integrity()
        .map_err(|msg| HubError::QaFarmBisectFailed {
            code: "SLICE_ROUNDTRIP_INTEGRITY_FAILED",
            report: msg,
        })?;

    let markdown = render_divergence_markdown(
        &slice.report,
        Some(&slice.metadata),
        Some(&slice.entity_diff_summary),
        Some(&verification),
    );
    fs::write(&report_md_path, markdown).map_err(|err| HubError::Io {
        path: normalize_display_path(&report_md_path),
        message: err.to_string(),
    })?;

    let full_report = QaFarmBisectReport {
        schema_version: BISECT_REPORT_JSON_SCHEMA_VERSION,
        scenario_id,
        seed,
        expected_replay_path: expected_display,
        actual_replay_path: actual_display,
        diverged: true,
        verified_repro,
        flaky_or_unverified,
        slice_digest: Some(slice.metadata.slice_digest.clone()),
        bisect_report_json_path: normalize_display_path(&report_json_path),
        bisect_report_md_path: normalize_display_path(&report_md_path),
        minimal_repro_slice_path: Some(normalize_display_path(&slice_json_path)),
        report: Some(slice.report),
        entity_diff_summary: Some(slice.entity_diff_summary),
        verification: Some(verification),
    };

    fs::write(&report_json_path, full_report.to_json_string()).map_err(|err| HubError::Io {
        path: normalize_display_path(&report_json_path),
        message: err.to_string(),
    })?;

    Ok(full_report)
}

fn extract_layered_map(
    timeline: &ReplayTimeline,
) -> Result<BTreeMap<u64, LayeredWorldHash>, HubError> {
    let mut map = BTreeMap::new();
    if let Some(init) = timeline.initial_layered_hash
        && !timeline.is_evicted_window()
    {
        map.entry(0).or_insert(init);
    }
    for (&tick, entry) in &timeline.entries {
        if let Some(layered) = entry.layered_hash {
            map.insert(tick, layered);
        }
    }
    if map.is_empty() {
        return Err(HubError::QaFarmBisectFailed {
            code: "MISSING_LAYERED_HASH",
            report: String::from(
                "replay contains no v2 LayeredWorldHash checkpoints required for headless bisect",
            ),
        });
    }
    Ok(map)
}

fn load_replay_input_map(path: &Path) -> BTreeMap<u64, String> {
    let mut map = BTreeMap::new();
    let Ok(bytes) = fs::read(path) else {
        return map;
    };
    if !bytes.starts_with(REPLAY_MAGIC) {
        return map;
    }
    let Ok(replay) = ReplayFile::from_bytes(&bytes) else {
        return map;
    };
    for frame in &replay.frames {
        map.insert(frame.tick, format_delta_frame(frame));
    }
    map
}

fn format_delta_frame(frame: &ReplayDeltaFrame) -> String {
    if frame.changed_actions.is_empty() {
        return format!("source={:?} changes=none", frame.active_source);
    }
    let parts: Vec<String> = frame
        .changed_actions
        .iter()
        .map(|(action_id, value)| {
            format!(
                "action({:#010x})={}",
                action_id.0,
                format_action_value(*value)
            )
        })
        .collect();
    format!("source={:?} {}", frame.active_source, parts.join(", "))
}

fn format_action_value(value: ActionValue) -> String {
    match value {
        ActionValue::Digital(d) => format!(
            "digital(pressed={},just_pressed={},just_released={})",
            d.pressed, d.just_pressed, d.just_released
        ),
        ActionValue::Axis1D(v) => format!("axis1d({v:.4})"),
        ActionValue::Axis2D(v) => format!("axis2d({:.4},{:.4})", v.x, v.y),
    }
}

fn describe_tick_input(
    tick: u64,
    expected_inputs: &BTreeMap<u64, String>,
    actual_inputs: &BTreeMap<u64, String>,
    probe: Option<&ExternalBisectProbe>,
) -> String {
    if let Some(p) = probe
        && let Some(resp) = p.cache.get(&tick)
        && let Some(ref summary) = resp.input_summary
    {
        return summary.clone();
    }
    match (expected_inputs.get(&tick), actual_inputs.get(&tick)) {
        (Some(exp), Some(act)) if exp == act => exp.clone(),
        (Some(exp), Some(act)) => format!("expected[{exp}] != actual[{act}]"),
        (Some(exp), None) => exp.clone(),
        (None, Some(act)) => format!("actual[{act}]"),
        (None, None) => String::from("no_input_delta"),
    }
}

fn render_no_divergence_markdown(report: &QaFarmBisectReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Divergence Diagnostic Report");
    let _ = writeln!(out);
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out, "- Scenario ID: `{}`", report.scenario_id);
    let _ = writeln!(out, "- Seed: `{}`", report.seed);
    let _ = writeln!(out, "- Diverged: `false`");
    let _ = writeln!(
        out,
        "- Result: All overlapping layered checkpoints matched between expected and actual replays."
    );
    out
}

fn render_divergence_markdown(
    report: &DivergenceReport,
    metadata: Option<&ReproSliceMetadata>,
    summary: Option<&EntityDiffSummary>,
    verification: Option<&ReproReplayVerification>,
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

    if let Some(ver) = verification {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Replay Verification");
        let _ = writeln!(out, "- Verified Repro: `{}`", ver.is_verified());
        let _ = writeln!(out, "- Reproduced: `{}`", ver.reproduced);
        let _ = writeln!(
            out,
            "- Matches Expected Tick: `{}`",
            ver.matches_expected_tick
        );
        let _ = writeln!(
            out,
            "- Matches Expected Subsystem: `{}`",
            ver.matches_expected_subsystem
        );
        let _ = writeln!(
            out,
            "- Verification Evaluations: `{}`",
            ver.replay_evaluations
        );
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

fn parse_hex32(field: &str, raw: &str) -> Result<[u8; 32], String> {
    hex_to_hash(raw).ok_or_else(|| format!("invalid 64-char hex `{field}`: `{raw}`"))
}

fn require_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<String, String> {
    map.get(key)
        .ok_or_else(|| format!("missing `{key}`"))?
        .as_str()
        .map(ToOwned::to_owned)
}

fn opt_str(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())),
    }
}

fn require_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<u64, String> {
    map.get(key)
        .ok_or_else(|| format!("missing `{key}`"))?
        .as_u64()
}

fn opt_u64(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Option<u64>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some),
    }
}

fn require_bool(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<bool, String> {
    map.get(key)
        .ok_or_else(|| format!("missing `{key}`"))?
        .as_bool()
}

fn opt_string_vec(map: &BTreeMap<String, ParsedJson>, key: &str) -> Result<Vec<String>, String> {
    match map.get(key) {
        None | Some(ParsedJson::Null) => Ok(Vec::new()),
        Some(ParsedJson::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(item.as_str()?.to_owned());
            }
            Ok(out)
        }
        Some(_) => Err(format!("`{key}` must be an array")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_core::blake3_hash;

    fn hash_for_tick(tick: u64, diverged_layer: Option<HashLayer>) -> LayeredWorldHash {
        let mut ecs = blake3_hash(format!("ecs-{tick}").as_bytes());
        let mut physics = blake3_hash(format!("physics-{tick}").as_bytes());
        let mut nav = blake3_hash(format!("nav-{tick}").as_bytes());
        let mut input = blake3_hash(format!("input-{tick}").as_bytes());
        let mut rng_clock = blake3_hash(format!("rng-{tick}").as_bytes());
        let mut animation = blake3_hash(format!("anim-{tick}").as_bytes());
        if let Some(layer) = diverged_layer {
            let mutated = blake3_hash(format!("mutated-{}-{tick}", layer.as_str()).as_bytes());
            match layer {
                HashLayer::Ecs => ecs = mutated,
                HashLayer::Physics => physics = mutated,
                HashLayer::Nav => nav = mutated,
                HashLayer::Input => input = mutated,
                HashLayer::RngClock => rng_clock = mutated,
                HashLayer::Animation => animation = mutated,
            }
        }
        LayeredWorldHash::from_layers(ecs, physics, nav, input, rng_clock, animation)
    }

    #[test]
    fn two_stage_bisect_locates_exact_tick_and_layer_in_logarithmic_evaluations() {
        let checkpoints: Vec<BisectCheckpoint> = (0..=100)
            .step_by(10)
            .map(|tick| BisectCheckpoint::new(tick, hash_for_tick(tick, None)))
            .collect();
        let target_tick = 43_u64;

        let report = HeadlessReplayBisector::try_bisect_two_stage(
            &checkpoints,
            |tick| {
                let layer = (tick >= target_tick).then_some(HashLayer::Nav);
                Ok(hash_for_tick(tick, layer))
            },
            |tick| Ok(hash_for_tick(tick, None)),
            |tick| {
                let layer = (tick >= target_tick).then_some(HashLayer::Nav);
                Ok(hash_for_tick(tick, layer))
            },
        )
        .expect("two-stage bisect should succeed")
        .expect("divergence should be detected");

        assert_eq!(report.search_start_tick, 0);
        assert_eq!(report.search_end_tick, 100);
        assert_eq!(report.first_divergent_tick, target_tick);
        assert_eq!(report.first_divergent_subsystem, "nav");
        assert_eq!(report.divergent_layers.len(), 1);
        assert!(
            report.replay_evaluations <= 12,
            "expected logarithmic evaluations, got {}",
            report.replay_evaluations
        );
    }

    #[test]
    fn minimal_repro_slice_verifies_integrity_replay_and_detects_tampering() {
        let target_tick = 75_u64;
        let report = HeadlessReplayBisector::bisect_tick_range(
            0,
            120,
            |tick| hash_for_tick(tick, None),
            |tick| hash_for_tick(tick, (tick >= target_tick).then_some(HashLayer::Physics)),
        )
        .expect("bisect")
        .expect("diverged")
        .with_input_window(format_input_window(target_tick, |t| format!("move({t})")))
        .with_top_entity_diffs(vec![EntityComponentDiff {
            entity_bits: 9,
            component: String::from("RigidBody"),
            field: String::from("vel_x"),
            expected_value: String::from("1.0"),
            actual_value: String::from("1.25"),
        }]);

        let summary = EntityDiffSummary::from_diffs(report.top_entity_diffs.clone(), 5);
        let config = ReproSliceConfig::new("arena_desync")
            .with_seed(42)
            .with_fixed_dt_micros(16_667);
        let slice = report.export_minimal_repro_slice(
            &config,
            summary,
            |t| format!("move({t})"),
            |t| Some(hash_for_tick(t, None)),
            |t| {
                Some(hash_for_tick(
                    t,
                    (t >= target_tick).then_some(HashLayer::Physics),
                ))
            },
        );

        assert_eq!(slice.metadata.slice_start_tick, 15);
        assert_eq!(slice.metadata.slice_end_tick, 85);
        assert_eq!(slice.frames.len(), 71);
        assert_eq!(slice.metadata.slice_digest.len(), 64);

        slice.verify_integrity().expect("integrity must pass");

        let verification = slice
            .verify_replay(|t| hash_for_tick(t, (t >= target_tick).then_some(HashLayer::Physics)))
            .expect("verify replay");
        assert!(verification.is_verified());
        assert_eq!(
            verification.observed_first_divergent_tick,
            Some(target_tick)
        );
        assert_eq!(
            verification.observed_first_divergent_subsystem.as_deref(),
            Some("physics")
        );

        // JSON round-trip preserves digest and integrity.
        let json = slice.to_json_string();
        let parsed = MinimalReproSlice::from_json_str(&json).expect("json roundtrip");
        assert_eq!(parsed, slice);
        parsed
            .verify_integrity()
            .expect("round-tripped slice integrity must pass");

        // Tampering with a frame breaks integrity check.
        let mut tampered = slice.clone();
        tampered.frames[0].input_summary.push_str("_tampered");
        assert!(tampered.verify_integrity().is_err());

        // Non-reproducing (flaky) replay reports verified = false.
        let flaky = slice
            .verify_replay(|t| hash_for_tick(t, None))
            .expect("flaky verify");
        assert!(!flaky.reproduced);
        assert!(!flaky.is_verified());

        // Markdown contains key diagnostic sections.
        let md = slice.to_markdown();
        assert!(md.contains("First Divergent Tick (`T*`): `75`"));
        assert!(md.contains("First Divergent Subsystem: `physics`"));
        assert!(md.contains(&slice.metadata.slice_digest));
        assert!(md.contains("## Input Window (`[T*-5, T*]`)"));
        assert!(md.contains("RigidBody"));
    }
}
