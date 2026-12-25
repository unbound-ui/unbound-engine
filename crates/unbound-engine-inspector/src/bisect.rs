//! `.replay` 失步二分诊断引擎（纯 CPU 确定性，`O(log N)` 锁定首个漂移 Tick 与子系统）。
//!
//! 消费 L0 [`LayeredWorldHash`] 与调用方提供的确定性重放回调，
//! 在 `O(log N)` 次区间重放内锁定首个失步精确 `tick`，并输出结构化 [`DivergenceReport`]
//! （含首个失步子系统归因、差异子层列表与预期/实际 6 子层哈希，支持稳定 JSON/RON 序列化）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{LayeredWorldHash, hash_to_hex};

use crate::error::InspectorError;
use crate::protocol::{
    SerializedLayeredWorldHash, deserialize_json, deserialize_ron, serialize_json, serialize_ron,
};
use crate::registry::{ComponentSnapshot, EntitySnapshot, FieldSnapshot};

/// Maximum number of per-entity component diffs retained in [`DivergenceReport::top_entity_diffs`].
pub const MAX_TOP_ENTITY_DIFFS: usize = 5;

/// `.replay` 基准检查点（记录某一确定性 Tick 结束时的 6 子层世界状态哈希）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayCheckpoint {
    /// 确定性仿真 Tick 序号。
    pub tick: u64,
    /// 该 Tick 结束时的 6 子层基准世界状态哈希。
    pub hash: LayeredWorldHash,
}

impl ReplayCheckpoint {
    /// 构造指定 Tick 的检查点记录。
    #[must_use]
    pub const fn new(tick: u64, hash: LayeredWorldHash) -> Self {
        Self { tick, hash }
    }
}

/// 单个发生失步的子层差异详情。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerDivergence {
    /// 失步子层稳定标识名（`"ecs"` / `"physics"` / `"nav"` / `"input"` / `"rng_clock"` / `"animation"`）。
    pub layer: String,
    /// 预期（基准）子层哈希（64 字符小写十六进制）。
    pub expected_hash: String,
    /// 实际（当前）子层哈希（64 字符小写十六进制）。
    pub actual_hash: String,
}

/// Deterministic per-entity component/field divergence entry captured at `first_divergent_tick`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EntityComponentDiff {
    /// Entity bit identifier (`Entity::to_bits().get()`).
    pub entity_bits: u64,
    /// Registered component name.
    pub component: String,
    /// Field name within the component (or `"<component>"` / `"<entity>"` for presence mismatches).
    #[serde(default)]
    pub field: String,
    /// Deterministic text representation of the expected (baseline) value.
    pub expected_value: String,
    /// Deterministic text representation of the actual (divergent) value.
    pub actual_value: String,
}

/// `.replay` 失步二分定位诊断报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DivergenceReport {
    /// 二分搜索区间起始 Tick（含）。
    pub search_start_tick: u64,
    /// 二分搜索区间结束 Tick（含）。
    pub search_end_tick: u64,
    /// 锁定的首个失步精确 Tick（`T*`）。
    pub first_divergent_tick: u64,
    /// 按规范子层顺序归因的首个失步子系统标识名（如 `"physics"`）。
    pub first_divergent_subsystem: String,
    /// 本次二分定位实际执行的重放探针次数（严格满足 `O(log N)`）。
    pub replay_evaluations: usize,
    /// 在 `first_divergent_tick` 处所有发生差异的子层列表（按规范子层顺序）。
    pub divergent_layers: Vec<LayerDivergence>,
    /// 在 `first_divergent_tick` 处的预期（基准）6 子层哈希。
    pub expected: SerializedLayeredWorldHash,
    /// 在 `first_divergent_tick` 处的实际 6 子层哈希。
    pub actual: SerializedLayeredWorldHash,
    /// Deterministic input summaries covering `[T*-5, T*]` leading up to `first_divergent_tick`.
    #[serde(default)]
    pub input_window: Vec<String>,
    /// Up to 5 deterministically sorted entity-component diffs at `first_divergent_tick`.
    #[serde(default)]
    pub top_entity_diffs: Vec<EntityComponentDiff>,
}

impl DivergenceReport {
    /// 从预期与实际 [`LayeredWorldHash`] 构造结构化失步诊断报告。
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

    /// Attaches deterministic `[T*-5, T*]` input summaries to the divergence report.
    #[must_use]
    pub fn with_input_window(mut self, input_window: Vec<String>) -> Self {
        self.input_window = input_window;
        self
    }

    /// Attaches up to [`MAX_TOP_ENTITY_DIFFS`] deterministically sorted entity-component diffs.
    #[must_use]
    pub fn with_top_entity_diffs(mut self, mut diffs: Vec<EntityComponentDiff>) -> Self {
        diffs.sort();
        diffs.truncate(MAX_TOP_ENTITY_DIFFS);
        self.top_entity_diffs = diffs;
        self
    }

    /// 导出为确定性 JSON 字符串。
    pub fn to_json(&self) -> Result<String, InspectorError> {
        serialize_json(self)
    }

    /// 从 JSON 字符串反序列化失步诊断报告。
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    /// 导出为确定性可读 RON 字符串。
    pub fn to_ron(&self) -> Result<String, InspectorError> {
        serialize_ron(self)
    }

    /// 从 RON 字符串反序列化失步诊断报告。
    pub fn from_ron(input: &str) -> Result<Self, InspectorError> {
        deserialize_ron(input)
    }
}

/// Builds a deterministic `[T*-5, T*]` input window text summary using the supplied tick formatter.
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

/// Computes up to [`MAX_TOP_ENTITY_DIFFS`] deterministically sorted entity-component diffs
/// between two sets of [`EntitySnapshot`] records.
#[must_use]
pub fn compute_top_entity_diffs(
    expected: &[EntitySnapshot],
    actual: &[EntitySnapshot],
) -> Vec<EntityComponentDiff> {
    let expected_map: BTreeMap<u64, &EntitySnapshot> =
        expected.iter().map(|e| (e.entity_bits, e)).collect();
    let actual_map: BTreeMap<u64, &EntitySnapshot> =
        actual.iter().map(|e| (e.entity_bits, e)).collect();

    let mut all_entity_bits: BTreeMap<u64, ()> = BTreeMap::new();
    for &bits in expected_map.keys() {
        all_entity_bits.insert(bits, ());
    }
    for &bits in actual_map.keys() {
        all_entity_bits.insert(bits, ());
    }

    let mut diffs = Vec::new();
    for entity_bits in all_entity_bits.into_keys() {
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

    diffs.sort();
    diffs.truncate(MAX_TOP_ENTITY_DIFFS);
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
    }
}

/// 基于 [`LayeredWorldHash`] 与确定性重放回调的 `.replay` 失步二分定位器。
#[derive(Debug, Clone, Copy, Default)]
pub struct ReplayBisector;

impl ReplayBisector {
    /// 针对严格升序的基准检查点序列执行 `O(log N)` 二分定位。
    ///
    /// - 若末检查点处预期与实际哈希完全一致，返回 `Ok(None)`（仅需 `1` 次重放探针）。
    /// - 若存在失步，在至多 `1 + ceil(log2(checkpoints.len()))` 次重放探针内锁定首个失步检查点
    ///   并返回 [`DivergenceReport`]。
    pub fn bisect_against_checkpoints<F>(
        checkpoints: &[ReplayCheckpoint],
        mut actual_at_tick: F,
    ) -> Result<Option<DivergenceReport>, InspectorError>
    where
        F: FnMut(u64) -> LayeredWorldHash,
    {
        Self::try_bisect_against_checkpoints(checkpoints, |tick| Ok(actual_at_tick(tick)))
    }

    /// 针对严格升序的基准检查点序列执行可返回错误的 `O(log N)` 二分定位。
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

    /// 针对闭区间 `[start_tick, end_tick]` 使用预期/实际双确定性重放回调执行 `O(log N)` 二分定位。
    ///
    /// - 若 `end_tick` 处预期与实际哈希完全一致，返回 `Ok(None)`（仅需 `1` 次探针）。
    /// - 若存在失步，在至多 `1 + ceil(log2(end_tick - start_tick + 1))` 次探针内精确锁定首帧失步。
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

    /// 针对闭区间 `[start_tick, end_tick]` 使用可返回错误的双确定性重放回调执行 `O(log N)` 二分定位。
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
