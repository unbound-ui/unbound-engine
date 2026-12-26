use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{
    AllocBudgetReport, DEFAULT_FAIL_REGRESSION_PCT, DEFAULT_FLAMEGRAPH_LAST_N_FRAMES,
    DEFAULT_TOP_K_HOTSPOTS, DEFAULT_WARN_REGRESSION_PCT, DesyncSearchStrategy, InputState,
    MAX_SPAN_DEPTH, PerfBudgetBaseline, PerfPercentiles, TimeMachineError,
};

use crate::error::InspectorError;
use crate::flamegraph_export::{
    DEFAULT_TRACE_EXPORT_LAST_N_FRAMES, FlamegraphNodeSummary, SerializedFlameFrameTree,
    SerializedFoldedStackEntry, SerializedHotspotEntry, SerializedSpikeFrame,
};
use crate::graph_schema::{AnimParamValueDoc, GraphAssetKind, GraphDiagnostic};
use crate::protocol::{
    EntityFilterQuery, EntityQuery, FilteredWorldSnapshot, FrameBudgetSummary,
    SerializedLayeredWorldHash, StepExecutionReport, WorldSummary,
};
use crate::registry::EntitySnapshot;

pub const LIVE_CTL_JSONRPC_VERSION: &str = "2.0";
pub const LIVE_CTL_PROTOCOL_VERSION: u32 = 1;

pub const CTL_METHOD_PING: &str = "ping";
pub const CTL_METHOD_CAPABILITIES: &str = "capabilities";
pub const CTL_METHOD_WORLD_SUMMARY: &str = "world.summary";
pub const CTL_METHOD_WORLD_QUERY_ENTITIES: &str = "world.query_entities";
pub const CTL_METHOD_WORLD_INSPECT_ENTITY: &str = "world.inspect_entity";
pub const CTL_METHOD_WORLD_SET_FIELD: &str = "world.set_field";
pub const CTL_METHOD_WORLD_STEP_TICKS: &str = "world.step_ticks";
pub const CTL_METHOD_INPUT_INJECT: &str = "input.inject";
pub const CTL_METHOD_SNAPSHOT_HASH: &str = "snapshot.hash";
pub const CTL_METHOD_PERF_TELEMETRY: &str = "perf.telemetry";
pub const CTL_METHOD_PERF_FLAMEGRAPH: &str = "perf.flamegraph";
pub const CTL_METHOD_PERF_BUDGET_REPORT: &str = "perf.budget_report";
pub const CTL_METHOD_PERF_TRACE_EXPORT: &str = "perf.trace_export";
pub const CTL_METHOD_PERF_PROFILER_CONTROL: &str = "perf.profiler_control";
pub const CTL_METHOD_TIME_MACHINE_STATUS: &str = "time_machine.status";
pub const CTL_METHOD_TIME_MACHINE_SNAPSHOT: &str = "time_machine.snapshot";
pub const CTL_METHOD_TIME_MACHINE_SEEK: &str = "time_machine.seek";
pub const CTL_METHOD_TIME_MACHINE_STEP: &str = "time_machine.step";
pub const CTL_METHOD_TIME_MACHINE_BRANCH: &str = "time_machine.branch";
pub const CTL_METHOD_TIME_MACHINE_DIFF: &str = "time_machine.diff";
pub const CTL_METHOD_ANIM_GRAPH_INSPECT: &str = "anim_graph.inspect";
pub const CTL_METHOD_ANIM_GRAPH_SET_PARAM: &str = "anim_graph.set_param";
pub const CTL_METHOD_ANIM_GRAPH_VALIDATE: &str = "anim_graph.validate";
pub const CTL_METHOD_EVENT_BP_TRACE_TICK: &str = "event_bp.trace_tick";

pub const LIVE_CTL_SUPPORTED_METHODS: &[&str] = &[
    CTL_METHOD_PING,
    CTL_METHOD_CAPABILITIES,
    CTL_METHOD_WORLD_SUMMARY,
    CTL_METHOD_WORLD_QUERY_ENTITIES,
    CTL_METHOD_WORLD_INSPECT_ENTITY,
    CTL_METHOD_WORLD_SET_FIELD,
    CTL_METHOD_WORLD_STEP_TICKS,
    CTL_METHOD_INPUT_INJECT,
    CTL_METHOD_SNAPSHOT_HASH,
    CTL_METHOD_PERF_TELEMETRY,
    CTL_METHOD_PERF_FLAMEGRAPH,
    CTL_METHOD_PERF_BUDGET_REPORT,
    CTL_METHOD_PERF_TRACE_EXPORT,
    CTL_METHOD_PERF_PROFILER_CONTROL,
    CTL_METHOD_TIME_MACHINE_STATUS,
    CTL_METHOD_TIME_MACHINE_SNAPSHOT,
    CTL_METHOD_TIME_MACHINE_SEEK,
    CTL_METHOD_TIME_MACHINE_STEP,
    CTL_METHOD_TIME_MACHINE_BRANCH,
    CTL_METHOD_TIME_MACHINE_DIFF,
    CTL_METHOD_ANIM_GRAPH_INSPECT,
    CTL_METHOD_ANIM_GRAPH_SET_PARAM,
    CTL_METHOD_ANIM_GRAPH_VALIDATE,
    CTL_METHOD_EVENT_BP_TRACE_TICK,
];

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CtlRequestId {
    Number(u64),
    Text(String),
}

impl From<u64> for CtlRequestId {
    fn from(value: u64) -> Self {
        Self::Number(value)
    }
}

impl From<String> for CtlRequestId {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for CtlRequestId {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl fmt::Display for CtlRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(id) => write!(f, "{id}"),
            Self::Text(id) => f.write_str(id),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CtlErrorCode {
    ParseError,
    InvalidRequest,
    MethodNotFound,
    InvalidParams,
    InternalError,
    UnsupportedProtocolVersion,
    EntityNotFound,
    ComponentNotFound,
    FieldError,
    StepLimitExceeded,
    MutationDisabled,
    TransportClosed,
    FrameTooLarge,
    TimeMachineError,
}

impl CtlErrorCode {
    #[must_use]
    pub const fn numeric_code(self) -> i32 {
        match self {
            Self::ParseError => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::InternalError => -32603,
            Self::UnsupportedProtocolVersion => -32001,
            Self::EntityNotFound => -32002,
            Self::ComponentNotFound => -32003,
            Self::FieldError => -32004,
            Self::StepLimitExceeded => -32005,
            Self::MutationDisabled => -32006,
            Self::TransportClosed => -32007,
            Self::FrameTooLarge => -32008,
            Self::TimeMachineError => -32009,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CtlError {
    pub code: i32,
    pub kind: CtlErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl CtlError {
    #[must_use]
    pub fn new(kind: CtlErrorCode, message: impl Into<String>) -> Self {
        Self {
            code: kind.numeric_code(),
            kind,
            message: message.into(),
            data: None,
        }
    }

    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    #[must_use]
    pub fn from_inspector_error(err: InspectorError) -> Self {
        match err {
            InspectorError::EntityNotFound { entity_bits } => Self::new(
                CtlErrorCode::EntityNotFound,
                format!("entity {entity_bits} does not exist"),
            )
            .with_data(serde_json::json!({ "entity_bits": entity_bits })),
            InspectorError::UnregisteredComponent { component } => Self::new(
                CtlErrorCode::ComponentNotFound,
                format!("component `{component}` is not registered in inspector"),
            )
            .with_data(serde_json::json!({ "component": component })),
            InspectorError::MissingComponent {
                entity_bits,
                component,
            } => Self::new(
                CtlErrorCode::ComponentNotFound,
                format!("entity {entity_bits} does not have component `{component}`"),
            )
            .with_data(serde_json::json!({
                "entity_bits": entity_bits,
                "component": component,
            })),
            InspectorError::Inspect(inspect_err) => {
                Self::new(CtlErrorCode::FieldError, inspect_err.to_string())
            }
            InspectorError::Serialization { format, message } => Self::new(
                CtlErrorCode::InvalidParams,
                format!("{format} serialization error: {message}"),
            ),
            other => Self::new(CtlErrorCode::InternalError, other.to_string()),
        }
    }

    #[must_use]
    pub fn from_time_machine_error(err: TimeMachineError) -> Self {
        let detail = err.to_string();
        let data = match &err {
            TimeMachineError::NonMonotonicTick {
                latest_tick,
                attempted_tick,
            } => Some(serde_json::json!({
                "kind": "non_monotonic_tick",
                "latest_tick": latest_tick,
                "attempted_tick": attempted_tick,
            })),
            TimeMachineError::TargetTickOutOfRange {
                target_tick,
                latest_tick,
            } => Some(serde_json::json!({
                "kind": "target_tick_out_of_range",
                "target_tick": target_tick,
                "latest_tick": latest_tick,
            })),
            TimeMachineError::NoPrecedingKeyframe {
                target_tick,
                earliest_keyframe_tick,
            } => Some(serde_json::json!({
                "kind": "no_preceding_keyframe",
                "target_tick": target_tick,
                "earliest_keyframe_tick": earliest_keyframe_tick,
            })),
            TimeMachineError::SnapshotExceedsBudget {
                tick,
                snapshot_bytes,
                max_memory_bytes,
            } => Some(serde_json::json!({
                "kind": "snapshot_exceeds_budget",
                "tick": tick,
                "snapshot_bytes": snapshot_bytes,
                "max_memory_bytes": max_memory_bytes,
            })),
            TimeMachineError::ReplayDivergence { tick, .. } => Some(serde_json::json!({
                "kind": "replay_divergence",
                "tick": tick,
            })),
            TimeMachineError::RestoreHashMismatch { tick, .. } => Some(serde_json::json!({
                "kind": "restore_hash_mismatch",
                "tick": tick,
            })),
            _ => None,
        };
        let mut ctl_err = Self::new(CtlErrorCode::TimeMachineError, detail);
        if let Some(payload) = data {
            ctl_err = ctl_err.with_data(payload);
        }
        ctl_err
    }
}

impl fmt::Display for CtlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?} ({})] {}", self.kind, self.code, self.message)
    }
}

impl std::error::Error for CtlError {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CtlRequest {
    pub jsonrpc: String,
    pub protocol_version: u32,
    pub id: CtlRequestId,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

impl CtlRequest {
    #[must_use]
    pub fn new(id: impl Into<CtlRequestId>, method: impl Into<String>, params: Value) -> Self {
        Self {
            jsonrpc: LIVE_CTL_JSONRPC_VERSION.to_owned(),
            protocol_version: LIVE_CTL_PROTOCOL_VERSION,
            id: id.into(),
            method: method.into(),
            params,
        }
    }

    pub fn from_command(
        id: impl Into<CtlRequestId>,
        command: &CtlCommand,
    ) -> Result<Self, CtlError> {
        let method = command.method_name();
        let params = command.to_params_value()?;
        Ok(Self::new(id, method, params))
    }

    pub fn validate_envelope(&self) -> Result<(), CtlError> {
        if self.jsonrpc != LIVE_CTL_JSONRPC_VERSION {
            return Err(CtlError::new(
                CtlErrorCode::InvalidRequest,
                format!(
                    "invalid jsonrpc version `{}`; expected `{LIVE_CTL_JSONRPC_VERSION}`",
                    self.jsonrpc
                ),
            ));
        }
        if self.protocol_version != LIVE_CTL_PROTOCOL_VERSION {
            return Err(CtlError::new(
                CtlErrorCode::UnsupportedProtocolVersion,
                format!(
                    "unsupported live_ctl protocol_version {}; expected {LIVE_CTL_PROTOCOL_VERSION}",
                    self.protocol_version
                ),
            )
            .with_data(serde_json::json!({
                "expected": LIVE_CTL_PROTOCOL_VERSION,
                "actual": self.protocol_version,
            })));
        }
        if self.method.trim().is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidRequest,
                "request method must not be empty",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CtlResponse {
    pub jsonrpc: String,
    pub protocol_version: u32,
    pub id: CtlRequestId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CtlError>,
}

impl CtlResponse {
    #[must_use]
    pub fn ok(id: CtlRequestId, result: Value) -> Self {
        Self {
            jsonrpc: LIVE_CTL_JSONRPC_VERSION.to_owned(),
            protocol_version: LIVE_CTL_PROTOCOL_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: CtlRequestId, error: CtlError) -> Self {
        Self {
            jsonrpc: LIVE_CTL_JSONRPC_VERSION.to_owned(),
            protocol_version: LIVE_CTL_PROTOCOL_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }

    #[must_use]
    pub const fn is_ok(&self) -> bool {
        self.error.is_none() && self.result.is_some()
    }

    #[must_use]
    pub const fn is_err(&self) -> bool {
        self.error.is_some()
    }

    pub fn decode_result<T: for<'de> Deserialize<'de>>(&self) -> Result<T, CtlError> {
        if let Some(err) = &self.error {
            return Err(err.clone());
        }
        let value = self.result.as_ref().ok_or_else(|| {
            CtlError::new(
                CtlErrorCode::InternalError,
                "response contains neither result nor error",
            )
        })?;
        serde_json::from_value(value.clone()).map_err(|err| {
            CtlError::new(
                CtlErrorCode::ParseError,
                format!("failed to decode response result: {err}"),
            )
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldSummaryParams {
    #[serde(default)]
    pub query: EntityQuery,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectEntityParams {
    pub entity_bits: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetFieldParams {
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub value: SerializedFieldValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepTicksParams {
    pub ticks: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InputInjectParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_axis: Option<[f32; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aim_dir: Option<[f32; 2]>,
    #[serde(default)]
    pub clear_aim_dir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause_pressed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_pressed: Option<bool>,
    #[serde(default)]
    pub reset: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSnapshotParams {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineStepParams {
    pub ticks: u32,
    #[serde(default)]
    pub capture_keyframe: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSeekParams {
    pub target_tick: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineBranchParams {
    pub fork_tick: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_branch_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_branch_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeMachineDiffStrategy {
    #[default]
    Binary,
    Linear,
}

impl From<TimeMachineDiffStrategy> for DesyncSearchStrategy {
    fn from(value: TimeMachineDiffStrategy) -> Self {
        match value {
            TimeMachineDiffStrategy::Binary => Self::Binary,
            TimeMachineDiffStrategy::Linear => Self::Linear,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineDiffParams {
    pub expected_branch_id: u64,
    pub actual_branch_id: u64,
    #[serde(default)]
    pub strategy: TimeMachineDiffStrategy,
}

const fn default_flamegraph_last_n_frames() -> Option<usize> {
    Some(DEFAULT_FLAMEGRAPH_LAST_N_FRAMES)
}

const fn default_flamegraph_max_depth() -> usize {
    MAX_SPAN_DEPTH
}

const fn default_flamegraph_top_k() -> usize {
    DEFAULT_TOP_K_HOTSPOTS
}

const fn default_true() -> bool {
    true
}

const fn default_budget_last_n_frames() -> usize {
    DEFAULT_TRACE_EXPORT_LAST_N_FRAMES
}

const fn default_trace_export_last_n_frames() -> Option<usize> {
    Some(DEFAULT_TRACE_EXPORT_LAST_N_FRAMES)
}

const fn default_warn_regression_pct() -> u32 {
    DEFAULT_WARN_REGRESSION_PCT
}

const fn default_fail_regression_pct() -> u32 {
    DEFAULT_FAIL_REGRESSION_PCT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfFlamegraphParams {
    #[serde(default = "default_flamegraph_last_n_frames")]
    pub last_n_frames: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_range: Option<[u64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_filter: Option<Vec<String>>,
    #[serde(default)]
    pub min_duration_us: u64,
    #[serde(default = "default_flamegraph_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_flamegraph_top_k")]
    pub top_k_hotspots: usize,
    #[serde(default = "default_true")]
    pub include_folded_stacks: bool,
    #[serde(default)]
    pub include_frame_trees: bool,
    #[serde(default)]
    pub include_node_tree: bool,
}

impl Default for PerfFlamegraphParams {
    fn default() -> Self {
        Self {
            last_n_frames: default_flamegraph_last_n_frames(),
            frame_range: None,
            stage_filter: None,
            min_duration_us: 0,
            max_depth: default_flamegraph_max_depth(),
            top_k_hotspots: default_flamegraph_top_k(),
            include_folded_stacks: true,
            include_frame_trees: false,
            include_node_tree: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedPerfBudgetBaseline {
    pub metric_name: String,
    pub baseline_p95_us: u64,
    pub hard_max_p95_us: u64,
    #[serde(default = "default_warn_regression_pct")]
    pub warn_regression_pct: u32,
    #[serde(default = "default_fail_regression_pct")]
    pub fail_regression_pct: u32,
}

impl SerializedPerfBudgetBaseline {
    #[must_use]
    pub fn to_core(&self) -> PerfBudgetBaseline {
        PerfBudgetBaseline {
            metric_name: self.metric_name.clone(),
            baseline_p95_us: self.baseline_p95_us,
            hard_max_p95_us: self.hard_max_p95_us,
            warn_regression_pct: self.warn_regression_pct,
            fail_regression_pct: self.fail_regression_pct,
        }
    }
}

impl From<&PerfBudgetBaseline> for SerializedPerfBudgetBaseline {
    fn from(value: &PerfBudgetBaseline) -> Self {
        Self {
            metric_name: value.metric_name.clone(),
            baseline_p95_us: value.baseline_p95_us,
            hard_max_p95_us: value.hard_max_p95_us,
            warn_regression_pct: value.warn_regression_pct,
            fail_regression_pct: value.fail_regression_pct,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfBudgetReportParams {
    #[serde(default = "default_budget_last_n_frames")]
    pub last_n_frames: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baselines: Option<Vec<SerializedPerfBudgetBaseline>>,
}

impl Default for PerfBudgetReportParams {
    fn default() -> Self {
        Self {
            last_n_frames: default_budget_last_n_frames(),
            baselines: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceExportFormat {
    #[default]
    #[serde(rename = "chrome_trace_json")]
    ChromeTraceJson,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceExportMode {
    #[default]
    Inline,
    File,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfTraceExportParams {
    #[serde(default)]
    pub format: TraceExportFormat,
    #[serde(default = "default_trace_export_last_n_frames")]
    pub last_n_frames: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_range: Option<[u64; 2]>,
    #[serde(default)]
    pub mode: TraceExportMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

impl Default for PerfTraceExportParams {
    fn default() -> Self {
        Self {
            format: TraceExportFormat::ChromeTraceJson,
            last_n_frames: default_trace_export_last_n_frames(),
            frame_range: None,
            mode: TraceExportMode::Inline,
            output_path: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfilerControlAction {
    #[default]
    Status,
    Enable,
    Disable,
    Clear,
    SetFilter,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfProfilerControlParams {
    #[serde(default)]
    pub action: ProfilerControlAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_filter: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_duration_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub clear_filter: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CtlCommand {
    Ping,
    Capabilities,
    WorldSummary(WorldSummaryParams),
    WorldQueryEntities(EntityFilterQuery),
    WorldInspectEntity(InspectEntityParams),
    WorldSetField(SetFieldParams),
    WorldStepTicks(StepTicksParams),
    InputInject(InputInjectParams),
    SnapshotHash,
    PerfTelemetry,
    PerfFlamegraph(PerfFlamegraphParams),
    PerfBudgetReport(PerfBudgetReportParams),
    PerfTraceExport(PerfTraceExportParams),
    PerfProfilerControl(PerfProfilerControlParams),
    TimeMachineStatus,
    TimeMachineSnapshot(TimeMachineSnapshotParams),
    TimeMachineSeek(TimeMachineSeekParams),
    TimeMachineStep(TimeMachineStepParams),
    TimeMachineBranch(TimeMachineBranchParams),
    TimeMachineDiff(TimeMachineDiffParams),
    AnimGraphInspect(AnimGraphInspectParams),
    AnimGraphSetParam(AnimGraphSetParamParams),
    AnimGraphValidate(AnimGraphValidateParams),
    EventBpTraceTick(EventBpTraceTickParams),
}

impl CtlCommand {
    #[must_use]
    pub const fn method_name(&self) -> &'static str {
        match self {
            Self::Ping => CTL_METHOD_PING,
            Self::Capabilities => CTL_METHOD_CAPABILITIES,
            Self::WorldSummary(_) => CTL_METHOD_WORLD_SUMMARY,
            Self::WorldQueryEntities(_) => CTL_METHOD_WORLD_QUERY_ENTITIES,
            Self::WorldInspectEntity(_) => CTL_METHOD_WORLD_INSPECT_ENTITY,
            Self::WorldSetField(_) => CTL_METHOD_WORLD_SET_FIELD,
            Self::WorldStepTicks(_) => CTL_METHOD_WORLD_STEP_TICKS,
            Self::InputInject(_) => CTL_METHOD_INPUT_INJECT,
            Self::SnapshotHash => CTL_METHOD_SNAPSHOT_HASH,
            Self::PerfTelemetry => CTL_METHOD_PERF_TELEMETRY,
            Self::PerfFlamegraph(_) => CTL_METHOD_PERF_FLAMEGRAPH,
            Self::PerfBudgetReport(_) => CTL_METHOD_PERF_BUDGET_REPORT,
            Self::PerfTraceExport(_) => CTL_METHOD_PERF_TRACE_EXPORT,
            Self::PerfProfilerControl(_) => CTL_METHOD_PERF_PROFILER_CONTROL,
            Self::TimeMachineStatus => CTL_METHOD_TIME_MACHINE_STATUS,
            Self::TimeMachineSnapshot(_) => CTL_METHOD_TIME_MACHINE_SNAPSHOT,
            Self::TimeMachineSeek(_) => CTL_METHOD_TIME_MACHINE_SEEK,
            Self::TimeMachineStep(_) => CTL_METHOD_TIME_MACHINE_STEP,
            Self::TimeMachineBranch(_) => CTL_METHOD_TIME_MACHINE_BRANCH,
            Self::TimeMachineDiff(_) => CTL_METHOD_TIME_MACHINE_DIFF,
            Self::AnimGraphInspect(_) => CTL_METHOD_ANIM_GRAPH_INSPECT,
            Self::AnimGraphSetParam(_) => CTL_METHOD_ANIM_GRAPH_SET_PARAM,
            Self::AnimGraphValidate(_) => CTL_METHOD_ANIM_GRAPH_VALIDATE,
            Self::EventBpTraceTick(_) => CTL_METHOD_EVENT_BP_TRACE_TICK,
        }
    }

    pub fn to_params_value(&self) -> Result<Value, CtlError> {
        let result = match self {
            Self::Ping
            | Self::Capabilities
            | Self::SnapshotHash
            | Self::PerfTelemetry
            | Self::TimeMachineStatus => Ok(Value::Null),
            Self::WorldSummary(params) => serde_json::to_value(params),
            Self::WorldQueryEntities(params) => serde_json::to_value(params),
            Self::WorldInspectEntity(params) => serde_json::to_value(params),
            Self::WorldSetField(params) => serde_json::to_value(params),
            Self::WorldStepTicks(params) => serde_json::to_value(params),
            Self::InputInject(params) => serde_json::to_value(params),
            Self::PerfFlamegraph(params) => serde_json::to_value(params),
            Self::PerfBudgetReport(params) => serde_json::to_value(params),
            Self::PerfTraceExport(params) => serde_json::to_value(params),
            Self::PerfProfilerControl(params) => serde_json::to_value(params),
            Self::TimeMachineSnapshot(params) => serde_json::to_value(params),
            Self::TimeMachineSeek(params) => serde_json::to_value(params),
            Self::TimeMachineStep(params) => serde_json::to_value(params),
            Self::TimeMachineBranch(params) => serde_json::to_value(params),
            Self::TimeMachineDiff(params) => serde_json::to_value(params),
            Self::AnimGraphInspect(params) => serde_json::to_value(params),
            Self::AnimGraphSetParam(params) => serde_json::to_value(params),
            Self::AnimGraphValidate(params) => serde_json::to_value(params),
            Self::EventBpTraceTick(params) => serde_json::to_value(params),
        };
        result.map_err(|err| {
            CtlError::new(
                CtlErrorCode::InvalidParams,
                format!(
                    "failed to serialize params for `{}`: {err}",
                    self.method_name()
                ),
            )
        })
    }

    pub fn from_request(request: &CtlRequest) -> Result<Self, CtlError> {
        request.validate_envelope()?;
        match request.method.as_str() {
            CTL_METHOD_PING => {
                ensure_empty_params(CTL_METHOD_PING, &request.params)?;
                Ok(Self::Ping)
            }
            CTL_METHOD_CAPABILITIES => {
                ensure_empty_params(CTL_METHOD_CAPABILITIES, &request.params)?;
                Ok(Self::Capabilities)
            }
            CTL_METHOD_WORLD_SUMMARY => {
                if request.params.is_null() {
                    Ok(Self::WorldSummary(WorldSummaryParams::default()))
                } else {
                    let params: WorldSummaryParams =
                        decode_params(CTL_METHOD_WORLD_SUMMARY, &request.params)?;
                    Ok(Self::WorldSummary(params))
                }
            }
            CTL_METHOD_WORLD_QUERY_ENTITIES => {
                if request.params.is_null() {
                    Ok(Self::WorldQueryEntities(EntityFilterQuery::default()))
                } else {
                    let params: EntityFilterQuery =
                        decode_params(CTL_METHOD_WORLD_QUERY_ENTITIES, &request.params)?;
                    Ok(Self::WorldQueryEntities(params))
                }
            }
            CTL_METHOD_WORLD_INSPECT_ENTITY => {
                let params: InspectEntityParams =
                    decode_params(CTL_METHOD_WORLD_INSPECT_ENTITY, &request.params)?;
                Ok(Self::WorldInspectEntity(params))
            }
            CTL_METHOD_WORLD_SET_FIELD => {
                let params: SetFieldParams =
                    decode_params(CTL_METHOD_WORLD_SET_FIELD, &request.params)?;
                Ok(Self::WorldSetField(params))
            }
            CTL_METHOD_WORLD_STEP_TICKS => {
                let params: StepTicksParams =
                    decode_params(CTL_METHOD_WORLD_STEP_TICKS, &request.params)?;
                Ok(Self::WorldStepTicks(params))
            }
            CTL_METHOD_INPUT_INJECT => {
                let params: InputInjectParams =
                    decode_params(CTL_METHOD_INPUT_INJECT, &request.params)?;
                Ok(Self::InputInject(params))
            }
            CTL_METHOD_SNAPSHOT_HASH => {
                ensure_empty_params(CTL_METHOD_SNAPSHOT_HASH, &request.params)?;
                Ok(Self::SnapshotHash)
            }
            CTL_METHOD_PERF_TELEMETRY => {
                ensure_empty_params(CTL_METHOD_PERF_TELEMETRY, &request.params)?;
                Ok(Self::PerfTelemetry)
            }
            CTL_METHOD_PERF_FLAMEGRAPH => {
                if request.params.is_null() {
                    Ok(Self::PerfFlamegraph(PerfFlamegraphParams::default()))
                } else {
                    let params: PerfFlamegraphParams =
                        decode_params(CTL_METHOD_PERF_FLAMEGRAPH, &request.params)?;
                    Ok(Self::PerfFlamegraph(params))
                }
            }
            CTL_METHOD_PERF_BUDGET_REPORT => {
                if request.params.is_null() {
                    Ok(Self::PerfBudgetReport(PerfBudgetReportParams::default()))
                } else {
                    let params: PerfBudgetReportParams =
                        decode_params(CTL_METHOD_PERF_BUDGET_REPORT, &request.params)?;
                    Ok(Self::PerfBudgetReport(params))
                }
            }
            CTL_METHOD_PERF_TRACE_EXPORT => {
                if request.params.is_null() {
                    Ok(Self::PerfTraceExport(PerfTraceExportParams::default()))
                } else {
                    let params: PerfTraceExportParams =
                        decode_params(CTL_METHOD_PERF_TRACE_EXPORT, &request.params)?;
                    Ok(Self::PerfTraceExport(params))
                }
            }
            CTL_METHOD_PERF_PROFILER_CONTROL => {
                if request.params.is_null() {
                    Ok(Self::PerfProfilerControl(
                        PerfProfilerControlParams::default(),
                    ))
                } else {
                    let params: PerfProfilerControlParams =
                        decode_params(CTL_METHOD_PERF_PROFILER_CONTROL, &request.params)?;
                    Ok(Self::PerfProfilerControl(params))
                }
            }
            CTL_METHOD_TIME_MACHINE_STATUS => {
                ensure_empty_params(CTL_METHOD_TIME_MACHINE_STATUS, &request.params)?;
                Ok(Self::TimeMachineStatus)
            }
            CTL_METHOD_TIME_MACHINE_SNAPSHOT => {
                if request.params.is_null() {
                    Ok(Self::TimeMachineSnapshot(
                        TimeMachineSnapshotParams::default(),
                    ))
                } else {
                    let params: TimeMachineSnapshotParams =
                        decode_params(CTL_METHOD_TIME_MACHINE_SNAPSHOT, &request.params)?;
                    Ok(Self::TimeMachineSnapshot(params))
                }
            }
            CTL_METHOD_TIME_MACHINE_SEEK => {
                let params: TimeMachineSeekParams =
                    decode_params(CTL_METHOD_TIME_MACHINE_SEEK, &request.params)?;
                Ok(Self::TimeMachineSeek(params))
            }
            CTL_METHOD_TIME_MACHINE_STEP => {
                let params: TimeMachineStepParams =
                    decode_params(CTL_METHOD_TIME_MACHINE_STEP, &request.params)?;
                Ok(Self::TimeMachineStep(params))
            }
            CTL_METHOD_TIME_MACHINE_BRANCH => {
                let params: TimeMachineBranchParams =
                    decode_params(CTL_METHOD_TIME_MACHINE_BRANCH, &request.params)?;
                Ok(Self::TimeMachineBranch(params))
            }
            CTL_METHOD_TIME_MACHINE_DIFF => {
                let params: TimeMachineDiffParams =
                    decode_params(CTL_METHOD_TIME_MACHINE_DIFF, &request.params)?;
                Ok(Self::TimeMachineDiff(params))
            }
            CTL_METHOD_ANIM_GRAPH_INSPECT => {
                let params: AnimGraphInspectParams =
                    decode_params(CTL_METHOD_ANIM_GRAPH_INSPECT, &request.params)?;
                Ok(Self::AnimGraphInspect(params))
            }
            CTL_METHOD_ANIM_GRAPH_SET_PARAM => {
                let params: AnimGraphSetParamParams =
                    decode_params(CTL_METHOD_ANIM_GRAPH_SET_PARAM, &request.params)?;
                Ok(Self::AnimGraphSetParam(params))
            }
            CTL_METHOD_ANIM_GRAPH_VALIDATE => {
                let params: AnimGraphValidateParams =
                    decode_params(CTL_METHOD_ANIM_GRAPH_VALIDATE, &request.params)?;
                Ok(Self::AnimGraphValidate(params))
            }
            CTL_METHOD_EVENT_BP_TRACE_TICK => {
                let params: EventBpTraceTickParams =
                    decode_params(CTL_METHOD_EVENT_BP_TRACE_TICK, &request.params)?;
                Ok(Self::EventBpTraceTick(params))
            }
            unknown => Err(CtlError::new(
                CtlErrorCode::MethodNotFound,
                format!("unknown live_ctl method `{unknown}`"),
            )
            .with_data(serde_json::json!({ "method": unknown }))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PingReply {
    pub pong: bool,
    pub protocol_version: u32,
    pub tick: u64,
    pub frame_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesReply {
    pub protocol_version: u32,
    pub jsonrpc_version: String,
    pub methods: Vec<String>,
    pub registered_components: Vec<String>,
    pub allow_world_mutations: bool,
    pub max_step_ticks: u32,
    pub headless_in_memory: bool,
    pub ndjson_framing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldUpdatedReply {
    pub entity_bits: u64,
    pub component: String,
    pub field: String,
    pub previous: SerializedFieldValue,
    pub current: SerializedFieldValue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InputInjectReply {
    pub tick: u64,
    pub move_axis: [f32; 2],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aim_dir: Option<[f32; 2]>,
    pub pause_pressed: bool,
    pub confirm_pressed: bool,
    pub input_hash: String,
}

impl InputInjectReply {
    #[must_use]
    pub fn from_state(tick: u64, state: &InputState, input_hash: String) -> Self {
        Self {
            tick,
            move_axis: [state.move_axis.x, state.move_axis.y],
            aim_dir: state.aim_dir.map(|v| [v.x, v.y]),
            pause_pressed: state.pause_pressed,
            confirm_pressed: state.confirm_pressed,
            input_hash,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotHashReply {
    pub tick: u64,
    pub frame_count: u64,
    pub entity_count: usize,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SerializedPerfPercentiles {
    pub sample_count: usize,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
}

impl From<PerfPercentiles> for SerializedPerfPercentiles {
    fn from(value: PerfPercentiles) -> Self {
        Self {
            sample_count: value.sample_count,
            p50_us: value.p50_us,
            p95_us: value.p95_us,
            p99_us: value.p99_us,
            max_us: value.max_us,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfTelemetryReply {
    pub tick: u64,
    pub frame_count: u64,
    pub entity_count: usize,
    pub frame_budget: FrameBudgetSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sim_percentiles: Option<SerializedPerfPercentiles>,
    pub commands_dispatched: u64,
    pub commands_failed: u64,
    pub last_step_fixed_ticks: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiler_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_spans: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfFlamegraphReply {
    pub protocol_schema_version: u32,
    pub tick: u64,
    pub frame_count: u64,
    pub captured_frames: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_index_range: Option<[u64; 2]>,
    pub dropped_spans: u64,
    pub truncated: bool,
    pub frame_budget: FrameBudgetSummary,
    pub stage_totals_us: BTreeMap<String, SerializedPerfPercentiles>,
    pub hotspots: Vec<SerializedHotspotEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folded_stacks: Vec<SerializedFoldedStackEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spike_frames: Vec<SerializedSpikeFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub node_tree: Vec<FlamegraphNodeSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<SerializedFlameFrameTree>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfBudgetVerdictKind {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfBudgetMetricEntry {
    pub metric_name: String,
    pub measured: SerializedPerfPercentiles,
    pub baseline_p95_us: u64,
    pub hard_max_p95_us: u64,
    pub warn_regression_pct: u32,
    pub fail_regression_pct: u32,
    pub verdict: PerfBudgetVerdictKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedAllocBudgetReport {
    pub label: String,
    pub alloc_count: u64,
    pub alloc_bytes: u64,
    pub max_allowed_allocs: u64,
    pub within_budget: bool,
}

impl From<&AllocBudgetReport> for SerializedAllocBudgetReport {
    fn from(value: &AllocBudgetReport) -> Self {
        Self {
            label: value.label.clone(),
            alloc_count: value.alloc_count,
            alloc_bytes: value.alloc_bytes,
            max_allowed_allocs: value.max_allowed_allocs,
            within_budget: value.is_within_budget(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfBudgetReportReply {
    pub protocol_schema_version: u32,
    pub tick: u64,
    pub frame_count: u64,
    pub captured_frames: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_index_range: Option<[u64; 2]>,
    pub overall_verdict: PerfBudgetVerdictKind,
    pub metrics: Vec<PerfBudgetMetricEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alloc_budget: Option<SerializedAllocBudgetReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfTraceExportReply {
    pub protocol_schema_version: u32,
    pub format: TraceExportFormat,
    pub mode: TraceExportMode,
    pub captured_frames: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_index_range: Option<[u64; 2]>,
    pub event_count: usize,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfProfilerControlReply {
    pub enabled: bool,
    pub ring_attached: bool,
    pub captured_frames: usize,
    pub live_spans: usize,
    pub evicted_frames: u64,
    pub dropped_spans: u64,
    pub max_depth_truncated: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_filter: Option<Vec<String>>,
    pub min_duration_us: u64,
    pub max_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineStatusReply {
    pub active_branch_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_branch_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from_tick: Option<u64>,
    pub branch_ids: Vec<u64>,
    pub current_tick: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_keyframe_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_keyframe_tick: Option<u64>,
    pub keyframe_count: usize,
    pub recorded_tick_count: usize,
    pub memory_bytes: usize,
    pub max_memory_bytes: usize,
    pub max_keyframes: usize,
    pub keyframe_interval: u64,
    pub evicted_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSnapshotReply {
    pub branch_id: u64,
    pub tick: u64,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
    pub snapshot_bytes: usize,
    pub evicted_ticks: Vec<u64>,
    pub reclaimed_bytes: usize,
    pub remaining_keyframes: usize,
    pub remaining_memory_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineStepReply {
    pub branch_id: u64,
    pub start_tick: u64,
    pub end_tick: u64,
    pub stepped_ticks: u32,
    pub keyframes_captured: Vec<u64>,
    pub evicted_ticks: Vec<u64>,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineSeekReply {
    pub branch_id: u64,
    pub target_tick: u64,
    pub restored_from_keyframe_tick: u64,
    pub replayed_ticks: u64,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineBranchReply {
    pub branch_id: u64,
    pub parent_branch_id: u64,
    pub forked_from_tick: u64,
    pub restored_from_keyframe_tick: u64,
    pub replayed_ticks: u64,
    pub world_hash: String,
    pub layered_hash: SerializedLayeredWorldHash,
    pub keyframe_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeMachineDiffReply {
    pub expected_branch_id: u64,
    pub actual_branch_id: u64,
    pub status: String,
    pub strategy: TimeMachineDiffStrategy,
    pub compared_ticks: usize,
    pub probes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_tick_range: Option<[u64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_matching_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_divergent_tick: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_divergent_layer: Option<String>,
    pub divergent_layers: Vec<String>,
    pub divergent_mask: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<SerializedLayeredWorldHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_hash: Option<SerializedLayeredWorldHash>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CtlCommandResult {
    Ping(PingReply),
    Capabilities(CapabilitiesReply),
    WorldSummary(WorldSummary),
    WorldQueryEntities(FilteredWorldSnapshot),
    WorldInspectEntity(EntitySnapshot),
    WorldSetField(FieldUpdatedReply),
    WorldStepTicks(StepExecutionReport),
    InputInject(InputInjectReply),
    SnapshotHash(SnapshotHashReply),
    PerfTelemetry(PerfTelemetryReply),
    PerfFlamegraph(PerfFlamegraphReply),
    PerfBudgetReport(PerfBudgetReportReply),
    PerfTraceExport(PerfTraceExportReply),
    PerfProfilerControl(PerfProfilerControlReply),
    TimeMachineStatus(TimeMachineStatusReply),
    TimeMachineSnapshot(TimeMachineSnapshotReply),
    TimeMachineSeek(TimeMachineSeekReply),
    TimeMachineStep(TimeMachineStepReply),
    TimeMachineBranch(TimeMachineBranchReply),
    TimeMachineDiff(TimeMachineDiffReply),
    AnimGraphInspect(AnimGraphInspectReply),
    AnimGraphSetParam(AnimGraphSetParamReply),
    AnimGraphValidate(AnimGraphValidateReply),
    EventBpTraceTick(EventBpTraceTickReply),
}

pub const ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveAnimMachineState {
    pub machine_id: String,
    pub active_state_id: String,
    pub state_time_sec: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crossfade_target: Option<String>,
    pub crossfade_weight: f32,
    pub transition_count: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveAnimGraphState {
    pub entity_bits: u64,
    pub graph_id: String,
    pub structure_hash: String,
    pub params: BTreeMap<String, AnimParamValueDoc>,
    pub machines: Vec<LiveAnimMachineState>,
    pub active_notifies: Vec<String>,
    pub recent_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnimGraphInspectParams {
    pub entity_bits: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimGraphInspectReply {
    pub entity_bits: u64,
    pub graph_id: String,
    pub structure_hash: String,
    pub params: BTreeMap<String, AnimParamValueDoc>,
    pub machines: Vec<LiveAnimMachineState>,
    pub active_notifies: Vec<String>,
    pub recent_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimGraphSetParamParams {
    pub entity_bits: u64,
    pub param_name: String,
    pub value: AnimParamValueDoc,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnimGraphSetParamReply {
    pub entity_bits: u64,
    pub param_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_value: Option<AnimParamValueDoc>,
    pub current_value: AnimParamValueDoc,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnimGraphValidateParams {
    pub ron_source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_kind: Option<GraphAssetKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnimGraphValidateReply {
    pub asset_kind: GraphAssetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure_hash: Option<String>,
    pub valid: bool,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<GraphDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveEventBpTraceEntry {
    pub sim_tick: u64,
    pub entity_bits: u64,
    pub rule_id: String,
    pub trigger_summary: String,
    pub guard_passed: bool,
    pub emitted_commands: Vec<String>,
    pub cascade_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBpTraceTickParams {
    pub sim_tick: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_bits: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBpTraceTickReply {
    pub sim_tick: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_bits: Option<u64>,
    pub entry_count: usize,
    pub total_commands: usize,
    pub cascade_truncated: bool,
    pub entries: Vec<LiveEventBpTraceEntry>,
}

impl CtlCommandResult {
    pub fn to_json_value(&self) -> Result<Value, CtlError> {
        let encoded = match self {
            Self::Ping(v) => serde_json::to_value(v),
            Self::Capabilities(v) => serde_json::to_value(v),
            Self::WorldSummary(v) => serde_json::to_value(v),
            Self::WorldQueryEntities(v) => serde_json::to_value(v),
            Self::WorldInspectEntity(v) => serde_json::to_value(v),
            Self::WorldSetField(v) => serde_json::to_value(v),
            Self::WorldStepTicks(v) => serde_json::to_value(v),
            Self::InputInject(v) => serde_json::to_value(v),
            Self::SnapshotHash(v) => serde_json::to_value(v),
            Self::PerfTelemetry(v) => serde_json::to_value(v),
            Self::PerfFlamegraph(v) => serde_json::to_value(v),
            Self::PerfBudgetReport(v) => serde_json::to_value(v),
            Self::PerfTraceExport(v) => serde_json::to_value(v),
            Self::PerfProfilerControl(v) => serde_json::to_value(v),
            Self::TimeMachineStatus(v) => serde_json::to_value(v),
            Self::TimeMachineSnapshot(v) => serde_json::to_value(v),
            Self::TimeMachineSeek(v) => serde_json::to_value(v),
            Self::TimeMachineStep(v) => serde_json::to_value(v),
            Self::TimeMachineBranch(v) => serde_json::to_value(v),
            Self::TimeMachineDiff(v) => serde_json::to_value(v),
            Self::AnimGraphInspect(v) => serde_json::to_value(v),
            Self::AnimGraphSetParam(v) => serde_json::to_value(v),
            Self::AnimGraphValidate(v) => serde_json::to_value(v),
            Self::EventBpTraceTick(v) => serde_json::to_value(v),
        };
        encoded.map_err(|err| {
            CtlError::new(
                CtlErrorCode::InternalError,
                format!("failed to serialize live_ctl command result: {err}"),
            )
        })
    }
}

fn ensure_empty_params(method: &str, params: &Value) -> Result<(), CtlError> {
    match params {
        Value::Null => Ok(()),
        Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(CtlError::new(
            CtlErrorCode::InvalidParams,
            format!("method `{method}` expects empty or null params"),
        )),
    }
}

fn decode_params<T: for<'de> Deserialize<'de>>(
    method: &str,
    params: &Value,
) -> Result<T, CtlError> {
    serde_json::from_value(params.clone()).map_err(|err| {
        CtlError::new(
            CtlErrorCode::InvalidParams,
            format!("invalid params for `{method}`: {err}"),
        )
    })
}
