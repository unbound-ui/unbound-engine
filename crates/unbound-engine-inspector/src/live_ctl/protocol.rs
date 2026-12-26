use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use unbound_engine_assets::SerializedFieldValue;
use unbound_engine_core::{InputState, PerfPercentiles};

use crate::error::InspectorError;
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
        }
    }

    pub fn to_params_value(&self) -> Result<Value, CtlError> {
        let result = match self {
            Self::Ping | Self::Capabilities | Self::SnapshotHash | Self::PerfTelemetry => {
                Ok(Value::Null)
            }
            Self::WorldSummary(params) => serde_json::to_value(params),
            Self::WorldQueryEntities(params) => serde_json::to_value(params),
            Self::WorldInspectEntity(params) => serde_json::to_value(params),
            Self::WorldSetField(params) => serde_json::to_value(params),
            Self::WorldStepTicks(params) => serde_json::to_value(params),
            Self::InputInject(params) => serde_json::to_value(params),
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
