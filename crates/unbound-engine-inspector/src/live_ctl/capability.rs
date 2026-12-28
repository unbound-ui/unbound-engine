use serde_json::{Value, json};
use unbound_app_control_plane::capability::{
    CapabilityError, CapabilityExposure, CapabilityProvider, CapabilityRisk, CapabilitySpec,
    ExecutionMode,
};

use crate::live_ctl::protocol::{
    CTL_METHOD_ANIM_GRAPH_INSPECT, CTL_METHOD_ANIM_GRAPH_SET_PARAM, CTL_METHOD_ANIM_GRAPH_VALIDATE,
    CTL_METHOD_CAPABILITIES, CTL_METHOD_EVENT_BP_TRACE_TICK, CTL_METHOD_INPUT_INJECT,
    CTL_METHOD_PERF_BUDGET_REPORT, CTL_METHOD_PERF_FLAMEGRAPH, CTL_METHOD_PERF_PROFILER_CONTROL,
    CTL_METHOD_PERF_TELEMETRY, CTL_METHOD_PERF_TRACE_EXPORT, CTL_METHOD_PING,
    CTL_METHOD_SNAPSHOT_HASH, CTL_METHOD_TIME_MACHINE_BRANCH, CTL_METHOD_TIME_MACHINE_DIFF,
    CTL_METHOD_TIME_MACHINE_SEEK, CTL_METHOD_TIME_MACHINE_SNAPSHOT, CTL_METHOD_TIME_MACHINE_STATUS,
    CTL_METHOD_TIME_MACHINE_STEP, CTL_METHOD_WORLD_INSPECT_ENTITY, CTL_METHOD_WORLD_QUERY_ENTITIES,
    CTL_METHOD_WORLD_SET_FIELD, CTL_METHOD_WORLD_STEP_TICKS, CTL_METHOD_WORLD_SUMMARY, CtlError,
    CtlErrorCode, LIVE_CTL_SUPPORTED_METHODS,
};

pub const LIVE_CTL_CAPABILITY_PROVIDER_ID: &str = "unbound-engine.live_ctl";

pub const CAP_LIVE_CTL_PING: &str = "live_ctl.ping";
pub const CAP_LIVE_CTL_CAPABILITIES: &str = "live_ctl.capabilities";

#[must_use]
pub fn canonical_capability_name(live_ctl_method: &str) -> Option<&'static str> {
    match live_ctl_method {
        CTL_METHOD_PING | CAP_LIVE_CTL_PING => Some(CAP_LIVE_CTL_PING),
        CTL_METHOD_CAPABILITIES | CAP_LIVE_CTL_CAPABILITIES => Some(CAP_LIVE_CTL_CAPABILITIES),
        CTL_METHOD_WORLD_SUMMARY => Some(CTL_METHOD_WORLD_SUMMARY),
        CTL_METHOD_WORLD_QUERY_ENTITIES => Some(CTL_METHOD_WORLD_QUERY_ENTITIES),
        CTL_METHOD_WORLD_INSPECT_ENTITY => Some(CTL_METHOD_WORLD_INSPECT_ENTITY),
        CTL_METHOD_WORLD_SET_FIELD => Some(CTL_METHOD_WORLD_SET_FIELD),
        CTL_METHOD_WORLD_STEP_TICKS => Some(CTL_METHOD_WORLD_STEP_TICKS),
        CTL_METHOD_INPUT_INJECT => Some(CTL_METHOD_INPUT_INJECT),
        CTL_METHOD_SNAPSHOT_HASH => Some(CTL_METHOD_SNAPSHOT_HASH),
        CTL_METHOD_PERF_TELEMETRY => Some(CTL_METHOD_PERF_TELEMETRY),
        CTL_METHOD_PERF_FLAMEGRAPH => Some(CTL_METHOD_PERF_FLAMEGRAPH),
        CTL_METHOD_PERF_BUDGET_REPORT => Some(CTL_METHOD_PERF_BUDGET_REPORT),
        CTL_METHOD_PERF_TRACE_EXPORT => Some(CTL_METHOD_PERF_TRACE_EXPORT),
        CTL_METHOD_PERF_PROFILER_CONTROL => Some(CTL_METHOD_PERF_PROFILER_CONTROL),
        CTL_METHOD_TIME_MACHINE_STATUS => Some(CTL_METHOD_TIME_MACHINE_STATUS),
        CTL_METHOD_TIME_MACHINE_SNAPSHOT => Some(CTL_METHOD_TIME_MACHINE_SNAPSHOT),
        CTL_METHOD_TIME_MACHINE_SEEK => Some(CTL_METHOD_TIME_MACHINE_SEEK),
        CTL_METHOD_TIME_MACHINE_STEP => Some(CTL_METHOD_TIME_MACHINE_STEP),
        CTL_METHOD_TIME_MACHINE_BRANCH => Some(CTL_METHOD_TIME_MACHINE_BRANCH),
        CTL_METHOD_TIME_MACHINE_DIFF => Some(CTL_METHOD_TIME_MACHINE_DIFF),
        CTL_METHOD_ANIM_GRAPH_INSPECT => Some(CTL_METHOD_ANIM_GRAPH_INSPECT),
        CTL_METHOD_ANIM_GRAPH_SET_PARAM => Some(CTL_METHOD_ANIM_GRAPH_SET_PARAM),
        CTL_METHOD_ANIM_GRAPH_VALIDATE => Some(CTL_METHOD_ANIM_GRAPH_VALIDATE),
        CTL_METHOD_EVENT_BP_TRACE_TICK => Some(CTL_METHOD_EVENT_BP_TRACE_TICK),
        _ => None,
    }
}

#[must_use]
pub fn live_ctl_method_from_capability(capability_name: &str) -> Option<&'static str> {
    match capability_name {
        CAP_LIVE_CTL_PING | CTL_METHOD_PING => Some(CTL_METHOD_PING),
        CAP_LIVE_CTL_CAPABILITIES | CTL_METHOD_CAPABILITIES => Some(CTL_METHOD_CAPABILITIES),
        CTL_METHOD_WORLD_SUMMARY => Some(CTL_METHOD_WORLD_SUMMARY),
        CTL_METHOD_WORLD_QUERY_ENTITIES => Some(CTL_METHOD_WORLD_QUERY_ENTITIES),
        CTL_METHOD_WORLD_INSPECT_ENTITY => Some(CTL_METHOD_WORLD_INSPECT_ENTITY),
        CTL_METHOD_WORLD_SET_FIELD => Some(CTL_METHOD_WORLD_SET_FIELD),
        CTL_METHOD_WORLD_STEP_TICKS => Some(CTL_METHOD_WORLD_STEP_TICKS),
        CTL_METHOD_INPUT_INJECT => Some(CTL_METHOD_INPUT_INJECT),
        CTL_METHOD_SNAPSHOT_HASH => Some(CTL_METHOD_SNAPSHOT_HASH),
        CTL_METHOD_PERF_TELEMETRY => Some(CTL_METHOD_PERF_TELEMETRY),
        CTL_METHOD_PERF_FLAMEGRAPH => Some(CTL_METHOD_PERF_FLAMEGRAPH),
        CTL_METHOD_PERF_BUDGET_REPORT => Some(CTL_METHOD_PERF_BUDGET_REPORT),
        CTL_METHOD_PERF_TRACE_EXPORT => Some(CTL_METHOD_PERF_TRACE_EXPORT),
        CTL_METHOD_PERF_PROFILER_CONTROL => Some(CTL_METHOD_PERF_PROFILER_CONTROL),
        CTL_METHOD_TIME_MACHINE_STATUS => Some(CTL_METHOD_TIME_MACHINE_STATUS),
        CTL_METHOD_TIME_MACHINE_SNAPSHOT => Some(CTL_METHOD_TIME_MACHINE_SNAPSHOT),
        CTL_METHOD_TIME_MACHINE_SEEK => Some(CTL_METHOD_TIME_MACHINE_SEEK),
        CTL_METHOD_TIME_MACHINE_STEP => Some(CTL_METHOD_TIME_MACHINE_STEP),
        CTL_METHOD_TIME_MACHINE_BRANCH => Some(CTL_METHOD_TIME_MACHINE_BRANCH),
        CTL_METHOD_TIME_MACHINE_DIFF => Some(CTL_METHOD_TIME_MACHINE_DIFF),
        CTL_METHOD_ANIM_GRAPH_INSPECT => Some(CTL_METHOD_ANIM_GRAPH_INSPECT),
        CTL_METHOD_ANIM_GRAPH_SET_PARAM => Some(CTL_METHOD_ANIM_GRAPH_SET_PARAM),
        CTL_METHOD_ANIM_GRAPH_VALIDATE => Some(CTL_METHOD_ANIM_GRAPH_VALIDATE),
        CTL_METHOD_EVENT_BP_TRACE_TICK => Some(CTL_METHOD_EVENT_BP_TRACE_TICK),
        _ => None,
    }
}

#[must_use]
pub fn capability_risk_for_method(method_or_capability: &str) -> Option<CapabilityRisk> {
    let canonical = canonical_capability_name(method_or_capability)?;
    let risk = match canonical {
        CAP_LIVE_CTL_PING
        | CAP_LIVE_CTL_CAPABILITIES
        | CTL_METHOD_WORLD_SUMMARY
        | CTL_METHOD_WORLD_QUERY_ENTITIES
        | CTL_METHOD_WORLD_INSPECT_ENTITY
        | CTL_METHOD_SNAPSHOT_HASH
        | CTL_METHOD_PERF_TELEMETRY
        | CTL_METHOD_PERF_FLAMEGRAPH
        | CTL_METHOD_PERF_BUDGET_REPORT
        | CTL_METHOD_PERF_TRACE_EXPORT
        | CTL_METHOD_TIME_MACHINE_STATUS
        | CTL_METHOD_TIME_MACHINE_DIFF
        | CTL_METHOD_ANIM_GRAPH_INSPECT
        | CTL_METHOD_ANIM_GRAPH_VALIDATE
        | CTL_METHOD_EVENT_BP_TRACE_TICK => CapabilityRisk::ReadOnly,
        CTL_METHOD_WORLD_SET_FIELD
        | CTL_METHOD_WORLD_STEP_TICKS
        | CTL_METHOD_INPUT_INJECT
        | CTL_METHOD_PERF_PROFILER_CONTROL
        | CTL_METHOD_TIME_MACHINE_SNAPSHOT
        | CTL_METHOD_TIME_MACHINE_STEP
        | CTL_METHOD_ANIM_GRAPH_SET_PARAM => CapabilityRisk::Mutating,
        CTL_METHOD_TIME_MACHINE_SEEK | CTL_METHOD_TIME_MACHINE_BRANCH => {
            CapabilityRisk::Destructive
        }
        _ => return None,
    };
    Some(risk)
}

#[must_use]
pub fn ctl_error_to_capability_error(err: &CtlError) -> CapabilityError {
    match err.kind {
        CtlErrorCode::MethodNotFound => {
            let cap = err
                .data
                .as_ref()
                .and_then(|d| d.get("method"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            CapabilityError::not_found(err.message.clone(), cap)
        }
        CtlErrorCode::EntityNotFound | CtlErrorCode::ComponentNotFound => {
            CapabilityError::not_found(err.message.clone(), None)
        }
        CtlErrorCode::MutationDisabled => {
            CapabilityError::permission_denied(err.message.clone(), Some(CapabilityRisk::Mutating))
        }
        CtlErrorCode::TransportClosed => CapabilityError::busy(err.message.clone(), Some(50)),
        CtlErrorCode::InvalidParams
        | CtlErrorCode::ParseError
        | CtlErrorCode::InvalidRequest
        | CtlErrorCode::UnsupportedProtocolVersion
        | CtlErrorCode::FrameTooLarge
        | CtlErrorCode::StepLimitExceeded
        | CtlErrorCode::FieldError => match &err.data {
            Some(details) => {
                CapabilityError::invalid_input_with_details(err.message.clone(), details.clone())
            }
            None => CapabilityError::invalid_input(err.message.clone()),
        },
        CtlErrorCode::TimeMachineError | CtlErrorCode::InternalError => {
            CapabilityError::internal(err.message.clone())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveCtlCapabilityProvider {
    allow_mutations: bool,
    exposure: CapabilityExposure,
}

impl Default for LiveCtlCapabilityProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveCtlCapabilityProvider {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allow_mutations: true,
            exposure: CapabilityExposure {
                mcp: true,
                cli: true,
                palette: true,
                host_ipc: true,
            },
        }
    }

    #[must_use]
    pub const fn read_only() -> Self {
        Self::new().with_allow_mutations(false)
    }

    #[must_use]
    pub const fn with_allow_mutations(mut self, allow_mutations: bool) -> Self {
        self.allow_mutations = allow_mutations;
        self
    }

    #[must_use]
    pub const fn with_exposure(mut self, exposure: CapabilityExposure) -> Self {
        self.exposure = exposure;
        self
    }

    #[must_use]
    pub const fn allow_mutations(&self) -> bool {
        self.allow_mutations
    }

    #[must_use]
    pub fn build_spec_for_method(&self, live_ctl_method: &str) -> Option<CapabilitySpec> {
        let canonical = canonical_capability_name(live_ctl_method)?;
        let risk = capability_risk_for_method(canonical)?;
        if !self.allow_mutations && risk != CapabilityRisk::ReadOnly {
            return None;
        }
        let (group, description, input_schema) = method_metadata(canonical)?;
        let spec = CapabilitySpec::new(canonical, description, risk, input_schema)
            .ok()?
            .with_group(group)
            .with_execution_mode(ExecutionMode::Sync)
            .with_exposure(self.exposure);
        Some(spec)
    }
}

impl CapabilityProvider for LiveCtlCapabilityProvider {
    fn provider_id(&self) -> &str {
        LIVE_CTL_CAPABILITY_PROVIDER_ID
    }

    fn specs(&self) -> Vec<CapabilitySpec> {
        LIVE_CTL_SUPPORTED_METHODS
            .iter()
            .filter_map(|method| self.build_spec_for_method(method))
            .collect()
    }
}

fn empty_object_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
}

fn vec2_schema() -> Value {
    json!({
        "type": "array",
        "items": { "type": "number" },
        "minItems": 2,
        "maxItems": 2
    })
}

fn vec3_schema() -> Value {
    json!({
        "type": "array",
        "items": { "type": "number" },
        "minItems": 3,
        "maxItems": 3
    })
}

fn u64_pair_schema() -> Value {
    json!({
        "type": "array",
        "items": { "type": "integer", "minimum": 0 },
        "minItems": 2,
        "maxItems": 2
    })
}

fn method_metadata(canonical: &str) -> Option<(&'static str, &'static str, Value)> {
    let entry = match canonical {
        CAP_LIVE_CTL_PING => (
            "live_ctl",
            "Check live_ctl connectivity and return current simulation tick and frame count.",
            empty_object_schema(),
        ),
        CAP_LIVE_CTL_CAPABILITIES => (
            "live_ctl",
            "Return live_ctl protocol version, supported methods, registered components, and mutation settings.",
            empty_object_schema(),
        ),
        CTL_METHOD_WORLD_SUMMARY => (
            "world",
            "Return a deterministic world summary with optional entity query filters.",
            json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "object",
                        "properties": {
                            "component": { "type": ["string", "null"] },
                            "entity_bits": { "type": ["integer", "null"], "minimum": 0 },
                            "offset": { "type": "integer", "minimum": 0, "default": 0 },
                            "limit": { "type": ["integer", "null"], "minimum": 0 }
                        },
                        "additionalProperties": false
                    }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_WORLD_QUERY_ENTITIES => (
            "world",
            "Query entities using component masks, entity bits, persistent ID prefix, spatial AABB, and cursor pagination.",
            json!({
                "type": "object",
                "properties": {
                    "component_mask": {
                        "type": "object",
                        "properties": {
                            "required_bits": { "type": "integer", "minimum": 0, "default": 0 },
                            "any_bits": { "type": "integer", "minimum": 0, "default": 0 },
                            "excluded_bits": { "type": "integer", "minimum": 0, "default": 0 },
                            "required_components": { "type": "array", "items": { "type": "string" } },
                            "any_components": { "type": "array", "items": { "type": "string" } },
                            "excluded_components": { "type": "array", "items": { "type": "string" } }
                        },
                        "additionalProperties": false
                    },
                    "entity_bits": { "type": ["integer", "null"], "minimum": 0 },
                    "persistent_id_prefix": { "type": ["string", "null"] },
                    "spatial_aabb": {
                        "type": ["object", "null"],
                        "properties": {
                            "min": vec3_schema(),
                            "max": vec3_schema()
                        },
                        "required": ["min", "max"],
                        "additionalProperties": false
                    },
                    "cursor": { "type": ["string", "null"] },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 },
                    "limit": { "type": ["integer", "null"], "minimum": 0 }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_WORLD_INSPECT_ENTITY => (
            "world",
            "Inspect all registered components and fields of a single entity by entity_bits.",
            json!({
                "type": "object",
                "properties": {
                    "entity_bits": { "type": "integer", "minimum": 0 }
                },
                "required": ["entity_bits"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_WORLD_SET_FIELD => (
            "world",
            "Mutate a reflected component field on a specific entity.",
            json!({
                "type": "object",
                "properties": {
                    "entity_bits": { "type": "integer", "minimum": 0 },
                    "component": { "type": "string", "minLength": 1 },
                    "field": { "type": "string", "minLength": 1 },
                    "value": {}
                },
                "required": ["entity_bits", "component", "field", "value"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_WORLD_STEP_TICKS => (
            "world",
            "Advance the deterministic simulation by a bounded number of fixed ticks.",
            json!({
                "type": "object",
                "properties": {
                    "ticks": { "type": "integer", "minimum": 0 }
                },
                "required": ["ticks"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_INPUT_INJECT => (
            "input",
            "Inject deterministic virtual input state (move_axis, aim_dir, pause/confirm, or reset) into the simulation.",
            json!({
                "type": "object",
                "properties": {
                    "move_axis": { "oneOf": [vec2_schema(), { "type": "null" }] },
                    "aim_dir": { "oneOf": [vec2_schema(), { "type": "null" }] },
                    "clear_aim_dir": { "type": "boolean", "default": false },
                    "pause_pressed": { "type": ["boolean", "null"] },
                    "confirm_pressed": { "type": ["boolean", "null"] },
                    "reset": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_SNAPSHOT_HASH => (
            "snapshot",
            "Compute the deterministic 6-layer BLAKE3 world snapshot hash at the current tick.",
            empty_object_schema(),
        ),
        CTL_METHOD_PERF_TELEMETRY => (
            "perf",
            "Read current frame budget summary, simulation percentiles, command counters, and profiler state.",
            empty_object_schema(),
        ),
        CTL_METHOD_PERF_FLAMEGRAPH => (
            "perf",
            "Query aggregated stage totals, hotspots, folded stacks, and optional frame trees from the profiler ring.",
            json!({
                "type": "object",
                "properties": {
                    "last_n_frames": { "type": ["integer", "null"], "minimum": 1 },
                    "frame_range": { "oneOf": [u64_pair_schema(), { "type": "null" }] },
                    "stage_filter": {
                        "type": ["array", "null"],
                        "items": { "type": "string" }
                    },
                    "min_duration_us": { "type": "integer", "minimum": 0, "default": 0 },
                    "max_depth": { "type": "integer", "minimum": 1 },
                    "top_k_hotspots": { "type": "integer", "minimum": 1 },
                    "include_folded_stacks": { "type": "boolean", "default": true },
                    "include_frame_trees": { "type": "boolean", "default": false },
                    "include_node_tree": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_PERF_BUDGET_REPORT => (
            "perf",
            "Evaluate recent frames against performance and allocation budgets and return Pass/Warn/Fail verdicts.",
            json!({
                "type": "object",
                "properties": {
                    "last_n_frames": { "type": "integer", "minimum": 1 },
                    "baselines": {
                        "type": ["array", "null"],
                        "items": {
                            "type": "object",
                            "properties": {
                                "metric_name": { "type": "string", "minLength": 1 },
                                "baseline_p95_us": { "type": "integer", "minimum": 0 },
                                "hard_max_p95_us": { "type": "integer", "minimum": 0 },
                                "warn_regression_pct": { "type": "integer", "minimum": 0 },
                                "fail_regression_pct": { "type": "integer", "minimum": 0 }
                            },
                            "required": ["metric_name", "baseline_p95_us", "hard_max_p95_us"],
                            "additionalProperties": false
                        }
                    }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_PERF_TRACE_EXPORT => (
            "perf",
            "Export profiler spans as Chrome Trace JSON either inline or to an allowed output path.",
            json!({
                "type": "object",
                "properties": {
                    "format": { "type": "string", "enum": ["chrome_trace_json"], "default": "chrome_trace_json" },
                    "last_n_frames": { "type": ["integer", "null"], "minimum": 1 },
                    "frame_range": { "oneOf": [u64_pair_schema(), { "type": "null" }] },
                    "mode": { "type": "string", "enum": ["inline", "file"], "default": "inline" },
                    "output_path": { "type": ["string", "null"] }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_PERF_PROFILER_CONTROL => (
            "perf",
            "Enable, disable, clear, inspect, or update filters on the frame profiler ring.",
            json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "enable", "disable", "clear", "set_filter"],
                        "default": "status"
                    },
                    "stage_filter": {
                        "type": ["array", "null"],
                        "items": { "type": "string" }
                    },
                    "min_duration_us": { "type": ["integer", "null"], "minimum": 0 },
                    "max_depth": { "type": ["integer", "null"], "minimum": 1 },
                    "clear_filter": { "type": "boolean", "default": false }
                },
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_TIME_MACHINE_STATUS => (
            "time_machine",
            "Inspect active branch, tick range, keyframe count, and memory usage of the deterministic time machine.",
            empty_object_schema(),
        ),
        CTL_METHOD_TIME_MACHINE_SNAPSHOT => (
            "time_machine",
            "Capture an explicit keyframe snapshot at the current simulation tick.",
            empty_object_schema(),
        ),
        CTL_METHOD_TIME_MACHINE_SEEK => (
            "time_machine",
            "Rewind or jump the simulation world to a recorded target_tick on the active or specified branch.",
            json!({
                "type": "object",
                "properties": {
                    "target_tick": { "type": "integer", "minimum": 0 },
                    "branch_id": { "type": ["integer", "null"], "minimum": 0 }
                },
                "required": ["target_tick"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_TIME_MACHINE_STEP => (
            "time_machine",
            "Advance the simulation under time-machine recording with optional keyframe capture.",
            json!({
                "type": "object",
                "properties": {
                    "ticks": { "type": "integer", "minimum": 0 },
                    "capture_keyframe": { "type": "boolean", "default": false }
                },
                "required": ["ticks"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_TIME_MACHINE_BRANCH => (
            "time_machine",
            "Fork a new timeline branch from fork_tick and switch the live world onto the forked branch.",
            json!({
                "type": "object",
                "properties": {
                    "fork_tick": { "type": "integer", "minimum": 0 },
                    "source_branch_id": { "type": ["integer", "null"], "minimum": 0 },
                    "new_branch_id": { "type": ["integer", "null"], "minimum": 0 }
                },
                "required": ["fork_tick"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_TIME_MACHINE_DIFF => (
            "time_machine",
            "Compare two recorded time-machine branches to locate the first divergent tick and hash layer.",
            json!({
                "type": "object",
                "properties": {
                    "expected_branch_id": { "type": "integer", "minimum": 0 },
                    "actual_branch_id": { "type": "integer", "minimum": 0 },
                    "strategy": {
                        "type": "string",
                        "enum": ["binary", "linear"],
                        "default": "binary"
                    }
                },
                "required": ["expected_branch_id", "actual_branch_id"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_ANIM_GRAPH_INSPECT => (
            "anim_graph",
            "Inspect live animation graph parameters, state machines, active notifies, and recent events for an entity.",
            json!({
                "type": "object",
                "properties": {
                    "entity_bits": { "type": "integer", "minimum": 0 }
                },
                "required": ["entity_bits"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_ANIM_GRAPH_SET_PARAM => (
            "anim_graph",
            "Set a live animation graph parameter on an entity.",
            json!({
                "type": "object",
                "properties": {
                    "entity_bits": { "type": "integer", "minimum": 0 },
                    "param_name": { "type": "string", "minLength": 1 },
                    "value": {
                        "oneOf": [
                            { "type": "object", "properties": { "Bool": { "type": "boolean" } }, "required": ["Bool"], "additionalProperties": false },
                            { "type": "object", "properties": { "Int": { "type": "integer" } }, "required": ["Int"], "additionalProperties": false },
                            { "type": "object", "properties": { "Float": { "type": "number" } }, "required": ["Float"], "additionalProperties": false },
                            { "type": "object", "properties": { "Vec2": vec2_schema() }, "required": ["Vec2"], "additionalProperties": false },
                            { "type": "object", "properties": { "Trigger": { "type": "boolean" } }, "required": ["Trigger"], "additionalProperties": false }
                        ]
                    }
                },
                "required": ["entity_bits", "param_name", "value"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_ANIM_GRAPH_VALIDATE => (
            "anim_graph",
            "Validate a .animgraph.ron or .eventbp.ron source document and return deterministic diagnostics.",
            json!({
                "type": "object",
                "properties": {
                    "ron_source": { "type": "string", "minLength": 1 },
                    "asset_kind": {
                        "type": ["string", "null"],
                        "enum": ["AnimGraph", "EventBlueprint", null]
                    }
                },
                "required": ["ron_source"],
                "additionalProperties": false
            }),
        ),
        CTL_METHOD_EVENT_BP_TRACE_TICK => (
            "event_bp",
            "Read recorded Event Blueprint execution traces for a simulation tick with optional entity filter.",
            json!({
                "type": "object",
                "properties": {
                    "sim_tick": { "type": "integer", "minimum": 0 },
                    "entity_bits": { "type": ["integer", "null"], "minimum": 0 }
                },
                "required": ["sim_tick"],
                "additionalProperties": false
            }),
        ),
        _ => return None,
    };
    Some(entry)
}
