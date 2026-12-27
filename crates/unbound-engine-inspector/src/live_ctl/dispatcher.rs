use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use unbound_engine_core::{
    AllocBudgetReport, BudgetVerdict, EngineApp, FlamegraphQuery, FrameRingConfig,
    FrameSpanRingBuffer, InputState, MAX_SPAN_DEPTH, PerfBudgetBaseline, SimPerfRecorder,
    SpikeDetectionConfig, Stage, TimeMachineError, TimelineConfig, Vec2, build_flamegraph_report,
    canonical_f32_bits, evaluate_report_budgets, hash_to_hex,
};

use crate::flamegraph_export::{
    CHROME_TRACE_SCHEMA_VERSION, ChromeTraceExportConfig, ChromeTraceExporter,
    DEFAULT_TRACE_EXPORT_MAX_INLINE_BYTES, SerializedFlameFrameTree, SerializedFoldedStackEntry,
    SerializedHotspotEntry, SerializedSpikeFrame, aggregate_flamegraph_nodes, parse_stage_name,
};
use crate::graph_schema::{GraphAssetKind, validate_anim_graph_ron, validate_event_blueprint_ron};
use crate::live_ctl::codec::NdjsonCodec;
use crate::live_ctl::protocol::{
    ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS, AnimGraphInspectParams, AnimGraphInspectReply,
    AnimGraphSetParamParams, AnimGraphSetParamReply, AnimGraphValidateParams,
    AnimGraphValidateReply, CapabilitiesReply, CtlCommand, CtlCommandResult, CtlError,
    CtlErrorCode, CtlRequest, CtlRequestId, CtlResponse, EventBpTraceTickParams,
    EventBpTraceTickReply, FieldUpdatedReply, InputInjectParams, InputInjectReply,
    LIVE_CTL_JSONRPC_VERSION, LIVE_CTL_PROTOCOL_VERSION, LIVE_CTL_SUPPORTED_METHODS,
    LiveAnimGraphState, LiveEventBpTraceEntry, PerfBudgetMetricEntry, PerfBudgetReportParams,
    PerfBudgetReportReply, PerfBudgetVerdictKind, PerfFlamegraphParams, PerfFlamegraphReply,
    PerfProfilerControlParams, PerfProfilerControlReply, PerfTelemetryReply, PerfTraceExportParams,
    PerfTraceExportReply, PingReply, ProfilerControlAction, SerializedAllocBudgetReport,
    SerializedPerfPercentiles, SnapshotHashReply, TraceExportMode,
};
use crate::live_ctl::time_machine::LiveCtlTimeMachine;
use crate::protocol::{
    FrameBudgetSummary, HeadlessCommand, HeadlessInspector, HeadlessResponse,
    SerializedLayeredWorldHash, SubsystemHashes,
};
use crate::registry::{find_entity_by_bits, normalize_zero_f32};

pub const DEFAULT_MAX_STEP_TICKS: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LiveCtlConfig {
    pub max_step_ticks: u32,
    pub allow_world_mutations: bool,
}

impl Default for LiveCtlConfig {
    fn default() -> Self {
        Self {
            max_step_ticks: DEFAULT_MAX_STEP_TICKS,
            allow_world_mutations: true,
        }
    }
}

#[derive(Debug)]
pub struct LiveCtlDispatcher {
    inspector: HeadlessInspector,
    subsystems: SubsystemHashes,
    config: LiveCtlConfig,
    time_machine: LiveCtlTimeMachine,
    commands_dispatched: u64,
    commands_failed: u64,
    last_step_fixed_ticks: u32,
    last_frame_dt_seconds: f32,
    profiler_enabled: bool,
    profiler_stage_filter: Option<BTreeSet<Stage>>,
    profiler_min_duration_us: u64,
    profiler_max_depth: usize,
    profiler_baselines: Vec<PerfBudgetBaseline>,
    profiler_export_dir: Option<PathBuf>,
    profiler_max_inline_bytes: usize,
    anim_graph_states: BTreeMap<u64, LiveAnimGraphState>,
    event_bp_traces: BTreeMap<u64, Vec<LiveEventBpTraceEntry>>,
}

impl Default for LiveCtlDispatcher {
    fn default() -> Self {
        Self::new(HeadlessInspector::new())
    }
}

impl LiveCtlDispatcher {
    #[must_use]
    pub fn new(inspector: HeadlessInspector) -> Self {
        Self::with_config(inspector, LiveCtlConfig::default())
    }

    #[must_use]
    pub fn with_config(inspector: HeadlessInspector, config: LiveCtlConfig) -> Self {
        Self {
            inspector,
            subsystems: SubsystemHashes::default(),
            config,
            time_machine: LiveCtlTimeMachine::with_default_config(),
            commands_dispatched: 0,
            commands_failed: 0,
            last_step_fixed_ticks: 0,
            last_frame_dt_seconds: 0.0,
            profiler_enabled: true,
            profiler_stage_filter: None,
            profiler_min_duration_us: 0,
            profiler_max_depth: MAX_SPAN_DEPTH,
            profiler_baselines: Vec::new(),
            profiler_export_dir: None,
            profiler_max_inline_bytes: DEFAULT_TRACE_EXPORT_MAX_INLINE_BYTES,
            anim_graph_states: BTreeMap::new(),
            event_bp_traces: BTreeMap::new(),
        }
    }

    pub fn with_time_machine_config(
        inspector: HeadlessInspector,
        config: LiveCtlConfig,
        timeline_config: TimelineConfig,
    ) -> Result<Self, TimeMachineError> {
        let time_machine = LiveCtlTimeMachine::new(timeline_config)?;
        Ok(Self {
            inspector,
            subsystems: SubsystemHashes::default(),
            config,
            time_machine,
            commands_dispatched: 0,
            commands_failed: 0,
            last_step_fixed_ticks: 0,
            last_frame_dt_seconds: 0.0,
            profiler_enabled: true,
            profiler_stage_filter: None,
            profiler_min_duration_us: 0,
            profiler_max_depth: MAX_SPAN_DEPTH,
            profiler_baselines: Vec::new(),
            profiler_export_dir: None,
            profiler_max_inline_bytes: DEFAULT_TRACE_EXPORT_MAX_INLINE_BYTES,
            anim_graph_states: BTreeMap::new(),
            event_bp_traces: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn time_machine(&self) -> &LiveCtlTimeMachine {
        &self.time_machine
    }

    #[must_use]
    pub const fn inspector(&self) -> &HeadlessInspector {
        &self.inspector
    }

    #[must_use]
    pub fn inspector_mut(&mut self) -> &mut HeadlessInspector {
        &mut self.inspector
    }

    #[must_use]
    pub const fn config(&self) -> LiveCtlConfig {
        self.config
    }

    pub fn set_config(&mut self, config: LiveCtlConfig) {
        self.config = config;
    }

    #[must_use]
    pub const fn subsystems(&self) -> &SubsystemHashes {
        &self.subsystems
    }

    pub fn set_subsystems(&mut self, subsystems: SubsystemHashes) {
        self.subsystems = subsystems;
    }

    #[must_use]
    pub const fn commands_dispatched(&self) -> u64 {
        self.commands_dispatched
    }

    #[must_use]
    pub const fn commands_failed(&self) -> u64 {
        self.commands_failed
    }

    #[must_use]
    pub const fn profiler_enabled(&self) -> bool {
        self.profiler_enabled
    }

    pub fn set_profiler_enabled(&mut self, enabled: bool) {
        self.profiler_enabled = enabled;
    }

    #[must_use]
    pub fn profiler_export_dir(&self) -> Option<&Path> {
        self.profiler_export_dir.as_deref()
    }

    pub fn set_profiler_export_dir(&mut self, dir: Option<PathBuf>) {
        self.profiler_export_dir = dir;
    }

    #[must_use]
    pub const fn profiler_max_inline_bytes(&self) -> usize {
        self.profiler_max_inline_bytes
    }

    pub fn set_profiler_max_inline_bytes(&mut self, max_bytes: usize) {
        self.profiler_max_inline_bytes = max_bytes.max(1);
    }

    #[must_use]
    pub fn profiler_baselines(&self) -> &[PerfBudgetBaseline] {
        &self.profiler_baselines
    }

    pub fn register_anim_graph_state(&mut self, state: LiveAnimGraphState) {
        self.anim_graph_states.insert(state.entity_bits, state);
    }

    pub fn remove_anim_graph_state(&mut self, entity_bits: u64) -> Option<LiveAnimGraphState> {
        self.anim_graph_states.remove(&entity_bits)
    }

    #[must_use]
    pub fn anim_graph_state(&self, entity_bits: u64) -> Option<&LiveAnimGraphState> {
        self.anim_graph_states.get(&entity_bits)
    }

    pub fn record_event_bp_trace(&mut self, entry: LiveEventBpTraceEntry) {
        self.event_bp_traces
            .entry(entry.sim_tick)
            .or_default()
            .push(entry);
    }

    pub fn clear_event_bp_traces(&mut self) {
        self.event_bp_traces.clear();
    }

    pub fn set_profiler_baselines(&mut self, baselines: Vec<PerfBudgetBaseline>) {
        self.profiler_baselines = baselines;
    }

    pub fn dispatch_ndjson_line(
        &mut self,
        app: &mut EngineApp,
        line: &str,
        codec: &NdjsonCodec,
    ) -> CtlResponse {
        match codec.decode_request_line(line) {
            Ok(request) => self.dispatch_request(app, &request),
            Err(err) => {
                self.commands_dispatched = self.commands_dispatched.saturating_add(1);
                self.commands_failed = self.commands_failed.saturating_add(1);
                CtlResponse::err(CtlRequestId::Number(0), err)
            }
        }
    }

    pub fn dispatch_ndjson_bytes(
        &mut self,
        app: &mut EngineApp,
        raw: &[u8],
        codec: &NdjsonCodec,
    ) -> CtlResponse {
        match codec.decode_request_bytes(raw) {
            Ok(request) => self.dispatch_request(app, &request),
            Err(err) => {
                self.commands_dispatched = self.commands_dispatched.saturating_add(1);
                self.commands_failed = self.commands_failed.saturating_add(1);
                CtlResponse::err(CtlRequestId::Number(0), err)
            }
        }
    }

    pub fn dispatch_ndjson_line_into(
        &mut self,
        app: &mut EngineApp,
        line: &str,
        codec: &NdjsonCodec,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        match codec.decode_request_line(line) {
            Ok(request) => {
                self.commands_dispatched = self.commands_dispatched.saturating_add(1);
                let command = match CtlCommand::from_request(&request) {
                    Ok(cmd) => cmd,
                    Err(err) => {
                        self.commands_failed = self.commands_failed.saturating_add(1);
                        return codec.encode_err_response_into(&request.id, &err, out);
                    }
                };
                match self.execute_command(app, command) {
                    Ok(result) => encode_command_result_into(&request.id, &result, codec, out),
                    Err(err) => {
                        self.commands_failed = self.commands_failed.saturating_add(1);
                        codec.encode_err_response_into(&request.id, &err, out)
                    }
                }
            }
            Err(err) => {
                self.commands_dispatched = self.commands_dispatched.saturating_add(1);
                self.commands_failed = self.commands_failed.saturating_add(1);
                codec.encode_err_response_into(&CtlRequestId::Number(0), &err, out)
            }
        }
    }

    pub fn dispatch_command_into(
        &mut self,
        app: &mut EngineApp,
        id: &CtlRequestId,
        command: CtlCommand,
        codec: &NdjsonCodec,
        out: &mut Vec<u8>,
    ) -> Result<(), CtlError> {
        self.commands_dispatched = self.commands_dispatched.saturating_add(1);
        match self.execute_command(app, command) {
            Ok(result) => encode_command_result_into(id, &result, codec, out),
            Err(err) => {
                self.commands_failed = self.commands_failed.saturating_add(1);
                codec.encode_err_response_into(id, &err, out)
            }
        }
    }

    pub fn dispatch_request(&mut self, app: &mut EngineApp, request: &CtlRequest) -> CtlResponse {
        self.commands_dispatched = self.commands_dispatched.saturating_add(1);
        let command = match CtlCommand::from_request(request) {
            Ok(cmd) => cmd,
            Err(err) => {
                self.commands_failed = self.commands_failed.saturating_add(1);
                return CtlResponse::err(request.id.clone(), err);
            }
        };

        match self.execute_command(app, command) {
            Ok(result) => match result.to_json_value() {
                Ok(value) => CtlResponse::ok(request.id.clone(), value),
                Err(err) => {
                    self.commands_failed = self.commands_failed.saturating_add(1);
                    CtlResponse::err(request.id.clone(), err)
                }
            },
            Err(err) => {
                self.commands_failed = self.commands_failed.saturating_add(1);
                CtlResponse::err(request.id.clone(), err)
            }
        }
    }

    pub fn dispatch_command(
        &mut self,
        app: &mut EngineApp,
        command: CtlCommand,
    ) -> Result<CtlCommandResult, CtlError> {
        self.commands_dispatched = self.commands_dispatched.saturating_add(1);
        match self.execute_command(app, command) {
            Ok(result) => Ok(result),
            Err(err) => {
                self.commands_failed = self.commands_failed.saturating_add(1);
                Err(err)
            }
        }
    }

    fn execute_command(
        &mut self,
        app: &mut EngineApp,
        command: CtlCommand,
    ) -> Result<CtlCommandResult, CtlError> {
        match command {
            CtlCommand::Ping => Ok(CtlCommandResult::Ping(PingReply {
                pong: true,
                protocol_version: LIVE_CTL_PROTOCOL_VERSION,
                tick: app.tick(),
                frame_count: app.frame_count(),
            })),
            CtlCommand::Capabilities => {
                let registered_components = self
                    .inspector
                    .registry()
                    .registered_components()
                    .into_iter()
                    .map(str::to_owned)
                    .collect();
                let methods = LIVE_CTL_SUPPORTED_METHODS
                    .iter()
                    .map(|m| (*m).to_owned())
                    .collect();
                Ok(CtlCommandResult::Capabilities(CapabilitiesReply {
                    protocol_version: LIVE_CTL_PROTOCOL_VERSION,
                    jsonrpc_version: LIVE_CTL_JSONRPC_VERSION.to_owned(),
                    methods,
                    registered_components,
                    allow_world_mutations: self.config.allow_world_mutations,
                    max_step_ticks: self.config.max_step_ticks,
                    headless_in_memory: true,
                    ndjson_framing: true,
                }))
            }
            CtlCommand::WorldSummary(params) => {
                let summary = self.inspector.snapshot_world_with_subsystems(
                    app,
                    &params.query,
                    &self.subsystems,
                );
                Ok(CtlCommandResult::WorldSummary(summary))
            }
            CtlCommand::WorldQueryEntities(query) => {
                let snapshot = self
                    .inspector
                    .query_world_with_subsystems(app, &query, &self.subsystems)
                    .map_err(CtlError::from_inspector_error)?;
                Ok(CtlCommandResult::WorldQueryEntities(snapshot))
            }
            CtlCommand::WorldInspectEntity(params) => {
                let entity =
                    find_entity_by_bits(app.world(), params.entity_bits).ok_or_else(|| {
                        CtlError::new(
                            CtlErrorCode::EntityNotFound,
                            format!("entity {} does not exist", params.entity_bits),
                        )
                        .with_data(serde_json::json!({ "entity_bits": params.entity_bits }))
                    })?;
                let snapshot = self
                    .inspector
                    .registry()
                    .inspect_entity(app.world(), entity)
                    .map_err(CtlError::from_inspector_error)?;
                Ok(CtlCommandResult::WorldInspectEntity(snapshot))
            }
            CtlCommand::WorldSetField(params) => {
                self.ensure_mutations_allowed("world.set_field")?;
                let response = self
                    .inspector
                    .execute_with_subsystems(
                        app,
                        HeadlessCommand::SetField {
                            entity_bits: params.entity_bits,
                            component: params.component,
                            field: params.field,
                            value: params.value,
                        },
                        &self.subsystems,
                    )
                    .map_err(CtlError::from_inspector_error)?;
                match response {
                    HeadlessResponse::FieldUpdated {
                        entity_bits,
                        component,
                        field,
                        previous,
                        current,
                    } => Ok(CtlCommandResult::WorldSetField(FieldUpdatedReply {
                        entity_bits,
                        component,
                        field,
                        previous,
                        current,
                    })),
                    _ => Err(CtlError::new(
                        CtlErrorCode::InternalError,
                        "unexpected headless response for world.set_field",
                    )),
                }
            }
            CtlCommand::WorldStepTicks(params) => {
                self.ensure_mutations_allowed("world.step_ticks")?;
                if params.ticks == 0 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidParams,
                        "world.step_ticks requires ticks >= 1",
                    ));
                }
                if params.ticks > self.config.max_step_ticks {
                    return Err(CtlError::new(
                        CtlErrorCode::StepLimitExceeded,
                        format!(
                            "requested {} ticks exceeds max_step_ticks limit of {}",
                            params.ticks, self.config.max_step_ticks
                        ),
                    )
                    .with_data(serde_json::json!({
                        "requested_ticks": params.ticks,
                        "max_step_ticks": self.config.max_step_ticks,
                    })));
                }
                let response = self
                    .inspector
                    .execute_with_subsystems(
                        app,
                        HeadlessCommand::StepFixedTicks {
                            ticks: params.ticks,
                        },
                        &self.subsystems,
                    )
                    .map_err(CtlError::from_inspector_error)?;
                match response {
                    HeadlessResponse::Stepped(report) => {
                        self.last_step_fixed_ticks = report.fixed_steps;
                        self.last_frame_dt_seconds = report.frame_budget.frame_dt_ms / 1000.0;
                        Ok(CtlCommandResult::WorldStepTicks(report))
                    }
                    _ => Err(CtlError::new(
                        CtlErrorCode::InternalError,
                        "unexpected headless response for world.step_ticks",
                    )),
                }
            }
            CtlCommand::InputInject(params) => {
                self.ensure_mutations_allowed("input.inject")?;
                let reply = self.apply_input_inject(app, params)?;
                Ok(CtlCommandResult::InputInject(reply))
            }
            CtlCommand::SnapshotHash => {
                let layered = self
                    .inspector
                    .compute_layered_world_hash_with_subsystems(app, &self.subsystems);
                let layered_hash = SerializedLayeredWorldHash::from_layered(&layered);
                let world_hash = layered_hash.world_hash.clone();
                Ok(CtlCommandResult::SnapshotHash(SnapshotHashReply {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    entity_count: app.world().len() as usize,
                    world_hash,
                    layered_hash,
                }))
            }
            CtlCommand::PerfTelemetry => {
                let sim_percentiles = app
                    .resources()
                    .get::<SimPerfRecorder>()
                    .map(|recorder| SerializedPerfPercentiles::from(recorder.percentiles()));
                let frame_budget =
                    FrameBudgetSummary::from_clock(app.clock(), self.last_frame_dt_seconds);
                let (profiler_enabled, dropped_spans) =
                    if let Some(ring) = app.resources().get::<FrameSpanRingBuffer>() {
                        (
                            Some(self.profiler_enabled),
                            Some(ring.diagnostics().dropped_spans),
                        )
                    } else {
                        (None, None)
                    };
                Ok(CtlCommandResult::PerfTelemetry(PerfTelemetryReply {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    entity_count: app.world().len() as usize,
                    frame_budget,
                    sim_percentiles,
                    commands_dispatched: self.commands_dispatched,
                    commands_failed: self.commands_failed,
                    last_step_fixed_ticks: self.last_step_fixed_ticks,
                    profiler_enabled,
                    dropped_spans,
                }))
            }
            CtlCommand::PerfFlamegraph(params) => {
                let reply = self.execute_perf_flamegraph(app, params)?;
                Ok(CtlCommandResult::PerfFlamegraph(reply))
            }
            CtlCommand::PerfBudgetReport(params) => {
                let reply = self.execute_perf_budget_report(app, params)?;
                Ok(CtlCommandResult::PerfBudgetReport(reply))
            }
            CtlCommand::PerfTraceExport(params) => {
                let reply = self.execute_perf_trace_export(app, params)?;
                Ok(CtlCommandResult::PerfTraceExport(reply))
            }
            CtlCommand::PerfProfilerControl(params) => {
                let reply = self.execute_perf_profiler_control(app, params)?;
                Ok(CtlCommandResult::PerfProfilerControl(reply))
            }
            CtlCommand::TimeMachineStatus => Ok(CtlCommandResult::TimeMachineStatus(
                self.time_machine.status(app),
            )),
            CtlCommand::TimeMachineSnapshot(_) => {
                let reply =
                    self.time_machine
                        .capture_snapshot(app, &self.inspector, &self.subsystems)?;
                Ok(CtlCommandResult::TimeMachineSnapshot(reply))
            }
            CtlCommand::TimeMachineSeek(params) => {
                self.ensure_mutations_allowed("time_machine.seek")?;
                let reply =
                    self.time_machine
                        .seek(app, &self.inspector, &mut self.subsystems, params)?;
                Ok(CtlCommandResult::TimeMachineSeek(reply))
            }
            CtlCommand::TimeMachineStep(params) => {
                self.ensure_mutations_allowed("time_machine.step")?;
                if params.ticks == 0 {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidParams,
                        "time_machine.step requires ticks >= 1",
                    ));
                }
                if params.ticks > self.config.max_step_ticks {
                    return Err(CtlError::new(
                        CtlErrorCode::StepLimitExceeded,
                        format!(
                            "requested {} ticks exceeds max_step_ticks limit of {}",
                            params.ticks, self.config.max_step_ticks
                        ),
                    )
                    .with_data(serde_json::json!({
                        "requested_ticks": params.ticks,
                        "max_step_ticks": self.config.max_step_ticks,
                    })));
                }
                let reply = self.time_machine.step_ticks(
                    app,
                    &self.inspector,
                    &self.subsystems,
                    params.ticks,
                    params.capture_keyframe,
                )?;
                self.last_step_fixed_ticks = reply.stepped_ticks;
                self.last_frame_dt_seconds = app.clock().fixed_dt();
                Ok(CtlCommandResult::TimeMachineStep(reply))
            }
            CtlCommand::TimeMachineBranch(params) => {
                self.ensure_mutations_allowed("time_machine.branch")?;
                let reply =
                    self.time_machine
                        .branch(app, &self.inspector, &mut self.subsystems, params)?;
                Ok(CtlCommandResult::TimeMachineBranch(reply))
            }
            CtlCommand::TimeMachineDiff(params) => {
                let reply = self.time_machine.diff(params)?;
                Ok(CtlCommandResult::TimeMachineDiff(reply))
            }
            CtlCommand::AnimGraphInspect(params) => {
                let reply = self.handle_anim_graph_inspect(params)?;
                Ok(CtlCommandResult::AnimGraphInspect(reply))
            }
            CtlCommand::AnimGraphSetParam(params) => {
                self.ensure_mutations_allowed("anim_graph.set_param")?;
                let reply = self.handle_anim_graph_set_param(params)?;
                Ok(CtlCommandResult::AnimGraphSetParam(reply))
            }
            CtlCommand::AnimGraphValidate(params) => {
                let reply = Self::handle_anim_graph_validate(params)?;
                Ok(CtlCommandResult::AnimGraphValidate(reply))
            }
            CtlCommand::EventBpTraceTick(params) => {
                let reply = self.handle_event_bp_trace_tick(params);
                Ok(CtlCommandResult::EventBpTraceTick(reply))
            }
        }
    }

    fn ensure_mutations_allowed(&self, method: &str) -> Result<(), CtlError> {
        if !self.config.allow_world_mutations {
            return Err(CtlError::new(
                CtlErrorCode::MutationDisabled,
                format!("method `{method}` is disabled in read-only live_ctl mode"),
            ));
        }
        Ok(())
    }

    fn handle_anim_graph_inspect(
        &self,
        params: AnimGraphInspectParams,
    ) -> Result<AnimGraphInspectReply, CtlError> {
        let Some(state) = self.anim_graph_states.get(&params.entity_bits) else {
            return Err(CtlError::new(
                CtlErrorCode::EntityNotFound,
                format!(
                    "no AnimGraph runtime state registered for entity {}",
                    params.entity_bits
                ),
            ));
        };
        let total = state.recent_events.len();
        let start = total.saturating_sub(ANIM_GRAPH_INSPECT_MAX_RECENT_EVENTS);
        Ok(AnimGraphInspectReply {
            entity_bits: state.entity_bits,
            graph_id: state.graph_id.clone(),
            structure_hash: state.structure_hash.clone(),
            params: state.params.clone(),
            machines: state.machines.clone(),
            active_notifies: state.active_notifies.clone(),
            recent_events: state.recent_events[start..].to_vec(),
        })
    }

    fn handle_anim_graph_set_param(
        &mut self,
        params: AnimGraphSetParamParams,
    ) -> Result<AnimGraphSetParamReply, CtlError> {
        if params.param_name.trim().is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "anim_graph.set_param param_name must not be empty",
            ));
        }
        if !params.value.is_finite() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "anim_graph.set_param value contains non-finite float",
            ));
        }
        let Some(state) = self.anim_graph_states.get_mut(&params.entity_bits) else {
            return Err(CtlError::new(
                CtlErrorCode::EntityNotFound,
                format!(
                    "no AnimGraph runtime state registered for entity {}",
                    params.entity_bits
                ),
            ));
        };
        let sanitized = params.value.sanitized();
        if let Some(existing) = state.params.get(&params.param_name)
            && existing.kind() != sanitized.kind()
        {
            return Err(CtlError::new(
                CtlErrorCode::FieldError,
                format!(
                    "parameter `{}` expects {:?}, got {:?}",
                    params.param_name,
                    existing.kind(),
                    sanitized.kind()
                ),
            ));
        }
        let previous_value = state.params.insert(params.param_name.clone(), sanitized);
        Ok(AnimGraphSetParamReply {
            entity_bits: params.entity_bits,
            param_name: params.param_name,
            previous_value,
            current_value: sanitized,
        })
    }

    fn handle_anim_graph_validate(
        params: AnimGraphValidateParams,
    ) -> Result<AnimGraphValidateReply, CtlError> {
        if params.ron_source.trim().is_empty() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "anim_graph.validate ron_source must not be empty",
            ));
        }
        let kind = params.asset_kind.unwrap_or_else(|| {
            if params.ron_source.contains("EventBlueprintAssetDef")
                || params.ron_source.contains("blueprint_id")
            {
                GraphAssetKind::EventBlueprint
            } else {
                GraphAssetKind::AnimGraph
            }
        });
        let summary = match kind {
            GraphAssetKind::AnimGraph => validate_anim_graph_ron(&params.ron_source),
            GraphAssetKind::EventBlueprint => validate_event_blueprint_ron(&params.ron_source),
        };
        Ok(AnimGraphValidateReply {
            asset_kind: summary.asset_kind,
            asset_id: summary.asset_id,
            structure_hash: summary.structure_hash,
            valid: summary.valid,
            error_count: summary.error_count,
            warning_count: summary.warning_count,
            diagnostics: summary.diagnostics,
        })
    }

    fn handle_event_bp_trace_tick(&self, params: EventBpTraceTickParams) -> EventBpTraceTickReply {
        let mut entries: Vec<LiveEventBpTraceEntry> = self
            .event_bp_traces
            .get(&params.sim_tick)
            .into_iter()
            .flatten()
            .filter(|e| params.entity_bits.is_none_or(|bits| e.entity_bits == bits))
            .cloned()
            .collect();
        entries.sort_by(|a, b| {
            (a.entity_bits, a.rule_id.as_str()).cmp(&(b.entity_bits, b.rule_id.as_str()))
        });
        let total_commands = entries.iter().map(|e| e.emitted_commands.len()).sum();
        let cascade_truncated = entries.iter().any(|e| e.cascade_truncated);
        EventBpTraceTickReply {
            sim_tick: params.sim_tick,
            entity_bits: params.entity_bits,
            entry_count: entries.len(),
            total_commands,
            cascade_truncated,
            entries,
        }
    }

    fn apply_input_inject(
        &mut self,
        app: &mut EngineApp,
        params: InputInjectParams,
    ) -> Result<InputInjectReply, CtlError> {
        if let Some([x, y]) = params.move_axis
            && (!x.is_finite() || !y.is_finite())
        {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "input.inject move_axis components must be finite",
            ));
        }
        if let Some([x, y]) = params.aim_dir
            && (!x.is_finite() || !y.is_finite())
        {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "input.inject aim_dir components must be finite",
            ));
        }
        if params.clear_aim_dir && params.aim_dir.is_some() {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "input.inject cannot set both aim_dir and clear_aim_dir=true",
            ));
        }

        let mut next_state = if params.reset {
            InputState::default()
        } else {
            app.resources()
                .get::<InputState>()
                .copied()
                .unwrap_or_default()
        };

        if let Some([x, y]) = params.move_axis {
            next_state.move_axis = Vec2::new(normalize_zero_f32(x), normalize_zero_f32(y));
        }
        if params.clear_aim_dir {
            next_state.aim_dir = None;
        } else if let Some([x, y]) = params.aim_dir {
            next_state.aim_dir = Some(Vec2::new(normalize_zero_f32(x), normalize_zero_f32(y)));
        }
        if let Some(pause) = params.pause_pressed {
            next_state.pause_pressed = pause;
        }
        if let Some(confirm) = params.confirm_pressed {
            next_state.confirm_pressed = confirm;
        }

        app.insert_resource(next_state);
        let input_hash_bytes = hash_input_state(&next_state);
        self.subsystems.input_hash = input_hash_bytes;

        Ok(InputInjectReply::from_state(
            app.tick(),
            &next_state,
            hash_to_hex(&input_hash_bytes),
        ))
    }

    fn execute_perf_flamegraph(
        &self,
        app: &EngineApp,
        params: PerfFlamegraphParams,
    ) -> Result<PerfFlamegraphReply, CtlError> {
        let stage_filter = match params.stage_filter {
            Some(names) => Some(parse_stage_filter(&names)?),
            None => self.profiler_stage_filter.clone(),
        };

        let frame_budget = FrameBudgetSummary::from_clock(app.clock(), self.last_frame_dt_seconds);
        let budget_us = ((f64::from(app.clock().fixed_dt()) * 1_000_000.0).round() as u64).max(1);

        let query = FlamegraphQuery {
            last_n_frames: params.last_n_frames,
            frame_range: params.frame_range.map(|[a, b]| (a, b)),
            stage_filter,
            min_duration_us: params.min_duration_us.max(self.profiler_min_duration_us),
            max_depth: params
                .max_depth
                .min(self.profiler_max_depth)
                .clamp(1, MAX_SPAN_DEPTH),
            top_k_hotspots: params.top_k_hotspots,
            include_folded_stacks: params.include_folded_stacks,
            include_frame_trees: params.include_frame_trees,
            spike_config: SpikeDetectionConfig {
                frame_budget_us: budget_us,
                ..SpikeDetectionConfig::default()
            },
        };

        let mut reply = if let Some(ring) = app.resources().get::<FrameSpanRingBuffer>() {
            let report = build_flamegraph_report(ring, &query);
            let node_tree = if params.include_node_tree {
                aggregate_flamegraph_nodes(ring, &query)
            } else {
                Vec::new()
            };
            let stage_totals_us: BTreeMap<String, SerializedPerfPercentiles> = report
                .stage_totals_us
                .iter()
                .map(|(stage, pct)| {
                    (
                        stage.as_str().to_owned(),
                        SerializedPerfPercentiles::from(*pct),
                    )
                })
                .collect();

            PerfFlamegraphReply {
                protocol_schema_version: CHROME_TRACE_SCHEMA_VERSION,
                tick: app.tick(),
                frame_count: app.frame_count(),
                captured_frames: report.captured_frames,
                frame_index_range: report.frame_index_range.map(|(a, b)| [a, b]),
                dropped_spans: report.dropped_spans,
                truncated: report.max_depth_truncated > 0,
                frame_budget,
                stage_totals_us,
                hotspots: report
                    .hotspots
                    .iter()
                    .map(SerializedHotspotEntry::from)
                    .collect(),
                folded_stacks: report
                    .folded_stacks
                    .iter()
                    .map(SerializedFoldedStackEntry::from)
                    .collect(),
                spike_frames: report
                    .spike_frames
                    .iter()
                    .map(SerializedSpikeFrame::from)
                    .collect(),
                node_tree,
                frames: report
                    .frames
                    .iter()
                    .map(SerializedFlameFrameTree::from)
                    .collect(),
            }
        } else {
            PerfFlamegraphReply {
                protocol_schema_version: CHROME_TRACE_SCHEMA_VERSION,
                tick: app.tick(),
                frame_count: app.frame_count(),
                captured_frames: 0,
                frame_index_range: None,
                dropped_spans: 0,
                truncated: false,
                frame_budget,
                stage_totals_us: BTreeMap::new(),
                hotspots: Vec::new(),
                folded_stacks: Vec::new(),
                spike_frames: Vec::new(),
                node_tree: Vec::new(),
                frames: Vec::new(),
            }
        };

        enforce_flamegraph_inline_budget(&mut reply, self.profiler_max_inline_bytes);
        Ok(reply)
    }

    fn execute_perf_budget_report(
        &self,
        app: &EngineApp,
        params: PerfBudgetReportParams,
    ) -> Result<PerfBudgetReportReply, CtlError> {
        if params.last_n_frames == 0 {
            return Err(CtlError::new(
                CtlErrorCode::InvalidParams,
                "perf.budget_report requires last_n_frames >= 1",
            ));
        }

        let baselines: Vec<PerfBudgetBaseline> = match params.baselines {
            Some(overrides) => overrides.iter().map(|b| b.to_core()).collect(),
            None => self.profiler_baselines.clone(),
        };

        let query = FlamegraphQuery {
            last_n_frames: Some(params.last_n_frames),
            frame_range: None,
            stage_filter: None,
            min_duration_us: 0,
            max_depth: MAX_SPAN_DEPTH,
            top_k_hotspots: usize::MAX,
            include_folded_stacks: false,
            include_frame_trees: false,
            spike_config: SpikeDetectionConfig::default(),
        };

        let (captured_frames, frame_index_range, metrics) =
            if let Some(ring) = app.resources().get::<FrameSpanRingBuffer>() {
                let report = build_flamegraph_report(ring, &query);
                let evals = evaluate_report_budgets(&report, &baselines);
                let entries = evals
                    .into_iter()
                    .zip(baselines.iter())
                    .map(|(eval, baseline)| {
                        let (verdict, regression_pct, reason) = match eval.verdict {
                            BudgetVerdict::Pass => (PerfBudgetVerdictKind::Pass, None, None),
                            BudgetVerdict::Warn { regression_pct } => (
                                PerfBudgetVerdictKind::Warn,
                                Some((regression_pct * 100.0).round() / 100.0),
                                None,
                            ),
                            BudgetVerdict::Fail { reason } => {
                                let pct = if baseline.baseline_p95_us > 0
                                    && eval.measured.p95_us > baseline.baseline_p95_us
                                {
                                    let delta =
                                        (eval.measured.p95_us - baseline.baseline_p95_us) as f64;
                                    let base = baseline.baseline_p95_us as f64;
                                    Some(((delta * 100.0 / base) * 100.0).round() / 100.0)
                                } else {
                                    None
                                };
                                (PerfBudgetVerdictKind::Fail, pct, Some(reason))
                            }
                        };
                        PerfBudgetMetricEntry {
                            metric_name: eval.metric_name,
                            measured: SerializedPerfPercentiles::from(eval.measured),
                            baseline_p95_us: baseline.baseline_p95_us,
                            hard_max_p95_us: baseline.hard_max_p95_us,
                            warn_regression_pct: baseline.warn_regression_pct,
                            fail_regression_pct: baseline.fail_regression_pct,
                            verdict,
                            regression_pct,
                            reason,
                        }
                    })
                    .collect();
                (
                    report.captured_frames,
                    report.frame_index_range.map(|(a, b)| [a, b]),
                    entries,
                )
            } else {
                (0, None, Vec::new())
            };

        let alloc_budget = app
            .resources()
            .get::<AllocBudgetReport>()
            .map(SerializedAllocBudgetReport::from);

        let mut overall_verdict = metrics
            .iter()
            .map(|m| m.verdict)
            .max()
            .unwrap_or(PerfBudgetVerdictKind::Pass);
        if let Some(alloc) = &alloc_budget
            && !alloc.within_budget
        {
            overall_verdict = PerfBudgetVerdictKind::Fail;
        }

        Ok(PerfBudgetReportReply {
            protocol_schema_version: CHROME_TRACE_SCHEMA_VERSION,
            tick: app.tick(),
            frame_count: app.frame_count(),
            captured_frames,
            frame_index_range,
            overall_verdict,
            metrics,
            alloc_budget,
        })
    }

    fn execute_perf_trace_export(
        &self,
        app: &EngineApp,
        params: PerfTraceExportParams,
    ) -> Result<PerfTraceExportReply, CtlError> {
        let config = ChromeTraceExportConfig {
            last_n_frames: params.last_n_frames,
            frame_range: params.frame_range.map(|[a, b]| (a, b)),
            fixed_dt_ms: f64::from(app.clock().fixed_dt()) * 1_000.0,
            entity_count: app.world().len() as usize,
            ..ChromeTraceExportConfig::default()
        };

        let output = if let Some(ring) = app.resources().get::<FrameSpanRingBuffer>() {
            ChromeTraceExporter::export(ring, &config)
        } else {
            let empty_ring = FrameSpanRingBuffer::new(FrameRingConfig {
                max_frames: 1,
                max_spans_per_frame: 1,
                max_total_spans: 1,
                max_interned_names: 2,
            });
            ChromeTraceExporter::export(&empty_ring, &config)
        }
        .map_err(CtlError::from_inspector_error)?;

        match params.mode {
            TraceExportMode::Inline => {
                if output.bytes > self.profiler_max_inline_bytes {
                    return Err(CtlError::new(
                        CtlErrorCode::FrameTooLarge,
                        format!(
                            "chrome trace payload ({} bytes) exceeds inline limit of {} bytes",
                            output.bytes, self.profiler_max_inline_bytes
                        ),
                    )
                    .with_data(serde_json::json!({
                        "bytes": output.bytes,
                        "max_inline_bytes": self.profiler_max_inline_bytes,
                        "event_count": output.event_count,
                        "suggestion": "reduce last_n_frames or use mode=\"file\" with an allowed export path",
                    })));
                }
                Ok(PerfTraceExportReply {
                    protocol_schema_version: CHROME_TRACE_SCHEMA_VERSION,
                    format: params.format,
                    mode: params.mode,
                    captured_frames: output.captured_frames,
                    frame_index_range: output.frame_index_range,
                    event_count: output.event_count,
                    bytes: output.bytes,
                    sha256: output.sha256,
                    trace_json: Some(output.json),
                    output_path: None,
                })
            }
            TraceExportMode::File => {
                let base_dir = self.profiler_export_dir.as_deref().ok_or_else(|| {
                    CtlError::new(
                        CtlErrorCode::InvalidParams,
                        "perf.trace_export mode=\"file\" requires an authorized profiler_export_dir on LiveCtlDispatcher",
                    )
                })?;
                let rel_raw = params.output_path.as_deref().ok_or_else(|| {
                    CtlError::new(
                        CtlErrorCode::InvalidParams,
                        "perf.trace_export mode=\"file\" requires a non-empty output_path",
                    )
                })?;
                let safe_rel = validate_relative_export_path(rel_raw)?;
                let target_path = base_dir.join(&safe_rel);
                if let Some(parent) = target_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|err| {
                        CtlError::new(
                            CtlErrorCode::InternalError,
                            format!("failed to create trace export directory: {err}"),
                        )
                    })?;
                }
                std::fs::write(&target_path, output.json.as_bytes()).map_err(|err| {
                    CtlError::new(
                        CtlErrorCode::InternalError,
                        format!("failed to write chrome trace file: {err}"),
                    )
                })?;

                Ok(PerfTraceExportReply {
                    protocol_schema_version: CHROME_TRACE_SCHEMA_VERSION,
                    format: params.format,
                    mode: params.mode,
                    captured_frames: output.captured_frames,
                    frame_index_range: output.frame_index_range,
                    event_count: output.event_count,
                    bytes: output.bytes,
                    sha256: output.sha256,
                    trace_json: None,
                    output_path: Some(target_path.to_string_lossy().into_owned()),
                })
            }
        }
    }

    fn execute_perf_profiler_control(
        &mut self,
        app: &mut EngineApp,
        params: PerfProfilerControlParams,
    ) -> Result<PerfProfilerControlReply, CtlError> {
        match params.action {
            ProfilerControlAction::Status => {}
            ProfilerControlAction::Enable => {
                self.ensure_mutations_allowed("perf.profiler_control")?;
                self.profiler_enabled = true;
            }
            ProfilerControlAction::Disable => {
                self.ensure_mutations_allowed("perf.profiler_control")?;
                self.profiler_enabled = false;
            }
            ProfilerControlAction::Clear => {
                self.ensure_mutations_allowed("perf.profiler_control")?;
                if let Some(ring) = app.resources_mut().get_mut::<FrameSpanRingBuffer>() {
                    ring.clear();
                }
            }
            ProfilerControlAction::SetFilter => {
                self.ensure_mutations_allowed("perf.profiler_control")?;
                if params.clear_filter {
                    self.profiler_stage_filter = None;
                    self.profiler_min_duration_us = 0;
                    self.profiler_max_depth = MAX_SPAN_DEPTH;
                }
                if let Some(names) = params.stage_filter {
                    self.profiler_stage_filter = Some(parse_stage_filter(&names)?);
                }
                if let Some(min_us) = params.min_duration_us {
                    self.profiler_min_duration_us = min_us;
                }
                if let Some(depth) = params.max_depth {
                    if depth == 0 {
                        return Err(CtlError::new(
                            CtlErrorCode::InvalidParams,
                            "perf.profiler_control max_depth must be >= 1",
                        ));
                    }
                    self.profiler_max_depth = depth.min(MAX_SPAN_DEPTH);
                }
            }
        }

        let (ring_attached, diag) = if let Some(ring) = app.resources().get::<FrameSpanRingBuffer>()
        {
            (true, ring.diagnostics())
        } else {
            (false, unbound_engine_core::ProfilerDiagnostics::default())
        };

        let stage_filter = self.profiler_stage_filter.as_ref().map(|stages| {
            stages
                .iter()
                .map(|stage| stage.as_str().to_owned())
                .collect()
        });

        Ok(PerfProfilerControlReply {
            enabled: self.profiler_enabled,
            ring_attached,
            captured_frames: diag.captured_frames,
            live_spans: diag.live_spans,
            evicted_frames: diag.evicted_frames,
            dropped_spans: diag.dropped_spans,
            max_depth_truncated: diag.max_depth_truncated,
            stage_filter,
            min_duration_us: self.profiler_min_duration_us,
            max_depth: self.profiler_max_depth,
        })
    }
}

fn parse_stage_filter(names: &[String]) -> Result<BTreeSet<Stage>, CtlError> {
    let mut set = BTreeSet::new();
    for name in names {
        let stage = parse_stage_name(name).ok_or_else(|| {
            CtlError::new(
                CtlErrorCode::InvalidParams,
                format!("unknown stage `{name}` in stage_filter"),
            )
            .with_data(serde_json::json!({ "stage": name }))
        })?;
        set.insert(stage);
    }
    Ok(set)
}

fn validate_relative_export_path(raw: &str) -> Result<PathBuf, CtlError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidParams,
            "trace export output_path must not be empty",
        ));
    }
    let path = Path::new(trimmed);
    if path.is_absolute() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidParams,
            "trace export output_path must be relative to profiler_export_dir",
        ));
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CtlError::new(
                    CtlErrorCode::InvalidParams,
                    format!("trace export output_path `{trimmed}` must not contain path traversal"),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(CtlError::new(
            CtlErrorCode::InvalidParams,
            "trace export output_path must contain a file name",
        ));
    }
    Ok(clean)
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn encode_command_result_into(
    id: &CtlRequestId,
    result: &CtlCommandResult,
    codec: &NdjsonCodec,
    out: &mut Vec<u8>,
) -> Result<(), CtlError> {
    match result {
        CtlCommandResult::Ping(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::Capabilities(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::WorldSummary(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::WorldQueryEntities(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::WorldInspectEntity(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::WorldSetField(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::WorldStepTicks(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::InputInject(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::SnapshotHash(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::PerfTelemetry(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::PerfFlamegraph(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::PerfBudgetReport(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::PerfTraceExport(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::PerfProfilerControl(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineStatus(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineSnapshot(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineSeek(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineStep(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineBranch(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::TimeMachineDiff(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::AnimGraphInspect(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::AnimGraphSetParam(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::AnimGraphValidate(v) => codec.encode_ok_response_into(id, v, out),
        CtlCommandResult::EventBpTraceTick(v) => codec.encode_ok_response_into(id, v, out),
    }
}

fn enforce_flamegraph_inline_budget(reply: &mut PerfFlamegraphReply, max_bytes: usize) {
    let encoded_len = |r: &PerfFlamegraphReply| {
        let mut counter = CountingWriter(0);
        if serde_json::to_writer(&mut counter, r).is_ok() {
            counter.0
        } else {
            usize::MAX
        }
    };
    if encoded_len(reply) <= max_bytes {
        return;
    }

    if !reply.frames.is_empty() {
        reply.frames.clear();
        reply.truncated = true;
        if encoded_len(reply) <= max_bytes {
            return;
        }
    }

    if !reply.node_tree.is_empty() {
        reply.node_tree.clear();
        reply.truncated = true;
        if encoded_len(reply) <= max_bytes {
            return;
        }
    }

    while !reply.folded_stacks.is_empty() && encoded_len(reply) > max_bytes {
        let next_len = reply.folded_stacks.len() / 2;
        reply.folded_stacks.truncate(next_len);
        reply.truncated = true;
    }

    while !reply.hotspots.is_empty() && encoded_len(reply) > max_bytes {
        let next_len = reply.hotspots.len() / 2;
        reply.hotspots.truncate(next_len);
        reply.truncated = true;
    }
}

#[must_use]
fn hash_input_state(state: &InputState) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"unbound-live-ctl-input-v1");
    hasher.update(&canonical_f32_bits(state.move_axis.x).to_le_bytes());
    hasher.update(&canonical_f32_bits(state.move_axis.y).to_le_bytes());
    if let Some(aim) = state.aim_dir {
        hasher.update(&[1]);
        hasher.update(&canonical_f32_bits(aim.x).to_le_bytes());
        hasher.update(&canonical_f32_bits(aim.y).to_le_bytes());
    } else {
        hasher.update(&[0]);
    }
    hasher.update(&[u8::from(state.pause_pressed)]);
    hasher.update(&[u8::from(state.confirm_pressed)]);
    *hasher.finalize().as_bytes()
}
