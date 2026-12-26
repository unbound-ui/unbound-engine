use unbound_engine_core::{
    EngineApp, InputState, SimPerfRecorder, TimeMachineError, TimelineConfig, Vec2,
    canonical_f32_bits, hash_to_hex,
};

use crate::live_ctl::codec::NdjsonCodec;
use crate::live_ctl::protocol::{
    CapabilitiesReply, CtlCommand, CtlCommandResult, CtlError, CtlErrorCode, CtlRequest,
    CtlRequestId, CtlResponse, FieldUpdatedReply, InputInjectParams, InputInjectReply,
    LIVE_CTL_JSONRPC_VERSION, LIVE_CTL_PROTOCOL_VERSION, LIVE_CTL_SUPPORTED_METHODS,
    PerfTelemetryReply, PingReply, SerializedPerfPercentiles, SnapshotHashReply,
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
                Ok(CtlCommandResult::PerfTelemetry(PerfTelemetryReply {
                    tick: app.tick(),
                    frame_count: app.frame_count(),
                    entity_count: app.world().len() as usize,
                    frame_budget,
                    sim_percentiles,
                    commands_dispatched: self.commands_dispatched,
                    commands_failed: self.commands_failed,
                    last_step_fixed_ticks: self.last_step_fixed_ticks,
                }))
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
