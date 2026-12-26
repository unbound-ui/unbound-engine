use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{ComponentData, SerializedFieldValue};
use unbound_engine_core::{
    DeterministicRng, EngineApp, EvictionPolicy, FixedTimestepClock, HashLayer, InputState,
    KeyframeSnapshot, LayerSnapshotBlob, LayeredWorldHash, SnapshotTimeline, TimeMachineDriver,
    TimeMachineError, TimelineConfig, Vec2, canonical_f32_bits, canonical_f64_bits,
    diff_snapshot_timelines, hash_rng_clock,
};

use crate::live_ctl::protocol::{
    CtlError, CtlErrorCode, TimeMachineBranchParams, TimeMachineBranchReply, TimeMachineDiffParams,
    TimeMachineDiffReply, TimeMachineSeekParams, TimeMachineSeekReply, TimeMachineSnapshotReply,
    TimeMachineStatusReply, TimeMachineStepReply,
};
use crate::protocol::{HeadlessInspector, SerializedLayeredWorldHash, SubsystemHashes};
use crate::registry::{InspectorComponentRegistry, SnapshotFieldKind, find_entity_by_bits};

pub const DEFAULT_TM_KEYFRAME_INTERVAL: u64 = 10;
pub const DEFAULT_TM_MAX_KEYFRAMES: usize = 64;
pub const DEFAULT_TM_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

#[must_use]
pub const fn default_live_ctl_timeline_config() -> TimelineConfig {
    TimelineConfig::new(
        DEFAULT_TM_KEYFRAME_INTERVAL,
        DEFAULT_TM_MAX_KEYFRAMES,
        DEFAULT_TM_MAX_MEMORY_BYTES,
        EvictionPolicy::RingOldest,
        true,
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SerializedInputState {
    move_axis: [f32; 2],
    aim_dir: Option<[f32; 2]>,
    pause_pressed: bool,
    confirm_pressed: bool,
}

impl From<InputState> for SerializedInputState {
    fn from(state: InputState) -> Self {
        Self {
            move_axis: [state.move_axis.x, state.move_axis.y],
            aim_dir: state.aim_dir.map(|v| [v.x, v.y]),
            pause_pressed: state.pause_pressed,
            confirm_pressed: state.confirm_pressed,
        }
    }
}

impl From<SerializedInputState> for InputState {
    fn from(value: SerializedInputState) -> Self {
        Self {
            move_axis: Vec2::new(value.move_axis[0], value.move_axis[1]),
            aim_dir: value.aim_dir.map(|[x, y]| Vec2::new(x, y)),
            pause_pressed: value.pause_pressed,
            confirm_pressed: value.confirm_pressed,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecordedTickInput {
    input: Option<SerializedInputState>,
    input_hash: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EcsSnapshotPayload {
    entities: BTreeMap<u64, BTreeMap<String, ComponentData>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RngClockSnapshotPayload {
    tick: u64,
    rng_state: Option<u64>,
    fixed_dt_bits: u32,
    max_frame_dt_bits: u32,
    time_scale_bits: u32,
    accumulator_bits: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InputSnapshotPayload {
    input: Option<SerializedInputState>,
    input_hash: [u8; 32],
}

#[derive(Debug)]
pub struct LiveCtlTimeMachine {
    branches: BTreeMap<u64, SnapshotTimeline>,
    active_branch_id: u64,
    next_branch_id: u64,
    clock_anchors: BTreeMap<(u64, [u8; 32]), FixedTimestepClock>,
}

impl Default for LiveCtlTimeMachine {
    fn default() -> Self {
        Self::with_default_config()
    }
}

impl LiveCtlTimeMachine {
    #[must_use]
    pub fn with_default_config() -> Self {
        let timeline = SnapshotTimeline::new(0, default_live_ctl_timeline_config())
            .expect("default live_ctl timeline config must be valid");
        let mut branches = BTreeMap::new();
        branches.insert(0, timeline);
        Self {
            branches,
            active_branch_id: 0,
            next_branch_id: 1,
            clock_anchors: BTreeMap::new(),
        }
    }

    pub fn new(config: TimelineConfig) -> Result<Self, TimeMachineError> {
        let timeline = SnapshotTimeline::new(0, config)?;
        let mut branches = BTreeMap::new();
        branches.insert(0, timeline);
        Ok(Self {
            branches,
            active_branch_id: 0,
            next_branch_id: 1,
            clock_anchors: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn active_branch_id(&self) -> u64 {
        self.active_branch_id
    }

    #[must_use]
    pub fn active_timeline(&self) -> &SnapshotTimeline {
        self.branches
            .get(&self.active_branch_id)
            .expect("active time machine branch must exist")
    }

    #[must_use]
    pub fn timeline(&self, branch_id: u64) -> Option<&SnapshotTimeline> {
        self.branches.get(&branch_id)
    }

    #[must_use]
    pub fn branch_ids(&self) -> Vec<u64> {
        self.branches.keys().copied().collect()
    }

    #[must_use]
    pub fn status(&self, app: &EngineApp) -> TimeMachineStatusReply {
        let active = self.active_timeline();
        let cfg = active.config();
        TimeMachineStatusReply {
            active_branch_id: active.branch_id(),
            parent_branch_id: active.parent_branch_id(),
            forked_from_tick: active.forked_from_tick(),
            branch_ids: self.branch_ids(),
            current_tick: app.tick(),
            earliest_tick: active.earliest_tick(),
            latest_tick: active.latest_tick(),
            earliest_keyframe_tick: active.earliest_keyframe_tick(),
            latest_keyframe_tick: active.latest_keyframe_tick(),
            keyframe_count: active.keyframe_count(),
            recorded_tick_count: active.hash_timeline().len(),
            memory_bytes: active.memory_bytes(),
            max_memory_bytes: cfg.max_memory_bytes,
            max_keyframes: cfg.max_keyframes,
            keyframe_interval: cfg.keyframe_interval,
            evicted_count: active.evicted_count(),
        }
    }

    pub fn capture_snapshot(
        &mut self,
        app: &EngineApp,
        inspector: &HeadlessInspector,
        subsystems: &SubsystemHashes,
    ) -> Result<TimeMachineSnapshotReply, CtlError> {
        let tick = app.tick();
        let snapshot = capture_app_keyframe(app, inspector, subsystems, &mut self.clock_anchors)?;
        let snapshot_bytes = snapshot.estimated_bytes();
        let layered_hash = SerializedLayeredWorldHash::from_layered(&snapshot.world_hash);
        let world_hash = layered_hash.world_hash.clone();
        let branch_id = self.active_branch_id;
        let timeline = self
            .branches
            .get_mut(&branch_id)
            .expect("active time machine branch must exist");
        let eviction = timeline
            .record_keyframe(snapshot)
            .map_err(CtlError::from_time_machine_error)?;

        Ok(TimeMachineSnapshotReply {
            branch_id,
            tick,
            world_hash,
            layered_hash,
            snapshot_bytes,
            evicted_ticks: eviction.evicted_ticks,
            reclaimed_bytes: eviction.reclaimed_bytes,
            remaining_keyframes: eviction.remaining_keyframes,
            remaining_memory_bytes: eviction.remaining_memory_bytes,
        })
    }

    pub fn step_ticks(
        &mut self,
        app: &mut EngineApp,
        inspector: &HeadlessInspector,
        subsystems: &SubsystemHashes,
        ticks: u32,
        force_capture_keyframe: bool,
    ) -> Result<TimeMachineStepReply, CtlError> {
        let start_tick = app.tick();
        let branch_id = self.active_branch_id;
        let mut keyframes_captured = Vec::new();
        let mut evicted_ticks = Vec::new();

        let needs_initial_keyframe = self
            .branches
            .get(&branch_id)
            .expect("active time machine branch must exist")
            .keyframe_count()
            == 0;
        if needs_initial_keyframe {
            let initial_snapshot =
                capture_app_keyframe(app, inspector, subsystems, &mut self.clock_anchors)?;
            let timeline = self
                .branches
                .get_mut(&branch_id)
                .expect("active time machine branch must exist");
            let eviction = timeline
                .record_keyframe(initial_snapshot)
                .map_err(CtlError::from_time_machine_error)?;
            keyframes_captured.push(start_tick);
            evicted_ticks.extend(eviction.evicted_ticks);
        }

        if let Some(latest) = self
            .branches
            .get(&branch_id)
            .expect("active time machine branch must exist")
            .latest_tick()
            && start_tick < latest
        {
            return Err(CtlError::from_time_machine_error(
                TimeMachineError::NonMonotonicTick {
                    latest_tick: latest,
                    attempted_tick: start_tick.saturating_add(1),
                },
            ));
        }

        let mut last_layered = compute_time_machine_layered_hash(app, inspector, subsystems);

        for step_idx in 0..ticks {
            let next_tick = app.tick().saturating_add(1);
            let encoded_input = encode_recorded_input(app, subsystems)?;
            {
                let timeline = self
                    .branches
                    .get_mut(&branch_id)
                    .expect("active time machine branch must exist");
                timeline.record_input(next_tick, encoded_input);
            }

            app.step_fixed_ticks(1);
            let current_tick = app.tick();
            last_layered = compute_time_machine_layered_hash(app, inspector, subsystems);

            let should_capture = {
                let timeline = self
                    .branches
                    .get_mut(&branch_id)
                    .expect("active time machine branch must exist");
                timeline
                    .record_tick_hash(current_tick, last_layered)
                    .map_err(CtlError::from_time_machine_error)?;
                let is_last = step_idx + 1 == ticks;
                timeline.should_capture_keyframe(current_tick)
                    || (force_capture_keyframe && is_last)
            };

            if should_capture {
                let snapshot =
                    capture_app_keyframe(app, inspector, subsystems, &mut self.clock_anchors)?;
                let timeline = self
                    .branches
                    .get_mut(&branch_id)
                    .expect("active time machine branch must exist");
                let eviction = timeline
                    .record_keyframe(snapshot)
                    .map_err(CtlError::from_time_machine_error)?;
                keyframes_captured.push(current_tick);
                evicted_ticks.extend(eviction.evicted_ticks);
            }
        }

        let layered_hash = SerializedLayeredWorldHash::from_layered(&last_layered);
        let world_hash = layered_hash.world_hash.clone();

        Ok(TimeMachineStepReply {
            branch_id,
            start_tick,
            end_tick: app.tick(),
            stepped_ticks: ticks,
            keyframes_captured,
            evicted_ticks,
            world_hash,
            layered_hash,
        })
    }

    pub fn seek(
        &mut self,
        app: &mut EngineApp,
        inspector: &HeadlessInspector,
        subsystems: &mut SubsystemHashes,
        params: TimeMachineSeekParams,
    ) -> Result<TimeMachineSeekReply, CtlError> {
        let branch_id = params.branch_id.unwrap_or(self.active_branch_id);
        let Some(timeline) = self.branches.get(&branch_id) else {
            return Err(CtlError::new(
                CtlErrorCode::TimeMachineError,
                format!("time machine branch {branch_id} does not exist"),
            )
            .with_data(serde_json::json!({ "branch_id": branch_id })));
        };

        let mut driver = AppTimeMachineDriver {
            app,
            inspector,
            subsystems,
            clock_anchors: &mut self.clock_anchors,
        };
        let outcome = timeline
            .seek_to_tick(params.target_tick, &mut driver)
            .map_err(CtlError::from_time_machine_error)?;
        self.active_branch_id = branch_id;

        let layered_hash = SerializedLayeredWorldHash::from_layered(&outcome.verified_hash);
        let world_hash = layered_hash.world_hash.clone();
        Ok(TimeMachineSeekReply {
            branch_id,
            target_tick: outcome.target_tick,
            restored_from_keyframe_tick: outcome.restored_from_keyframe_tick,
            replayed_ticks: outcome.replayed_ticks,
            world_hash,
            layered_hash,
        })
    }

    pub fn branch(
        &mut self,
        app: &mut EngineApp,
        inspector: &HeadlessInspector,
        subsystems: &mut SubsystemHashes,
        params: TimeMachineBranchParams,
    ) -> Result<TimeMachineBranchReply, CtlError> {
        let source_branch_id = params.source_branch_id.unwrap_or(self.active_branch_id);
        let new_branch_id = match params.new_branch_id {
            Some(requested) => {
                if self.branches.contains_key(&requested) {
                    return Err(CtlError::new(
                        CtlErrorCode::InvalidParams,
                        format!("time machine branch {requested} already exists"),
                    )
                    .with_data(serde_json::json!({ "new_branch_id": requested })));
                }
                requested
            }
            None => {
                let mut candidate = self.next_branch_id;
                while self.branches.contains_key(&candidate) {
                    candidate = candidate.saturating_add(1);
                }
                candidate
            }
        };

        let Some(source_timeline) = self.branches.get(&source_branch_id) else {
            return Err(CtlError::new(
                CtlErrorCode::TimeMachineError,
                format!("time machine branch {source_branch_id} does not exist"),
            )
            .with_data(serde_json::json!({ "source_branch_id": source_branch_id })));
        };

        let mut driver = AppTimeMachineDriver {
            app,
            inspector,
            subsystems,
            clock_anchors: &mut self.clock_anchors,
        };
        let outcome = source_timeline
            .branch_takeover(params.fork_tick, new_branch_id, &mut driver)
            .map_err(CtlError::from_time_machine_error)?;

        let keyframe_count = outcome.branched_timeline.keyframe_count();
        self.branches
            .insert(outcome.branch_id, outcome.branched_timeline);
        self.active_branch_id = outcome.branch_id;
        if outcome.branch_id >= self.next_branch_id {
            self.next_branch_id = outcome.branch_id.saturating_add(1);
        }

        let layered_hash = SerializedLayeredWorldHash::from_layered(&outcome.seek.verified_hash);
        let world_hash = layered_hash.world_hash.clone();
        Ok(TimeMachineBranchReply {
            branch_id: outcome.branch_id,
            parent_branch_id: outcome.parent_branch_id,
            forked_from_tick: outcome.forked_from_tick,
            restored_from_keyframe_tick: outcome.seek.restored_from_keyframe_tick,
            replayed_ticks: outcome.seek.replayed_ticks,
            world_hash,
            layered_hash,
            keyframe_count,
        })
    }

    pub fn diff(&self, params: TimeMachineDiffParams) -> Result<TimeMachineDiffReply, CtlError> {
        let Some(expected) = self.branches.get(&params.expected_branch_id) else {
            return Err(CtlError::new(
                CtlErrorCode::TimeMachineError,
                format!(
                    "expected time machine branch {} does not exist",
                    params.expected_branch_id
                ),
            )
            .with_data(serde_json::json!({
                "expected_branch_id": params.expected_branch_id
            })));
        };
        let Some(actual) = self.branches.get(&params.actual_branch_id) else {
            return Err(CtlError::new(
                CtlErrorCode::TimeMachineError,
                format!(
                    "actual time machine branch {} does not exist",
                    params.actual_branch_id
                ),
            )
            .with_data(serde_json::json!({
                "actual_branch_id": params.actual_branch_id
            })));
        };

        let diff = diff_snapshot_timelines(expected, actual, params.strategy.into());
        Ok(TimeMachineDiffReply {
            expected_branch_id: params.expected_branch_id,
            actual_branch_id: params.actual_branch_id,
            status: diff.status.as_str().to_owned(),
            strategy: params.strategy,
            compared_ticks: diff.compared_ticks,
            probes: diff.probes,
            common_tick_range: diff.common_tick_range.map(|(a, b)| [a, b]),
            last_matching_tick: diff.last_matching_tick,
            first_divergent_tick: diff.first_divergent_tick,
            first_divergent_layer: diff.first_divergent_layer.map(|l| l.as_str().to_owned()),
            divergent_layers: diff
                .divergent_layer_names()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            divergent_mask: diff.divergent_mask,
            expected_hash: diff
                .expected_hash
                .as_ref()
                .map(SerializedLayeredWorldHash::from_layered),
            actual_hash: diff
                .actual_hash
                .as_ref()
                .map(SerializedLayeredWorldHash::from_layered),
        })
    }
}

struct AppTimeMachineDriver<'a> {
    app: &'a mut EngineApp,
    inspector: &'a HeadlessInspector,
    subsystems: &'a mut SubsystemHashes,
    clock_anchors: &'a mut BTreeMap<(u64, [u8; 32]), FixedTimestepClock>,
}

impl TimeMachineDriver for AppTimeMachineDriver<'_> {
    fn restore_keyframe(&mut self, snapshot: &KeyframeSnapshot) -> Result<(), TimeMachineError> {
        snapshot.verify_integrity(false)?;

        let ecs_blob =
            snapshot
                .layer_blob(HashLayer::Ecs)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Ecs,
                })?;
        let ecs_payload: EcsSnapshotPayload =
            serde_json::from_slice(&ecs_blob.payload).map_err(|err| {
                TimeMachineError::ParticipantDecodeFailed {
                    participant_name: "live_ctl_ecs".to_owned(),
                    detail: err.to_string(),
                }
            })?;

        let rng_blob =
            snapshot
                .layer_blob(HashLayer::RngClock)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::RngClock,
                })?;
        let rng_payload: RngClockSnapshotPayload = serde_json::from_slice(&rng_blob.payload)
            .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                participant_name: "live_ctl_rng_clock".to_owned(),
                detail: err.to_string(),
            })?;

        let input_blob =
            snapshot
                .layer_blob(HashLayer::Input)
                .ok_or(TimeMachineError::MissingLayerBlob {
                    tick: snapshot.tick,
                    layer: HashLayer::Input,
                })?;
        let input_payload: InputSnapshotPayload = serde_json::from_slice(&input_blob.payload)
            .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                participant_name: "live_ctl_input".to_owned(),
                detail: err.to_string(),
            })?;

        let physics_hash = decode_fixed_hash_blob(snapshot, HashLayer::Physics)?;
        let nav_hash = decode_fixed_hash_blob(snapshot, HashLayer::Nav)?;
        let animation_hash = decode_fixed_hash_blob(snapshot, HashLayer::Animation)?;

        let saved_clock = self
            .clock_anchors
            .get(&(snapshot.tick, snapshot.world_hash.rng_clock_hash))
            .copied()
            .ok_or_else(|| TimeMachineError::DriverError {
                tick: snapshot.tick,
                detail: format!("missing clock anchor for keyframe tick {}", snapshot.tick),
            })?;

        self.app.reset_pie_transient_state();
        *self.app.clock_mut() = saved_clock;

        if let Some(rng_state) = rng_payload.rng_state {
            self.app.insert_resource(DeterministicRng::new(rng_state));
        }

        if let Some(input) = input_payload.input {
            self.app.insert_resource(InputState::from(input));
        }

        self.subsystems.physics_hash = physics_hash;
        self.subsystems.nav_hash = nav_hash;
        self.subsystems.input_hash = input_payload.input_hash;
        self.subsystems.animation_hash = animation_hash;

        for (entity_bits, components) in &ecs_payload.entities {
            let entity = find_entity_by_bits(self.app.world(), *entity_bits).ok_or_else(|| {
                TimeMachineError::DriverError {
                    tick: snapshot.tick,
                    detail: format!(
                        "entity {entity_bits} from keyframe tick {} is no longer alive",
                        snapshot.tick
                    ),
                }
            })?;
            for (comp_name, data) in components {
                self.inspector
                    .registry()
                    .apply_component_data(self.app.world_mut(), entity, comp_name, data)
                    .map_err(|err| TimeMachineError::DriverError {
                        tick: snapshot.tick,
                        detail: err.to_string(),
                    })?;
            }
        }

        Ok(())
    }

    fn step_tick(
        &mut self,
        tick: u64,
        recorded_input: Option<&[u8]>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        if let Some(bytes) = recorded_input {
            let recorded: RecordedTickInput = serde_json::from_slice(bytes).map_err(|err| {
                TimeMachineError::ParticipantDecodeFailed {
                    participant_name: "live_ctl_input_tape".to_owned(),
                    detail: err.to_string(),
                }
            })?;
            if let Some(input) = recorded.input {
                self.app.insert_resource(InputState::from(input));
            }
            self.subsystems.input_hash = recorded.input_hash;
        }

        self.app.step_fixed_ticks(1);
        if self.app.tick() != tick {
            return Err(TimeMachineError::DriverError {
                tick,
                detail: format!(
                    "expected app tick {tick} after replay step, got {}",
                    self.app.tick()
                ),
            });
        }

        Ok(compute_time_machine_layered_hash(
            self.app,
            self.inspector,
            self.subsystems,
        ))
    }

    fn current_world_hash(&self) -> LayeredWorldHash {
        compute_time_machine_layered_hash(self.app, self.inspector, self.subsystems)
    }

    fn capture_keyframe(&mut self, tick: u64) -> Result<KeyframeSnapshot, TimeMachineError> {
        if self.app.tick() != tick {
            return Err(TimeMachineError::DriverError {
                tick,
                detail: format!(
                    "cannot capture keyframe at tick {tick} while app is at tick {}",
                    self.app.tick()
                ),
            });
        }
        capture_app_keyframe(
            self.app,
            self.inspector,
            self.subsystems,
            self.clock_anchors,
        )
        .map_err(|err| TimeMachineError::DriverError {
            tick,
            detail: err.message,
        })
    }
}

fn capture_app_keyframe(
    app: &EngineApp,
    inspector: &HeadlessInspector,
    subsystems: &SubsystemHashes,
    clock_anchors: &mut BTreeMap<(u64, [u8; 32]), FixedTimestepClock>,
) -> Result<KeyframeSnapshot, CtlError> {
    let tick = app.tick();
    let layered = compute_time_machine_layered_hash(app, inspector, subsystems);

    let mut entities = BTreeMap::new();
    let registered_components = inspector.registry().registered_components();
    for entity in app.world().entities_sorted() {
        let mut comp_map = BTreeMap::new();
        for comp_name in &registered_components {
            if let Ok(data) =
                inspector
                    .registry()
                    .export_component_data(app.world(), entity, comp_name)
            {
                comp_map.insert((*comp_name).to_owned(), data);
            }
        }
        entities.insert(entity.to_bits().get(), comp_map);
    }

    let ecs_bytes = serde_json::to_vec(&EcsSnapshotPayload { entities }).map_err(|err| {
        CtlError::new(
            CtlErrorCode::InternalError,
            format!("failed to encode ECS keyframe payload: {err}"),
        )
    })?;

    let clock = *app.clock();
    let rng_payload = RngClockSnapshotPayload {
        tick,
        rng_state: app
            .resources()
            .get::<DeterministicRng>()
            .map(DeterministicRng::state),
        fixed_dt_bits: clock.fixed_dt().to_bits(),
        max_frame_dt_bits: clock.max_frame_dt().to_bits(),
        time_scale_bits: clock.time_scale().to_bits(),
        accumulator_bits: clock.accumulator().to_bits(),
    };
    let rng_bytes = serde_json::to_vec(&rng_payload).map_err(|err| {
        CtlError::new(
            CtlErrorCode::InternalError,
            format!("failed to encode rng_clock keyframe payload: {err}"),
        )
    })?;

    let input_payload = InputSnapshotPayload {
        input: app
            .resources()
            .get::<InputState>()
            .copied()
            .map(SerializedInputState::from),
        input_hash: subsystems.input_hash,
    };
    let input_bytes = serde_json::to_vec(&input_payload).map_err(|err| {
        CtlError::new(
            CtlErrorCode::InternalError,
            format!("failed to encode input keyframe payload: {err}"),
        )
    })?;

    let mut layers = BTreeMap::new();
    let mut participant_hashes = BTreeMap::new();

    let blobs = [
        (HashLayer::Ecs, "live_ctl_ecs", ecs_bytes, layered.ecs_hash),
        (
            HashLayer::Physics,
            "live_ctl_physics",
            subsystems.physics_hash.to_vec(),
            layered.physics_hash,
        ),
        (
            HashLayer::Nav,
            "live_ctl_nav",
            subsystems.nav_hash.to_vec(),
            layered.nav_hash,
        ),
        (
            HashLayer::Input,
            "live_ctl_input",
            input_bytes,
            layered.input_hash,
        ),
        (
            HashLayer::RngClock,
            "live_ctl_rng_clock",
            rng_bytes,
            layered.rng_clock_hash,
        ),
        (
            HashLayer::Animation,
            "live_ctl_animation",
            subsystems.animation_hash.to_vec(),
            layered.animation_hash,
        ),
    ];

    for (layer, name, payload, state_hash) in blobs {
        participant_hashes.insert(name.to_owned(), state_hash);
        layers.insert(
            layer,
            LayerSnapshotBlob::with_explicit_hash(layer, name, payload, state_hash),
        );
    }

    clock_anchors.insert((tick, layered.rng_clock_hash), clock);

    Ok(KeyframeSnapshot::new(
        tick,
        layered,
        layers,
        participant_hashes,
    ))
}

fn encode_recorded_input(
    app: &EngineApp,
    subsystems: &SubsystemHashes,
) -> Result<Vec<u8>, CtlError> {
    let record = RecordedTickInput {
        input: app
            .resources()
            .get::<InputState>()
            .copied()
            .map(SerializedInputState::from),
        input_hash: subsystems.input_hash,
    };
    serde_json::to_vec(&record).map_err(|err| {
        CtlError::new(
            CtlErrorCode::InternalError,
            format!("failed to encode time machine input tape record: {err}"),
        )
    })
}

fn decode_fixed_hash_blob(
    snapshot: &KeyframeSnapshot,
    layer: HashLayer,
) -> Result<[u8; 32], TimeMachineError> {
    let blob = snapshot
        .layer_blob(layer)
        .ok_or(TimeMachineError::MissingLayerBlob {
            tick: snapshot.tick,
            layer,
        })?;
    if blob.payload.len() != 32 {
        return Err(TimeMachineError::ParticipantDecodeFailed {
            participant_name: blob.participant_name.clone(),
            detail: format!(
                "expected 32-byte hash blob, got {} bytes",
                blob.payload.len()
            ),
        });
    }
    let mut out = [0_u8; 32];
    out.copy_from_slice(&blob.payload);
    Ok(out)
}

fn compute_time_machine_layered_hash(
    app: &EngineApp,
    inspector: &HeadlessInspector,
    subsystems: &SubsystemHashes,
) -> LayeredWorldHash {
    let ecs_hash = compute_time_machine_ecs_hash(app, inspector.registry());
    let default_rng = DeterministicRng::new(0);
    let rng = app
        .resources()
        .get::<DeterministicRng>()
        .unwrap_or(&default_rng);
    let rng_clock_hash = hash_rng_clock(rng, app.clock());

    LayeredWorldHash::from_layers(
        ecs_hash,
        subsystems.physics_hash,
        subsystems.nav_hash,
        subsystems.input_hash,
        rng_clock_hash,
        subsystems.animation_hash,
    )
}

fn compute_time_machine_ecs_hash(
    app: &EngineApp,
    registry: &InspectorComponentRegistry,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&app.tick().to_le_bytes());

    let world = app.world();
    let entities = world.entities_sorted();
    hasher.update(&(entities.len() as u64).to_le_bytes());

    for entity in entities {
        if let Ok(snapshot) = registry.inspect_entity(world, entity) {
            hasher.update(&snapshot.entity_bits.to_le_bytes());
            if let Some(name) = &snapshot.name {
                hasher.update(&[1]);
                hasher.update(&(name.len() as u64).to_le_bytes());
                hasher.update(name.as_bytes());
            } else {
                hasher.update(&[0]);
            }
            if let Some(parent_bits) = snapshot.parent_bits {
                hasher.update(&[1]);
                hasher.update(&parent_bits.to_le_bytes());
            } else {
                hasher.update(&[0]);
            }
            hasher.update(&(snapshot.components.len() as u64).to_le_bytes());
            for comp in &snapshot.components {
                hasher.update(&(comp.name.len() as u64).to_le_bytes());
                hasher.update(comp.name.as_bytes());
                hasher.update(&(comp.fields.len() as u64).to_le_bytes());
                for field in &comp.fields {
                    hasher.update(&(field.name.len() as u64).to_le_bytes());
                    hasher.update(field.name.as_bytes());
                    hash_field_kind(&mut hasher, field.kind);
                    hash_field_value(&mut hasher, &field.value);
                }
            }
        }
    }

    *hasher.finalize().as_bytes()
}

fn hash_field_kind(hasher: &mut blake3::Hasher, kind: SnapshotFieldKind) {
    let tag: u8 = match kind {
        SnapshotFieldKind::Bool => 1,
        SnapshotFieldKind::I32 => 2,
        SnapshotFieldKind::I64 => 3,
        SnapshotFieldKind::U32 => 4,
        SnapshotFieldKind::U64 => 5,
        SnapshotFieldKind::Usize => 6,
        SnapshotFieldKind::F32 => 7,
        SnapshotFieldKind::F64 => 8,
        SnapshotFieldKind::String => 9,
        SnapshotFieldKind::Vec2 => 10,
        SnapshotFieldKind::Vec3 => 11,
        SnapshotFieldKind::Quat => 12,
    };
    hasher.update(&[tag]);
}

fn hash_field_value(hasher: &mut blake3::Hasher, value: &SerializedFieldValue) {
    match value {
        SerializedFieldValue::Bool(v) => {
            hasher.update(&[u8::from(*v)]);
        }
        SerializedFieldValue::I32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::I64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U32(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::U64(v) => {
            hasher.update(&v.to_le_bytes());
        }
        SerializedFieldValue::Usize(v) => {
            hasher.update(&(*v as u64).to_le_bytes());
        }
        SerializedFieldValue::F32(v) => {
            hasher.update(&canonical_f32_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::F64(v) => {
            hasher.update(&canonical_f64_bits(*v).to_le_bytes());
        }
        SerializedFieldValue::String(v) => {
            hasher.update(&(v.len() as u64).to_le_bytes());
            hasher.update(v.as_bytes());
        }
        SerializedFieldValue::Vec2(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Vec3(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Quat(v) => {
            for elem in v {
                hasher.update(&canonical_f32_bits(*elem).to_le_bytes());
            }
        }
        SerializedFieldValue::Enum { variant, fields } => {
            hasher.update(&(variant.len() as u64).to_le_bytes());
            hasher.update(variant.as_bytes());
            hasher.update(&(fields.len() as u64).to_le_bytes());
            for (k, v) in fields {
                hasher.update(&(k.len() as u64).to_le_bytes());
                hasher.update(k.as_bytes());
                hash_field_value(hasher, v);
            }
        }
    }
}
