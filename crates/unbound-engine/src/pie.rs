use std::collections::BTreeMap;

use unbound_engine_animation::{
    AnimatedSkeleton, TweenPlayer, animation_world_state_hash_blake3,
    capture_animation_world_snapshot_blob, restore_animation_world_snapshot_blob,
};
use unbound_engine_assets::ReloadDebounceQueue;
use unbound_engine_audio::{AudioError, AudioPieSnapshot, AudioService, AudioServiceConfig};
use unbound_engine_core::{
    Blake3Hasher, BranchTakeoverOutcome, CooldownPool, DeterministicRng, DirtyDomain, DirtySet,
    EngineApp, EvictionSummary, FixedTimestepClock, FsmEvent, FsmState, GameplayTagSet, HashLayer,
    KeyframeSnapshot, LayerSnapshotBlob, LayeredTimeScale, LayeredWorldHash, PieParticipant,
    SeekOutcome, SnapshotTimeline, SpatialHashGrid, SpatialHashGrid3D, StatSet, StateMachine,
    SubstepConfig, TimeMachineDriver, TimeMachineError, TimeMachineParticipant, TimeScale,
    TimelineConfig, TimerPool, Vec2, canonical_f32_bits, capture_keyframe_from_participants,
    hash_rng_clock, restore_keyframe_to_participants,
};
use unbound_engine_input::InputRuntime;
use unbound_engine_nav::{FlowFieldGrid, NavRuntime, StaggeredScheduler};
use unbound_engine_persist::SceneScopedPersistentRegistry;
use unbound_engine_physics::{PhysicsConfig, PhysicsWorld};
use unbound_engine_render::{
    DebugWireframeQueue, ExtractedCameras, FollowCameraRig, RenderDiagnosticsResource,
    RetainedR4RenderState, RetainedR5RenderState, RetainedRenderWorld, SkinMatrixPalette,
    SpringArmState, TargetLockCameraRig, ViewportBridge, VisibilityPolicy,
};
use unbound_engine_ui::{UiRuntime, UiRuntimePieSnapshot};

use crate::assembly::compute_ecs_layer_hash;
use crate::bridge::{ActivePromptGlyphState, AnimEventBridgeState};
use crate::mod_hot_reload::ModHotReloadCoordinator;
use crate::scene_manager::SceneManager;

const ALL_DIRTY_DOMAINS: [DirtyDomain; 7] = [
    DirtyDomain::Transform,
    DirtyDomain::Hierarchy,
    DirtyDomain::Render,
    DirtyDomain::Physics,
    DirtyDomain::Animation,
    DirtyDomain::Audio,
    DirtyDomain::Ui,
];

#[derive(Debug, Clone)]
struct CoreRuntimePieSnapshot {
    rng_state: u64,
    clock: FixedTimestepClock,
    spatial_2d_cell_size: f32,
    spatial_3d_cell_size: f32,
}

#[derive(Debug)]
pub struct CoreRuntimePieParticipant {
    rng: DeterministicRng,
    clock: FixedTimestepClock,
    spatial_2d: SpatialHashGrid,
    spatial_3d: SpatialHashGrid3D,
    dirty: DirtySet,
    snapshot: Option<CoreRuntimePieSnapshot>,
}

impl CoreRuntimePieParticipant {
    #[must_use]
    pub fn new(rng_seed: u64) -> Self {
        Self::with_clock(rng_seed, FixedTimestepClock::default())
    }

    #[must_use]
    pub fn with_clock(rng_seed: u64, clock: FixedTimestepClock) -> Self {
        Self {
            rng: DeterministicRng::new(rng_seed),
            clock,
            spatial_2d: SpatialHashGrid::new(2.0),
            spatial_3d: SpatialHashGrid3D::new(2.0),
            dirty: DirtySet::new(),
            snapshot: None,
        }
    }

    #[must_use]
    pub const fn rng(&self) -> &DeterministicRng {
        &self.rng
    }

    pub fn rng_mut(&mut self) -> &mut DeterministicRng {
        &mut self.rng
    }

    #[must_use]
    pub const fn clock(&self) -> &FixedTimestepClock {
        &self.clock
    }

    pub fn clock_mut(&mut self) -> &mut FixedTimestepClock {
        &mut self.clock
    }

    #[must_use]
    pub const fn spatial_2d(&self) -> &SpatialHashGrid {
        &self.spatial_2d
    }

    pub fn spatial_2d_mut(&mut self) -> &mut SpatialHashGrid {
        &mut self.spatial_2d
    }

    #[must_use]
    pub const fn spatial_3d(&self) -> &SpatialHashGrid3D {
        &self.spatial_3d
    }

    pub fn spatial_3d_mut(&mut self) -> &mut SpatialHashGrid3D {
        &mut self.spatial_3d
    }

    #[must_use]
    pub const fn dirty(&self) -> &DirtySet {
        &self.dirty
    }

    pub fn dirty_mut(&mut self) -> &mut DirtySet {
        &mut self.dirty
    }

    #[must_use]
    pub fn rng_clock_layer_hash(&self) -> [u8; 32] {
        hash_rng_clock(&self.rng, &self.clock)
    }
}

impl PieParticipant for CoreRuntimePieParticipant {
    fn participant_name(&self) -> &'static str {
        "core_runtime"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(CoreRuntimePieSnapshot {
            rng_state: self.rng.state(),
            clock: self.clock,
            spatial_2d_cell_size: self.spatial_2d.cell_size(),
            spatial_3d_cell_size: self.spatial_3d.cell_size(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.spatial_2d.clear();
        self.spatial_2d.prune_empty_buckets();
        self.spatial_3d.clear();
        self.spatial_3d.prune_empty_buckets();
        self.dirty.clear_all();
        self.clock.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.rng = DeterministicRng::new(saved.rng_state);
            self.clock = saved.clock;
            self.spatial_2d = SpatialHashGrid::new(saved.spatial_2d_cell_size);
            self.spatial_3d = SpatialHashGrid3D::new(saved.spatial_3d_cell_size);
            self.dirty.clear_all();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.rng_clock_layer_hash());
        hasher.write_f32(self.spatial_2d.cell_size());
        hasher.write_u64(self.spatial_2d.bucket_count() as u64);
        hasher.write_f32(self.spatial_3d.cell_size());
        hasher.write_u64(self.spatial_3d.bucket_count() as u64);
        hasher.write_u64(self.dirty.total_len() as u64);
        for domain in ALL_DIRTY_DOMAINS {
            let entities = self.dirty.entities(domain);
            hasher.write_u64(entities.len() as u64);
            for entity in entities {
                hasher.write_u64(entity.to_bits().get());
            }
        }
        hasher.finalize()
    }
}

const CORE_RUNTIME_SNAPSHOT_MAGIC: [u8; 4] = *b"UECR";
const CORE_RUNTIME_SNAPSHOT_VERSION: u32 = 1;
const CORE_RUNTIME_SNAPSHOT_BYTES: usize = 53;

impl TimeMachineParticipant for CoreRuntimePieParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::RngClock
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let cfg = self.clock.substep_config();
        let mut out = Vec::with_capacity(CORE_RUNTIME_SNAPSHOT_BYTES);
        out.extend_from_slice(&CORE_RUNTIME_SNAPSHOT_MAGIC);
        out.extend_from_slice(&CORE_RUNTIME_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.rng.state().to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(cfg.fixed_dt()).to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(cfg.max_frame_dt()).to_le_bytes());
        out.extend_from_slice(&cfg.max_substeps().to_le_bytes());
        out.push(u8::from(cfg.discard_excess_accumulator()));
        out.extend_from_slice(&canonical_f32_bits(self.clock.time_scale()).to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.clock.accumulator()).to_le_bytes());
        out.extend_from_slice(&self.clock.step_count().to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.spatial_2d.cell_size()).to_le_bytes());
        out.extend_from_slice(&canonical_f32_bits(self.spatial_3d.cell_size()).to_le_bytes());
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != CORE_RUNTIME_SNAPSHOT_BYTES {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!(
                    "expected {CORE_RUNTIME_SNAPSHOT_BYTES} bytes, got {}",
                    bytes.len()
                ),
            });
        }
        if bytes[0..4] != CORE_RUNTIME_SNAPSHOT_MAGIC {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "invalid core runtime snapshot magic".to_owned(),
            });
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != CORE_RUNTIME_SNAPSHOT_VERSION {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("unsupported snapshot version {version}"),
            });
        }
        let rng_state = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let fixed_dt = f32::from_bits(u32::from_le_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19],
        ]));
        let max_frame_dt = f32::from_bits(u32::from_le_bytes([
            bytes[20], bytes[21], bytes[22], bytes[23],
        ]));
        let max_substeps = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let discard_excess = bytes[28] != 0;
        let time_scale = f32::from_bits(u32::from_le_bytes([
            bytes[29], bytes[30], bytes[31], bytes[32],
        ]));
        let accumulator = f32::from_bits(u32::from_le_bytes([
            bytes[33], bytes[34], bytes[35], bytes[36],
        ]));
        if accumulator != 0.0 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!(
                    "non-zero sub-tick accumulator ({accumulator}) cannot be restored without fractional accumulator setter"
                ),
            });
        }
        let step_count = u64::from_le_bytes([
            bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43], bytes[44],
        ]);
        let spatial_2d_cell_size = f32::from_bits(u32::from_le_bytes([
            bytes[45], bytes[46], bytes[47], bytes[48],
        ]));
        let spatial_3d_cell_size = f32::from_bits(u32::from_le_bytes([
            bytes[49], bytes[50], bytes[51], bytes[52],
        ]));

        let substep_cfg = SubstepConfig::new(fixed_dt, max_frame_dt, max_substeps)
            .with_discard_excess(discard_excess);
        let mut restored_clock = FixedTimestepClock::with_substep_config(substep_cfg);
        restored_clock
            .accumulator_state_mut()
            .set_time_scale(TimeScale::new(time_scale));
        for _ in 0..step_count {
            restored_clock
                .accumulator_state_mut()
                .advance_one_fixed_step();
        }

        self.rng = DeterministicRng::new(rng_state);
        self.clock = restored_clock;
        self.spatial_2d = SpatialHashGrid::new(spatial_2d_cell_size);
        self.spatial_3d = SpatialHashGrid3D::new(spatial_3d_cell_size);
        self.dirty.clear_all();
        Ok(())
    }
}

pub struct PhysicsPieParticipant {
    config: PhysicsConfig,
    world: PhysicsWorld,
    snapshot_bytes: Option<Vec<u8>>,
}

impl Default for PhysicsPieParticipant {
    fn default() -> Self {
        Self::new(PhysicsConfig::default())
    }
}

impl PhysicsPieParticipant {
    #[must_use]
    pub fn new(config: PhysicsConfig) -> Self {
        let world = PhysicsWorld::new(config.clone());
        Self {
            config,
            world,
            snapshot_bytes: None,
        }
    }

    #[must_use]
    pub fn from_world(config: PhysicsConfig, world: PhysicsWorld) -> Self {
        Self {
            config,
            world,
            snapshot_bytes: None,
        }
    }

    #[must_use]
    pub const fn world(&self) -> &PhysicsWorld {
        &self.world
    }

    pub fn world_mut(&mut self) -> &mut PhysicsWorld {
        &mut self.world
    }
}

impl PieParticipant for PhysicsPieParticipant {
    fn participant_name(&self) -> &'static str {
        "physics"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot_bytes = self.world.to_snapshot_bytes().ok();
    }

    fn reset_pie_state(&mut self) {
        self.world = PhysicsWorld::new(self.config.clone());
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(bytes) = self.snapshot_bytes.take() {
            let _ = self.world.restore_from_snapshot_bytes(&bytes);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.world.state_hash().unwrap_or([0; 32])
    }
}

impl TimeMachineParticipant for PhysicsPieParticipant {
    fn hash_layer(&self) -> HashLayer {
        <PhysicsWorld as TimeMachineParticipant>::hash_layer(&self.world)
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        <PhysicsWorld as TimeMachineParticipant>::encode_snapshot_blob(&self.world)
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        <PhysicsWorld as TimeMachineParticipant>::decode_snapshot_blob(&mut self.world, bytes)
            .map_err(|err| match err {
                TimeMachineError::ParticipantDecodeFailed { detail, .. } => {
                    TimeMachineError::ParticipantDecodeFailed {
                        participant_name: self.participant_name().to_owned(),
                        detail,
                    }
                }
                other => other,
            })
    }
}

pub struct NavPieParticipant {
    runtime: NavRuntime,
    flow_field: Option<FlowFieldGrid>,
    scheduler: StaggeredScheduler,
}

impl Default for NavPieParticipant {
    fn default() -> Self {
        Self::new(0.4)
    }
}

impl NavPieParticipant {
    #[must_use]
    pub fn new(default_agent_radius: f32) -> Self {
        Self {
            runtime: NavRuntime::new(default_agent_radius),
            flow_field: None,
            scheduler: StaggeredScheduler::new(1).expect("staggered scheduler stride 1 is valid"),
        }
    }

    #[must_use]
    pub fn with_flow_field(mut self, grid: FlowFieldGrid) -> Self {
        self.flow_field = Some(grid);
        self
    }

    #[must_use]
    pub const fn runtime(&self) -> &NavRuntime {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut NavRuntime {
        &mut self.runtime
    }

    #[must_use]
    pub const fn flow_field(&self) -> Option<&FlowFieldGrid> {
        self.flow_field.as_ref()
    }

    pub fn flow_field_mut(&mut self) -> Option<&mut FlowFieldGrid> {
        self.flow_field.as_mut()
    }

    #[must_use]
    pub const fn scheduler(&self) -> &StaggeredScheduler {
        &self.scheduler
    }

    pub fn scheduler_mut(&mut self) -> &mut StaggeredScheduler {
        &mut self.scheduler
    }
}

impl PieParticipant for NavPieParticipant {
    fn participant_name(&self) -> &'static str {
        "nav"
    }

    fn capture_pie_snapshot(&mut self) {
        self.runtime.capture_pie_snapshot();
        if let Some(grid) = &mut self.flow_field {
            grid.capture_pie_snapshot();
        }
        self.scheduler.capture_pie_snapshot();
    }

    fn reset_pie_state(&mut self) {
        self.runtime.reset_pie_state();
        if let Some(grid) = &mut self.flow_field {
            grid.reset_pie_state();
        }
        self.scheduler.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        self.runtime.restore_pie_snapshot();
        if let Some(grid) = &mut self.flow_field {
            grid.restore_pie_snapshot();
        }
        self.scheduler.restore_pie_snapshot();
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.runtime.state_hash());
        match &self.flow_field {
            Some(grid) => {
                hasher.write_bool(true);
                hasher.write_bytes(&grid.state_hash());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_bytes(&self.scheduler.state_hash());
        hasher.finalize()
    }
}

const NAV_PIE_SNAPSHOT_MAGIC: [u8; 4] = *b"UENV";
const NAV_PIE_SNAPSHOT_VERSION: u32 = 1;
const MAX_PIE_ENVELOPE_ITEMS: usize = 65_536;

fn read_u32_slice(
    bytes: &[u8],
    cursor: &mut usize,
    participant_name: &str,
    field: &str,
) -> Result<u32, TimeMachineError> {
    let end = cursor
        .checked_add(4)
        .ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: format!("offset overflow reading {field}"),
        })?;
    let slice =
        bytes
            .get(*cursor..end)
            .ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
                participant_name: participant_name.to_owned(),
                detail: format!("unexpected EOF reading {field}"),
            })?;
    *cursor = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u8_slice(
    bytes: &[u8],
    cursor: &mut usize,
    participant_name: &str,
    field: &str,
) -> Result<u8, TimeMachineError> {
    let value = *bytes
        .get(*cursor)
        .ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: format!("unexpected EOF reading {field}"),
        })?;
    *cursor += 1;
    Ok(value)
}

fn read_len_prefixed_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    participant_name: &str,
    field: &str,
) -> Result<&'a [u8], TimeMachineError> {
    let len = read_u32_slice(bytes, cursor, participant_name, field)? as usize;
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: format!("length overflow reading {field}"),
        })?;
    let payload =
        bytes
            .get(*cursor..end)
            .ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
                participant_name: participant_name.to_owned(),
                detail: format!("truncated {field}: expected {len} bytes"),
            })?;
    *cursor = end;
    Ok(payload)
}

fn encode_nav_parts_blob(
    runtime: Option<&NavRuntime>,
    flow_field: Option<&FlowFieldGrid>,
    scheduler: Option<&StaggeredScheduler>,
) -> Vec<u8> {
    let runtime_blob = runtime.map(TimeMachineParticipant::encode_snapshot_blob);
    let flow_blob = flow_field.map(TimeMachineParticipant::encode_snapshot_blob);
    let sched_blob = scheduler.map(TimeMachineParticipant::encode_snapshot_blob);

    let mut out = Vec::with_capacity(
        16 + runtime_blob.as_ref().map_or(0, Vec::len)
            + flow_blob.as_ref().map_or(0, Vec::len)
            + sched_blob.as_ref().map_or(0, Vec::len),
    );
    out.extend_from_slice(&NAV_PIE_SNAPSHOT_MAGIC);
    out.extend_from_slice(&NAV_PIE_SNAPSHOT_VERSION.to_le_bytes());

    match &runtime_blob {
        Some(blob) => {
            out.push(1);
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        None => out.push(0),
    }
    match &flow_blob {
        Some(blob) => {
            out.push(1);
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        None => out.push(0),
    }
    match &sched_blob {
        Some(blob) => {
            out.push(1);
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(blob);
        }
        None => out.push(0),
    }
    out
}

#[allow(clippy::type_complexity)]
fn parse_nav_parts_blob<'a>(
    bytes: &'a [u8],
    participant_name: &str,
) -> Result<(Option<&'a [u8]>, Option<&'a [u8]>, Option<&'a [u8]>), TimeMachineError> {
    if bytes.len() < 8 {
        return Err(TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: "nav snapshot envelope too short".to_owned(),
        });
    }
    if bytes[0..4] != NAV_PIE_SNAPSHOT_MAGIC {
        return Err(TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: "invalid nav snapshot magic".to_owned(),
        });
    }
    let mut cursor = 4_usize;
    let version = read_u32_slice(bytes, &mut cursor, participant_name, "version")?;
    if version != NAV_PIE_SNAPSHOT_VERSION {
        return Err(TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: format!("unsupported nav snapshot version {version}"),
        });
    }

    let runtime_slice = match read_u8_slice(bytes, &mut cursor, participant_name, "has_runtime")? {
        0 => None,
        1 => Some(read_len_prefixed_slice(
            bytes,
            &mut cursor,
            participant_name,
            "nav_runtime_blob",
        )?),
        other => {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: participant_name.to_owned(),
                detail: format!("invalid has_runtime tag {other}"),
            });
        }
    };
    let flow_slice = match read_u8_slice(bytes, &mut cursor, participant_name, "has_flow_field")? {
        0 => None,
        1 => Some(read_len_prefixed_slice(
            bytes,
            &mut cursor,
            participant_name,
            "flow_field_blob",
        )?),
        other => {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: participant_name.to_owned(),
                detail: format!("invalid has_flow_field tag {other}"),
            });
        }
    };
    let sched_slice = match read_u8_slice(bytes, &mut cursor, participant_name, "has_scheduler")? {
        0 => None,
        1 => Some(read_len_prefixed_slice(
            bytes,
            &mut cursor,
            participant_name,
            "scheduler_blob",
        )?),
        other => {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: participant_name.to_owned(),
                detail: format!("invalid has_scheduler tag {other}"),
            });
        }
    };

    if cursor != bytes.len() {
        return Err(TimeMachineError::ParticipantDecodeFailed {
            participant_name: participant_name.to_owned(),
            detail: format!(
                "trailing {} bytes in nav snapshot envelope",
                bytes.len() - cursor
            ),
        });
    }
    Ok((runtime_slice, flow_slice, sched_slice))
}

impl TimeMachineParticipant for NavPieParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Nav
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        encode_nav_parts_blob(
            Some(&self.runtime),
            self.flow_field.as_ref(),
            Some(&self.scheduler),
        )
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let name = self.participant_name();
        let (runtime_slice, flow_slice, sched_slice) = parse_nav_parts_blob(bytes, name)?;
        let runtime_bytes =
            runtime_slice.ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: "nav snapshot missing NavRuntime payload".to_owned(),
            })?;
        let sched_bytes = sched_slice.ok_or_else(|| TimeMachineError::ParticipantDecodeFailed {
            participant_name: name.to_owned(),
            detail: "nav snapshot missing StaggeredScheduler payload".to_owned(),
        })?;

        let restored_flow = match flow_slice {
            Some(flow_bytes) => {
                let mut grid = FlowFieldGrid::new(1, 1, Vec2::ZERO, 1.0)
                    .expect("1x1 flow field seed must be valid");
                grid.decode_snapshot_blob(flow_bytes)?;
                Some(grid)
            }
            None => None,
        };
        let mut restored_sched =
            StaggeredScheduler::new(1).expect("staggered scheduler stride 1 is valid");
        restored_sched.decode_snapshot_blob(sched_bytes)?;

        self.runtime.decode_snapshot_blob(runtime_bytes)?;
        self.flow_field = restored_flow;
        self.scheduler = restored_sched;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct AnimationPieSnapshot {
    skeletons: Vec<AnimatedSkeleton>,
    tweens: Vec<TweenPlayer>,
}

#[derive(Debug, Default, Clone)]
pub struct AnimationPieParticipant {
    skeletons: Vec<AnimatedSkeleton>,
    tweens: Vec<TweenPlayer>,
    snapshot: Option<AnimationPieSnapshot>,
}

impl AnimationPieParticipant {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            skeletons: Vec::new(),
            tweens: Vec::new(),
            snapshot: None,
        }
    }

    pub fn push_skeleton(&mut self, skeleton: AnimatedSkeleton) -> usize {
        let idx = self.skeletons.len();
        self.skeletons.push(skeleton);
        idx
    }

    pub fn push_tween_player(&mut self, player: TweenPlayer) -> usize {
        let idx = self.tweens.len();
        self.tweens.push(player);
        idx
    }

    #[must_use]
    pub fn skeletons(&self) -> &[AnimatedSkeleton] {
        &self.skeletons
    }

    pub fn skeletons_mut(&mut self) -> &mut [AnimatedSkeleton] {
        &mut self.skeletons
    }

    #[must_use]
    pub fn tweens(&self) -> &[TweenPlayer] {
        &self.tweens
    }

    pub fn tweens_mut(&mut self) -> &mut [TweenPlayer] {
        &mut self.tweens
    }
}

impl PieParticipant for AnimationPieParticipant {
    fn participant_name(&self) -> &'static str {
        "animation"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(AnimationPieSnapshot {
            skeletons: self.skeletons.clone(),
            tweens: self.tweens.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        for anim in &mut self.skeletons {
            anim.reset_pie_state();
        }
        for tween in &mut self.tweens {
            tween.reset_all();
        }
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.skeletons = saved.skeletons;
            self.tweens = saved.tweens;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.skeletons.len() as u64);
        for anim in &self.skeletons {
            hasher.write_u64(anim.pose.state_hash());
            hasher.write_u64(anim.player.layers().len() as u64);
            for layer in anim.player.layers() {
                hasher.write_f32(layer.weight);
                hasher.write_u64(layer.slots().len() as u64);
                for slot in layer.slots() {
                    hasher.write_u64(slot.clip_index as u64);
                    hasher.write_f32(slot.time);
                    hasher.write_f32(slot.weight);
                    hasher.write_bool(slot.is_fading_out());
                }
            }
            hasher.write_vec3(anim.last_root_motion.delta_translation);
            hasher.write_f32(anim.last_root_motion.delta_yaw);
            hasher.write_u64(anim.sockets.len() as u64);
            for (name, socket) in anim.sockets.sockets() {
                hasher.write_str(name);
                for val in socket.world_matrix().to_cols_array() {
                    hasher.write_f32(val);
                }
            }
        }

        hasher.write_u64(self.tweens.len() as u64);
        for tween_player in &self.tweens {
            hasher.write_u64(tween_player.tweens().len() as u64);
            for tween in tween_player.tweens() {
                hasher.write_f32(tween.progress());
                hasher.write_bool(tween.is_finished());
            }
        }
        hasher.finalize()
    }
}

const ANIM_PIE_SNAPSHOT_MAGIC: [u8; 4] = *b"UEAN";
const ANIM_PIE_SNAPSHOT_VERSION: u32 = 1;

impl TimeMachineParticipant for AnimationPieParticipant {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Animation
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ANIM_PIE_SNAPSHOT_MAGIC);
        out.extend_from_slice(&ANIM_PIE_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.skeletons.len() as u32).to_le_bytes());
        for skeleton in &self.skeletons {
            let blob = skeleton.encode_snapshot_blob();
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(&blob);
        }
        out.extend_from_slice(&(self.tweens.len() as u32).to_le_bytes());
        for tween in &self.tweens {
            let blob = tween.encode_snapshot_blob();
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(&blob);
        }
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let name = self.participant_name();
        if bytes.len() < 8 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: "animation snapshot envelope too short".to_owned(),
            });
        }
        if bytes[0..4] != ANIM_PIE_SNAPSHOT_MAGIC {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: "invalid animation snapshot magic".to_owned(),
            });
        }
        let mut cursor = 4_usize;
        let version = read_u32_slice(bytes, &mut cursor, name, "version")?;
        if version != ANIM_PIE_SNAPSHOT_VERSION {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: format!("unsupported animation snapshot version {version}"),
            });
        }

        let skel_count = read_u32_slice(bytes, &mut cursor, name, "skeleton_count")? as usize;
        if skel_count > MAX_PIE_ENVELOPE_ITEMS || skel_count != self.skeletons.len() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: format!(
                    "animation skeleton count mismatch: snapshot has {skel_count}, participant has {}",
                    self.skeletons.len()
                ),
            });
        }
        let mut restored_skeletons = self.skeletons.clone();
        for skeleton in &mut restored_skeletons {
            let blob = read_len_prefixed_slice(bytes, &mut cursor, name, "skeleton_blob")?;
            skeleton.decode_snapshot_blob(blob)?;
        }

        let tween_count = read_u32_slice(bytes, &mut cursor, name, "tween_count")? as usize;
        if tween_count > MAX_PIE_ENVELOPE_ITEMS || tween_count != self.tweens.len() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: format!(
                    "animation tween player count mismatch: snapshot has {tween_count}, participant has {}",
                    self.tweens.len()
                ),
            });
        }
        let mut restored_tweens = self.tweens.clone();
        for tween in &mut restored_tweens {
            let blob = read_len_prefixed_slice(bytes, &mut cursor, name, "tween_blob")?;
            tween.decode_snapshot_blob(blob)?;
        }

        if cursor != bytes.len() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: name.to_owned(),
                detail: format!(
                    "trailing {} bytes in animation snapshot envelope",
                    bytes.len() - cursor
                ),
            });
        }

        self.skeletons = restored_skeletons;
        self.tweens = restored_tweens;
        Ok(())
    }
}

pub struct AudioPieParticipant {
    service: AudioService,
    snapshot: Option<AudioPieSnapshot>,
}

impl Default for AudioPieParticipant {
    fn default() -> Self {
        Self::headless()
    }
}

impl AudioPieParticipant {
    #[must_use]
    pub fn headless() -> Self {
        Self {
            service: AudioService::headless(),
            snapshot: None,
        }
    }

    #[must_use]
    pub fn new(config: AudioServiceConfig) -> Self {
        Self {
            service: AudioService::new(config),
            snapshot: None,
        }
    }

    #[must_use]
    pub const fn service(&self) -> &AudioService {
        &self.service
    }

    pub fn service_mut(&mut self) -> &mut AudioService {
        &mut self.service
    }

    #[must_use]
    pub fn export_time_machine_bytes(&self) -> Vec<u8> {
        self.service.export_time_machine_bytes()
    }

    pub fn import_time_machine_bytes(&mut self, bytes: &[u8]) -> Result<(), AudioError> {
        self.service.import_time_machine_bytes(bytes)
    }
}

impl PieParticipant for AudioPieParticipant {
    fn participant_name(&self) -> &'static str {
        "audio"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(self.service.capture_pie_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.service.reset_pie_runtime();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.service.restore_pie_snapshot(&saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        <AudioService as PieParticipant>::state_hash(&self.service)
    }
}

impl TimeMachineParticipant for AudioPieParticipant {
    fn hash_layer(&self) -> HashLayer {
        <AudioService as TimeMachineParticipant>::hash_layer(&self.service)
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        <AudioService as TimeMachineParticipant>::encode_snapshot_blob(&self.service)
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        <AudioService as TimeMachineParticipant>::decode_snapshot_blob(&mut self.service, bytes)
            .map_err(|err| match err {
                TimeMachineError::ParticipantDecodeFailed { detail, .. } => {
                    TimeMachineError::ParticipantDecodeFailed {
                        participant_name: self.participant_name().to_owned(),
                        detail,
                    }
                }
                other => other,
            })
    }
}

#[derive(Debug, Clone)]
struct AssetsReloadPieSnapshot {
    queue: ReloadDebounceQueue,
}

#[derive(Debug, Default, Clone)]
pub struct AssetsReloadPieParticipant {
    queue: ReloadDebounceQueue,
    snapshot: Option<AssetsReloadPieSnapshot>,
}

impl AssetsReloadPieParticipant {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn from_queue(queue: ReloadDebounceQueue) -> Self {
        Self {
            queue,
            snapshot: None,
        }
    }

    #[must_use]
    pub const fn queue(&self) -> &ReloadDebounceQueue {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut ReloadDebounceQueue {
        &mut self.queue
    }
}

impl PieParticipant for AssetsReloadPieParticipant {
    fn participant_name(&self) -> &'static str {
        "assets_reload_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(AssetsReloadPieSnapshot {
            queue: self.queue.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.queue.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.queue = saved.queue;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(self.queue.debounce_ms());
        hasher.write_u64(self.queue.retry_backoff_ms().len() as u64);
        for &ms in self.queue.retry_backoff_ms() {
            hasher.write_u64(ms);
        }
        hasher.write_u64(self.queue.pending_len() as u64);
        hasher.write_u64(self.queue.pending_retry_len() as u64);
        hasher.finalize()
    }
}

#[derive(Debug, Default)]
pub struct UiPieParticipant {
    runtime: UiRuntime,
    snapshot: Option<UiRuntimePieSnapshot>,
}

impl UiPieParticipant {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn from_runtime(runtime: UiRuntime) -> Self {
        Self {
            runtime,
            snapshot: None,
        }
    }

    #[must_use]
    pub const fn runtime(&self) -> &UiRuntime {
        &self.runtime
    }

    pub fn runtime_mut(&mut self) -> &mut UiRuntime {
        &mut self.runtime
    }
}

impl PieParticipant for UiPieParticipant {
    fn participant_name(&self) -> &'static str {
        "ui"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(self.runtime.capture_pie_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.runtime.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.runtime.restore_pie_snapshot(&saved);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        <UiRuntime as PieParticipant>::state_hash(&self.runtime)
    }
}

impl TimeMachineParticipant for UiPieParticipant {
    fn hash_layer(&self) -> HashLayer {
        <UiRuntime as TimeMachineParticipant>::hash_layer(&self.runtime)
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        <UiRuntime as TimeMachineParticipant>::encode_snapshot_blob(&self.runtime)
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        <UiRuntime as TimeMachineParticipant>::decode_snapshot_blob(&mut self.runtime, bytes)
            .map_err(|err| match err {
                TimeMachineError::ParticipantDecodeFailed { detail, .. } => {
                    TimeMachineError::ParticipantDecodeFailed {
                        participant_name: self.participant_name().to_owned(),
                        detail,
                    }
                }
                other => other,
            })
    }
}

#[derive(Debug, Clone)]
struct RenderCameraPieSnapshot {
    retained: RetainedRenderWorld,
    skin_palette: SkinMatrixPalette,
    cameras: ExtractedCameras,
    debug_queue: DebugWireframeQueue,
    visibility_policy: VisibilityPolicy,
    diagnostics: RenderDiagnosticsResource,
    follow_rig: FollowCameraRig,
    spring_arm: SpringArmState,
    lock_rig: TargetLockCameraRig,
}

#[derive(Debug, Default, Clone)]
pub struct RenderCameraPieParticipant {
    pub retained: RetainedRenderWorld,
    pub skin_palette: SkinMatrixPalette,
    pub cameras: ExtractedCameras,
    pub debug_queue: DebugWireframeQueue,
    pub visibility_policy: VisibilityPolicy,
    pub diagnostics: RenderDiagnosticsResource,
    pub follow_rig: FollowCameraRig,
    pub spring_arm: SpringArmState,
    pub lock_rig: TargetLockCameraRig,
    snapshot: Option<RenderCameraPieSnapshot>,
}

impl RenderCameraPieParticipant {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn r4_render_state(&self) -> RetainedR4RenderState {
        self.retained.r4_render_state()
    }

    #[must_use]
    pub fn is_r4_clean(&self) -> bool {
        self.retained.is_r4_empty()
            && self.retained.taa_revision() == 0
            && self.retained.hiz_revision() == 0
            && self.retained.ssr_revision() == 0
            && self.retained.sh9_revision() == 0
            && self.retained.scene_snapshot_revision() == 0
    }

    #[must_use]
    pub fn r5_render_state(&self) -> RetainedR5RenderState {
        self.retained.r5_render_state()
    }

    #[must_use]
    pub fn is_r5_clean(&self) -> bool {
        self.retained.is_r5_empty()
            && self.retained.hiz_cull_revision() == 0
            && self.retained.decal_cluster_revision() == 0
            && self.retained.ddgi_revision() == 0
            && self.retained.ssgi_revision() == 0
            && self.retained.volumetric_fog_revision() == 0
            && self.retained.volumetric_cloud_revision() == 0
            && self.retained.compute_vfx_revision() == 0
    }

    pub fn reset_pie_state_with_bridge(&mut self, bridge: &ViewportBridge) {
        bridge.reset_incremental_cursor();
        bridge.clear_r1_state();
        bridge.clear_r2_state();
        bridge.clear_r4_state();
        bridge.clear_r5_state();
        self.retained.reset_for_pie_with_host(bridge.controller());
        self.skin_palette.reset_for_pie();
        self.cameras.reset_for_pie();
        self.debug_queue.reset();
        self.visibility_policy.reset_for_pie();
        self.diagnostics.reset_for_pie();
        self.follow_rig.reset_for_pie();
        self.spring_arm.reset_for_pie();
        self.lock_rig.reset_for_pie();
    }

    pub fn restore_pie_snapshot_with_bridge(&mut self, bridge: &ViewportBridge) -> bool {
        self.restore_pie_snapshot();
        bridge.reset_incremental_cursor();
        bridge.clear_r4_state();
        bridge.clear_r5_state();
        let r4 = bridge.sync_r4_from_retained(&self.retained);
        let r5 = bridge.sync_r5_from_retained(&self.retained);
        r4 || r5
    }
}

impl PieParticipant for RenderCameraPieParticipant {
    fn participant_name(&self) -> &'static str {
        "render_camera"
    }

    fn capture_pie_snapshot(&mut self) {
        self.snapshot = Some(RenderCameraPieSnapshot {
            retained: self.retained.clone(),
            skin_palette: self.skin_palette.clone(),
            cameras: self.cameras.clone(),
            debug_queue: self.debug_queue.clone(),
            visibility_policy: self.visibility_policy.clone(),
            diagnostics: self.diagnostics.clone(),
            follow_rig: self.follow_rig,
            spring_arm: self.spring_arm,
            lock_rig: self.lock_rig,
        });
    }

    fn reset_pie_state(&mut self) {
        self.retained.reset_for_pie();
        self.skin_palette.reset_for_pie();
        self.cameras.reset_for_pie();
        self.debug_queue.reset();
        self.visibility_policy.reset_for_pie();
        self.diagnostics.reset_for_pie();
        self.follow_rig.reset_for_pie();
        self.spring_arm.reset_for_pie();
        self.lock_rig.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.snapshot.take() {
            self.retained = saved.retained;
            self.skin_palette = saved.skin_palette;
            self.cameras = saved.cameras;
            self.debug_queue = saved.debug_queue;
            self.visibility_policy = saved.visibility_policy;
            self.diagnostics = saved.diagnostics;
            self.follow_rig = saved.follow_rig;
            self.spring_arm = saved.spring_arm;
            self.lock_rig = saved.lock_rig;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.retained.state_hash());
        hasher.write_u64(self.skin_palette.len() as u64);
        hasher.write_u64(self.cameras.total_count() as u64);
        hasher.write_u64(self.debug_queue.line_count() as u64);

        let cam_state = self.follow_rig.camera_state();
        for v in cam_state.position {
            hasher.write_f32(v);
        }
        for v in cam_state.target {
            hasher.write_f32(v);
        }
        hasher.write_f32(self.follow_rig.shake_intensity());
        hasher.write_f32(self.spring_arm.current_arm_len());
        hasher.write_vec3(self.lock_rig.focus());
        hasher.write_f32(self.lock_rig.yaw_rad());
        hasher.write_f32(self.lock_rig.pitch_rad());
        hasher.write_f32(self.lock_rig.shake_intensity());
        hasher.write_f32(self.lock_rig.spring_arm().current_arm_len());
        match self.lock_rig.locked_target() {
            Some(target) => {
                hasher.write_bool(true);
                hasher.write_vec3(target);
            }
            None => hasher.write_bool(false),
        }
        hasher.finalize()
    }
}

pub struct EnginePieParticipants {
    pub core_runtime: CoreRuntimePieParticipant,
    pub physics: PhysicsPieParticipant,
    pub nav: NavPieParticipant,
    pub animation: AnimationPieParticipant,
    pub audio: AudioPieParticipant,
    pub assets_reload: AssetsReloadPieParticipant,
    pub input: InputRuntime,
    pub ui: UiPieParticipant,
    pub render_camera: RenderCameraPieParticipant,
    pub scene_manager: SceneManager,
    pub scene_registry: SceneScopedPersistentRegistry,
    pub anim_event_bridge: AnimEventBridgeState,
    pub prompt_glyph_state: ActivePromptGlyphState,
}

impl EnginePieParticipants {
    #[must_use]
    pub fn new_headless(rng_seed: u64) -> Self {
        Self {
            core_runtime: CoreRuntimePieParticipant::new(rng_seed),
            physics: PhysicsPieParticipant::default(),
            nav: NavPieParticipant::default(),
            animation: AnimationPieParticipant::new(),
            audio: AudioPieParticipant::headless(),
            assets_reload: AssetsReloadPieParticipant::new(),
            input: InputRuntime::default(),
            ui: UiPieParticipant::new(),
            render_camera: RenderCameraPieParticipant::new(),
            scene_manager: SceneManager::with_default_cleanup_hooks(),
            scene_registry: SceneScopedPersistentRegistry::new(),
            anim_event_bridge: AnimEventBridgeState::new(),
            prompt_glyph_state: ActivePromptGlyphState::default(),
        }
    }

    pub fn participants_mut(&mut self) -> [&mut dyn PieParticipant; 9] {
        [
            &mut self.core_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.animation,
            &mut self.audio,
            &mut self.assets_reload,
            &mut self.input,
            &mut self.ui,
            &mut self.render_camera,
        ]
    }

    pub fn all_participants_mut(&mut self) -> [&mut dyn PieParticipant; 13] {
        [
            &mut self.core_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.animation,
            &mut self.audio,
            &mut self.assets_reload,
            &mut self.input,
            &mut self.ui,
            &mut self.render_camera,
            &mut self.scene_manager,
            &mut self.scene_registry,
            &mut self.anim_event_bridge,
            &mut self.prompt_glyph_state,
        ]
    }

    #[must_use]
    pub fn layered_world_hash_with_ecs(&self, ecs_hash: [u8; 32]) -> LayeredWorldHash {
        LayeredWorldHash::from_layers(
            ecs_hash,
            self.physics.state_hash(),
            self.nav.state_hash(),
            self.input.state_hash(),
            self.core_runtime.rng_clock_layer_hash(),
            self.animation.state_hash(),
        )
    }

    #[must_use]
    pub fn layered_world_hash(&self, app: &EngineApp) -> LayeredWorldHash {
        let ecs_hash = compute_ecs_layer_hash(app);
        self.layered_world_hash_with_ecs(ecs_hash)
    }

    #[must_use]
    pub fn all_transient_states_clean(&self) -> bool {
        self.audio.service().is_pie_clean()
            && self.input.pending_queue_len() == 0
            && self.assets_reload.queue().pending_len() == 0
            && self.core_runtime.dirty().total_len() == 0
    }

    #[must_use]
    pub fn r4_render_state(&self) -> RetainedR4RenderState {
        self.render_camera.r4_render_state()
    }

    #[must_use]
    pub fn is_r4_clean(&self) -> bool {
        self.render_camera.is_r4_clean()
    }

    #[must_use]
    pub fn r5_render_state(&self) -> RetainedR5RenderState {
        self.render_camera.r5_render_state()
    }

    #[must_use]
    pub fn is_r5_clean(&self) -> bool {
        self.render_camera.is_r5_clean()
    }

    #[must_use]
    pub fn audio_layer_hash(&self) -> [u8; 32] {
        self.audio.state_hash()
    }

    #[must_use]
    pub fn participant_state_hashes(&self) -> BTreeMap<String, [u8; 32]> {
        let mut map = BTreeMap::new();
        map.insert(
            self.core_runtime.participant_name().to_owned(),
            self.core_runtime.state_hash(),
        );
        map.insert(
            self.physics.participant_name().to_owned(),
            self.physics.state_hash(),
        );
        map.insert(
            self.nav.participant_name().to_owned(),
            self.nav.state_hash(),
        );
        map.insert(
            self.animation.participant_name().to_owned(),
            self.animation.state_hash(),
        );
        map.insert(
            self.audio.participant_name().to_owned(),
            self.audio.state_hash(),
        );
        map.insert(
            self.assets_reload.participant_name().to_owned(),
            self.assets_reload.state_hash(),
        );
        map.insert(
            self.input.participant_name().to_owned(),
            self.input.state_hash(),
        );
        map.insert(self.ui.participant_name().to_owned(), self.ui.state_hash());
        map.insert(
            self.render_camera.participant_name().to_owned(),
            self.render_camera.state_hash(),
        );
        map.insert(
            self.scene_manager.participant_name().to_owned(),
            self.scene_manager.state_hash(),
        );
        map.insert(
            self.scene_registry.participant_name().to_owned(),
            self.scene_registry.state_hash(),
        );
        map.insert(
            self.anim_event_bridge.participant_name().to_owned(),
            self.anim_event_bridge.state_hash(),
        );
        map.insert(
            self.prompt_glyph_state.participant_name().to_owned(),
            self.prompt_glyph_state.state_hash(),
        );
        map
    }

    #[must_use]
    pub fn full_pie_state_hash(&self, app: &EngineApp) -> [u8; 32] {
        let layered = self.layered_world_hash(app);
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&layered.world_hash);
        hasher.write_bytes(&self.audio.state_hash());
        hasher.write_bytes(&self.assets_reload.state_hash());
        hasher.write_bytes(&self.ui.state_hash());
        hasher.write_bytes(&self.render_camera.state_hash());
        hasher.write_bytes(&self.scene_manager.state_hash());
        hasher.write_bytes(&self.scene_registry.state_hash());
        hasher.write_bytes(&self.anim_event_bridge.state_hash());
        hasher.write_bytes(&self.prompt_glyph_state.state_hash());
        hasher.finalize()
    }

    pub fn time_machine_participants_mut(&mut self) -> [&mut dyn TimeMachineParticipant; 5] {
        [
            &mut self.core_runtime,
            &mut self.physics,
            &mut self.nav,
            &mut self.input,
            &mut self.animation,
        ]
    }

    pub fn auxiliary_time_machine_participants_mut(
        &mut self,
    ) -> [&mut dyn TimeMachineParticipant; 2] {
        [&mut self.audio, &mut self.ui]
    }

    #[must_use]
    pub fn bundle(&mut self) -> PieParticipantBundle<'_> {
        PieParticipantBundle::from_engine(self)
    }
}

#[derive(Debug, Default)]
pub struct GameplayPrimitivesPieParticipant {
    timers: TimerPool,
    cooldowns: CooldownPool,
    time_scale: LayeredTimeScale,
    tags: GameplayTagSet,
    stats: StatSet,
}

impl GameplayPrimitivesPieParticipant {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub const fn timers(&self) -> &TimerPool {
        &self.timers
    }

    pub fn timers_mut(&mut self) -> &mut TimerPool {
        &mut self.timers
    }

    #[must_use]
    pub const fn cooldowns(&self) -> &CooldownPool {
        &self.cooldowns
    }

    pub fn cooldowns_mut(&mut self) -> &mut CooldownPool {
        &mut self.cooldowns
    }

    #[must_use]
    pub const fn time_scale(&self) -> &LayeredTimeScale {
        &self.time_scale
    }

    pub fn time_scale_mut(&mut self) -> &mut LayeredTimeScale {
        &mut self.time_scale
    }

    #[must_use]
    pub const fn tags(&self) -> &GameplayTagSet {
        &self.tags
    }

    pub fn tags_mut(&mut self) -> &mut GameplayTagSet {
        &mut self.tags
    }

    #[must_use]
    pub const fn stats(&self) -> &StatSet {
        &self.stats
    }

    pub fn stats_mut(&mut self) -> &mut StatSet {
        &mut self.stats
    }
}

impl PieParticipant for GameplayPrimitivesPieParticipant {
    fn participant_name(&self) -> &'static str {
        "gameplay_primitives"
    }

    fn capture_pie_snapshot(&mut self) {
        self.timers.capture_pie_snapshot();
        self.cooldowns.capture_pie_snapshot();
        self.time_scale.capture_pie_snapshot();
        self.tags.capture_pie_snapshot();
        self.stats.capture_pie_snapshot();
    }

    fn reset_pie_state(&mut self) {
        self.timers.reset_pie_state();
        self.cooldowns.reset_pie_state();
        self.time_scale.reset_pie_state();
        self.tags.reset_pie_state();
        self.stats.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        self.timers.restore_pie_snapshot();
        self.cooldowns.restore_pie_snapshot();
        self.time_scale.restore_pie_snapshot();
        self.tags.restore_pie_snapshot();
        self.stats.restore_pie_snapshot();
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&self.timers.state_hash());
        hasher.write_bytes(&self.cooldowns.state_hash());
        hasher.write_bytes(&self.time_scale.state_hash());
        hasher.write_bytes(&self.tags.state_hash());
        hasher.write_bytes(&self.stats.state_hash());
        hasher.finalize()
    }
}

pub struct PieParticipantBundle<'a> {
    participants: Vec<&'a mut dyn PieParticipant>,
}

impl<'a> PieParticipantBundle<'a> {
    #[must_use]
    pub fn empty() -> Self {
        Self {
            participants: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_engine(engine: &'a mut EnginePieParticipants) -> Self {
        Self {
            participants: engine.all_participants_mut().into_iter().collect(),
        }
    }

    pub fn push_participant(&mut self, participant: &'a mut dyn PieParticipant) {
        self.participants.push(participant);
    }

    #[must_use]
    pub fn with_participant(mut self, participant: &'a mut dyn PieParticipant) -> Self {
        self.participants.push(participant);
        self
    }

    #[must_use]
    pub fn with_gameplay_primitives(
        self,
        gameplay: &'a mut GameplayPrimitivesPieParticipant,
    ) -> Self {
        self.with_participant(gameplay)
    }

    #[must_use]
    pub fn with_mod_hot_reload(self, coordinator: &'a mut ModHotReloadCoordinator) -> Self {
        self.with_participant(coordinator)
    }

    #[must_use]
    pub fn with_timer_pool(self, pool: &'a mut TimerPool) -> Self {
        self.with_participant(pool)
    }

    #[must_use]
    pub fn with_cooldown_pool(self, pool: &'a mut CooldownPool) -> Self {
        self.with_participant(pool)
    }

    #[must_use]
    pub fn with_layered_time_scale(self, scale: &'a mut LayeredTimeScale) -> Self {
        self.with_participant(scale)
    }

    #[must_use]
    pub fn with_gameplay_tags(self, tags: &'a mut GameplayTagSet) -> Self {
        self.with_participant(tags)
    }

    #[must_use]
    pub fn with_stat_set(self, stats: &'a mut StatSet) -> Self {
        self.with_participant(stats)
    }

    #[must_use]
    pub fn with_state_machine<S: FsmState, E: FsmEvent, C>(
        self,
        fsm: &'a mut StateMachine<S, E, C>,
    ) -> Self {
        self.with_participant(fsm)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.participants.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.participants.is_empty()
    }

    pub fn as_mut_slice(&mut self) -> &mut [&'a mut dyn PieParticipant] {
        &mut self.participants
    }

    pub fn capture_all(&mut self) {
        for participant in &mut self.participants {
            participant.capture_pie_snapshot();
        }
    }

    pub fn reset_all(&mut self) {
        for participant in &mut self.participants {
            participant.reset_pie_state();
        }
    }

    pub fn restore_all(&mut self) {
        for participant in &mut self.participants {
            participant.restore_pie_snapshot();
        }
    }

    #[must_use]
    pub fn participant_hashes(&self) -> BTreeMap<String, [u8; 32]> {
        let mut hashes = BTreeMap::new();
        for participant in &self.participants {
            hashes.insert(
                participant.participant_name().to_owned(),
                participant.state_hash(),
            );
        }
        hashes
    }
}

#[derive(Debug, Clone)]
pub struct PieTimeMachineAdapter {
    timeline: SnapshotTimeline,
    audio_snapshots: BTreeMap<u64, Vec<u8>>,
    auxiliary_snapshots: BTreeMap<u64, BTreeMap<String, Vec<u8>>>,
}

impl PieTimeMachineAdapter {
    pub fn new(branch_id: u64, config: TimelineConfig) -> Result<Self, TimeMachineError> {
        Ok(Self {
            timeline: SnapshotTimeline::new(branch_id, config)?,
            audio_snapshots: BTreeMap::new(),
            auxiliary_snapshots: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn timeline(&self) -> &SnapshotTimeline {
        &self.timeline
    }

    pub fn timeline_mut(&mut self) -> &mut SnapshotTimeline {
        &mut self.timeline
    }

    #[must_use]
    pub fn audio_snapshot_at(&self, tick: u64) -> Option<&[u8]> {
        self.audio_snapshots.get(&tick).map(Vec::as_slice)
    }

    #[must_use]
    pub fn audio_snapshot_count(&self) -> usize {
        self.audio_snapshots.len()
    }

    #[must_use]
    pub fn ui_snapshot_at(&self, tick: u64) -> Option<&[u8]> {
        self.auxiliary_snapshot_at(tick, "ui")
    }

    #[must_use]
    pub fn ui_snapshot_count(&self) -> usize {
        self.auxiliary_snapshots
            .values()
            .filter(|entries| entries.contains_key("ui"))
            .count()
    }

    #[must_use]
    pub fn auxiliary_snapshot_at(&self, tick: u64, participant_name: &str) -> Option<&[u8]> {
        self.auxiliary_snapshots
            .get(&tick)
            .and_then(|entries| entries.get(participant_name))
            .map(Vec::as_slice)
    }

    fn retain_synced_sidecars(&mut self) {
        self.audio_snapshots
            .retain(|&stored_tick, _| self.timeline.keyframe_at(stored_tick).is_some());
        self.auxiliary_snapshots
            .retain(|&stored_tick, _| self.timeline.keyframe_at(stored_tick).is_some());
    }

    pub fn capture_keyframe(
        &mut self,
        tick: u64,
        participants: &mut [&mut dyn TimeMachineParticipant],
        audio: Option<&AudioPieParticipant>,
    ) -> Result<EvictionSummary, TimeMachineError> {
        let mut snapshot = capture_keyframe_from_participants(tick, participants)?;
        if let Some(audio_pie) = audio {
            let audio_hash = audio_pie.state_hash();
            snapshot
                .participant_hashes
                .insert(audio_pie.participant_name().to_owned(), audio_hash);
            self.audio_snapshots
                .insert(tick, audio_pie.export_time_machine_bytes());
        }
        let summary = self.timeline.record_keyframe(snapshot)?;
        self.retain_synced_sidecars();
        Ok(summary)
    }

    pub fn capture_engine_keyframe(
        &mut self,
        tick: u64,
        engine: &mut EnginePieParticipants,
    ) -> Result<EvictionSummary, TimeMachineError> {
        let mut snapshot = {
            let mut primary = engine.time_machine_participants_mut();
            capture_keyframe_from_participants(tick, &mut primary)?
        };
        let audio_name = engine.audio.participant_name().to_owned();
        let audio_hash = engine.audio.state_hash();
        let audio_bytes = engine.audio.encode_snapshot_blob();
        snapshot.participant_hashes.insert(audio_name, audio_hash);
        self.audio_snapshots.insert(tick, audio_bytes);

        let ui_name = engine.ui.participant_name().to_owned();
        let ui_hash = engine.ui.state_hash();
        let ui_bytes = engine.ui.encode_snapshot_blob();
        snapshot.participant_hashes.insert(ui_name.clone(), ui_hash);
        self.auxiliary_snapshots
            .entry(tick)
            .or_default()
            .insert(ui_name, ui_bytes);

        let summary = self.timeline.record_keyframe(snapshot)?;
        self.retain_synced_sidecars();
        Ok(summary)
    }

    pub fn record_engine_tick(
        &mut self,
        tick: u64,
        engine: &mut EnginePieParticipants,
    ) -> Result<Option<EvictionSummary>, TimeMachineError> {
        if self.timeline.should_capture_keyframe(tick) {
            return self.capture_engine_keyframe(tick, engine).map(Some);
        }
        let mut layer_hashes = BTreeMap::new();
        layer_hashes.insert(HashLayer::RngClock, engine.core_runtime.state_hash());
        layer_hashes.insert(HashLayer::Physics, engine.physics.state_hash());
        layer_hashes.insert(HashLayer::Nav, engine.nav.state_hash());
        layer_hashes.insert(HashLayer::Input, engine.input.state_hash());
        layer_hashes.insert(HashLayer::Animation, engine.animation.state_hash());
        let world_hash = LayeredWorldHash::from_layer_map(&layer_hashes);
        self.timeline.record_tick_hash(tick, world_hash)?;
        Ok(None)
    }

    pub fn restore_engine_keyframe(
        &self,
        tick: u64,
        engine: &mut EnginePieParticipants,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let Some(snapshot) = self.timeline.keyframe_at(tick) else {
            return Err(TimeMachineError::NoPrecedingKeyframe {
                target_tick: tick,
                earliest_keyframe_tick: self.timeline.earliest_keyframe_tick(),
            });
        };
        let restored_world_hash = {
            let mut primary = engine.time_machine_participants_mut();
            restore_keyframe_to_participants(snapshot, &mut primary)?
        };
        if let Some(audio_bytes) = self.audio_snapshots.get(&tick) {
            engine.audio.reset_pie_state();
            engine.audio.decode_snapshot_blob(audio_bytes)?;
            if let Some(&expected_audio_hash) = snapshot
                .participant_hashes
                .get(engine.audio.participant_name())
                && engine.audio.state_hash() != expected_audio_hash
            {
                return Err(TimeMachineError::DriverError {
                    tick,
                    detail: "audio participant state hash mismatch after time machine restore"
                        .to_owned(),
                });
            }
        }
        if let Some(ui_bytes) = self.auxiliary_snapshot_at(tick, engine.ui.participant_name()) {
            engine.ui.reset_pie_state();
            engine.ui.decode_snapshot_blob(ui_bytes)?;
            if let Some(&expected_ui_hash) = snapshot
                .participant_hashes
                .get(engine.ui.participant_name())
                && engine.ui.state_hash() != expected_ui_hash
            {
                return Err(TimeMachineError::DriverError {
                    tick,
                    detail: "ui participant state hash mismatch after time machine restore"
                        .to_owned(),
                });
            }
        }
        Ok(restored_world_hash)
    }

    pub fn capture_standard_app_keyframe(
        &mut self,
        app: &EngineApp,
    ) -> Result<EvictionSummary, TimeMachineError> {
        let tick = app.tick();
        let mut layers = BTreeMap::new();
        let mut layer_hashes = BTreeMap::new();
        let mut participant_hashes = BTreeMap::new();

        let rng = app
            .resources()
            .get::<DeterministicRng>()
            .copied()
            .unwrap_or_else(|| DeterministicRng::new(0));
        let mut rng_clock_blob = Vec::with_capacity(45);
        let cfg = app.clock().substep_config();
        rng_clock_blob.extend_from_slice(&CORE_RUNTIME_SNAPSHOT_MAGIC);
        rng_clock_blob.extend_from_slice(&CORE_RUNTIME_SNAPSHOT_VERSION.to_le_bytes());
        rng_clock_blob.extend_from_slice(&rng.state().to_le_bytes());
        rng_clock_blob.extend_from_slice(&canonical_f32_bits(cfg.fixed_dt()).to_le_bytes());
        rng_clock_blob.extend_from_slice(&canonical_f32_bits(cfg.max_frame_dt()).to_le_bytes());
        rng_clock_blob.extend_from_slice(&cfg.max_substeps().to_le_bytes());
        rng_clock_blob.push(u8::from(cfg.discard_excess_accumulator()));
        rng_clock_blob
            .extend_from_slice(&canonical_f32_bits(app.clock().time_scale()).to_le_bytes());
        rng_clock_blob
            .extend_from_slice(&canonical_f32_bits(app.clock().accumulator()).to_le_bytes());
        rng_clock_blob.extend_from_slice(&app.clock().step_count().to_le_bytes());
        let rng_clock_hash = hash_rng_clock(&rng, app.clock());
        layer_hashes.insert(HashLayer::RngClock, rng_clock_hash);
        participant_hashes.insert("core_runtime".to_owned(), rng_clock_hash);
        layers.insert(
            HashLayer::RngClock,
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::RngClock,
                "core_runtime",
                rng_clock_blob,
                rng_clock_hash,
            ),
        );

        if let Some(physics) = app.resources().get::<PhysicsWorld>() {
            let blob = <PhysicsWorld as TimeMachineParticipant>::encode_snapshot_blob(physics);
            let hash = <PhysicsWorld as PieParticipant>::state_hash(physics);
            layer_hashes.insert(HashLayer::Physics, hash);
            participant_hashes.insert("physics".to_owned(), hash);
            layers.insert(
                HashLayer::Physics,
                LayerSnapshotBlob::with_explicit_hash(HashLayer::Physics, "physics", blob, hash),
            );
        }

        let nav_runtime = app.resources().get::<NavRuntime>();
        let nav_flow = app.resources().get::<FlowFieldGrid>();
        let nav_sched = app.resources().get::<StaggeredScheduler>();
        if nav_runtime.is_some() || nav_flow.is_some() || nav_sched.is_some() {
            let blob = encode_nav_parts_blob(nav_runtime, nav_flow, nav_sched);
            let hash = crate::assembly::compute_nav_layer_hash(app);
            layer_hashes.insert(HashLayer::Nav, hash);
            participant_hashes.insert("nav".to_owned(), hash);
            layers.insert(
                HashLayer::Nav,
                LayerSnapshotBlob::with_explicit_hash(HashLayer::Nav, "nav", blob, hash),
            );
        }

        if let Some(input) = app.resources().get::<InputRuntime>() {
            let blob = <InputRuntime as TimeMachineParticipant>::encode_snapshot_blob(input);
            let hash = <InputRuntime as PieParticipant>::state_hash(input);
            layer_hashes.insert(HashLayer::Input, hash);
            participant_hashes.insert("input".to_owned(), hash);
            layers.insert(
                HashLayer::Input,
                LayerSnapshotBlob::with_explicit_hash(HashLayer::Input, "input", blob, hash),
            );
        }

        let anim_blob = capture_animation_world_snapshot_blob(app.world());
        let anim_hash = animation_world_state_hash_blake3(app.world());
        layer_hashes.insert(HashLayer::Animation, anim_hash);
        participant_hashes.insert("animation".to_owned(), anim_hash);
        layers.insert(
            HashLayer::Animation,
            LayerSnapshotBlob::with_explicit_hash(
                HashLayer::Animation,
                "animation",
                anim_blob,
                anim_hash,
            ),
        );

        if let Some(audio) = app.resources().get::<AudioService>() {
            let audio_hash = <AudioService as PieParticipant>::state_hash(audio);
            let audio_bytes = <AudioService as TimeMachineParticipant>::encode_snapshot_blob(audio);
            participant_hashes.insert("audio".to_owned(), audio_hash);
            self.audio_snapshots.insert(tick, audio_bytes);
        }

        if let Some(ui) = app.resources().get::<UiRuntime>() {
            let ui_hash = <UiRuntime as PieParticipant>::state_hash(ui);
            let ui_bytes = <UiRuntime as TimeMachineParticipant>::encode_snapshot_blob(ui);
            participant_hashes.insert("ui".to_owned(), ui_hash);
            self.auxiliary_snapshots
                .entry(tick)
                .or_default()
                .insert("ui".to_owned(), ui_bytes);
        }

        let world_hash = LayeredWorldHash::from_layer_map(&layer_hashes);
        let snapshot = KeyframeSnapshot::new(tick, world_hash, layers, participant_hashes);
        let summary = self.timeline.record_keyframe(snapshot)?;
        self.retain_synced_sidecars();
        Ok(summary)
    }

    pub fn restore_standard_app_keyframe(
        &self,
        tick: u64,
        app: &mut EngineApp,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let Some(snapshot) = self.timeline.keyframe_at(tick) else {
            return Err(TimeMachineError::NoPrecedingKeyframe {
                target_tick: tick,
                earliest_keyframe_tick: self.timeline.earliest_keyframe_tick(),
            });
        };
        snapshot.verify_integrity(false)?;

        let mut actual_layer_hashes = BTreeMap::new();

        if let Some(blob) = snapshot.layer_blob(HashLayer::RngClock) {
            let bytes = &blob.payload;
            if bytes.len() != 45 || bytes[0..4] != CORE_RUNTIME_SNAPSHOT_MAGIC {
                return Err(TimeMachineError::ParticipantDecodeFailed {
                    participant_name: "core_runtime".to_owned(),
                    detail: "invalid standard app RngClock snapshot".to_owned(),
                });
            }
            let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if version != CORE_RUNTIME_SNAPSHOT_VERSION {
                return Err(TimeMachineError::ParticipantDecodeFailed {
                    participant_name: "core_runtime".to_owned(),
                    detail: format!("unsupported RngClock snapshot version {version}"),
                });
            }
            let rng_state = u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]);
            let fixed_dt = f32::from_bits(u32::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19],
            ]));
            let max_frame_dt = f32::from_bits(u32::from_le_bytes([
                bytes[20], bytes[21], bytes[22], bytes[23],
            ]));
            let max_substeps = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
            let discard_excess = bytes[28] != 0;
            let time_scale = f32::from_bits(u32::from_le_bytes([
                bytes[29], bytes[30], bytes[31], bytes[32],
            ]));
            let accumulator = f32::from_bits(u32::from_le_bytes([
                bytes[33], bytes[34], bytes[35], bytes[36],
            ]));
            if accumulator != 0.0 {
                return Err(TimeMachineError::ParticipantDecodeFailed {
                    participant_name: "core_runtime".to_owned(),
                    detail: format!(
                        "non-zero sub-tick accumulator ({accumulator}) cannot be restored"
                    ),
                });
            }
            let step_count = u64::from_le_bytes([
                bytes[37], bytes[38], bytes[39], bytes[40], bytes[41], bytes[42], bytes[43],
                bytes[44],
            ]);
            let substep_cfg = SubstepConfig::new(fixed_dt, max_frame_dt, max_substeps)
                .with_discard_excess(discard_excess);
            let mut restored_clock = FixedTimestepClock::with_substep_config(substep_cfg);
            restored_clock
                .accumulator_state_mut()
                .set_time_scale(TimeScale::new(time_scale));
            for _ in 0..step_count {
                restored_clock
                    .accumulator_state_mut()
                    .advance_one_fixed_step();
            }
            *app.clock_mut() = restored_clock;
            let restored_rng = DeterministicRng::new(rng_state);
            app.insert_resource(restored_rng);
            actual_layer_hashes.insert(
                HashLayer::RngClock,
                hash_rng_clock(&restored_rng, app.clock()),
            );
        }

        if let Some(blob) = snapshot.layer_blob(HashLayer::Physics)
            && let Some(physics) = app.resources_mut().get_mut::<PhysicsWorld>()
        {
            physics.reset_pie_state();
            <PhysicsWorld as TimeMachineParticipant>::decode_snapshot_blob(physics, &blob.payload)?;
            actual_layer_hashes.insert(
                HashLayer::Physics,
                <PhysicsWorld as PieParticipant>::state_hash(physics),
            );
        }

        if let Some(blob) = snapshot.layer_blob(HashLayer::Nav) {
            let (runtime_slice, flow_slice, sched_slice) =
                parse_nav_parts_blob(&blob.payload, "nav")?;
            if let (Some(bytes), Some(runtime)) =
                (runtime_slice, app.resources_mut().get_mut::<NavRuntime>())
            {
                runtime.reset_pie_state();
                runtime.decode_snapshot_blob(bytes)?;
            }
            if let (Some(bytes), Some(flow)) =
                (flow_slice, app.resources_mut().get_mut::<FlowFieldGrid>())
            {
                flow.reset_pie_state();
                flow.decode_snapshot_blob(bytes)?;
            }
            if let (Some(bytes), Some(sched)) = (
                sched_slice,
                app.resources_mut().get_mut::<StaggeredScheduler>(),
            ) {
                sched.reset_pie_state();
                sched.decode_snapshot_blob(bytes)?;
            }
            actual_layer_hashes
                .insert(HashLayer::Nav, crate::assembly::compute_nav_layer_hash(app));
        }

        if let Some(blob) = snapshot.layer_blob(HashLayer::Input)
            && let Some(input) = app.resources_mut().get_mut::<InputRuntime>()
        {
            input.reset_pie_state();
            <InputRuntime as TimeMachineParticipant>::decode_snapshot_blob(input, &blob.payload)?;
            actual_layer_hashes.insert(
                HashLayer::Input,
                <InputRuntime as PieParticipant>::state_hash(input),
            );
        }

        if let Some(blob) = snapshot.layer_blob(HashLayer::Animation) {
            restore_animation_world_snapshot_blob(app.world_mut(), &blob.payload)?;
            actual_layer_hashes.insert(
                HashLayer::Animation,
                animation_world_state_hash_blake3(app.world()),
            );
        }

        let actual_world_hash = LayeredWorldHash::from_layer_map(&actual_layer_hashes);
        let diagnostic = snapshot.world_hash.diagnose_against(&actual_world_hash);
        if !diagnostic.is_consistent() {
            return Err(TimeMachineError::RestoreHashMismatch {
                tick,
                diagnostic: Box::new(diagnostic),
            });
        }

        if let Some(audio_bytes) = self.audio_snapshots.get(&tick)
            && let Some(audio) = app.resources_mut().get_mut::<AudioService>()
        {
            audio.reset_pie_runtime();
            <AudioService as TimeMachineParticipant>::decode_snapshot_blob(audio, audio_bytes)?;
            if let Some(&expected) = snapshot.participant_hashes.get("audio")
                && <AudioService as PieParticipant>::state_hash(audio) != expected
            {
                return Err(TimeMachineError::DriverError {
                    tick,
                    detail: "audio service state hash mismatch after standard app restore"
                        .to_owned(),
                });
            }
        }

        if let Some(ui_bytes) = self.auxiliary_snapshot_at(tick, "ui")
            && let Some(ui) = app.resources_mut().get_mut::<UiRuntime>()
        {
            ui.reset_pie_state();
            <UiRuntime as TimeMachineParticipant>::decode_snapshot_blob(ui, ui_bytes)?;
            if let Some(&expected) = snapshot.participant_hashes.get("ui")
                && <UiRuntime as PieParticipant>::state_hash(ui) != expected
            {
                return Err(TimeMachineError::DriverError {
                    tick,
                    detail: "ui runtime state hash mismatch after standard app restore".to_owned(),
                });
            }
        }

        Ok(actual_world_hash)
    }

    pub fn record_tick(
        &mut self,
        tick: u64,
        participants: &mut [&mut dyn TimeMachineParticipant],
        audio: Option<&AudioPieParticipant>,
    ) -> Result<Option<EvictionSummary>, TimeMachineError> {
        if self.timeline.should_capture_keyframe(tick) {
            return self.capture_keyframe(tick, participants, audio).map(Some);
        }
        let mut layer_hashes = BTreeMap::new();
        for participant in participants.iter() {
            let layer = participant.hash_layer();
            if layer_hashes.contains_key(&layer) {
                return Err(TimeMachineError::DuplicateParticipantLayer {
                    layer,
                    participant_name: participant.participant_name().to_owned(),
                });
            }
            layer_hashes.insert(layer, participant.state_hash());
        }
        let world_hash = LayeredWorldHash::from_layer_map(&layer_hashes);
        self.timeline.record_tick_hash(tick, world_hash)?;
        Ok(None)
    }

    pub fn record_app_tick(
        &mut self,
        tick: u64,
        app: &EngineApp,
        participants: &EnginePieParticipants,
    ) -> Result<(), TimeMachineError> {
        let world_hash = participants.layered_world_hash(app);
        self.timeline.record_tick_hash(tick, world_hash)
    }

    pub fn restore_keyframe(
        &self,
        tick: u64,
        participants: &mut [&mut dyn TimeMachineParticipant],
        audio: Option<&mut AudioPieParticipant>,
    ) -> Result<LayeredWorldHash, TimeMachineError> {
        let Some(snapshot) = self.timeline.keyframe_at(tick) else {
            return Err(TimeMachineError::NoPrecedingKeyframe {
                target_tick: tick,
                earliest_keyframe_tick: self.timeline.earliest_keyframe_tick(),
            });
        };
        let restored_world_hash = restore_keyframe_to_participants(snapshot, participants)?;
        if let Some(audio_pie) = audio {
            let Some(audio_bytes) = self.audio_snapshots.get(&tick) else {
                return Err(TimeMachineError::DriverError {
                    tick,
                    detail: "missing audio snapshot bytes for keyframe".to_owned(),
                });
            };
            audio_pie.reset_pie_state();
            audio_pie
                .import_time_machine_bytes(audio_bytes)
                .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                    participant_name: audio_pie.participant_name().to_owned(),
                    detail: err.to_string(),
                })?;
            if let Some(&expected_audio_hash) = snapshot
                .participant_hashes
                .get(audio_pie.participant_name())
            {
                let actual_audio_hash = audio_pie.state_hash();
                if actual_audio_hash != expected_audio_hash {
                    return Err(TimeMachineError::DriverError {
                        tick,
                        detail: "audio participant state hash mismatch after time machine restore"
                            .to_owned(),
                    });
                }
            }
        }
        Ok(restored_world_hash)
    }

    pub fn seek_to_tick<D: TimeMachineDriver>(
        &self,
        target_tick: u64,
        driver: &mut D,
    ) -> Result<SeekOutcome, TimeMachineError> {
        self.timeline.seek_to_tick(target_tick, driver)
    }

    pub fn branch_takeover<D: TimeMachineDriver>(
        &mut self,
        target_tick: u64,
        new_branch_id: u64,
        driver: &mut D,
    ) -> Result<BranchTakeoverOutcome, TimeMachineError> {
        let outcome = self
            .timeline
            .branch_takeover(target_tick, new_branch_id, driver)?;
        self.audio_snapshots
            .retain(|&stored_tick, _| stored_tick <= target_tick);
        self.auxiliary_snapshots
            .retain(|&stored_tick, _| stored_tick <= target_tick);
        Ok(outcome)
    }
}

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub fn enter_pie_session_with_bundle(
    session: &mut unbound_engine_inspector::PieSession,
    editing_app: &EngineApp,
    inspector: &unbound_engine_inspector::InspectorComponentRegistry,
    spawner: &unbound_engine_assets::ComponentRegistry,
    bundle: &mut PieParticipantBundle<'_>,
    current_undo_len: usize,
) -> Result<EngineApp, unbound_engine_inspector::InspectorError> {
    session.enter(
        editing_app,
        inspector,
        spawner,
        bundle.as_mut_slice(),
        current_undo_len,
    )
}

#[cfg(any(feature = "debug-overlay", feature = "editor", feature = "live-ctl"))]
pub fn exit_pie_session_with_bundle(
    session: &mut unbound_engine_inspector::PieSession,
    editing_app: &mut EngineApp,
    play_app: EngineApp,
    inspector: &unbound_engine_inspector::InspectorComponentRegistry,
    spawner: &unbound_engine_assets::ComponentRegistry,
    bundle: &mut PieParticipantBundle<'_>,
    current_undo_len: usize,
) -> Result<unbound_engine_inspector::PieExitReport, unbound_engine_inspector::InspectorError> {
    session.exit(
        editing_app,
        play_app,
        inspector,
        spawner,
        bundle.as_mut_slice(),
        current_undo_len,
    )
}
