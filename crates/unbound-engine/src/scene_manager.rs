use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex};

use unbound_engine_core::{
    Blake3Hasher, DirtySet, EngineApp, Entity, EventBus, Parent, PieParticipant, SceneHandle,
    SceneLifecycleEvent, SceneLifecyclePhase, SceneLoadMode, SceneMembership, SceneStack,
    SceneStackError, Transform, World, blake3_hash, collect_entities_for_scene, remove_parent,
    set_parent,
};
use unbound_engine_nav::NavRuntime;
use unbound_engine_persist::{
    PersistenceScope, PersistentId, PrefabLibrary, ResolvedScene, SceneDocument, SceneScopeError,
    SceneScopedPersistentRegistry,
};
use unbound_engine_physics::PhysicsWorld;

pub const PHYSICS_SCENE_CLEANUP_HOOK_ID: &str = "physics";
pub const NAV_SCENE_CLEANUP_HOOK_ID: &str = "nav";

const SCENE_MANAGER_HASH_DOMAIN: &str = "unbound.engine.scene_manager.v1";
const STAGED_PLAN_HASH_DOMAIN: &str = "unbound.engine.staged_entity_plan.v1";

#[derive(Clone, Debug, PartialEq)]
pub enum SceneLoadSource {
    InMemoryRon { scene_id: String, ron: String },
    PreparsedDocument(SceneDocument),
    DeferredBytes { request_id: u64, scene_id: String },
}

impl SceneLoadSource {
    #[must_use]
    pub fn in_memory_ron(scene_id: impl Into<String>, ron: impl Into<String>) -> Self {
        Self::InMemoryRon {
            scene_id: scene_id.into(),
            ron: ron.into(),
        }
    }

    #[must_use]
    pub const fn preparsed(document: SceneDocument) -> Self {
        Self::PreparsedDocument(document)
    }

    #[must_use]
    pub fn deferred_bytes(request_id: u64, scene_id: impl Into<String>) -> Self {
        Self::DeferredBytes {
            request_id,
            scene_id: scene_id.into(),
        }
    }

    #[must_use]
    pub fn scene_id(&self) -> &str {
        match self {
            Self::InMemoryRon { scene_id, .. } | Self::DeferredBytes { scene_id, .. } => scene_id,
            Self::PreparsedDocument(document) => &document.scene_id,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SceneStepBudget {
    pub max_ops_per_tick: usize,
    pub max_nodes_per_tick: usize,
}

impl SceneStepBudget {
    #[must_use]
    pub const fn new(max_ops_per_tick: usize, max_nodes_per_tick: usize) -> Self {
        Self {
            max_ops_per_tick,
            max_nodes_per_tick,
        }
    }

    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            max_ops_per_tick: usize::MAX,
            max_nodes_per_tick: usize::MAX,
        }
    }

    #[must_use]
    pub const fn paused() -> Self {
        Self {
            max_ops_per_tick: 0,
            max_nodes_per_tick: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SceneManagerError {
    Stack(SceneStackError),
    Scope(SceneScopeError),
    InvalidRequest {
        detail: String,
    },
    InvalidUtf8 {
        request_id: u64,
        scene_id: String,
        detail: String,
    },
    RonParse {
        scene_id: String,
        detail: String,
    },
    PrefabExpansion {
        scene_id: String,
        detail: String,
    },
    Validation {
        scene_id: String,
        detail: String,
    },
}

impl fmt::Display for SceneManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stack(err) => write!(f, "scene stack error: {err}"),
            Self::Scope(err) => write!(f, "scene scope error: {err}"),
            Self::InvalidRequest { detail } => write!(f, "invalid scene request: {detail}"),
            Self::InvalidUtf8 {
                request_id,
                scene_id,
                detail,
            } => write!(
                f,
                "deferred scene bytes for `{scene_id}` (request {request_id}) are not valid UTF-8: {detail}"
            ),
            Self::RonParse { scene_id, detail } => {
                write!(f, "failed to parse RON for scene `{scene_id}`: {detail}")
            }
            Self::PrefabExpansion { scene_id, detail } => {
                write!(
                    f,
                    "failed to expand prefabs for scene `{scene_id}`: {detail}"
                )
            }
            Self::Validation { scene_id, detail } => {
                write!(f, "failed to validate scene `{scene_id}`: {detail}")
            }
        }
    }
}

impl Error for SceneManagerError {}

impl From<SceneStackError> for SceneManagerError {
    fn from(value: SceneStackError) -> Self {
        Self::Stack(value)
    }
}

impl From<SceneScopeError> for SceneManagerError {
    fn from(value: SceneScopeError) -> Self {
        Self::Scope(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SceneStagingPhase {
    Queued,
    WaitingBytes,
    ParsingRon,
    ExpandingPrefabs,
    Validating,
    ReadyToCommit,
    Committed,
    Failed(SceneManagerError),
    Cancelled,
}

impl SceneStagingPhase {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Queued => hasher.write_bytes(&[0]),
            Self::WaitingBytes => hasher.write_bytes(&[1]),
            Self::ParsingRon => hasher.write_bytes(&[2]),
            Self::ExpandingPrefabs => hasher.write_bytes(&[3]),
            Self::Validating => hasher.write_bytes(&[4]),
            Self::ReadyToCommit => hasher.write_bytes(&[5]),
            Self::Committed => hasher.write_bytes(&[6]),
            Self::Failed(err) => {
                hasher.write_bytes(&[7]);
                hasher.write_str(&err.to_string());
            }
            Self::Cancelled => hasher.write_bytes(&[8]),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StagedEntityNode {
    pub node_id: String,
    pub persistent_id: Option<PersistentId>,
    pub name: String,
    pub parent_node_id: Option<String>,
    pub enabled: bool,
    pub transform: Transform,
    pub tags: BTreeSet<String>,
    pub source_prefab: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct StagedEntityPlan {
    pub scene_id: String,
    pub nodes: Vec<StagedEntityNode>,
}

impl StagedEntityPlan {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(STAGED_PLAN_HASH_DOMAIN);
        hasher.write_str(&self.scene_id);
        hasher.write_u64(self.nodes.len() as u64);
        for node in &self.nodes {
            hasher.write_str(&node.node_id);
            match node.persistent_id {
                Some(id) => {
                    hasher.write_bool(true);
                    hasher.write_u64(id.raw());
                }
                None => hasher.write_bool(false),
            }
            hasher.write_str(&node.name);
            match &node.parent_node_id {
                Some(parent_id) => {
                    hasher.write_bool(true);
                    hasher.write_str(parent_id);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_bool(node.enabled);
            hasher.write_transform(&node.transform);
            hasher.write_u64(node.tags.len() as u64);
            for tag in &node.tags {
                hasher.write_str(tag);
            }
            match &node.source_prefab {
                Some(prefab) => {
                    hasher.write_bool(true);
                    hasher.write_str(prefab);
                }
                None => hasher.write_bool(false),
            }
        }
        hasher.finalize()
    }
}

#[derive(Clone, Debug)]
pub struct SceneStagingJob {
    pub handle: SceneHandle,
    pub scene_id: String,
    pub mode: SceneLoadMode,
    pub persistent: bool,
    pub requested_at_tick: u64,
    pub phase: SceneStagingPhase,
    pub deferred_request_id: Option<u64>,
    pub expanded_node_cursor: usize,
    pub validated_node_cursor: usize,
    source: Option<SceneLoadSource>,
    arrived_ron: Option<String>,
    parsed_document: Option<SceneDocument>,
    resolved_scene: Option<ResolvedScene>,
    staged_nodes: Vec<StagedEntityNode>,
    seen_node_ids: BTreeSet<String>,
    seen_persistent_ids: BTreeSet<PersistentId>,
    plan: Option<StagedEntityPlan>,
}

impl SceneStagingJob {
    #[must_use]
    pub const fn phase(&self) -> &SceneStagingPhase {
        &self.phase
    }

    #[must_use]
    pub const fn plan(&self) -> Option<&StagedEntityPlan> {
        self.plan.as_ref()
    }

    #[must_use]
    pub fn total_resolved_nodes(&self) -> usize {
        self.resolved_scene
            .as_ref()
            .map_or(self.staged_nodes.len(), |scene| scene.node_order.len())
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&self.handle.to_le_bytes());
        hasher.write_str(&self.scene_id);
        hasher.write_bytes(&[self.mode.as_u8()]);
        hasher.write_bool(self.persistent);
        hasher.write_u64(self.requested_at_tick);
        self.phase.write_hash(hasher);
        match self.deferred_request_id {
            Some(id) => {
                hasher.write_bool(true);
                hasher.write_u64(id);
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.expanded_node_cursor as u64);
        hasher.write_u64(self.validated_node_cursor as u64);
        match &self.plan {
            Some(plan) => {
                hasher.write_bool(true);
                hasher.write_bytes(&plan.state_hash());
            }
            None => hasher.write_bool(false),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SceneStepReport {
    pub tick: u64,
    pub ops_executed: usize,
    pub nodes_expanded: usize,
    pub ready_handles: Vec<SceneHandle>,
    pub failed_jobs: Vec<(SceneHandle, SceneManagerError)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SceneCommitReport {
    pub tick: u64,
    pub unloaded_scenes: Vec<SceneHandle>,
    pub committed_scenes: Vec<SceneHandle>,
    pub detached_protected_entities: Vec<Entity>,
    pub despawned_entities: Vec<Entity>,
    pub spawned_entities: Vec<Entity>,
    pub lifecycle_events: Vec<SceneLifecycleEvent>,
}

pub trait SceneEntityCleanupHook: Send + Sync {
    fn hook_id(&self) -> &'static str;
    fn on_scene_unloading(&mut self, handle: SceneHandle, entities: &[Entity]);
    fn on_scene_unloaded_in_app(
        &mut self,
        _handle: SceneHandle,
        _entities: &[Entity],
        _app: &mut EngineApp,
    ) {
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CleanupHookInvocation {
    pub hook_id: &'static str,
    pub handle: SceneHandle,
    pub entities: Vec<Entity>,
}

#[derive(Clone, Debug)]
pub struct RecordingCleanupHook {
    id: &'static str,
    log: Arc<Mutex<Vec<CleanupHookInvocation>>>,
}

impl RecordingCleanupHook {
    #[must_use]
    pub const fn new(id: &'static str, log: Arc<Mutex<Vec<CleanupHookInvocation>>>) -> Self {
        Self { id, log }
    }
}

impl SceneEntityCleanupHook for RecordingCleanupHook {
    fn hook_id(&self) -> &'static str {
        self.id
    }

    fn on_scene_unloading(&mut self, handle: SceneHandle, entities: &[Entity]) {
        if let Ok(mut log) = self.log.lock() {
            log.push(CleanupHookInvocation {
                hook_id: self.id,
                handle,
                entities: entities.to_vec(),
            });
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NavEntityAgentRegistry {
    entity_to_agent: BTreeMap<u64, u64>,
    pie_snapshot: Option<BTreeMap<u64, u64>>,
}

impl NavEntityAgentRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entity_to_agent: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn bind(&mut self, entity: Entity, agent_handle: u64) -> Option<u64> {
        self.entity_to_agent
            .insert(entity.to_bits().get(), agent_handle)
    }

    pub fn unbind(&mut self, entity: Entity) -> Option<u64> {
        self.entity_to_agent.remove(&entity.to_bits().get())
    }

    #[must_use]
    pub fn agent_of(&self, entity: Entity) -> Option<u64> {
        self.entity_to_agent.get(&entity.to_bits().get()).copied()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entity_to_agent.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entity_to_agent.is_empty()
    }

    pub fn clear(&mut self) {
        self.entity_to_agent.clear();
    }
}

impl PieParticipant for NavEntityAgentRegistry {
    fn participant_name(&self) -> &'static str {
        "nav_entity_agent_registry"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.entity_to_agent.clone());
    }

    fn reset_pie_state(&mut self) {
        self.entity_to_agent.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.entity_to_agent = saved;
        } else {
            self.entity_to_agent.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("unbound.engine.nav_entity_agent_registry.v1");
        hasher.write_u64(self.entity_to_agent.len() as u64);
        for (&entity_bits, &agent_handle) in &self.entity_to_agent {
            hasher.write_u64(entity_bits);
            hasher.write_u64(agent_handle);
        }
        hasher.finalize()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PhysicsSceneCleanupHook;

impl SceneEntityCleanupHook for PhysicsSceneCleanupHook {
    fn hook_id(&self) -> &'static str {
        PHYSICS_SCENE_CLEANUP_HOOK_ID
    }

    fn on_scene_unloading(&mut self, _handle: SceneHandle, _entities: &[Entity]) {}

    fn on_scene_unloaded_in_app(
        &mut self,
        _handle: SceneHandle,
        entities: &[Entity],
        app: &mut EngineApp,
    ) {
        if entities.is_empty() {
            return;
        }
        let Some(mut physics) = app.resources_mut().remove::<PhysicsWorld>() else {
            return;
        };
        let mut empty_dirty = DirtySet::new();
        physics.sync_from_ecs(app.world_mut(), &mut empty_dirty);
        app.insert_resource(physics);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NavSceneCleanupHook;

impl SceneEntityCleanupHook for NavSceneCleanupHook {
    fn hook_id(&self) -> &'static str {
        NAV_SCENE_CLEANUP_HOOK_ID
    }

    fn on_scene_unloading(&mut self, _handle: SceneHandle, _entities: &[Entity]) {}

    fn on_scene_unloaded_in_app(
        &mut self,
        _handle: SceneHandle,
        entities: &[Entity],
        app: &mut EngineApp,
    ) {
        if entities.is_empty() {
            return;
        }
        let mut agents_to_remove = Vec::new();
        if let Some(binding_registry) = app.resources_mut().get_mut::<NavEntityAgentRegistry>() {
            for &entity in entities {
                if let Some(agent_handle) = binding_registry.unbind(entity) {
                    agents_to_remove.push(agent_handle);
                }
            }
        }
        if agents_to_remove.is_empty() {
            return;
        }
        if let Some(nav) = app.resources_mut().get_mut::<NavRuntime>() {
            for agent_handle in agents_to_remove {
                let _ = nav.remove_agent(agent_handle);
            }
        }
    }
}

pub trait DeterministicSceneStepper {
    fn step_staging(
        &mut self,
        tick: u64,
        budget: SceneStepBudget,
        prefabs: &PrefabLibrary,
        registry: &SceneScopedPersistentRegistry,
    ) -> SceneStepReport;
}

#[derive(Clone, Debug)]
struct LatchedBytePayload {
    arrived_tick: u64,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct SceneManagerPieSnapshot {
    stack: SceneStack,
    staging_jobs: BTreeMap<SceneHandle, SceneStagingJob>,
    terminal_phases: BTreeMap<SceneHandle, SceneStagingPhase>,
    pending_replace: Option<SceneHandle>,
    pre_replace_stack: Option<SceneStack>,
    pending_unloads: BTreeSet<SceneHandle>,
    pending_latched_bytes: BTreeMap<u64, LatchedBytePayload>,
    committed_count: u64,
    unloaded_count: u64,
    failed_count: u64,
    cancelled_count: u64,
}

pub struct SceneManager {
    stack: SceneStack,
    staging_jobs: BTreeMap<SceneHandle, SceneStagingJob>,
    terminal_phases: BTreeMap<SceneHandle, SceneStagingPhase>,
    pending_replace: Option<SceneHandle>,
    pre_replace_stack: Option<SceneStack>,
    pending_unloads: BTreeSet<SceneHandle>,
    pending_latched_bytes: BTreeMap<u64, LatchedBytePayload>,
    cleanup_hooks: BTreeMap<&'static str, Box<dyn SceneEntityCleanupHook>>,
    committed_count: u64,
    unloaded_count: u64,
    failed_count: u64,
    cancelled_count: u64,
    pie_snapshot: Option<SceneManagerPieSnapshot>,
}

impl Default for SceneManager {
    fn default() -> Self {
        Self::new()
    }
}

impl SceneManager {
    #[must_use]
    pub fn new() -> Self {
        Self::with_stack(SceneStack::new())
    }

    #[must_use]
    pub fn with_stack(stack: SceneStack) -> Self {
        Self {
            stack,
            staging_jobs: BTreeMap::new(),
            terminal_phases: BTreeMap::new(),
            pending_replace: None,
            pre_replace_stack: None,
            pending_unloads: BTreeSet::new(),
            pending_latched_bytes: BTreeMap::new(),
            cleanup_hooks: BTreeMap::new(),
            committed_count: 0,
            unloaded_count: 0,
            failed_count: 0,
            cancelled_count: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stack.is_empty()
            && self.staging_jobs.is_empty()
            && self.pending_unloads.is_empty()
            && self.pending_latched_bytes.is_empty()
    }

    #[must_use]
    pub const fn stack(&self) -> &SceneStack {
        &self.stack
    }

    #[must_use]
    pub fn job(&self, handle: SceneHandle) -> Option<&SceneStagingJob> {
        self.staging_jobs.get(&handle)
    }

    #[must_use]
    pub fn job_phase(&self, handle: SceneHandle) -> Option<&SceneStagingPhase> {
        self.staging_jobs
            .get(&handle)
            .map(|job| &job.phase)
            .or_else(|| self.terminal_phases.get(&handle))
    }

    #[must_use]
    pub const fn pending_replace(&self) -> Option<SceneHandle> {
        self.pending_replace
    }

    #[must_use]
    pub fn staging_job_count(&self) -> usize {
        self.staging_jobs.len()
    }

    #[must_use]
    pub fn with_default_cleanup_hooks() -> Self {
        let mut manager = Self::new();
        manager.register_cleanup_hook(Box::new(PhysicsSceneCleanupHook));
        manager.register_cleanup_hook(Box::new(NavSceneCleanupHook));
        manager
    }

    #[must_use]
    pub fn has_cleanup_hook(&self, hook_id: &str) -> bool {
        self.cleanup_hooks.contains_key(hook_id)
    }

    #[must_use]
    pub fn cleanup_hook_ids(&self) -> Vec<&'static str> {
        self.cleanup_hooks.keys().copied().collect()
    }

    pub fn notify_hooks_after_unload_in_app(
        &mut self,
        handle: SceneHandle,
        entities: &[Entity],
        app: &mut EngineApp,
    ) {
        for hook in self.cleanup_hooks.values_mut() {
            hook.on_scene_unloaded_in_app(handle, entities, app);
        }
    }

    pub fn register_cleanup_hook(
        &mut self,
        hook: Box<dyn SceneEntityCleanupHook>,
    ) -> Option<Box<dyn SceneEntityCleanupHook>> {
        self.cleanup_hooks.insert(hook.hook_id(), hook)
    }

    pub fn unregister_cleanup_hook(
        &mut self,
        hook_id: &'static str,
    ) -> Option<Box<dyn SceneEntityCleanupHook>> {
        self.cleanup_hooks.remove(hook_id)
    }

    pub fn latch_arrived_bytes(&mut self, tick: u64, request_id: u64, bytes: Vec<u8>) {
        if request_id == 0 {
            return;
        }
        self.pending_latched_bytes.insert(
            request_id,
            LatchedBytePayload {
                arrived_tick: tick,
                bytes,
            },
        );
    }

    pub fn request_load(
        &mut self,
        source: SceneLoadSource,
        mode: SceneLoadMode,
        persistent: bool,
        tick: u64,
    ) -> Result<(SceneHandle, Vec<SceneLifecycleEvent>), SceneManagerError> {
        let scene_id = source.scene_id().to_string();
        if scene_id.trim().is_empty() {
            return Err(SceneManagerError::Stack(SceneStackError::EmptySceneId));
        }

        let deferred_request_id = match &source {
            SceneLoadSource::DeferredBytes { request_id, .. } => {
                if *request_id == 0 {
                    return Err(SceneManagerError::InvalidRequest {
                        detail: "deferred request_id must be non-zero".to_string(),
                    });
                }
                let duplicate_active = self
                    .staging_jobs
                    .values()
                    .any(|job| job.deferred_request_id == Some(*request_id));
                if duplicate_active {
                    return Err(SceneManagerError::InvalidRequest {
                        detail: format!("duplicate active deferred request_id {request_id}"),
                    });
                }
                Some(*request_id)
            }
            SceneLoadSource::InMemoryRon { .. } | SceneLoadSource::PreparsedDocument(_) => None,
        };

        let mut events = Vec::new();
        if mode == SceneLoadMode::Replace {
            if let Some(old_replace_handle) = self.pending_replace.take() {
                self.staging_jobs.remove(&old_replace_handle);
                self.terminal_phases
                    .insert(old_replace_handle, SceneStagingPhase::Cancelled);
                self.cancelled_count = self.cancelled_count.saturating_add(1);
                if let Ok(ev) = self.stack.begin_unload(old_replace_handle, tick) {
                    events.push(ev);
                }
                if let Ok(ev) = self.stack.finalize_unload(old_replace_handle, tick) {
                    events.push(ev);
                }
            }
            if self.pre_replace_stack.is_none() {
                self.pre_replace_stack = Some(self.stack.clone());
            }
        }

        let (handle, stack_events) =
            self.stack
                .begin_load(scene_id.clone(), mode, persistent, tick)?;
        events.extend(stack_events);

        let job = SceneStagingJob {
            handle,
            scene_id,
            mode,
            persistent,
            requested_at_tick: tick,
            phase: SceneStagingPhase::Queued,
            deferred_request_id,
            expanded_node_cursor: 0,
            validated_node_cursor: 0,
            source: Some(source),
            arrived_ron: None,
            parsed_document: None,
            resolved_scene: None,
            staged_nodes: Vec::new(),
            seen_node_ids: BTreeSet::new(),
            seen_persistent_ids: BTreeSet::new(),
            plan: None,
        };

        self.terminal_phases.remove(&handle);
        self.staging_jobs.insert(handle, job);
        if mode == SceneLoadMode::Replace {
            self.pending_replace = Some(handle);
        }

        Ok((handle, events))
    }

    pub fn request_unload(
        &mut self,
        handle: SceneHandle,
        tick: u64,
    ) -> Result<Vec<SceneLifecycleEvent>, SceneManagerError> {
        if let Some(removed_job) = self.staging_jobs.remove(&handle) {
            self.terminal_phases
                .insert(handle, SceneStagingPhase::Cancelled);
            self.cancelled_count = self.cancelled_count.saturating_add(1);
            let mut events = Vec::new();
            if removed_job.mode == SceneLoadMode::Replace && self.pending_replace == Some(handle) {
                self.pending_replace = None;
                if let Some(saved_stack) = self.pre_replace_stack.take()
                    && self.staging_jobs.is_empty()
                {
                    self.stack = saved_stack;
                    return Ok(events);
                }
            }
            if let Ok(ev) = self.stack.begin_unload(handle, tick) {
                events.push(ev);
            }
            if let Ok(ev) = self.stack.finalize_unload(handle, tick) {
                events.push(ev);
            }
            return Ok(events);
        }

        let ev = self.stack.begin_unload(handle, tick)?;
        self.pending_unloads.insert(handle);
        Ok(vec![ev])
    }

    pub fn step_staging(
        &mut self,
        tick: u64,
        budget: SceneStepBudget,
        prefabs: &PrefabLibrary,
        registry: &SceneScopedPersistentRegistry,
    ) -> SceneStepReport {
        <Self as DeterministicSceneStepper>::step_staging(self, tick, budget, prefabs, registry)
    }

    pub fn commit_ready_scenes(
        &mut self,
        tick: u64,
        world: &mut World,
        registry: &mut SceneScopedPersistentRegistry,
        events: &mut EventBus<SceneLifecycleEvent>,
    ) -> SceneCommitReport {
        let mut report = SceneCommitReport {
            tick,
            ..SceneCommitReport::default()
        };

        let ready_replace = self.pending_replace.filter(|handle| {
            self.staging_jobs
                .get(handle)
                .is_some_and(|job| job.phase == SceneStagingPhase::ReadyToCommit)
        });

        let mut ready_additives = Vec::new();
        for (&handle, job) in &self.staging_jobs {
            if job.mode == SceneLoadMode::Additive && job.phase == SceneStagingPhase::ReadyToCommit
            {
                ready_additives.push(handle);
            }
        }

        let mut unload_targets_lifo = Vec::new();
        let mut seen_unloads = BTreeSet::new();
        let reverse_stack_handles: Vec<SceneHandle> = self
            .stack
            .handles_in_order()
            .iter()
            .rev()
            .copied()
            .collect();

        for handle in reverse_stack_handles {
            let Some(entry) = self.stack.get(handle) else {
                continue;
            };
            let explicitly_unloading = self.pending_unloads.contains(&handle);
            let replace_unloading = ready_replace.is_some()
                && entry.phase == SceneLifecyclePhase::Unloading
                && !entry.persistent
                && ready_replace != Some(handle);

            if (explicitly_unloading || replace_unloading) && seen_unloads.insert(handle) {
                unload_targets_lifo.push(handle);
            }
        }

        for unload_handle in unload_targets_lifo {
            self.pending_unloads.remove(&unload_handle);
            self.execute_atomic_scene_unload(
                unload_handle,
                tick,
                world,
                registry,
                events,
                &mut report,
            );
        }

        let mut commit_order = Vec::new();
        if let Some(replace_handle) = ready_replace {
            commit_order.push(replace_handle);
        }
        commit_order.extend(ready_additives);

        for commit_handle in commit_order {
            let is_still_ready = self
                .staging_jobs
                .get(&commit_handle)
                .is_some_and(|job| job.phase == SceneStagingPhase::ReadyToCommit);
            if !is_still_ready {
                continue;
            }
            if self.staging_jobs.get(&commit_handle).is_some_and(|job| {
                job.mode == SceneLoadMode::Replace && self.pending_replace != Some(commit_handle)
            }) {
                continue;
            }

            let Some(mut job) = self.staging_jobs.remove(&commit_handle) else {
                continue;
            };
            let Some(plan) = job.plan.take() else {
                continue;
            };

            let candidate_ids: Vec<PersistentId> = plan
                .nodes
                .iter()
                .filter_map(|node| node.persistent_id)
                .collect();
            if let Err(scope_err) = registry.validate_batch_available(&candidate_ids, &[]) {
                let err = SceneManagerError::Scope(scope_err);
                self.terminal_phases
                    .insert(commit_handle, SceneStagingPhase::Failed(err));
                self.failed_count = self.failed_count.saturating_add(1);
                if job.mode == SceneLoadMode::Replace && self.pending_replace == Some(commit_handle)
                {
                    self.pending_replace = None;
                    self.pre_replace_stack = None;
                }
                if let Ok(ev) = self.stack.begin_unload(commit_handle, tick) {
                    events.push(ev.clone());
                    report.lifecycle_events.push(ev);
                }
                if let Ok(ev) = self.stack.finalize_unload(commit_handle, tick) {
                    events.push(ev.clone());
                    report.lifecycle_events.push(ev);
                }
                continue;
            }

            let mut spawned_by_node_id: BTreeMap<String, Entity> = BTreeMap::new();
            let mut register_entries: Vec<(PersistentId, Entity, PersistenceScope)> = Vec::new();
            let mut spawned_for_scene: Vec<Entity> = Vec::with_capacity(plan.nodes.len());

            for node in &plan.nodes {
                let entity = world.spawn((
                    node.transform,
                    SceneMembership::new(commit_handle, job.persistent),
                ));
                spawned_by_node_id.insert(node.node_id.clone(), entity);
                spawned_for_scene.push(entity);

                if let Some(parent_id) = &node.parent_node_id
                    && let Some(&parent_entity) = spawned_by_node_id.get(parent_id)
                {
                    let _ = set_parent(world, entity, parent_entity, None);
                }
                if let Some(pid) = node.persistent_id {
                    register_entries.push((pid, entity, PersistenceScope::Scene(commit_handle)));
                }
            }

            if !register_entries.is_empty()
                && let Err(scope_err) = registry.register_batch(&register_entries)
            {
                for entity in spawned_for_scene {
                    let _ = world.despawn(entity);
                }
                let err = SceneManagerError::Scope(scope_err);
                self.terminal_phases
                    .insert(commit_handle, SceneStagingPhase::Failed(err));
                self.failed_count = self.failed_count.saturating_add(1);
                if job.mode == SceneLoadMode::Replace && self.pending_replace == Some(commit_handle)
                {
                    self.pending_replace = None;
                    self.pre_replace_stack = None;
                }
                if let Ok(ev) = self.stack.begin_unload(commit_handle, tick) {
                    events.push(ev.clone());
                    report.lifecycle_events.push(ev);
                }
                if let Ok(ev) = self.stack.finalize_unload(commit_handle, tick) {
                    events.push(ev.clone());
                    report.lifecycle_events.push(ev);
                }
                continue;
            }

            if let Ok(ev) = self.stack.mark_active(commit_handle, tick) {
                events.push(ev.clone());
                report.lifecycle_events.push(ev);
            }

            if job.mode == SceneLoadMode::Replace && self.pending_replace == Some(commit_handle) {
                self.pending_replace = None;
                self.pre_replace_stack = None;
            }

            self.terminal_phases
                .insert(commit_handle, SceneStagingPhase::Committed);
            self.committed_count = self.committed_count.saturating_add(1);
            report.spawned_entities.extend(spawned_for_scene);
            report.committed_scenes.push(commit_handle);
        }

        report
    }

    fn execute_atomic_scene_unload(
        &mut self,
        unload_handle: SceneHandle,
        tick: u64,
        world: &mut World,
        registry: &mut SceneScopedPersistentRegistry,
        events: &mut EventBus<SceneLifecycleEvent>,
        report: &mut SceneCommitReport,
    ) {
        let plan = registry.plan_scene_unload(unload_handle, |entity| {
            world
                .get::<Parent>(entity)
                .ok()
                .map(|parent| parent.entity())
        });

        let mut detached_set = BTreeSet::new();
        for entry in &plan.protected_children_to_detach {
            if detached_set.insert(entry.child_entity) {
                let _ = remove_parent(world, entry.child_entity, None);
                report.detached_protected_entities.push(entry.child_entity);
            }
        }

        let mut entities_set = BTreeSet::new();
        for &(_, entity) in &plan.entities_to_despawn {
            if registry.scope_of_entity(entity) != Some(PersistenceScope::Global) {
                entities_set.insert(entity);
            }
        }
        for entity in collect_entities_for_scene(world, unload_handle) {
            if registry.scope_of_entity(entity) != Some(PersistenceScope::Global) {
                entities_set.insert(entity);
            }
        }

        for candidate in world.entities_sorted() {
            if entities_set.contains(&candidate) || detached_set.contains(&candidate) {
                continue;
            }
            let parent_entity = world.get::<Parent>(candidate).ok().map(|p| p.entity());
            if let Some(parent_entity) = parent_entity
                && entities_set.contains(&parent_entity)
            {
                let _ = remove_parent(world, candidate, None);
                detached_set.insert(candidate);
                report.detached_protected_entities.push(candidate);
            }
        }

        let entities_sorted: Vec<Entity> = entities_set.into_iter().collect();
        for hook in self.cleanup_hooks.values_mut() {
            hook.on_scene_unloading(unload_handle, &entities_sorted);
        }

        let _ = registry.commit_scene_unload(unload_handle);
        for &entity in &entities_sorted {
            if world.despawn(entity).is_ok() {
                report.despawned_entities.push(entity);
            }
        }

        if let Ok(ev) = self.stack.finalize_unload(unload_handle, tick) {
            events.push(ev.clone());
            report.lifecycle_events.push(ev);
        }

        self.unloaded_count = self.unloaded_count.saturating_add(1);
        report.unloaded_scenes.push(unload_handle);
    }

    fn fail_staging_job(
        &mut self,
        handle: SceneHandle,
        tick: u64,
        err: SceneManagerError,
        report: &mut SceneStepReport,
    ) {
        let removed_mode = self.staging_jobs.remove(&handle).map(|job| job.mode);
        self.terminal_phases
            .insert(handle, SceneStagingPhase::Failed(err.clone()));
        self.failed_count = self.failed_count.saturating_add(1);
        report.failed_jobs.push((handle, err));

        if removed_mode == Some(SceneLoadMode::Replace) && self.pending_replace == Some(handle) {
            self.pending_replace = None;
            if let Some(saved_stack) = self.pre_replace_stack.take()
                && self.staging_jobs.is_empty()
            {
                self.stack = saved_stack;
                return;
            }
        }

        let _ = self.stack.begin_unload(handle, tick);
        let _ = self.stack.finalize_unload(handle, tick);
    }

    fn drain_arrived_bytes_at_tick(&mut self, tick: u64, report: &mut SceneStepReport) {
        let ready_request_ids: Vec<u64> = self
            .pending_latched_bytes
            .iter()
            .filter(|(_, payload)| payload.arrived_tick <= tick)
            .map(|(&request_id, _)| request_id)
            .collect();

        for request_id in ready_request_ids {
            let Some(payload) = self.pending_latched_bytes.remove(&request_id) else {
                continue;
            };

            let target_handle = self
                .staging_jobs
                .iter()
                .find(|(_, job)| {
                    job.deferred_request_id == Some(request_id)
                        && matches!(
                            job.phase,
                            SceneStagingPhase::Queued | SceneStagingPhase::WaitingBytes
                        )
                })
                .map(|(&handle, _)| handle);

            let Some(handle) = target_handle else {
                continue;
            };

            match String::from_utf8(payload.bytes) {
                Ok(ron_text) => {
                    if let Some(job) = self.staging_jobs.get_mut(&handle) {
                        job.arrived_ron = Some(ron_text);
                        if job.phase == SceneStagingPhase::WaitingBytes {
                            job.phase = SceneStagingPhase::ParsingRon;
                        }
                    }
                }
                Err(utf8_err) => {
                    let scene_id = self
                        .staging_jobs
                        .get(&handle)
                        .map_or_else(String::new, |job| job.scene_id.clone());
                    let err = SceneManagerError::InvalidUtf8 {
                        request_id,
                        scene_id,
                        detail: utf8_err.to_string(),
                    };
                    self.fail_staging_job(handle, tick, err, report);
                }
            }
        }
    }

    fn scheduled_staging_handles(&self) -> Vec<SceneHandle> {
        let mut handles = Vec::with_capacity(self.staging_jobs.len());
        if let Some(replace_handle) = self.pending_replace
            && self.staging_jobs.contains_key(&replace_handle)
        {
            handles.push(replace_handle);
        }
        for (&handle, job) in &self.staging_jobs {
            if job.mode == SceneLoadMode::Additive {
                handles.push(handle);
            }
        }
        handles
    }

    fn unloading_handles_for_validation(&self, mode: SceneLoadMode) -> Vec<SceneHandle> {
        match mode {
            SceneLoadMode::Replace => self
                .stack
                .unloading_scenes()
                .into_iter()
                .filter(|entry| !entry.persistent)
                .map(|entry| entry.handle)
                .collect(),
            SceneLoadMode::Additive => self.pending_unloads.iter().copied().collect(),
        }
    }

    #[must_use]
    pub fn compute_scene_layer_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(SCENE_MANAGER_HASH_DOMAIN);
        hasher.write_bytes(&self.stack.state_hash());
        match self.pending_replace {
            Some(handle) => {
                hasher.write_bool(true);
                hasher.write_bytes(&handle.to_le_bytes());
            }
            None => hasher.write_bool(false),
        }
        hasher.write_u64(self.pending_unloads.len() as u64);
        for &handle in &self.pending_unloads {
            hasher.write_bytes(&handle.to_le_bytes());
        }
        hasher.write_u64(self.staging_jobs.len() as u64);
        for job in self.staging_jobs.values() {
            job.write_hash(&mut hasher);
        }
        hasher.write_u64(self.pending_latched_bytes.len() as u64);
        for (&request_id, payload) in &self.pending_latched_bytes {
            hasher.write_u64(request_id);
            hasher.write_u64(payload.arrived_tick);
            hasher.write_bytes(&blake3_hash(&payload.bytes));
        }
        hasher.write_u64(self.committed_count);
        hasher.write_u64(self.unloaded_count);
        hasher.write_u64(self.failed_count);
        hasher.write_u64(self.cancelled_count);
        hasher.finalize()
    }
}

impl DeterministicSceneStepper for SceneManager {
    fn step_staging(
        &mut self,
        tick: u64,
        budget: SceneStepBudget,
        prefabs: &PrefabLibrary,
        registry: &SceneScopedPersistentRegistry,
    ) -> SceneStepReport {
        let mut report = SceneStepReport {
            tick,
            ..SceneStepReport::default()
        };

        self.drain_arrived_bytes_at_tick(tick, &mut report);

        let mut remaining_ops = budget.max_ops_per_tick;
        let mut remaining_nodes = budget.max_nodes_per_tick;
        let handles = self.scheduled_staging_handles();

        for handle in handles {
            while let Some(phase) = self.staging_jobs.get(&handle).map(|job| job.phase.clone()) {
                match phase {
                    SceneStagingPhase::Queued => {
                        if remaining_ops == 0 {
                            break;
                        }
                        remaining_ops -= 1;
                        report.ops_executed += 1;

                        let Some(job) = self.staging_jobs.get_mut(&handle) else {
                            break;
                        };
                        match job.source.take() {
                            Some(SceneLoadSource::InMemoryRon { ron, .. }) => {
                                job.arrived_ron = Some(ron);
                                job.phase = SceneStagingPhase::ParsingRon;
                            }
                            Some(SceneLoadSource::PreparsedDocument(document)) => {
                                job.parsed_document = Some(document);
                                job.phase = SceneStagingPhase::ExpandingPrefabs;
                            }
                            Some(SceneLoadSource::DeferredBytes { .. }) => {
                                if job.arrived_ron.is_some() {
                                    job.phase = SceneStagingPhase::ParsingRon;
                                } else {
                                    job.phase = SceneStagingPhase::WaitingBytes;
                                    break;
                                }
                            }
                            None => {
                                job.phase = SceneStagingPhase::WaitingBytes;
                                break;
                            }
                        }
                    }
                    SceneStagingPhase::WaitingBytes => {
                        break;
                    }
                    SceneStagingPhase::ParsingRon => {
                        if remaining_ops == 0 {
                            break;
                        }
                        remaining_ops -= 1;
                        report.ops_executed += 1;

                        let (scene_id, ron_opt) = match self.staging_jobs.get_mut(&handle) {
                            Some(job) => (job.scene_id.clone(), job.arrived_ron.take()),
                            None => break,
                        };
                        let Some(ron_text) = ron_opt else {
                            let err = SceneManagerError::RonParse {
                                scene_id,
                                detail: "missing RON source buffer".to_string(),
                            };
                            self.fail_staging_job(handle, tick, err, &mut report);
                            break;
                        };
                        match SceneDocument::from_ron_str_unchecked(&ron_text, &scene_id) {
                            Ok(document) => {
                                if let Some(job) = self.staging_jobs.get_mut(&handle) {
                                    job.parsed_document = Some(document);
                                    job.phase = SceneStagingPhase::ExpandingPrefabs;
                                }
                            }
                            Err(diag_report) => {
                                let err = SceneManagerError::RonParse {
                                    scene_id,
                                    detail: diag_report.render_human_readable(),
                                };
                                self.fail_staging_job(handle, tick, err, &mut report);
                                break;
                            }
                        }
                    }
                    SceneStagingPhase::ExpandingPrefabs => {
                        if remaining_nodes == 0 {
                            break;
                        }

                        let needs_resolve = self
                            .staging_jobs
                            .get(&handle)
                            .is_some_and(|job| job.resolved_scene.is_none());
                        if needs_resolve {
                            let (scene_id, doc_opt) = match self.staging_jobs.get_mut(&handle) {
                                Some(job) => (job.scene_id.clone(), job.parsed_document.take()),
                                None => break,
                            };
                            let Some(document) = doc_opt else {
                                let err = SceneManagerError::PrefabExpansion {
                                    scene_id,
                                    detail: "missing parsed SceneDocument".to_string(),
                                };
                                self.fail_staging_job(handle, tick, err, &mut report);
                                break;
                            };
                            match document.resolve_with_prefabs(&scene_id, prefabs) {
                                Ok(resolved) => {
                                    if let Some(job) = self.staging_jobs.get_mut(&handle) {
                                        job.resolved_scene = Some(resolved);
                                    }
                                }
                                Err(diag_report) => {
                                    let err = SceneManagerError::PrefabExpansion {
                                        scene_id,
                                        detail: diag_report.render_human_readable(),
                                    };
                                    self.fail_staging_job(handle, tick, err, &mut report);
                                    break;
                                }
                            }
                        }

                        let Some(job) = self.staging_jobs.get_mut(&handle) else {
                            break;
                        };
                        let Some(resolved) = job.resolved_scene.as_ref() else {
                            break;
                        };

                        let total_nodes = resolved.node_order.len();
                        while job.expanded_node_cursor < total_nodes && remaining_nodes > 0 {
                            let node_id = &resolved.node_order[job.expanded_node_cursor];
                            if let Some(node) = resolved.nodes.get(node_id) {
                                job.staged_nodes.push(StagedEntityNode {
                                    node_id: node.id.clone(),
                                    persistent_id: node.persistent_id,
                                    name: node.name.clone(),
                                    parent_node_id: node.parent.clone(),
                                    enabled: node.enabled,
                                    transform: node.transform.to_core(),
                                    tags: node.tags.clone(),
                                    source_prefab: node.source_prefab.clone(),
                                });
                            }
                            job.expanded_node_cursor += 1;
                            remaining_nodes -= 1;
                            report.nodes_expanded += 1;
                        }

                        if job.expanded_node_cursor >= total_nodes {
                            job.phase = SceneStagingPhase::Validating;
                        } else {
                            break;
                        }
                    }
                    SceneStagingPhase::Validating => {
                        if remaining_ops == 0 {
                            break;
                        }

                        let mut validation_error: Option<SceneManagerError> = None;
                        let mut finished_nodes = false;
                        if let Some(job) = self.staging_jobs.get_mut(&handle) {
                            let total_nodes = job.staged_nodes.len();
                            while job.validated_node_cursor < total_nodes && remaining_ops > 0 {
                                let node = &job.staged_nodes[job.validated_node_cursor];
                                if !node.transform.translation.is_finite()
                                    || !node.transform.scale.is_finite()
                                    || !node.transform.rotation.is_finite()
                                {
                                    validation_error = Some(SceneManagerError::Validation {
                                        scene_id: job.scene_id.clone(),
                                        detail: format!(
                                            "node `{}` has non-finite transform",
                                            node.node_id
                                        ),
                                    });
                                    break;
                                }
                                if let Some(parent_id) = &node.parent_node_id
                                    && !job.seen_node_ids.contains(parent_id)
                                {
                                    validation_error = Some(SceneManagerError::Validation {
                                        scene_id: job.scene_id.clone(),
                                        detail: format!(
                                            "node `{}` references unresolved parent `{parent_id}`",
                                            node.node_id
                                        ),
                                    });
                                    break;
                                }
                                if let Some(pid) = node.persistent_id
                                    && !job.seen_persistent_ids.insert(pid)
                                {
                                    validation_error = Some(SceneManagerError::Validation {
                                        scene_id: job.scene_id.clone(),
                                        detail: format!(
                                            "duplicate persistent id {pid} inside scene `{}`",
                                            job.scene_id
                                        ),
                                    });
                                    break;
                                }
                                job.seen_node_ids.insert(node.node_id.clone());
                                job.validated_node_cursor += 1;
                                remaining_ops -= 1;
                                report.ops_executed += 1;
                            }
                            finished_nodes = job.validated_node_cursor >= total_nodes;
                        }

                        if let Some(err) = validation_error {
                            self.fail_staging_job(handle, tick, err, &mut report);
                            break;
                        }

                        if !finished_nodes || remaining_ops == 0 {
                            break;
                        }

                        remaining_ops -= 1;
                        report.ops_executed += 1;

                        let (mode, candidates) = match self.staging_jobs.get(&handle) {
                            Some(job) => (
                                job.mode,
                                job.seen_persistent_ids.iter().copied().collect::<Vec<_>>(),
                            ),
                            None => break,
                        };
                        let unloading_handles = self.unloading_handles_for_validation(mode);
                        if let Err(scope_err) =
                            registry.validate_batch_available(&candidates, &unloading_handles)
                        {
                            self.fail_staging_job(
                                handle,
                                tick,
                                SceneManagerError::Scope(scope_err),
                                &mut report,
                            );
                            break;
                        }

                        if let Some(job) = self.staging_jobs.get_mut(&handle) {
                            let plan = StagedEntityPlan {
                                scene_id: job.scene_id.clone(),
                                nodes: job.staged_nodes.clone(),
                            };
                            job.plan = Some(plan);
                            job.phase = SceneStagingPhase::ReadyToCommit;
                            report.ready_handles.push(handle);
                        }
                        break;
                    }
                    SceneStagingPhase::ReadyToCommit
                    | SceneStagingPhase::Committed
                    | SceneStagingPhase::Failed(_)
                    | SceneStagingPhase::Cancelled => {
                        break;
                    }
                }
            }
        }

        report
    }
}

impl PieParticipant for SceneManager {
    fn participant_name(&self) -> &'static str {
        "scene_manager"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(SceneManagerPieSnapshot {
            stack: self.stack.clone(),
            staging_jobs: self.staging_jobs.clone(),
            terminal_phases: self.terminal_phases.clone(),
            pending_replace: self.pending_replace,
            pre_replace_stack: self.pre_replace_stack.clone(),
            pending_unloads: self.pending_unloads.clone(),
            pending_latched_bytes: self.pending_latched_bytes.clone(),
            committed_count: self.committed_count,
            unloaded_count: self.unloaded_count,
            failed_count: self.failed_count,
            cancelled_count: self.cancelled_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.stack.reset_pie_state();
        self.staging_jobs.clear();
        self.terminal_phases.clear();
        self.pending_replace = None;
        self.pre_replace_stack = None;
        self.pending_unloads.clear();
        self.pending_latched_bytes.clear();
        self.committed_count = 0;
        self.unloaded_count = 0;
        self.failed_count = 0;
        self.cancelled_count = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.stack = saved.stack;
            self.staging_jobs = saved.staging_jobs;
            self.terminal_phases = saved.terminal_phases;
            self.pending_replace = saved.pending_replace;
            self.pre_replace_stack = saved.pre_replace_stack;
            self.pending_unloads = saved.pending_unloads;
            self.pending_latched_bytes = saved.pending_latched_bytes;
            self.committed_count = saved.committed_count;
            self.unloaded_count = saved.unloaded_count;
            self.failed_count = saved.failed_count;
            self.cancelled_count = saved.cancelled_count;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.compute_scene_layer_hash()
    }
}

pub fn step_scene_staging_in_app(
    app: &mut EngineApp,
    tick: u64,
    budget: SceneStepBudget,
    prefabs: &PrefabLibrary,
) -> Option<SceneStepReport> {
    let mut manager = app.resources_mut().remove::<SceneManager>()?;
    let registry = app
        .resources_mut()
        .remove::<SceneScopedPersistentRegistry>()
        .unwrap_or_default();
    let report = manager.step_staging(tick, budget, prefabs, &registry);
    app.insert_resource(registry);
    app.insert_resource(manager);
    Some(report)
}

pub fn commit_ready_scenes_in_app(app: &mut EngineApp, tick: u64) -> Option<SceneCommitReport> {
    let mut manager = app.resources_mut().remove::<SceneManager>()?;
    let mut registry = app
        .resources_mut()
        .remove::<SceneScopedPersistentRegistry>()
        .unwrap_or_default();
    let mut events = EventBus::<SceneLifecycleEvent>::new();
    let report = manager.commit_ready_scenes(tick, app.world_mut(), &mut registry, &mut events);
    for event in events.read() {
        app.events_mut().send(event.clone());
    }
    if !report.unloaded_scenes.is_empty() && !report.despawned_entities.is_empty() {
        for &unloaded_handle in &report.unloaded_scenes {
            manager.notify_hooks_after_unload_in_app(
                unloaded_handle,
                &report.despawned_entities,
                app,
            );
        }
    }
    app.insert_resource(registry);
    app.insert_resource(manager);
    Some(report)
}
