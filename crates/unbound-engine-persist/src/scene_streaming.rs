use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::to_canonical_ron;
use crate::error::PersistResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellCoord {
    pub x: i32,
    pub y: i32,
    pub z: i32,
}

impl CellCoord {
    #[must_use]
    pub const fn new(x: i32, y: i32, z: i32) -> Self {
        Self { x, y, z }
    }

    #[must_use]
    pub fn chebyshev_distance(self, other: Self) -> u32 {
        let dx = (i64::from(self.x) - i64::from(other.x)).unsigned_abs();
        let dy = (i64::from(self.y) - i64::from(other.y)).unsigned_abs();
        let dz = (i64::from(self.z) - i64::from(other.z)).unsigned_abs();
        u32::try_from(dx.max(dy).max(dz)).unwrap_or(u32::MAX)
    }

    #[must_use]
    pub fn manhattan_distance(self, other: Self) -> u64 {
        let dx = (i64::from(self.x) - i64::from(other.x)).unsigned_abs();
        let dy = (i64::from(self.y) - i64::from(other.y)).unsigned_abs();
        let dz = (i64::from(self.z) - i64::from(other.z)).unsigned_abs();
        dx.saturating_add(dy).saturating_add(dz)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamingCellId(pub String);

impl StreamingCellId {
    pub fn new(id: impl Into<String>) -> Result<Self, StreamingError> {
        let raw = id.into();
        if raw.trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "cell_id" });
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamingCellId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamingRegionId(pub String);

impl StreamingRegionId {
    pub fn new(id: impl Into<String>) -> Result<Self, StreamingError> {
        let raw = id.into();
        if raw.trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "region_id" });
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StreamingRegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StreamingCellState {
    Unloaded,
    QueuedLoad,
    Loading,
    Loaded,
    Activating,
    Active,
    Deactivating,
    Unloading,
    Failed,
}

impl StreamingCellState {
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Unloaded, Self::QueuedLoad)
                | (Self::QueuedLoad, Self::Loading | Self::Unloaded)
                | (Self::Loading, Self::Loaded | Self::Failed | Self::Unloading)
                | (Self::Loaded, Self::Activating | Self::Unloading)
                | (
                    Self::Activating,
                    Self::Active | Self::Failed | Self::Deactivating
                )
                | (Self::Active, Self::Deactivating)
                | (
                    Self::Deactivating,
                    Self::Loaded | Self::Unloading | Self::Active
                )
                | (Self::Unloading, Self::Unloaded | Self::Failed)
                | (Self::Failed, Self::QueuedLoad | Self::Unloaded)
        )
    }

    #[must_use]
    pub const fn is_resident(self) -> bool {
        matches!(
            self,
            Self::Loaded | Self::Activating | Self::Active | Self::Deactivating
        )
    }

    #[must_use]
    pub const fn is_active_or_activating(self) -> bool {
        matches!(self, Self::Active | Self::Activating)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingCellDescriptor {
    pub cell_id: StreamingCellId,
    pub region_id: StreamingRegionId,
    pub coord: CellCoord,
    pub scene_asset_path: String,
    pub priority_bias: i32,
    pub pinned: bool,
    pub dependencies: BTreeSet<StreamingCellId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingBudgetPolicy {
    pub load_radius: u32,
    pub unload_radius: u32,
    pub max_concurrent_loads: usize,
    pub max_concurrent_unloads: usize,
    pub max_active_cells: usize,
}

impl StreamingBudgetPolicy {
    pub fn new(
        load_radius: u32,
        unload_radius: u32,
        max_concurrent_loads: usize,
        max_concurrent_unloads: usize,
        max_active_cells: usize,
    ) -> Result<Self, StreamingError> {
        if unload_radius < load_radius {
            return Err(StreamingError::InvalidBudget {
                reason: format!(
                    "unload_radius ({unload_radius}) must be >= load_radius ({load_radius})"
                ),
            });
        }
        if max_concurrent_loads == 0 {
            return Err(StreamingError::InvalidBudget {
                reason: String::from("max_concurrent_loads must be >= 1"),
            });
        }
        if max_concurrent_unloads == 0 {
            return Err(StreamingError::InvalidBudget {
                reason: String::from("max_concurrent_unloads must be >= 1"),
            });
        }
        if max_active_cells == 0 {
            return Err(StreamingError::InvalidBudget {
                reason: String::from("max_active_cells must be >= 1"),
            });
        }
        Ok(Self {
            load_radius,
            unload_radius,
            max_concurrent_loads,
            max_concurrent_unloads,
            max_active_cells,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingAnchor {
    pub anchor_id: String,
    pub coord: CellCoord,
    pub radius_override: Option<u32>,
}

impl StreamingAnchor {
    pub fn new(
        anchor_id: impl Into<String>,
        coord: CellCoord,
        radius_override: Option<u32>,
    ) -> Result<Self, StreamingError> {
        let raw = anchor_id.into();
        if raw.trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "anchor_id" });
        }
        Ok(Self {
            anchor_id: raw,
            coord,
            radius_override,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StreamingTransitionReason {
    AnchorEntered,
    AnchorExited,
    DependencyReady,
    BudgetScheduled,
    LoadCompleted,
    ActivationCompleted,
    DeactivationCompleted,
    UnloadCompleted,
    Pinned,
    Failed(String),
    RetryRequested,
    Reset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamingTransitionEvent {
    pub sequence: u64,
    pub cell_id: StreamingCellId,
    pub from: StreamingCellState,
    pub to: StreamingCellState,
    pub reason: StreamingTransitionReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum StreamingPlanStep {
    BeginLoad(StreamingCellId),
    BeginActivate(StreamingCellId),
    BeginDeactivate(StreamingCellId),
    BeginUnload(StreamingCellId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamingError {
    EmptyIdentifier {
        kind: &'static str,
    },
    InvalidBudget {
        reason: String,
    },
    DuplicateCell(StreamingCellId),
    UnknownCell(StreamingCellId),
    MissingDependency {
        cell_id: StreamingCellId,
        dependency_id: StreamingCellId,
    },
    DependencyCycle {
        cycle: Vec<StreamingCellId>,
    },
    InvalidTransition {
        cell_id: StreamingCellId,
        from: StreamingCellState,
        to: StreamingCellState,
    },
    DependencyNotActive {
        cell_id: StreamingCellId,
        dependency_id: StreamingCellId,
        dependency_state: StreamingCellState,
    },
    DependentStillActive {
        cell_id: StreamingCellId,
        dependent_id: StreamingCellId,
        dependent_state: StreamingCellState,
    },
    PinnedCellCannotUnload(StreamingCellId),
}

impl fmt::Display for StreamingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyIdentifier { kind } => write!(f, "streaming identifier `{kind}` is empty"),
            Self::InvalidBudget { reason } => write!(f, "invalid streaming budget: {reason}"),
            Self::DuplicateCell(id) => write!(f, "duplicate streaming cell `{id}`"),
            Self::UnknownCell(id) => write!(f, "unknown streaming cell `{id}`"),
            Self::MissingDependency {
                cell_id,
                dependency_id,
            } => write!(
                f,
                "streaming cell `{cell_id}` references missing dependency `{dependency_id}`"
            ),
            Self::DependencyCycle { cycle } => {
                let joined: Vec<&str> = cycle.iter().map(StreamingCellId::as_str).collect();
                write!(
                    f,
                    "streaming cell dependency cycle detected: {}",
                    joined.join(" -> ")
                )
            }
            Self::InvalidTransition { cell_id, from, to } => write!(
                f,
                "invalid state transition for cell `{cell_id}`: {from:?} -> {to:?}"
            ),
            Self::DependencyNotActive {
                cell_id,
                dependency_id,
                dependency_state,
            } => write!(
                f,
                "cell `{cell_id}` cannot activate while dependency `{dependency_id}` is {dependency_state:?}"
            ),
            Self::DependentStillActive {
                cell_id,
                dependent_id,
                dependent_state,
            } => write!(
                f,
                "cell `{cell_id}` cannot unload while dependent `{dependent_id}` is {dependent_state:?}"
            ),
            Self::PinnedCellCannotUnload(id) => {
                write!(f, "pinned streaming cell `{id}` cannot be unloaded")
            }
        }
    }
}

impl std::error::Error for StreamingError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CellRuntimeRecord {
    descriptor: StreamingCellDescriptor,
    state: StreamingCellState,
    failure_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamingStateSnapshot {
    cells: BTreeMap<StreamingCellId, StreamingCellState>,
    anchors: BTreeMap<String, CellCoord>,
}

#[derive(Debug, Default, Clone)]
pub struct StreamingTickScratch {
    distances: Vec<u32>,
    desired: Vec<bool>,
    dfs_stack: Vec<usize>,
    desired_sorted: Vec<(u32, i32, usize)>,
    unload_sorted: Vec<(u32, i32, usize)>,
}

impl StreamingTickScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone)]
pub struct SceneStreamingController {
    policy: StreamingBudgetPolicy,
    cell_index: BTreeMap<StreamingCellId, usize>,
    records: Vec<CellRuntimeRecord>,
    dep_indices: Vec<Vec<usize>>,
    dependent_indices: Vec<Vec<usize>>,
    deps_dirty: bool,
    regions: BTreeMap<StreamingRegionId, BTreeSet<StreamingCellId>>,
    anchors: BTreeMap<String, StreamingAnchor>,
    event_log: Vec<StreamingTransitionEvent>,
    next_sequence: u64,
    scratch: StreamingTickScratch,
}

impl SceneStreamingController {
    #[must_use]
    pub fn new(policy: StreamingBudgetPolicy) -> Self {
        Self {
            policy,
            cell_index: BTreeMap::new(),
            records: Vec::new(),
            dep_indices: Vec::new(),
            dependent_indices: Vec::new(),
            deps_dirty: false,
            regions: BTreeMap::new(),
            anchors: BTreeMap::new(),
            event_log: Vec::new(),
            next_sequence: 1,
            scratch: StreamingTickScratch::new(),
        }
    }

    #[must_use]
    pub const fn policy(&self) -> StreamingBudgetPolicy {
        self.policy
    }

    pub fn register_cell(
        &mut self,
        descriptor: StreamingCellDescriptor,
    ) -> Result<(), StreamingError> {
        if descriptor.cell_id.as_str().trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "cell_id" });
        }
        if descriptor.region_id.as_str().trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "region_id" });
        }
        if descriptor.scene_asset_path.trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier {
                kind: "scene_asset_path",
            });
        }
        if self.cell_index.contains_key(&descriptor.cell_id) {
            return Err(StreamingError::DuplicateCell(descriptor.cell_id));
        }

        let cell_id = descriptor.cell_id.clone();
        let region_id = descriptor.region_id.clone();
        let idx = self.records.len();
        self.records.push(CellRuntimeRecord {
            descriptor,
            state: StreamingCellState::Unloaded,
            failure_reason: None,
        });
        self.cell_index.insert(cell_id.clone(), idx);
        self.regions.entry(region_id).or_default().insert(cell_id);
        self.deps_dirty = true;
        Ok(())
    }

    pub fn validate_dependencies(&self) -> Result<(), StreamingError> {
        for (cell_id, &idx) in &self.cell_index {
            let record = &self.records[idx];
            for dep_id in &record.descriptor.dependencies {
                if !self.cell_index.contains_key(dep_id) {
                    return Err(StreamingError::MissingDependency {
                        cell_id: cell_id.clone(),
                        dependency_id: dep_id.clone(),
                    });
                }
            }
        }

        let mut permanent = BTreeSet::new();
        for cell_id in self.cell_index.keys() {
            if permanent.contains(cell_id) {
                continue;
            }
            let mut stack = Vec::new();
            self.detect_dep_cycle(cell_id, &mut stack, &mut permanent)?;
        }
        Ok(())
    }

    fn ensure_dependencies_validated_and_indexed(&mut self) -> Result<(), StreamingError> {
        if !self.deps_dirty {
            return Ok(());
        }
        self.validate_dependencies()?;

        let cell_count = self.records.len();
        self.dep_indices.resize_with(cell_count, Vec::new);
        self.dependent_indices.resize_with(cell_count, Vec::new);
        for deps in &mut self.dep_indices {
            deps.clear();
        }
        for dependents in &mut self.dependent_indices {
            dependents.clear();
        }

        for &idx in self.cell_index.values() {
            for dep_id in &self.records[idx].descriptor.dependencies {
                if let Some(&dep_idx) = self.cell_index.get(dep_id) {
                    self.dep_indices[idx].push(dep_idx);
                    self.dependent_indices[dep_idx].push(idx);
                }
            }
        }

        self.deps_dirty = false;
        Ok(())
    }

    pub fn upsert_anchor(&mut self, anchor: StreamingAnchor) -> Result<(), StreamingError> {
        if anchor.anchor_id.trim().is_empty() {
            return Err(StreamingError::EmptyIdentifier { kind: "anchor_id" });
        }
        self.anchors.insert(anchor.anchor_id.clone(), anchor);
        Ok(())
    }

    pub fn remove_anchor(&mut self, anchor_id: &str) -> bool {
        self.anchors.remove(anchor_id).is_some()
    }

    pub fn set_cell_pinned(
        &mut self,
        cell_id: &StreamingCellId,
        pinned: bool,
    ) -> Result<(), StreamingError> {
        let Some(&idx) = self.cell_index.get(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        self.records[idx].descriptor.pinned = pinned;
        Ok(())
    }

    #[must_use]
    pub fn cell_state(&self, cell_id: &StreamingCellId) -> Option<StreamingCellState> {
        self.cell_index
            .get(cell_id)
            .map(|&idx| self.records[idx].state)
    }

    #[must_use]
    pub fn cell_failure_reason(&self, cell_id: &StreamingCellId) -> Option<&str> {
        self.cell_index
            .get(cell_id)
            .and_then(|&idx| self.records[idx].failure_reason.as_deref())
    }

    #[must_use]
    pub fn region_active_cells(&self, region_id: &StreamingRegionId) -> Vec<StreamingCellId> {
        let Some(members) = self.regions.get(region_id) else {
            return Vec::new();
        };
        members
            .iter()
            .filter(|cell_id| {
                self.cell_index
                    .get(*cell_id)
                    .is_some_and(|&idx| self.records[idx].state == StreamingCellState::Active)
            })
            .cloned()
            .collect()
    }

    #[must_use]
    pub fn region_all_active(&self, region_id: &StreamingRegionId) -> bool {
        let Some(members) = self.regions.get(region_id) else {
            return false;
        };
        !members.is_empty()
            && members.iter().all(|cell_id| {
                self.cell_index
                    .get(cell_id)
                    .is_some_and(|&idx| self.records[idx].state == StreamingCellState::Active)
            })
    }

    pub fn drain_events(&mut self) -> Vec<StreamingTransitionEvent> {
        std::mem::take(&mut self.event_log)
    }

    pub fn state_digest(&self) -> PersistResult<[u8; 32]> {
        let snapshot = StreamingStateSnapshot {
            cells: self
                .cell_index
                .iter()
                .map(|(id, &idx)| (id.clone(), self.records[idx].state))
                .collect(),
            anchors: self
                .anchors
                .iter()
                .map(|(id, anchor)| (id.clone(), anchor.coord))
                .collect(),
        };
        Ok(to_canonical_ron(&snapshot)?.digest)
    }

    pub fn evaluate_streaming_tick(&mut self) -> Result<Vec<StreamingPlanStep>, StreamingError> {
        let mut steps = Vec::new();
        self.evaluate_streaming_tick_into(&mut steps)?;
        Ok(steps)
    }

    pub fn evaluate_streaming_tick_into(
        &mut self,
        out_steps: &mut Vec<StreamingPlanStep>,
    ) -> Result<(), StreamingError> {
        out_steps.clear();
        self.ensure_dependencies_validated_and_indexed()?;

        let cell_count = self.records.len();
        self.scratch.distances.clear();
        self.scratch.distances.resize(cell_count, u32::MAX);
        self.scratch.desired.clear();
        self.scratch.desired.resize(cell_count, false);
        self.scratch.dfs_stack.clear();
        self.scratch.desired_sorted.clear();
        self.scratch.unload_sorted.clear();

        let mut active_or_activating_count = 0_usize;
        let mut loading_count = 0_usize;
        let mut unloading_count = 0_usize;

        for (idx, record) in self.records.iter().enumerate() {
            if record.state.is_active_or_activating() {
                active_or_activating_count += 1;
            }
            if record.state == StreamingCellState::Loading {
                loading_count += 1;
            }
            if record.state == StreamingCellState::Unloading {
                unloading_count += 1;
            }

            let mut min_dist = u32::MAX;
            let mut in_anchor_load_radius = false;
            for anchor in self.anchors.values() {
                let dist = record.descriptor.coord.chebyshev_distance(anchor.coord);
                if dist < min_dist {
                    min_dist = dist;
                }
                let effective_radius = anchor.radius_override.unwrap_or(self.policy.load_radius);
                if dist <= effective_radius {
                    in_anchor_load_radius = true;
                }
            }
            self.scratch.distances[idx] = min_dist;

            if record.descriptor.pinned
                || in_anchor_load_radius
                || (record.state.is_resident() && min_dist <= self.policy.unload_radius)
            {
                self.scratch.desired[idx] = true;
                self.scratch.dfs_stack.push(idx);
            }
        }

        while let Some(current) = self.scratch.dfs_stack.pop() {
            for &dep_idx in &self.dep_indices[current] {
                if !self.scratch.desired[dep_idx] {
                    self.scratch.desired[dep_idx] = true;
                    self.scratch.dfs_stack.push(dep_idx);
                }
            }
        }

        for (idx, record) in self.records.iter().enumerate() {
            let dist = self.scratch.distances[idx];
            if self.scratch.desired[idx] {
                self.scratch
                    .desired_sorted
                    .push((dist, record.descriptor.priority_bias, idx));
            } else if !record.descriptor.pinned && dist > self.policy.unload_radius {
                self.scratch
                    .unload_sorted
                    .push((dist, record.descriptor.priority_bias, idx));
            }
        }

        let records_ref = &self.records;
        self.scratch.desired_sorted.sort_unstable_by(|a, b| {
            a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)).then_with(|| {
                records_ref[a.2]
                    .descriptor
                    .cell_id
                    .cmp(&records_ref[b.2].descriptor.cell_id)
            })
        });
        self.scratch.unload_sorted.sort_unstable_by(|a, b| {
            b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| {
                records_ref[a.2]
                    .descriptor
                    .cell_id
                    .cmp(&records_ref[b.2].descriptor.cell_id)
            })
        });

        let desired_len = self.scratch.desired_sorted.len();
        for pos in 0..desired_len {
            let idx = self.scratch.desired_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::Unloaded {
                let reason = if self.records[idx].descriptor.pinned {
                    StreamingTransitionReason::Pinned
                } else {
                    StreamingTransitionReason::AnchorEntered
                };
                self.transition_cell_by_idx(idx, StreamingCellState::QueuedLoad, reason)?;
            }
        }

        for pos in 0..desired_len {
            if loading_count >= self.policy.max_concurrent_loads {
                break;
            }
            let idx = self.scratch.desired_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::QueuedLoad {
                self.transition_cell_by_idx(
                    idx,
                    StreamingCellState::Loading,
                    StreamingTransitionReason::BudgetScheduled,
                )?;
                loading_count += 1;
                out_steps.push(StreamingPlanStep::BeginLoad(
                    self.records[idx].descriptor.cell_id.clone(),
                ));
            }
        }

        for pos in 0..desired_len {
            if active_or_activating_count >= self.policy.max_active_cells {
                break;
            }
            let idx = self.scratch.desired_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::Loaded
                && self.are_dependencies_active_idx(idx)
            {
                self.transition_cell_by_idx(
                    idx,
                    StreamingCellState::Activating,
                    StreamingTransitionReason::DependencyReady,
                )?;
                active_or_activating_count += 1;
                out_steps.push(StreamingPlanStep::BeginActivate(
                    self.records[idx].descriptor.cell_id.clone(),
                ));
            }
        }

        let unload_len = self.scratch.unload_sorted.len();
        for pos in 0..unload_len {
            let idx = self.scratch.unload_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::QueuedLoad {
                self.transition_cell_by_idx(
                    idx,
                    StreamingCellState::Unloaded,
                    StreamingTransitionReason::AnchorExited,
                )?;
            }
        }

        for pos in 0..unload_len {
            let idx = self.scratch.unload_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::Active
                && !self.has_active_dependent_idx(idx)
            {
                self.transition_cell_by_idx(
                    idx,
                    StreamingCellState::Deactivating,
                    StreamingTransitionReason::AnchorExited,
                )?;
                out_steps.push(StreamingPlanStep::BeginDeactivate(
                    self.records[idx].descriptor.cell_id.clone(),
                ));
            }
        }

        for pos in 0..unload_len {
            if unloading_count >= self.policy.max_concurrent_unloads {
                break;
            }
            let idx = self.scratch.unload_sorted[pos].2;
            if self.records[idx].state == StreamingCellState::Loaded
                && !self.has_active_dependent_idx(idx)
            {
                self.transition_cell_by_idx(
                    idx,
                    StreamingCellState::Unloading,
                    StreamingTransitionReason::BudgetScheduled,
                )?;
                unloading_count += 1;
                out_steps.push(StreamingPlanStep::BeginUnload(
                    self.records[idx].descriptor.cell_id.clone(),
                ));
            }
        }

        Ok(())
    }

    pub fn notify_load_succeeded(
        &mut self,
        cell_id: &StreamingCellId,
    ) -> Result<(), StreamingError> {
        self.transition_cell(
            cell_id,
            StreamingCellState::Loaded,
            StreamingTransitionReason::LoadCompleted,
        )
    }

    pub fn notify_load_failed(
        &mut self,
        cell_id: &StreamingCellId,
        message: impl Into<String>,
    ) -> Result<(), StreamingError> {
        let msg = message.into();
        self.transition_cell(
            cell_id,
            StreamingCellState::Failed,
            StreamingTransitionReason::Failed(msg.clone()),
        )?;
        if let Some(&idx) = self.cell_index.get(cell_id) {
            self.records[idx].failure_reason = Some(msg);
        }
        Ok(())
    }

    pub fn notify_activate_succeeded(
        &mut self,
        cell_id: &StreamingCellId,
    ) -> Result<(), StreamingError> {
        self.ensure_dependencies_active(cell_id)?;
        self.transition_cell(
            cell_id,
            StreamingCellState::Active,
            StreamingTransitionReason::ActivationCompleted,
        )
    }

    pub fn notify_deactivate_succeeded(
        &mut self,
        cell_id: &StreamingCellId,
    ) -> Result<(), StreamingError> {
        self.transition_cell(
            cell_id,
            StreamingCellState::Loaded,
            StreamingTransitionReason::DeactivationCompleted,
        )
    }

    pub fn notify_unload_succeeded(
        &mut self,
        cell_id: &StreamingCellId,
    ) -> Result<(), StreamingError> {
        if self
            .cell_index
            .get(cell_id)
            .is_some_and(|&idx| self.records[idx].descriptor.pinned)
        {
            return Err(StreamingError::PinnedCellCannotUnload(cell_id.clone()));
        }
        self.ensure_no_active_dependents(cell_id)?;
        self.transition_cell(
            cell_id,
            StreamingCellState::Unloaded,
            StreamingTransitionReason::UnloadCompleted,
        )
    }

    pub fn retry_failed_cell(&mut self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        self.transition_cell(
            cell_id,
            StreamingCellState::QueuedLoad,
            StreamingTransitionReason::RetryRequested,
        )?;
        if let Some(&idx) = self.cell_index.get(cell_id) {
            self.records[idx].failure_reason = None;
        }
        Ok(())
    }

    pub fn reset_failed_cell(&mut self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        self.transition_cell(
            cell_id,
            StreamingCellState::Unloaded,
            StreamingTransitionReason::Reset,
        )?;
        if let Some(&idx) = self.cell_index.get(cell_id) {
            self.records[idx].failure_reason = None;
        }
        Ok(())
    }

    fn transition_cell(
        &mut self,
        cell_id: &StreamingCellId,
        next: StreamingCellState,
        reason: StreamingTransitionReason,
    ) -> Result<(), StreamingError> {
        let Some(&idx) = self.cell_index.get(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        self.transition_cell_by_idx(idx, next, reason)
    }

    fn transition_cell_by_idx(
        &mut self,
        idx: usize,
        next: StreamingCellState,
        reason: StreamingTransitionReason,
    ) -> Result<(), StreamingError> {
        let record = &mut self.records[idx];
        let from = record.state;
        if !from.can_transition_to(next) {
            return Err(StreamingError::InvalidTransition {
                cell_id: record.descriptor.cell_id.clone(),
                from,
                to: next,
            });
        }
        record.state = next;
        let cell_id = record.descriptor.cell_id.clone();
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.event_log.push(StreamingTransitionEvent {
            sequence,
            cell_id,
            from,
            to: next,
            reason,
        });
        Ok(())
    }

    fn are_dependencies_active_idx(&self, idx: usize) -> bool {
        self.dep_indices[idx]
            .iter()
            .all(|&dep_idx| self.records[dep_idx].state == StreamingCellState::Active)
    }

    fn ensure_dependencies_active(&self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        let Some(&idx) = self.cell_index.get(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        for dep_id in &self.records[idx].descriptor.dependencies {
            let Some(&dep_idx) = self.cell_index.get(dep_id) else {
                return Err(StreamingError::MissingDependency {
                    cell_id: cell_id.clone(),
                    dependency_id: dep_id.clone(),
                });
            };
            let dep_state = self.records[dep_idx].state;
            if dep_state != StreamingCellState::Active {
                return Err(StreamingError::DependencyNotActive {
                    cell_id: cell_id.clone(),
                    dependency_id: dep_id.clone(),
                    dependency_state: dep_state,
                });
            }
        }
        Ok(())
    }

    fn has_active_dependent_idx(&self, idx: usize) -> bool {
        self.dependent_indices[idx]
            .iter()
            .any(|&dependent_idx| self.records[dependent_idx].state.is_active_or_activating())
    }

    fn ensure_no_active_dependents(&self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        for (other_id, &other_idx) in &self.cell_index {
            let record = &self.records[other_idx];
            if record.descriptor.dependencies.contains(cell_id)
                && record.state.is_active_or_activating()
            {
                return Err(StreamingError::DependentStillActive {
                    cell_id: cell_id.clone(),
                    dependent_id: other_id.clone(),
                    dependent_state: record.state,
                });
            }
        }
        Ok(())
    }

    fn detect_dep_cycle(
        &self,
        cell_id: &StreamingCellId,
        stack: &mut Vec<StreamingCellId>,
        permanent: &mut BTreeSet<StreamingCellId>,
    ) -> Result<(), StreamingError> {
        if let Some(pos) = stack.iter().position(|seen| seen == cell_id) {
            let mut cycle = stack[pos..].to_vec();
            cycle.push(cell_id.clone());
            return Err(StreamingError::DependencyCycle { cycle });
        }
        if permanent.contains(cell_id) {
            return Ok(());
        }
        stack.push(cell_id.clone());
        if let Some(&idx) = self.cell_index.get(cell_id) {
            for dep_id in &self.records[idx].descriptor.dependencies {
                self.detect_dep_cycle(dep_id, stack, permanent)?;
            }
        }
        let _ = stack.pop();
        permanent.insert(cell_id.clone());
        Ok(())
    }
}
