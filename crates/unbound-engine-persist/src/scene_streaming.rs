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

#[derive(Debug, Clone)]
pub struct SceneStreamingController {
    policy: StreamingBudgetPolicy,
    cells: BTreeMap<StreamingCellId, CellRuntimeRecord>,
    regions: BTreeMap<StreamingRegionId, BTreeSet<StreamingCellId>>,
    anchors: BTreeMap<String, StreamingAnchor>,
    event_log: Vec<StreamingTransitionEvent>,
    next_sequence: u64,
}

impl SceneStreamingController {
    #[must_use]
    pub fn new(policy: StreamingBudgetPolicy) -> Self {
        Self {
            policy,
            cells: BTreeMap::new(),
            regions: BTreeMap::new(),
            anchors: BTreeMap::new(),
            event_log: Vec::new(),
            next_sequence: 1,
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
        if self.cells.contains_key(&descriptor.cell_id) {
            return Err(StreamingError::DuplicateCell(descriptor.cell_id));
        }

        let cell_id = descriptor.cell_id.clone();
        let region_id = descriptor.region_id.clone();
        self.cells.insert(
            cell_id.clone(),
            CellRuntimeRecord {
                descriptor,
                state: StreamingCellState::Unloaded,
                failure_reason: None,
            },
        );
        self.regions.entry(region_id).or_default().insert(cell_id);
        Ok(())
    }

    pub fn validate_dependencies(&self) -> Result<(), StreamingError> {
        for (cell_id, record) in &self.cells {
            for dep_id in &record.descriptor.dependencies {
                if !self.cells.contains_key(dep_id) {
                    return Err(StreamingError::MissingDependency {
                        cell_id: cell_id.clone(),
                        dependency_id: dep_id.clone(),
                    });
                }
            }
        }

        let mut permanent = BTreeSet::new();
        for cell_id in self.cells.keys() {
            if permanent.contains(cell_id) {
                continue;
            }
            let mut stack = Vec::new();
            self.detect_dep_cycle(cell_id, &mut stack, &mut permanent)?;
        }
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
        let Some(record) = self.cells.get_mut(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        record.descriptor.pinned = pinned;
        Ok(())
    }

    #[must_use]
    pub fn cell_state(&self, cell_id: &StreamingCellId) -> Option<StreamingCellState> {
        self.cells.get(cell_id).map(|record| record.state)
    }

    #[must_use]
    pub fn cell_failure_reason(&self, cell_id: &StreamingCellId) -> Option<&str> {
        self.cells
            .get(cell_id)
            .and_then(|record| record.failure_reason.as_deref())
    }

    #[must_use]
    pub fn region_active_cells(&self, region_id: &StreamingRegionId) -> Vec<StreamingCellId> {
        let Some(members) = self.regions.get(region_id) else {
            return Vec::new();
        };
        members
            .iter()
            .filter(|cell_id| {
                self.cells
                    .get(*cell_id)
                    .is_some_and(|record| record.state == StreamingCellState::Active)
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
                self.cells
                    .get(cell_id)
                    .is_some_and(|record| record.state == StreamingCellState::Active)
            })
    }

    pub fn drain_events(&mut self) -> Vec<StreamingTransitionEvent> {
        std::mem::take(&mut self.event_log)
    }

    pub fn state_digest(&self) -> PersistResult<[u8; 32]> {
        let snapshot = StreamingStateSnapshot {
            cells: self
                .cells
                .iter()
                .map(|(id, rec)| (id.clone(), rec.state))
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
        self.validate_dependencies()?;

        let distances = self.compute_cell_distances();
        let desired = self.compute_desired_cells(&distances);
        let unload_eligible = self.compute_unload_eligible_cells(&distances, &desired);

        let mut steps = Vec::new();

        let mut active_or_activating_count = self
            .cells
            .values()
            .filter(|record| record.state.is_active_or_activating())
            .count();
        let mut loading_count = self
            .cells
            .values()
            .filter(|record| record.state == StreamingCellState::Loading)
            .count();
        let mut unloading_count = self
            .cells
            .values()
            .filter(|record| record.state == StreamingCellState::Unloading)
            .count();

        let mut desired_sorted: Vec<(u32, i32, StreamingCellId)> = desired
            .iter()
            .filter_map(|cell_id| {
                let record = self.cells.get(cell_id)?;
                let dist = distances.get(cell_id).copied().unwrap_or(u32::MAX);
                Some((dist, record.descriptor.priority_bias, cell_id.clone()))
            })
            .collect();
        desired_sorted.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        for (_, _, cell_id) in &desired_sorted {
            let Some(state) = self.cell_state(cell_id) else {
                continue;
            };
            if state == StreamingCellState::Unloaded {
                let reason = if self
                    .cells
                    .get(cell_id)
                    .is_some_and(|record| record.descriptor.pinned)
                {
                    StreamingTransitionReason::Pinned
                } else {
                    StreamingTransitionReason::AnchorEntered
                };
                self.transition_cell(cell_id, StreamingCellState::QueuedLoad, reason)?;
            }
        }

        for (_, _, cell_id) in &desired_sorted {
            if loading_count >= self.policy.max_concurrent_loads {
                break;
            }
            if self.cell_state(cell_id) == Some(StreamingCellState::QueuedLoad) {
                self.transition_cell(
                    cell_id,
                    StreamingCellState::Loading,
                    StreamingTransitionReason::BudgetScheduled,
                )?;
                loading_count += 1;
                steps.push(StreamingPlanStep::BeginLoad(cell_id.clone()));
            }
        }

        for (_, _, cell_id) in &desired_sorted {
            if active_or_activating_count >= self.policy.max_active_cells {
                break;
            }
            if self.cell_state(cell_id) == Some(StreamingCellState::Loaded)
                && self.are_dependencies_active(cell_id)
            {
                self.transition_cell(
                    cell_id,
                    StreamingCellState::Activating,
                    StreamingTransitionReason::DependencyReady,
                )?;
                active_or_activating_count += 1;
                steps.push(StreamingPlanStep::BeginActivate(cell_id.clone()));
            }
        }

        let mut unload_sorted: Vec<(u32, i32, StreamingCellId)> = unload_eligible
            .iter()
            .filter_map(|cell_id| {
                let record = self.cells.get(cell_id)?;
                let dist = distances.get(cell_id).copied().unwrap_or(u32::MAX);
                Some((dist, record.descriptor.priority_bias, cell_id.clone()))
            })
            .collect();
        unload_sorted.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        for (_, _, cell_id) in &unload_sorted {
            if self.cell_state(cell_id) == Some(StreamingCellState::QueuedLoad) {
                self.transition_cell(
                    cell_id,
                    StreamingCellState::Unloaded,
                    StreamingTransitionReason::AnchorExited,
                )?;
            }
        }

        for (_, _, cell_id) in &unload_sorted {
            if self.cell_state(cell_id) == Some(StreamingCellState::Active)
                && !self.has_active_dependent(cell_id)
            {
                self.transition_cell(
                    cell_id,
                    StreamingCellState::Deactivating,
                    StreamingTransitionReason::AnchorExited,
                )?;
                steps.push(StreamingPlanStep::BeginDeactivate(cell_id.clone()));
            }
        }

        for (_, _, cell_id) in &unload_sorted {
            if unloading_count >= self.policy.max_concurrent_unloads {
                break;
            }
            if self.cell_state(cell_id) == Some(StreamingCellState::Loaded)
                && !self.has_active_dependent(cell_id)
            {
                self.transition_cell(
                    cell_id,
                    StreamingCellState::Unloading,
                    StreamingTransitionReason::BudgetScheduled,
                )?;
                unloading_count += 1;
                steps.push(StreamingPlanStep::BeginUnload(cell_id.clone()));
            }
        }

        Ok(steps)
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
        if let Some(record) = self.cells.get_mut(cell_id) {
            record.failure_reason = Some(msg);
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
            .cells
            .get(cell_id)
            .is_some_and(|record| record.descriptor.pinned)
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
        if let Some(record) = self.cells.get_mut(cell_id) {
            record.failure_reason = None;
        }
        Ok(())
    }

    pub fn reset_failed_cell(&mut self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        self.transition_cell(
            cell_id,
            StreamingCellState::Unloaded,
            StreamingTransitionReason::Reset,
        )?;
        if let Some(record) = self.cells.get_mut(cell_id) {
            record.failure_reason = None;
        }
        Ok(())
    }

    fn transition_cell(
        &mut self,
        cell_id: &StreamingCellId,
        next: StreamingCellState,
        reason: StreamingTransitionReason,
    ) -> Result<(), StreamingError> {
        let Some(record) = self.cells.get_mut(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        let from = record.state;
        if !from.can_transition_to(next) {
            return Err(StreamingError::InvalidTransition {
                cell_id: cell_id.clone(),
                from,
                to: next,
            });
        }
        record.state = next;
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.event_log.push(StreamingTransitionEvent {
            sequence,
            cell_id: cell_id.clone(),
            from,
            to: next,
            reason,
        });
        Ok(())
    }

    fn compute_cell_distances(&self) -> BTreeMap<StreamingCellId, u32> {
        let mut distances = BTreeMap::new();
        for (cell_id, record) in &self.cells {
            let min_dist = self
                .anchors
                .values()
                .map(|anchor| record.descriptor.coord.chebyshev_distance(anchor.coord))
                .min()
                .unwrap_or(u32::MAX);
            distances.insert(cell_id.clone(), min_dist);
        }
        distances
    }

    fn compute_desired_cells(
        &self,
        distances: &BTreeMap<StreamingCellId, u32>,
    ) -> BTreeSet<StreamingCellId> {
        let mut desired = BTreeSet::new();
        for (cell_id, record) in &self.cells {
            if record.descriptor.pinned {
                desired.insert(cell_id.clone());
                continue;
            }
            let in_anchor_load_radius = self.anchors.values().any(|anchor| {
                let effective_radius = anchor.radius_override.unwrap_or(self.policy.load_radius);
                record.descriptor.coord.chebyshev_distance(anchor.coord) <= effective_radius
            });
            if in_anchor_load_radius {
                desired.insert(cell_id.clone());
            } else if record.state.is_resident() {
                let dist = distances.get(cell_id).copied().unwrap_or(u32::MAX);
                if dist <= self.policy.unload_radius {
                    desired.insert(cell_id.clone());
                }
            }
        }

        let mut stack: Vec<StreamingCellId> = desired.iter().cloned().collect();
        while let Some(current) = stack.pop() {
            if let Some(record) = self.cells.get(&current) {
                for dep_id in &record.descriptor.dependencies {
                    if desired.insert(dep_id.clone()) {
                        stack.push(dep_id.clone());
                    }
                }
            }
        }
        desired
    }

    fn compute_unload_eligible_cells(
        &self,
        distances: &BTreeMap<StreamingCellId, u32>,
        desired: &BTreeSet<StreamingCellId>,
    ) -> BTreeSet<StreamingCellId> {
        let mut eligible = BTreeSet::new();
        for (cell_id, record) in &self.cells {
            if record.descriptor.pinned || desired.contains(cell_id) {
                continue;
            }
            let dist = distances.get(cell_id).copied().unwrap_or(u32::MAX);
            if dist > self.policy.unload_radius {
                eligible.insert(cell_id.clone());
            }
        }
        eligible
    }

    fn are_dependencies_active(&self, cell_id: &StreamingCellId) -> bool {
        let Some(record) = self.cells.get(cell_id) else {
            return false;
        };
        record.descriptor.dependencies.iter().all(|dep_id| {
            self.cells
                .get(dep_id)
                .is_some_and(|dep| dep.state == StreamingCellState::Active)
        })
    }

    fn ensure_dependencies_active(&self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        let Some(record) = self.cells.get(cell_id) else {
            return Err(StreamingError::UnknownCell(cell_id.clone()));
        };
        for dep_id in &record.descriptor.dependencies {
            let Some(dep_record) = self.cells.get(dep_id) else {
                return Err(StreamingError::MissingDependency {
                    cell_id: cell_id.clone(),
                    dependency_id: dep_id.clone(),
                });
            };
            if dep_record.state != StreamingCellState::Active {
                return Err(StreamingError::DependencyNotActive {
                    cell_id: cell_id.clone(),
                    dependency_id: dep_id.clone(),
                    dependency_state: dep_record.state,
                });
            }
        }
        Ok(())
    }

    fn has_active_dependent(&self, cell_id: &StreamingCellId) -> bool {
        self.cells.values().any(|record| {
            record.descriptor.dependencies.contains(cell_id)
                && record.state.is_active_or_activating()
        })
    }

    fn ensure_no_active_dependents(&self, cell_id: &StreamingCellId) -> Result<(), StreamingError> {
        for (other_id, record) in &self.cells {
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
        if let Some(record) = self.cells.get(cell_id) {
            for dep_id in &record.descriptor.dependencies {
                self.detect_dep_cycle(dep_id, stack, permanent)?;
            }
        }
        let _ = stack.pop();
        permanent.insert(cell_id.clone());
        Ok(())
    }
}
