use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const TASK_BUDGET_HASH_DOMAIN: &str = "unbound.core.deterministic_task_budget.v1";

pub const DEFAULT_FRAME_UNIT_BUDGET: u64 = 1_000;
pub const DEFAULT_MAX_PENDING_TASKS: usize = 256;
pub const DEFAULT_AGING_BOOST_PER_TICK: u32 = 10;
pub const DEFAULT_STARVATION_THRESHOLD_TICKS: u32 = 8;
pub const DEFAULT_MAX_STARVATION_OVERRIDE_PER_TICK: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BudgetedTaskId(pub u64);

impl BudgetedTaskId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for BudgetedTaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BudgetedTaskId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaskPriority {
    Background,
    Normal,
    High,
    Critical,
}

impl TaskPriority {
    #[must_use]
    pub const fn base_priority_score(self) -> u64 {
        match self {
            Self::Background => 0,
            Self::Normal => 100,
            Self::High => 200,
            Self::Critical => 300,
        }
    }

    #[must_use]
    const fn hash_code(self) -> u32 {
        match self {
            Self::Background => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskBudgetConfig {
    pub frame_unit_budget: u64,
    pub max_pending_tasks: usize,
    pub aging_boost_per_tick: u32,
    pub starvation_threshold_ticks: u32,
    pub max_starvation_override_per_tick: usize,
}

impl Default for TaskBudgetConfig {
    fn default() -> Self {
        Self {
            frame_unit_budget: DEFAULT_FRAME_UNIT_BUDGET,
            max_pending_tasks: DEFAULT_MAX_PENDING_TASKS,
            aging_boost_per_tick: DEFAULT_AGING_BOOST_PER_TICK,
            starvation_threshold_ticks: DEFAULT_STARVATION_THRESHOLD_TICKS,
            max_starvation_override_per_tick: DEFAULT_MAX_STARVATION_OVERRIDE_PER_TICK,
        }
    }
}

impl TaskBudgetConfig {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.frame_unit_budget);
        hasher.write_u64(self.max_pending_tasks as u64);
        hasher.write_u32(self.aging_boost_per_tick);
        hasher.write_u32(self.starvation_threshold_ticks);
        hasher.write_u64(self.max_starvation_override_per_tick as u64);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskSliceSpec {
    pub id: BudgetedTaskId,
    pub priority: TaskPriority,
    pub total_steps: u32,
    pub unit_cost_per_step: u32,
    pub enqueued_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskRecord {
    pub spec: TaskSliceSpec,
    pub completed_steps: u32,
    pub waiting_ticks: u32,
    pub last_dispatched_tick: Option<u64>,
    pub total_charged_units: u64,
}

impl TaskRecord {
    #[must_use]
    const fn new(spec: TaskSliceSpec) -> Self {
        Self {
            spec,
            completed_steps: 0,
            waiting_ticks: 0,
            last_dispatched_tick: None,
            total_charged_units: 0,
        }
    }

    #[must_use]
    pub const fn remaining_steps(&self) -> u32 {
        self.spec.total_steps.saturating_sub(self.completed_steps)
    }

    #[must_use]
    pub const fn is_completed(&self) -> bool {
        self.completed_steps >= self.spec.total_steps
    }

    #[must_use]
    pub const fn effective_priority(&self, aging_boost_per_tick: u32) -> u64 {
        let aging = (self.waiting_ticks as u64).saturating_mul(aging_boost_per_tick as u64);
        self.spec
            .priority
            .base_priority_score()
            .saturating_add(aging)
    }

    #[must_use]
    pub const fn is_starving(&self, starvation_threshold_ticks: u32) -> bool {
        starvation_threshold_ticks > 0 && self.waiting_ticks >= starvation_threshold_ticks
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.spec.id.0);
        hasher.write_u32(self.spec.priority.hash_code());
        hasher.write_u32(self.spec.total_steps);
        hasher.write_u32(self.spec.unit_cost_per_step);
        hasher.write_u64(self.spec.enqueued_tick);
        hasher.write_u32(self.completed_steps);
        hasher.write_u32(self.waiting_ticks);
        match self.last_dispatched_tick {
            Some(tick) => {
                hasher.write_bool(true);
                hasher.write_u64(tick);
            }
            None => {
                hasher.write_bool(false);
                hasher.write_u64(0);
            }
        }
        hasher.write_u64(self.total_charged_units);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskSliceGrant {
    pub task_id: BudgetedTaskId,
    pub start_step: u32,
    pub step_count: u32,
    pub charged_units: u64,
    pub starvation_promoted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickBudgetReport {
    pub tick: u64,
    pub grants: Vec<TaskSliceGrant>,
    pub consumed_units: u64,
    pub remaining_units: u64,
    pub completed_tasks: Vec<BudgetedTaskId>,
    pub starving_task_count: usize,
    pub active_task_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskBudgetError {
    QueueFull {
        max_pending_tasks: usize,
    },
    InvalidZeroSteps {
        task_id: BudgetedTaskId,
    },
    InvalidSpec {
        task_id: BudgetedTaskId,
        reason: &'static str,
    },
    DuplicateTaskId {
        task_id: BudgetedTaskId,
    },
    TaskNotFound {
        task_id: BudgetedTaskId,
    },
}

impl fmt::Display for TaskBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueFull { max_pending_tasks } => {
                write!(
                    f,
                    "task budget queue is full (max_pending_tasks={max_pending_tasks})"
                )
            }
            Self::InvalidZeroSteps { task_id } => {
                write!(f, "task {task_id} must declare at least 1 step")
            }
            Self::InvalidSpec { task_id, reason } => {
                write!(f, "invalid spec for task {task_id}: {reason}")
            }
            Self::DuplicateTaskId { task_id } => {
                write!(f, "duplicate active task id {task_id}")
            }
            Self::TaskNotFound { task_id } => {
                write!(f, "task {task_id} was not found")
            }
        }
    }
}

impl Error for TaskBudgetError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskBudgetPieSnapshot {
    config: TaskBudgetConfig,
    tasks: BTreeMap<BudgetedTaskId, TaskRecord>,
    completed_buffer: Vec<BudgetedTaskId>,
    next_task_id: u64,
    total_ticks_dispatched: u64,
    total_units_consumed: u64,
    total_steps_granted: u64,
    total_tasks_enqueued: u64,
    total_tasks_completed: u64,
    total_tasks_cancelled: u64,
    total_starvation_promotions: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicTaskBudget {
    config: TaskBudgetConfig,
    tasks: BTreeMap<BudgetedTaskId, TaskRecord>,
    completed_buffer: Vec<BudgetedTaskId>,
    next_task_id: u64,
    total_ticks_dispatched: u64,
    total_units_consumed: u64,
    total_steps_granted: u64,
    total_tasks_enqueued: u64,
    total_tasks_completed: u64,
    total_tasks_cancelled: u64,
    total_starvation_promotions: u64,
    pie_snapshot: Option<TaskBudgetPieSnapshot>,
}

impl Default for DeterministicTaskBudget {
    fn default() -> Self {
        Self::new(TaskBudgetConfig::default())
    }
}

impl DeterministicTaskBudget {
    #[must_use]
    pub fn new(config: TaskBudgetConfig) -> Self {
        Self {
            config,
            tasks: BTreeMap::new(),
            completed_buffer: Vec::new(),
            next_task_id: 1,
            total_ticks_dispatched: 0,
            total_units_consumed: 0,
            total_steps_granted: 0,
            total_tasks_enqueued: 0,
            total_tasks_completed: 0,
            total_tasks_cancelled: 0,
            total_starvation_promotions: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> TaskBudgetConfig {
        self.config
    }

    pub fn allocate_task_id(&mut self) -> BudgetedTaskId {
        let id = BudgetedTaskId(self.next_task_id);
        self.next_task_id = self.next_task_id.saturating_add(1);
        id
    }

    pub fn enqueue(&mut self, spec: TaskSliceSpec) -> Result<(), TaskBudgetError> {
        if spec.total_steps == 0 {
            return Err(TaskBudgetError::InvalidZeroSteps { task_id: spec.id });
        }
        if spec.unit_cost_per_step == 0 {
            return Err(TaskBudgetError::InvalidSpec {
                task_id: spec.id,
                reason: "unit_cost_per_step must be greater than zero",
            });
        }
        if self.tasks.contains_key(&spec.id) {
            return Err(TaskBudgetError::DuplicateTaskId { task_id: spec.id });
        }
        if self.tasks.len() >= self.config.max_pending_tasks {
            return Err(TaskBudgetError::QueueFull {
                max_pending_tasks: self.config.max_pending_tasks,
            });
        }

        self.tasks.insert(spec.id, TaskRecord::new(spec));
        self.next_task_id = self.next_task_id.max(spec.id.0.saturating_add(1));
        self.total_tasks_enqueued = self.total_tasks_enqueued.saturating_add(1);
        Ok(())
    }

    pub fn cancel(&mut self, task_id: BudgetedTaskId) -> Result<TaskRecord, TaskBudgetError> {
        let removed = self
            .tasks
            .remove(&task_id)
            .ok_or(TaskBudgetError::TaskNotFound { task_id })?;
        self.total_tasks_cancelled = self.total_tasks_cancelled.saturating_add(1);
        Ok(removed)
    }

    pub fn reprioritize(
        &mut self,
        task_id: BudgetedTaskId,
        new_priority: TaskPriority,
    ) -> Result<(), TaskBudgetError> {
        let record = self
            .tasks
            .get_mut(&task_id)
            .ok_or(TaskBudgetError::TaskNotFound { task_id })?;
        record.spec.priority = new_priority;
        Ok(())
    }

    pub fn advance_progress(
        &mut self,
        task_id: BudgetedTaskId,
        steps: u32,
    ) -> Result<bool, TaskBudgetError> {
        let (actual_steps, completed) = {
            let record = self
                .tasks
                .get_mut(&task_id)
                .ok_or(TaskBudgetError::TaskNotFound { task_id })?;
            let remaining = record.remaining_steps();
            let applied = steps.min(remaining);
            if applied > 0 {
                record.completed_steps = record.completed_steps.saturating_add(applied);
                record.waiting_ticks = 0;
            }
            (applied, record.is_completed())
        };

        if actual_steps > 0 {
            self.total_steps_granted = self
                .total_steps_granted
                .saturating_add(u64::from(actual_steps));
        }

        if completed {
            self.tasks.remove(&task_id);
            self.completed_buffer.push(task_id);
            self.total_tasks_completed = self.total_tasks_completed.saturating_add(1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn drain_completed(&mut self) -> Vec<BudgetedTaskId> {
        std::mem::take(&mut self.completed_buffer)
    }

    pub fn dispatch_tick(&mut self, tick: u64) -> TickBudgetReport {
        self.total_ticks_dispatched = self.total_ticks_dispatched.saturating_add(1);

        let mut candidates: Vec<DispatchCandidate> = Vec::with_capacity(self.tasks.len());
        let mut starving_indices: Vec<usize> = Vec::new();

        for (&task_id, record) in &self.tasks {
            if record.remaining_steps() == 0 {
                continue;
            }
            let effective_priority = record.effective_priority(self.config.aging_boost_per_tick);
            let is_starving = record.is_starving(self.config.starvation_threshold_ticks);
            let idx = candidates.len();
            candidates.push(DispatchCandidate {
                task_id,
                effective_priority,
                enqueued_tick: record.spec.enqueued_tick,
                starvation_promoted: false,
            });
            if is_starving {
                starving_indices.push(idx);
            }
        }

        let starving_task_count = starving_indices.len();

        if !starving_indices.is_empty() && self.config.max_starvation_override_per_tick > 0 {
            starving_indices.sort_by_key(|&idx| {
                let c = &candidates[idx];
                (Reverse(c.effective_priority), c.enqueued_tick, c.task_id)
            });
            for &idx in starving_indices
                .iter()
                .take(self.config.max_starvation_override_per_tick)
            {
                candidates[idx].starvation_promoted = true;
            }
        }

        candidates.sort_by_key(|c| {
            (
                Reverse(c.starvation_promoted),
                Reverse(c.effective_priority),
                c.enqueued_tick,
                c.task_id,
            )
        });

        let mut remaining_budget = self.config.frame_unit_budget;
        let mut consumed_units: u64 = 0;
        let mut grants: Vec<TaskSliceGrant> = Vec::new();
        let mut completed_this_tick: Vec<BudgetedTaskId> = Vec::new();
        let mut granted_ids: BTreeSet<BudgetedTaskId> = BTreeSet::new();

        if self.config.frame_unit_budget > 0 {
            for candidate in &candidates {
                let Some(record) = self.tasks.get(&candidate.task_id) else {
                    continue;
                };
                let remaining_steps = record.remaining_steps();
                if remaining_steps == 0 {
                    continue;
                }

                let unit_cost = u64::from(record.spec.unit_cost_per_step.max(1));
                let affordable_steps = remaining_budget / unit_cost;

                let granted_steps: u32 = if candidate.starvation_promoted {
                    let capped = affordable_steps.min(u64::from(remaining_steps)) as u32;
                    capped.max(1).min(remaining_steps)
                } else if affordable_steps > 0 {
                    affordable_steps.min(u64::from(remaining_steps)) as u32
                } else if consumed_units == 0 && grants.is_empty() {
                    1
                } else {
                    0
                };

                if granted_steps == 0 {
                    continue;
                }

                let charged_units = u64::from(granted_steps).saturating_mul(unit_cost);
                let (start_step, is_now_completed) =
                    if let Some(mut_record) = self.tasks.get_mut(&candidate.task_id) {
                        let start = mut_record.completed_steps;
                        mut_record.completed_steps = mut_record
                            .completed_steps
                            .saturating_add(granted_steps)
                            .min(mut_record.spec.total_steps);
                        mut_record.waiting_ticks = 0;
                        mut_record.last_dispatched_tick = Some(tick);
                        mut_record.total_charged_units =
                            mut_record.total_charged_units.saturating_add(charged_units);
                        (start, mut_record.is_completed())
                    } else {
                        continue;
                    };

                consumed_units = consumed_units.saturating_add(charged_units);
                remaining_budget = remaining_budget.saturating_sub(charged_units);
                self.total_units_consumed = self.total_units_consumed.saturating_add(charged_units);
                self.total_steps_granted = self
                    .total_steps_granted
                    .saturating_add(u64::from(granted_steps));
                if candidate.starvation_promoted {
                    self.total_starvation_promotions =
                        self.total_starvation_promotions.saturating_add(1);
                }

                grants.push(TaskSliceGrant {
                    task_id: candidate.task_id,
                    start_step,
                    step_count: granted_steps,
                    charged_units,
                    starvation_promoted: candidate.starvation_promoted,
                });
                granted_ids.insert(candidate.task_id);

                if is_now_completed {
                    self.tasks.remove(&candidate.task_id);
                    completed_this_tick.push(candidate.task_id);
                    self.completed_buffer.push(candidate.task_id);
                    self.total_tasks_completed = self.total_tasks_completed.saturating_add(1);
                }
            }
        }

        for (&task_id, record) in &mut self.tasks {
            if !granted_ids.contains(&task_id) {
                record.waiting_ticks = record.waiting_ticks.saturating_add(1);
            }
        }

        TickBudgetReport {
            tick,
            grants,
            consumed_units,
            remaining_units: remaining_budget,
            completed_tasks: completed_this_tick,
            starving_task_count,
            active_task_count: self.tasks.len(),
        }
    }

    #[must_use]
    pub fn get(&self, task_id: BudgetedTaskId) -> Option<&TaskRecord> {
        self.tasks.get(&task_id)
    }

    #[must_use]
    pub fn tasks(&self) -> &BTreeMap<BudgetedTaskId, TaskRecord> {
        &self.tasks
    }

    #[must_use]
    pub fn active_task_count(&self) -> usize {
        self.tasks.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    #[must_use]
    pub fn completed_pending_drain(&self) -> &[BudgetedTaskId] {
        &self.completed_buffer
    }

    #[must_use]
    pub const fn total_ticks_dispatched(&self) -> u64 {
        self.total_ticks_dispatched
    }

    #[must_use]
    pub const fn total_units_consumed(&self) -> u64 {
        self.total_units_consumed
    }

    #[must_use]
    pub const fn total_steps_granted(&self) -> u64 {
        self.total_steps_granted
    }

    #[must_use]
    pub const fn total_tasks_enqueued(&self) -> u64 {
        self.total_tasks_enqueued
    }

    #[must_use]
    pub const fn total_tasks_completed(&self) -> u64 {
        self.total_tasks_completed
    }

    #[must_use]
    pub const fn total_tasks_cancelled(&self) -> u64 {
        self.total_tasks_cancelled
    }

    #[must_use]
    pub const fn total_starvation_promotions(&self) -> u64 {
        self.total_starvation_promotions
    }

    pub fn clear_runtime_state(&mut self) {
        self.tasks.clear();
        self.completed_buffer.clear();
        self.next_task_id = 1;
        self.total_ticks_dispatched = 0;
        self.total_units_consumed = 0;
        self.total_steps_granted = 0;
        self.total_tasks_enqueued = 0;
        self.total_tasks_completed = 0;
        self.total_tasks_cancelled = 0;
        self.total_starvation_promotions = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(TASK_BUDGET_HASH_DOMAIN);
        self.config.write_hash(&mut hasher);
        hasher.write_u64(self.next_task_id);
        hasher.write_u64(self.total_ticks_dispatched);
        hasher.write_u64(self.total_units_consumed);
        hasher.write_u64(self.total_steps_granted);
        hasher.write_u64(self.total_tasks_enqueued);
        hasher.write_u64(self.total_tasks_completed);
        hasher.write_u64(self.total_tasks_cancelled);
        hasher.write_u64(self.total_starvation_promotions);

        hasher.write_u64(self.tasks.len() as u64);
        for record in self.tasks.values() {
            record.write_hash(&mut hasher);
        }

        hasher.write_u64(self.completed_buffer.len() as u64);
        for task_id in &self.completed_buffer {
            hasher.write_u64(task_id.0);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DispatchCandidate {
    task_id: BudgetedTaskId,
    effective_priority: u64,
    enqueued_tick: u64,
    starvation_promoted: bool,
}

impl PieParticipant for DeterministicTaskBudget {
    fn participant_name(&self) -> &'static str {
        "deterministic_task_budget"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(TaskBudgetPieSnapshot {
            config: self.config,
            tasks: self.tasks.clone(),
            completed_buffer: self.completed_buffer.clone(),
            next_task_id: self.next_task_id,
            total_ticks_dispatched: self.total_ticks_dispatched,
            total_units_consumed: self.total_units_consumed,
            total_steps_granted: self.total_steps_granted,
            total_tasks_enqueued: self.total_tasks_enqueued,
            total_tasks_completed: self.total_tasks_completed,
            total_tasks_cancelled: self.total_tasks_cancelled,
            total_starvation_promotions: self.total_starvation_promotions,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.tasks = saved.tasks;
            self.completed_buffer = saved.completed_buffer;
            self.next_task_id = saved.next_task_id;
            self.total_ticks_dispatched = saved.total_ticks_dispatched;
            self.total_units_consumed = saved.total_units_consumed;
            self.total_steps_granted = saved.total_steps_granted;
            self.total_tasks_enqueued = saved.total_tasks_enqueued;
            self.total_tasks_completed = saved.total_tasks_completed;
            self.total_tasks_cancelled = saved.total_tasks_cancelled;
            self.total_starvation_promotions = saved.total_starvation_promotions;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}
