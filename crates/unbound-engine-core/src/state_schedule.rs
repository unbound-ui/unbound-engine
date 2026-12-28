use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::det_hash::DeterministicHash;
use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;
use crate::schedule_dag::{ScheduleDag, ScheduleDagError, SchedulePlan, ScheduleTieBreak};

const STATE_SCHEDULE_STATE_HASH_DOMAIN: &str = "unbound.core.state_schedule.state.v1";
const STATE_SCHEDULE_PLAN_HASH_DOMAIN: &str = "unbound.core.state_schedule.plan.v1";

pub const DEFAULT_MAX_TRANSITION_CHAIN_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateId(String);

impl StateId {
    pub fn new(id: impl Into<String>) -> Result<Self, StateScheduleError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(StateScheduleError::EmptyStateId);
        }
        Ok(Self(id))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StateId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl DeterministicHash for StateId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StateLayerId(String);

impl StateLayerId {
    pub fn new(id: impl Into<String>) -> Result<Self, StateScheduleError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(StateScheduleError::EmptyLayerId);
        }
        Ok(Self(id))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StateLayerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl DeterministicHash for StateLayerId {
    fn deterministic_hash(&self, hasher: &mut Blake3Hasher) {
        self.0.deterministic_hash(hasher);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDefinition {
    pub id: StateId,
    pub layer: StateLayerId,
    pub parent: Option<StateId>,
    pub auto_enter_with_parent: bool,
}

impl StateDefinition {
    #[must_use]
    pub fn primary(id: StateId, layer: StateLayerId) -> Self {
        Self {
            id,
            layer,
            parent: None,
            auto_enter_with_parent: false,
        }
    }

    #[must_use]
    pub fn substate(
        id: StateId,
        layer: StateLayerId,
        parent: StateId,
        auto_enter_with_parent: bool,
    ) -> Self {
        Self {
            id,
            layer,
            parent: Some(parent),
            auto_enter_with_parent,
        }
    }

    #[must_use]
    pub const fn is_substate(&self) -> bool {
        self.parent.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum TransitionArbitrationPolicy {
    #[default]
    LastWins,
    FirstWins,
    PriorityThenOrder,
}

impl TransitionArbitrationPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LastWins => "LastWins",
            Self::FirstWins => "FirstWins",
            Self::PriorityThenOrder => "PriorityThenOrder",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateTransitionOp {
    Replace(StateId),
    Push(StateId),
    Pop,
    EnterSubState(StateId),
    ExitSubState(StateId),
}

impl StateTransitionOp {
    #[must_use]
    pub const fn kind_tag(&self) -> u8 {
        match self {
            Self::Replace(_) => 1,
            Self::Push(_) => 2,
            Self::Pop => 3,
            Self::EnterSubState(_) => 4,
            Self::ExitSubState(_) => 5,
        }
    }

    #[must_use]
    pub const fn target_state(&self) -> Option<&StateId> {
        match self {
            Self::Replace(id)
            | Self::Push(id)
            | Self::EnterSubState(id)
            | Self::ExitSubState(id) => Some(id),
            Self::Pop => None,
        }
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind_tag()]);
        if let Some(target) = self.target_state() {
            hasher.write_str(target.as_str());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransitionRequest {
    pub sequence: u64,
    pub priority: i32,
    pub op: StateTransitionOp,
    pub source: String,
}

impl StateTransitionRequest {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sequence);
        hasher.write_i32(self.priority);
        self.op.write_hash(hasher);
        hasher.write_str(&self.source);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransitionQueue {
    requests: Vec<StateTransitionRequest>,
    next_sequence: u64,
}

impl Default for StateTransitionQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl StateTransitionQueue {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            requests: Vec::new(),
            next_sequence: 1,
        }
    }

    pub fn enqueue(
        &mut self,
        op: StateTransitionOp,
        priority: i32,
        source: impl Into<String>,
    ) -> u64 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1);
        self.requests.push(StateTransitionRequest {
            sequence,
            priority,
            op,
            source: source.into(),
        });
        sequence
    }

    pub fn push_replace(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> u64 {
        self.enqueue(StateTransitionOp::Replace(target), priority, source)
    }

    pub fn push_stack(&mut self, target: StateId, priority: i32, source: impl Into<String>) -> u64 {
        self.enqueue(StateTransitionOp::Push(target), priority, source)
    }

    pub fn push_pop(&mut self, priority: i32, source: impl Into<String>) -> u64 {
        self.enqueue(StateTransitionOp::Pop, priority, source)
    }

    pub fn push_enter_substate(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> u64 {
        self.enqueue(StateTransitionOp::EnterSubState(target), priority, source)
    }

    pub fn push_exit_substate(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> u64 {
        self.enqueue(StateTransitionOp::ExitSubState(target), priority, source)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    #[must_use]
    pub fn pending(&self) -> &[StateTransitionRequest] {
        &self.requests
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    pub fn clear(&mut self) {
        self.requests.clear();
    }

    pub fn reset(&mut self) {
        self.requests.clear();
        self.next_sequence = 1;
    }

    pub fn drain_all(&mut self) -> Vec<StateTransitionRequest> {
        std::mem::take(&mut self.requests)
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.next_sequence);
        hasher.write_u64(self.requests.len() as u64);
        for req in &self.requests {
            req.write_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StateLifecyclePhase {
    OnExit(StateId),
    OnTransition { from: StateId, to: StateId },
    OnEnter(StateId),
    OnUpdate(StateId),
}

impl StateLifecyclePhase {
    #[must_use]
    pub const fn kind_tag(&self) -> u8 {
        match self {
            Self::OnExit(_) => 1,
            Self::OnTransition { .. } => 2,
            Self::OnEnter(_) => 3,
            Self::OnUpdate(_) => 4,
        }
    }

    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_bytes(&[self.kind_tag()]);
        match self {
            Self::OnExit(id) | Self::OnEnter(id) | Self::OnUpdate(id) => {
                hasher.write_str(id.as_str());
            }
            Self::OnTransition { from, to } => {
                hasher.write_str(from.as_str());
                hasher.write_str(to.as_str());
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateScheduleError {
    EmptyStateId,
    EmptyLayerId,
    InvalidMaxChainDepth,
    DuplicateState {
        state: StateId,
    },
    UnregisteredState {
        state: StateId,
    },
    UnregisteredParentState {
        state: StateId,
        parent: StateId,
    },
    SelfParentState {
        state: StateId,
    },
    ExpectedPrimaryState {
        state: StateId,
        parent: StateId,
    },
    ExpectedSubState {
        state: StateId,
    },
    ParentStateNotActive {
        state: StateId,
        parent: StateId,
    },
    CannotPopStack {
        current_depth: usize,
    },
    MaxChainDepthExceeded {
        max_depth: usize,
        chain: Vec<StateId>,
    },
    TransitionCycleDetected {
        cycle: Vec<StateId>,
    },
    ScheduleDag {
        phase: StateLifecyclePhase,
        source: ScheduleDagError,
    },
}

impl fmt::Display for StateScheduleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyStateId => write!(f, "state id must not be empty"),
            Self::EmptyLayerId => write!(f, "state layer id must not be empty"),
            Self::InvalidMaxChainDepth => write!(f, "max transition chain depth must be >= 1"),
            Self::DuplicateState { state } => write!(f, "duplicate state '{state}'"),
            Self::UnregisteredState { state } => write!(f, "unregistered state '{state}'"),
            Self::UnregisteredParentState { state, parent } => {
                write!(
                    f,
                    "substate '{state}' references unregistered parent '{parent}'"
                )
            }
            Self::SelfParentState { state } => {
                write!(f, "state '{state}' cannot declare itself as parent")
            }
            Self::ExpectedPrimaryState { state, parent } => write!(
                f,
                "state '{state}' is a substate of '{parent}', expected a primary state"
            ),
            Self::ExpectedSubState { state } => {
                write!(f, "state '{state}' is a primary state, expected a substate")
            }
            Self::ParentStateNotActive { state, parent } => write!(
                f,
                "cannot enter substate '{state}' because parent '{parent}' is not active"
            ),
            Self::CannotPopStack { current_depth } => write!(
                f,
                "cannot pop state stack with depth {current_depth} (requires depth >= 2)"
            ),
            Self::MaxChainDepthExceeded { max_depth, chain } => {
                let labels: Vec<&str> = chain.iter().map(StateId::as_str).collect();
                write!(
                    f,
                    "transition chain exceeded max depth {max_depth}: {}",
                    labels.join(" -> ")
                )
            }
            Self::TransitionCycleDetected { cycle } => {
                let labels: Vec<&str> = cycle.iter().map(StateId::as_str).collect();
                write!(f, "transition cycle detected: {}", labels.join(" -> "))
            }
            Self::ScheduleDag { phase, source } => {
                write!(f, "schedule DAG error in phase {phase:?}: {source}")
            }
        }
    }
}

impl Error for StateScheduleError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateScheduleBatch {
    pub phase: StateLifecyclePhase,
    pub plan: SchedulePlan,
}

impl StateScheduleBatch {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        self.phase.write_hash(hasher);
        hasher.write_bytes(&self.plan.plan_hash());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateTransitionAudit {
    pub sequence: u64,
    pub tick: u64,
    pub chain_depth: usize,
    pub op: StateTransitionOp,
    pub from_state: Option<StateId>,
    pub to_state: Option<StateId>,
    pub exited_substates: Vec<StateId>,
    pub entered_substates: Vec<StateId>,
    pub arbitration_policy: TransitionArbitrationPolicy,
    pub considered_requests: usize,
    pub deduplicated_requests: usize,
    pub superseded_sequences: Vec<u64>,
    pub source: String,
}

impl StateTransitionAudit {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.sequence);
        hasher.write_u64(self.tick);
        hasher.write_u64(self.chain_depth as u64);
        self.op.write_hash(hasher);
        match &self.from_state {
            None => hasher.write_bool(false),
            Some(state) => {
                hasher.write_bool(true);
                hasher.write_str(state.as_str());
            }
        }
        match &self.to_state {
            None => hasher.write_bool(false),
            Some(state) => {
                hasher.write_bool(true);
                hasher.write_str(state.as_str());
            }
        }
        hasher.write_u64(self.exited_substates.len() as u64);
        for sub in &self.exited_substates {
            hasher.write_str(sub.as_str());
        }
        hasher.write_u64(self.entered_substates.len() as u64);
        for sub in &self.entered_substates {
            hasher.write_str(sub.as_str());
        }
        hasher.write_str(self.arbitration_policy.as_str());
        hasher.write_u64(self.considered_requests as u64);
        hasher.write_u64(self.deduplicated_requests as u64);
        hasher.write_u64(self.superseded_sequences.len() as u64);
        for &seq in &self.superseded_sequences {
            hasher.write_u64(seq);
        }
        hasher.write_str(&self.source);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateFrameSchedulePlan {
    pub tick: u64,
    pub active_stack: Vec<StateId>,
    pub active_substates: Vec<StateId>,
    pub batches: Vec<StateScheduleBatch>,
    pub audits: Vec<StateTransitionAudit>,
    pub deduplicated_requests: usize,
}

impl StateFrameSchedulePlan {
    #[must_use]
    pub fn ordered_systems(&self) -> Vec<(StateLifecyclePhase, String)> {
        let mut out = Vec::new();
        for batch in &self.batches {
            for system in &batch.plan.ordered_systems {
                out.push((batch.phase.clone(), system.clone()));
            }
        }
        out
    }

    #[must_use]
    pub fn ordered_system_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        for batch in &self.batches {
            out.extend(batch.plan.ordered_systems.iter().cloned());
        }
        out
    }

    #[must_use]
    pub fn plan_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(STATE_SCHEDULE_PLAN_HASH_DOMAIN);
        hasher.write_u64(self.tick);
        hasher.write_u64(self.active_stack.len() as u64);
        for state in &self.active_stack {
            hasher.write_str(state.as_str());
        }
        hasher.write_u64(self.active_substates.len() as u64);
        for sub in &self.active_substates {
            hasher.write_str(sub.as_str());
        }
        hasher.write_u64(self.batches.len() as u64);
        for batch in &self.batches {
            batch.write_hash(&mut hasher);
        }
        hasher.write_u64(self.audits.len() as u64);
        for audit in &self.audits {
            audit.write_hash(&mut hasher);
        }
        hasher.write_u64(self.deduplicated_requests as u64);
        hasher.finalize()
    }

    #[must_use]
    pub fn plan_hash_hex(&self) -> String {
        hash_to_hex(&self.plan_hash())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StackFrame {
    state: StateId,
    saved_substates: BTreeSet<StateId>,
}

impl StackFrame {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(self.state.as_str());
        hasher.write_u64(self.saved_substates.len() as u64);
        for sub in &self.saved_substates {
            hasher.write_str(sub.as_str());
        }
    }
}

#[derive(Debug, Clone)]
struct StateSchedulePieSnapshot {
    arbitration_policy: TransitionArbitrationPolicy,
    tie_break: ScheduleTieBreak,
    max_chain_depth: usize,
    definitions: BTreeMap<StateId, StateDefinition>,
    children_by_parent: BTreeMap<StateId, BTreeSet<StateId>>,
    phase_dags: BTreeMap<StateLifecyclePhase, ScheduleDag>,
    stack: Vec<StackFrame>,
    active_substates: BTreeSet<StateId>,
    queue: StateTransitionQueue,
    audit_history: Vec<StateTransitionAudit>,
}

#[derive(Debug, Clone)]
pub struct StateScheduleOrchestrator {
    arbitration_policy: TransitionArbitrationPolicy,
    tie_break: ScheduleTieBreak,
    max_chain_depth: usize,
    definitions: BTreeMap<StateId, StateDefinition>,
    children_by_parent: BTreeMap<StateId, BTreeSet<StateId>>,
    phase_dags: BTreeMap<StateLifecyclePhase, ScheduleDag>,
    stack: Vec<StackFrame>,
    active_substates: BTreeSet<StateId>,
    queue: StateTransitionQueue,
    audit_history: Vec<StateTransitionAudit>,
    pie_snapshot: Option<StateSchedulePieSnapshot>,
}

impl Default for StateScheduleOrchestrator {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl StateScheduleOrchestrator {
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            arbitration_policy: TransitionArbitrationPolicy::LastWins,
            tie_break: ScheduleTieBreak::Lexicographical,
            max_chain_depth: DEFAULT_MAX_TRANSITION_CHAIN_DEPTH,
            definitions: BTreeMap::new(),
            children_by_parent: BTreeMap::new(),
            phase_dags: BTreeMap::new(),
            stack: Vec::new(),
            active_substates: BTreeSet::new(),
            queue: StateTransitionQueue::new(),
            audit_history: Vec::new(),
            pie_snapshot: None,
        }
    }

    pub fn new(
        arbitration_policy: TransitionArbitrationPolicy,
        tie_break: ScheduleTieBreak,
        max_chain_depth: usize,
    ) -> Result<Self, StateScheduleError> {
        if max_chain_depth == 0 {
            return Err(StateScheduleError::InvalidMaxChainDepth);
        }
        Ok(Self {
            arbitration_policy,
            tie_break,
            max_chain_depth,
            definitions: BTreeMap::new(),
            children_by_parent: BTreeMap::new(),
            phase_dags: BTreeMap::new(),
            stack: Vec::new(),
            active_substates: BTreeSet::new(),
            queue: StateTransitionQueue::new(),
            audit_history: Vec::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn arbitration_policy(&self) -> TransitionArbitrationPolicy {
        self.arbitration_policy
    }

    pub fn set_arbitration_policy(&mut self, policy: TransitionArbitrationPolicy) -> &mut Self {
        self.arbitration_policy = policy;
        self
    }

    #[must_use]
    pub const fn tie_break(&self) -> ScheduleTieBreak {
        self.tie_break
    }

    pub fn set_tie_break(&mut self, tie_break: ScheduleTieBreak) -> &mut Self {
        self.tie_break = tie_break;
        self
    }

    #[must_use]
    pub const fn max_chain_depth(&self) -> usize {
        self.max_chain_depth
    }

    pub fn set_max_chain_depth(
        &mut self,
        max_chain_depth: usize,
    ) -> Result<&mut Self, StateScheduleError> {
        if max_chain_depth == 0 {
            return Err(StateScheduleError::InvalidMaxChainDepth);
        }
        self.max_chain_depth = max_chain_depth;
        Ok(self)
    }

    pub fn register_primary_state(
        &mut self,
        id: StateId,
        layer: StateLayerId,
    ) -> Result<&mut Self, StateScheduleError> {
        self.register_state(StateDefinition::primary(id, layer))
    }

    pub fn register_substate(
        &mut self,
        id: StateId,
        layer: StateLayerId,
        parent: StateId,
        auto_enter_with_parent: bool,
    ) -> Result<&mut Self, StateScheduleError> {
        self.register_state(StateDefinition::substate(
            id,
            layer,
            parent,
            auto_enter_with_parent,
        ))
    }

    pub fn register_state(
        &mut self,
        definition: StateDefinition,
    ) -> Result<&mut Self, StateScheduleError> {
        if self.definitions.contains_key(&definition.id) {
            return Err(StateScheduleError::DuplicateState {
                state: definition.id,
            });
        }
        if let Some(parent) = &definition.parent {
            if parent == &definition.id {
                return Err(StateScheduleError::SelfParentState {
                    state: definition.id,
                });
            }
            if !self.definitions.contains_key(parent) {
                return Err(StateScheduleError::UnregisteredParentState {
                    state: definition.id,
                    parent: parent.clone(),
                });
            }
            self.children_by_parent
                .entry(parent.clone())
                .or_default()
                .insert(definition.id.clone());
        }
        self.definitions.insert(definition.id.clone(), definition);
        Ok(self)
    }

    #[must_use]
    pub fn is_registered(&self, state: &StateId) -> bool {
        self.definitions.contains_key(state)
    }

    #[must_use]
    pub fn definition(&self, state: &StateId) -> Option<&StateDefinition> {
        self.definitions.get(state)
    }

    #[must_use]
    pub fn registered_state_count(&self) -> usize {
        self.definitions.len()
    }

    #[must_use]
    pub fn current_state(&self) -> Option<&StateId> {
        self.stack.last().map(|frame| &frame.state)
    }

    #[must_use]
    pub fn stack_depth(&self) -> usize {
        self.stack.len()
    }

    #[must_use]
    pub fn active_stack(&self) -> Vec<StateId> {
        self.stack.iter().map(|frame| frame.state.clone()).collect()
    }

    #[must_use]
    pub fn active_substates(&self) -> Vec<StateId> {
        self.ordered_substates_shallow_first(&self.active_substates)
    }

    #[must_use]
    pub fn is_state_active(&self, state: &StateId) -> bool {
        self.current_state() == Some(state) || self.active_substates.contains(state)
    }

    #[must_use]
    pub fn queue(&self) -> &StateTransitionQueue {
        &self.queue
    }

    pub fn queue_mut(&mut self) -> &mut StateTransitionQueue {
        &mut self.queue
    }

    #[must_use]
    pub fn audit_history(&self) -> &[StateTransitionAudit] {
        &self.audit_history
    }

    pub fn bind_system(
        &mut self,
        phase: StateLifecyclePhase,
        system: impl Into<String>,
    ) -> Result<&mut Self, StateScheduleError> {
        self.bind_system_with_order(phase, system, 0)
    }

    pub fn bind_system_with_order(
        &mut self,
        phase: StateLifecyclePhase,
        system: impl Into<String>,
        order: i32,
    ) -> Result<&mut Self, StateScheduleError> {
        self.validate_phase_states(&phase)?;
        let dag = self.phase_dags.entry(phase.clone()).or_default();
        dag.add_system_with_order(system, order)
            .map_err(|source| StateScheduleError::ScheduleDag { phase, source })?;
        Ok(self)
    }

    pub fn bind_dependency(
        &mut self,
        phase: StateLifecyclePhase,
        before: impl Into<String>,
        after: impl Into<String>,
    ) -> Result<&mut Self, StateScheduleError> {
        self.validate_phase_states(&phase)?;
        let dag = self.phase_dags.entry(phase).or_default();
        let _ = dag.add_dependency(before, after);
        Ok(self)
    }

    pub fn bind_dag(
        &mut self,
        phase: StateLifecyclePhase,
        dag: ScheduleDag,
    ) -> Result<&mut Self, StateScheduleError> {
        self.validate_phase_states(&phase)?;
        let _ = dag
            .compile_with_tie_break(self.tie_break)
            .map_err(|source| StateScheduleError::ScheduleDag {
                phase: phase.clone(),
                source,
            })?;
        self.phase_dags.insert(phase, dag);
        Ok(self)
    }

    pub fn request_transition(
        &mut self,
        op: StateTransitionOp,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.validate_op_registration(&op)?;
        Ok(self.queue.enqueue(op, priority, source))
    }

    pub fn request_replace(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.request_transition(StateTransitionOp::Replace(target), priority, source)
    }

    pub fn request_push(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.request_transition(StateTransitionOp::Push(target), priority, source)
    }

    pub fn request_pop(
        &mut self,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.request_transition(StateTransitionOp::Pop, priority, source)
    }

    pub fn request_enter_substate(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.request_transition(StateTransitionOp::EnterSubState(target), priority, source)
    }

    pub fn request_exit_substate(
        &mut self,
        target: StateId,
        priority: i32,
        source: impl Into<String>,
    ) -> Result<u64, StateScheduleError> {
        self.request_transition(StateTransitionOp::ExitSubState(target), priority, source)
    }

    pub fn step_frame(&mut self, tick: u64) -> Result<StateFrameSchedulePlan, StateScheduleError> {
        self.step_frame_with_on_enter_hook(tick, |_entered, _queue| {})
    }

    pub fn step_frame_with_on_enter_hook<F>(
        &mut self,
        tick: u64,
        mut on_enter_hook: F,
    ) -> Result<StateFrameSchedulePlan, StateScheduleError>
    where
        F: FnMut(&StateId, &mut StateTransitionQueue),
    {
        let rollback_stack = self.stack.clone();
        let rollback_substates = self.active_substates.clone();
        let rollback_queue = self.queue.clone();
        let rollback_audit_len = self.audit_history.len();

        let result = self.step_frame_inner(tick, &mut on_enter_hook);
        if result.is_err() {
            self.stack = rollback_stack;
            self.active_substates = rollback_substates;
            self.queue = rollback_queue;
            self.audit_history.truncate(rollback_audit_len);
        }
        result
    }

    fn step_frame_inner<F>(
        &mut self,
        tick: u64,
        on_enter_hook: &mut F,
    ) -> Result<StateFrameSchedulePlan, StateScheduleError>
    where
        F: FnMut(&StateId, &mut StateTransitionQueue),
    {
        let mut batches = Vec::new();
        let mut frame_audits = Vec::new();
        let mut total_deduplicated = 0_usize;
        let mut chain_depth = 0_usize;
        let mut chain_states: Vec<StateId> = Vec::new();
        let mut visited_targets: BTreeSet<StateId> = BTreeSet::new();

        if let Some(current) = self.current_state().cloned() {
            chain_states.push(current);
        }

        while !self.queue.is_empty() {
            let drained = self.queue.drain_all();
            let considered_requests = drained.len();

            for req in &drained {
                self.validate_op_registration(&req.op)?;
            }

            let mut effective = Vec::with_capacity(drained.len());
            let mut deduplicated = 0_usize;
            for req in drained {
                if self.is_redundant_op(&req.op) {
                    deduplicated = deduplicated.saturating_add(1);
                } else {
                    effective.push(req);
                }
            }
            total_deduplicated = total_deduplicated.saturating_add(deduplicated);

            if effective.is_empty() {
                break;
            }

            let winner_idx = select_winning_request(&effective, self.arbitration_policy);
            let mut superseded_sequences = Vec::with_capacity(effective.len().saturating_sub(1));
            let mut winner: Option<StateTransitionRequest> = None;
            for (idx, req) in effective.into_iter().enumerate() {
                if idx == winner_idx {
                    winner = Some(req);
                } else {
                    superseded_sequences.push(req.sequence);
                }
            }
            let Some(winner) = winner else {
                break;
            };

            chain_depth = chain_depth.saturating_add(1);
            if chain_depth > self.max_chain_depth {
                if let Some(target) = self.resolve_op_target_state(&winner.op) {
                    chain_states.push(target);
                }
                return Err(StateScheduleError::MaxChainDepthExceeded {
                    max_depth: self.max_chain_depth,
                    chain: chain_states,
                });
            }

            if let Some(target) = self.resolve_op_target_state(&winner.op) {
                if visited_targets.contains(&target) {
                    let mut cycle = Vec::new();
                    if let Some(pos) = chain_states.iter().position(|item| item == &target) {
                        cycle.extend(chain_states[pos..].iter().cloned());
                    } else {
                        cycle.extend(chain_states.iter().cloned());
                    }
                    cycle.push(target);
                    return Err(StateScheduleError::TransitionCycleDetected { cycle });
                }
                visited_targets.insert(target.clone());
                chain_states.push(target);
            }

            let (audit, entered_states) = self.apply_single_transition(
                tick,
                chain_depth,
                winner,
                considered_requests,
                deduplicated,
                superseded_sequences,
                &mut batches,
            )?;

            self.audit_history.push(audit.clone());
            frame_audits.push(audit);

            for entered in &entered_states {
                on_enter_hook(entered, &mut self.queue);
            }
        }

        let update_states = self.active_states_in_update_order();
        for state in update_states {
            self.push_phase_batch(StateLifecyclePhase::OnUpdate(state), &mut batches)?;
        }

        Ok(StateFrameSchedulePlan {
            tick,
            active_stack: self.active_stack(),
            active_substates: self.active_substates(),
            batches,
            audits: frame_audits,
            deduplicated_requests: total_deduplicated,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_single_transition(
        &mut self,
        tick: u64,
        chain_depth: usize,
        request: StateTransitionRequest,
        considered_requests: usize,
        deduplicated_requests: usize,
        superseded_sequences: Vec<u64>,
        batches: &mut Vec<StateScheduleBatch>,
    ) -> Result<(StateTransitionAudit, Vec<StateId>), StateScheduleError> {
        let mut entered_for_hooks = Vec::new();
        let (from_state, to_state, exited_substates, entered_substates) = match &request.op {
            StateTransitionOp::Replace(target) => {
                self.ensure_primary_state(target)?;
                let from = self.stack.pop().map(|frame| frame.state);
                let exited_subs = self.ordered_substates_deepest_first(&self.active_substates);
                self.active_substates.clear();

                for sub in &exited_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(sub.clone()), batches)?;
                }
                if let Some(from_id) = &from {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(from_id.clone()), batches)?;
                    self.push_phase_batch(
                        StateLifecyclePhase::OnTransition {
                            from: from_id.clone(),
                            to: target.clone(),
                        },
                        batches,
                    )?;
                }

                self.stack.push(StackFrame {
                    state: target.clone(),
                    saved_substates: BTreeSet::new(),
                });
                let auto_subs = self.collect_auto_enter_substates(target);
                self.active_substates = auto_subs.iter().cloned().collect();

                self.push_phase_batch(StateLifecyclePhase::OnEnter(target.clone()), batches)?;
                entered_for_hooks.push(target.clone());
                for sub in &auto_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnEnter(sub.clone()), batches)?;
                    entered_for_hooks.push(sub.clone());
                }

                (from, Some(target.clone()), exited_subs, auto_subs)
            }
            StateTransitionOp::Push(target) => {
                self.ensure_primary_state(target)?;
                let exited_subs = self.ordered_substates_deepest_first(&self.active_substates);
                let from = if let Some(top) = self.stack.last_mut() {
                    top.saved_substates = self.active_substates.clone();
                    Some(top.state.clone())
                } else {
                    None
                };
                self.active_substates.clear();

                for sub in &exited_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(sub.clone()), batches)?;
                }
                if let Some(from_id) = &from {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(from_id.clone()), batches)?;
                    self.push_phase_batch(
                        StateLifecyclePhase::OnTransition {
                            from: from_id.clone(),
                            to: target.clone(),
                        },
                        batches,
                    )?;
                }

                self.stack.push(StackFrame {
                    state: target.clone(),
                    saved_substates: BTreeSet::new(),
                });
                let auto_subs = self.collect_auto_enter_substates(target);
                self.active_substates = auto_subs.iter().cloned().collect();

                self.push_phase_batch(StateLifecyclePhase::OnEnter(target.clone()), batches)?;
                entered_for_hooks.push(target.clone());
                for sub in &auto_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnEnter(sub.clone()), batches)?;
                    entered_for_hooks.push(sub.clone());
                }

                (from, Some(target.clone()), exited_subs, auto_subs)
            }
            StateTransitionOp::Pop => {
                if self.stack.len() < 2 {
                    return Err(StateScheduleError::CannotPopStack {
                        current_depth: self.stack.len(),
                    });
                }
                let popped = self.stack.pop().map(|frame| frame.state);
                let exited_subs = self.ordered_substates_deepest_first(&self.active_substates);
                self.active_substates.clear();

                let restored_target = self.stack.last().map(|frame| frame.state.clone());
                let restored_set = self
                    .stack
                    .last_mut()
                    .map(|frame| std::mem::take(&mut frame.saved_substates))
                    .unwrap_or_default();
                let restored_subs = self.ordered_substates_shallow_first(&restored_set);

                for sub in &exited_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(sub.clone()), batches)?;
                }
                if let Some(from_id) = &popped {
                    self.push_phase_batch(StateLifecyclePhase::OnExit(from_id.clone()), batches)?;
                    if let Some(to_id) = &restored_target {
                        self.push_phase_batch(
                            StateLifecyclePhase::OnTransition {
                                from: from_id.clone(),
                                to: to_id.clone(),
                            },
                            batches,
                        )?;
                    }
                }

                self.active_substates = restored_set;
                if let Some(to_id) = &restored_target {
                    self.push_phase_batch(StateLifecyclePhase::OnEnter(to_id.clone()), batches)?;
                    entered_for_hooks.push(to_id.clone());
                }
                for sub in &restored_subs {
                    self.push_phase_batch(StateLifecyclePhase::OnEnter(sub.clone()), batches)?;
                    entered_for_hooks.push(sub.clone());
                }

                (popped, restored_target, exited_subs, restored_subs)
            }
            StateTransitionOp::EnterSubState(target) => {
                let parent = self.ensure_substate_parent(target)?;
                if !self.is_state_active(&parent) {
                    return Err(StateScheduleError::ParentStateNotActive {
                        state: target.clone(),
                        parent,
                    });
                }
                let mut to_enter = vec![target.clone()];
                to_enter.extend(self.collect_auto_enter_substates(target));

                let mut newly_entered = Vec::new();
                for sub in to_enter {
                    if self.active_substates.insert(sub.clone()) {
                        self.push_phase_batch(StateLifecyclePhase::OnEnter(sub.clone()), batches)?;
                        entered_for_hooks.push(sub.clone());
                        newly_entered.push(sub);
                    }
                }

                (
                    self.current_state().cloned(),
                    Some(target.clone()),
                    Vec::new(),
                    newly_entered,
                )
            }
            StateTransitionOp::ExitSubState(target) => {
                let _parent = self.ensure_substate_parent(target)?;
                let descendants = self.collect_active_descendants_including(target);
                let exited_subs = self.ordered_substates_deepest_first(&descendants);
                for sub in &exited_subs {
                    self.active_substates.remove(sub);
                    self.push_phase_batch(StateLifecyclePhase::OnExit(sub.clone()), batches)?;
                }
                (
                    Some(target.clone()),
                    self.current_state().cloned(),
                    exited_subs,
                    Vec::new(),
                )
            }
        };

        let audit = StateTransitionAudit {
            sequence: request.sequence,
            tick,
            chain_depth,
            op: request.op,
            from_state,
            to_state,
            exited_substates,
            entered_substates,
            arbitration_policy: self.arbitration_policy,
            considered_requests,
            deduplicated_requests,
            superseded_sequences,
            source: request.source,
        };
        Ok((audit, entered_for_hooks))
    }

    pub fn reset(&mut self) {
        self.stack.clear();
        self.active_substates.clear();
        self.queue.reset();
        self.audit_history.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(STATE_SCHEDULE_STATE_HASH_DOMAIN);
        hasher.write_str(self.arbitration_policy.as_str());
        hasher.write_str(self.tie_break.as_str());
        hasher.write_u64(self.max_chain_depth as u64);

        hasher.write_u64(self.definitions.len() as u64);
        for def in self.definitions.values() {
            hasher.write_str(def.id.as_str());
            hasher.write_str(def.layer.as_str());
            match &def.parent {
                None => hasher.write_bool(false),
                Some(parent) => {
                    hasher.write_bool(true);
                    hasher.write_str(parent.as_str());
                }
            }
            hasher.write_bool(def.auto_enter_with_parent);
        }

        hasher.write_u64(self.phase_dags.len() as u64);
        for (phase, dag) in &self.phase_dags {
            phase.write_hash(&mut hasher);
            if let Ok(plan) = dag.compile_with_tie_break(self.tie_break) {
                hasher.write_bool(true);
                hasher.write_bytes(&plan.plan_hash());
            } else {
                hasher.write_bool(false);
                hasher.write_u64(dag.node_count() as u64);
                hasher.write_u64(dag.edge_count() as u64);
            }
        }

        hasher.write_u64(self.stack.len() as u64);
        for frame in &self.stack {
            frame.write_hash(&mut hasher);
        }

        hasher.write_u64(self.active_substates.len() as u64);
        for sub in &self.active_substates {
            hasher.write_str(sub.as_str());
        }

        self.queue.write_hash(&mut hasher);

        hasher.write_u64(self.audit_history.len() as u64);
        for audit in &self.audit_history {
            audit.write_hash(&mut hasher);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn validate_phase_states(&self, phase: &StateLifecyclePhase) -> Result<(), StateScheduleError> {
        match phase {
            StateLifecyclePhase::OnExit(id)
            | StateLifecyclePhase::OnEnter(id)
            | StateLifecyclePhase::OnUpdate(id) => {
                if !self.definitions.contains_key(id) {
                    return Err(StateScheduleError::UnregisteredState { state: id.clone() });
                }
            }
            StateLifecyclePhase::OnTransition { from, to } => {
                if !self.definitions.contains_key(from) {
                    return Err(StateScheduleError::UnregisteredState {
                        state: from.clone(),
                    });
                }
                if !self.definitions.contains_key(to) {
                    return Err(StateScheduleError::UnregisteredState { state: to.clone() });
                }
            }
        }
        Ok(())
    }

    fn validate_op_registration(&self, op: &StateTransitionOp) -> Result<(), StateScheduleError> {
        if let Some(target) = op.target_state()
            && !self.definitions.contains_key(target)
        {
            return Err(StateScheduleError::UnregisteredState {
                state: target.clone(),
            });
        }
        Ok(())
    }

    fn ensure_primary_state(&self, state: &StateId) -> Result<(), StateScheduleError> {
        let Some(def) = self.definitions.get(state) else {
            return Err(StateScheduleError::UnregisteredState {
                state: state.clone(),
            });
        };
        if let Some(parent) = &def.parent {
            return Err(StateScheduleError::ExpectedPrimaryState {
                state: state.clone(),
                parent: parent.clone(),
            });
        }
        Ok(())
    }

    fn ensure_substate_parent(&self, state: &StateId) -> Result<StateId, StateScheduleError> {
        let Some(def) = self.definitions.get(state) else {
            return Err(StateScheduleError::UnregisteredState {
                state: state.clone(),
            });
        };
        let Some(parent) = &def.parent else {
            return Err(StateScheduleError::ExpectedSubState {
                state: state.clone(),
            });
        };
        Ok(parent.clone())
    }

    fn is_redundant_op(&self, op: &StateTransitionOp) -> bool {
        match op {
            StateTransitionOp::Replace(target) => self.current_state() == Some(target),
            StateTransitionOp::Push(target) => self.current_state() == Some(target),
            StateTransitionOp::Pop => false,
            StateTransitionOp::EnterSubState(target) => self.active_substates.contains(target),
            StateTransitionOp::ExitSubState(target) => !self.active_substates.contains(target),
        }
    }

    fn resolve_op_target_state(&self, op: &StateTransitionOp) -> Option<StateId> {
        match op {
            StateTransitionOp::Replace(target)
            | StateTransitionOp::Push(target)
            | StateTransitionOp::EnterSubState(target) => Some(target.clone()),
            StateTransitionOp::Pop => {
                if self.stack.len() >= 2 {
                    self.stack
                        .get(self.stack.len().saturating_sub(2))
                        .map(|frame| frame.state.clone())
                } else {
                    None
                }
            }
            StateTransitionOp::ExitSubState(_) => None,
        }
    }

    fn state_depth(&self, state: &StateId) -> usize {
        let mut depth = 0_usize;
        let mut cursor = state;
        while let Some(def) = self.definitions.get(cursor) {
            let Some(parent) = &def.parent else {
                break;
            };
            depth = depth.saturating_add(1);
            cursor = parent;
        }
        depth
    }

    fn collect_auto_enter_substates(&self, root: &StateId) -> Vec<StateId> {
        let mut collected = BTreeSet::new();
        let mut frontier = vec![root.clone()];
        while let Some(parent) = frontier.pop() {
            if let Some(children) = self.children_by_parent.get(&parent) {
                for child in children {
                    if let Some(def) = self.definitions.get(child)
                        && def.auto_enter_with_parent
                        && collected.insert(child.clone())
                    {
                        frontier.push(child.clone());
                    }
                }
            }
        }
        self.ordered_substates_shallow_first(&collected)
    }

    fn collect_active_descendants_including(&self, root: &StateId) -> BTreeSet<StateId> {
        let mut collected = BTreeSet::new();
        if !self.active_substates.contains(root) {
            return collected;
        }
        collected.insert(root.clone());
        let mut frontier = vec![root.clone()];
        while let Some(parent) = frontier.pop() {
            if let Some(children) = self.children_by_parent.get(&parent) {
                for child in children {
                    if self.active_substates.contains(child) && collected.insert(child.clone()) {
                        frontier.push(child.clone());
                    }
                }
            }
        }
        collected
    }

    fn ordered_substates_shallow_first(&self, set: &BTreeSet<StateId>) -> Vec<StateId> {
        let mut items: Vec<(usize, StateId)> = set
            .iter()
            .map(|id| (self.state_depth(id), id.clone()))
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        items.into_iter().map(|(_, id)| id).collect()
    }

    fn ordered_substates_deepest_first(&self, set: &BTreeSet<StateId>) -> Vec<StateId> {
        let mut items: Vec<(usize, StateId)> = set
            .iter()
            .map(|id| (self.state_depth(id), id.clone()))
            .collect();
        items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        items.into_iter().map(|(_, id)| id).collect()
    }

    fn active_states_in_update_order(&self) -> Vec<StateId> {
        let mut out = Vec::new();
        if let Some(primary) = self.current_state() {
            out.push(primary.clone());
        }
        out.extend(self.ordered_substates_shallow_first(&self.active_substates));
        out
    }

    fn push_phase_batch(
        &self,
        phase: StateLifecyclePhase,
        batches: &mut Vec<StateScheduleBatch>,
    ) -> Result<(), StateScheduleError> {
        let Some(dag) = self.phase_dags.get(&phase) else {
            return Ok(());
        };
        if dag.is_empty() {
            return Ok(());
        }
        let plan = dag
            .compile_with_tie_break(self.tie_break)
            .map_err(|source| StateScheduleError::ScheduleDag {
                phase: phase.clone(),
                source,
            })?;
        batches.push(StateScheduleBatch { phase, plan });
        Ok(())
    }
}

fn select_winning_request(
    requests: &[StateTransitionRequest],
    policy: TransitionArbitrationPolicy,
) -> usize {
    match policy {
        TransitionArbitrationPolicy::FirstWins => 0,
        TransitionArbitrationPolicy::LastWins => requests.len().saturating_sub(1),
        TransitionArbitrationPolicy::PriorityThenOrder => {
            let mut best_idx = 0_usize;
            for (idx, candidate) in requests.iter().enumerate().skip(1) {
                let best = &requests[best_idx];
                if candidate.priority > best.priority
                    || (candidate.priority == best.priority && candidate.sequence < best.sequence)
                {
                    best_idx = idx;
                }
            }
            best_idx
        }
    }
}

impl PieParticipant for StateScheduleOrchestrator {
    fn participant_name(&self) -> &'static str {
        "state_schedule_orchestrator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StateSchedulePieSnapshot {
            arbitration_policy: self.arbitration_policy,
            tie_break: self.tie_break,
            max_chain_depth: self.max_chain_depth,
            definitions: self.definitions.clone(),
            children_by_parent: self.children_by_parent.clone(),
            phase_dags: self.phase_dags.clone(),
            stack: self.stack.clone(),
            active_substates: self.active_substates.clone(),
            queue: self.queue.clone(),
            audit_history: self.audit_history.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.arbitration_policy = saved.arbitration_policy;
            self.tie_break = saved.tie_break;
            self.max_chain_depth = saved.max_chain_depth;
            self.definitions = saved.definitions;
            self.children_by_parent = saved.children_by_parent;
            self.phase_dags = saved.phase_dags;
            self.stack = saved.stack;
            self.active_substates = saved.active_substates;
            self.queue = saved.queue;
            self.audit_history = saved.audit_history;
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        StateId, StateLayerId, StateLifecyclePhase, StateScheduleError, StateScheduleOrchestrator,
        StateTransitionOp, TransitionArbitrationPolicy,
    };
    use crate::pie::PieParticipant;
    use crate::schedule_dag::ScheduleTieBreak;

    fn sid(name: &str) -> StateId {
        StateId::new(name).expect("valid state id")
    }

    fn lid(name: &str) -> StateLayerId {
        StateLayerId::new(name).expect("valid layer id")
    }

    #[test]
    fn rejects_empty_ids_duplicates_and_invalid_parents() {
        assert_eq!(StateId::new("   "), Err(StateScheduleError::EmptyStateId));
        assert_eq!(StateLayerId::new(""), Err(StateScheduleError::EmptyLayerId));
        assert_eq!(
            StateScheduleOrchestrator::new(
                TransitionArbitrationPolicy::LastWins,
                ScheduleTieBreak::Lexicographical,
                0
            )
            .expect_err("zero depth"),
            StateScheduleError::InvalidMaxChainDepth
        );

        let mut orch = StateScheduleOrchestrator::with_defaults();
        orch.register_primary_state(sid("Menu"), lid("app"))
            .expect("register Menu");
        assert_eq!(
            orch.register_primary_state(sid("Menu"), lid("app"))
                .expect_err("duplicate"),
            StateScheduleError::DuplicateState { state: sid("Menu") }
        );
        assert_eq!(
            orch.register_substate(sid("Sub"), lid("sub"), sid("Missing"), true)
                .expect_err("missing parent"),
            StateScheduleError::UnregisteredParentState {
                state: sid("Sub"),
                parent: sid("Missing"),
            }
        );
        assert_eq!(
            orch.register_substate(sid("Self"), lid("sub"), sid("Self"), true)
                .expect_err("self parent"),
            StateScheduleError::SelfParentState { state: sid("Self") }
        );
        assert_eq!(
            orch.request_replace(sid("Ghost"), 0, "test")
                .expect_err("unregistered target"),
            StateScheduleError::UnregisteredState {
                state: sid("Ghost")
            }
        );
    }

    #[test]
    fn enforces_strict_lifecycle_phase_order_with_nested_substates() {
        let mut orch = StateScheduleOrchestrator::with_defaults();
        let app = lid("app");
        let sub = lid("sub");
        orch.register_primary_state(sid("Playing"), app.clone())
            .expect("Playing");
        orch.register_substate(sid("Combat"), sub.clone(), sid("Playing"), true)
            .expect("Combat");
        orch.register_substate(sid("BossPhase"), sub.clone(), sid("Combat"), true)
            .expect("BossPhase");
        orch.register_primary_state(sid("Victory"), app)
            .expect("Victory");
        orch.register_substate(sid("Rewards"), sub, sid("Victory"), true)
            .expect("Rewards");

        for (phase, sys) in [
            (
                StateLifecyclePhase::OnEnter(sid("Playing")),
                "enter_playing",
            ),
            (StateLifecyclePhase::OnEnter(sid("Combat")), "enter_combat"),
            (
                StateLifecyclePhase::OnEnter(sid("BossPhase")),
                "enter_boss_phase",
            ),
            (
                StateLifecyclePhase::OnExit(sid("BossPhase")),
                "exit_boss_phase",
            ),
            (StateLifecyclePhase::OnExit(sid("Combat")), "exit_combat"),
            (StateLifecyclePhase::OnExit(sid("Playing")), "exit_playing"),
            (
                StateLifecyclePhase::OnTransition {
                    from: sid("Playing"),
                    to: sid("Victory"),
                },
                "transition_playing_to_victory",
            ),
            (
                StateLifecyclePhase::OnEnter(sid("Victory")),
                "enter_victory",
            ),
            (
                StateLifecyclePhase::OnEnter(sid("Rewards")),
                "enter_rewards",
            ),
            (
                StateLifecyclePhase::OnUpdate(sid("Victory")),
                "update_victory",
            ),
            (
                StateLifecyclePhase::OnUpdate(sid("Rewards")),
                "update_rewards",
            ),
        ] {
            orch.bind_system(phase, sys).expect("bind");
        }

        orch.request_replace(sid("Playing"), 0, "boot")
            .expect("boot Playing");
        let boot_plan = orch.step_frame(1).expect("frame 1");
        assert_eq!(
            boot_plan.ordered_system_names(),
            vec!["enter_playing", "enter_combat", "enter_boss_phase"]
        );

        orch.request_replace(sid("Victory"), 0, "boss_defeated")
            .expect("replace Victory");
        let plan = orch.step_frame(2).expect("frame 2");
        assert_eq!(
            plan.ordered_system_names(),
            vec![
                "exit_boss_phase",
                "exit_combat",
                "exit_playing",
                "transition_playing_to_victory",
                "enter_victory",
                "enter_rewards",
                "update_victory",
                "update_rewards",
            ]
        );
        assert_eq!(plan.audits.len(), 1);
        assert_eq!(
            plan.audits[0].exited_substates,
            vec![sid("BossPhase"), sid("Combat")]
        );
        assert_eq!(plan.audits[0].entered_substates, vec![sid("Rewards")]);
    }

    #[test]
    fn stack_push_and_pop_restores_previous_state_and_substates() {
        let mut orch = StateScheduleOrchestrator::with_defaults();
        let app = lid("app");
        let sub = lid("sub");
        orch.register_primary_state(sid("Playing"), app.clone())
            .expect("Playing");
        orch.register_substate(sid("Explore"), sub.clone(), sid("Playing"), true)
            .expect("Explore");
        orch.register_substate(sid("Stealth"), sub, sid("Playing"), false)
            .expect("Stealth");
        orch.register_primary_state(sid("PauseMenu"), app)
            .expect("PauseMenu");

        orch.request_replace(sid("Playing"), 0, "boot")
            .expect("boot");
        let _ = orch.step_frame(1).expect("frame 1");
        orch.request_enter_substate(sid("Stealth"), 0, "crouch")
            .expect("enter stealth");
        let _ = orch.step_frame(2).expect("frame 2");
        assert_eq!(
            orch.active_substates(),
            vec![sid("Explore"), sid("Stealth")]
        );

        orch.request_push(sid("PauseMenu"), 0, "esc")
            .expect("push pause");
        let _ = orch.step_frame(3).expect("frame 3");
        assert_eq!(orch.active_stack(), vec![sid("Playing"), sid("PauseMenu")]);
        assert!(orch.active_substates().is_empty());

        orch.request_pop(0, "resume").expect("pop pause");
        let pop_plan = orch.step_frame(4).expect("frame 4");
        assert_eq!(orch.active_stack(), vec![sid("Playing")]);
        assert_eq!(
            orch.active_substates(),
            vec![sid("Explore"), sid("Stealth")]
        );
        assert_eq!(pop_plan.audits[0].from_state, Some(sid("PauseMenu")));
        assert_eq!(pop_plan.audits[0].to_state, Some(sid("Playing")));
        assert_eq!(
            pop_plan.audits[0].entered_substates,
            vec![sid("Explore"), sid("Stealth")]
        );
    }

    #[test]
    fn arbitration_policies_and_same_state_deduplication_behave_deterministically() {
        for (policy, expected) in [
            (TransitionArbitrationPolicy::FirstWins, "A"),
            (TransitionArbitrationPolicy::LastWins, "C"),
            (TransitionArbitrationPolicy::PriorityThenOrder, "B"),
        ] {
            let mut orch =
                StateScheduleOrchestrator::new(policy, ScheduleTieBreak::Lexicographical, 4)
                    .expect("orch");
            let app = lid("app");
            for name in ["Idle", "A", "B", "C"] {
                orch.register_primary_state(sid(name), app.clone())
                    .expect("state");
            }
            orch.request_replace(sid("Idle"), 0, "init").expect("init");
            let _ = orch.step_frame(1).expect("init frame");

            orch.request_replace(sid("Idle"), 99, "redundant")
                .expect("redundant");
            orch.request_replace(sid("A"), 5, "req_a").expect("req_a");
            orch.request_replace(sid("B"), 10, "req_b").expect("req_b");
            orch.request_replace(sid("C"), 1, "req_c").expect("req_c");

            let plan = orch.step_frame(2).expect("arb frame");
            assert_eq!(orch.current_state(), Some(&sid(expected)));
            assert_eq!(plan.deduplicated_requests, 1);
            assert_eq!(plan.audits.len(), 1);
            assert_eq!(plan.audits[0].considered_requests, 4);
            assert_eq!(plan.audits[0].deduplicated_requests, 1);
            assert_eq!(plan.audits[0].superseded_sequences.len(), 2);
        }
    }

    #[test]
    fn detects_chained_transition_cycle_and_depth_limit_without_mutating_state() {
        let mut orch = StateScheduleOrchestrator::new(
            TransitionArbitrationPolicy::LastWins,
            ScheduleTieBreak::Lexicographical,
            3,
        )
        .expect("orch");
        let app = lid("app");
        for name in ["S0", "S1", "S2", "S3", "S4"] {
            orch.register_primary_state(sid(name), app.clone())
                .expect("state");
        }
        orch.request_replace(sid("S0"), 0, "init").expect("init");
        let _ = orch.step_frame(1).expect("frame 1");
        orch.request_replace(sid("S1"), 0, "trigger")
            .expect("trigger");
        let before_cycle = orch.state_hash();
        let cycle_err = orch
            .step_frame_with_on_enter_hook(2, |entered, queue| {
                if entered.as_str() == "S1" {
                    queue.enqueue(StateTransitionOp::Replace(sid("S2")), 0, "hook");
                } else if entered.as_str() == "S2" {
                    queue.enqueue(StateTransitionOp::Replace(sid("S1")), 0, "hook");
                }
            })
            .expect_err("cycle error");
        assert!(matches!(
            cycle_err,
            StateScheduleError::TransitionCycleDetected { .. }
        ));
        assert_eq!(orch.state_hash(), before_cycle);
        orch.queue_mut().clear();

        orch.request_replace(sid("S1"), 0, "chain").expect("chain");
        let depth_err = orch
            .step_frame_with_on_enter_hook(3, |entered, queue| match entered.as_str() {
                "S1" => {
                    queue.enqueue(StateTransitionOp::Replace(sid("S2")), 0, "hook");
                }
                "S2" => {
                    queue.enqueue(StateTransitionOp::Replace(sid("S3")), 0, "hook");
                }
                "S3" => {
                    queue.enqueue(StateTransitionOp::Replace(sid("S4")), 0, "hook");
                }
                _ => {}
            })
            .expect_err("depth error");
        assert!(matches!(
            depth_err,
            StateScheduleError::MaxChainDepthExceeded { max_depth: 3, .. }
        ));
    }

    #[test]
    fn pie_participant_roundtrip_leaves_zero_residue() {
        let mut orch = StateScheduleOrchestrator::with_defaults();
        let app = lid("app");
        orch.register_primary_state(sid("Editor"), app.clone())
            .expect("Editor");
        orch.register_primary_state(sid("InGame"), app)
            .expect("InGame");
        orch.request_replace(sid("Editor"), 0, "boot")
            .expect("boot");
        let _ = orch.step_frame(1).expect("frame 1");

        let before = orch.state_hash();
        orch.capture_pie_snapshot();

        orch.request_push(sid("InGame"), 0, "play").expect("play");
        let _ = orch.step_frame(2).expect("frame 2");
        assert_ne!(orch.state_hash(), before);

        orch.reset_pie_state();
        orch.restore_pie_snapshot();
        assert_eq!(orch.participant_name(), "state_schedule_orchestrator");
        assert_eq!(orch.state_hash(), before);
        assert_eq!(orch.current_state(), Some(&sid("Editor")));
    }
}
