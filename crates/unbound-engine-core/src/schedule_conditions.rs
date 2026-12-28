use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::schedule_dag::{
    ScheduleDag, ScheduleDagError, SchedulePlan, ScheduleTieBreak, ScheduleWave,
};
use crate::time::TimeContext;

pub type FixedTick = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DependencySkipPolicy {
    SkipSelfOnly,
    CascadeSkipDependents,
}

impl DependencySkipPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkipSelfOnly => "SkipSelfOnly",
            Self::CascadeSkipDependents => "CascadeSkipDependents",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleConditionError {
    EmptySystemName,
    UnregisteredSystem { system: String },
    Dag(ScheduleDagError),
}

impl fmt::Display for ScheduleConditionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySystemName => write!(f, "schedule condition system name must not be empty"),
            Self::UnregisteredSystem { system } => {
                write!(
                    f,
                    "schedule condition references unregistered system '{system}'"
                )
            }
            Self::Dag(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ScheduleConditionError {}

impl From<ScheduleDagError> for ScheduleConditionError {
    fn from(value: ScheduleDagError) -> Self {
        Self::Dag(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionContext {
    fixed_tick: FixedTick,
    active_states: BTreeSet<String>,
    state_machines: BTreeMap<String, String>,
    resources: BTreeMap<String, u64>,
    pending_events: BTreeMap<String, usize>,
}

impl ConditionContext {
    #[must_use]
    pub fn new(fixed_tick: FixedTick) -> Self {
        Self {
            fixed_tick,
            active_states: BTreeSet::new(),
            state_machines: BTreeMap::new(),
            resources: BTreeMap::new(),
            pending_events: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn from_time_context(time: &TimeContext) -> Self {
        Self::new(time.tick)
    }

    #[must_use]
    pub const fn fixed_tick(&self) -> FixedTick {
        self.fixed_tick
    }

    pub fn set_fixed_tick(&mut self, tick: FixedTick) -> &mut Self {
        self.fixed_tick = tick;
        self
    }

    #[must_use]
    pub const fn with_fixed_tick(mut self, tick: FixedTick) -> Self {
        self.fixed_tick = tick;
        self
    }

    pub fn insert_state(&mut self, state: impl Into<String>) -> &mut Self {
        self.active_states.insert(state.into());
        self
    }

    pub fn remove_state(&mut self, state: &str) -> bool {
        self.active_states.remove(state)
    }

    #[must_use]
    pub fn with_state(mut self, state: impl Into<String>) -> Self {
        self.active_states.insert(state.into());
        self
    }

    pub fn set_machine_state(
        &mut self,
        machine: impl Into<String>,
        state: impl Into<String>,
    ) -> &mut Self {
        self.state_machines.insert(machine.into(), state.into());
        self
    }

    #[must_use]
    pub fn with_machine_state(
        mut self,
        machine: impl Into<String>,
        state: impl Into<String>,
    ) -> Self {
        self.state_machines.insert(machine.into(), state.into());
        self
    }

    #[must_use]
    pub fn machine_state(&self, machine: &str) -> Option<&str> {
        self.state_machines.get(machine).map(String::as_str)
    }

    #[must_use]
    pub fn is_in_state(&self, state: &str) -> bool {
        self.active_states.contains(state)
            || self.state_machines.values().any(|active| active == state)
    }

    #[must_use]
    pub fn active_state_labels(&self) -> Vec<String> {
        let mut labels: BTreeSet<&str> = self.active_states.iter().map(String::as_str).collect();
        for state in self.state_machines.values() {
            labels.insert(state.as_str());
        }
        labels.into_iter().map(str::to_string).collect()
    }

    pub fn set_resource_version(&mut self, resource: impl Into<String>, version: u64) -> &mut Self {
        self.resources.insert(resource.into(), version);
        self
    }

    #[must_use]
    pub fn with_resource_version(mut self, resource: impl Into<String>, version: u64) -> Self {
        self.resources.insert(resource.into(), version);
        self
    }

    pub fn remove_resource(&mut self, resource: &str) -> Option<u64> {
        self.resources.remove(resource)
    }

    #[must_use]
    pub fn resource_version(&self, resource: &str) -> Option<u64> {
        self.resources.get(resource).copied()
    }

    #[must_use]
    pub fn has_resource(&self, resource: &str) -> bool {
        self.resources.contains_key(resource)
    }

    pub fn set_event_pending(&mut self, channel: impl Into<String>, count: usize) -> &mut Self {
        if count == 0 {
            self.pending_events.remove(&channel.into());
        } else {
            self.pending_events.insert(channel.into(), count);
        }
        self
    }

    #[must_use]
    pub fn with_event_pending(mut self, channel: impl Into<String>, count: usize) -> Self {
        let _ = self.set_event_pending(channel, count);
        self
    }

    #[must_use]
    pub fn pending_event_count(&self, channel: &str) -> usize {
        self.pending_events.get(channel).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn has_pending_events(&self, channel: &str) -> bool {
        self.pending_event_count(channel) > 0
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("ConditionContext.v1");
        hasher.write_u64(self.fixed_tick);
        hasher.write_u64(self.active_states.len() as u64);
        for state in &self.active_states {
            hasher.write_str(state);
        }
        hasher.write_u64(self.state_machines.len() as u64);
        for (machine, state) in &self.state_machines {
            hasher.write_str(machine);
            hasher.write_str(state);
        }
        hasher.write_u64(self.resources.len() as u64);
        for (resource, &version) in &self.resources {
            hasher.write_str(resource);
            hasher.write_u64(version);
        }
        hasher.write_u64(self.pending_events.len() as u64);
        for (channel, &count) in &self.pending_events {
            hasher.write_str(channel);
            hasher.write_u64(count as u64);
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    NeverCondition,
    InvalidTickInterval,
    TickIntervalMismatch {
        fixed_tick: FixedTick,
        every_n_ticks: u64,
        phase_offset: u64,
    },
    StateMismatch {
        expected: String,
        active_states: Vec<String>,
    },
    ResourceMissing {
        resource: String,
    },
    ResourceUnchanged {
        resource: String,
        current_version: u64,
        since_version: u64,
    },
    NoPendingEvents {
        event_channel: String,
    },
    NegatedConditionPassed {
        inner_summary: String,
    },
    AllBranchFailed {
        branch_index: usize,
        reason: Box<SkipReason>,
    },
    EmptyAnyCondition,
    AllAnyBranchesFailed {
        reasons: Vec<SkipReason>,
    },
    CascadedFromUpstream {
        upstream_system: String,
        root_upstream: String,
    },
}

impl SkipReason {
    fn write_hash(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::NeverCondition => {
                hasher.write_u32(1);
            }
            Self::InvalidTickInterval => {
                hasher.write_u32(2);
            }
            Self::TickIntervalMismatch {
                fixed_tick,
                every_n_ticks,
                phase_offset,
            } => {
                hasher.write_u32(3);
                hasher.write_u64(*fixed_tick);
                hasher.write_u64(*every_n_ticks);
                hasher.write_u64(*phase_offset);
            }
            Self::StateMismatch {
                expected,
                active_states,
            } => {
                hasher.write_u32(4);
                hasher.write_str(expected);
                hasher.write_u64(active_states.len() as u64);
                for state in active_states {
                    hasher.write_str(state);
                }
            }
            Self::ResourceMissing { resource } => {
                hasher.write_u32(5);
                hasher.write_str(resource);
            }
            Self::ResourceUnchanged {
                resource,
                current_version,
                since_version,
            } => {
                hasher.write_u32(6);
                hasher.write_str(resource);
                hasher.write_u64(*current_version);
                hasher.write_u64(*since_version);
            }
            Self::NoPendingEvents { event_channel } => {
                hasher.write_u32(7);
                hasher.write_str(event_channel);
            }
            Self::NegatedConditionPassed { inner_summary } => {
                hasher.write_u32(8);
                hasher.write_str(inner_summary);
            }
            Self::AllBranchFailed {
                branch_index,
                reason,
            } => {
                hasher.write_u32(9);
                hasher.write_u64(*branch_index as u64);
                reason.write_hash(hasher);
            }
            Self::EmptyAnyCondition => {
                hasher.write_u32(10);
            }
            Self::AllAnyBranchesFailed { reasons } => {
                hasher.write_u32(11);
                hasher.write_u64(reasons.len() as u64);
                for reason in reasons {
                    reason.write_hash(hasher);
                }
            }
            Self::CascadedFromUpstream {
                upstream_system,
                root_upstream,
            } => {
                hasher.write_u32(12);
                hasher.write_str(upstream_system);
                hasher.write_str(root_upstream);
            }
        }
    }
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeverCondition => write!(f, "condition is Never"),
            Self::InvalidTickInterval => write!(f, "tick interval every_n_ticks must be >= 1"),
            Self::TickIntervalMismatch {
                fixed_tick,
                every_n_ticks,
                phase_offset,
            } => write!(
                f,
                "tick {fixed_tick} does not match interval every {every_n_ticks} ticks (offset {phase_offset})"
            ),
            Self::StateMismatch {
                expected,
                active_states,
            } => write!(
                f,
                "expected state '{expected}', active states: [{}]",
                active_states.join(", ")
            ),
            Self::ResourceMissing { resource } => {
                write!(f, "required resource '{resource}' is missing")
            }
            Self::ResourceUnchanged {
                resource,
                current_version,
                since_version,
            } => write!(
                f,
                "resource '{resource}' version {current_version} has not advanced past {since_version}"
            ),
            Self::NoPendingEvents { event_channel } => {
                write!(f, "no pending events on channel '{event_channel}'")
            }
            Self::NegatedConditionPassed { inner_summary } => {
                write!(f, "negated condition passed: {inner_summary}")
            }
            Self::AllBranchFailed {
                branch_index,
                reason,
            } => write!(f, "All branch #{branch_index} failed: {reason}"),
            Self::EmptyAnyCondition => write!(f, "Any condition has no branches"),
            Self::AllAnyBranchesFailed { reasons } => {
                let parts: Vec<String> = reasons.iter().map(ToString::to_string).collect();
                write!(f, "all Any branches failed: [{}]", parts.join("; "))
            }
            Self::CascadedFromUpstream {
                upstream_system,
                root_upstream,
            } => write!(
                f,
                "cascade-skipped from upstream '{upstream_system}' (root cause: '{root_upstream}')"
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionEvaluation {
    pub passed: bool,
    pub evaluated_nodes: usize,
    pub short_circuited: bool,
    pub skip_reason: Option<SkipReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionExpr {
    Always,
    Never,
    All(Vec<ConditionExpr>),
    Any(Vec<ConditionExpr>),
    Not(Box<ConditionExpr>),
    OnTickInterval {
        every_n_ticks: u64,
        phase_offset: u64,
    },
    InState(String),
    ResourcePresent(String),
    ResourceChanged {
        resource: String,
        since_version: u64,
    },
    EventPending(String),
}

impl ConditionExpr {
    #[must_use]
    pub const fn every_n_ticks(every_n_ticks: u64) -> Self {
        Self::OnTickInterval {
            every_n_ticks,
            phase_offset: 0,
        }
    }

    #[must_use]
    pub const fn every_n_ticks_with_offset(every_n_ticks: u64, phase_offset: u64) -> Self {
        Self::OnTickInterval {
            every_n_ticks,
            phase_offset,
        }
    }

    #[must_use]
    pub fn in_state(state: impl Into<String>) -> Self {
        Self::InState(state.into())
    }

    #[must_use]
    pub fn resource_present(resource: impl Into<String>) -> Self {
        Self::ResourcePresent(resource.into())
    }

    #[must_use]
    pub fn resource_changed(resource: impl Into<String>, since_version: u64) -> Self {
        Self::ResourceChanged {
            resource: resource.into(),
            since_version,
        }
    }

    #[must_use]
    pub fn event_pending(channel: impl Into<String>) -> Self {
        Self::EventPending(channel.into())
    }

    #[must_use]
    pub fn all(exprs: impl IntoIterator<Item = Self>) -> Self {
        Self::All(exprs.into_iter().collect())
    }

    #[must_use]
    pub fn any(exprs: impl IntoIterator<Item = Self>) -> Self {
        Self::Any(exprs.into_iter().collect())
    }

    #[must_use]
    pub fn negated(expr: Self) -> Self {
        Self::Not(Box::new(expr))
    }

    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match self {
            Self::All(mut items) => {
                items.push(other);
                Self::All(items)
            }
            lhs => Self::All(vec![lhs, other]),
        }
    }

    #[must_use]
    pub fn or(self, other: Self) -> Self {
        match self {
            Self::Any(mut items) => {
                items.push(other);
                Self::Any(items)
            }
            lhs => Self::Any(vec![lhs, other]),
        }
    }

    #[must_use]
    pub fn summary(&self) -> String {
        match self {
            Self::Always => "Always".to_string(),
            Self::Never => "Never".to_string(),
            Self::All(items) => {
                let joined: Vec<String> = items.iter().map(Self::summary).collect();
                format!("All({})", joined.join(", "))
            }
            Self::Any(items) => {
                let joined: Vec<String> = items.iter().map(Self::summary).collect();
                format!("Any({})", joined.join(", "))
            }
            Self::Not(inner) => format!("Not({})", inner.summary()),
            Self::OnTickInterval {
                every_n_ticks,
                phase_offset,
            } => format!("OnTickInterval({every_n_ticks}, offset={phase_offset})"),
            Self::InState(state) => format!("InState({state})"),
            Self::ResourcePresent(resource) => format!("ResourcePresent({resource})"),
            Self::ResourceChanged {
                resource,
                since_version,
            } => format!("ResourceChanged({resource} > {since_version})"),
            Self::EventPending(channel) => format!("EventPending({channel})"),
        }
    }

    #[must_use]
    pub fn evaluate(&self, ctx: &ConditionContext) -> ConditionEvaluation {
        match self {
            Self::Always => ConditionEvaluation {
                passed: true,
                evaluated_nodes: 1,
                short_circuited: false,
                skip_reason: None,
            },
            Self::Never => ConditionEvaluation {
                passed: false,
                evaluated_nodes: 1,
                short_circuited: false,
                skip_reason: Some(SkipReason::NeverCondition),
            },
            Self::OnTickInterval {
                every_n_ticks,
                phase_offset,
            } => {
                if *every_n_ticks == 0 {
                    return ConditionEvaluation {
                        passed: false,
                        evaluated_nodes: 1,
                        short_circuited: false,
                        skip_reason: Some(SkipReason::InvalidTickInterval),
                    };
                }
                let tick = ctx.fixed_tick();
                let matches =
                    tick >= *phase_offset && (tick - *phase_offset).is_multiple_of(*every_n_ticks);
                ConditionEvaluation {
                    passed: matches,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: (!matches).then_some(SkipReason::TickIntervalMismatch {
                        fixed_tick: tick,
                        every_n_ticks: *every_n_ticks,
                        phase_offset: *phase_offset,
                    }),
                }
            }
            Self::InState(expected) => {
                let matches = ctx.is_in_state(expected);
                ConditionEvaluation {
                    passed: matches,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: (!matches).then(|| SkipReason::StateMismatch {
                        expected: expected.clone(),
                        active_states: ctx.active_state_labels(),
                    }),
                }
            }
            Self::ResourcePresent(resource) => {
                let matches = ctx.has_resource(resource);
                ConditionEvaluation {
                    passed: matches,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: (!matches).then(|| SkipReason::ResourceMissing {
                        resource: resource.clone(),
                    }),
                }
            }
            Self::ResourceChanged {
                resource,
                since_version,
            } => match ctx.resource_version(resource) {
                None => ConditionEvaluation {
                    passed: false,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: Some(SkipReason::ResourceMissing {
                        resource: resource.clone(),
                    }),
                },
                Some(current_version) if current_version > *since_version => ConditionEvaluation {
                    passed: true,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: None,
                },
                Some(current_version) => ConditionEvaluation {
                    passed: false,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: Some(SkipReason::ResourceUnchanged {
                        resource: resource.clone(),
                        current_version,
                        since_version: *since_version,
                    }),
                },
            },
            Self::EventPending(channel) => {
                let matches = ctx.has_pending_events(channel);
                ConditionEvaluation {
                    passed: matches,
                    evaluated_nodes: 1,
                    short_circuited: false,
                    skip_reason: (!matches).then(|| SkipReason::NoPendingEvents {
                        event_channel: channel.clone(),
                    }),
                }
            }
            Self::Not(inner) => {
                let child = inner.evaluate(ctx);
                let passed = !child.passed;
                ConditionEvaluation {
                    passed,
                    evaluated_nodes: child.evaluated_nodes.saturating_add(1),
                    short_circuited: child.short_circuited,
                    skip_reason: (!passed).then(|| SkipReason::NegatedConditionPassed {
                        inner_summary: inner.summary(),
                    }),
                }
            }
            Self::All(branches) => {
                let mut evaluated_nodes = 1_usize;
                let mut any_short_circuit = false;
                for (branch_index, branch) in branches.iter().enumerate() {
                    let child = branch.evaluate(ctx);
                    evaluated_nodes = evaluated_nodes.saturating_add(child.evaluated_nodes);
                    any_short_circuit |= child.short_circuited;
                    if !child.passed {
                        let remaining = branch_index.saturating_add(1) < branches.len();
                        let reason = child.skip_reason.unwrap_or(SkipReason::NeverCondition);
                        return ConditionEvaluation {
                            passed: false,
                            evaluated_nodes,
                            short_circuited: any_short_circuit || remaining,
                            skip_reason: Some(SkipReason::AllBranchFailed {
                                branch_index,
                                reason: Box::new(reason),
                            }),
                        };
                    }
                }
                ConditionEvaluation {
                    passed: true,
                    evaluated_nodes,
                    short_circuited: any_short_circuit,
                    skip_reason: None,
                }
            }
            Self::Any(branches) => {
                if branches.is_empty() {
                    return ConditionEvaluation {
                        passed: false,
                        evaluated_nodes: 1,
                        short_circuited: false,
                        skip_reason: Some(SkipReason::EmptyAnyCondition),
                    };
                }
                let mut evaluated_nodes = 1_usize;
                let mut any_short_circuit = false;
                let mut reasons = Vec::with_capacity(branches.len());
                for (branch_index, branch) in branches.iter().enumerate() {
                    let child = branch.evaluate(ctx);
                    evaluated_nodes = evaluated_nodes.saturating_add(child.evaluated_nodes);
                    any_short_circuit |= child.short_circuited;
                    if child.passed {
                        let remaining = branch_index.saturating_add(1) < branches.len();
                        return ConditionEvaluation {
                            passed: true,
                            evaluated_nodes,
                            short_circuited: any_short_circuit || remaining,
                            skip_reason: None,
                        };
                    }
                    reasons.push(child.skip_reason.unwrap_or(SkipReason::NeverCondition));
                }
                ConditionEvaluation {
                    passed: false,
                    evaluated_nodes,
                    short_circuited: any_short_circuit,
                    skip_reason: Some(SkipReason::AllAnyBranchesFailed { reasons }),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCondition {
    pub name: Option<String>,
    pub expr: ConditionExpr,
    pub dependency_policy: Option<DependencySkipPolicy>,
}

impl RunCondition {
    #[must_use]
    pub const fn new(expr: ConditionExpr) -> Self {
        Self {
            name: None,
            expr,
            dependency_policy: None,
        }
    }

    #[must_use]
    pub const fn always() -> Self {
        Self::new(ConditionExpr::Always)
    }

    #[must_use]
    pub const fn never() -> Self {
        Self::new(ConditionExpr::Never)
    }

    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    #[must_use]
    pub const fn with_dependency_policy(mut self, policy: DependencySkipPolicy) -> Self {
        self.dependency_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn and(mut self, other: ConditionExpr) -> Self {
        self.expr = self.expr.and(other);
        self
    }

    #[must_use]
    pub fn or(mut self, other: ConditionExpr) -> Self {
        self.expr = self.expr.or(other);
        self
    }

    #[must_use]
    pub fn evaluate(&self, ctx: &ConditionContext) -> ConditionEvaluation {
        self.expr.evaluate(ctx)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedSystemDiagnostic {
    pub system: String,
    pub wave_depth: usize,
    pub reason: SkipReason,
    pub cascaded: bool,
    pub evaluated_nodes: usize,
    pub short_circuited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedScheduleWave {
    pub depth: usize,
    pub active_systems: Vec<String>,
    pub skipped_systems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatedSchedulePlan {
    pub fixed_tick: FixedTick,
    pub tie_break: ScheduleTieBreak,
    pub default_policy: DependencySkipPolicy,
    pub base_plan_hash: [u8; 32],
    pub context_hash: [u8; 32],
    pub active_systems: Vec<String>,
    pub waves: Vec<GatedScheduleWave>,
    pub skipped_diagnostics: Vec<SkippedSystemDiagnostic>,
}

impl GatedSchedulePlan {
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_systems.len()
    }

    #[must_use]
    pub fn skipped_count(&self) -> usize {
        self.skipped_diagnostics.len()
    }

    #[must_use]
    pub fn is_active(&self, system: &str) -> bool {
        self.active_systems.iter().any(|name| name == system)
    }

    #[must_use]
    pub fn skip_diagnostic(&self, system: &str) -> Option<&SkippedSystemDiagnostic> {
        self.skipped_diagnostics
            .iter()
            .find(|diag| diag.system == system)
    }

    #[must_use]
    pub fn active_waves(&self) -> Vec<ScheduleWave> {
        self.waves
            .iter()
            .filter(|wave| !wave.active_systems.is_empty())
            .map(|wave| ScheduleWave {
                depth: wave.depth,
                systems: wave.active_systems.clone(),
            })
            .collect()
    }

    #[must_use]
    pub fn plan_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str("GatedSchedulePlan.v1");
        hasher.write_u64(self.fixed_tick);
        hasher.write_str(self.tie_break.as_str());
        hasher.write_str(self.default_policy.as_str());
        hasher.write_bytes(&self.base_plan_hash);
        hasher.write_bytes(&self.context_hash);
        hasher.write_u64(self.active_systems.len() as u64);
        for name in &self.active_systems {
            hasher.write_str(name);
        }
        hasher.write_u64(self.waves.len() as u64);
        for wave in &self.waves {
            hasher.write_u64(wave.depth as u64);
            hasher.write_u64(wave.active_systems.len() as u64);
            for name in &wave.active_systems {
                hasher.write_str(name);
            }
            hasher.write_u64(wave.skipped_systems.len() as u64);
            for name in &wave.skipped_systems {
                hasher.write_str(name);
            }
        }
        hasher.write_u64(self.skipped_diagnostics.len() as u64);
        for diag in &self.skipped_diagnostics {
            hasher.write_str(&diag.system);
            hasher.write_u64(diag.wave_depth as u64);
            hasher.write_bool(diag.cascaded);
            hasher.write_u64(diag.evaluated_nodes as u64);
            hasher.write_bool(diag.short_circuited);
            diag.reason.write_hash(&mut hasher);
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn plan_hash_hex(&self) -> String {
        hash_to_hex(&self.plan_hash())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConditionalScheduleFilter {
    default_policy: DependencySkipPolicy,
    conditions: BTreeMap<String, RunCondition>,
    policy_overrides: BTreeMap<String, DependencySkipPolicy>,
}

impl ConditionalScheduleFilter {
    #[must_use]
    pub fn new(default_policy: DependencySkipPolicy) -> Self {
        Self {
            default_policy,
            conditions: BTreeMap::new(),
            policy_overrides: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn default_policy(&self) -> DependencySkipPolicy {
        self.default_policy
    }

    pub fn set_condition(
        &mut self,
        system: impl Into<String>,
        condition: RunCondition,
    ) -> Result<&mut Self, ScheduleConditionError> {
        let system = system.into();
        if system.is_empty() {
            return Err(ScheduleConditionError::EmptySystemName);
        }
        self.conditions.insert(system, condition);
        Ok(self)
    }

    pub fn set_expr(
        &mut self,
        system: impl Into<String>,
        expr: ConditionExpr,
    ) -> Result<&mut Self, ScheduleConditionError> {
        self.set_condition(system, RunCondition::new(expr))
    }

    pub fn set_dependency_policy(
        &mut self,
        system: impl Into<String>,
        policy: DependencySkipPolicy,
    ) -> Result<&mut Self, ScheduleConditionError> {
        let system = system.into();
        if system.is_empty() {
            return Err(ScheduleConditionError::EmptySystemName);
        }
        self.policy_overrides.insert(system, policy);
        Ok(self)
    }

    pub fn remove_condition(&mut self, system: &str) -> Option<RunCondition> {
        self.conditions.remove(system)
    }

    #[must_use]
    pub fn condition_for(&self, system: &str) -> Option<&RunCondition> {
        self.conditions.get(system)
    }

    #[must_use]
    pub fn effective_policy(&self, system: &str) -> DependencySkipPolicy {
        if let Some(&override_policy) = self.policy_overrides.get(system) {
            return override_policy;
        }
        if let Some(condition) = self.conditions.get(system)
            && let Some(policy) = condition.dependency_policy
        {
            return policy;
        }
        self.default_policy
    }

    pub fn plan_from_dag(
        &self,
        dag: &ScheduleDag,
        tie_break: ScheduleTieBreak,
        ctx: &ConditionContext,
    ) -> Result<GatedSchedulePlan, ScheduleConditionError> {
        let base_plan = dag.compile_with_tie_break(tie_break)?;
        let edges = extract_edges_from_dag(dag, &base_plan);
        Ok(self.plan_from_schedule(&base_plan, &edges, ctx))
    }

    pub fn plan_from_dag_strict(
        &self,
        dag: &ScheduleDag,
        tie_break: ScheduleTieBreak,
        ctx: &ConditionContext,
    ) -> Result<GatedSchedulePlan, ScheduleConditionError> {
        for system in self.conditions.keys() {
            if !dag.contains_system(system) {
                return Err(ScheduleConditionError::UnregisteredSystem {
                    system: system.clone(),
                });
            }
        }
        for system in self.policy_overrides.keys() {
            if !dag.contains_system(system) {
                return Err(ScheduleConditionError::UnregisteredSystem {
                    system: system.clone(),
                });
            }
        }
        self.plan_from_dag(dag, tie_break, ctx)
    }

    pub fn plan_from_schedule_strict(
        &self,
        plan: &SchedulePlan,
        edges: &[(String, String)],
        ctx: &ConditionContext,
    ) -> Result<GatedSchedulePlan, ScheduleConditionError> {
        let known: BTreeSet<&str> = plan.ordered_systems.iter().map(String::as_str).collect();
        for system in self.conditions.keys() {
            if !known.contains(system.as_str()) {
                return Err(ScheduleConditionError::UnregisteredSystem {
                    system: system.clone(),
                });
            }
        }
        for system in self.policy_overrides.keys() {
            if !known.contains(system.as_str()) {
                return Err(ScheduleConditionError::UnregisteredSystem {
                    system: system.clone(),
                });
            }
        }
        Ok(self.plan_from_schedule(plan, edges, ctx))
    }

    #[must_use]
    pub fn plan_from_schedule(
        &self,
        plan: &SchedulePlan,
        edges: &[(String, String)],
        ctx: &ConditionContext,
    ) -> GatedSchedulePlan {
        let mut outgoing: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for system in &plan.ordered_systems {
            outgoing.insert(system.as_str(), BTreeSet::new());
        }
        for (before, after) in edges {
            if outgoing.contains_key(before.as_str())
                && outgoing.contains_key(after.as_str())
                && let Some(children) = outgoing.get_mut(before.as_str())
            {
                children.insert(after.as_str());
            }
        }

        let mut cascaded_by: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
        let mut active_set: BTreeSet<&str> = BTreeSet::new();
        let mut active_systems = Vec::with_capacity(plan.ordered_systems.len());
        let mut skipped_diagnostics = Vec::new();

        for system in &plan.ordered_systems {
            let sys = system.as_str();
            let wave_depth = plan.wave_for_system(sys).unwrap_or(0);

            if let Some(&(upstream, root_upstream)) = cascaded_by.get(sys) {
                skipped_diagnostics.push(SkippedSystemDiagnostic {
                    system: system.clone(),
                    wave_depth,
                    reason: SkipReason::CascadedFromUpstream {
                        upstream_system: upstream.to_string(),
                        root_upstream: root_upstream.to_string(),
                    },
                    cascaded: true,
                    evaluated_nodes: 0,
                    short_circuited: true,
                });
                if self.effective_policy(sys) == DependencySkipPolicy::CascadeSkipDependents
                    && let Some(dependents) = outgoing.get(sys)
                {
                    for &dep in dependents {
                        cascaded_by.entry(dep).or_insert((sys, root_upstream));
                    }
                }
                continue;
            }

            let evaluation = match self.conditions.get(sys) {
                Some(condition) => condition.evaluate(ctx),
                None => ConditionEvaluation {
                    passed: true,
                    evaluated_nodes: 0,
                    short_circuited: false,
                    skip_reason: None,
                },
            };

            if evaluation.passed {
                active_set.insert(sys);
                active_systems.push(system.clone());
            } else {
                let reason = evaluation.skip_reason.unwrap_or(SkipReason::NeverCondition);
                skipped_diagnostics.push(SkippedSystemDiagnostic {
                    system: system.clone(),
                    wave_depth,
                    reason,
                    cascaded: false,
                    evaluated_nodes: evaluation.evaluated_nodes,
                    short_circuited: evaluation.short_circuited,
                });
                if self.effective_policy(sys) == DependencySkipPolicy::CascadeSkipDependents
                    && let Some(dependents) = outgoing.get(sys)
                {
                    for &dep in dependents {
                        cascaded_by.entry(dep).or_insert((sys, sys));
                    }
                }
            }
        }

        let waves = plan
            .waves
            .iter()
            .map(|wave| {
                let mut wave_active = Vec::new();
                let mut wave_skipped = Vec::new();
                for name in &wave.systems {
                    if active_set.contains(name.as_str()) {
                        wave_active.push(name.clone());
                    } else {
                        wave_skipped.push(name.clone());
                    }
                }
                GatedScheduleWave {
                    depth: wave.depth,
                    active_systems: wave_active,
                    skipped_systems: wave_skipped,
                }
            })
            .collect();

        GatedSchedulePlan {
            fixed_tick: ctx.fixed_tick(),
            tie_break: plan.tie_break,
            default_policy: self.default_policy,
            base_plan_hash: plan.plan_hash(),
            context_hash: ctx.state_hash(),
            active_systems,
            waves,
            skipped_diagnostics,
        }
    }
}

fn extract_edges_from_dag(dag: &ScheduleDag, plan: &SchedulePlan) -> Vec<(String, String)> {
    let mut edges = Vec::new();
    for (idx, before) in plan.ordered_systems.iter().enumerate() {
        for after in &plan.ordered_systems[idx.saturating_add(1)..] {
            if dag.contains_edge(before, after) {
                edges.push((before.clone(), after.clone()));
            }
        }
    }
    edges
}

#[cfg(test)]
mod tests {
    use super::{
        ConditionContext, ConditionExpr, ConditionalScheduleFilter, DependencySkipPolicy,
        RunCondition, ScheduleConditionError, SkipReason,
    };
    use crate::schedule_dag::{ScheduleDag, ScheduleTieBreak};

    #[test]
    fn short_circuit_all_and_any_stop_at_first_decisive_branch() {
        let ctx = ConditionContext::new(4)
            .with_state("Playing")
            .with_event_pending("damage", 2);

        let all_expr = ConditionExpr::all([
            ConditionExpr::Never,
            ConditionExpr::in_state("Playing"),
            ConditionExpr::event_pending("damage"),
        ]);
        let all_eval = all_expr.evaluate(&ctx);
        assert!(!all_eval.passed);
        assert!(all_eval.short_circuited);
        assert_eq!(all_eval.evaluated_nodes, 2);
        assert_eq!(
            all_eval.skip_reason,
            Some(SkipReason::AllBranchFailed {
                branch_index: 0,
                reason: Box::new(SkipReason::NeverCondition),
            })
        );

        let any_expr = ConditionExpr::any([
            ConditionExpr::in_state("Playing"),
            ConditionExpr::Never,
            ConditionExpr::in_state("Paused"),
        ]);
        let any_eval = any_expr.evaluate(&ctx);
        assert!(any_eval.passed);
        assert!(any_eval.short_circuited);
        assert_eq!(any_eval.evaluated_nodes, 2);
        assert_eq!(any_eval.skip_reason, None);
    }

    #[test]
    fn tick_interval_and_phase_offset_handle_zero_and_cadence() {
        let zero_interval = ConditionExpr::every_n_ticks(0);
        let zero_eval = zero_interval.evaluate(&ConditionContext::new(0));
        assert!(!zero_eval.passed);
        assert_eq!(zero_eval.skip_reason, Some(SkipReason::InvalidTickInterval));

        let phased = ConditionExpr::every_n_ticks_with_offset(3, 2);
        let fired: Vec<u64> = (0..10)
            .filter(|&tick| phased.evaluate(&ConditionContext::new(tick)).passed)
            .collect();
        assert_eq!(fired, vec![2, 5, 8]);
    }

    #[test]
    fn resource_version_and_negation_report_exact_skip_reasons() {
        let ctx = ConditionContext::new(1).with_resource_version("navmesh", 5);

        let missing_eval = ConditionExpr::resource_changed("lighting", 0).evaluate(&ctx);
        assert!(!missing_eval.passed);
        assert_eq!(
            missing_eval.skip_reason,
            Some(SkipReason::ResourceMissing {
                resource: "lighting".to_string()
            })
        );

        let unchanged_eval = ConditionExpr::resource_changed("navmesh", 5).evaluate(&ctx);
        assert!(!unchanged_eval.passed);
        assert_eq!(
            unchanged_eval.skip_reason,
            Some(SkipReason::ResourceUnchanged {
                resource: "navmesh".to_string(),
                current_version: 5,
                since_version: 5,
            })
        );

        let changed_eval = ConditionExpr::resource_changed("navmesh", 4).evaluate(&ctx);
        assert!(changed_eval.passed);

        let neg_eval = ConditionExpr::negated(ConditionExpr::Always).evaluate(&ctx);
        assert!(!neg_eval.passed);
        assert_eq!(
            neg_eval.skip_reason,
            Some(SkipReason::NegatedConditionPassed {
                inner_summary: "Always".to_string()
            })
        );
    }

    #[test]
    fn strict_filter_rejects_empty_and_unregistered_systems() {
        let mut filter = ConditionalScheduleFilter::new(DependencySkipPolicy::SkipSelfOnly);
        assert_eq!(
            filter.set_expr("", ConditionExpr::Always).unwrap_err(),
            ScheduleConditionError::EmptySystemName
        );
        filter
            .set_condition("ghost", RunCondition::always())
            .expect("set ghost");

        let mut dag = ScheduleDag::new();
        dag.add_system("real").expect("add real");

        let err = filter
            .plan_from_dag_strict(
                &dag,
                ScheduleTieBreak::Lexicographical,
                &ConditionContext::new(0),
            )
            .expect_err("unregistered system");
        assert_eq!(
            err,
            ScheduleConditionError::UnregisteredSystem {
                system: "ghost".to_string()
            }
        );
    }
}
