use std::error::Error;
use std::fmt;

use crate::blackboard::Blackboard;
use crate::hash::{Blake3Hasher, HashLayer, canonical_f64_bits};
use crate::pie::PieParticipant;
use crate::time_machine::{TimeMachineError, TimeMachineParticipant};

const BT_STRUCTURE_HASH_DOMAIN: &str = "unbound.bt.structure.v1";
const BT_RUNTIME_HASH_DOMAIN: &str = "unbound.bt.runtime.v1";
const BT_RUNNER_HASH_DOMAIN: &str = "unbound.bt.runner.v1";
const BT_SNAPSHOT_MAGIC: [u8; 4] = *b"UBBT";
const BT_RUNNER_SNAPSHOT_MAGIC: [u8; 4] = *b"UBBR";
const BT_SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BtNodeId(u32);

impl BtNodeId {
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BtStatus {
    Success,
    Failure,
    Running,
}

impl BtStatus {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 1,
            Self::Failure => 2,
            Self::Running => 3,
        }
    }

    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Success),
            2 => Some(Self::Failure),
            3 => Some(Self::Running),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtParallelPolicy {
    RequireAll,
    RequireOne,
    Threshold {
        success_threshold: usize,
        failure_threshold: usize,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtRepeatMode {
    Count {
        max_iterations: u32,
        stop_on_failure: bool,
    },
    UntilSuccess,
    UntilFailure,
}

pub struct BtTickContext<'a, C> {
    pub dt: f64,
    pub tick_index: u64,
    pub node_id: BtNodeId,
    pub blackboard: &'a mut Blackboard,
    pub user: &'a mut C,
}

pub struct BtGuardContext<'a, C> {
    pub dt: f64,
    pub tick_index: u64,
    pub node_id: BtNodeId,
    pub blackboard: &'a Blackboard,
    pub user: &'a C,
}

pub type BtActionFn<C> = fn(&mut BtTickContext<'_, C>) -> BtStatus;
pub type BtAbortFn<C> = fn(&mut BtTickContext<'_, C>);
pub type BtGuardFn<C> = fn(&BtGuardContext<'_, C>) -> bool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtError {
    InvalidNodeId(BtNodeId),
    EmptyChildren {
        node: String,
    },
    InvalidParallelThreshold {
        node: String,
        success_threshold: usize,
        failure_threshold: usize,
        child_count: usize,
    },
    InvalidCooldownDuration {
        node: String,
    },
    InvalidRepeatCount {
        node: String,
    },
    CycleDetected {
        node: BtNodeId,
    },
    SharedNodeDetected {
        node: BtNodeId,
    },
    InvalidDelta,
    TreePaused,
    CorruptSnapshot(String),
}

impl fmt::Display for BtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidNodeId(id) => write!(f, "invalid behavior tree node id {}", id.raw()),
            Self::EmptyChildren { node } => {
                write!(f, "composite node '{node}' must have at least one child")
            }
            Self::InvalidParallelThreshold {
                node,
                success_threshold,
                failure_threshold,
                child_count,
            } => write!(
                f,
                "parallel node '{node}' has invalid thresholds (success={success_threshold}, failure={failure_threshold}) for {child_count} children"
            ),
            Self::InvalidCooldownDuration { node } => {
                write!(f, "cooldown node '{node}' duration must be finite and > 0")
            }
            Self::InvalidRepeatCount { node } => {
                write!(f, "repeater node '{node}' max_iterations must be >= 1")
            }
            Self::CycleDetected { node } => {
                write!(f, "cycle detected at behavior tree node {}", node.raw())
            }
            Self::SharedNodeDetected { node } => {
                write!(
                    f,
                    "shared node {} referenced by multiple parents",
                    node.raw()
                )
            }
            Self::InvalidDelta => write!(f, "delta time must be finite and non-negative"),
            Self::TreePaused => write!(f, "behavior tree is currently paused"),
            Self::CorruptSnapshot(detail) => {
                write!(f, "corrupt behavior tree snapshot: {detail}")
            }
        }
    }
}

impl Error for BtError {}

enum BtNodeKind<C> {
    Sequence {
        children: Vec<BtNodeId>,
        memory: bool,
    },
    Selector {
        children: Vec<BtNodeId>,
        memory: bool,
    },
    Parallel {
        children: Vec<BtNodeId>,
        policy: BtParallelPolicy,
    },
    Inverter {
        child: BtNodeId,
    },
    Repeater {
        child: BtNodeId,
        mode: BtRepeatMode,
    },
    Cooldown {
        child: BtNodeId,
        duration: f64,
        trigger_on_failure: bool,
    },
    Guard {
        child: BtNodeId,
        predicate: BtGuardFn<C>,
        recheck_while_running: bool,
    },
    Condition {
        predicate: BtGuardFn<C>,
    },
    Action {
        on_tick: BtActionFn<C>,
        on_abort: Option<BtAbortFn<C>>,
    },
}

impl<C> Clone for BtNodeKind<C> {
    fn clone(&self) -> Self {
        match self {
            Self::Sequence { children, memory } => Self::Sequence {
                children: children.clone(),
                memory: *memory,
            },
            Self::Selector { children, memory } => Self::Selector {
                children: children.clone(),
                memory: *memory,
            },
            Self::Parallel { children, policy } => Self::Parallel {
                children: children.clone(),
                policy: *policy,
            },
            Self::Inverter { child } => Self::Inverter { child: *child },
            Self::Repeater { child, mode } => Self::Repeater {
                child: *child,
                mode: *mode,
            },
            Self::Cooldown {
                child,
                duration,
                trigger_on_failure,
            } => Self::Cooldown {
                child: *child,
                duration: *duration,
                trigger_on_failure: *trigger_on_failure,
            },
            Self::Guard {
                child,
                predicate,
                recheck_while_running,
            } => Self::Guard {
                child: *child,
                predicate: *predicate,
                recheck_while_running: *recheck_while_running,
            },
            Self::Condition { predicate } => Self::Condition {
                predicate: *predicate,
            },
            Self::Action { on_tick, on_abort } => Self::Action {
                on_tick: *on_tick,
                on_abort: *on_abort,
            },
        }
    }
}

struct BtNodeSpec<C> {
    name: String,
    kind: BtNodeKind<C>,
}

impl<C> Clone for BtNodeSpec<C> {
    fn clone(&self) -> Self {
        Self {
            name: self.name.clone(),
            kind: self.kind.clone(),
        }
    }
}

impl<C> BtNodeSpec<C> {
    fn for_each_child(
        &self,
        mut f: impl FnMut(BtNodeId) -> Result<(), BtError>,
    ) -> Result<(), BtError> {
        match &self.kind {
            BtNodeKind::Sequence { children, .. }
            | BtNodeKind::Selector { children, .. }
            | BtNodeKind::Parallel { children, .. } => {
                for &child in children {
                    f(child)?;
                }
            }
            BtNodeKind::Inverter { child }
            | BtNodeKind::Repeater { child, .. }
            | BtNodeKind::Cooldown { child, .. }
            | BtNodeKind::Guard { child, .. } => {
                f(*child)?;
            }
            BtNodeKind::Condition { .. } | BtNodeKind::Action { .. } => {}
        }
        Ok(())
    }

    fn parallel_child_count(&self) -> usize {
        match &self.kind {
            BtNodeKind::Parallel { children, .. } => children.len(),
            _ => 0,
        }
    }

    fn write_structure_hash(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.name);
        match &self.kind {
            BtNodeKind::Sequence { children, memory } => {
                hasher.write_u32(1);
                hasher.write_bool(*memory);
                write_children_hash(hasher, children);
            }
            BtNodeKind::Selector { children, memory } => {
                hasher.write_u32(2);
                hasher.write_bool(*memory);
                write_children_hash(hasher, children);
            }
            BtNodeKind::Parallel { children, policy } => {
                hasher.write_u32(3);
                match policy {
                    BtParallelPolicy::RequireAll => hasher.write_u32(1),
                    BtParallelPolicy::RequireOne => hasher.write_u32(2),
                    BtParallelPolicy::Threshold {
                        success_threshold,
                        failure_threshold,
                    } => {
                        hasher.write_u32(3);
                        hasher.write_u64(*success_threshold as u64);
                        hasher.write_u64(*failure_threshold as u64);
                    }
                }
                write_children_hash(hasher, children);
            }
            BtNodeKind::Inverter { child } => {
                hasher.write_u32(4);
                hasher.write_u32(child.raw());
            }
            BtNodeKind::Repeater { child, mode } => {
                hasher.write_u32(5);
                hasher.write_u32(child.raw());
                match mode {
                    BtRepeatMode::Count {
                        max_iterations,
                        stop_on_failure,
                    } => {
                        hasher.write_u32(1);
                        hasher.write_u32(*max_iterations);
                        hasher.write_bool(*stop_on_failure);
                    }
                    BtRepeatMode::UntilSuccess => hasher.write_u32(2),
                    BtRepeatMode::UntilFailure => hasher.write_u32(3),
                }
            }
            BtNodeKind::Cooldown {
                child,
                duration,
                trigger_on_failure,
            } => {
                hasher.write_u32(6);
                hasher.write_u32(child.raw());
                hasher.write_f64(*duration);
                hasher.write_bool(*trigger_on_failure);
            }
            BtNodeKind::Guard {
                child,
                recheck_while_running,
                ..
            } => {
                hasher.write_u32(7);
                hasher.write_u32(child.raw());
                hasher.write_bool(*recheck_while_running);
            }
            BtNodeKind::Condition { .. } => {
                hasher.write_u32(8);
            }
            BtNodeKind::Action { on_abort, .. } => {
                hasher.write_u32(9);
                hasher.write_bool(on_abort.is_some());
            }
        }
    }
}

fn write_children_hash(hasher: &mut Blake3Hasher, children: &[BtNodeId]) {
    hasher.write_u64(children.len() as u64);
    for child in children {
        hasher.write_u32(child.raw());
    }
}

pub struct BehaviorTreeBuilder<C> {
    nodes: Vec<BtNodeSpec<C>>,
}

impl<C> Default for BehaviorTreeBuilder<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> BehaviorTreeBuilder<C> {
    #[must_use]
    pub const fn new() -> Self {
        Self { nodes: Vec::new() }
    }

    fn push_node(&mut self, name: impl Into<String>, kind: BtNodeKind<C>) -> BtNodeId {
        let id = BtNodeId(self.nodes.len() as u32);
        self.nodes.push(BtNodeSpec {
            name: name.into(),
            kind,
        });
        id
    }

    pub fn action(&mut self, name: impl Into<String>, on_tick: BtActionFn<C>) -> BtNodeId {
        self.push_node(
            name,
            BtNodeKind::Action {
                on_tick,
                on_abort: None,
            },
        )
    }

    pub fn action_with_abort(
        &mut self,
        name: impl Into<String>,
        on_tick: BtActionFn<C>,
        on_abort: BtAbortFn<C>,
    ) -> BtNodeId {
        self.push_node(
            name,
            BtNodeKind::Action {
                on_tick,
                on_abort: Some(on_abort),
            },
        )
    }

    pub fn condition(&mut self, name: impl Into<String>, predicate: BtGuardFn<C>) -> BtNodeId {
        self.push_node(name, BtNodeKind::Condition { predicate })
    }

    pub fn sequence(
        &mut self,
        name: impl Into<String>,
        children: Vec<BtNodeId>,
        memory: bool,
    ) -> BtNodeId {
        self.push_node(name, BtNodeKind::Sequence { children, memory })
    }

    pub fn selector(
        &mut self,
        name: impl Into<String>,
        children: Vec<BtNodeId>,
        memory: bool,
    ) -> BtNodeId {
        self.push_node(name, BtNodeKind::Selector { children, memory })
    }

    pub fn parallel(
        &mut self,
        name: impl Into<String>,
        children: Vec<BtNodeId>,
        policy: BtParallelPolicy,
    ) -> BtNodeId {
        self.push_node(name, BtNodeKind::Parallel { children, policy })
    }

    pub fn inverter(&mut self, name: impl Into<String>, child: BtNodeId) -> BtNodeId {
        self.push_node(name, BtNodeKind::Inverter { child })
    }

    pub fn repeater(
        &mut self,
        name: impl Into<String>,
        child: BtNodeId,
        mode: BtRepeatMode,
    ) -> BtNodeId {
        self.push_node(name, BtNodeKind::Repeater { child, mode })
    }

    pub fn cooldown(
        &mut self,
        name: impl Into<String>,
        child: BtNodeId,
        duration: f64,
        trigger_on_failure: bool,
    ) -> BtNodeId {
        self.push_node(
            name,
            BtNodeKind::Cooldown {
                child,
                duration,
                trigger_on_failure,
            },
        )
    }

    pub fn guard(
        &mut self,
        name: impl Into<String>,
        child: BtNodeId,
        predicate: BtGuardFn<C>,
        recheck_while_running: bool,
    ) -> BtNodeId {
        self.push_node(
            name,
            BtNodeKind::Guard {
                child,
                predicate,
                recheck_while_running,
            },
        )
    }

    pub fn build(self, root: BtNodeId) -> Result<BehaviorTree<C>, BtError> {
        if root.index() >= self.nodes.len() {
            return Err(BtError::InvalidNodeId(root));
        }

        for spec in &self.nodes {
            validate_node_spec(spec, self.nodes.len())?;
        }

        let mut visit_state = vec![0_u8; self.nodes.len()];
        validate_tree_topology(root, &self.nodes, &mut visit_state)?;

        let structure_hash = compute_structure_hash(root, &self.nodes);
        let runtime = BtRuntimeState::new_for_specs(&self.nodes);
        let cooldown_nodes = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(idx, spec)| {
                matches!(spec.kind, BtNodeKind::Cooldown { .. }).then_some(idx)
            })
            .collect();

        Ok(BehaviorTree {
            nodes: self.nodes,
            cooldown_nodes,
            root,
            structure_hash,
            runtime,
            pie_snapshot: None,
        })
    }
}

fn validate_node_spec<C>(spec: &BtNodeSpec<C>, node_count: usize) -> Result<(), BtError> {
    match &spec.kind {
        BtNodeKind::Sequence { children, .. } | BtNodeKind::Selector { children, .. } => {
            if children.is_empty() {
                return Err(BtError::EmptyChildren {
                    node: spec.name.clone(),
                });
            }
            for &child in children {
                if child.index() >= node_count {
                    return Err(BtError::InvalidNodeId(child));
                }
            }
        }
        BtNodeKind::Parallel { children, policy } => {
            if children.is_empty() {
                return Err(BtError::EmptyChildren {
                    node: spec.name.clone(),
                });
            }
            for &child in children {
                if child.index() >= node_count {
                    return Err(BtError::InvalidNodeId(child));
                }
            }
            if let BtParallelPolicy::Threshold {
                success_threshold,
                failure_threshold,
            } = *policy
                && (success_threshold == 0
                    || failure_threshold == 0
                    || success_threshold > children.len()
                    || failure_threshold > children.len())
            {
                return Err(BtError::InvalidParallelThreshold {
                    node: spec.name.clone(),
                    success_threshold,
                    failure_threshold,
                    child_count: children.len(),
                });
            }
        }
        BtNodeKind::Inverter { child } | BtNodeKind::Guard { child, .. } => {
            if child.index() >= node_count {
                return Err(BtError::InvalidNodeId(*child));
            }
        }
        BtNodeKind::Repeater { child, mode } => {
            if child.index() >= node_count {
                return Err(BtError::InvalidNodeId(*child));
            }
            if let BtRepeatMode::Count {
                max_iterations: 0, ..
            } = mode
            {
                return Err(BtError::InvalidRepeatCount {
                    node: spec.name.clone(),
                });
            }
        }
        BtNodeKind::Cooldown {
            child, duration, ..
        } => {
            if child.index() >= node_count {
                return Err(BtError::InvalidNodeId(*child));
            }
            if !duration.is_finite() || *duration <= 0.0 {
                return Err(BtError::InvalidCooldownDuration {
                    node: spec.name.clone(),
                });
            }
        }
        BtNodeKind::Condition { .. } | BtNodeKind::Action { .. } => {}
    }
    Ok(())
}

fn validate_tree_topology<C>(
    node_id: BtNodeId,
    nodes: &[BtNodeSpec<C>],
    visit_state: &mut [u8],
) -> Result<(), BtError> {
    let idx = node_id.index();
    match visit_state[idx] {
        1 => return Err(BtError::CycleDetected { node: node_id }),
        2 => return Err(BtError::SharedNodeDetected { node: node_id }),
        _ => {}
    }
    visit_state[idx] = 1;
    nodes[idx].for_each_child(|child| validate_tree_topology(child, nodes, visit_state))?;
    visit_state[idx] = 2;
    Ok(())
}

fn compute_structure_hash<C>(root: BtNodeId, nodes: &[BtNodeSpec<C>]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(BT_STRUCTURE_HASH_DOMAIN);
    hasher.write_u32(root.raw());
    hasher.write_u64(nodes.len() as u64);
    for spec in nodes {
        spec.write_structure_hash(&mut hasher);
    }
    hasher.finalize()
}

#[derive(Debug, Clone, PartialEq)]
struct BtNodeRuntimeState {
    last_status: Option<BtStatus>,
    active_child_index: usize,
    parallel_statuses: Vec<Option<BtStatus>>,
    repeat_completed: u32,
    cooldown_remaining: f64,
}

impl BtNodeRuntimeState {
    fn new(parallel_child_count: usize) -> Self {
        Self {
            last_status: None,
            active_child_index: 0,
            parallel_statuses: vec![None; parallel_child_count],
            repeat_completed: 0,
            cooldown_remaining: 0.0,
        }
    }

    fn reset_execution(&mut self) {
        self.last_status = None;
        self.active_child_index = 0;
        self.parallel_statuses.fill(None);
        self.repeat_completed = 0;
    }

    fn reset_all(&mut self) {
        self.reset_execution();
        self.cooldown_remaining = 0.0;
    }
}

#[derive(Debug, Clone, PartialEq)]
struct BtRuntimeState {
    tick_count: u64,
    paused: bool,
    last_status: Option<BtStatus>,
    aborted_total: u64,
    nodes: Vec<BtNodeRuntimeState>,
}

impl BtRuntimeState {
    fn new_for_specs<C>(specs: &[BtNodeSpec<C>]) -> Self {
        Self {
            tick_count: 0,
            paused: false,
            last_status: None,
            aborted_total: 0,
            nodes: specs
                .iter()
                .map(|spec| BtNodeRuntimeState::new(spec.parallel_child_count()))
                .collect(),
        }
    }

    fn reset(&mut self) {
        self.tick_count = 0;
        self.paused = false;
        self.last_status = None;
        self.aborted_total = 0;
        for node in &mut self.nodes {
            node.reset_all();
        }
    }

    fn write_hash(&self, structure_hash: &[u8; 32], hasher: &mut Blake3Hasher) {
        hasher.write_str(BT_RUNTIME_HASH_DOMAIN);
        hasher.write_bytes(structure_hash);
        hasher.write_u64(self.tick_count);
        hasher.write_bool(self.paused);
        hasher.write_bytes(&[self.last_status.map_or(0, BtStatus::code)]);
        hasher.write_u64(self.aborted_total);
        hasher.write_u64(self.nodes.len() as u64);
        for node in &self.nodes {
            hasher.write_bytes(&[node.last_status.map_or(0, BtStatus::code)]);
            hasher.write_u64(node.active_child_index as u64);
            hasher.write_u64(node.parallel_statuses.len() as u64);
            for status in &node.parallel_statuses {
                hasher.write_bytes(&[status.map_or(0, BtStatus::code)]);
            }
            hasher.write_u32(node.repeat_completed);
            hasher.write_f64(node.cooldown_remaining);
        }
    }

    fn encode_bytes(&self, structure_hash: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&BT_SNAPSHOT_MAGIC);
        out.extend_from_slice(&BT_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(structure_hash);
        out.extend_from_slice(&self.tick_count.to_le_bytes());
        out.push(u8::from(self.paused));
        out.push(self.last_status.map_or(0, BtStatus::code));
        out.extend_from_slice(&self.aborted_total.to_le_bytes());
        out.extend_from_slice(&(self.nodes.len() as u64).to_le_bytes());
        for node in &self.nodes {
            out.push(node.last_status.map_or(0, BtStatus::code));
            out.extend_from_slice(&(node.active_child_index as u64).to_le_bytes());
            out.extend_from_slice(&(node.parallel_statuses.len() as u64).to_le_bytes());
            for status in &node.parallel_statuses {
                out.push(status.map_or(0, BtStatus::code));
            }
            out.extend_from_slice(&node.repeat_completed.to_le_bytes());
            out.extend_from_slice(&canonical_f64_bits(node.cooldown_remaining).to_le_bytes());
        }
        out
    }

    fn decode_bytes<C>(
        expected_structure_hash: &[u8; 32],
        specs: &[BtNodeSpec<C>],
        bytes: &[u8],
    ) -> Result<Self, BtError> {
        let mut cursor = BtByteReader::new(bytes);
        let magic = cursor.read_exact::<4>()?;
        if magic != BT_SNAPSHOT_MAGIC {
            return Err(BtError::CorruptSnapshot(
                "invalid behavior tree snapshot magic".to_owned(),
            ));
        }
        let version = cursor.read_u32()?;
        if version != BT_SNAPSHOT_VERSION {
            return Err(BtError::CorruptSnapshot(format!(
                "unsupported behavior tree snapshot version {version}"
            )));
        }
        let structure_hash = cursor.read_exact::<32>()?;
        if &structure_hash != expected_structure_hash {
            return Err(BtError::CorruptSnapshot(
                "behavior tree structure hash mismatch".to_owned(),
            ));
        }
        let tick_count = cursor.read_u64()?;
        let paused = cursor.read_bool()?;
        let last_status = cursor.read_opt_status()?;
        let aborted_total = cursor.read_u64()?;
        let node_count_u64 = cursor.read_u64()?;
        let node_count = usize::try_from(node_count_u64).map_err(|_| {
            BtError::CorruptSnapshot("node count exceeds platform usize".to_owned())
        })?;
        if node_count != specs.len() {
            return Err(BtError::CorruptSnapshot(format!(
                "node count mismatch: expected {}, got {node_count}",
                specs.len()
            )));
        }

        let mut nodes = Vec::with_capacity(node_count);
        for spec in specs {
            let expected_parallel_len = spec.parallel_child_count();
            let node_status = cursor.read_opt_status()?;
            let active_child_u64 = cursor.read_u64()?;
            let active_child_index = usize::try_from(active_child_u64).map_err(|_| {
                BtError::CorruptSnapshot("active child index exceeds platform usize".to_owned())
            })?;
            let parallel_len_u64 = cursor.read_u64()?;
            let parallel_len = usize::try_from(parallel_len_u64).map_err(|_| {
                BtError::CorruptSnapshot("parallel length exceeds platform usize".to_owned())
            })?;
            if parallel_len != expected_parallel_len {
                return Err(BtError::CorruptSnapshot(format!(
                    "parallel status count mismatch: expected {expected_parallel_len}, got {parallel_len}"
                )));
            }
            let mut parallel_statuses = Vec::with_capacity(parallel_len);
            for _ in 0..parallel_len {
                parallel_statuses.push(cursor.read_opt_status()?);
            }
            let repeat_completed = cursor.read_u32()?;
            let cooldown_remaining = f64::from_bits(cursor.read_u64()?);
            if !cooldown_remaining.is_finite() || cooldown_remaining < 0.0 {
                return Err(BtError::CorruptSnapshot(
                    "invalid cooldown_remaining in snapshot".to_owned(),
                ));
            }
            nodes.push(BtNodeRuntimeState {
                last_status: node_status,
                active_child_index,
                parallel_statuses,
                repeat_completed,
                cooldown_remaining: if cooldown_remaining == 0.0 {
                    0.0
                } else {
                    cooldown_remaining
                },
            });
        }

        if !cursor.is_eof() {
            return Err(BtError::CorruptSnapshot(
                "trailing bytes in behavior tree snapshot".to_owned(),
            ));
        }

        Ok(Self {
            tick_count,
            paused,
            last_status,
            aborted_total,
            nodes,
        })
    }
}

pub struct BehaviorTree<C = ()> {
    nodes: Vec<BtNodeSpec<C>>,
    cooldown_nodes: Vec<usize>,
    root: BtNodeId,
    structure_hash: [u8; 32],
    runtime: BtRuntimeState,
    pie_snapshot: Option<BtRuntimeState>,
}

impl<C> Clone for BehaviorTree<C> {
    fn clone(&self) -> Self {
        Self {
            nodes: self.nodes.clone(),
            cooldown_nodes: self.cooldown_nodes.clone(),
            root: self.root,
            structure_hash: self.structure_hash,
            runtime: self.runtime.clone(),
            pie_snapshot: self.pie_snapshot.clone(),
        }
    }
}

impl<C> BehaviorTree<C> {
    #[must_use]
    pub const fn root(&self) -> BtNodeId {
        self.root
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub const fn structure_hash(&self) -> [u8; 32] {
        self.structure_hash
    }

    #[must_use]
    pub const fn tick_count(&self) -> u64 {
        self.runtime.tick_count
    }

    #[must_use]
    pub const fn last_status(&self) -> Option<BtStatus> {
        self.runtime.last_status
    }

    #[must_use]
    pub const fn is_paused(&self) -> bool {
        self.runtime.paused
    }

    #[must_use]
    pub const fn aborted_total(&self) -> u64 {
        self.runtime.aborted_total
    }

    #[must_use]
    pub fn node_status(&self, node: BtNodeId) -> Option<BtStatus> {
        self.runtime.nodes.get(node.index())?.last_status
    }

    #[must_use]
    pub fn cooldown_remaining(&self, node: BtNodeId) -> Option<f64> {
        Some(self.runtime.nodes.get(node.index())?.cooldown_remaining)
    }

    #[must_use]
    pub fn repeat_completed(&self, node: BtNodeId) -> Option<u32> {
        Some(self.runtime.nodes.get(node.index())?.repeat_completed)
    }

    pub fn pause(&mut self) {
        self.runtime.paused = true;
    }

    pub fn resume(&mut self) {
        self.runtime.paused = false;
    }

    pub fn reset(&mut self) {
        self.runtime.reset();
    }

    pub fn abort_running(&mut self, blackboard: &mut Blackboard, user: &mut C) -> usize {
        let tick_index = self.runtime.tick_count;
        let aborted = abort_subtree(
            self.root,
            0.0,
            tick_index,
            &self.nodes,
            &mut self.runtime,
            blackboard,
            user,
        );
        self.runtime.last_status = None;
        aborted
    }

    pub fn tick(
        &mut self,
        dt: f64,
        blackboard: &mut Blackboard,
        user: &mut C,
    ) -> Result<BtStatus, BtError> {
        if !dt.is_finite() || dt < 0.0 {
            return Err(BtError::InvalidDelta);
        }
        if self.runtime.paused {
            return Err(BtError::TreePaused);
        }

        if dt > 0.0 {
            for &idx in &self.cooldown_nodes {
                let node_state = &mut self.runtime.nodes[idx];
                if node_state.cooldown_remaining > 0.0 {
                    let next = (node_state.cooldown_remaining - dt).max(0.0);
                    node_state.cooldown_remaining = if next == 0.0 { 0.0 } else { next };
                }
            }
        }

        self.runtime.tick_count = self.runtime.tick_count.saturating_add(1);
        let tick_index = self.runtime.tick_count;

        let status = tick_node(
            self.root,
            dt,
            tick_index,
            &self.nodes,
            &mut self.runtime,
            blackboard,
            user,
        );
        self.runtime.last_status = Some(status);
        Ok(status)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.runtime.write_hash(&self.structure_hash, &mut hasher);
        hasher.finalize()
    }

    #[must_use]
    pub fn encode_snapshot_bytes(&self) -> Vec<u8> {
        self.runtime.encode_bytes(&self.structure_hash)
    }

    pub fn decode_snapshot_bytes(&mut self, bytes: &[u8]) -> Result<(), BtError> {
        let decoded = BtRuntimeState::decode_bytes(&self.structure_hash, &self.nodes, bytes)?;
        self.runtime = decoded;
        Ok(())
    }
}

impl<C> PieParticipant for BehaviorTree<C> {
    fn participant_name(&self) -> &'static str {
        "behavior_tree"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.runtime.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.runtime = saved;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

impl<C> TimeMachineParticipant for BehaviorTree<C> {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        self.encode_snapshot_bytes()
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        self.decode_snapshot_bytes(bytes)
            .map_err(|err| TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: err.to_string(),
            })
    }
}

pub struct BehaviorTreeRunner<C = ()> {
    tree: BehaviorTree<C>,
    blackboard: Blackboard,
}

impl<C> Clone for BehaviorTreeRunner<C> {
    fn clone(&self) -> Self {
        Self {
            tree: self.tree.clone(),
            blackboard: self.blackboard.clone(),
        }
    }
}

impl<C> BehaviorTreeRunner<C> {
    #[must_use]
    pub const fn new(tree: BehaviorTree<C>, blackboard: Blackboard) -> Self {
        Self { tree, blackboard }
    }

    #[must_use]
    pub const fn tree(&self) -> &BehaviorTree<C> {
        &self.tree
    }

    pub const fn tree_mut(&mut self) -> &mut BehaviorTree<C> {
        &mut self.tree
    }

    #[must_use]
    pub const fn blackboard(&self) -> &Blackboard {
        &self.blackboard
    }

    pub const fn blackboard_mut(&mut self) -> &mut Blackboard {
        &mut self.blackboard
    }

    pub fn tick(&mut self, dt: f64, user: &mut C) -> Result<BtStatus, BtError> {
        self.tree.tick(dt, &mut self.blackboard, user)
    }

    pub fn abort_running(&mut self, user: &mut C) -> usize {
        self.tree.abort_running(&mut self.blackboard, user)
    }

    pub fn pause(&mut self) {
        self.tree.pause();
    }

    pub fn resume(&mut self) {
        self.tree.resume();
    }

    pub fn reset(&mut self) {
        self.tree.reset();
        self.blackboard.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(BT_RUNNER_HASH_DOMAIN);
        hasher.write_bytes(&self.tree.state_hash());
        hasher.write_bytes(&self.blackboard.state_hash());
        hasher.finalize()
    }
}

impl<C> PieParticipant for BehaviorTreeRunner<C> {
    fn participant_name(&self) -> &'static str {
        "behavior_tree_runner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.tree.capture_pie_snapshot();
        self.blackboard.capture_pie_snapshot();
    }

    fn reset_pie_state(&mut self) {
        self.tree.reset_pie_state();
        self.blackboard.reset_pie_state();
    }

    fn restore_pie_snapshot(&mut self) {
        self.tree.restore_pie_snapshot();
        self.blackboard.restore_pie_snapshot();
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

impl<C> TimeMachineParticipant for BehaviorTreeRunner<C> {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Ecs
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let tree_blob = self.tree.encode_snapshot_bytes();
        let bb_blob = self.blackboard.encode_snapshot_bytes();
        let mut out = Vec::with_capacity(4 + 4 + 8 + tree_blob.len() + 8 + bb_blob.len());
        out.extend_from_slice(&BT_RUNNER_SNAPSHOT_MAGIC);
        out.extend_from_slice(&BT_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&(tree_blob.len() as u64).to_le_bytes());
        out.extend_from_slice(&tree_blob);
        out.extend_from_slice(&(bb_blob.len() as u64).to_le_bytes());
        out.extend_from_slice(&bb_blob);
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut cursor = BtByteReader::new(bytes);
        let err_map = |err: BtError| TimeMachineError::ParticipantDecodeFailed {
            participant_name: self.participant_name().to_owned(),
            detail: err.to_string(),
        };
        let magic = cursor.read_exact::<4>().map_err(err_map)?;
        if magic != BT_RUNNER_SNAPSHOT_MAGIC {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "invalid behavior tree runner snapshot magic".to_owned(),
            });
        }
        let version = cursor.read_u32().map_err(err_map)?;
        if version != BT_SNAPSHOT_VERSION {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("unsupported runner snapshot version {version}"),
            });
        }
        let tree_len = usize::try_from(cursor.read_u64().map_err(err_map)?).map_err(|_| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "tree snapshot length exceeds platform usize".to_owned(),
            }
        })?;
        let tree_slice = cursor.read_slice(tree_len).map_err(err_map)?;
        let bb_len = usize::try_from(cursor.read_u64().map_err(err_map)?).map_err(|_| {
            TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "blackboard snapshot length exceeds platform usize".to_owned(),
            }
        })?;
        let bb_slice = cursor.read_slice(bb_len).map_err(err_map)?;
        if !cursor.is_eof() {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "trailing bytes in runner snapshot".to_owned(),
            });
        }
        let mut tree_copy = self.tree.clone();
        let mut bb_copy = self.blackboard.clone();
        tree_copy.decode_snapshot_blob(tree_slice)?;
        bb_copy.decode_snapshot_blob(bb_slice)?;
        self.tree = tree_copy;
        self.blackboard = bb_copy;
        Ok(())
    }
}

fn tick_node<C>(
    node_id: BtNodeId,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    let idx = node_id.index();
    let status = match &nodes[idx].kind {
        BtNodeKind::Sequence { children, memory } => tick_sequence(
            idx, children, *memory, dt, tick_index, nodes, runtime, blackboard, user,
        ),
        BtNodeKind::Selector { children, memory } => tick_selector(
            idx, children, *memory, dt, tick_index, nodes, runtime, blackboard, user,
        ),
        BtNodeKind::Parallel { children, policy } => tick_parallel(
            idx, children, *policy, dt, tick_index, nodes, runtime, blackboard, user,
        ),
        BtNodeKind::Inverter { child } => {
            match tick_node(*child, dt, tick_index, nodes, runtime, blackboard, user) {
                BtStatus::Success => BtStatus::Failure,
                BtStatus::Failure => BtStatus::Success,
                BtStatus::Running => BtStatus::Running,
            }
        }
        BtNodeKind::Repeater { child, mode } => tick_repeater(
            idx, *child, *mode, dt, tick_index, nodes, runtime, blackboard, user,
        ),
        BtNodeKind::Cooldown {
            child,
            duration,
            trigger_on_failure,
        } => tick_cooldown(
            idx,
            *child,
            *duration,
            *trigger_on_failure,
            dt,
            tick_index,
            nodes,
            runtime,
            blackboard,
            user,
        ),
        BtNodeKind::Guard {
            child,
            predicate,
            recheck_while_running,
        } => tick_guard(
            node_id,
            *child,
            *predicate,
            *recheck_while_running,
            dt,
            tick_index,
            nodes,
            runtime,
            blackboard,
            user,
        ),
        BtNodeKind::Condition { predicate } => {
            let ctx = BtGuardContext {
                dt,
                tick_index,
                node_id,
                blackboard,
                user,
            };
            if predicate(&ctx) {
                BtStatus::Success
            } else {
                BtStatus::Failure
            }
        }
        BtNodeKind::Action { on_tick, .. } => {
            let mut ctx = BtTickContext {
                dt,
                tick_index,
                node_id,
                blackboard,
                user,
            };
            on_tick(&mut ctx)
        }
    };
    runtime.nodes[idx].last_status = Some(status);
    status
}

#[expect(clippy::too_many_arguments)]
fn tick_sequence<C>(
    idx: usize,
    children: &[BtNodeId],
    memory: bool,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    let prev_running = if runtime.nodes[idx].last_status == Some(BtStatus::Running) {
        Some(runtime.nodes[idx].active_child_index)
    } else {
        None
    };
    let start_index = if memory { prev_running.unwrap_or(0) } else { 0 };

    for (child_pos, &child_id) in children.iter().enumerate().skip(start_index) {
        let child_status = tick_node(child_id, dt, tick_index, nodes, runtime, blackboard, user);
        match child_status {
            BtStatus::Running => {
                if !memory
                    && let Some(prev_pos) = prev_running
                    && prev_pos > child_pos
                {
                    let _ = abort_subtree(
                        children[prev_pos],
                        dt,
                        tick_index,
                        nodes,
                        runtime,
                        blackboard,
                        user,
                    );
                }
                runtime.nodes[idx].active_child_index = child_pos;
                return BtStatus::Running;
            }
            BtStatus::Failure => {
                if !memory
                    && let Some(prev_pos) = prev_running
                    && prev_pos > child_pos
                {
                    let _ = abort_subtree(
                        children[prev_pos],
                        dt,
                        tick_index,
                        nodes,
                        runtime,
                        blackboard,
                        user,
                    );
                }
                runtime.nodes[idx].active_child_index = 0;
                return BtStatus::Failure;
            }
            BtStatus::Success => {}
        }
    }

    runtime.nodes[idx].active_child_index = 0;
    BtStatus::Success
}

#[expect(clippy::too_many_arguments)]
fn tick_selector<C>(
    idx: usize,
    children: &[BtNodeId],
    memory: bool,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    let prev_running = if runtime.nodes[idx].last_status == Some(BtStatus::Running) {
        Some(runtime.nodes[idx].active_child_index)
    } else {
        None
    };
    let start_index = if memory { prev_running.unwrap_or(0) } else { 0 };

    for (child_pos, &child_id) in children.iter().enumerate().skip(start_index) {
        let child_status = tick_node(child_id, dt, tick_index, nodes, runtime, blackboard, user);
        match child_status {
            BtStatus::Running => {
                if !memory
                    && let Some(prev_pos) = prev_running
                    && prev_pos > child_pos
                {
                    let _ = abort_subtree(
                        children[prev_pos],
                        dt,
                        tick_index,
                        nodes,
                        runtime,
                        blackboard,
                        user,
                    );
                }
                runtime.nodes[idx].active_child_index = child_pos;
                return BtStatus::Running;
            }
            BtStatus::Success => {
                if !memory
                    && let Some(prev_pos) = prev_running
                    && prev_pos > child_pos
                {
                    let _ = abort_subtree(
                        children[prev_pos],
                        dt,
                        tick_index,
                        nodes,
                        runtime,
                        blackboard,
                        user,
                    );
                }
                runtime.nodes[idx].active_child_index = 0;
                return BtStatus::Success;
            }
            BtStatus::Failure => {}
        }
    }

    runtime.nodes[idx].active_child_index = 0;
    BtStatus::Failure
}

#[expect(clippy::too_many_arguments)]
fn tick_parallel<C>(
    idx: usize,
    children: &[BtNodeId],
    policy: BtParallelPolicy,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    if runtime.nodes[idx].parallel_statuses.len() != children.len() {
        runtime.nodes[idx].parallel_statuses.clear();
        runtime.nodes[idx]
            .parallel_statuses
            .resize(children.len(), None);
    }

    for (child_pos, &child_id) in children.iter().enumerate() {
        let latched = runtime.nodes[idx].parallel_statuses[child_pos];
        if matches!(latched, Some(BtStatus::Success | BtStatus::Failure)) {
            continue;
        }
        let status = tick_node(child_id, dt, tick_index, nodes, runtime, blackboard, user);
        runtime.nodes[idx].parallel_statuses[child_pos] = Some(status);
    }

    let mut successes = 0_usize;
    let mut failures = 0_usize;
    for status in &runtime.nodes[idx].parallel_statuses {
        match status {
            Some(BtStatus::Success) => successes += 1,
            Some(BtStatus::Failure) => failures += 1,
            Some(BtStatus::Running) | None => {}
        }
    }

    let resolved = match policy {
        BtParallelPolicy::RequireAll => {
            if failures > 0 {
                BtStatus::Failure
            } else if successes == children.len() {
                BtStatus::Success
            } else {
                BtStatus::Running
            }
        }
        BtParallelPolicy::RequireOne => {
            if successes > 0 {
                BtStatus::Success
            } else if failures == children.len() {
                BtStatus::Failure
            } else {
                BtStatus::Running
            }
        }
        BtParallelPolicy::Threshold {
            success_threshold,
            failure_threshold,
        } => {
            if successes >= success_threshold {
                BtStatus::Success
            } else if failures >= failure_threshold {
                BtStatus::Failure
            } else {
                BtStatus::Running
            }
        }
    };

    if resolved != BtStatus::Running {
        for (child_pos, &child_id) in children.iter().enumerate() {
            if runtime.nodes[idx].parallel_statuses[child_pos] == Some(BtStatus::Running) {
                let _ = abort_subtree(child_id, dt, tick_index, nodes, runtime, blackboard, user);
            }
            runtime.nodes[idx].parallel_statuses[child_pos] = None;
        }
    }

    resolved
}

#[expect(clippy::too_many_arguments)]
fn tick_repeater<C>(
    idx: usize,
    child: BtNodeId,
    mode: BtRepeatMode,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    let child_status = tick_node(child, dt, tick_index, nodes, runtime, blackboard, user);
    if child_status == BtStatus::Running {
        return BtStatus::Running;
    }

    match mode {
        BtRepeatMode::Count {
            max_iterations,
            stop_on_failure,
        } => {
            if child_status == BtStatus::Failure && stop_on_failure {
                runtime.nodes[idx].repeat_completed = 0;
                return BtStatus::Failure;
            }
            runtime.nodes[idx].repeat_completed =
                runtime.nodes[idx].repeat_completed.saturating_add(1);
            if runtime.nodes[idx].repeat_completed >= max_iterations {
                runtime.nodes[idx].repeat_completed = 0;
                BtStatus::Success
            } else {
                BtStatus::Running
            }
        }
        BtRepeatMode::UntilSuccess => {
            if child_status == BtStatus::Success {
                runtime.nodes[idx].repeat_completed = 0;
                BtStatus::Success
            } else {
                runtime.nodes[idx].repeat_completed =
                    runtime.nodes[idx].repeat_completed.saturating_add(1);
                BtStatus::Running
            }
        }
        BtRepeatMode::UntilFailure => {
            if child_status == BtStatus::Failure {
                runtime.nodes[idx].repeat_completed = 0;
                BtStatus::Success
            } else {
                runtime.nodes[idx].repeat_completed =
                    runtime.nodes[idx].repeat_completed.saturating_add(1);
                BtStatus::Running
            }
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn tick_cooldown<C>(
    idx: usize,
    child: BtNodeId,
    duration: f64,
    trigger_on_failure: bool,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    if runtime.nodes[idx].cooldown_remaining > 0.0 {
        return BtStatus::Failure;
    }

    let child_status = tick_node(child, dt, tick_index, nodes, runtime, blackboard, user);
    match child_status {
        BtStatus::Success => {
            runtime.nodes[idx].cooldown_remaining = duration;
        }
        BtStatus::Failure => {
            if trigger_on_failure {
                runtime.nodes[idx].cooldown_remaining = duration;
            }
        }
        BtStatus::Running => {}
    }
    child_status
}

#[expect(clippy::too_many_arguments)]
fn tick_guard<C>(
    node_id: BtNodeId,
    child: BtNodeId,
    predicate: BtGuardFn<C>,
    recheck_while_running: bool,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> BtStatus {
    let child_running = runtime.nodes[child.index()].last_status == Some(BtStatus::Running);
    if recheck_while_running || !child_running {
        let allowed = {
            let ctx = BtGuardContext {
                dt,
                tick_index,
                node_id,
                blackboard,
                user,
            };
            predicate(&ctx)
        };
        if !allowed {
            if child_running {
                let _ = abort_subtree(child, dt, tick_index, nodes, runtime, blackboard, user);
            }
            return BtStatus::Failure;
        }
    }

    tick_node(child, dt, tick_index, nodes, runtime, blackboard, user)
}

fn abort_subtree<C>(
    node_id: BtNodeId,
    dt: f64,
    tick_index: u64,
    nodes: &[BtNodeSpec<C>],
    runtime: &mut BtRuntimeState,
    blackboard: &mut Blackboard,
    user: &mut C,
) -> usize {
    let idx = node_id.index();
    if runtime.nodes[idx].last_status != Some(BtStatus::Running) {
        return 0;
    }

    let mut aborted = 1_usize;
    runtime.aborted_total = runtime.aborted_total.saturating_add(1);

    match &nodes[idx].kind {
        BtNodeKind::Sequence { children, .. }
        | BtNodeKind::Selector { children, .. }
        | BtNodeKind::Parallel { children, .. } => {
            for &child in children {
                aborted += abort_subtree(child, dt, tick_index, nodes, runtime, blackboard, user);
            }
        }
        BtNodeKind::Inverter { child }
        | BtNodeKind::Repeater { child, .. }
        | BtNodeKind::Cooldown { child, .. }
        | BtNodeKind::Guard { child, .. } => {
            aborted += abort_subtree(*child, dt, tick_index, nodes, runtime, blackboard, user);
        }
        BtNodeKind::Action { on_abort, .. } => {
            if let Some(abort_fn) = on_abort {
                let mut ctx = BtTickContext {
                    dt,
                    tick_index,
                    node_id,
                    blackboard,
                    user,
                };
                abort_fn(&mut ctx);
            }
        }
        BtNodeKind::Condition { .. } => {}
    }

    runtime.nodes[idx].reset_execution();
    aborted
}

struct BtByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BtByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BtError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| BtError::CorruptSnapshot("snapshot offset overflow".to_owned()))?;
        if end > self.bytes.len() {
            return Err(BtError::CorruptSnapshot(
                "unexpected end of behavior tree snapshot".to_owned(),
            ));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_exact<const N: usize>(&mut self) -> Result<[u8; N], BtError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, BtError> {
        Ok(self.read_exact::<1>()?[0])
    }

    fn read_bool(&mut self) -> Result<bool, BtError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            raw => Err(BtError::CorruptSnapshot(format!("invalid bool byte {raw}"))),
        }
    }

    fn read_opt_status(&mut self) -> Result<Option<BtStatus>, BtError> {
        match self.read_u8()? {
            0 => Ok(None),
            code => BtStatus::from_code(code)
                .map(Some)
                .ok_or_else(|| BtError::CorruptSnapshot(format!("invalid status code {code}"))),
        }
    }

    fn read_u32(&mut self) -> Result<u32, BtError> {
        Ok(u32::from_le_bytes(self.read_exact::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, BtError> {
        Ok(u64::from_le_bytes(self.read_exact::<8>()?))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BehaviorTree, BehaviorTreeBuilder, BehaviorTreeRunner, BtError, BtGuardContext,
        BtParallelPolicy, BtRepeatMode, BtStatus, BtTickContext,
    };
    use crate::blackboard::{Blackboard, BlackboardKey};
    use crate::pie::PieParticipant;
    use crate::time_machine::TimeMachineParticipant;

    #[derive(Default)]
    struct TestEnv {
        guard_open: bool,
        urgent_ready: bool,
        steps_taken: u32,
        aborts: Vec<String>,
        ticks_log: Vec<String>,
    }

    fn act_two_tick_channel(ctx: &mut BtTickContext<'_, TestEnv>) -> BtStatus {
        let progress_key = BlackboardKey::<u64>::new("channel.progress").expect("key");
        let progress = ctx.blackboard.get(&progress_key).expect("get").unwrap_or(0) + 1;
        ctx.blackboard.set(&progress_key, progress).expect("set");
        ctx.user.steps_taken += 1;
        ctx.user.ticks_log.push(format!("channel:{progress}"));
        if progress >= 2 {
            ctx.blackboard.set(&progress_key, 0).expect("reset");
            BtStatus::Success
        } else {
            BtStatus::Running
        }
    }

    fn abort_channel(ctx: &mut BtTickContext<'_, TestEnv>) {
        let progress_key = BlackboardKey::<u64>::new("channel.progress").expect("key");
        let _ = ctx.blackboard.set(&progress_key, 0);
        ctx.user.aborts.push("channel".to_owned());
    }

    fn act_urgent(ctx: &mut BtTickContext<'_, TestEnv>) -> BtStatus {
        ctx.user.ticks_log.push("urgent".to_owned());
        BtStatus::Success
    }

    fn act_always_success(ctx: &mut BtTickContext<'_, TestEnv>) -> BtStatus {
        ctx.user.steps_taken += 1;
        ctx.user.ticks_log.push("ok".to_owned());
        BtStatus::Success
    }

    fn act_always_running(ctx: &mut BtTickContext<'_, TestEnv>) -> BtStatus {
        ctx.user.ticks_log.push("forever".to_owned());
        BtStatus::Running
    }

    fn abort_forever(ctx: &mut BtTickContext<'_, TestEnv>) {
        ctx.user.aborts.push("forever".to_owned());
    }

    fn guard_is_open(ctx: &BtGuardContext<'_, TestEnv>) -> bool {
        ctx.user.guard_open
    }

    fn guard_is_urgent(ctx: &BtGuardContext<'_, TestEnv>) -> bool {
        ctx.user.urgent_ready
    }

    #[test]
    fn builder_rejects_invalid_topology_and_parameters() {
        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let empty_seq = b.sequence("empty", Vec::new(), true);
        assert!(matches!(
            b.build(empty_seq),
            Err(BtError::EmptyChildren { .. })
        ));

        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let leaf = b.action("leaf", act_always_success);
        let shared = b.sequence("root", vec![leaf, leaf], true);
        assert_eq!(
            b.build(shared).err(),
            Some(BtError::SharedNodeDetected { node: leaf })
        );

        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let leaf = b.action("leaf", act_always_success);
        let bad_cd = b.cooldown("bad_cd", leaf, 0.0, false);
        assert!(matches!(
            b.build(bad_cd),
            Err(BtError::InvalidCooldownDuration { .. })
        ));

        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let leaf = b.action("leaf", act_always_success);
        let bad_rep = b.repeater(
            "bad_rep",
            leaf,
            BtRepeatMode::Count {
                max_iterations: 0,
                stop_on_failure: true,
            },
        );
        assert!(matches!(
            b.build(bad_rep),
            Err(BtError::InvalidRepeatCount { .. })
        ));
    }

    #[test]
    fn reactive_selector_and_guard_interrupt_running_and_resume_cleanly() {
        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let urgent_act = b.action("urgent_act", act_urgent);
        let urgent_guard = b.guard("urgent_guard", urgent_act, guard_is_urgent, true);
        let channel_act = b.action_with_abort("channel_act", act_two_tick_channel, abort_channel);
        let guarded_channel = b.guard("guarded_channel", channel_act, guard_is_open, true);
        let root = b.selector("root_sel", vec![urgent_guard, guarded_channel], false);
        let mut tree = b.build(root).expect("tree");

        let mut bb = Blackboard::new();
        let mut env = TestEnv {
            guard_open: true,
            urgent_ready: false,
            ..TestEnv::default()
        };

        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t1"),
            BtStatus::Running
        );
        assert!(env.aborts.is_empty());

        env.urgent_ready = true;
        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t2"),
            BtStatus::Success
        );
        assert_eq!(env.aborts, vec!["channel".to_owned()]);
        assert_eq!(tree.aborted_total(), 2);

        env.urgent_ready = false;
        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t3"),
            BtStatus::Running
        );
        env.guard_open = false;
        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t4"),
            BtStatus::Failure
        );
        assert_eq!(env.aborts.len(), 2);

        env.guard_open = true;
        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t5"),
            BtStatus::Running
        );
        tree.pause();
        assert_eq!(tree.tick(0.1, &mut bb, &mut env), Err(BtError::TreePaused));
        tree.resume();
        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t6"),
            BtStatus::Success
        );
    }

    #[test]
    fn cooldown_decorator_counts_down_and_retriggers_deterministically() {
        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let leaf = b.action("leaf", act_always_success);
        let cd = b.cooldown("cd", leaf, 0.5, false);
        let mut tree = b.build(cd).expect("tree");

        let mut bb = Blackboard::new();
        let mut env = TestEnv::default();

        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t1"),
            BtStatus::Success
        );
        assert_eq!(tree.cooldown_remaining(cd), Some(0.5));
        assert_eq!(env.steps_taken, 1);

        assert_eq!(
            tree.tick(0.2, &mut bb, &mut env).expect("t2"),
            BtStatus::Failure
        );
        assert!((tree.cooldown_remaining(cd).expect("cd") - 0.3).abs() < 1e-12);
        assert_eq!(env.steps_taken, 1);

        assert_eq!(
            tree.tick(0.3, &mut bb, &mut env).expect("t3"),
            BtStatus::Success
        );
        assert_eq!(tree.cooldown_remaining(cd), Some(0.5));
        assert_eq!(env.steps_taken, 2);

        assert_eq!(
            tree.tick(-0.1, &mut bb, &mut env),
            Err(BtError::InvalidDelta)
        );
    }

    #[test]
    fn parallel_inverter_and_repeater_semantics_and_sibling_abort() {
        let mut b = BehaviorTreeBuilder::<TestEnv>::new();
        let fast = b.action("fast", act_always_success);
        let slow = b.action_with_abort("slow", act_always_running, abort_forever);
        let par = b.parallel("par", vec![fast, slow], BtParallelPolicy::RequireOne);
        let inv = b.inverter("inv", par);
        let rep = b.repeater(
            "rep",
            inv,
            BtRepeatMode::Count {
                max_iterations: 2,
                stop_on_failure: false,
            },
        );
        let mut tree = b.build(rep).expect("tree");

        let mut bb = Blackboard::new();
        let mut env = TestEnv::default();

        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t1"),
            BtStatus::Running
        );
        assert_eq!(tree.repeat_completed(rep), Some(1));
        assert_eq!(env.aborts, vec!["forever".to_owned()]);

        assert_eq!(
            tree.tick(0.1, &mut bb, &mut env).expect("t2"),
            BtStatus::Success
        );
        assert_eq!(tree.repeat_completed(rep), Some(0));
        assert_eq!(env.aborts.len(), 2);
    }

    #[test]
    fn dual_run_hash_determinism_and_time_machine_roundtrip() {
        fn build_runner() -> BehaviorTreeRunner<TestEnv> {
            let mut b = BehaviorTreeBuilder::<TestEnv>::new();
            let step_a = b.action_with_abort("step_a", act_two_tick_channel, abort_channel);
            let step_b = b.action("step_b", act_always_success);
            let cd_b = b.cooldown("cd_b", step_b, 0.25, false);
            let seq = b.sequence("seq", vec![step_a, cd_b], true);
            let tree: BehaviorTree<TestEnv> = b.build(seq).expect("tree");
            BehaviorTreeRunner::new(tree, Blackboard::new())
        }

        let mut r1 = build_runner();
        let mut r2 = build_runner();
        let mut e1 = TestEnv::default();
        let mut e2 = TestEnv::default();

        let mut mid_blob = Vec::new();
        let mut mid_hash = [0_u8; 32];

        for tick in 0..12 {
            let s1 = r1.tick(0.1, &mut e1).expect("r1 tick");
            let s2 = r2.tick(0.1, &mut e2).expect("r2 tick");
            assert_eq!(s1, s2);
            assert_eq!(r1.state_hash(), r2.state_hash());
            if tick == 4 {
                mid_blob = r1.encode_snapshot_blob();
                mid_hash = r1.state_hash();
                r1.capture_pie_snapshot();
            }
        }

        r1.reset_pie_state();
        r1.restore_pie_snapshot();
        assert_eq!(r1.state_hash(), mid_hash);

        r2.reset();
        r2.decode_snapshot_blob(&mid_blob).expect("decode");
        assert_eq!(r2.state_hash(), mid_hash);
    }
}
