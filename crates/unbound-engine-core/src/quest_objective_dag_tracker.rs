use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const QUEST_OBJECTIVE_DAG_TRACKER_HASH_DOMAIN: &[u8] =
    b"unbound.core.quest_objective_dag_tracker.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectiveId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PrerequisiteGate {
    AllOf,
    AnyOf,
}

impl PrerequisiteGate {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::AllOf => 0,
            Self::AnyOf => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectiveState {
    Locked,
    Active,
    Completed,
    Failed,
    Cancelled,
}

impl ObjectiveState {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Locked => 0,
            Self::Active => 1,
            Self::Completed => 2,
            Self::Failed => 3,
            Self::Cancelled => 4,
        }
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectiveSpec {
    pub id: ObjectiveId,
    pub target_count: u32,
    pub gate: PrerequisiteGate,
    pub prerequisites: Vec<ObjectiveId>,
    pub mutually_exclusive_with: Vec<ObjectiveId>,
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectiveProgress {
    pub id: ObjectiveId,
    pub state: ObjectiveState,
    pub current_count: u32,
    pub target_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuestDagError {
    DuplicateObjective(ObjectiveId),
    MissingPrerequisite {
        objective: ObjectiveId,
        prerequisite: ObjectiveId,
    },
    CycleDetected,
    InvalidTargetCount(ObjectiveId),
    UnknownObjective(ObjectiveId),
    NotActive(ObjectiveId),
}

impl fmt::Display for QuestDagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DuplicateObjective(id) => {
                write!(f, "duplicate objective {}", id.0)
            }
            Self::MissingPrerequisite {
                objective,
                prerequisite,
            } => {
                write!(
                    f,
                    "objective {} references missing prerequisite {}",
                    objective.0, prerequisite.0
                )
            }
            Self::CycleDetected => {
                write!(f, "cycle detected in quest objective DAG")
            }
            Self::InvalidTargetCount(id) => {
                write!(f, "objective {} has invalid target_count 0", id.0)
            }
            Self::UnknownObjective(id) => {
                write!(f, "unknown objective {}", id.0)
            }
            Self::NotActive(id) => {
                write!(f, "objective {} is not active", id.0)
            }
        }
    }
}

impl std::error::Error for QuestDagError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectiveNode {
    id: ObjectiveId,
    target_count: u32,
    gate: PrerequisiteGate,
    prerequisites: BTreeSet<ObjectiveId>,
    mutually_exclusive_with: BTreeSet<ObjectiveId>,
    optional: bool,
    state: ObjectiveState,
    current_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjectiveRuntimeSnapshot {
    state: ObjectiveState,
    current_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct QuestDagPieSnapshot {
    runtime: BTreeMap<ObjectiveId, ObjectiveRuntimeSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestObjectiveDagTracker {
    nodes: BTreeMap<ObjectiveId, ObjectiveNode>,
    topo_order: Vec<ObjectiveId>,
    pie_snapshot: Option<QuestDagPieSnapshot>,
}

impl QuestObjectiveDagTracker {
    pub fn new(specs: Vec<ObjectiveSpec>) -> Result<Self, QuestDagError> {
        let mut nodes = BTreeMap::new();

        for spec in specs {
            if spec.target_count == 0 {
                return Err(QuestDagError::InvalidTargetCount(spec.id));
            }
            if nodes.contains_key(&spec.id) {
                return Err(QuestDagError::DuplicateObjective(spec.id));
            }

            let prerequisites: BTreeSet<ObjectiveId> = spec.prerequisites.into_iter().collect();
            let mutually_exclusive_with: BTreeSet<ObjectiveId> = spec
                .mutually_exclusive_with
                .into_iter()
                .filter(|&other| other != spec.id)
                .collect();
            let initial_state = if prerequisites.is_empty() {
                ObjectiveState::Active
            } else {
                ObjectiveState::Locked
            };

            nodes.insert(
                spec.id,
                ObjectiveNode {
                    id: spec.id,
                    target_count: spec.target_count,
                    gate: spec.gate,
                    prerequisites,
                    mutually_exclusive_with,
                    optional: spec.optional,
                    state: initial_state,
                    current_count: 0,
                },
            );
        }

        for (&objective, node) in &nodes {
            for &prerequisite in &node.prerequisites {
                if !nodes.contains_key(&prerequisite) {
                    return Err(QuestDagError::MissingPrerequisite {
                        objective,
                        prerequisite,
                    });
                }
            }
        }

        let topo_order = compute_kahn_topological_order(&nodes)?;

        Ok(Self {
            nodes,
            topo_order,
            pie_snapshot: None,
        })
    }

    pub fn advance(
        &mut self,
        id: ObjectiveId,
        delta: u32,
    ) -> Result<Vec<ObjectiveId>, QuestDagError> {
        let (completed_now, mutually_exclusive) = {
            let node = self
                .nodes
                .get_mut(&id)
                .ok_or(QuestDagError::UnknownObjective(id))?;
            if node.state != ObjectiveState::Active {
                return Err(QuestDagError::NotActive(id));
            }

            node.current_count = node
                .current_count
                .saturating_add(delta)
                .min(node.target_count);
            if node.current_count < node.target_count {
                return Ok(Vec::new());
            }

            node.state = ObjectiveState::Completed;
            let excl: Vec<ObjectiveId> = node.mutually_exclusive_with.iter().copied().collect();
            (true, excl)
        };

        let mut changed = BTreeSet::new();
        if completed_now {
            changed.insert(id);
            for excl_id in mutually_exclusive {
                if excl_id == id {
                    continue;
                }
                if let Some(excl_node) = self.nodes.get_mut(&excl_id)
                    && !excl_node.state.is_terminal()
                {
                    excl_node.state = ObjectiveState::Cancelled;
                    changed.insert(excl_id);
                }
            }
            self.reconcile_downstream(&mut changed);
        }

        Ok(changed.into_iter().collect())
    }

    pub fn fail_objective(&mut self, id: ObjectiveId) -> Result<Vec<ObjectiveId>, QuestDagError> {
        {
            let node = self
                .nodes
                .get_mut(&id)
                .ok_or(QuestDagError::UnknownObjective(id))?;
            if node.state != ObjectiveState::Active {
                return Err(QuestDagError::NotActive(id));
            }
            node.state = ObjectiveState::Failed;
        }

        let mut changed = BTreeSet::new();
        changed.insert(id);
        self.reconcile_downstream(&mut changed);

        Ok(changed.into_iter().collect())
    }

    #[must_use]
    pub fn progress(&self, id: ObjectiveId) -> Option<ObjectiveProgress> {
        self.nodes.get(&id).map(|node| ObjectiveProgress {
            id: node.id,
            state: node.state,
            current_count: node.current_count,
            target_count: node.target_count,
        })
    }

    #[must_use]
    pub fn active_objectives(&self) -> Vec<ObjectiveId> {
        self.nodes
            .iter()
            .filter_map(|(&id, node)| (node.state == ObjectiveState::Active).then_some(id))
            .collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(QUEST_OBJECTIVE_DAG_TRACKER_HASH_DOMAIN);
        hasher.write_u64(self.nodes.len() as u64);

        for (&id, node) in &self.nodes {
            hasher.write_u64(id.0);
            hasher.write_u32(node.target_count);
            hasher.write_bytes(&[node.gate.as_u8()]);
            hasher.write_bool(node.optional);

            hasher.write_u64(node.prerequisites.len() as u64);
            for &prereq in &node.prerequisites {
                hasher.write_u64(prereq.0);
            }

            hasher.write_u64(node.mutually_exclusive_with.len() as u64);
            for &excl in &node.mutually_exclusive_with {
                hasher.write_u64(excl.0);
            }

            hasher.write_bytes(&[node.state.as_u8()]);
            hasher.write_u32(node.current_count);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    pub fn reset_for_pie(&mut self) {
        for node in self.nodes.values_mut() {
            node.current_count = 0;
            node.state = if node.prerequisites.is_empty() {
                ObjectiveState::Active
            } else {
                ObjectiveState::Locked
            };
        }
    }

    fn reconcile_downstream(&mut self, changed: &mut BTreeSet<ObjectiveId>) {
        for idx in 0..self.topo_order.len() {
            let node_id = self.topo_order[idx];
            let next_state = {
                let Some(node) = self.nodes.get(&node_id) else {
                    continue;
                };
                if node.state != ObjectiveState::Locked {
                    continue;
                }
                evaluate_locked_node_transition(node, &self.nodes)
            };

            if let Some(state) = next_state
                && let Some(node) = self.nodes.get_mut(&node_id)
            {
                node.state = state;
                changed.insert(node_id);
            }
        }
    }
}

fn evaluate_locked_node_transition(
    node: &ObjectiveNode,
    nodes: &BTreeMap<ObjectiveId, ObjectiveNode>,
) -> Option<ObjectiveState> {
    if node.prerequisites.is_empty() {
        return Some(ObjectiveState::Active);
    }

    match node.gate {
        PrerequisiteGate::AllOf => {
            let mut all_satisfied = true;
            for &prereq_id in &node.prerequisites {
                let Some(prereq) = nodes.get(&prereq_id) else {
                    return Some(ObjectiveState::Cancelled);
                };
                match prereq.state {
                    ObjectiveState::Completed => {}
                    ObjectiveState::Failed | ObjectiveState::Cancelled => {
                        if !prereq.optional {
                            return Some(ObjectiveState::Cancelled);
                        }
                    }
                    ObjectiveState::Locked | ObjectiveState::Active => {
                        all_satisfied = false;
                    }
                }
            }
            all_satisfied.then_some(ObjectiveState::Active)
        }
        PrerequisiteGate::AnyOf => {
            let mut has_remaining_candidate = false;
            for &prereq_id in &node.prerequisites {
                let Some(prereq) = nodes.get(&prereq_id) else {
                    continue;
                };
                match prereq.state {
                    ObjectiveState::Completed => {
                        return Some(ObjectiveState::Active);
                    }
                    ObjectiveState::Locked | ObjectiveState::Active => {
                        has_remaining_candidate = true;
                    }
                    ObjectiveState::Failed | ObjectiveState::Cancelled => {}
                }
            }
            if has_remaining_candidate {
                None
            } else {
                Some(ObjectiveState::Cancelled)
            }
        }
    }
}

fn compute_kahn_topological_order(
    nodes: &BTreeMap<ObjectiveId, ObjectiveNode>,
) -> Result<Vec<ObjectiveId>, QuestDagError> {
    let mut in_degree: BTreeMap<ObjectiveId, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<ObjectiveId, Vec<ObjectiveId>> = BTreeMap::new();

    for (&id, node) in nodes {
        in_degree.insert(id, node.prerequisites.len());
        for &prereq in &node.prerequisites {
            dependents.entry(prereq).or_default().push(id);
        }
    }

    let mut ready: BTreeSet<ObjectiveId> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();

    let mut topo_order = Vec::with_capacity(nodes.len());
    while let Some(id) = ready.pop_first() {
        topo_order.push(id);
        if let Some(children) = dependents.get(&id) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(&child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if topo_order.len() != nodes.len() {
        return Err(QuestDagError::CycleDetected);
    }

    Ok(topo_order)
}

impl PieParticipant for QuestObjectiveDagTracker {
    fn participant_name(&self) -> &'static str {
        "quest_objective_dag_tracker"
    }

    fn capture_pie_snapshot(&mut self) {
        let runtime = self
            .nodes
            .iter()
            .map(|(&id, node)| {
                (
                    id,
                    ObjectiveRuntimeSnapshot {
                        state: node.state,
                        current_count: node.current_count,
                    },
                )
            })
            .collect();
        self.pie_snapshot = Some(QuestDagPieSnapshot { runtime });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            for (&id, node) in &mut self.nodes {
                if let Some(snap) = saved.runtime.get(&id) {
                    node.state = snap.state;
                    node.current_count = snap.current_count;
                } else {
                    node.current_count = 0;
                    node.state = if node.prerequisites.is_empty() {
                        ObjectiveState::Active
                    } else {
                        ObjectiveState::Locked
                    };
                }
            }
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(
        id: u64,
        target_count: u32,
        gate: PrerequisiteGate,
        prerequisites: &[u64],
        mutually_exclusive_with: &[u64],
        optional: bool,
    ) -> ObjectiveSpec {
        ObjectiveSpec {
            id: ObjectiveId(id),
            target_count,
            gate,
            prerequisites: prerequisites.iter().copied().map(ObjectiveId).collect(),
            mutually_exclusive_with: mutually_exclusive_with
                .iter()
                .copied()
                .map(ObjectiveId)
                .collect(),
            optional,
        }
    }

    #[test]
    fn constructor_rejects_invalid_target_duplicate_missing_and_cycles() {
        assert_eq!(
            QuestObjectiveDagTracker::new(vec![spec(
                1,
                0,
                PrerequisiteGate::AllOf,
                &[],
                &[],
                false
            )]),
            Err(QuestDagError::InvalidTargetCount(ObjectiveId(1)))
        );

        assert_eq!(
            QuestObjectiveDagTracker::new(vec![
                spec(1, 1, PrerequisiteGate::AllOf, &[], &[], false),
                spec(1, 2, PrerequisiteGate::AllOf, &[], &[], false),
            ]),
            Err(QuestDagError::DuplicateObjective(ObjectiveId(1)))
        );

        assert_eq!(
            QuestObjectiveDagTracker::new(vec![spec(
                2,
                1,
                PrerequisiteGate::AllOf,
                &[99],
                &[],
                false
            )]),
            Err(QuestDagError::MissingPrerequisite {
                objective: ObjectiveId(2),
                prerequisite: ObjectiveId(99),
            })
        );

        assert_eq!(
            QuestObjectiveDagTracker::new(vec![spec(
                1,
                1,
                PrerequisiteGate::AllOf,
                &[1],
                &[],
                false
            )]),
            Err(QuestDagError::CycleDetected)
        );

        assert_eq!(
            QuestObjectiveDagTracker::new(vec![
                spec(1, 1, PrerequisiteGate::AllOf, &[2], &[], false),
                spec(2, 1, PrerequisiteGate::AllOf, &[3], &[], false),
                spec(3, 1, PrerequisiteGate::AllOf, &[1], &[], false),
            ]),
            Err(QuestDagError::CycleDetected)
        );
    }

    #[test]
    fn empty_dag_is_valid_and_deterministic() {
        let tracker = QuestObjectiveDagTracker::new(Vec::new()).expect("empty dag");
        assert!(tracker.is_empty());
        assert_eq!(tracker.len(), 0);
        assert!(tracker.active_objectives().is_empty());
        assert_eq!(tracker.progress(ObjectiveId(1)), None);
        assert_eq!(tracker.state_hash_hex().len(), 64);
    }

    #[test]
    fn saturating_count_and_non_active_errors() {
        let mut tracker = QuestObjectiveDagTracker::new(vec![
            spec(1, 5, PrerequisiteGate::AllOf, &[], &[], false),
            spec(2, 1, PrerequisiteGate::AllOf, &[1], &[], false),
        ])
        .expect("valid dag");

        assert_eq!(
            tracker.advance(ObjectiveId(999), 1),
            Err(QuestDagError::UnknownObjective(ObjectiveId(999)))
        );
        assert_eq!(
            tracker.advance(ObjectiveId(2), 1),
            Err(QuestDagError::NotActive(ObjectiveId(2)))
        );
        assert_eq!(
            tracker.fail_objective(ObjectiveId(2)),
            Err(QuestDagError::NotActive(ObjectiveId(2)))
        );

        assert_eq!(tracker.advance(ObjectiveId(1), 0), Ok(Vec::new()));
        assert_eq!(tracker.advance(ObjectiveId(1), 2), Ok(Vec::new()));
        assert_eq!(
            tracker.progress(ObjectiveId(1)),
            Some(ObjectiveProgress {
                id: ObjectiveId(1),
                state: ObjectiveState::Active,
                current_count: 2,
                target_count: 5,
            })
        );

        let changed = tracker
            .advance(ObjectiveId(1), u32::MAX)
            .expect("saturating advance");
        assert_eq!(changed, vec![ObjectiveId(1), ObjectiveId(2)]);
        assert_eq!(
            tracker.progress(ObjectiveId(1)),
            Some(ObjectiveProgress {
                id: ObjectiveId(1),
                state: ObjectiveState::Completed,
                current_count: 5,
                target_count: 5,
            })
        );
        assert_eq!(
            tracker.advance(ObjectiveId(1), 1),
            Err(QuestDagError::NotActive(ObjectiveId(1)))
        );
    }

    #[test]
    fn input_order_and_duplicate_edges_produce_identical_state_hash() {
        let specs_a = vec![
            spec(1, 2, PrerequisiteGate::AllOf, &[], &[], false),
            spec(2, 1, PrerequisiteGate::AllOf, &[1, 1], &[3, 3], false),
            spec(3, 1, PrerequisiteGate::AllOf, &[1], &[2], false),
            spec(4, 1, PrerequisiteGate::AnyOf, &[2, 3], &[], false),
        ];
        let specs_b = vec![
            spec(4, 1, PrerequisiteGate::AnyOf, &[3, 2], &[], false),
            spec(3, 1, PrerequisiteGate::AllOf, &[1], &[2], false),
            spec(1, 2, PrerequisiteGate::AllOf, &[], &[], false),
            spec(2, 1, PrerequisiteGate::AllOf, &[1], &[3], false),
        ];

        let mut a = QuestObjectiveDagTracker::new(specs_a).expect("dag a");
        let mut b = QuestObjectiveDagTracker::new(specs_b).expect("dag b");
        assert_eq!(a.state_hash(), b.state_hash());

        assert_eq!(a.advance(ObjectiveId(1), 2), b.advance(ObjectiveId(1), 2));
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.advance(ObjectiveId(2), 1), b.advance(ObjectiveId(2), 1));
        assert_eq!(a.state_hash(), b.state_hash());
    }
}
