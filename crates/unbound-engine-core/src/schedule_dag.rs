use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::Blake3Hasher;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ScheduleTieBreak {
    #[default]
    Lexicographical,
    RegistrationOrder,
}

impl ScheduleTieBreak {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lexicographical => "Lexicographical",
            Self::RegistrationOrder => "RegistrationOrder",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleDagError {
    EmptySystemName,
    DuplicateSystem {
        name: String,
    },
    MissingDependencyNode {
        from: String,
        to: String,
        missing: String,
    },
    SelfDependency {
        system: String,
    },
    CycleDetected {
        cycle: Vec<String>,
    },
}

impl fmt::Display for ScheduleDagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySystemName => write!(f, "schedule DAG system name must not be empty"),
            Self::DuplicateSystem { name } => {
                write!(f, "duplicate system '{name}' in schedule DAG")
            }
            Self::MissingDependencyNode { from, to, missing } => write!(
                f,
                "dependency '{from}' -> '{to}' references unregistered system '{missing}'"
            ),
            Self::SelfDependency { system } => {
                write!(f, "self-dependency detected on system '{system}'")
            }
            Self::CycleDetected { cycle } => {
                write!(f, "cycle detected in schedule DAG: {}", cycle.join(" -> "))
            }
        }
    }
}

impl std::error::Error for ScheduleDagError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScheduleNodeMeta {
    order: i32,
    registration_index: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct TieBreakKey<'a> {
    order: i32,
    registration_rank: usize,
    name: &'a str,
}

impl<'a> TieBreakKey<'a> {
    const fn new(name: &'a str, meta: ScheduleNodeMeta, tie_break: ScheduleTieBreak) -> Self {
        let registration_rank = match tie_break {
            ScheduleTieBreak::Lexicographical => 0,
            ScheduleTieBreak::RegistrationOrder => meta.registration_index,
        };
        Self {
            order: meta.order,
            registration_rank,
            name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleWave {
    pub depth: usize,
    pub systems: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulePlan {
    pub tie_break: ScheduleTieBreak,
    pub ordered_systems: Vec<String>,
    pub waves: Vec<ScheduleWave>,
    pub deduplicated_edges: usize,
}

impl SchedulePlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered_systems.is_empty()
    }

    #[must_use]
    pub fn system_count(&self) -> usize {
        self.ordered_systems.len()
    }

    #[must_use]
    pub fn wave_count(&self) -> usize {
        self.waves.len()
    }

    #[must_use]
    pub fn max_parallelism(&self) -> usize {
        self.waves
            .iter()
            .map(|wave| wave.systems.len())
            .max()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn wave_for_system(&self, name: &str) -> Option<usize> {
        self.waves.iter().find_map(|wave| {
            wave.systems
                .iter()
                .any(|item| item == name)
                .then_some(wave.depth)
        })
    }

    #[must_use]
    pub fn plan_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(self.tie_break.as_str());
        hasher.write_u64(self.ordered_systems.len() as u64);
        for name in &self.ordered_systems {
            hasher.write_str(name);
        }
        hasher.write_u64(self.waves.len() as u64);
        for wave in &self.waves {
            hasher.write_u64(wave.depth as u64);
            hasher.write_u64(wave.systems.len() as u64);
            for name in &wave.systems {
                hasher.write_str(name);
            }
        }
        hasher.finalize()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleDag {
    nodes: BTreeMap<String, ScheduleNodeMeta>,
    edges: BTreeSet<(String, String)>,
    next_registration_index: usize,
    deduplicated_edges: usize,
}

impl ScheduleDag {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_system(&mut self, name: impl Into<String>) -> Result<&mut Self, ScheduleDagError> {
        self.add_system_with_order(name, 0)
    }

    pub fn add_system_with_order(
        &mut self,
        name: impl Into<String>,
        order: i32,
    ) -> Result<&mut Self, ScheduleDagError> {
        let name = name.into();
        if name.is_empty() {
            return Err(ScheduleDagError::EmptySystemName);
        }
        if self.nodes.contains_key(&name) {
            return Err(ScheduleDagError::DuplicateSystem { name });
        }
        let registration_index = self.next_registration_index;
        self.next_registration_index = self.next_registration_index.saturating_add(1);
        self.nodes.insert(
            name,
            ScheduleNodeMeta {
                order,
                registration_index,
            },
        );
        Ok(self)
    }

    pub fn add_dependency(&mut self, before: impl Into<String>, after: impl Into<String>) -> bool {
        let inserted = self.edges.insert((before.into(), after.into()));
        if !inserted {
            self.deduplicated_edges = self.deduplicated_edges.saturating_add(1);
        }
        inserted
    }

    pub fn add_edge(&mut self, before: impl Into<String>, after: impl Into<String>) -> &mut Self {
        let _ = self.add_dependency(before, after);
        self
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    #[must_use]
    pub const fn deduplicated_edge_count(&self) -> usize {
        self.deduplicated_edges
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[must_use]
    pub fn contains_system(&self, name: &str) -> bool {
        self.nodes.contains_key(name)
    }

    #[must_use]
    pub fn contains_edge(&self, before: &str, after: &str) -> bool {
        self.edges
            .contains(&(before.to_string(), after.to_string()))
    }

    pub fn compile(&self) -> Result<SchedulePlan, ScheduleDagError> {
        self.compile_with_tie_break(ScheduleTieBreak::Lexicographical)
    }

    pub fn compile_with_tie_break(
        &self,
        tie_break: ScheduleTieBreak,
    ) -> Result<SchedulePlan, ScheduleDagError> {
        for (before, after) in &self.edges {
            if !self.nodes.contains_key(before) {
                return Err(ScheduleDagError::MissingDependencyNode {
                    from: before.clone(),
                    to: after.clone(),
                    missing: before.clone(),
                });
            }
            if !self.nodes.contains_key(after) {
                return Err(ScheduleDagError::MissingDependencyNode {
                    from: before.clone(),
                    to: after.clone(),
                    missing: after.clone(),
                });
            }
            if before == after {
                return Err(ScheduleDagError::SelfDependency {
                    system: before.clone(),
                });
            }
        }

        if self.nodes.is_empty() {
            return Ok(SchedulePlan {
                tie_break,
                ordered_systems: Vec::new(),
                waves: Vec::new(),
                deduplicated_edges: self.deduplicated_edges,
            });
        }

        let mut outgoing: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut depths: BTreeMap<&str, usize> = BTreeMap::new();

        for name in self.nodes.keys() {
            outgoing.insert(name.as_str(), Vec::new());
            in_degree.insert(name.as_str(), 0);
            depths.insert(name.as_str(), 0);
        }

        for (before, after) in &self.edges {
            if let Some(adj) = outgoing.get_mut(before.as_str()) {
                adj.push(after.as_str());
            }
            if let Some(deg) = in_degree.get_mut(after.as_str()) {
                *deg = deg.saturating_add(1);
            }
        }

        let mut ready: BTreeSet<TieBreakKey<'_>> = BTreeSet::new();
        for (name, &meta) in &self.nodes {
            if in_degree.get(name.as_str()).copied().unwrap_or(0) == 0 {
                ready.insert(TieBreakKey::new(name.as_str(), meta, tie_break));
            }
        }

        let mut ordered_systems = Vec::with_capacity(self.nodes.len());
        while let Some(current) = ready.pop_first() {
            let current_name = current.name;
            ordered_systems.push(current_name.to_string());
            let current_depth = depths.get(current_name).copied().unwrap_or(0);

            if let Some(neighbors) = outgoing.get(current_name) {
                for &next in neighbors {
                    let candidate_depth = current_depth.saturating_add(1);
                    if let Some(next_depth) = depths.get_mut(next)
                        && candidate_depth > *next_depth
                    {
                        *next_depth = candidate_depth;
                    }
                    if let Some(deg) = in_degree.get_mut(next) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0
                            && let Some(&meta) = self.nodes.get(next)
                        {
                            ready.insert(TieBreakKey::new(next, meta, tie_break));
                        }
                    }
                }
            }
        }

        if ordered_systems.len() < self.nodes.len() {
            let cycle = find_canonical_cycle(&in_degree, &outgoing);
            return Err(ScheduleDagError::CycleDetected { cycle });
        }

        let mut grouped: BTreeMap<usize, Vec<TieBreakKey<'_>>> = BTreeMap::new();
        for (name, &meta) in &self.nodes {
            let depth = depths.get(name.as_str()).copied().unwrap_or(0);
            grouped.entry(depth).or_default().push(TieBreakKey::new(
                name.as_str(),
                meta,
                tie_break,
            ));
        }

        let mut waves = Vec::with_capacity(grouped.len());
        for (depth, mut keys) in grouped {
            keys.sort();
            let systems = keys.into_iter().map(|key| key.name.to_string()).collect();
            waves.push(ScheduleWave { depth, systems });
        }

        Ok(SchedulePlan {
            tie_break,
            ordered_systems,
            waves,
            deduplicated_edges: self.deduplicated_edges,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Unvisited,
    Visiting,
    Visited,
}

fn find_canonical_cycle(
    in_degree: &BTreeMap<&str, usize>,
    outgoing: &BTreeMap<&str, Vec<&str>>,
) -> Vec<String> {
    let residual: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&name, &deg)| (deg > 0).then_some(name))
        .collect();

    let mut state: BTreeMap<&str, VisitState> = residual
        .iter()
        .map(|&name| (name, VisitState::Unvisited))
        .collect();
    let mut stack: Vec<&str> = Vec::new();

    for &start in &residual {
        if state.get(start).copied().unwrap_or(VisitState::Visited) != VisitState::Unvisited {
            continue;
        }
        if let Some(raw_cycle) = dfs_cycle(start, &residual, outgoing, &mut state, &mut stack) {
            return canonicalize_cycle(&raw_cycle);
        }
    }

    Vec::new()
}

fn dfs_cycle<'a>(
    node: &'a str,
    residual: &BTreeSet<&'a str>,
    outgoing: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, VisitState>,
    stack: &mut Vec<&'a str>,
) -> Option<Vec<&'a str>> {
    state.insert(node, VisitState::Visiting);
    stack.push(node);

    if let Some(neighbors) = outgoing.get(node) {
        for &next in neighbors {
            if !residual.contains(next) {
                continue;
            }
            match state.get(next).copied().unwrap_or(VisitState::Unvisited) {
                VisitState::Visiting => {
                    if let Some(pos) = stack.iter().position(|&item| item == next) {
                        return Some(stack[pos..].to_vec());
                    }
                }
                VisitState::Unvisited => {
                    if let Some(found) = dfs_cycle(next, residual, outgoing, state, stack) {
                        return Some(found);
                    }
                }
                VisitState::Visited => {}
            }
        }
    }

    let _ = stack.pop();
    state.insert(node, VisitState::Visited);
    None
}

fn canonicalize_cycle(raw_cycle: &[&str]) -> Vec<String> {
    if raw_cycle.is_empty() {
        return Vec::new();
    }
    let mut min_index = 0_usize;
    for (idx, &name) in raw_cycle.iter().enumerate().skip(1) {
        if name < raw_cycle[min_index] {
            min_index = idx;
        }
    }
    let mut result = Vec::with_capacity(raw_cycle.len().saturating_add(1));
    for &name in &raw_cycle[min_index..] {
        result.push(name.to_string());
    }
    for &name in &raw_cycle[..min_index] {
        result.push(name.to_string());
    }
    result.push(raw_cycle[min_index].to_string());
    result
}

#[cfg(test)]
mod tests {
    use super::{ScheduleDag, ScheduleDagError, ScheduleTieBreak};

    #[test]
    fn empty_dag_compiles_to_empty_plan() {
        let dag = ScheduleDag::new();
        assert!(dag.is_empty());
        let plan = dag.compile().expect("empty dag compiles");
        assert!(plan.is_empty());
        assert_eq!(plan.system_count(), 0);
        assert_eq!(plan.wave_count(), 0);
        assert_eq!(plan.max_parallelism(), 0);
        assert_eq!(plan.wave_for_system("missing"), None);
    }

    #[test]
    fn diamond_dag_produces_expected_waves_and_order() {
        let mut dag = ScheduleDag::new();
        dag.add_system("input").expect("add input");
        dag.add_system("physics").expect("add physics");
        dag.add_system("ai").expect("add ai");
        dag.add_system("render").expect("add render");
        dag.add_edge("input", "physics")
            .add_edge("input", "ai")
            .add_edge("physics", "render")
            .add_edge("ai", "render");

        let plan = dag.compile().expect("diamond compiles");
        assert_eq!(
            plan.ordered_systems,
            vec!["input", "ai", "physics", "render"]
        );
        assert_eq!(plan.wave_count(), 3);
        assert_eq!(plan.waves[0].systems, vec!["input"]);
        assert_eq!(plan.waves[1].systems, vec!["ai", "physics"]);
        assert_eq!(plan.waves[2].systems, vec!["render"]);
        assert_eq!(plan.max_parallelism(), 2);
        assert_eq!(plan.wave_for_system("input"), Some(0));
        assert_eq!(plan.wave_for_system("ai"), Some(1));
        assert_eq!(plan.wave_for_system("physics"), Some(1));
        assert_eq!(plan.wave_for_system("render"), Some(2));
    }

    #[test]
    fn registration_order_tie_break_preserves_insertion_order() {
        let mut dag = ScheduleDag::new();
        dag.add_system("zeta").expect("add zeta");
        dag.add_system("alpha").expect("add alpha");
        dag.add_system("middle").expect("add middle");

        let lex = dag
            .compile_with_tie_break(ScheduleTieBreak::Lexicographical)
            .expect("lex");
        assert_eq!(lex.ordered_systems, vec!["alpha", "middle", "zeta"]);

        let reg = dag
            .compile_with_tie_break(ScheduleTieBreak::RegistrationOrder)
            .expect("reg");
        assert_eq!(reg.ordered_systems, vec!["zeta", "alpha", "middle"]);
        assert_eq!(reg.waves.len(), 1);
        assert_eq!(reg.waves[0].systems, vec!["zeta", "alpha", "middle"]);
    }

    #[test]
    fn duplicate_system_and_empty_name_are_rejected_while_duplicate_edges_deduplicate() {
        let mut dag = ScheduleDag::new();
        assert_eq!(
            dag.add_system("").expect_err("empty name"),
            ScheduleDagError::EmptySystemName
        );
        dag.add_system("a").expect("add a");
        dag.add_system("b").expect("add b");
        assert_eq!(
            dag.add_system("a").expect_err("duplicate"),
            ScheduleDagError::DuplicateSystem {
                name: "a".to_string()
            }
        );

        assert!(dag.add_dependency("a", "b"));
        assert!(!dag.add_dependency("a", "b"));
        assert_eq!(dag.edge_count(), 1);
        assert_eq!(dag.deduplicated_edge_count(), 1);
        assert!(dag.contains_edge("a", "b"));

        let plan = dag.compile().expect("compiles");
        assert_eq!(plan.deduplicated_edges, 1);
        assert_eq!(plan.ordered_systems, vec!["a", "b"]);
    }

    #[test]
    fn missing_nodes_self_loops_and_cycles_produce_clear_diagnostics() {
        let mut missing_dag = ScheduleDag::new();
        missing_dag.add_system("a").expect("add a");
        missing_dag.add_edge("a", "ghost");
        let missing_err = missing_dag.compile().expect_err("missing node");
        assert_eq!(
            missing_err,
            ScheduleDagError::MissingDependencyNode {
                from: "a".to_string(),
                to: "ghost".to_string(),
                missing: "ghost".to_string(),
            }
        );
        assert!(missing_err.to_string().contains("ghost"));

        let mut self_dag = ScheduleDag::new();
        self_dag.add_system("solo").expect("add solo");
        self_dag.add_edge("solo", "solo");
        let self_err = self_dag.compile().expect_err("self loop");
        assert_eq!(
            self_err,
            ScheduleDagError::SelfDependency {
                system: "solo".to_string()
            }
        );
        assert!(self_err.to_string().contains("solo"));

        let mut cycle_dag = ScheduleDag::new();
        cycle_dag.add_system("c").expect("add c");
        cycle_dag.add_system("a").expect("add a");
        cycle_dag.add_system("b").expect("add b");
        cycle_dag
            .add_edge("c", "a")
            .add_edge("a", "b")
            .add_edge("b", "c");
        let cycle_err = cycle_dag.compile().expect_err("cycle");
        assert_eq!(
            cycle_err,
            ScheduleDagError::CycleDetected {
                cycle: vec![
                    "a".to_string(),
                    "b".to_string(),
                    "c".to_string(),
                    "a".to_string(),
                ]
            }
        );
        assert!(cycle_err.to_string().contains("a -> b -> c -> a"));
    }
}
