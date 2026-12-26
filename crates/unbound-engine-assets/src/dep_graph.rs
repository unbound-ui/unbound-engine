use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use crate::error::AssetError;
use crate::loader::AssetLoader;
use crate::meta::AssetIndex;
use crate::scene::{PrefabAssetLoader, SceneAssetLoader};
use crate::uid::{AssetKind, AssetUid};

const COLOR_UNVISITED: u8 = 0;
const COLOR_VISITING: u8 = 1;
const COLOR_VISITED: u8 = 2;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImpactClosure {
    pub direct_roots: Vec<AssetUid>,
    pub transitive_dependents: Vec<AssetUid>,
    pub ordered_closure: Vec<AssetUid>,
}

impl ImpactClosure {
    #[must_use]
    pub fn len(&self) -> usize {
        self.ordered_closure.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered_closure.is_empty()
    }

    #[must_use]
    pub fn contains(&self, uid: AssetUid) -> bool {
        self.ordered_closure.contains(&uid)
    }
}

#[derive(Debug, Default, Clone)]
pub struct AssetDependencyGraph {
    nodes: BTreeSet<AssetUid>,
    forward: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
    reverse: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
    edge_count: usize,
    cached_topo: OnceLock<Result<Vec<AssetUid>, Vec<AssetUid>>>,
}

impl PartialEq for AssetDependencyGraph {
    fn eq(&self, other: &Self) -> bool {
        self.nodes == other.nodes && self.forward == other.forward && self.reverse == other.reverse
    }
}

impl Eq for AssetDependencyGraph {}

impl AssetDependencyGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn invalidate_cache(&mut self) {
        self.cached_topo = OnceLock::new();
    }

    fn cached_topological_result(&self) -> &Result<Vec<AssetUid>, Vec<AssetUid>> {
        self.cached_topo.get_or_init(|| {
            self.topological_sort_subset(&self.nodes).map_err(|err| match err {
                AssetError::DependencyCycle { chain } => chain,
                _ => Vec::new(),
            })
        })
    }

    pub fn register_node(&mut self, uid: AssetUid) {
        if self.nodes.insert(uid) {
            self.invalidate_cache();
        }
    }

    pub fn add_dependency(&mut self, dependent: AssetUid, dependency: AssetUid) -> bool {
        let mut changed = self.nodes.insert(dependent);
        changed |= self.nodes.insert(dependency);
        let inserted = self
            .forward
            .entry(dependent)
            .or_default()
            .insert(dependency);
        self.reverse
            .entry(dependency)
            .or_default()
            .insert(dependent);
        if inserted {
            self.edge_count += 1;
            changed = true;
        }
        if changed {
            self.invalidate_cache();
        }
        inserted
    }

    pub fn remove_dependency(&mut self, dependent: AssetUid, dependency: AssetUid) -> bool {
        let mut removed = false;
        if let Some(deps) = self.forward.get_mut(&dependent) {
            removed = deps.remove(&dependency);
            if deps.is_empty() {
                self.forward.remove(&dependent);
            }
        }
        if let Some(rev) = self.reverse.get_mut(&dependency) {
            rev.remove(&dependent);
            if rev.is_empty() {
                self.reverse.remove(&dependency);
            }
        }
        if removed {
            self.edge_count = self.edge_count.saturating_sub(1);
            self.invalidate_cache();
        }
        removed
    }

    pub fn remove_node(&mut self, uid: AssetUid) -> bool {
        if !self.nodes.remove(&uid) {
            return false;
        }
        if let Some(deps) = self.forward.remove(&uid) {
            self.edge_count = self.edge_count.saturating_sub(deps.len());
            for dep in deps {
                if let Some(rev) = self.reverse.get_mut(&dep) {
                    rev.remove(&uid);
                    if rev.is_empty() {
                        self.reverse.remove(&dep);
                    }
                }
            }
        }
        if let Some(dependents) = self.reverse.remove(&uid) {
            for dependent in dependents {
                if let Some(fwd) = self.forward.get_mut(&dependent) {
                    if fwd.remove(&uid) {
                        self.edge_count = self.edge_count.saturating_sub(1);
                    }
                    if fwd.is_empty() {
                        self.forward.remove(&dependent);
                    }
                }
            }
        }
        self.invalidate_cache();
        true
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
        self.forward.clear();
        self.reverse.clear();
        self.edge_count = 0;
        self.invalidate_cache();
    }

    #[must_use]
    pub fn contains_node(&self, uid: AssetUid) -> bool {
        self.nodes.contains(&uid)
    }

    #[must_use]
    pub fn all_nodes(&self) -> Vec<AssetUid> {
        self.nodes.iter().copied().collect()
    }

    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edge_count
    }

    #[must_use]
    pub(crate) fn dependencies_set(&self, uid: AssetUid) -> Option<&BTreeSet<AssetUid>> {
        self.forward.get(&uid)
    }

    #[must_use]
    pub fn dependencies_of(&self, uid: AssetUid) -> Vec<AssetUid> {
        self.forward
            .get(&uid)
            .map(|deps| deps.iter().copied().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn dependents_of(&self, uid: AssetUid) -> Vec<AssetUid> {
        self.reverse
            .get(&uid)
            .map(|rev| rev.iter().copied().collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn detect_cycle(&self) -> Option<Vec<AssetUid>> {
        if let Some(cached) = self.cached_topo.get() {
            return cached.as_ref().err().cloned();
        }
        self.detect_cycle_in_subset(&self.nodes)
    }

    #[must_use]
    pub fn detect_all_cycles(&self) -> Vec<Vec<AssetUid>> {
        self.detect_all_cycles_bounded(256)
    }

    #[must_use]
    pub fn detect_all_cycles_bounded(&self, max_cycles: usize) -> Vec<Vec<AssetUid>> {
        if self.nodes.is_empty() || max_cycles == 0 {
            return Vec::new();
        }

        let ordered_nodes: Vec<AssetUid> = self.nodes.iter().copied().collect();
        let node_count = ordered_nodes.len();

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        for (u_idx, &u_uid) in ordered_nodes.iter().enumerate() {
            if let Some(deps) = self.forward.get(&u_uid) {
                adj[u_idx].reserve(deps.len());
                for dep_uid in deps {
                    if let Ok(v_idx) = ordered_nodes.binary_search(dep_uid) {
                        adj[u_idx].push(v_idx);
                    }
                }
            }
        }

        let mut canonical_cycles: BTreeSet<Vec<AssetUid>> = BTreeSet::new();
        let mut stack: Vec<(usize, usize)> = Vec::with_capacity(node_count);
        let mut path: Vec<usize> = Vec::with_capacity(node_count);
        let mut on_path: Vec<bool> = vec![false; node_count];

        for start in 0..node_count {
            if canonical_cycles.len() >= max_cycles {
                break;
            }
            if adj[start].contains(&start) {
                canonical_cycles.insert(vec![ordered_nodes[start], ordered_nodes[start]]);
                if canonical_cycles.len() >= max_cycles {
                    break;
                }
            }

            stack.clear();
            path.clear();
            on_path.fill(false);
            stack.push((start, 0));
            path.push(start);
            on_path[start] = true;

            while let Some((u, edge_idx)) = stack.last_mut() {
                let u_val = *u;
                if *edge_idx >= adj[u_val].len() {
                    stack.pop();
                    path.pop();
                    on_path[u_val] = false;
                    continue;
                }
                let v = adj[u_val][*edge_idx];
                *edge_idx += 1;

                if v < start {
                    continue;
                }
                if v == start {
                    if path.len() > 1 {
                        let mut cycle: Vec<AssetUid> =
                            path.iter().map(|&idx| ordered_nodes[idx]).collect();
                        cycle.push(ordered_nodes[start]);
                        canonical_cycles.insert(cycle);
                        if canonical_cycles.len() >= max_cycles {
                            break;
                        }
                    }
                    continue;
                }
                if !on_path[v] {
                    on_path[v] = true;
                    path.push(v);
                    stack.push((v, 0));
                }
            }
        }

        canonical_cycles.into_iter().collect()
    }

    pub fn validate_acyclic(&self) -> Result<(), AssetError> {
        match self.cached_topological_result() {
            Ok(_) => Ok(()),
            Err(chain) => Err(AssetError::DependencyCycle {
                chain: chain.clone(),
            }),
        }
    }

    pub fn topological_order(&self) -> Result<Vec<AssetUid>, AssetError> {
        match self.cached_topological_result() {
            Ok(ordered) => Ok(ordered.clone()),
            Err(chain) => Err(AssetError::DependencyCycle {
                chain: chain.clone(),
            }),
        }
    }

    pub fn impact_closure(&self, changed: &[AssetUid]) -> Result<ImpactClosure, AssetError> {
        let mut closure = BTreeSet::new();
        for &uid in changed {
            if self.nodes.contains(&uid) {
                closure.insert(uid);
            }
        }
        if closure.is_empty() {
            return Ok(ImpactClosure::default());
        }

        let direct_roots: Vec<AssetUid> = closure.iter().copied().collect();
        let mut queue: VecDeque<AssetUid> = direct_roots.iter().copied().collect();
        while let Some(curr) = queue.pop_front() {
            if let Some(dependents) = self.reverse.get(&curr) {
                for &dep in dependents {
                    if closure.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        let ordered_closure = self.topological_sort_subset(&closure)?;
        let transitive_dependents = ordered_closure
            .iter()
            .copied()
            .filter(|uid| direct_roots.binary_search(uid).is_err())
            .collect();

        Ok(ImpactClosure {
            direct_roots,
            transitive_dependents,
            ordered_closure,
        })
    }

    pub fn topological_load_order(
        &self,
        targets: &[AssetUid],
    ) -> Result<Vec<AssetUid>, AssetError> {
        let mut required = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &uid in targets {
            if self.nodes.contains(&uid) && required.insert(uid) {
                queue.push_back(uid);
            }
        }
        if required.is_empty() {
            return Ok(Vec::new());
        }

        while let Some(curr) = queue.pop_front() {
            if let Some(deps) = self.forward.get(&curr) {
                for &dep in deps {
                    if required.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        self.topological_sort_subset(&required)
    }

    #[must_use]
    pub fn find_orphan_assets(&self, entry_points: &[AssetUid]) -> Vec<AssetUid> {
        let mut reachable = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &entry in entry_points {
            if self.nodes.contains(&entry) && reachable.insert(entry) {
                queue.push_back(entry);
            }
        }

        while let Some(curr) = queue.pop_front() {
            if let Some(deps) = self.forward.get(&curr) {
                for &dep in deps {
                    if reachable.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        self.nodes.difference(&reachable).copied().collect()
    }

    pub fn affected_dependents(&self, changed: AssetUid) -> Result<Vec<AssetUid>, AssetError> {
        self.affected_dependents_batch(&[changed])
    }

    pub fn affected_dependents_batch(
        &self,
        changed: &[AssetUid],
    ) -> Result<Vec<AssetUid>, AssetError> {
        let mut seeds = BTreeSet::new();
        for &uid in changed {
            if self.nodes.contains(&uid) {
                seeds.insert(uid);
            }
        }
        if seeds.is_empty() {
            return Ok(Vec::new());
        }

        let mut affected = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &seed in &seeds {
            if let Some(dependents) = self.reverse.get(&seed) {
                for &dep in dependents {
                    if affected.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        while let Some(curr) = queue.pop_front() {
            if let Some(dependents) = self.reverse.get(&curr) {
                for &dep in dependents {
                    if affected.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        let mut closure = seeds;
        closure.extend(affected.iter().copied());
        if let Some(chain) = self.detect_cycle_in_subset(&closure) {
            return Err(AssetError::DependencyCycle { chain });
        }

        self.topological_sort_subset(&affected)
    }

    pub fn invalidation_order(&self, changed: &[AssetUid]) -> Result<Vec<AssetUid>, AssetError> {
        let mut closure = BTreeSet::new();
        let mut queue = VecDeque::new();
        for &uid in changed {
            if self.nodes.contains(&uid) && closure.insert(uid) {
                queue.push_back(uid);
            }
        }
        if closure.is_empty() {
            return Ok(Vec::new());
        }

        while let Some(curr) = queue.pop_front() {
            if let Some(dependents) = self.reverse.get(&curr) {
                for &dep in dependents {
                    if closure.insert(dep) {
                        queue.push_back(dep);
                    }
                }
            }
        }

        self.topological_sort_subset(&closure)
    }

    pub fn from_directory(root: &Path, index: &AssetIndex) -> Result<Self, AssetError> {
        let mut graph = Self::new();
        for record in index.iter() {
            graph.register_node(record.uid);
        }

        for record in index.iter() {
            match record.kind {
                AssetKind::Scene => {
                    let full = root.join(&record.path);
                    let bytes =
                        fs::read(&full).map_err(|err| AssetError::io(&record.path, &err))?;
                    let scene = SceneAssetLoader.load(&bytes, &record.meta)?;
                    for instance in &scene.prefab_instances {
                        let target = index.resolve(&instance.prefab)?;
                        graph.add_dependency(record.uid, target.uid);
                    }
                }
                AssetKind::Prefab => {
                    let full = root.join(&record.path);
                    let bytes =
                        fs::read(&full).map_err(|err| AssetError::io(&record.path, &err))?;
                    let prefab = PrefabAssetLoader.load(&bytes, &record.meta)?;
                    for nested in &prefab.nested_prefabs {
                        let target = index.resolve(&nested.prefab)?;
                        graph.add_dependency(record.uid, target.uid);
                    }
                }
                _ => {}
            }
        }

        Ok(graph)
    }

    fn detect_cycle_in_subset(&self, subset: &BTreeSet<AssetUid>) -> Option<Vec<AssetUid>> {
        if subset.is_empty() {
            return None;
        }

        let ordered_nodes: Vec<AssetUid> = subset.iter().copied().collect();
        let node_count = ordered_nodes.len();

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        for (u_idx, &u_uid) in ordered_nodes.iter().enumerate() {
            if let Some(deps) = self.forward.get(&u_uid) {
                adj[u_idx].reserve(deps.len());
                for dep_uid in deps {
                    if let Ok(v_idx) = ordered_nodes.binary_search(dep_uid) {
                        adj[u_idx].push(v_idx);
                    }
                }
            }
        }

        let mut color = vec![COLOR_UNVISITED; node_count];
        let mut path: Vec<usize> = Vec::new();
        let mut pos_in_path: Vec<Option<usize>> = vec![None; node_count];
        let mut next_edge: Vec<usize> = vec![0; node_count];

        for start in 0..node_count {
            if color[start] != COLOR_UNVISITED {
                continue;
            }
            color[start] = COLOR_VISITING;
            pos_in_path[start] = Some(path.len());
            path.push(start);

            while let Some(&u) = path.last() {
                if next_edge[u] < adj[u].len() {
                    let v = adj[u][next_edge[u]];
                    next_edge[u] += 1;
                    match color[v] {
                        COLOR_UNVISITED => {
                            color[v] = COLOR_VISITING;
                            pos_in_path[v] = Some(path.len());
                            path.push(v);
                        }
                        COLOR_VISITING => {
                            let cycle_start = pos_in_path[v].unwrap_or(0);
                            let mut chain: Vec<AssetUid> = path[cycle_start..]
                                .iter()
                                .map(|&idx| ordered_nodes[idx])
                                .collect();
                            chain.push(ordered_nodes[v]);
                            return Some(chain);
                        }
                        _ => {}
                    }
                } else {
                    color[u] = COLOR_VISITED;
                    pos_in_path[u] = None;
                    path.pop();
                }
            }
        }

        None
    }

    fn topological_sort_subset(
        &self,
        subset: &BTreeSet<AssetUid>,
    ) -> Result<Vec<AssetUid>, AssetError> {
        if subset.is_empty() {
            return Ok(Vec::new());
        }

        let ordered_nodes: Vec<AssetUid> = subset.iter().copied().collect();
        let node_count = ordered_nodes.len();
        let mut in_degree = vec![0_usize; node_count];
        let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();

        for (idx, &uid) in ordered_nodes.iter().enumerate() {
            let deg = self.forward.get(&uid).map_or(0, |deps| {
                deps.iter()
                    .filter(|dep| ordered_nodes.binary_search(dep).is_ok())
                    .count()
            });
            in_degree[idx] = deg;
            if deg == 0 {
                ready.push(Reverse(idx));
            }
        }

        let mut ordered = Vec::with_capacity(node_count);
        while let Some(Reverse(u_idx)) = ready.pop() {
            let u = ordered_nodes[u_idx];
            ordered.push(u);
            if let Some(dependents) = self.reverse.get(&u) {
                for v in dependents {
                    if let Ok(v_idx) = ordered_nodes.binary_search(v) {
                        in_degree[v_idx] = in_degree[v_idx].saturating_sub(1);
                        if in_degree[v_idx] == 0 {
                            ready.push(Reverse(v_idx));
                        }
                    }
                }
            }
        }

        if ordered.len() < node_count {
            let chain = self
                .detect_cycle_in_subset(subset)
                .unwrap_or(ordered_nodes);
            return Err(AssetError::DependencyCycle { chain });
        }

        Ok(ordered)
    }
}

#[cfg(test)]
mod tests {
    use super::AssetDependencyGraph;
    use crate::error::AssetError;
    use crate::uid::AssetUid;

    #[test]
    fn diamond_dependency_reverse_invalidation_deduplicates_and_preserves_topo_order() {
        let leaf = AssetUid::from_u128(1);
        let mid_a = AssetUid::from_u128(2);
        let mid_b = AssetUid::from_u128(3);
        let scene = AssetUid::from_u128(4);
        let unrelated = AssetUid::from_u128(5);

        let mut graph = AssetDependencyGraph::new();
        graph.register_node(unrelated);
        graph.add_dependency(scene, mid_a);
        graph.add_dependency(scene, mid_b);
        graph.add_dependency(scene, leaf);
        graph.add_dependency(mid_a, leaf);
        graph.add_dependency(mid_b, leaf);

        assert_eq!(graph.node_count(), 5);
        assert_eq!(graph.edge_count(), 5);
        assert!(graph.validate_acyclic().is_ok());

        let affected = graph
            .affected_dependents(leaf)
            .expect("acyclic diamond should succeed");
        assert_eq!(affected, vec![mid_a, mid_b, scene]);

        let invalidation = graph
            .invalidation_order(&[leaf])
            .expect("invalidation order should succeed");
        assert_eq!(invalidation, vec![leaf, mid_a, mid_b, scene]);

        let closure = graph
            .impact_closure(&[leaf])
            .expect("impact closure should succeed");
        assert_eq!(closure.direct_roots, vec![leaf]);
        assert_eq!(closure.transitive_dependents, vec![mid_a, mid_b, scene]);
        assert_eq!(closure.ordered_closure, vec![leaf, mid_a, mid_b, scene]);
        assert!(!closure.contains(unrelated));

        let load_order = graph
            .topological_load_order(&[scene])
            .expect("load order should succeed");
        assert_eq!(load_order, vec![leaf, mid_a, mid_b, scene]);

        let orphans = graph.find_orphan_assets(&[scene]);
        assert_eq!(orphans, vec![unrelated]);
    }

    #[test]
    fn cycle_detection_handles_self_loop_and_multi_node_cycle() {
        let a = AssetUid::from_u128(10);
        let b = AssetUid::from_u128(20);
        let c = AssetUid::from_u128(30);

        let mut self_loop = AssetDependencyGraph::new();
        self_loop.add_dependency(a, a);
        assert_eq!(self_loop.detect_cycle(), Some(vec![a, a]));
        assert!(matches!(
            self_loop.affected_dependents(a),
            Err(AssetError::DependencyCycle { .. })
        ));

        let mut tri_cycle = AssetDependencyGraph::new();
        tri_cycle.add_dependency(a, b);
        tri_cycle.add_dependency(b, c);
        tri_cycle.add_dependency(c, a);
        let cycle = tri_cycle.detect_cycle().expect("cycle must be detected");
        assert_eq!(cycle.first(), cycle.last());
        assert_eq!(cycle.len(), 4);
        assert!(matches!(
            tri_cycle.topological_order(),
            Err(AssetError::DependencyCycle { .. })
        ));
        assert!(matches!(
            tri_cycle.impact_closure(&[a]),
            Err(AssetError::DependencyCycle { .. })
        ));
        assert!(matches!(
            tri_cycle.topological_load_order(&[a]),
            Err(AssetError::DependencyCycle { .. })
        ));
    }

    #[test]
    fn remove_dependency_and_remove_node_keep_forward_and_reverse_consistent() {
        let a = AssetUid::from_u128(1);
        let b = AssetUid::from_u128(2);
        let c = AssetUid::from_u128(3);

        let mut graph = AssetDependencyGraph::new();
        graph.add_dependency(a, b);
        graph.add_dependency(b, c);
        assert_eq!(graph.edge_count(), 2);

        assert!(graph.remove_dependency(a, b));
        assert!(!graph.remove_dependency(a, b));
        assert_eq!(graph.edge_count(), 1);
        assert!(graph.dependents_of(b).is_empty());

        assert!(graph.remove_node(b));
        assert!(!graph.contains_node(b));
        assert_eq!(graph.edge_count(), 0);
        assert!(graph.dependents_of(c).is_empty());
    }
}
