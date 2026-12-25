//! Deterministic asset dependency graph and reverse invalidation index.
//!
//! Pure CPU, headless, and 100% deterministic (`BTreeMap` / `BTreeSet` only; no `HashMap`,
//! `HashSet`, or wall-clock time):
//! - Edge semantics: `add_dependency(dependent, dependency)` records that `dependent` depends on
//!   `dependency` (for example, a scene depends on a prefab, or a parent prefab depends on a child
//!   prefab).
//! - When `dependency` changes, the reverse invalidation index computes all transitively affected
//!   dependents in deterministic topological order (lower-level dependencies before higher-level
//!   dependents) with diamond dependency deduplication.
//! - Built-in deterministic three-color iterative DFS provides `O(V + E)` cycle detection and
//!   returns the closed cycle chain on error.
//! - Supports minimal reverse impact closure (`impact_closure`), minimal forward topological load
//!   ordering (`topological_load_order`), and unreachable orphan asset discovery
//!   (`find_orphan_assets`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

use crate::error::AssetError;
use crate::loader::AssetLoader;
use crate::meta::AssetIndex;
use crate::scene::{PrefabAssetLoader, SceneAssetLoader};
use crate::uid::{AssetKind, AssetUid};

const COLOR_UNVISITED: u8 = 0;
const COLOR_VISITING: u8 = 1;
const COLOR_VISITED: u8 = 2;

/// Deterministic reverse impact analysis closure for a set of changed assets.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ImpactClosure {
    /// Changed root assets present in the graph, deduplicated and sorted ascending by [`AssetUid`].
    pub direct_roots: Vec<AssetUid>,
    /// Downstream assets transitively affected via reverse dependency edges (excluding
    /// `direct_roots`), ordered topologically (dependencies before dependents).
    pub transitive_dependents: Vec<AssetUid>,
    /// Minimal closed reverse impact set (`direct_roots` ∪ `transitive_dependents`), ordered
    /// topologically (dependencies before dependents).
    pub ordered_closure: Vec<AssetUid>,
}

impl ImpactClosure {
    /// Returns the total number of assets in the minimal impact closure.
    #[must_use]
    pub fn len(&self) -> usize {
        self.ordered_closure.len()
    }

    /// Returns `true` when no registered assets are impacted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ordered_closure.is_empty()
    }

    /// Returns `true` if `uid` belongs to this impact closure.
    #[must_use]
    pub fn contains(&self, uid: AssetUid) -> bool {
        self.ordered_closure.contains(&uid)
    }
}

/// Deterministic asset dependency graph with reverse invalidation index.
///
/// Backed exclusively by `BTreeMap` and `BTreeSet` so traversal and topological outputs are
/// identical regardless of edge insertion order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AssetDependencyGraph {
    nodes: BTreeSet<AssetUid>,
    /// Forward dependency adjacency: `dependent -> {dependencies}`.
    forward: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
    /// Reverse invalidation index: `dependency -> {dependents}`.
    reverse: BTreeMap<AssetUid, BTreeSet<AssetUid>>,
}

impl AssetDependencyGraph {
    /// Creates an empty dependency graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an asset node (including isolated nodes with no edges).
    pub fn register_node(&mut self, uid: AssetUid) {
        self.nodes.insert(uid);
    }

    /// Registers a directed dependency edge: `dependent` depends on `dependency`.
    ///
    /// Returns `true` if the edge was newly inserted, or `false` if it already existed.
    pub fn add_dependency(&mut self, dependent: AssetUid, dependency: AssetUid) -> bool {
        self.nodes.insert(dependent);
        self.nodes.insert(dependency);
        let inserted = self
            .forward
            .entry(dependent)
            .or_default()
            .insert(dependency);
        self.reverse
            .entry(dependency)
            .or_default()
            .insert(dependent);
        inserted
    }

    /// Removes a previously registered dependency edge.
    ///
    /// Returns `true` if the edge existed and was removed. Both endpoint nodes remain registered.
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
        removed
    }

    /// Removes a node along with all incident forward and reverse edges.
    pub fn remove_node(&mut self, uid: AssetUid) -> bool {
        if !self.nodes.remove(&uid) {
            return false;
        }
        if let Some(deps) = self.forward.remove(&uid) {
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
                    fwd.remove(&uid);
                    if fwd.is_empty() {
                        self.forward.remove(&dependent);
                    }
                }
            }
        }
        true
    }

    /// Clears all nodes and dependency edges from the graph.
    pub fn clear(&mut self) {
        self.nodes.clear();
        self.forward.clear();
        self.reverse.clear();
    }

    /// Returns `true` if `uid` is registered in the graph.
    #[must_use]
    pub fn contains_node(&self, uid: AssetUid) -> bool {
        self.nodes.contains(&uid)
    }

    /// Returns all registered asset nodes in ascending [`AssetUid`] order.
    #[must_use]
    pub fn all_nodes(&self) -> Vec<AssetUid> {
        self.nodes.iter().copied().collect()
    }

    /// Returns the total number of registered asset nodes.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the total number of registered dependency edges.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.forward.values().map(BTreeSet::len).sum()
    }

    /// Returns the direct dependencies of `uid` in ascending `AssetUid` order.
    #[must_use]
    pub fn dependencies_of(&self, uid: AssetUid) -> Vec<AssetUid> {
        self.forward
            .get(&uid)
            .map(|deps| deps.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Returns the direct dependents of `uid` in ascending `AssetUid` order.
    #[must_use]
    pub fn dependents_of(&self, uid: AssetUid) -> Vec<AssetUid> {
        self.reverse
            .get(&uid)
            .map(|rev| rev.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Runs deterministic `O(V + E)` three-color DFS cycle detection.
    ///
    /// If a cycle exists, returns the closed [`AssetUid`] chain (with matching first and last
    /// elements, e.g. `[A, B, A]`); otherwise returns `None`.
    #[must_use]
    pub fn detect_cycle(&self) -> Option<Vec<AssetUid>> {
        self.detect_cycle_in_subset(&self.nodes)
    }

    /// Validates that the graph is acyclic, returning [`AssetError::DependencyCycle`] if not.
    pub fn validate_acyclic(&self) -> Result<(), AssetError> {
        if let Some(chain) = self.detect_cycle() {
            return Err(AssetError::DependencyCycle { chain });
        }
        Ok(())
    }

    /// Computes a deterministic topological order of all nodes (dependencies before dependents).
    ///
    /// Returns [`AssetError::DependencyCycle`] if the graph contains a cycle.
    pub fn topological_order(&self) -> Result<Vec<AssetUid>, AssetError> {
        self.topological_sort_subset(&self.nodes)
    }

    /// Computes the minimal deterministic reverse impact closure for `changed` assets.
    ///
    /// - Unknown [`AssetUid`]s not registered in the graph are ignored without panicking.
    /// - Duplicate inputs and diamond dependency paths are deduplicated deterministically.
    /// - Returns [`AssetError::DependencyCycle`] if the impacted closure contains a cycle.
    pub fn impact_closure(&self, changed: &[AssetUid]) -> Result<ImpactClosure, AssetError> {
        let mut direct_roots_set = BTreeSet::new();
        for &uid in changed {
            if self.nodes.contains(&uid) {
                direct_roots_set.insert(uid);
            }
        }
        if direct_roots_set.is_empty() {
            return Ok(ImpactClosure::default());
        }

        let mut closure = direct_roots_set.clone();
        let mut queue: VecDeque<AssetUid> = direct_roots_set.iter().copied().collect();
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
            .filter(|uid| !direct_roots_set.contains(uid))
            .collect();

        Ok(ImpactClosure {
            direct_roots: direct_roots_set.into_iter().collect(),
            transitive_dependents,
            ordered_closure,
        })
    }

    /// Computes a deterministic forward topological load order for `targets` and all of their
    /// transitive dependencies (dependencies before dependents).
    ///
    /// - Only nodes reachable forward from `targets` are included (minimal required load closure).
    /// - Unknown [`AssetUid`]s not registered in the graph are ignored without panicking.
    /// - Returns [`AssetError::DependencyCycle`] if the required forward closure contains a cycle.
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

    /// Finds all registered assets unreachable via forward dependency traversal from `entry_points`.
    ///
    /// - Returned [`AssetUid`]s are sorted in strict ascending order.
    /// - Safely terminates in `O(V + E)` even when the graph contains cycles (including cyclic
    ///   orphan islands).
    /// - Unknown [`AssetUid`]s in `entry_points` are ignored without panicking.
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

    /// Computes all transitively affected downstream dependents when `changed` is modified.
    ///
    /// - Excludes `changed` itself unless a cycle involving `changed` is detected (which returns
    ///   [`AssetError::DependencyCycle`]).
    /// - Guarantees topological order: if `X` depends on `Y`, `Y` always precedes `X`.
    /// - Deduplicates diamond dependencies and multi-path references deterministically.
    pub fn affected_dependents(&self, changed: AssetUid) -> Result<Vec<AssetUid>, AssetError> {
        self.affected_dependents_batch(&[changed])
    }

    /// Computes all transitively affected downstream dependents for a batch of changed assets.
    ///
    /// Returns every node reachable by at least one reverse edge from `changed`, deduplicated and
    /// ordered topologically (dependencies before dependents). Returns
    /// [`AssetError::DependencyCycle`] if the affected closure contains a cycle.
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

    /// Computes the full invalidation order including both `changed` roots and all transitive
    /// dependents, ordered topologically (dependencies before dependents) with diamond dedup.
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

    /// Builds a dependency graph by extracting `Scene -> Prefab` and `Prefab -> Prefab` edges
    /// from an asset directory and its [`AssetIndex`].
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

    /// Runs iterative `O(V + E)` three-color DFS cycle detection over `subset`.
    fn detect_cycle_in_subset(&self, subset: &BTreeSet<AssetUid>) -> Option<Vec<AssetUid>> {
        if subset.is_empty() {
            return None;
        }

        let ordered_nodes: Vec<AssetUid> = subset.iter().copied().collect();
        let node_count = ordered_nodes.len();
        let mut uid_to_idx: BTreeMap<AssetUid, usize> = BTreeMap::new();
        for (idx, &uid) in ordered_nodes.iter().enumerate() {
            uid_to_idx.insert(uid, idx);
        }

        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        for (u_idx, &u_uid) in ordered_nodes.iter().enumerate() {
            if let Some(deps) = self.forward.get(&u_uid) {
                for dep_uid in deps {
                    if let Some(&v_idx) = uid_to_idx.get(dep_uid) {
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

    /// Computes a deterministic Kahn topological sort over `subset` (dependencies first).
    fn topological_sort_subset(
        &self,
        subset: &BTreeSet<AssetUid>,
    ) -> Result<Vec<AssetUid>, AssetError> {
        if subset.is_empty() {
            return Ok(Vec::new());
        }

        let mut in_degree: BTreeMap<AssetUid, usize> = BTreeMap::new();
        for &uid in subset {
            let deg = self.forward.get(&uid).map_or(0, |deps| {
                deps.iter().filter(|dep| subset.contains(dep)).count()
            });
            in_degree.insert(uid, deg);
        }

        let mut ready: BTreeSet<AssetUid> = in_degree
            .iter()
            .filter_map(|(&uid, &deg)| (deg == 0).then_some(uid))
            .collect();

        let mut ordered = Vec::with_capacity(subset.len());
        while let Some(u) = ready.pop_first() {
            ordered.push(u);
            if let Some(dependents) = self.reverse.get(&u) {
                for &v in dependents {
                    if let Some(deg) = in_degree.get_mut(&v) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(v);
                        }
                    }
                }
            }
        }

        if ordered.len() < subset.len() {
            let chain = self
                .detect_cycle_in_subset(subset)
                .unwrap_or_else(|| subset.iter().copied().collect());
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
