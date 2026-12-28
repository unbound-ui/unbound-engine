use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::uid::AssetKind;

pub const HOT_RELOAD_CASCADE_PLAN_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:hot-reload-cascade-plan:v1";
pub const HOT_RELOAD_CASCADE_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:hot-reload-cascade-state:v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HotReloadCascadeError {
    EmptyAssetKey,
    AssetNotFound {
        asset_key: String,
    },
    DuplicateAsset {
        asset_key: String,
    },
    SelfDependency {
        asset_key: String,
    },
    CycleDetected {
        dependent: String,
        dependency: String,
        cycle_path: Vec<String>,
    },
    TransactionAlreadyActive {
        active_tx_id: u64,
    },
    NoActiveTransaction,
    UnexpectedStepOrder {
        expected_asset_key: String,
        actual_asset_key: String,
    },
    StepNotPrepared {
        asset_key: String,
    },
    StepAlreadyValidated {
        asset_key: String,
    },
    IncompleteTransaction {
        pending_keys: Vec<String>,
    },
    ValidationFailed {
        tx_id: u64,
        asset_key: String,
        reason: String,
        rolled_back_keys: Vec<String>,
    },
}

impl fmt::Display for HotReloadCascadeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetKey => write!(f, "asset key must not be empty"),
            Self::AssetNotFound { asset_key } => {
                write!(f, "hot-reload asset not found: `{asset_key}`")
            }
            Self::DuplicateAsset { asset_key } => {
                write!(f, "hot-reload asset already registered: `{asset_key}`")
            }
            Self::SelfDependency { asset_key } => {
                write!(f, "asset `{asset_key}` cannot depend on itself")
            }
            Self::CycleDetected {
                dependent,
                dependency,
                cycle_path,
            } => write!(
                f,
                "dependency `{dependent}` -> `{dependency}` introduces a cycle: {}",
                cycle_path.join(" -> ")
            ),
            Self::TransactionAlreadyActive { active_tx_id } => {
                write!(f, "hot-reload transaction {active_tx_id} is already active")
            }
            Self::NoActiveTransaction => write!(f, "no active hot-reload transaction"),
            Self::UnexpectedStepOrder {
                expected_asset_key,
                actual_asset_key,
            } => write!(
                f,
                "unexpected reload step order: expected `{expected_asset_key}`, got `{actual_asset_key}`"
            ),
            Self::StepNotPrepared { asset_key } => {
                write!(f, "reload step `{asset_key}` has not been prepared")
            }
            Self::StepAlreadyValidated { asset_key } => {
                write!(f, "reload step `{asset_key}` has already been validated")
            }
            Self::IncompleteTransaction { pending_keys } => write!(
                f,
                "cannot commit incomplete hot-reload transaction; pending steps: {}",
                pending_keys.join(", ")
            ),
            Self::ValidationFailed {
                tx_id,
                asset_key,
                reason,
                rolled_back_keys,
            } => write!(
                f,
                "hot-reload transaction {tx_id} failed validation at `{asset_key}` ({reason}); rolled back [{}]",
                rolled_back_keys.join(", ")
            ),
        }
    }
}

impl Error for HotReloadCascadeError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadAssetNode {
    pub asset_key: String,
    pub kind: AssetKind,
    pub version: u64,
    pub content_digest: [u8; 32],
    pub payload_bytes: u64,
    pub last_reload_tick: u64,
}

impl HotReloadAssetNode {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        kind: AssetKind,
        content_digest: [u8; 32],
        payload_bytes: u64,
        last_reload_tick: u64,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            kind,
            version: 1,
            content_digest,
            payload_bytes,
            last_reload_tick,
        }
    }

    #[must_use]
    pub const fn with_version(mut self, version: u64) -> Self {
        self.version = version;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadCascadeStep {
    pub asset_key: String,
    pub kind: AssetKind,
    pub layer: u32,
    pub is_root: bool,
    pub previous_version: u64,
    pub previous_digest: [u8; 32],
    pub target_digest: Option<[u8; 32]>,
    pub trigger_dependencies: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadCascadeBatch {
    pub layer: u32,
    pub asset_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadCascadePlan {
    pub logical_tick: u64,
    pub changed_roots: BTreeSet<String>,
    pub skipped_unchanged_roots: BTreeSet<String>,
    pub batches: Vec<ReloadCascadeBatch>,
    pub steps: Vec<ReloadCascadeStep>,
    pub plan_hash: [u8; 32],
}

impl ReloadCascadePlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    #[must_use]
    pub fn layer_count(&self) -> usize {
        self.batches.len()
    }

    #[must_use]
    pub fn ordered_keys(&self) -> Vec<&str> {
        self.steps
            .iter()
            .map(|step| step.asset_key.as_str())
            .collect()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadDependencyGraph {
    nodes: BTreeMap<String, HotReloadAssetNode>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
    dependents: BTreeMap<String, BTreeSet<String>>,
}

impl HotReloadDependencyGraph {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_asset(
        &mut self,
        node: HotReloadAssetNode,
    ) -> Result<(), HotReloadCascadeError> {
        validate_asset_key(&node.asset_key)?;
        if self.nodes.contains_key(&node.asset_key) {
            return Err(HotReloadCascadeError::DuplicateAsset {
                asset_key: node.asset_key,
            });
        }
        let key = node.asset_key.clone();
        self.nodes.insert(key.clone(), node);
        self.dependencies.entry(key.clone()).or_default();
        self.dependents.entry(key).or_default();
        Ok(())
    }

    pub fn upsert_asset(
        &mut self,
        node: HotReloadAssetNode,
    ) -> Result<Option<HotReloadAssetNode>, HotReloadCascadeError> {
        validate_asset_key(&node.asset_key)?;
        let key = node.asset_key.clone();
        self.dependencies.entry(key.clone()).or_default();
        self.dependents.entry(key.clone()).or_default();
        Ok(self.nodes.insert(key, node))
    }

    pub fn update_asset_digest(
        &mut self,
        asset_key: &str,
        content_digest: [u8; 32],
        payload_bytes: u64,
        reload_tick: u64,
    ) -> Result<u64, HotReloadCascadeError> {
        let Some(node) = self.nodes.get_mut(asset_key) else {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        if node.content_digest != content_digest || node.payload_bytes != payload_bytes {
            node.version = node.version.saturating_add(1);
            node.content_digest = content_digest;
            node.payload_bytes = payload_bytes;
            node.last_reload_tick = reload_tick;
        }
        Ok(node.version)
    }

    pub fn remove_asset(
        &mut self,
        asset_key: &str,
    ) -> Result<HotReloadAssetNode, HotReloadCascadeError> {
        let Some(removed) = self.nodes.remove(asset_key) else {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        if let Some(deps) = self.dependencies.remove(asset_key) {
            for dep in deps {
                if let Some(rev) = self.dependents.get_mut(&dep) {
                    rev.remove(asset_key);
                }
            }
        }
        if let Some(revs) = self.dependents.remove(asset_key) {
            for dependent in revs {
                if let Some(fwd) = self.dependencies.get_mut(&dependent) {
                    fwd.remove(asset_key);
                }
            }
        }
        Ok(removed)
    }

    pub fn add_dependency(
        &mut self,
        dependent: &str,
        dependency: &str,
    ) -> Result<bool, HotReloadCascadeError> {
        validate_asset_key(dependent)?;
        validate_asset_key(dependency)?;
        if !self.nodes.contains_key(dependent) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: dependent.to_owned(),
            });
        }
        if !self.nodes.contains_key(dependency) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: dependency.to_owned(),
            });
        }
        if dependent == dependency {
            return Err(HotReloadCascadeError::SelfDependency {
                asset_key: dependent.to_owned(),
            });
        }
        if self
            .dependencies
            .get(dependent)
            .is_some_and(|deps| deps.contains(dependency))
        {
            return Ok(false);
        }

        if let Some(mut path) = self.find_dependency_path(dependency, dependent) {
            let mut cycle_path = Vec::with_capacity(path.len() + 1);
            cycle_path.push(dependent.to_owned());
            cycle_path.append(&mut path);
            return Err(HotReloadCascadeError::CycleDetected {
                dependent: dependent.to_owned(),
                dependency: dependency.to_owned(),
                cycle_path,
            });
        }

        self.dependencies
            .entry(dependent.to_owned())
            .or_default()
            .insert(dependency.to_owned());
        self.dependents
            .entry(dependency.to_owned())
            .or_default()
            .insert(dependent.to_owned());
        Ok(true)
    }

    pub fn remove_dependency(
        &mut self,
        dependent: &str,
        dependency: &str,
    ) -> Result<bool, HotReloadCascadeError> {
        if !self.nodes.contains_key(dependent) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: dependent.to_owned(),
            });
        }
        if !self.nodes.contains_key(dependency) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: dependency.to_owned(),
            });
        }
        let removed_fwd = self
            .dependencies
            .get_mut(dependent)
            .is_some_and(|deps| deps.remove(dependency));
        let removed_rev = self
            .dependents
            .get_mut(dependency)
            .is_some_and(|revs| revs.remove(dependent));
        Ok(removed_fwd || removed_rev)
    }

    pub fn set_dependencies(
        &mut self,
        dependent: &str,
        new_dependencies: impl IntoIterator<Item = String>,
    ) -> Result<(), HotReloadCascadeError> {
        if !self.nodes.contains_key(dependent) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: dependent.to_owned(),
            });
        }
        let target_set: BTreeSet<String> = new_dependencies.into_iter().collect();
        for dependency in &target_set {
            validate_asset_key(dependency)?;
            if !self.nodes.contains_key(dependency) {
                return Err(HotReloadCascadeError::AssetNotFound {
                    asset_key: dependency.clone(),
                });
            }
            if dependency == dependent {
                return Err(HotReloadCascadeError::SelfDependency {
                    asset_key: dependent.to_owned(),
                });
            }
            if let Some(mut path) = self.find_dependency_path(dependency, dependent) {
                let mut cycle_path = Vec::with_capacity(path.len() + 1);
                cycle_path.push(dependent.to_owned());
                cycle_path.append(&mut path);
                return Err(HotReloadCascadeError::CycleDetected {
                    dependent: dependent.to_owned(),
                    dependency: dependency.clone(),
                    cycle_path,
                });
            }
        }

        if let Some(old_deps) = self.dependencies.get(dependent).cloned() {
            for old_dep in old_deps {
                if let Some(revs) = self.dependents.get_mut(&old_dep) {
                    revs.remove(dependent);
                }
            }
        }
        for dep in &target_set {
            self.dependents
                .entry(dep.clone())
                .or_default()
                .insert(dependent.to_owned());
        }
        self.dependencies.insert(dependent.to_owned(), target_set);
        Ok(())
    }

    #[must_use]
    pub fn get_asset(&self, asset_key: &str) -> Option<&HotReloadAssetNode> {
        self.nodes.get(asset_key)
    }

    #[must_use]
    pub fn contains_asset(&self, asset_key: &str) -> bool {
        self.nodes.contains_key(asset_key)
    }

    #[must_use]
    pub fn assets(&self) -> &BTreeMap<String, HotReloadAssetNode> {
        &self.nodes
    }

    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.dependencies.values().map(BTreeSet::len).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    #[must_use]
    pub fn direct_dependencies(&self, asset_key: &str) -> Option<&BTreeSet<String>> {
        self.dependencies.get(asset_key)
    }

    #[must_use]
    pub fn direct_dependents(&self, asset_key: &str) -> Option<&BTreeSet<String>> {
        self.dependents.get(asset_key)
    }

    pub fn transitive_dependencies(
        &self,
        asset_key: &str,
    ) -> Result<BTreeSet<String>, HotReloadCascadeError> {
        if !self.nodes.contains_key(asset_key) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        }
        Ok(self.collect_reachable(asset_key, &self.dependencies))
    }

    pub fn transitive_dependents(
        &self,
        asset_key: &str,
    ) -> Result<BTreeSet<String>, HotReloadCascadeError> {
        if !self.nodes.contains_key(asset_key) {
            return Err(HotReloadCascadeError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        }
        Ok(self.collect_reachable(asset_key, &self.dependents))
    }

    #[must_use]
    pub fn topological_order(&self) -> Vec<String> {
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        for key in self.nodes.keys() {
            let deg = self.dependencies.get(key).map_or(0, BTreeSet::len);
            in_degree.insert(key.clone(), deg);
        }

        let mut ready: BTreeSet<String> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(key, _)| key.clone())
            .collect();
        let mut ordered = Vec::with_capacity(self.nodes.len());

        while let Some(current) = ready.pop_first() {
            ordered.push(current.clone());
            if let Some(downstream) = self.dependents.get(&current) {
                for dependent in downstream {
                    if let Some(deg) = in_degree.get_mut(dependent) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(dependent.clone());
                        }
                    }
                }
            }
        }
        ordered
    }

    pub fn plan_invalidation_cascade(
        &self,
        logical_tick: u64,
        root_updates: &BTreeMap<String, [u8; 32]>,
    ) -> Result<ReloadCascadePlan, HotReloadCascadeError> {
        let mut changed_roots = BTreeSet::new();
        let mut skipped_unchanged_roots = BTreeSet::new();

        for (asset_key, new_digest) in root_updates {
            let Some(node) = self.nodes.get(asset_key) else {
                return Err(HotReloadCascadeError::AssetNotFound {
                    asset_key: asset_key.clone(),
                });
            };
            if node.content_digest == *new_digest {
                skipped_unchanged_roots.insert(asset_key.clone());
            } else {
                changed_roots.insert(asset_key.clone());
            }
        }

        let mut affected = BTreeSet::new();
        for root in &changed_roots {
            affected.insert(root.clone());
            for dependent in self.collect_reachable(root, &self.dependents) {
                affected.insert(dependent);
            }
        }

        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        let mut trigger_deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for key in &affected {
            let triggers: BTreeSet<String> = self
                .dependencies
                .get(key)
                .into_iter()
                .flat_map(|deps| deps.iter())
                .filter(|dep| affected.contains(*dep))
                .cloned()
                .collect();
            in_degree.insert(key.clone(), triggers.len());
            trigger_deps_map.insert(key.clone(), triggers);
        }

        let mut current_wave: BTreeSet<String> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(key, _)| key.clone())
            .collect();

        let mut batches = Vec::new();
        let mut steps = Vec::with_capacity(affected.len());
        let mut layer = 0_u32;

        while !current_wave.is_empty() {
            let mut next_wave = BTreeSet::new();
            let mut batch_keys = Vec::with_capacity(current_wave.len());

            for asset_key in current_wave {
                let node = &self.nodes[&asset_key];
                let is_root = changed_roots.contains(&asset_key);
                let target_digest = is_root
                    .then(|| root_updates.get(&asset_key).copied())
                    .flatten();
                let trigger_dependencies = trigger_deps_map.remove(&asset_key).unwrap_or_default();

                batch_keys.push(asset_key.clone());
                steps.push(ReloadCascadeStep {
                    asset_key: asset_key.clone(),
                    kind: node.kind,
                    layer,
                    is_root,
                    previous_version: node.version,
                    previous_digest: node.content_digest,
                    target_digest,
                    trigger_dependencies,
                });

                if let Some(downstream) = self.dependents.get(&asset_key) {
                    for dependent in downstream {
                        if let Some(deg) = in_degree.get_mut(dependent) {
                            *deg = deg.saturating_sub(1);
                            if *deg == 0 {
                                next_wave.insert(dependent.clone());
                            }
                        }
                    }
                }
            }

            batches.push(ReloadCascadeBatch {
                layer,
                asset_keys: batch_keys,
            });
            current_wave = next_wave;
            layer = layer.saturating_add(1);
        }

        let plan_hash = compute_plan_hash(
            logical_tick,
            &changed_roots,
            &skipped_unchanged_roots,
            &batches,
            &steps,
        );

        Ok(ReloadCascadePlan {
            logical_tick,
            changed_roots,
            skipped_unchanged_roots,
            batches,
            steps,
            plan_hash,
        })
    }

    fn collect_reachable(
        &self,
        start: &str,
        adjacency: &BTreeMap<String, BTreeSet<String>>,
    ) -> BTreeSet<String> {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        if let Some(neighbors) = adjacency.get(start) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
        while let Some(current) = queue.pop_front() {
            if let Some(neighbors) = adjacency.get(&current) {
                for next in neighbors {
                    if visited.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        visited
    }

    fn find_dependency_path(&self, start: &str, target: &str) -> Option<Vec<String>> {
        let mut visited = BTreeSet::new();
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        let mut queue = VecDeque::new();

        visited.insert(start.to_owned());
        queue.push_back(start.to_owned());

        while let Some(current) = queue.pop_front() {
            if current == target {
                let mut path = vec![current.clone()];
                let mut cursor = current;
                while let Some(prev) = parent.get(&cursor) {
                    path.push(prev.clone());
                    cursor = prev.clone();
                }
                path.reverse();
                return Some(path);
            }
            if let Some(neighbors) = self.dependencies.get(&current) {
                for next in neighbors {
                    if visited.insert(next.clone()) {
                        parent.insert(next.clone(), current.clone());
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedAssetUpdate {
    pub content_digest: [u8; 32],
    pub payload_bytes: u64,
}

impl StagedAssetUpdate {
    #[must_use]
    pub const fn new(content_digest: [u8; 32], payload_bytes: u64) -> Self {
        Self {
            content_digest,
            payload_bytes,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CascadeTransactionPhase {
    Prepared,
    Validated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReloadAuditEventKind {
    TransactionStarted,
    StepPrepared,
    StepValidated,
    StepFailed,
    StepRolledBack,
    TransactionCommitted,
    TransactionRolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadAuditEntry {
    pub sequence: u64,
    pub tx_id: u64,
    pub logical_tick: u64,
    pub asset_key: Option<String>,
    pub kind: ReloadAuditEventKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadeTransactionSummary {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub phase: CascadeTransactionPhase,
    pub plan: ReloadCascadePlan,
    pub prepared_count: usize,
    pub validated_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadeCommitReceipt {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub plan_hash: [u8; 32],
    pub committed_keys: Vec<String>,
    pub skipped_unchanged_roots: BTreeSet<String>,
    pub state_hash_before: [u8; 32],
    pub state_hash_after: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CascadeRollbackReceipt {
    pub tx_id: u64,
    pub logical_tick: u64,
    pub plan_hash: [u8; 32],
    pub failed_asset_key: Option<String>,
    pub reason: String,
    pub rolled_back_keys: Vec<String>,
    pub restored_state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadCascadeSnapshot {
    pub logical_tick: u64,
    pub next_tx_id: u64,
    pub next_audit_seq: u64,
    pub graph: HotReloadDependencyGraph,
    pub audit_log: Vec<ReloadAuditEntry>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveCascadeTransaction {
    tx_id: u64,
    logical_tick: u64,
    plan: ReloadCascadePlan,
    baseline_graph: HotReloadDependencyGraph,
    baseline_state_hash: [u8; 32],
    staged_updates: BTreeMap<String, StagedAssetUpdate>,
    prepared_order: Vec<String>,
    validated_keys: BTreeSet<String>,
    next_step_index: usize,
}

impl ActiveCascadeTransaction {
    fn phase(&self) -> CascadeTransactionPhase {
        if self.validated_keys.len() == self.plan.steps.len() {
            CascadeTransactionPhase::Validated
        } else {
            CascadeTransactionPhase::Prepared
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotReloadCascadeCoordinator {
    logical_tick: u64,
    next_tx_id: u64,
    next_audit_seq: u64,
    graph: HotReloadDependencyGraph,
    active_tx: Option<ActiveCascadeTransaction>,
    audit_log: Vec<ReloadAuditEntry>,
    pie_snapshot: Option<HotReloadCascadeSnapshot>,
}

impl Default for HotReloadCascadeCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl HotReloadCascadeCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            logical_tick: 0,
            next_tx_id: 1,
            next_audit_seq: 1,
            graph: HotReloadDependencyGraph::new(),
            active_tx: None,
            audit_log: Vec::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn from_graph(graph: HotReloadDependencyGraph) -> Self {
        Self {
            graph,
            ..Self::new()
        }
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    pub fn set_logical_tick(&mut self, tick: u64) {
        self.logical_tick = tick;
    }

    pub fn advance_tick(&mut self, delta: u64) -> u64 {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.logical_tick
    }

    #[must_use]
    pub const fn graph(&self) -> &HotReloadDependencyGraph {
        &self.graph
    }

    pub fn register_asset(
        &mut self,
        node: HotReloadAssetNode,
    ) -> Result<(), HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.register_asset(node)
    }

    pub fn upsert_asset(
        &mut self,
        node: HotReloadAssetNode,
    ) -> Result<Option<HotReloadAssetNode>, HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.upsert_asset(node)
    }

    pub fn remove_asset(
        &mut self,
        asset_key: &str,
    ) -> Result<HotReloadAssetNode, HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.remove_asset(asset_key)
    }

    pub fn add_dependency(
        &mut self,
        dependent: &str,
        dependency: &str,
    ) -> Result<bool, HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.add_dependency(dependent, dependency)
    }

    pub fn remove_dependency(
        &mut self,
        dependent: &str,
        dependency: &str,
    ) -> Result<bool, HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.remove_dependency(dependent, dependency)
    }

    pub fn set_dependencies(
        &mut self,
        dependent: &str,
        new_dependencies: impl IntoIterator<Item = String>,
    ) -> Result<(), HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        self.graph.set_dependencies(dependent, new_dependencies)
    }

    pub fn plan_cascade(
        &self,
        root_updates: &BTreeMap<String, [u8; 32]>,
    ) -> Result<ReloadCascadePlan, HotReloadCascadeError> {
        self.graph
            .plan_invalidation_cascade(self.logical_tick, root_updates)
    }

    #[must_use]
    pub fn has_active_transaction(&self) -> bool {
        self.active_tx.is_some()
    }

    #[must_use]
    pub fn active_transaction(&self) -> Option<CascadeTransactionSummary> {
        self.active_tx.as_ref().map(|tx| CascadeTransactionSummary {
            tx_id: tx.tx_id,
            logical_tick: tx.logical_tick,
            phase: tx.phase(),
            plan: tx.plan.clone(),
            prepared_count: tx.prepared_order.len(),
            validated_count: tx.validated_keys.len(),
        })
    }

    pub fn begin_transaction(
        &mut self,
        root_updates: &BTreeMap<String, [u8; 32]>,
    ) -> Result<CascadeTransactionSummary, HotReloadCascadeError> {
        self.ensure_no_active_tx()?;
        let plan = self
            .graph
            .plan_invalidation_cascade(self.logical_tick, root_updates)?;
        let tx_id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        let baseline_state_hash = self.state_hash();
        let baseline_graph = self.graph.clone();

        self.push_audit(
            tx_id,
            None,
            ReloadAuditEventKind::TransactionStarted,
            format!(
                "planned {} step(s) across {} batch(es), skipped {} unchanged root(s)",
                plan.steps.len(),
                plan.batches.len(),
                plan.skipped_unchanged_roots.len()
            ),
        );

        let tx = ActiveCascadeTransaction {
            tx_id,
            logical_tick: self.logical_tick,
            plan: plan.clone(),
            baseline_graph,
            baseline_state_hash,
            staged_updates: BTreeMap::new(),
            prepared_order: Vec::with_capacity(plan.steps.len()),
            validated_keys: BTreeSet::new(),
            next_step_index: 0,
        };
        let summary = CascadeTransactionSummary {
            tx_id: tx.tx_id,
            logical_tick: tx.logical_tick,
            phase: tx.phase(),
            plan,
            prepared_count: 0,
            validated_count: 0,
        };
        self.active_tx = Some(tx);
        Ok(summary)
    }

    pub fn prepare_step(
        &mut self,
        asset_key: &str,
        update: StagedAssetUpdate,
    ) -> Result<(), HotReloadCascadeError> {
        let tx_id = {
            let Some(tx) = self.active_tx.as_mut() else {
                return Err(HotReloadCascadeError::NoActiveTransaction);
            };
            let Some(expected) = tx.plan.steps.get(tx.next_step_index) else {
                return Err(HotReloadCascadeError::UnexpectedStepOrder {
                    expected_asset_key: "<end-of-plan>".to_owned(),
                    actual_asset_key: asset_key.to_owned(),
                });
            };
            if expected.asset_key != asset_key {
                return Err(HotReloadCascadeError::UnexpectedStepOrder {
                    expected_asset_key: expected.asset_key.clone(),
                    actual_asset_key: asset_key.to_owned(),
                });
            }
            tx.staged_updates.insert(asset_key.to_owned(), update);
            tx.prepared_order.push(asset_key.to_owned());
            tx.next_step_index = tx.next_step_index.saturating_add(1);
            tx.tx_id
        };

        self.push_audit(
            tx_id,
            Some(asset_key.to_owned()),
            ReloadAuditEventKind::StepPrepared,
            format!("staged {} bytes", update.payload_bytes),
        );
        Ok(())
    }

    pub fn validate_step(
        &mut self,
        asset_key: &str,
        validation: Result<(), String>,
    ) -> Result<(), HotReloadCascadeError> {
        let tx_id = {
            let Some(tx) = self.active_tx.as_ref() else {
                return Err(HotReloadCascadeError::NoActiveTransaction);
            };
            if !tx.staged_updates.contains_key(asset_key) {
                return Err(HotReloadCascadeError::StepNotPrepared {
                    asset_key: asset_key.to_owned(),
                });
            }
            if tx.validated_keys.contains(asset_key) {
                return Err(HotReloadCascadeError::StepAlreadyValidated {
                    asset_key: asset_key.to_owned(),
                });
            }
            tx.tx_id
        };

        match validation {
            Ok(()) => {
                if let Some(tx) = self.active_tx.as_mut() {
                    tx.validated_keys.insert(asset_key.to_owned());
                }
                self.push_audit(
                    tx_id,
                    Some(asset_key.to_owned()),
                    ReloadAuditEventKind::StepValidated,
                    "validated".to_owned(),
                );
                Ok(())
            }
            Err(reason) => {
                self.push_audit(
                    tx_id,
                    Some(asset_key.to_owned()),
                    ReloadAuditEventKind::StepFailed,
                    reason.clone(),
                );
                let receipt = self.rollback_internal(Some(asset_key.to_owned()), reason.clone())?;
                Err(HotReloadCascadeError::ValidationFailed {
                    tx_id,
                    asset_key: asset_key.to_owned(),
                    reason,
                    rolled_back_keys: receipt.rolled_back_keys,
                })
            }
        }
    }

    pub fn commit_transaction(&mut self) -> Result<CascadeCommitReceipt, HotReloadCascadeError> {
        let Some(tx) = self.active_tx.as_ref() else {
            return Err(HotReloadCascadeError::NoActiveTransaction);
        };
        let pending_keys: Vec<String> = tx
            .plan
            .steps
            .iter()
            .filter(|step| !tx.validated_keys.contains(&step.asset_key))
            .map(|step| step.asset_key.clone())
            .collect();
        if !pending_keys.is_empty() {
            return Err(HotReloadCascadeError::IncompleteTransaction { pending_keys });
        }

        let Some(tx) = self.active_tx.take() else {
            return Err(HotReloadCascadeError::NoActiveTransaction);
        };

        let mut committed_keys = Vec::with_capacity(tx.plan.steps.len());
        for step in &tx.plan.steps {
            if let Some(staged) = tx.staged_updates.get(&step.asset_key) {
                if let Some(node) = self.graph.nodes.get_mut(&step.asset_key) {
                    node.version = node.version.saturating_add(1);
                    node.content_digest = staged.content_digest;
                    node.payload_bytes = staged.payload_bytes;
                    node.last_reload_tick = self.logical_tick;
                }
                committed_keys.push(step.asset_key.clone());
            }
        }

        let state_hash_after = self.state_hash();
        self.push_audit(
            tx.tx_id,
            None,
            ReloadAuditEventKind::TransactionCommitted,
            format!("committed {} asset(s)", committed_keys.len()),
        );

        Ok(CascadeCommitReceipt {
            tx_id: tx.tx_id,
            logical_tick: self.logical_tick,
            plan_hash: tx.plan.plan_hash,
            committed_keys,
            skipped_unchanged_roots: tx.plan.skipped_unchanged_roots,
            state_hash_before: tx.baseline_state_hash,
            state_hash_after,
        })
    }

    pub fn rollback_transaction(
        &mut self,
        reason: impl Into<String>,
    ) -> Result<CascadeRollbackReceipt, HotReloadCascadeError> {
        self.rollback_internal(None, reason.into())
    }

    pub fn execute_atomic_reload<F>(
        &mut self,
        root_updates: &BTreeMap<String, [u8; 32]>,
        mut stage_and_validate: F,
    ) -> Result<CascadeCommitReceipt, HotReloadCascadeError>
    where
        F: FnMut(
            &ReloadCascadeStep,
            &BTreeMap<String, [u8; 32]>,
        ) -> Result<StagedAssetUpdate, String>,
    {
        let summary = self.begin_transaction(root_updates)?;
        let mut effective_digests: BTreeMap<String, [u8; 32]> = self
            .graph
            .nodes
            .iter()
            .map(|(key, node)| (key.clone(), node.content_digest))
            .collect();

        for step in &summary.plan.steps {
            let dependency_digests: BTreeMap<String, [u8; 32]> = self
                .graph
                .direct_dependencies(&step.asset_key)
                .into_iter()
                .flat_map(|deps| deps.iter())
                .filter_map(|dep| {
                    effective_digests
                        .get(dep)
                        .copied()
                        .map(|digest| (dep.clone(), digest))
                })
                .collect();

            match stage_and_validate(step, &dependency_digests) {
                Ok(staged) => {
                    self.prepare_step(&step.asset_key, staged)?;
                    self.validate_step(&step.asset_key, Ok(()))?;
                    effective_digests.insert(step.asset_key.clone(), staged.content_digest);
                }
                Err(reason) => {
                    let placeholder = StagedAssetUpdate::new(
                        step.target_digest.unwrap_or(step.previous_digest),
                        self.graph
                            .get_asset(&step.asset_key)
                            .map_or(0, |node| node.payload_bytes),
                    );
                    self.prepare_step(&step.asset_key, placeholder)?;
                    self.validate_step(&step.asset_key, Err(reason))?;
                }
            }
        }

        self.commit_transaction()
    }

    #[must_use]
    pub fn audit_log(&self) -> &[ReloadAuditEntry] {
        &self.audit_log
    }

    pub fn clear_audit_log(&mut self) {
        self.audit_log.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(self.logical_tick, &self.graph)
    }

    #[must_use]
    pub fn snapshot(&self) -> HotReloadCascadeSnapshot {
        let state_hash = self.state_hash();
        HotReloadCascadeSnapshot {
            logical_tick: self.logical_tick,
            next_tx_id: self.next_tx_id,
            next_audit_seq: self.next_audit_seq,
            graph: self.graph.clone(),
            audit_log: self.audit_log.clone(),
            state_hash,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &HotReloadCascadeSnapshot) {
        self.logical_tick = snapshot.logical_tick;
        self.next_tx_id = snapshot.next_tx_id;
        self.next_audit_seq = snapshot.next_audit_seq;
        self.graph = snapshot.graph.clone();
        self.active_tx = None;
        self.audit_log = snapshot.audit_log.clone();
    }

    pub fn reset_runtime_state(&mut self) {
        self.logical_tick = 0;
        self.next_tx_id = 1;
        self.next_audit_seq = 1;
        self.graph = HotReloadDependencyGraph::new();
        self.active_tx = None;
        self.audit_log.clear();
    }

    fn ensure_no_active_tx(&self) -> Result<(), HotReloadCascadeError> {
        if let Some(tx) = &self.active_tx {
            return Err(HotReloadCascadeError::TransactionAlreadyActive {
                active_tx_id: tx.tx_id,
            });
        }
        Ok(())
    }

    fn rollback_internal(
        &mut self,
        failed_asset_key: Option<String>,
        reason: String,
    ) -> Result<CascadeRollbackReceipt, HotReloadCascadeError> {
        let Some(tx) = self.active_tx.take() else {
            return Err(HotReloadCascadeError::NoActiveTransaction);
        };

        let rolled_back_keys: Vec<String> = tx.prepared_order.iter().rev().cloned().collect();
        for key in &rolled_back_keys {
            self.push_audit(
                tx.tx_id,
                Some(key.clone()),
                ReloadAuditEventKind::StepRolledBack,
                "restored pre-transaction version snapshot".to_owned(),
            );
        }

        self.graph = tx.baseline_graph;
        let restored_state_hash = self.state_hash();
        self.push_audit(
            tx.tx_id,
            failed_asset_key.clone(),
            ReloadAuditEventKind::TransactionRolledBack,
            reason.clone(),
        );

        Ok(CascadeRollbackReceipt {
            tx_id: tx.tx_id,
            logical_tick: self.logical_tick,
            plan_hash: tx.plan.plan_hash,
            failed_asset_key,
            reason,
            rolled_back_keys,
            restored_state_hash,
        })
    }

    fn push_audit(
        &mut self,
        tx_id: u64,
        asset_key: Option<String>,
        kind: ReloadAuditEventKind,
        detail: String,
    ) {
        let sequence = self.next_audit_seq;
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        self.audit_log.push(ReloadAuditEntry {
            sequence,
            tx_id,
            logical_tick: self.logical_tick,
            asset_key,
            kind,
            detail,
        });
    }
}

impl PieParticipant for HotReloadCascadeCoordinator {
    fn participant_name(&self) -> &'static str {
        "assets.hot_reload_cascade_coordinator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_asset_key(asset_key: &str) -> Result<(), HotReloadCascadeError> {
    if asset_key.is_empty() {
        return Err(HotReloadCascadeError::EmptyAssetKey);
    }
    Ok(())
}

const fn asset_kind_tag(kind: AssetKind) -> u8 {
    match kind {
        AssetKind::Gltf => 0,
        AssetKind::Texture => 1,
        AssetKind::Audio => 2,
        AssetKind::Scene => 3,
        AssetKind::Prefab => 4,
        AssetKind::RonData => 5,
        AssetKind::Binary => 6,
    }
}

fn write_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn compute_plan_hash(
    logical_tick: u64,
    changed_roots: &BTreeSet<String>,
    skipped_unchanged_roots: &BTreeSet<String>,
    batches: &[ReloadCascadeBatch],
    steps: &[ReloadCascadeStep],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HOT_RELOAD_CASCADE_PLAN_HASH_DOMAIN);
    hasher.update(&logical_tick.to_le_bytes());

    let changed_count = u64::try_from(changed_roots.len()).unwrap_or(u64::MAX);
    hasher.update(&changed_count.to_le_bytes());
    for root in changed_roots {
        write_len_prefixed_str(&mut hasher, root);
    }

    let skipped_count = u64::try_from(skipped_unchanged_roots.len()).unwrap_or(u64::MAX);
    hasher.update(&skipped_count.to_le_bytes());
    for root in skipped_unchanged_roots {
        write_len_prefixed_str(&mut hasher, root);
    }

    let batch_count = u64::try_from(batches.len()).unwrap_or(u64::MAX);
    hasher.update(&batch_count.to_le_bytes());
    for batch in batches {
        hasher.update(&batch.layer.to_le_bytes());
        let key_count = u64::try_from(batch.asset_keys.len()).unwrap_or(u64::MAX);
        hasher.update(&key_count.to_le_bytes());
        for key in &batch.asset_keys {
            write_len_prefixed_str(&mut hasher, key);
        }
    }

    let step_count = u64::try_from(steps.len()).unwrap_or(u64::MAX);
    hasher.update(&step_count.to_le_bytes());
    for step in steps {
        write_len_prefixed_str(&mut hasher, &step.asset_key);
        hasher.update(&[asset_kind_tag(step.kind)]);
        hasher.update(&step.layer.to_le_bytes());
        hasher.update(&[u8::from(step.is_root)]);
        hasher.update(&step.previous_version.to_le_bytes());
        hasher.update(&step.previous_digest);
        match step.target_digest {
            Some(digest) => {
                hasher.update(&[1_u8]);
                hasher.update(&digest);
            }
            None => {
                hasher.update(&[0_u8]);
            }
        }
        let trigger_count = u64::try_from(step.trigger_dependencies.len()).unwrap_or(u64::MAX);
        hasher.update(&trigger_count.to_le_bytes());
        for trigger in &step.trigger_dependencies {
            write_len_prefixed_str(&mut hasher, trigger);
        }
    }

    *hasher.finalize().as_bytes()
}

fn compute_state_hash(logical_tick: u64, graph: &HotReloadDependencyGraph) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HOT_RELOAD_CASCADE_STATE_HASH_DOMAIN);
    hasher.update(&logical_tick.to_le_bytes());

    let node_count = u64::try_from(graph.nodes.len()).unwrap_or(u64::MAX);
    hasher.update(&node_count.to_le_bytes());
    for node in graph.nodes.values() {
        write_len_prefixed_str(&mut hasher, &node.asset_key);
        hasher.update(&[asset_kind_tag(node.kind)]);
        hasher.update(&node.version.to_le_bytes());
        hasher.update(&node.content_digest);
        hasher.update(&node.payload_bytes.to_le_bytes());
        hasher.update(&node.last_reload_tick.to_le_bytes());
    }

    let dep_bucket_count = u64::try_from(graph.dependencies.len()).unwrap_or(u64::MAX);
    hasher.update(&dep_bucket_count.to_le_bytes());
    for (dependent, deps) in &graph.dependencies {
        write_len_prefixed_str(&mut hasher, dependent);
        let dep_count = u64::try_from(deps.len()).unwrap_or(u64::MAX);
        hasher.update(&dep_count.to_le_bytes());
        for dep in deps {
            write_len_prefixed_str(&mut hasher, dep);
        }
    }

    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(seed: u8) -> [u8; 32] {
        *blake3::hash(&[seed]).as_bytes()
    }

    #[test]
    fn graph_rejects_self_dependency_and_cycles_without_mutating_state() {
        let mut graph = HotReloadDependencyGraph::new();
        for key in ["a", "b", "c"] {
            graph
                .register_asset(HotReloadAssetNode::new(
                    key,
                    AssetKind::RonData,
                    digest(1),
                    64,
                    0,
                ))
                .expect("register node");
        }
        assert_eq!(
            graph.add_dependency("a", "a"),
            Err(HotReloadCascadeError::SelfDependency {
                asset_key: "a".to_owned(),
            })
        );
        assert!(graph.add_dependency("b", "a").expect("b -> a"));
        assert!(graph.add_dependency("c", "b").expect("c -> b"));

        let err = graph
            .add_dependency("a", "c")
            .expect_err("cycle must be rejected");
        match err {
            HotReloadCascadeError::CycleDetected {
                dependent,
                dependency,
                cycle_path,
            } => {
                assert_eq!(dependent, "a");
                assert_eq!(dependency, "c");
                assert_eq!(cycle_path, vec!["a", "c", "b", "a"]);
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert_eq!(graph.edge_count(), 2);
        assert_eq!(
            graph.transitive_dependencies("c").expect("deps of c"),
            BTreeSet::from(["a".to_owned(), "b".to_owned()])
        );
        assert_eq!(
            graph.transitive_dependents("a").expect("dependents of a"),
            BTreeSet::from(["b".to_owned(), "c".to_owned()])
        );
    }

    #[test]
    fn pie_participant_capture_reset_and_restore_roundtrip() {
        let mut coordinator = HotReloadCascadeCoordinator::new();
        coordinator.set_logical_tick(12);
        coordinator
            .register_asset(HotReloadAssetNode::new(
                "textures/albedo.png",
                AssetKind::Texture,
                digest(10),
                512,
                12,
            ))
            .expect("register albedo");
        coordinator
            .register_asset(HotReloadAssetNode::new(
                "materials/hero.ron",
                AssetKind::RonData,
                digest(11),
                128,
                12,
            ))
            .expect("register hero material");
        coordinator
            .add_dependency("materials/hero.ron", "textures/albedo.png")
            .expect("add dep");

        let baseline_hash = PieParticipant::state_hash(&coordinator);
        coordinator.capture_pie_snapshot();

        coordinator.advance_tick(5);
        let updates = BTreeMap::from([("textures/albedo.png".to_owned(), digest(99))]);
        coordinator
            .execute_atomic_reload(&updates, |step, _| {
                Ok(StagedAssetUpdate::new(
                    step.target_digest.unwrap_or_else(|| digest(100)),
                    1024,
                ))
            })
            .expect("commit reload");
        assert_ne!(PieParticipant::state_hash(&coordinator), baseline_hash);
        assert!(!coordinator.audit_log().is_empty());

        coordinator.reset_pie_state();
        assert!(coordinator.graph().is_empty());
        assert_eq!(coordinator.logical_tick(), 0);
        assert!(coordinator.audit_log().is_empty());

        coordinator.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&coordinator), baseline_hash);
        assert_eq!(coordinator.logical_tick(), 12);
        assert_eq!(
            coordinator
                .graph()
                .get_asset("textures/albedo.png")
                .expect("restored albedo")
                .version,
            1
        );
        assert!(coordinator.audit_log().is_empty());
    }
}
