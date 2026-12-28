use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const ASSET_GC_PLANNER_SCHEMA_VERSION: u32 = 1;
pub const ASSET_GC_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets.asset_gc_planner.state.v1:";
pub const ASSET_GC_PLAN_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.asset_gc_plan.v1:";
pub const DEFAULT_GC_GRACE_WINDOW_TICKS: u64 = 120;
pub const DEFAULT_GC_MAX_BATCH_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_GC_MAX_BATCH_ASSETS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetGcPlannerError {
    EmptyAssetNodeId,
    AssetNotFound { id: AssetNodeId },
    UnsupportedSchemaVersion { expected: u32, found: u32 },
}

impl fmt::Display for AssetGcPlannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetNodeId => write!(f, "asset node id must not be empty"),
            Self::AssetNotFound { id } => write!(f, "asset node `{id}` is not registered"),
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "unsupported asset gc planner schema version: expected {expected}, found {found}"
            ),
        }
    }
}

impl std::error::Error for AssetGcPlannerError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetNodeId(String);

impl AssetNodeId {
    pub fn new(id: impl Into<String>) -> Result<Self, AssetGcPlannerError> {
        let raw = id.into();
        if raw.trim().is_empty() {
            return Err(AssetGcPlannerError::EmptyAssetNodeId);
        }
        Ok(Self(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AssetNodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetEntry {
    pub size_bytes: u64,
    pub dependencies: BTreeSet<AssetNodeId>,
    pub pinned: bool,
    pub last_referenced_tick: u64,
}

impl AssetEntry {
    #[must_use]
    pub fn new(
        size_bytes: u64,
        dependencies: BTreeSet<AssetNodeId>,
        pinned: bool,
        last_referenced_tick: u64,
    ) -> Self {
        Self {
            size_bytes,
            dependencies,
            pinned,
            last_referenced_tick,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPolicy {
    pub grace_window_ticks: u64,
    pub max_batch_bytes: u64,
    pub max_batch_assets: usize,
}

impl GcPolicy {
    #[must_use]
    pub const fn new(
        grace_window_ticks: u64,
        max_batch_bytes: u64,
        max_batch_assets: usize,
    ) -> Self {
        Self {
            grace_window_ticks,
            max_batch_bytes,
            max_batch_assets,
        }
    }
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            grace_window_ticks: DEFAULT_GC_GRACE_WINDOW_TICKS,
            max_batch_bytes: DEFAULT_GC_MAX_BATCH_BYTES,
            max_batch_assets: DEFAULT_GC_MAX_BATCH_ASSETS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GcDiagnosticSeverity {
    Info,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum GcDiagnosticCode {
    EmptyAssetGraph,
    MissingRootAsset,
    DanglingDependency,
    SelfLoop,
    UnreachableCycleIsland,
    ZeroByteBudget,
    ZeroAssetBudget,
    TickRollback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcDiagnostic {
    pub severity: GcDiagnosticSeverity,
    pub code: GcDiagnosticCode,
    pub asset_id: Option<AssetNodeId>,
    pub related_id: Option<AssetNodeId>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcCycleIsland {
    pub nodes: Vec<AssetNodeId>,
    pub total_bytes: u64,
    pub has_pinned_member: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlan {
    pub current_tick: u64,
    pub reclaim_ids: Vec<AssetNodeId>,
    pub retained_roots: BTreeSet<AssetNodeId>,
    pub reachable_ids: BTreeSet<AssetNodeId>,
    pub unreachable_cycles: Vec<GcCycleIsland>,
    pub deferred_ids: Vec<AssetNodeId>,
    pub protected_by_pin: BTreeSet<AssetNodeId>,
    pub protected_by_grace: BTreeSet<AssetNodeId>,
    pub estimated_reclaim_bytes: u64,
    pub diagnostics: Vec<GcDiagnostic>,
    pub plan_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcSweepReceipt {
    pub reclaimed_ids: Vec<AssetNodeId>,
    pub reclaimed_bytes: u64,
    pub missing_ids: Vec<AssetNodeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetGcPlannerSnapshot {
    pub schema_version: u32,
    pub policy: GcPolicy,
    pub assets: BTreeMap<AssetNodeId, AssetEntry>,
    pub roots: BTreeSet<AssetNodeId>,
    pub last_planned_tick: Option<u64>,
    pub sweep_generation: u64,
    pub last_plan_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
pub struct AssetGcPlanner {
    policy: GcPolicy,
    assets: BTreeMap<AssetNodeId, AssetEntry>,
    roots: BTreeSet<AssetNodeId>,
    last_planned_tick: Option<u64>,
    sweep_generation: u64,
    last_plan_hash: Option<[u8; 32]>,
    pie_snapshot: Option<AssetGcPlannerSnapshot>,
}

impl Default for AssetGcPlanner {
    fn default() -> Self {
        Self::new(GcPolicy::default())
    }
}

impl AssetGcPlanner {
    #[must_use]
    pub fn new(policy: GcPolicy) -> Self {
        Self {
            policy,
            assets: BTreeMap::new(),
            roots: BTreeSet::new(),
            last_planned_tick: None,
            sweep_generation: 0,
            last_plan_hash: None,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn policy(&self) -> GcPolicy {
        self.policy
    }

    pub fn set_policy(&mut self, policy: GcPolicy) {
        self.policy = policy;
    }

    pub fn register_asset(&mut self, id: AssetNodeId, entry: AssetEntry) -> Option<AssetEntry> {
        self.assets.insert(id, entry)
    }

    pub fn remove_asset(&mut self, id: &AssetNodeId) -> Option<AssetEntry> {
        self.roots.remove(id);
        self.assets.remove(id)
    }

    #[must_use]
    pub fn get_asset(&self, id: &AssetNodeId) -> Option<&AssetEntry> {
        self.assets.get(id)
    }

    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub const fn assets(&self) -> &BTreeMap<AssetNodeId, AssetEntry> {
        &self.assets
    }

    pub fn add_root(&mut self, id: AssetNodeId) -> bool {
        self.roots.insert(id)
    }

    pub fn remove_root(&mut self, id: &AssetNodeId) -> bool {
        self.roots.remove(id)
    }

    pub fn set_roots(&mut self, roots: BTreeSet<AssetNodeId>) {
        self.roots = roots;
    }

    #[must_use]
    pub const fn roots(&self) -> &BTreeSet<AssetNodeId> {
        &self.roots
    }

    pub fn set_pinned(
        &mut self,
        id: &AssetNodeId,
        pinned: bool,
    ) -> Result<bool, AssetGcPlannerError> {
        let Some(entry) = self.assets.get_mut(id) else {
            return Err(AssetGcPlannerError::AssetNotFound { id: id.clone() });
        };
        let previous = entry.pinned;
        entry.pinned = pinned;
        Ok(previous)
    }

    pub fn touch_asset(&mut self, id: &AssetNodeId, tick: u64) -> Result<(), AssetGcPlannerError> {
        let Some(entry) = self.assets.get_mut(id) else {
            return Err(AssetGcPlannerError::AssetNotFound { id: id.clone() });
        };
        entry.last_referenced_tick = tick;
        Ok(())
    }

    #[must_use]
    pub const fn last_planned_tick(&self) -> Option<u64> {
        self.last_planned_tick
    }

    #[must_use]
    pub const fn sweep_generation(&self) -> u64 {
        self.sweep_generation
    }

    #[must_use]
    pub const fn last_plan_hash(&self) -> Option<[u8; 32]> {
        self.last_plan_hash
    }

    pub fn reset(&mut self) {
        self.assets.clear();
        self.roots.clear();
        self.last_planned_tick = None;
        self.sweep_generation = 0;
        self.last_plan_hash = None;
    }

    #[must_use]
    pub fn snapshot(&self) -> AssetGcPlannerSnapshot {
        AssetGcPlannerSnapshot {
            schema_version: ASSET_GC_PLANNER_SCHEMA_VERSION,
            policy: self.policy,
            assets: self.assets.clone(),
            roots: self.roots.clone(),
            last_planned_tick: self.last_planned_tick,
            sweep_generation: self.sweep_generation,
            last_plan_hash: self.last_plan_hash,
        }
    }

    pub fn restore_snapshot(
        &mut self,
        snapshot: &AssetGcPlannerSnapshot,
    ) -> Result<(), AssetGcPlannerError> {
        if snapshot.schema_version != ASSET_GC_PLANNER_SCHEMA_VERSION {
            return Err(AssetGcPlannerError::UnsupportedSchemaVersion {
                expected: ASSET_GC_PLANNER_SCHEMA_VERSION,
                found: snapshot.schema_version,
            });
        }
        self.policy = snapshot.policy;
        self.assets = snapshot.assets.clone();
        self.roots = snapshot.roots.clone();
        self.last_planned_tick = snapshot.last_planned_tick;
        self.sweep_generation = snapshot.sweep_generation;
        self.last_plan_hash = snapshot.last_plan_hash;
        Ok(())
    }

    #[must_use]
    pub fn plan_gc_readonly(&self, current_tick: u64) -> GcPlan {
        self.build_plan(current_tick)
    }

    pub fn plan_gc(&mut self, current_tick: u64) -> GcPlan {
        let plan = self.build_plan(current_tick);
        self.last_planned_tick = Some(current_tick);
        self.last_plan_hash = Some(plan.plan_hash);
        plan
    }

    pub fn apply_plan(&mut self, plan: &GcPlan) -> GcSweepReceipt {
        let mut reclaimed_ids = Vec::new();
        let mut reclaimed_bytes: u64 = 0;
        let mut missing_ids = Vec::new();

        for id in &plan.reclaim_ids {
            if let Some(removed) = self.assets.remove(id) {
                self.roots.remove(id);
                reclaimed_bytes = reclaimed_bytes.saturating_add(removed.size_bytes);
                reclaimed_ids.push(id.clone());
            } else {
                missing_ids.push(id.clone());
            }
        }

        self.sweep_generation = self.sweep_generation.saturating_add(1);

        GcSweepReceipt {
            reclaimed_ids,
            reclaimed_bytes,
            missing_ids,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_GC_PLANNER_STATE_HASH_DOMAIN);
        hasher.update(&ASSET_GC_PLANNER_SCHEMA_VERSION.to_le_bytes());

        hasher.update(&self.policy.grace_window_ticks.to_le_bytes());
        hasher.update(&self.policy.max_batch_bytes.to_le_bytes());
        hasher.update(&(self.policy.max_batch_assets as u64).to_le_bytes());

        hasher.update(&(self.assets.len() as u64).to_le_bytes());
        for (id, entry) in &self.assets {
            hash_str(&mut hasher, id.as_str());
            hasher.update(&entry.size_bytes.to_le_bytes());
            hasher.update(&[u8::from(entry.pinned)]);
            hasher.update(&entry.last_referenced_tick.to_le_bytes());
            hasher.update(&(entry.dependencies.len() as u64).to_le_bytes());
            for dep in &entry.dependencies {
                hash_str(&mut hasher, dep.as_str());
            }
        }

        hasher.update(&(self.roots.len() as u64).to_le_bytes());
        for root in &self.roots {
            hash_str(&mut hasher, root.as_str());
        }

        match self.last_planned_tick {
            Some(tick) => {
                hasher.update(&[1]);
                hasher.update(&tick.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(&self.sweep_generation.to_le_bytes());

        match self.last_plan_hash {
            Some(digest) => {
                hasher.update(&[1]);
                hasher.update(&digest);
            }
            None => {
                hasher.update(&[0]);
            }
        }

        *hasher.finalize().as_bytes()
    }

    fn build_plan(&self, current_tick: u64) -> GcPlan {
        let mut diagnostics = Vec::new();
        let retained_roots = self.roots.clone();

        if let Some(prev_tick) = self.last_planned_tick
            && current_tick < prev_tick
        {
            diagnostics.push(GcDiagnostic {
                severity: GcDiagnosticSeverity::Warning,
                code: GcDiagnosticCode::TickRollback,
                asset_id: None,
                related_id: None,
                detail: format!(
                    "current tick {current_tick} is earlier than previous planned tick {prev_tick}"
                ),
            });
        }

        if self.policy.max_batch_bytes == 0 {
            diagnostics.push(GcDiagnostic {
                severity: GcDiagnosticSeverity::Warning,
                code: GcDiagnosticCode::ZeroByteBudget,
                asset_id: None,
                related_id: None,
                detail: String::from("gc policy max_batch_bytes is zero"),
            });
        }

        if self.policy.max_batch_assets == 0 {
            diagnostics.push(GcDiagnostic {
                severity: GcDiagnosticSeverity::Warning,
                code: GcDiagnosticCode::ZeroAssetBudget,
                asset_id: None,
                related_id: None,
                detail: String::from("gc policy max_batch_assets is zero"),
            });
        }

        if self.assets.is_empty() {
            diagnostics.push(GcDiagnostic {
                severity: GcDiagnosticSeverity::Info,
                code: GcDiagnosticCode::EmptyAssetGraph,
                asset_id: None,
                related_id: None,
                detail: String::from("asset graph is empty"),
            });
            for root in &self.roots {
                diagnostics.push(GcDiagnostic {
                    severity: GcDiagnosticSeverity::Warning,
                    code: GcDiagnosticCode::MissingRootAsset,
                    asset_id: Some(root.clone()),
                    related_id: None,
                    detail: format!("root asset `{root}` is not registered in asset graph"),
                });
            }
            let mut plan = GcPlan {
                current_tick,
                reclaim_ids: Vec::new(),
                retained_roots,
                reachable_ids: BTreeSet::new(),
                unreachable_cycles: Vec::new(),
                deferred_ids: Vec::new(),
                protected_by_pin: BTreeSet::new(),
                protected_by_grace: BTreeSet::new(),
                estimated_reclaim_bytes: 0,
                diagnostics,
                plan_hash: [0u8; 32],
            };
            plan.plan_hash = compute_plan_hash(&plan, self.policy);
            return plan;
        }

        let node_ids: Vec<AssetNodeId> = self.assets.keys().cloned().collect();
        let node_entries: Vec<&AssetEntry> = self.assets.values().collect();
        let node_count = node_ids.len();

        let mut adjacency: Vec<Vec<usize>> = vec![Vec::new(); node_count];
        let mut has_self_loop: Vec<bool> = vec![false; node_count];

        for (index, (node_id, entry)) in node_ids.iter().zip(node_entries.iter()).enumerate() {
            for dep in &entry.dependencies {
                if dep == node_id {
                    has_self_loop[index] = true;
                    diagnostics.push(GcDiagnostic {
                        severity: GcDiagnosticSeverity::Info,
                        code: GcDiagnosticCode::SelfLoop,
                        asset_id: Some(node_id.clone()),
                        related_id: Some(dep.clone()),
                        detail: format!("asset `{node_id}` references itself"),
                    });
                }
                match node_ids.binary_search(dep) {
                    Ok(dep_index) => adjacency[index].push(dep_index),
                    Err(_) => {
                        diagnostics.push(GcDiagnostic {
                            severity: GcDiagnosticSeverity::Warning,
                            code: GcDiagnosticCode::DanglingDependency,
                            asset_id: Some(node_id.clone()),
                            related_id: Some(dep.clone()),
                            detail: format!(
                                "asset `{node_id}` depends on unregistered asset `{dep}`"
                            ),
                        });
                    }
                }
            }
        }

        let mut reachable = vec![false; node_count];
        let mut dfs_stack: Vec<usize> = Vec::new();

        for root in &self.roots {
            match node_ids.binary_search(root) {
                Ok(root_index) => {
                    if !reachable[root_index] {
                        reachable[root_index] = true;
                        dfs_stack.push(root_index);
                    }
                }
                Err(_) => {
                    diagnostics.push(GcDiagnostic {
                        severity: GcDiagnosticSeverity::Warning,
                        code: GcDiagnosticCode::MissingRootAsset,
                        asset_id: Some(root.clone()),
                        related_id: None,
                        detail: format!("root asset `{root}` is not registered in asset graph"),
                    });
                }
            }
        }

        while let Some(current_idx) = dfs_stack.pop() {
            for &next_idx in &adjacency[current_idx] {
                if !reachable[next_idx] {
                    reachable[next_idx] = true;
                    dfs_stack.push(next_idx);
                }
            }
        }

        let mut reachable_ids = BTreeSet::new();
        for (idx, is_reachable) in reachable.iter().copied().enumerate() {
            if is_reachable {
                reachable_ids.insert(node_ids[idx].clone());
            }
        }

        let unreachable_cycles = find_unreachable_cycle_islands(
            &node_ids,
            &node_entries,
            &adjacency,
            &has_self_loop,
            &reachable,
        );

        for cycle in &unreachable_cycles {
            let member_list: Vec<&str> = cycle.nodes.iter().map(AssetNodeId::as_str).collect();
            diagnostics.push(GcDiagnostic {
                severity: GcDiagnosticSeverity::Info,
                code: GcDiagnosticCode::UnreachableCycleIsland,
                asset_id: cycle.nodes.first().cloned(),
                related_id: None,
                detail: format!(
                    "unreachable reference cycle island detected ({} nodes, {} bytes): {}",
                    cycle.nodes.len(),
                    cycle.total_bytes,
                    member_list.join(" -> ")
                ),
            });
        }

        let mut protected_by_pin = BTreeSet::new();
        let mut protected_by_grace = BTreeSet::new();
        let mut candidates: Vec<(u64, usize)> = Vec::new();

        for idx in 0..node_count {
            if reachable[idx] {
                continue;
            }
            let entry = node_entries[idx];
            if entry.pinned {
                protected_by_pin.insert(node_ids[idx].clone());
                continue;
            }
            if current_tick < entry.last_referenced_tick {
                diagnostics.push(GcDiagnostic {
                    severity: GcDiagnosticSeverity::Warning,
                    code: GcDiagnosticCode::TickRollback,
                    asset_id: Some(node_ids[idx].clone()),
                    related_id: None,
                    detail: format!(
                        "current tick {current_tick} is earlier than asset `{}` last_referenced_tick {}",
                        node_ids[idx], entry.last_referenced_tick
                    ),
                });
                protected_by_grace.insert(node_ids[idx].clone());
                continue;
            }
            let elapsed = current_tick.saturating_sub(entry.last_referenced_tick);
            if elapsed < self.policy.grace_window_ticks {
                protected_by_grace.insert(node_ids[idx].clone());
                continue;
            }
            candidates.push((entry.last_referenced_tick, idx));
        }

        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut reclaim_ids = Vec::new();
        let mut deferred_ids = Vec::new();
        let mut estimated_reclaim_bytes: u64 = 0;

        for (_, idx) in candidates {
            let size = node_entries[idx].size_bytes;
            let within_count = reclaim_ids.len() < self.policy.max_batch_assets;
            let next_bytes = estimated_reclaim_bytes.saturating_add(size);
            let within_bytes = next_bytes <= self.policy.max_batch_bytes
                && (size == 0 || self.policy.max_batch_bytes > 0);
            if within_count && within_bytes {
                reclaim_ids.push(node_ids[idx].clone());
                estimated_reclaim_bytes = next_bytes;
            } else {
                deferred_ids.push(node_ids[idx].clone());
            }
        }

        let mut plan = GcPlan {
            current_tick,
            reclaim_ids,
            retained_roots,
            reachable_ids,
            unreachable_cycles,
            deferred_ids,
            protected_by_pin,
            protected_by_grace,
            estimated_reclaim_bytes,
            diagnostics,
            plan_hash: [0u8; 32],
        };
        plan.plan_hash = compute_plan_hash(&plan, self.policy);
        plan
    }
}

impl PieParticipant for AssetGcPlanner {
    fn participant_name(&self) -> &'static str {
        "assets.asset_gc_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            let _ = self.restore_snapshot(&snapshot);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

struct TarjanFrame {
    node: usize,
    next_edge: usize,
}

fn find_unreachable_cycle_islands(
    node_ids: &[AssetNodeId],
    node_entries: &[&AssetEntry],
    adjacency: &[Vec<usize>],
    has_self_loop: &[bool],
    reachable: &[bool],
) -> Vec<GcCycleIsland> {
    let n = node_ids.len();
    let mut index_counter: usize = 0;
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call_stack: Vec<TarjanFrame> = Vec::new();
    let mut cycles: Vec<GcCycleIsland> = Vec::new();

    for start in 0..n {
        if reachable[start] || indices[start].is_some() {
            continue;
        }

        indices[start] = Some(index_counter);
        lowlink[start] = index_counter;
        index_counter = index_counter.saturating_add(1);
        tarjan_stack.push(start);
        on_stack[start] = true;
        call_stack.push(TarjanFrame {
            node: start,
            next_edge: 0,
        });

        while let Some(frame) = call_stack.last_mut() {
            let u = frame.node;
            if frame.next_edge < adjacency[u].len() {
                let v = adjacency[u][frame.next_edge];
                frame.next_edge += 1;
                if reachable[v] {
                    continue;
                }
                if indices[v].is_none() {
                    indices[v] = Some(index_counter);
                    lowlink[v] = index_counter;
                    index_counter = index_counter.saturating_add(1);
                    tarjan_stack.push(v);
                    on_stack[v] = true;
                    call_stack.push(TarjanFrame {
                        node: v,
                        next_edge: 0,
                    });
                } else if on_stack[v]
                    && let Some(v_index) = indices[v]
                    && v_index < lowlink[u]
                {
                    lowlink[u] = v_index;
                }
            } else {
                let finished_node = u;
                call_stack.pop();

                if let Some(parent_frame) = call_stack.last() {
                    let parent = parent_frame.node;
                    if lowlink[finished_node] < lowlink[parent] {
                        lowlink[parent] = lowlink[finished_node];
                    }
                }

                if indices[finished_node] == Some(lowlink[finished_node]) {
                    let mut component: Vec<usize> = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        component.push(w);
                        if w == finished_node {
                            break;
                        }
                    }

                    let is_cycle = component.len() > 1
                        || (component.len() == 1 && has_self_loop[component[0]]);
                    if is_cycle {
                        component.sort_unstable();
                        let mut nodes = Vec::with_capacity(component.len());
                        let mut total_bytes: u64 = 0;
                        let mut has_pinned_member = false;
                        for member in component {
                            nodes.push(node_ids[member].clone());
                            total_bytes =
                                total_bytes.saturating_add(node_entries[member].size_bytes);
                            if node_entries[member].pinned {
                                has_pinned_member = true;
                            }
                        }
                        cycles.push(GcCycleIsland {
                            nodes,
                            total_bytes,
                            has_pinned_member,
                        });
                    }
                }
            }
        }
    }

    cycles.sort_by(|a, b| a.nodes.cmp(&b.nodes));
    cycles
}

fn compute_plan_hash(plan: &GcPlan, policy: GcPolicy) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ASSET_GC_PLAN_HASH_DOMAIN);
    hasher.update(&ASSET_GC_PLANNER_SCHEMA_VERSION.to_le_bytes());
    hasher.update(&plan.current_tick.to_le_bytes());
    hasher.update(&policy.grace_window_ticks.to_le_bytes());
    hasher.update(&policy.max_batch_bytes.to_le_bytes());
    hasher.update(&(policy.max_batch_assets as u64).to_le_bytes());

    hasher.update(&(plan.reclaim_ids.len() as u64).to_le_bytes());
    for id in &plan.reclaim_ids {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&(plan.retained_roots.len() as u64).to_le_bytes());
    for id in &plan.retained_roots {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&(plan.reachable_ids.len() as u64).to_le_bytes());
    for id in &plan.reachable_ids {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&(plan.unreachable_cycles.len() as u64).to_le_bytes());
    for cycle in &plan.unreachable_cycles {
        hasher.update(&(cycle.nodes.len() as u64).to_le_bytes());
        for id in &cycle.nodes {
            hash_str(&mut hasher, id.as_str());
        }
        hasher.update(&cycle.total_bytes.to_le_bytes());
        hasher.update(&[u8::from(cycle.has_pinned_member)]);
    }

    hasher.update(&(plan.deferred_ids.len() as u64).to_le_bytes());
    for id in &plan.deferred_ids {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&(plan.protected_by_pin.len() as u64).to_le_bytes());
    for id in &plan.protected_by_pin {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&(plan.protected_by_grace.len() as u64).to_le_bytes());
    for id in &plan.protected_by_grace {
        hash_str(&mut hasher, id.as_str());
    }

    hasher.update(&plan.estimated_reclaim_bytes.to_le_bytes());

    hasher.update(&(plan.diagnostics.len() as u64).to_le_bytes());
    for diag in &plan.diagnostics {
        hasher.update(&[diag.severity as u8]);
        hasher.update(&[diag.code as u8]);
        match &diag.asset_id {
            Some(id) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, id.as_str());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match &diag.related_id {
            Some(id) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, id.as_str());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_str(&mut hasher, &diag.detail);
    }

    *hasher.finalize().as_bytes()
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(raw: &str) -> AssetNodeId {
        match AssetNodeId::new(raw) {
            Ok(node_id) => node_id,
            Err(err) => panic!("valid test asset id `{raw}` failed: {err}"),
        }
    }

    #[test]
    fn empty_id_rejected() {
        assert_eq!(
            AssetNodeId::new(""),
            Err(AssetGcPlannerError::EmptyAssetNodeId)
        );
        assert_eq!(
            AssetNodeId::new("   "),
            Err(AssetGcPlannerError::EmptyAssetNodeId)
        );
    }

    #[test]
    fn pie_roundtrip_restores_exact_state_hash() {
        let mut planner = AssetGcPlanner::new(GcPolicy::new(10, 1024, 4));
        planner.register_asset(id("root"), AssetEntry::new(100, BTreeSet::new(), false, 1));
        planner.add_root(id("root"));
        let baseline_hash = PieParticipant::state_hash(&planner);

        planner.capture_pie_snapshot();
        planner.register_asset(
            id("temp_pie_asset"),
            AssetEntry::new(512, BTreeSet::new(), true, 5),
        );
        let _ = planner.plan_gc(50);
        assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);

        planner.reset_pie_state();
        assert_eq!(planner.asset_count(), 0);

        planner.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
        assert_eq!(planner.asset_count(), 1);
    }
}
