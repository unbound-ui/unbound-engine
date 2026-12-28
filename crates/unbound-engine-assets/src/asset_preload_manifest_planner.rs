use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

pub const ASSET_PRELOAD_MANIFEST_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_preload_manifest_planner.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PreloadAssetId(pub u64);

impl fmt::Display for PreloadAssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PreloadPriority {
    Background = 0,
    WarmCache = 1,
    GameplayRequired = 2,
    CriticalPath = 3,
}

impl PreloadPriority {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Background => 0,
            Self::WarmCache => 1,
            Self::GameplayRequired => 2,
            Self::CriticalPath => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloadAssetEntry {
    pub asset_id: PreloadAssetId,
    pub size_bytes: u64,
    pub priority: PreloadPriority,
    pub dependencies: BTreeSet<PreloadAssetId>,
    pub already_resident: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloadBudget {
    pub max_bytes_per_slice: u64,
    pub max_items_per_slice: usize,
    pub allow_oversized_single_item: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloadSlice {
    pub slice_index: u32,
    pub assets: Vec<PreloadAssetId>,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreloadPlanError {
    CyclicDependency {
        cycle_nodes: Vec<PreloadAssetId>,
    },
    MissingDependency {
        asset_id: PreloadAssetId,
        missing_dep: PreloadAssetId,
    },
    OversizedAsset {
        asset_id: PreloadAssetId,
        size_bytes: u64,
    },
    InvalidBudget,
}

impl fmt::Display for PreloadPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CyclicDependency { cycle_nodes } => {
                write!(
                    f,
                    "cyclic asset preload dependency involving {cycle_nodes:?}"
                )
            }
            Self::MissingDependency {
                asset_id,
                missing_dep,
            } => write!(f, "asset {asset_id} depends on missing asset {missing_dep}"),
            Self::OversizedAsset {
                asset_id,
                size_bytes,
            } => write!(
                f,
                "asset {asset_id} ({size_bytes} bytes) exceeds slice byte budget"
            ),
            Self::InvalidBudget => {
                write!(
                    f,
                    "preload budget max_bytes_per_slice and max_items_per_slice must be > 0"
                )
            }
        }
    }
}

impl std::error::Error for PreloadPlanError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreloadPlan {
    pub slices: Vec<PreloadSlice>,
    pub skipped_resident: Vec<PreloadAssetId>,
    pub total_scheduled_bytes: u64,
    pub critical_path_slice_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReadyKey {
    effective_priority_desc: Reverse<PreloadPriority>,
    downstream_fan_out_desc: Reverse<usize>,
    size_bytes: u64,
    asset_id: PreloadAssetId,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPreloadManifestPlanner {
    entries: BTreeMap<PreloadAssetId, PreloadAssetEntry>,
}

impl AssetPreloadManifestPlanner {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn add_entry(&mut self, entry: PreloadAssetEntry) {
        self.entries.insert(entry.asset_id, entry);
    }

    pub fn mark_resident(&mut self, asset_id: PreloadAssetId, resident: bool) -> bool {
        if let Some(entry) = self.entries.get_mut(&asset_id) {
            entry.already_resident = resident;
            true
        } else {
            false
        }
    }

    pub fn plan(&self, budget: PreloadBudget) -> Result<PreloadPlan, PreloadPlanError> {
        if budget.max_bytes_per_slice == 0 || budget.max_items_per_slice == 0 {
            return Err(PreloadPlanError::InvalidBudget);
        }

        self.validate_dependencies()?;
        let full_topo = self.topological_order_full()?;
        let effective_priorities = self.propagate_effective_priorities(&full_topo);

        let mut skipped_resident = Vec::new();
        let mut active_ids = BTreeSet::new();
        for (&asset_id, entry) in &self.entries {
            if entry.already_resident {
                skipped_resident.push(asset_id);
            } else {
                if entry.size_bytes > budget.max_bytes_per_slice
                    && !budget.allow_oversized_single_item
                {
                    return Err(PreloadPlanError::OversizedAsset {
                        asset_id,
                        size_bytes: entry.size_bytes,
                    });
                }
                active_ids.insert(asset_id);
            }
        }

        let ordered_active = self.kahn_schedule_active(&active_ids, &effective_priorities);
        let (slices, total_scheduled_bytes, critical_path_slice_count) =
            self.partition_slices(&ordered_active, &effective_priorities, budget);

        Ok(PreloadPlan {
            slices,
            skipped_resident,
            total_scheduled_bytes,
            critical_path_slice_count,
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_PRELOAD_MANIFEST_PLANNER_STATE_HASH_DOMAIN);
        let entry_count = u64::try_from(self.entries.len()).unwrap_or(u64::MAX);
        hasher.update(&entry_count.to_le_bytes());

        for (&asset_id, entry) in &self.entries {
            hasher.update(&asset_id.0.to_le_bytes());
            hasher.update(&entry.size_bytes.to_le_bytes());
            hasher.update(&[entry.priority.as_u8()]);
            hasher.update(&[u8::from(entry.already_resident)]);
            let dep_count = u64::try_from(entry.dependencies.len()).unwrap_or(u64::MAX);
            hasher.update(&dep_count.to_le_bytes());
            for &dep in &entry.dependencies {
                hasher.update(&dep.0.to_le_bytes());
            }
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.entries.clear();
    }

    fn validate_dependencies(&self) -> Result<(), PreloadPlanError> {
        for (&asset_id, entry) in &self.entries {
            for &dep in &entry.dependencies {
                if !self.entries.contains_key(&dep) {
                    return Err(PreloadPlanError::MissingDependency {
                        asset_id,
                        missing_dep: dep,
                    });
                }
            }
        }
        Ok(())
    }

    fn topological_order_full(&self) -> Result<Vec<PreloadAssetId>, PreloadPlanError> {
        let mut in_degree: BTreeMap<PreloadAssetId, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<PreloadAssetId, BTreeSet<PreloadAssetId>> = BTreeMap::new();

        for &asset_id in self.entries.keys() {
            in_degree.insert(asset_id, 0);
            dependents.insert(asset_id, BTreeSet::new());
        }

        for (&asset_id, entry) in &self.entries {
            if let Some(deg) = in_degree.get_mut(&asset_id) {
                *deg = entry.dependencies.len();
            }
            for &dep in &entry.dependencies {
                if let Some(children) = dependents.get_mut(&dep) {
                    children.insert(asset_id);
                }
            }
        }

        let mut ready: BTreeSet<PreloadAssetId> = in_degree
            .iter()
            .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
            .collect();

        let mut order = Vec::with_capacity(self.entries.len());
        while let Some(node) = ready.pop_first() {
            order.push(node);
            if let Some(children) = dependents.get(&node) {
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

        if order.len() == self.entries.len() {
            return Ok(order);
        }

        let remaining: BTreeSet<PreloadAssetId> = in_degree
            .into_iter()
            .filter_map(|(id, deg)| if deg > 0 { Some(id) } else { None })
            .collect();
        let cycle_nodes = self.collect_cycle_nodes(&remaining);
        Err(PreloadPlanError::CyclicDependency { cycle_nodes })
    }

    fn collect_cycle_nodes(&self, remaining: &BTreeSet<PreloadAssetId>) -> Vec<PreloadAssetId> {
        let mut index_counter: usize = 0;
        let mut indices: BTreeMap<PreloadAssetId, usize> = BTreeMap::new();
        let mut lowlinks: BTreeMap<PreloadAssetId, usize> = BTreeMap::new();
        let mut on_stack: BTreeSet<PreloadAssetId> = BTreeSet::new();
        let mut tarjan_stack: Vec<PreloadAssetId> = Vec::new();
        let mut cycle_set: BTreeSet<PreloadAssetId> = BTreeSet::new();

        for &start in remaining {
            if indices.contains_key(&start) {
                continue;
            }

            let mut call_stack: Vec<(PreloadAssetId, Vec<PreloadAssetId>, usize)> = Vec::new();
            indices.insert(start, index_counter);
            lowlinks.insert(start, index_counter);
            index_counter += 1;
            tarjan_stack.push(start);
            on_stack.insert(start);
            let start_deps = self.remaining_deps(start, remaining);
            call_stack.push((start, start_deps, 0));

            while let Some((v, deps, next_idx)) = call_stack.last_mut() {
                let v_id = *v;
                if *next_idx < deps.len() {
                    let w = deps[*next_idx];
                    *next_idx += 1;
                    if let Entry::Vacant(vacant) = indices.entry(w) {
                        vacant.insert(index_counter);
                        lowlinks.insert(w, index_counter);
                        index_counter += 1;
                        tarjan_stack.push(w);
                        on_stack.insert(w);
                        let w_deps = self.remaining_deps(w, remaining);
                        call_stack.push((w, w_deps, 0));
                    } else if on_stack.contains(&w)
                        && let (Some(&w_idx), Some(v_low)) =
                            (indices.get(&w), lowlinks.get_mut(&v_id))
                    {
                        *v_low = (*v_low).min(w_idx);
                    }
                } else {
                    let finished_v = v_id;
                    let finished_low = lowlinks.get(&finished_v).copied().unwrap_or(0);
                    let finished_idx = indices.get(&finished_v).copied().unwrap_or(0);
                    call_stack.pop();

                    if let Some((parent, _, _)) = call_stack.last()
                        && let Some(parent_low) = lowlinks.get_mut(parent)
                    {
                        *parent_low = (*parent_low).min(finished_low);
                    }

                    if finished_low == finished_idx {
                        let mut component = Vec::new();
                        while let Some(member) = tarjan_stack.pop() {
                            on_stack.remove(&member);
                            component.push(member);
                            if member == finished_v {
                                break;
                            }
                        }
                        if component.len() > 1 {
                            for member in component {
                                cycle_set.insert(member);
                            }
                        } else if let Some(&only) = component.first()
                            && self
                                .entries
                                .get(&only)
                                .is_some_and(|e| e.dependencies.contains(&only))
                        {
                            cycle_set.insert(only);
                        }
                    }
                }
            }
        }

        if cycle_set.is_empty() {
            remaining.iter().copied().collect()
        } else {
            cycle_set.into_iter().collect()
        }
    }

    fn remaining_deps(
        &self,
        asset_id: PreloadAssetId,
        remaining: &BTreeSet<PreloadAssetId>,
    ) -> Vec<PreloadAssetId> {
        self.entries
            .get(&asset_id)
            .map(|entry| {
                entry
                    .dependencies
                    .iter()
                    .copied()
                    .filter(|dep| remaining.contains(dep))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn propagate_effective_priorities(
        &self,
        full_topo: &[PreloadAssetId],
    ) -> BTreeMap<PreloadAssetId, PreloadPriority> {
        let mut effective: BTreeMap<PreloadAssetId, Option<PreloadPriority>> = BTreeMap::new();
        for (&asset_id, entry) in &self.entries {
            let initial = if entry.already_resident {
                None
            } else {
                Some(entry.priority)
            };
            effective.insert(asset_id, initial);
        }

        for &asset_id in full_topo.iter().rev() {
            let Some(current_prio) = effective.get(&asset_id).copied().flatten() else {
                continue;
            };
            if let Some(entry) = self.entries.get(&asset_id) {
                for &dep in &entry.dependencies {
                    if let Some(slot) = effective.get_mut(&dep) {
                        *slot = Some(slot.map_or(current_prio, |prev| prev.max(current_prio)));
                    }
                }
            }
        }

        effective
            .into_iter()
            .filter_map(|(id, prio)| prio.map(|p| (id, p)))
            .collect()
    }

    fn kahn_schedule_active(
        &self,
        active_ids: &BTreeSet<PreloadAssetId>,
        effective_priorities: &BTreeMap<PreloadAssetId, PreloadPriority>,
    ) -> Vec<PreloadAssetId> {
        let mut in_degree: BTreeMap<PreloadAssetId, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<PreloadAssetId, BTreeSet<PreloadAssetId>> = BTreeMap::new();

        for &asset_id in active_ids {
            in_degree.insert(asset_id, 0);
            dependents.insert(asset_id, BTreeSet::new());
        }

        for &asset_id in active_ids {
            if let Some(entry) = self.entries.get(&asset_id) {
                let mut unmet = 0usize;
                for &dep in &entry.dependencies {
                    if active_ids.contains(&dep) {
                        unmet += 1;
                        if let Some(children) = dependents.get_mut(&dep) {
                            children.insert(asset_id);
                        }
                    }
                }
                if let Some(deg) = in_degree.get_mut(&asset_id) {
                    *deg = unmet;
                }
            }
        }

        let make_key = |asset_id: PreloadAssetId| -> ReadyKey {
            let eff_prio = effective_priorities
                .get(&asset_id)
                .copied()
                .unwrap_or(PreloadPriority::Background);
            let fan_out = dependents.get(&asset_id).map_or(0, BTreeSet::len);
            let size_bytes = self.entries.get(&asset_id).map_or(0, |e| e.size_bytes);
            ReadyKey {
                effective_priority_desc: Reverse(eff_prio),
                downstream_fan_out_desc: Reverse(fan_out),
                size_bytes,
                asset_id,
            }
        };

        let mut ready: BTreeSet<ReadyKey> = in_degree
            .iter()
            .filter_map(|(&id, &deg)| if deg == 0 { Some(make_key(id)) } else { None })
            .collect();

        let mut ordered = Vec::with_capacity(active_ids.len());
        while let Some(key) = ready.pop_first() {
            let node = key.asset_id;
            ordered.push(node);
            if let Some(children) = dependents.get(&node) {
                for &child in children {
                    if let Some(deg) = in_degree.get_mut(&child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.insert(make_key(child));
                        }
                    }
                }
            }
        }

        ordered
    }

    fn partition_slices(
        &self,
        ordered_active: &[PreloadAssetId],
        effective_priorities: &BTreeMap<PreloadAssetId, PreloadPriority>,
        budget: PreloadBudget,
    ) -> (Vec<PreloadSlice>, u64, u32) {
        let mut slices: Vec<PreloadSlice> = Vec::new();
        let mut current_assets: Vec<PreloadAssetId> = Vec::new();
        let mut current_bytes: u64 = 0;
        let mut current_has_critical = false;
        let mut total_scheduled_bytes: u64 = 0;
        let mut critical_path_slice_count: u32 = 0;

        let flush_slice = |slices: &mut Vec<PreloadSlice>,
                           assets: &mut Vec<PreloadAssetId>,
                           bytes: &mut u64,
                           has_critical: &mut bool,
                           critical_count: &mut u32| {
            if assets.is_empty() {
                return;
            }
            let slice_index = u32::try_from(slices.len()).unwrap_or(u32::MAX);
            slices.push(PreloadSlice {
                slice_index,
                assets: std::mem::take(assets),
                total_bytes: *bytes,
            });
            if *has_critical {
                *critical_count = critical_count.saturating_add(1);
            }
            *bytes = 0;
            *has_critical = false;
        };

        for &asset_id in ordered_active {
            let size_bytes = self.entries.get(&asset_id).map_or(0, |e| e.size_bytes);
            let is_critical =
                effective_priorities.get(&asset_id).copied() == Some(PreloadPriority::CriticalPath);
            total_scheduled_bytes = total_scheduled_bytes.saturating_add(size_bytes);

            if size_bytes > budget.max_bytes_per_slice {
                flush_slice(
                    &mut slices,
                    &mut current_assets,
                    &mut current_bytes,
                    &mut current_has_critical,
                    &mut critical_path_slice_count,
                );
                let slice_index = u32::try_from(slices.len()).unwrap_or(u32::MAX);
                slices.push(PreloadSlice {
                    slice_index,
                    assets: vec![asset_id],
                    total_bytes: size_bytes,
                });
                if is_critical {
                    critical_path_slice_count = critical_path_slice_count.saturating_add(1);
                }
                continue;
            }

            let fits_items = current_assets.len() < budget.max_items_per_slice;
            let fits_bytes = current_bytes
                .checked_add(size_bytes)
                .is_some_and(|sum| sum <= budget.max_bytes_per_slice);

            if !current_assets.is_empty() && (!fits_items || !fits_bytes) {
                flush_slice(
                    &mut slices,
                    &mut current_assets,
                    &mut current_bytes,
                    &mut current_has_critical,
                    &mut critical_path_slice_count,
                );
            }

            current_assets.push(asset_id);
            current_bytes = current_bytes.saturating_add(size_bytes);
            current_has_critical |= is_critical;
        }

        flush_slice(
            &mut slices,
            &mut current_assets,
            &mut current_bytes,
            &mut current_has_critical,
            &mut critical_path_slice_count,
        );

        (slices, total_scheduled_bytes, critical_path_slice_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        id: u64,
        size_bytes: u64,
        priority: PreloadPriority,
        deps: &[u64],
        already_resident: bool,
    ) -> PreloadAssetEntry {
        PreloadAssetEntry {
            asset_id: PreloadAssetId(id),
            size_bytes,
            priority,
            dependencies: deps.iter().copied().map(PreloadAssetId).collect(),
            already_resident,
        }
    }

    #[test]
    fn empty_manifest_produces_empty_plan() {
        let planner = AssetPreloadManifestPlanner::new();
        let plan = planner
            .plan(PreloadBudget {
                max_bytes_per_slice: 1024,
                max_items_per_slice: 4,
                allow_oversized_single_item: false,
            })
            .unwrap();
        assert!(plan.slices.is_empty());
        assert!(plan.skipped_resident.is_empty());
        assert_eq!(plan.total_scheduled_bytes, 0);
        assert_eq!(plan.critical_path_slice_count, 0);
    }

    #[test]
    fn self_cycle_is_detected() {
        let mut planner = AssetPreloadManifestPlanner::new();
        planner.add_entry(entry(7, 64, PreloadPriority::CriticalPath, &[7], false));
        let err = planner
            .plan(PreloadBudget {
                max_bytes_per_slice: 1024,
                max_items_per_slice: 4,
                allow_oversized_single_item: false,
            })
            .unwrap_err();
        assert_eq!(
            err,
            PreloadPlanError::CyclicDependency {
                cycle_nodes: vec![PreloadAssetId(7)],
            }
        );
    }

    #[test]
    fn mark_resident_returns_false_for_unknown_asset() {
        let mut planner = AssetPreloadManifestPlanner::new();
        assert!(!planner.mark_resident(PreloadAssetId(99), true));
        planner.add_entry(entry(99, 128, PreloadPriority::WarmCache, &[], false));
        assert!(planner.mark_resident(PreloadAssetId(99), true));
    }
}
