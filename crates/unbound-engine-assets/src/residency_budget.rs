use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::uid::AssetKind;

pub const DEFAULT_RESIDENCY_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
pub const RESIDENCY_BUDGET_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:residency-budget-state:v1";
pub const RESIDENCY_EVICTION_PLAN_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets:residency-eviction-plan:v1";

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ResidencyPriority {
    Low = 0,
    #[default]
    Normal = 1,
    High = 2,
    Critical = 3,
}

impl ResidencyPriority {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BudgetScope {
    Global,
    Kind(AssetKind),
}

impl fmt::Display for BudgetScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => write!(f, "Global"),
            Self::Kind(kind) => write!(f, "Kind({kind:?})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EvictionReason {
    GlobalBudgetExceeded,
    KindBudgetExceeded(AssetKind),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResidencyError {
    EmptyAssetKey,
    AssetNotFound {
        asset_key: String,
    },
    DuplicateAsset {
        asset_key: String,
    },
    BudgetExhausted {
        scope: BudgetScope,
        current_bytes: u64,
        limit_bytes: u64,
        pinned_bytes: u64,
        deficit_bytes: u64,
    },
    SizeOverflow,
}

impl fmt::Display for ResidencyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetKey => write!(f, "asset key must not be empty"),
            Self::AssetNotFound { asset_key } => {
                write!(f, "resident asset not found: `{asset_key}`")
            }
            Self::DuplicateAsset { asset_key } => {
                write!(f, "resident asset already registered: `{asset_key}`")
            }
            Self::BudgetExhausted {
                scope,
                current_bytes,
                limit_bytes,
                pinned_bytes,
                deficit_bytes,
            } => write!(
                f,
                "residency budget exhausted for {scope}: current={current_bytes}B, limit={limit_bytes}B, pinned={pinned_bytes}B, deficit={deficit_bytes}B"
            ),
            Self::SizeOverflow => write!(f, "residency byte counter overflow"),
        }
    }
}

impl Error for ResidencyError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyBudgetConfig {
    pub max_total_bytes: u64,
    pub per_kind_limits: BTreeMap<AssetKind, u64>,
}

impl Default for ResidencyBudgetConfig {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_RESIDENCY_MAX_TOTAL_BYTES,
            per_kind_limits: BTreeMap::new(),
        }
    }
}

impl ResidencyBudgetConfig {
    #[must_use]
    pub const fn new(max_total_bytes: u64) -> Self {
        Self {
            max_total_bytes,
            per_kind_limits: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_kind_limit(mut self, kind: AssetKind, limit_bytes: u64) -> Self {
        self.per_kind_limits.insert(kind, limit_bytes);
        self
    }

    pub fn set_kind_limit(&mut self, kind: AssetKind, limit_bytes: u64) -> Option<u64> {
        self.per_kind_limits.insert(kind, limit_bytes)
    }

    pub fn clear_kind_limit(&mut self, kind: AssetKind) -> Option<u64> {
        self.per_kind_limits.remove(&kind)
    }

    #[must_use]
    pub fn kind_limit(&self, kind: AssetKind) -> Option<u64> {
        self.per_kind_limits.get(&kind).copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetResidencyEntry {
    pub asset_key: String,
    pub kind: AssetKind,
    pub size_bytes: u64,
    pub last_access_tick: u64,
    pub priority: ResidencyPriority,
    pub pinned: bool,
}

impl AssetResidencyEntry {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        kind: AssetKind,
        size_bytes: u64,
        last_access_tick: u64,
        priority: ResidencyPriority,
        pinned: bool,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            kind,
            size_bytes,
            last_access_tick,
            priority,
            pinned,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionCandidate {
    pub asset_key: String,
    pub kind: AssetKind,
    pub size_bytes: u64,
    pub last_access_tick: u64,
    pub priority: ResidencyPriority,
    pub reason: EvictionReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionPlan {
    pub candidates: Vec<EvictionCandidate>,
    pub reclaimed_bytes: u64,
    pub remaining_total_bytes: u64,
    pub remaining_kind_bytes: BTreeMap<AssetKind, u64>,
    pub plan_hash: [u8; 32],
}

impl EvictionPlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    #[must_use]
    pub fn evicted_keys(&self) -> Vec<&str> {
        self.candidates
            .iter()
            .map(|candidate| candidate.asset_key.as_str())
            .collect()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyUsageSummary {
    pub total_bytes: u64,
    pub pinned_bytes: u64,
    pub evictable_bytes: u64,
    pub asset_count: usize,
    pub pinned_count: usize,
    pub per_kind_bytes: BTreeMap<AssetKind, u64>,
    pub per_kind_pinned_bytes: BTreeMap<AssetKind, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidencyBudgetSnapshot {
    pub config: ResidencyBudgetConfig,
    pub logical_tick: u64,
    pub entries: BTreeMap<String, AssetResidencyEntry>,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResidencyBudgetGovernor {
    config: ResidencyBudgetConfig,
    logical_tick: u64,
    entries: BTreeMap<String, AssetResidencyEntry>,
    pinned_keys: BTreeSet<String>,
    pie_snapshot: Option<ResidencyBudgetSnapshot>,
}

impl Default for ResidencyBudgetGovernor {
    fn default() -> Self {
        Self::new(ResidencyBudgetConfig::default())
    }
}

impl ResidencyBudgetGovernor {
    #[must_use]
    pub fn new(config: ResidencyBudgetConfig) -> Self {
        Self {
            config,
            logical_tick: 0,
            entries: BTreeMap::new(),
            pinned_keys: BTreeSet::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn config(&self) -> &ResidencyBudgetConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: ResidencyBudgetConfig) {
        self.config = config;
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    pub fn advance_tick(&mut self, delta: u64) -> u64 {
        self.logical_tick = self.logical_tick.saturating_add(delta);
        self.logical_tick
    }

    pub fn set_logical_tick(&mut self, tick: u64) {
        self.logical_tick = tick;
    }

    pub fn register(&mut self, entry: AssetResidencyEntry) -> Result<(), ResidencyError> {
        validate_asset_key(&entry.asset_key)?;
        if self.entries.contains_key(&entry.asset_key) {
            return Err(ResidencyError::DuplicateAsset {
                asset_key: entry.asset_key,
            });
        }
        self.check_total_overflow_after_change(0, entry.size_bytes)?;
        if entry.pinned {
            self.pinned_keys.insert(entry.asset_key.clone());
        }
        self.entries.insert(entry.asset_key.clone(), entry);
        Ok(())
    }

    pub fn upsert(
        &mut self,
        entry: AssetResidencyEntry,
    ) -> Result<Option<AssetResidencyEntry>, ResidencyError> {
        validate_asset_key(&entry.asset_key)?;
        let previous_size = self
            .entries
            .get(&entry.asset_key)
            .map_or(0, |existing| existing.size_bytes);
        self.check_total_overflow_after_change(previous_size, entry.size_bytes)?;
        if entry.pinned {
            self.pinned_keys.insert(entry.asset_key.clone());
        } else {
            self.pinned_keys.remove(&entry.asset_key);
        }
        Ok(self.entries.insert(entry.asset_key.clone(), entry))
    }

    pub fn update(
        &mut self,
        asset_key: &str,
        size_bytes: u64,
        priority: ResidencyPriority,
        last_access_tick: u64,
    ) -> Result<(), ResidencyError> {
        let Some(existing_size) = self.entries.get(asset_key).map(|entry| entry.size_bytes) else {
            return Err(ResidencyError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        self.check_total_overflow_after_change(existing_size, size_bytes)?;
        if let Some(entry) = self.entries.get_mut(asset_key) {
            entry.size_bytes = size_bytes;
            entry.priority = priority;
            entry.last_access_tick = last_access_tick;
        }
        Ok(())
    }

    pub fn touch(&mut self, asset_key: &str, access_tick: u64) -> Result<(), ResidencyError> {
        let Some(entry) = self.entries.get_mut(asset_key) else {
            return Err(ResidencyError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        entry.last_access_tick = access_tick;
        Ok(())
    }

    pub fn release(&mut self, asset_key: &str) -> Result<AssetResidencyEntry, ResidencyError> {
        let Some(removed) = self.entries.remove(asset_key) else {
            return Err(ResidencyError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        self.pinned_keys.remove(asset_key);
        Ok(removed)
    }

    pub fn pin(&mut self, asset_key: &str) -> Result<(), ResidencyError> {
        self.set_pinned(asset_key, true)
    }

    pub fn unpin(&mut self, asset_key: &str) -> Result<(), ResidencyError> {
        self.set_pinned(asset_key, false)
    }

    pub fn set_pinned(&mut self, asset_key: &str, pinned: bool) -> Result<(), ResidencyError> {
        let Some(entry) = self.entries.get_mut(asset_key) else {
            return Err(ResidencyError::AssetNotFound {
                asset_key: asset_key.to_owned(),
            });
        };
        entry.pinned = pinned;
        if pinned {
            self.pinned_keys.insert(asset_key.to_owned());
        } else {
            self.pinned_keys.remove(asset_key);
        }
        Ok(())
    }

    #[must_use]
    pub fn get(&self, asset_key: &str) -> Option<&AssetResidencyEntry> {
        self.entries.get(asset_key)
    }

    #[must_use]
    pub fn contains(&self, asset_key: &str) -> bool {
        self.entries.contains_key(asset_key)
    }

    #[must_use]
    pub fn is_pinned(&self, asset_key: &str) -> bool {
        self.pinned_keys.contains(asset_key)
    }

    #[must_use]
    pub fn pinned_keys(&self) -> &BTreeSet<String> {
        &self.pinned_keys
    }

    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, AssetResidencyEntry> {
        &self.entries
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn usage_summary(&self) -> ResidencyUsageSummary {
        let mut summary = ResidencyUsageSummary {
            asset_count: self.entries.len(),
            pinned_count: self.pinned_keys.len(),
            ..ResidencyUsageSummary::default()
        };
        for entry in self.entries.values() {
            summary.total_bytes = summary.total_bytes.saturating_add(entry.size_bytes);
            let kind_total = summary.per_kind_bytes.entry(entry.kind).or_insert(0);
            *kind_total = kind_total.saturating_add(entry.size_bytes);
            if entry.pinned {
                summary.pinned_bytes = summary.pinned_bytes.saturating_add(entry.size_bytes);
                let kind_pinned = summary.per_kind_pinned_bytes.entry(entry.kind).or_insert(0);
                *kind_pinned = kind_pinned.saturating_add(entry.size_bytes);
            } else {
                summary.evictable_bytes = summary.evictable_bytes.saturating_add(entry.size_bytes);
            }
        }
        summary
    }

    #[must_use]
    pub fn is_within_budget(&self) -> bool {
        let summary = self.usage_summary();
        if summary.total_bytes > self.config.max_total_bytes {
            return false;
        }
        for (&kind, &limit) in &self.config.per_kind_limits {
            let used = summary.per_kind_bytes.get(&kind).copied().unwrap_or(0);
            if used > limit {
                return false;
            }
        }
        true
    }

    pub fn plan_eviction(&self) -> Result<EvictionPlan, ResidencyError> {
        let summary = self.usage_summary();
        let mut remaining_total_bytes = summary.total_bytes;
        let mut remaining_kind_bytes = summary.per_kind_bytes.clone();
        let mut selected_keys = BTreeSet::new();
        let mut candidates = Vec::new();
        let mut reclaimed_bytes = 0_u64;

        for (&kind, &kind_limit) in &self.config.per_kind_limits {
            let mut kind_used = remaining_kind_bytes.get(&kind).copied().unwrap_or(0);
            if kind_used <= kind_limit {
                continue;
            }

            let mut kind_pool: Vec<&AssetResidencyEntry> = self
                .entries
                .values()
                .filter(|entry| {
                    entry.kind == kind
                        && !entry.pinned
                        && entry.size_bytes > 0
                        && !selected_keys.contains(&entry.asset_key)
                })
                .collect();
            kind_pool.sort_by_key(|entry| {
                (
                    entry.priority,
                    entry.last_access_tick,
                    entry.asset_key.as_str(),
                )
            });

            for entry in kind_pool {
                if kind_used <= kind_limit {
                    break;
                }
                kind_used = kind_used.saturating_sub(entry.size_bytes);
                remaining_total_bytes = remaining_total_bytes.saturating_sub(entry.size_bytes);
                reclaimed_bytes = reclaimed_bytes.saturating_add(entry.size_bytes);
                selected_keys.insert(entry.asset_key.clone());
                candidates.push(EvictionCandidate {
                    asset_key: entry.asset_key.clone(),
                    kind: entry.kind,
                    size_bytes: entry.size_bytes,
                    last_access_tick: entry.last_access_tick,
                    priority: entry.priority,
                    reason: EvictionReason::KindBudgetExceeded(kind),
                });
            }

            remaining_kind_bytes.insert(kind, kind_used);
            if kind_used > kind_limit {
                let pinned_bytes = summary
                    .per_kind_pinned_bytes
                    .get(&kind)
                    .copied()
                    .unwrap_or(0);
                return Err(ResidencyError::BudgetExhausted {
                    scope: BudgetScope::Kind(kind),
                    current_bytes: kind_used,
                    limit_bytes: kind_limit,
                    pinned_bytes,
                    deficit_bytes: kind_used.saturating_sub(kind_limit),
                });
            }
        }

        if remaining_total_bytes > self.config.max_total_bytes {
            let mut global_pool: Vec<&AssetResidencyEntry> = self
                .entries
                .values()
                .filter(|entry| {
                    !entry.pinned
                        && entry.size_bytes > 0
                        && !selected_keys.contains(&entry.asset_key)
                })
                .collect();
            global_pool.sort_by_key(|entry| {
                (
                    entry.priority,
                    entry.last_access_tick,
                    entry.asset_key.as_str(),
                )
            });

            for entry in global_pool {
                if remaining_total_bytes <= self.config.max_total_bytes {
                    break;
                }
                remaining_total_bytes = remaining_total_bytes.saturating_sub(entry.size_bytes);
                reclaimed_bytes = reclaimed_bytes.saturating_add(entry.size_bytes);
                if let Some(kind_used) = remaining_kind_bytes.get_mut(&entry.kind) {
                    *kind_used = kind_used.saturating_sub(entry.size_bytes);
                }
                selected_keys.insert(entry.asset_key.clone());
                candidates.push(EvictionCandidate {
                    asset_key: entry.asset_key.clone(),
                    kind: entry.kind,
                    size_bytes: entry.size_bytes,
                    last_access_tick: entry.last_access_tick,
                    priority: entry.priority,
                    reason: EvictionReason::GlobalBudgetExceeded,
                });
            }

            if remaining_total_bytes > self.config.max_total_bytes {
                return Err(ResidencyError::BudgetExhausted {
                    scope: BudgetScope::Global,
                    current_bytes: remaining_total_bytes,
                    limit_bytes: self.config.max_total_bytes,
                    pinned_bytes: summary.pinned_bytes,
                    deficit_bytes: remaining_total_bytes
                        .saturating_sub(self.config.max_total_bytes),
                });
            }
        }

        let plan_hash = compute_eviction_plan_hash(
            &candidates,
            reclaimed_bytes,
            remaining_total_bytes,
            &remaining_kind_bytes,
        );

        Ok(EvictionPlan {
            candidates,
            reclaimed_bytes,
            remaining_total_bytes,
            remaining_kind_bytes,
            plan_hash,
        })
    }

    pub fn apply_eviction_plan(
        &mut self,
        plan: &EvictionPlan,
    ) -> Result<Vec<AssetResidencyEntry>, ResidencyError> {
        let mut evicted = Vec::with_capacity(plan.candidates.len());
        for candidate in &plan.candidates {
            if let Some(entry) = self.entries.get(&candidate.asset_key) {
                if entry.pinned {
                    continue;
                }
                if let Some(removed) = self.entries.remove(&candidate.asset_key) {
                    self.pinned_keys.remove(&candidate.asset_key);
                    evicted.push(removed);
                }
            }
        }
        Ok(evicted)
    }

    pub fn enforce_budget(&mut self) -> Result<EvictionPlan, ResidencyError> {
        let plan = self.plan_eviction()?;
        self.apply_eviction_plan(&plan)?;
        Ok(plan)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(&self.config, self.logical_tick, &self.entries)
    }

    #[must_use]
    pub fn snapshot(&self) -> ResidencyBudgetSnapshot {
        let state_hash = self.state_hash();
        ResidencyBudgetSnapshot {
            config: self.config.clone(),
            logical_tick: self.logical_tick,
            entries: self.entries.clone(),
            state_hash,
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &ResidencyBudgetSnapshot) {
        self.config = snapshot.config.clone();
        self.logical_tick = snapshot.logical_tick;
        self.entries = snapshot.entries.clone();
        self.pinned_keys.clear();
        for entry in self.entries.values() {
            if entry.pinned {
                self.pinned_keys.insert(entry.asset_key.clone());
            }
        }
    }

    pub fn reset_runtime_state(&mut self) {
        self.logical_tick = 0;
        self.entries.clear();
        self.pinned_keys.clear();
    }

    fn check_total_overflow_after_change(
        &self,
        removed_bytes: u64,
        added_bytes: u64,
    ) -> Result<(), ResidencyError> {
        let current_total = self
            .entries
            .values()
            .try_fold(0_u64, |acc, entry| acc.checked_add(entry.size_bytes))
            .ok_or(ResidencyError::SizeOverflow)?;
        let reduced = current_total.saturating_sub(removed_bytes);
        reduced
            .checked_add(added_bytes)
            .ok_or(ResidencyError::SizeOverflow)?;
        Ok(())
    }
}

impl PieParticipant for ResidencyBudgetGovernor {
    fn participant_name(&self) -> &'static str {
        "assets.residency_budget_governor"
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

fn validate_asset_key(asset_key: &str) -> Result<(), ResidencyError> {
    if asset_key.is_empty() {
        return Err(ResidencyError::EmptyAssetKey);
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

fn write_eviction_reason(hasher: &mut blake3::Hasher, reason: EvictionReason) {
    match reason {
        EvictionReason::GlobalBudgetExceeded => {
            hasher.update(&[0_u8]);
        }
        EvictionReason::KindBudgetExceeded(kind) => {
            hasher.update(&[1_u8, asset_kind_tag(kind)]);
        }
    }
}

fn compute_state_hash(
    config: &ResidencyBudgetConfig,
    logical_tick: u64,
    entries: &BTreeMap<String, AssetResidencyEntry>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RESIDENCY_BUDGET_STATE_HASH_DOMAIN);
    hasher.update(&config.max_total_bytes.to_le_bytes());
    let limit_count = u64::try_from(config.per_kind_limits.len()).unwrap_or(u64::MAX);
    hasher.update(&limit_count.to_le_bytes());
    for (&kind, &limit) in &config.per_kind_limits {
        hasher.update(&[asset_kind_tag(kind)]);
        hasher.update(&limit.to_le_bytes());
    }
    hasher.update(&logical_tick.to_le_bytes());
    let entry_count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    hasher.update(&entry_count.to_le_bytes());
    for entry in entries.values() {
        write_len_prefixed_str(&mut hasher, &entry.asset_key);
        hasher.update(&[asset_kind_tag(entry.kind)]);
        hasher.update(&entry.size_bytes.to_le_bytes());
        hasher.update(&entry.last_access_tick.to_le_bytes());
        hasher.update(&[entry.priority.as_u8()]);
        hasher.update(&[u8::from(entry.pinned)]);
    }
    *hasher.finalize().as_bytes()
}

fn compute_eviction_plan_hash(
    candidates: &[EvictionCandidate],
    reclaimed_bytes: u64,
    remaining_total_bytes: u64,
    remaining_kind_bytes: &BTreeMap<AssetKind, u64>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RESIDENCY_EVICTION_PLAN_HASH_DOMAIN);
    let candidate_count = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
    hasher.update(&candidate_count.to_le_bytes());
    for candidate in candidates {
        write_len_prefixed_str(&mut hasher, &candidate.asset_key);
        hasher.update(&[asset_kind_tag(candidate.kind)]);
        hasher.update(&candidate.size_bytes.to_le_bytes());
        hasher.update(&candidate.last_access_tick.to_le_bytes());
        hasher.update(&[candidate.priority.as_u8()]);
        write_eviction_reason(&mut hasher, candidate.reason);
    }
    hasher.update(&reclaimed_bytes.to_le_bytes());
    hasher.update(&remaining_total_bytes.to_le_bytes());
    let kind_count = u64::try_from(remaining_kind_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&kind_count.to_le_bytes());
    for (&kind, &bytes) in remaining_kind_bytes {
        hasher.update(&[asset_kind_tag(kind)]);
        hasher.update(&bytes.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pie_participant_capture_reset_and_restore_roundtrip() {
        let config = ResidencyBudgetConfig::new(1024).with_kind_limit(AssetKind::Texture, 512);
        let mut governor = ResidencyBudgetGovernor::new(config);
        governor.advance_tick(7);
        governor
            .register(AssetResidencyEntry::new(
                "textures/hero.png",
                AssetKind::Texture,
                256,
                7,
                ResidencyPriority::High,
                true,
            ))
            .expect("register hero");

        let baseline_hash = PieParticipant::state_hash(&governor);
        governor.capture_pie_snapshot();

        governor.advance_tick(10);
        governor
            .register(AssetResidencyEntry::new(
                "audio/transient.wav",
                AssetKind::Audio,
                128,
                17,
                ResidencyPriority::Low,
                false,
            ))
            .expect("register transient");
        assert_ne!(PieParticipant::state_hash(&governor), baseline_hash);

        governor.reset_pie_state();
        assert!(governor.is_empty());
        assert_eq!(governor.logical_tick(), 0);
        assert!(governor.pinned_keys().is_empty());

        governor.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&governor), baseline_hash);
        assert_eq!(governor.logical_tick(), 7);
        assert!(governor.is_pinned("textures/hero.png"));
    }
}
