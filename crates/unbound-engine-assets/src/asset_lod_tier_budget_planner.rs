use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

pub const ASSET_LOD_TIER_BUDGET_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.assets.asset_lod_tier_budget_planner.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LodAssetId(pub u64);

impl fmt::Display for LodAssetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LodTierSpec {
    pub tier: u8,
    pub cumulative_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodAssetDescriptor {
    pub asset_id: LodAssetId,
    pub tiers: Vec<LodTierSpec>,
    pub pinned_base_tier: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodDemandSample {
    pub asset_id: LodAssetId,
    pub desired_tier: u8,
    pub importance_score: u32,
    pub pin_high_detail: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodPlannerConfig {
    pub total_budget_bytes: u64,
    pub max_promotions_per_tick: usize,
    pub tier_switch_cooldown_ticks: u32,
    pub upgrade_headroom_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LodTransitionAction {
    Promote {
        asset_id: LodAssetId,
        from_tier: u8,
        to_tier: u8,
        delta_bytes: u64,
    },
    Demote {
        asset_id: LodAssetId,
        from_tier: u8,
        to_tier: u8,
        freed_bytes: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodPlanSummary {
    pub actions: Vec<LodTransitionAction>,
    pub projected_used_bytes: u64,
    pub budget_exceeded_by_pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AssetRuntimeState {
    tiers: Vec<LodTierSpec>,
    pinned_base_tier: u8,
    current_tier: u8,
    last_switch_tick: Option<u64>,
    last_demote_tick: Option<u64>,
}

impl AssetRuntimeState {
    fn from_descriptor(desc: LodAssetDescriptor) -> Self {
        let tiers = normalize_tiers(desc.tiers, desc.pinned_base_tier);
        let pinned_base_tier = resolve_pinned_base_tier(&tiers, desc.pinned_base_tier);
        Self {
            tiers,
            pinned_base_tier,
            current_tier: pinned_base_tier,
            last_switch_tick: None,
            last_demote_tick: None,
        }
    }

    fn bytes_for_tier(&self, tier: u8) -> u64 {
        self.tiers
            .binary_search_by_key(&tier, |spec| spec.tier)
            .ok()
            .and_then(|idx| self.tiers.get(idx))
            .map_or(0, |spec| spec.cumulative_bytes)
    }

    fn current_bytes(&self) -> u64 {
        self.bytes_for_tier(self.current_tier)
    }

    fn pinned_base_bytes(&self) -> u64 {
        self.bytes_for_tier(self.pinned_base_tier)
    }

    fn resolve_desired_tier(&self, desired_tier: u8) -> u8 {
        let clamped = desired_tier.min(self.pinned_base_tier);
        if let Some(spec) = self
            .tiers
            .iter()
            .find(|spec| spec.tier >= clamped && spec.tier <= self.pinned_base_tier)
        {
            return spec.tier;
        }
        self.pinned_base_tier
    }

    fn next_coarser_tier(&self) -> Option<LodTierSpec> {
        self.tiers
            .iter()
            .copied()
            .find(|spec| spec.tier > self.current_tier && spec.tier <= self.pinned_base_tier)
    }

    fn is_in_demote_cooldown(&self, tick: u64, cooldown_ticks: u32) -> bool {
        if cooldown_ticks == 0 {
            return false;
        }
        let Some(demote_tick) = self.last_demote_tick else {
            return false;
        };
        tick.saturating_sub(demote_tick) < u64::from(cooldown_ticks)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EffectiveDemand {
    desired_tier: u8,
    importance_score: u32,
    pin_high_detail: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct DemoteCandidateKey {
    pin_high_detail: bool,
    importance_score: u32,
    freed_bytes_desc: Reverse<u64>,
    asset_id_desc: Reverse<LodAssetId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PromoteCandidateKey {
    pin_high_detail_desc: Reverse<bool>,
    importance_score_desc: Reverse<u32>,
    asset_id: LodAssetId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetLodTierBudgetPlanner {
    config: LodPlannerConfig,
    assets: BTreeMap<LodAssetId, AssetRuntimeState>,
}

impl AssetLodTierBudgetPlanner {
    #[must_use]
    pub fn new(config: LodPlannerConfig) -> Self {
        Self {
            config,
            assets: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> LodPlannerConfig {
        self.config
    }

    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub fn current_used_bytes(&self) -> u64 {
        self.assets
            .values()
            .fold(0u64, |acc, state| acc.saturating_add(state.current_bytes()))
    }

    pub fn register_asset(&mut self, desc: LodAssetDescriptor) {
        let asset_id = desc.asset_id;
        let state = AssetRuntimeState::from_descriptor(desc);
        self.assets.insert(asset_id, state);
    }

    pub fn unregister_asset(&mut self, asset_id: LodAssetId) -> bool {
        self.assets.remove(&asset_id).is_some()
    }

    #[must_use]
    pub fn current_tier(&self, asset_id: LodAssetId) -> Option<u8> {
        self.assets.get(&asset_id).map(|state| state.current_tier)
    }

    pub fn plan_tick(&mut self, tick: u64, demands: &[LodDemandSample]) -> LodPlanSummary {
        let effective_demands = self.merge_demands(demands);
        let pinned_baseline_bytes = self.pinned_baseline_bytes();
        let budget_exceeded_by_pinned = pinned_baseline_bytes > self.config.total_budget_bytes;

        let initial_tiers: BTreeMap<LodAssetId, (u8, u64)> = self
            .assets
            .iter()
            .map(|(&id, state)| (id, (state.current_tier, state.current_bytes())))
            .collect();

        let mut demoted_order: Vec<LodAssetId> = Vec::new();
        let mut demoted_set: BTreeMap<LodAssetId, ()> = BTreeMap::new();

        for (&asset_id, demand) in &effective_demands {
            if let Some(state) = self.assets.get_mut(&asset_id) {
                let target_tier = state.resolve_desired_tier(demand.desired_tier);
                if target_tier > state.current_tier {
                    state.current_tier = target_tier;
                    state.last_switch_tick = Some(tick);
                    state.last_demote_tick = Some(tick);
                    if demoted_set.insert(asset_id, ()).is_none() {
                        demoted_order.push(asset_id);
                    }
                }
            }
        }

        let mut projected_used_bytes = self.current_used_bytes();

        while projected_used_bytes > self.config.total_budget_bytes {
            let best_candidate = self
                .assets
                .iter()
                .filter_map(|(&asset_id, state)| {
                    let next_spec = state.next_coarser_tier()?;
                    let freed_bytes = state
                        .current_bytes()
                        .saturating_sub(next_spec.cumulative_bytes);
                    let demand = effective_demands.get(&asset_id);
                    let pin_high_detail = demand.is_some_and(|d| d.pin_high_detail);
                    let importance_score = demand.map_or(0, |d| d.importance_score);
                    let key = DemoteCandidateKey {
                        pin_high_detail,
                        importance_score,
                        freed_bytes_desc: Reverse(freed_bytes),
                        asset_id_desc: Reverse(asset_id),
                    };
                    Some((key, asset_id, next_spec.tier))
                })
                .min_by_key(|(key, _, _)| *key);

            let Some((_, chosen_id, next_tier)) = best_candidate else {
                break;
            };

            if let Some(state) = self.assets.get_mut(&chosen_id) {
                state.current_tier = next_tier;
                state.last_switch_tick = Some(tick);
                state.last_demote_tick = Some(tick);
                if demoted_set.insert(chosen_id, ()).is_none() {
                    demoted_order.push(chosen_id);
                }
            }
            projected_used_bytes = self.current_used_bytes();
        }

        let mut actions: Vec<LodTransitionAction> = Vec::new();
        for asset_id in &demoted_order {
            if let (Some(&(from_tier, from_bytes)), Some(state)) =
                (initial_tiers.get(asset_id), self.assets.get(asset_id))
                && state.current_tier > from_tier
            {
                let freed_bytes = from_bytes.saturating_sub(state.current_bytes());
                actions.push(LodTransitionAction::Demote {
                    asset_id: *asset_id,
                    from_tier,
                    to_tier: state.current_tier,
                    freed_bytes,
                });
            }
        }

        if !budget_exceeded_by_pinned && self.config.max_promotions_per_tick > 0 {
            let mut candidates: Vec<(PromoteCandidateKey, LodAssetId, u8)> = effective_demands
                .iter()
                .filter_map(|(&asset_id, demand)| {
                    if demoted_set.contains_key(&asset_id) {
                        return None;
                    }
                    let state = self.assets.get(&asset_id)?;
                    let target_tier = state.resolve_desired_tier(demand.desired_tier);
                    if target_tier >= state.current_tier {
                        return None;
                    }
                    if !demand.pin_high_detail
                        && state.is_in_demote_cooldown(tick, self.config.tier_switch_cooldown_ticks)
                    {
                        return None;
                    }
                    let key = PromoteCandidateKey {
                        pin_high_detail_desc: Reverse(demand.pin_high_detail),
                        importance_score_desc: Reverse(demand.importance_score),
                        asset_id,
                    };
                    Some((key, asset_id, target_tier))
                })
                .collect();

            candidates.sort_by_key(|(key, _, _)| *key);

            let mut promotions_done = 0usize;
            for (_, asset_id, target_tier) in candidates {
                if promotions_done >= self.config.max_promotions_per_tick {
                    break;
                }
                let chosen_upgrade = self.assets.get(&asset_id).and_then(|state| {
                    let current_bytes = state.current_bytes();
                    state
                        .tiers
                        .iter()
                        .copied()
                        .filter(|spec| spec.tier >= target_tier && spec.tier < state.current_tier)
                        .find_map(|spec| {
                            let delta_bytes = spec.cumulative_bytes.saturating_sub(current_bytes);
                            let projected_after = u128::from(projected_used_bytes)
                                + u128::from(delta_bytes)
                                + u128::from(self.config.upgrade_headroom_bytes);
                            if projected_after <= u128::from(self.config.total_budget_bytes) {
                                Some((state.current_tier, spec.tier, delta_bytes))
                            } else {
                                None
                            }
                        })
                });

                if let Some((from_tier, to_tier, delta_bytes)) = chosen_upgrade {
                    if let Some(state) = self.assets.get_mut(&asset_id) {
                        state.current_tier = to_tier;
                        state.last_switch_tick = Some(tick);
                    }
                    projected_used_bytes = self.current_used_bytes();
                    promotions_done += 1;
                    actions.push(LodTransitionAction::Promote {
                        asset_id,
                        from_tier,
                        to_tier,
                        delta_bytes,
                    });
                }
            }
        }

        LodPlanSummary {
            actions,
            projected_used_bytes,
            budget_exceeded_by_pinned,
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_LOD_TIER_BUDGET_PLANNER_STATE_HASH_DOMAIN);
        hasher.update(&self.config.total_budget_bytes.to_le_bytes());
        let max_promos = u64::try_from(self.config.max_promotions_per_tick).unwrap_or(u64::MAX);
        hasher.update(&max_promos.to_le_bytes());
        hasher.update(&self.config.tier_switch_cooldown_ticks.to_le_bytes());
        hasher.update(&self.config.upgrade_headroom_bytes.to_le_bytes());

        let asset_count = u64::try_from(self.assets.len()).unwrap_or(u64::MAX);
        hasher.update(&asset_count.to_le_bytes());

        for (&asset_id, state) in &self.assets {
            hasher.update(&asset_id.0.to_le_bytes());
            hasher.update(&[state.pinned_base_tier]);
            hasher.update(&[state.current_tier]);
            encode_optional_tick(&mut hasher, state.last_switch_tick);
            encode_optional_tick(&mut hasher, state.last_demote_tick);
            let tier_count = u64::try_from(state.tiers.len()).unwrap_or(u64::MAX);
            hasher.update(&tier_count.to_le_bytes());
            for spec in &state.tiers {
                hasher.update(&[spec.tier]);
                hasher.update(&spec.cumulative_bytes.to_le_bytes());
            }
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.assets.clear();
    }

    fn pinned_baseline_bytes(&self) -> u64 {
        self.assets.values().fold(0u64, |acc, state| {
            acc.saturating_add(state.pinned_base_bytes())
        })
    }

    fn merge_demands(&self, demands: &[LodDemandSample]) -> BTreeMap<LodAssetId, EffectiveDemand> {
        let mut merged: BTreeMap<LodAssetId, EffectiveDemand> = BTreeMap::new();
        for sample in demands {
            if !self.assets.contains_key(&sample.asset_id) {
                continue;
            }
            merged
                .entry(sample.asset_id)
                .and_modify(|existing| {
                    existing.desired_tier = existing.desired_tier.min(sample.desired_tier);
                    existing.importance_score =
                        existing.importance_score.max(sample.importance_score);
                    existing.pin_high_detail |= sample.pin_high_detail;
                })
                .or_insert(EffectiveDemand {
                    desired_tier: sample.desired_tier,
                    importance_score: sample.importance_score,
                    pin_high_detail: sample.pin_high_detail,
                });
        }
        merged
    }
}

fn normalize_tiers(tiers: Vec<LodTierSpec>, pinned_base_tier: u8) -> Vec<LodTierSpec> {
    if tiers.is_empty() {
        return vec![LodTierSpec {
            tier: pinned_base_tier,
            cumulative_bytes: 0,
        }];
    }
    let mut by_tier: BTreeMap<u8, u64> = BTreeMap::new();
    for spec in tiers {
        by_tier
            .entry(spec.tier)
            .and_modify(|bytes| *bytes = (*bytes).max(spec.cumulative_bytes))
            .or_insert(spec.cumulative_bytes);
    }
    by_tier
        .into_iter()
        .map(|(tier, cumulative_bytes)| LodTierSpec {
            tier,
            cumulative_bytes,
        })
        .collect()
}

fn resolve_pinned_base_tier(tiers: &[LodTierSpec], requested_pinned_base: u8) -> u8 {
    if let Some(spec) = tiers
        .iter()
        .rev()
        .find(|spec| spec.tier <= requested_pinned_base)
    {
        return spec.tier;
    }
    tiers
        .first()
        .map_or(requested_pinned_base, |spec| spec.tier)
}

fn encode_optional_tick(hasher: &mut blake3::Hasher, tick: Option<u64>) {
    match tick {
        None => {
            hasher.update(&[0u8]);
        }
        Some(value) => {
            hasher.update(&[1u8]);
            hasher.update(&value.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_config(total_budget_bytes: u64) -> LodPlannerConfig {
        LodPlannerConfig {
            total_budget_bytes,
            max_promotions_per_tick: 4,
            tier_switch_cooldown_ticks: 3,
            upgrade_headroom_bytes: 0,
        }
    }

    #[test]
    fn empty_tiers_falls_back_to_zero_byte_pinned_tier() {
        let mut planner = AssetLodTierBudgetPlanner::new(standard_config(1024));
        planner.register_asset(LodAssetDescriptor {
            asset_id: LodAssetId(1),
            tiers: Vec::new(),
            pinned_base_tier: 3,
        });
        assert_eq!(planner.current_tier(LodAssetId(1)), Some(3));
        assert_eq!(planner.current_used_bytes(), 0);
        let summary = planner.plan_tick(
            1,
            &[LodDemandSample {
                asset_id: LodAssetId(1),
                desired_tier: 0,
                importance_score: 100,
                pin_high_detail: true,
            }],
        );
        assert!(summary.actions.is_empty());
        assert_eq!(summary.projected_used_bytes, 0);
        assert!(!summary.budget_exceeded_by_pinned);
    }

    #[test]
    fn unregister_asset_returns_presence_and_frees_usage() {
        let mut planner = AssetLodTierBudgetPlanner::new(standard_config(1024));
        assert!(!planner.unregister_asset(LodAssetId(42)));
        planner.register_asset(LodAssetDescriptor {
            asset_id: LodAssetId(42),
            tiers: vec![
                LodTierSpec {
                    tier: 0,
                    cumulative_bytes: 400,
                },
                LodTierSpec {
                    tier: 1,
                    cumulative_bytes: 100,
                },
            ],
            pinned_base_tier: 1,
        });
        assert_eq!(planner.current_used_bytes(), 100);
        assert!(planner.unregister_asset(LodAssetId(42)));
        assert_eq!(planner.current_tier(LodAssetId(42)), None);
        assert_eq!(planner.current_used_bytes(), 0);
    }

    #[test]
    fn unsorted_and_duplicate_tiers_are_normalized() {
        let mut planner = AssetLodTierBudgetPlanner::new(standard_config(1000));
        planner.register_asset(LodAssetDescriptor {
            asset_id: LodAssetId(7),
            tiers: vec![
                LodTierSpec {
                    tier: 2,
                    cumulative_bytes: 100,
                },
                LodTierSpec {
                    tier: 0,
                    cumulative_bytes: 500,
                },
                LodTierSpec {
                    tier: 1,
                    cumulative_bytes: 250,
                },
                LodTierSpec {
                    tier: 1,
                    cumulative_bytes: 300,
                },
            ],
            pinned_base_tier: 2,
        });
        assert_eq!(planner.current_tier(LodAssetId(7)), Some(2));
        let summary = planner.plan_tick(
            1,
            &[LodDemandSample {
                asset_id: LodAssetId(7),
                desired_tier: 1,
                importance_score: 50,
                pin_high_detail: false,
            }],
        );
        assert_eq!(
            summary.actions,
            vec![LodTransitionAction::Promote {
                asset_id: LodAssetId(7),
                from_tier: 2,
                to_tier: 1,
                delta_bytes: 200,
            }]
        );
        assert_eq!(summary.projected_used_bytes, 300);
    }
}
