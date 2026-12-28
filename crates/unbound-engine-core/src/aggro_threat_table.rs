use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const AGGRO_THREAT_TABLE_HASH_DOMAIN: &[u8] = b"unbound.core.aggro_threat_table.v1";
pub const AGGRO_BPS_BASE: u32 = 10_000;
pub const DEFAULT_MAX_TARGETS_PER_OWNER: usize = 32;
pub const DEFAULT_MELEE_OT_THRESHOLD_BPS: u32 = 11_000;
pub const DEFAULT_RANGED_OT_THRESHOLD_BPS: u32 = 13_000;
pub const DEFAULT_DECAY_PER_TICK_BPS: u32 = 100;
pub const DEFAULT_MIN_THREAT_FLOOR: u64 = 1;
pub const DEFAULT_TAUNT_BONUS_BPS: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggroTargetId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AggroOwnerId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AggroRangeBand {
    Melee,
    Ranged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AggroConfig {
    pub max_targets_per_owner: usize,
    pub melee_ot_threshold_bps: u32,
    pub ranged_ot_threshold_bps: u32,
    pub decay_per_tick_bps: u32,
    pub min_threat_floor: u64,
    pub taunt_bonus_bps: u32,
}

impl Default for AggroConfig {
    fn default() -> Self {
        Self {
            max_targets_per_owner: DEFAULT_MAX_TARGETS_PER_OWNER,
            melee_ot_threshold_bps: DEFAULT_MELEE_OT_THRESHOLD_BPS,
            ranged_ot_threshold_bps: DEFAULT_RANGED_OT_THRESHOLD_BPS,
            decay_per_tick_bps: DEFAULT_DECAY_PER_TICK_BPS,
            min_threat_floor: DEFAULT_MIN_THREAT_FLOOR,
            taunt_bonus_bps: DEFAULT_TAUNT_BONUS_BPS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TauntOverride {
    pub target_id: AggroTargetId,
    pub remaining_ticks: u32,
    pub priority: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AggroEntry {
    pub target_id: AggroTargetId,
    pub threat: u64,
    pub range_band: AggroRangeBand,
    pub last_activity_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AggroDecision {
    pub active_target: Option<AggroTargetId>,
    pub switched: bool,
    pub taunt_active: bool,
    pub active_threat: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct OwnerAggroState {
    entries: BTreeMap<AggroTargetId, AggroEntry>,
    active_target: Option<AggroTargetId>,
    taunt: Option<TauntOverride>,
}

impl OwnerAggroState {
    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.taunt.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AggroPieSnapshot {
    owners: BTreeMap<AggroOwnerId, OwnerAggroState>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggroThreatTable {
    config: AggroConfig,
    owners: BTreeMap<AggroOwnerId, OwnerAggroState>,
    pie_snapshot: Option<AggroPieSnapshot>,
}

impl Default for AggroThreatTable {
    fn default() -> Self {
        Self::new(AggroConfig::default())
    }
}

fn apply_signed_delta(base: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta.unsigned_abs())
    } else {
        base.saturating_sub(delta.unsigned_abs())
    }
}

fn entry_rank_key(entry: &AggroEntry) -> (Reverse<u64>, AggroTargetId) {
    (Reverse(entry.threat), entry.target_id)
}

fn eviction_key(entry: &AggroEntry) -> (u64, u64, Reverse<AggroTargetId>) {
    (
        entry.threat,
        entry.last_activity_tick,
        Reverse(entry.target_id),
    )
}

fn decay_threat_value(mut threat: u64, decay_bps: u32, floor: u64, elapsed_ticks: u32) -> u64 {
    if elapsed_ticks == 0 || threat == 0 {
        return threat;
    }
    let clamped_decay = decay_bps.min(AGGRO_BPS_BASE);
    if clamped_decay == 0 {
        return if threat < floor { 0 } else { threat };
    }
    if clamped_decay == AGGRO_BPS_BASE {
        return 0;
    }
    let keep_bps = u128::from(AGGRO_BPS_BASE - clamped_decay);
    let base = u128::from(AGGRO_BPS_BASE);
    for _ in 0..elapsed_ticks {
        threat = ((u128::from(threat) * keep_bps) / base) as u64;
        if threat == 0 || threat < floor {
            return 0;
        }
    }
    threat
}

impl AggroThreatTable {
    #[must_use]
    pub fn new(config: AggroConfig) -> Self {
        Self {
            config,
            owners: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn config(&self) -> AggroConfig {
        self.config
    }

    #[must_use]
    pub fn owner_count(&self) -> usize {
        self.owners.len()
    }

    #[must_use]
    pub fn current_target(&self, owner: AggroOwnerId) -> Option<AggroTargetId> {
        self.owners.get(&owner).and_then(|state| {
            if let Some(taunt) = state.taunt
                && taunt.remaining_ticks > 0
            {
                return Some(taunt.target_id);
            }
            state.active_target
        })
    }

    #[must_use]
    pub fn taunt_override(&self, owner: AggroOwnerId) -> Option<TauntOverride> {
        self.owners
            .get(&owner)
            .and_then(|state| state.taunt)
            .filter(|taunt| taunt.remaining_ticks > 0)
    }

    #[must_use]
    pub fn snapshot_entries(&self, owner: AggroOwnerId) -> Vec<AggroEntry> {
        let Some(state) = self.owners.get(&owner) else {
            return Vec::new();
        };
        let mut out: Vec<AggroEntry> = state.entries.values().copied().collect();
        out.sort_by_key(entry_rank_key);
        out
    }

    fn effective_ot_threshold_bps(config: AggroConfig, range_band: AggroRangeBand) -> u32 {
        match range_band {
            AggroRangeBand::Melee => config.melee_ot_threshold_bps.max(AGGRO_BPS_BASE),
            AggroRangeBand::Ranged => config.ranged_ot_threshold_bps.max(AGGRO_BPS_BASE),
        }
    }

    fn arbitrate_owner(config: AggroConfig, state: &mut OwnerAggroState) {
        if let Some(taunt) = state.taunt
            && taunt.remaining_ticks > 0
        {
            state.active_target = Some(taunt.target_id);
            return;
        }
        state.taunt = None;

        if state.entries.is_empty() {
            state.active_target = None;
            return;
        }

        if let Some(current_id) = state.active_target
            && let Some(current_entry) = state.entries.get(&current_id).copied()
        {
            let mut best_challenger: Option<AggroEntry> = None;
            for entry in state.entries.values().copied() {
                if entry.target_id == current_id {
                    continue;
                }
                let threshold_bps = Self::effective_ot_threshold_bps(config, entry.range_band);
                let lhs = u128::from(entry.threat) * u128::from(AGGRO_BPS_BASE);
                let rhs = u128::from(current_entry.threat) * u128::from(threshold_bps);
                let qualifies =
                    if threshold_bps == AGGRO_BPS_BASE && entry.threat == current_entry.threat {
                        entry.target_id < current_id
                    } else {
                        lhs >= rhs
                    };
                if qualifies {
                    match best_challenger {
                        None => best_challenger = Some(entry),
                        Some(best) if entry_rank_key(&entry) < entry_rank_key(&best) => {
                            best_challenger = Some(entry);
                        }
                        Some(_) => {}
                    }
                }
            }
            if let Some(winner) = best_challenger {
                state.active_target = Some(winner.target_id);
            }
            return;
        }

        state.active_target = state
            .entries
            .values()
            .copied()
            .min_by_key(entry_rank_key)
            .map(|entry| entry.target_id);
    }

    fn enforce_capacity(config: AggroConfig, state: &mut OwnerAggroState) {
        let cap = config.max_targets_per_owner;
        if cap == 0 {
            state.entries.clear();
            state.active_target = None;
            state.taunt = None;
            return;
        }
        while state.entries.len() > cap {
            let locked = state.active_target;
            let victim = state
                .entries
                .values()
                .copied()
                .filter(|entry| Some(entry.target_id) != locked)
                .min_by_key(eviction_key)
                .or_else(|| state.entries.values().copied().min_by_key(eviction_key));
            let Some(victim_entry) = victim else {
                break;
            };
            state.entries.remove(&victim_entry.target_id);
        }
    }

    fn decision_for(
        &self,
        owner: AggroOwnerId,
        prev_target: Option<AggroTargetId>,
    ) -> AggroDecision {
        let Some(state) = self.owners.get(&owner) else {
            return AggroDecision {
                active_target: None,
                switched: prev_target.is_some(),
                taunt_active: false,
                active_threat: 0,
            };
        };
        let taunt_active = state.taunt.is_some_and(|taunt| taunt.remaining_ticks > 0);
        let active_target = if taunt_active {
            state.taunt.map(|taunt| taunt.target_id)
        } else {
            state.active_target
        };
        let active_threat = active_target
            .and_then(|target_id| state.entries.get(&target_id))
            .map_or(0, |entry| entry.threat);
        AggroDecision {
            active_target,
            switched: active_target != prev_target,
            taunt_active,
            active_threat,
        }
    }

    pub fn add_threat(
        &mut self,
        owner: AggroOwnerId,
        target: AggroTargetId,
        delta: i64,
        range_band: AggroRangeBand,
        tick: u64,
    ) -> AggroDecision {
        let prev_target = self.current_target(owner);
        if self.config.max_targets_per_owner == 0 {
            self.owners.remove(&owner);
            return self.decision_for(owner, prev_target);
        }

        let state = self.owners.entry(owner).or_default();
        if let Some(existing) = state.entries.get_mut(&target) {
            let updated = apply_signed_delta(existing.threat, delta);
            if updated == 0 {
                state.entries.remove(&target);
                if state.active_target == Some(target) && state.taunt.is_none() {
                    state.active_target = None;
                }
            } else {
                existing.threat = updated;
                existing.range_band = range_band;
                existing.last_activity_tick = tick;
            }
        } else if delta > 0 {
            let initial = delta.unsigned_abs();
            state.entries.insert(
                target,
                AggroEntry {
                    target_id: target,
                    threat: initial,
                    range_band,
                    last_activity_tick: tick,
                },
            );
        }

        Self::arbitrate_owner(self.config, state);
        Self::enforce_capacity(self.config, state);
        if state.is_empty() {
            self.owners.remove(&owner);
        }

        self.decision_for(owner, prev_target)
    }

    pub fn apply_taunt(
        &mut self,
        owner: AggroOwnerId,
        target: AggroTargetId,
        duration_ticks: u32,
        priority: u16,
        tick: u64,
    ) -> AggroDecision {
        let prev_target = self.current_target(owner);
        if self.config.max_targets_per_owner == 0 {
            self.owners.remove(&owner);
            return self.decision_for(owner, prev_target);
        }
        if duration_ticks == 0 {
            return self.decision_for(owner, prev_target);
        }

        let state = self.owners.entry(owner).or_default();
        if let Some(existing_taunt) = state.taunt
            && existing_taunt.remaining_ticks > 0
            && priority < existing_taunt.priority
        {
            return self.decision_for(owner, prev_target);
        }

        let max_threat = state
            .entries
            .values()
            .map(|entry| entry.threat)
            .max()
            .unwrap_or(0);
        let baseline = max_threat.max(self.config.min_threat_floor);
        let bonus_threat = ((u128::from(baseline) * u128::from(self.config.taunt_bonus_bps))
            / u128::from(AGGRO_BPS_BASE))
        .min(u128::from(u64::MAX)) as u64;

        if let Some(existing) = state.entries.get_mut(&target) {
            existing.threat = existing.threat.max(bonus_threat);
            existing.last_activity_tick = tick;
        } else if bonus_threat > 0 {
            state.entries.insert(
                target,
                AggroEntry {
                    target_id: target,
                    threat: bonus_threat,
                    range_band: AggroRangeBand::Melee,
                    last_activity_tick: tick,
                },
            );
        }

        state.taunt = Some(TauntOverride {
            target_id: target,
            remaining_ticks: duration_ticks,
            priority,
        });
        state.active_target = Some(target);
        Self::enforce_capacity(self.config, state);

        self.decision_for(owner, prev_target)
    }

    pub fn drop_target(&mut self, owner: AggroOwnerId, target: AggroTargetId) -> AggroDecision {
        let prev_target = self.current_target(owner);
        let config = self.config;
        if let Some(state) = self.owners.get_mut(&owner) {
            state.entries.remove(&target);
            if state.taunt.is_some_and(|taunt| taunt.target_id == target) {
                state.taunt = None;
            }
            if state.active_target == Some(target) {
                state.active_target = None;
            }
            Self::arbitrate_owner(config, state);
            if state.is_empty() {
                self.owners.remove(&owner);
            }
        }
        self.decision_for(owner, prev_target)
    }

    pub fn tick_decay(
        &mut self,
        owner: AggroOwnerId,
        elapsed_ticks: u32,
        _current_tick: u64,
    ) -> AggroDecision {
        let prev_target = self.current_target(owner);
        if elapsed_ticks == 0 {
            return self.decision_for(owner, prev_target);
        }

        let config = self.config;
        if let Some(state) = self.owners.get_mut(&owner) {
            if let Some(mut taunt) = state.taunt {
                taunt.remaining_ticks = taunt.remaining_ticks.saturating_sub(elapsed_ticks);
                if taunt.remaining_ticks == 0 {
                    state.taunt = None;
                } else {
                    state.taunt = Some(taunt);
                }
            }

            let decay_bps = config.decay_per_tick_bps;
            let floor = config.min_threat_floor;
            let mut pruned = Vec::new();
            for (&target_id, entry) in &mut state.entries {
                let decayed = decay_threat_value(entry.threat, decay_bps, floor, elapsed_ticks);
                if decayed == 0 {
                    pruned.push(target_id);
                } else {
                    entry.threat = decayed;
                }
            }
            for target_id in pruned {
                state.entries.remove(&target_id);
                if state.active_target == Some(target_id) && state.taunt.is_none() {
                    state.active_target = None;
                }
            }

            Self::arbitrate_owner(config, state);
            if state.is_empty() {
                self.owners.remove(&owner);
            }
        }

        self.decision_for(owner, prev_target)
    }

    pub fn reset_for_pie(&mut self) {
        self.owners.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u64(AGGRO_THREAT_TABLE_HASH_DOMAIN.len() as u64);
        hasher.write_bytes(AGGRO_THREAT_TABLE_HASH_DOMAIN);

        hasher.write_u64(self.config.max_targets_per_owner as u64);
        hasher.write_u32(self.config.melee_ot_threshold_bps);
        hasher.write_u32(self.config.ranged_ot_threshold_bps);
        hasher.write_u32(self.config.decay_per_tick_bps);
        hasher.write_u64(self.config.min_threat_floor);
        hasher.write_u32(self.config.taunt_bonus_bps);

        hasher.write_u64(self.owners.len() as u64);
        for (&owner_id, state) in &self.owners {
            hasher.write_u64(owner_id.0);
            match state.active_target {
                Some(target_id) => {
                    hasher.write_bool(true);
                    hasher.write_u64(target_id.0);
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            match state.taunt {
                Some(taunt) => {
                    hasher.write_bool(true);
                    hasher.write_u64(taunt.target_id.0);
                    hasher.write_u32(taunt.remaining_ticks);
                    hasher.write_u32(u32::from(taunt.priority));
                }
                None => {
                    hasher.write_bool(false);
                }
            }
            hasher.write_u64(state.entries.len() as u64);
            for (&target_id, entry) in &state.entries {
                hasher.write_u64(target_id.0);
                hasher.write_u64(entry.threat);
                hasher.write_u32(match entry.range_band {
                    AggroRangeBand::Melee => 1,
                    AggroRangeBand::Ranged => 2,
                });
                hasher.write_u64(entry.last_activity_tick);
            }
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }
}

impl PieParticipant for AggroThreatTable {
    fn participant_name(&self) -> &'static str {
        "aggro_threat_table"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(AggroPieSnapshot {
            owners: self.owners.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.owners = saved.owners;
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

    #[test]
    fn saturating_signed_delta_handles_extremes_without_panic() {
        assert_eq!(apply_signed_delta(0, i64::MIN), 0);
        assert_eq!(apply_signed_delta(u64::MAX, i64::MAX), u64::MAX);
        assert_eq!(
            apply_signed_delta(u64::MAX, i64::MIN),
            u64::MAX - i64::MIN.unsigned_abs()
        );
        assert_eq!(apply_signed_delta(100, -100), 0);
        assert_eq!(apply_signed_delta(100, -101), 0);
    }

    #[test]
    fn decay_clamps_excess_bps_and_handles_u32_max_ticks() {
        assert_eq!(decay_threat_value(1_000, 15_000, 1, 1), 0);
        assert_eq!(decay_threat_value(1_000, 100, 1, 0), 1_000);
        assert_eq!(decay_threat_value(1_000, 0, 1, u32::MAX), 1_000);
        assert_eq!(decay_threat_value(u64::MAX, 500, 1, u32::MAX), 0);
    }

    #[test]
    fn zero_capacity_config_is_safe_and_keeps_table_empty() {
        let mut table = AggroThreatTable::new(AggroConfig {
            max_targets_per_owner: 0,
            ..AggroConfig::default()
        });
        let owner = AggroOwnerId(1);
        let target = AggroTargetId(10);

        let d1 = table.add_threat(owner, target, 500, AggroRangeBand::Melee, 1);
        assert_eq!(d1.active_target, None);
        assert!(!d1.switched);
        assert!(!d1.taunt_active);
        assert_eq!(d1.active_threat, 0);

        let d2 = table.apply_taunt(owner, target, 5, 10, 2);
        assert_eq!(d2.active_target, None);
        assert!(!d2.taunt_active);
        assert!(table.snapshot_entries(owner).is_empty());
        assert_eq!(table.owner_count(), 0);
    }
}
