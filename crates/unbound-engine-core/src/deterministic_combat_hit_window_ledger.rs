use std::collections::BTreeMap;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const COMBAT_HIT_WINDOW_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.deterministic_combat_hit_window_ledger.v1";
pub const DEFAULT_MAX_ACTIVE_ATTACKS: usize = 2048;
pub const DEFAULT_MAX_DEFENDERS: usize = 4096;
pub const DEFAULT_MAX_DEFENSE_WINDOWS_PER_ENTITY: usize = 16;
pub const DEFAULT_MAX_DEDUP_TARGETS_PER_ATTACK: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CombatEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttackInstanceId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DefenseWindowId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HitWindowPhase {
    Startup,
    Active,
    Recovery,
    Expired,
}

impl HitWindowPhase {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Startup => 0,
            Self::Active => 1,
            Self::Recovery => 2,
            Self::Expired => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DefenseWindowKind {
    Invulnerable,
    SuperArmor { poise_threshold: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HitArbitrationPolicy {
    AllowAllByPriority,
    HighestPriorityPerTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitLedgerConfig {
    pub max_active_attacks: usize,
    pub max_defenders: usize,
    pub max_defense_windows_per_entity: usize,
    pub max_dedup_targets_per_attack: usize,
    pub allow_self_hit: bool,
}

impl Default for HitLedgerConfig {
    fn default() -> Self {
        Self {
            max_active_attacks: DEFAULT_MAX_ACTIVE_ATTACKS,
            max_defenders: DEFAULT_MAX_DEFENDERS,
            max_defense_windows_per_entity: DEFAULT_MAX_DEFENSE_WINDOWS_PER_ENTITY,
            max_dedup_targets_per_attack: DEFAULT_MAX_DEDUP_TARGETS_PER_ATTACK,
            allow_self_hit: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitboxWindowSpec {
    pub attacker: CombatEntityId,
    pub action_id: u32,
    pub priority: u16,
    pub damage: u32,
    pub poise_damage: u32,
    pub startup_ticks: u32,
    pub active_ticks: u32,
    pub recovery_ticks: u32,
    pub combo_stage: u16,
    pub max_hits_per_target: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitDedupRecord {
    pub hits_in_stage: u16,
    pub last_hit_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttackWindowState {
    pub attack_id: AttackInstanceId,
    pub attacker: CombatEntityId,
    pub action_id: u32,
    pub priority: u16,
    pub damage: u32,
    pub poise_damage: u32,
    pub start_tick: u64,
    pub startup_ticks: u32,
    pub active_ticks: u32,
    pub recovery_ticks: u32,
    pub combo_stage: u16,
    pub combo_generation: u32,
    pub max_hits_per_target: u16,
    pub hit_records: BTreeMap<CombatEntityId, HitDedupRecord>,
}

impl AttackWindowState {
    #[must_use]
    pub const fn active_start_tick(&self) -> u64 {
        self.start_tick.saturating_add(self.startup_ticks as u64)
    }

    #[must_use]
    pub const fn active_end_tick(&self) -> u64 {
        self.active_start_tick()
            .saturating_add(self.active_ticks as u64)
    }

    #[must_use]
    pub const fn recovery_end_tick(&self) -> u64 {
        self.active_end_tick()
            .saturating_add(self.recovery_ticks as u64)
    }

    #[must_use]
    pub const fn phase_at(&self, tick: u64) -> HitWindowPhase {
        let active_start = self.active_start_tick();
        if tick < active_start {
            return HitWindowPhase::Startup;
        }
        let active_end = self.active_end_tick();
        if tick < active_end {
            return HitWindowPhase::Active;
        }
        let recovery_end = self.recovery_end_tick();
        if tick < recovery_end {
            HitWindowPhase::Recovery
        } else {
            HitWindowPhase::Expired
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DefenseWindowState {
    pub window_id: DefenseWindowId,
    pub target: CombatEntityId,
    pub kind: DefenseWindowKind,
    pub start_tick: u64,
    pub end_tick: u64,
    pub source_tag: u32,
}

impl DefenseWindowState {
    #[must_use]
    pub const fn is_active_at(&self, tick: u64) -> bool {
        tick >= self.start_tick && tick < self.end_tick
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitCandidate {
    pub attack_id: AttackInstanceId,
    pub target: CombatEntityId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HitResolutionOutcome {
    HitLanded {
        damage: u32,
        poise_damage: u32,
        staggered: bool,
        super_armor_absorbed: bool,
        super_armor_broken: bool,
        combo_stage: u16,
        combo_generation: u32,
    },
    NotActiveYet {
        phase: HitWindowPhase,
    },
    WindowClosed {
        phase: HitWindowPhase,
    },
    BlockedByInvulnerability {
        defense_window_id: DefenseWindowId,
    },
    DuplicateHitIgnored {
        previous_hit_tick: u64,
        hits_recorded: u16,
    },
    Outprioritized {
        winning_attack_id: AttackInstanceId,
        winning_priority: u16,
    },
    SelfHitIgnored,
    UnknownAttack,
    DedupCapacityExceeded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HitResolutionRecord {
    pub tick: u64,
    pub attack_id: AttackInstanceId,
    pub attacker: Option<CombatEntityId>,
    pub target: CombatEntityId,
    pub priority: u16,
    pub outcome: HitResolutionOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TickCleanupReport {
    pub current_tick: u64,
    pub expired_attacks: usize,
    pub expired_defense_windows: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CombatHitLedgerStats {
    pub total_hits_landed: u64,
    pub total_hits_blocked_invulnerable: u64,
    pub total_hits_deduplicated: u64,
    pub total_hits_outprioritized: u64,
    pub total_combo_resets: u64,
    pub total_expired_attacks: u64,
    pub total_expired_defense_windows: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HitWindowLedgerError {
    InvalidActiveDuration,
    InvalidMaxHitsPerTarget,
    InvalidDefenseDuration,
    AttackCapacityExceeded,
    DefenderCapacityExceeded,
    DefenseWindowCapacityExceeded,
    UnknownAttack(AttackInstanceId),
    TickRegression {
        current_tick: u64,
        requested_tick: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CombatHitLedgerPieSnapshot {
    current_tick: u64,
    next_attack_id: u64,
    next_defense_window_id: u64,
    attacks: BTreeMap<AttackInstanceId, AttackWindowState>,
    defense_windows: BTreeMap<CombatEntityId, BTreeMap<DefenseWindowId, DefenseWindowState>>,
    stats: CombatHitLedgerStats,
}

#[derive(Debug, Clone)]
pub struct DeterministicCombatHitWindowLedger {
    config: HitLedgerConfig,
    current_tick: u64,
    next_attack_id: u64,
    next_defense_window_id: u64,
    attacks: BTreeMap<AttackInstanceId, AttackWindowState>,
    defense_windows: BTreeMap<CombatEntityId, BTreeMap<DefenseWindowId, DefenseWindowState>>,
    stats: CombatHitLedgerStats,
    pie_snapshot: Option<CombatHitLedgerPieSnapshot>,
}

impl Default for DeterministicCombatHitWindowLedger {
    fn default() -> Self {
        Self::new(HitLedgerConfig::default())
    }
}

impl DeterministicCombatHitWindowLedger {
    #[must_use]
    pub fn new(config: HitLedgerConfig) -> Self {
        Self {
            config,
            current_tick: 0,
            next_attack_id: 1,
            next_defense_window_id: 1,
            attacks: BTreeMap::new(),
            defense_windows: BTreeMap::new(),
            stats: CombatHitLedgerStats::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> HitLedgerConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn active_attack_count(&self) -> usize {
        self.attacks.len()
    }

    #[must_use]
    pub fn tracked_defender_count(&self) -> usize {
        self.defense_windows.len()
    }

    #[must_use]
    pub const fn stats(&self) -> CombatHitLedgerStats {
        self.stats
    }

    #[must_use]
    pub fn get_attack(&self, attack_id: AttackInstanceId) -> Option<&AttackWindowState> {
        self.attacks.get(&attack_id)
    }

    #[must_use]
    pub fn attack_phase(&self, attack_id: AttackInstanceId) -> Option<HitWindowPhase> {
        self.attacks
            .get(&attack_id)
            .map(|attack| attack.phase_at(self.current_tick))
    }

    pub fn register_attack(
        &mut self,
        spec: HitboxWindowSpec,
    ) -> Result<AttackInstanceId, HitWindowLedgerError> {
        if spec.active_ticks == 0 {
            return Err(HitWindowLedgerError::InvalidActiveDuration);
        }
        if spec.max_hits_per_target == 0 {
            return Err(HitWindowLedgerError::InvalidMaxHitsPerTarget);
        }
        if self.attacks.len() >= self.config.max_active_attacks {
            return Err(HitWindowLedgerError::AttackCapacityExceeded);
        }

        let attack_id = AttackInstanceId(self.next_attack_id);
        self.next_attack_id = self.next_attack_id.saturating_add(1);

        let state = AttackWindowState {
            attack_id,
            attacker: spec.attacker,
            action_id: spec.action_id,
            priority: spec.priority,
            damage: spec.damage,
            poise_damage: spec.poise_damage,
            start_tick: self.current_tick,
            startup_ticks: spec.startup_ticks,
            active_ticks: spec.active_ticks,
            recovery_ticks: spec.recovery_ticks,
            combo_stage: spec.combo_stage,
            combo_generation: 0,
            max_hits_per_target: spec.max_hits_per_target,
            hit_records: BTreeMap::new(),
        };
        self.attacks.insert(attack_id, state);
        Ok(attack_id)
    }

    pub fn cancel_attack(&mut self, attack_id: AttackInstanceId) -> bool {
        self.attacks.remove(&attack_id).is_some()
    }

    pub fn grant_defense_window(
        &mut self,
        target: CombatEntityId,
        kind: DefenseWindowKind,
        delay_ticks: u32,
        duration_ticks: u32,
        source_tag: u32,
    ) -> Result<DefenseWindowId, HitWindowLedgerError> {
        if duration_ticks == 0 {
            return Err(HitWindowLedgerError::InvalidDefenseDuration);
        }
        let target_exists = self.defense_windows.contains_key(&target);
        if !target_exists && self.defense_windows.len() >= self.config.max_defenders {
            return Err(HitWindowLedgerError::DefenderCapacityExceeded);
        }
        if let Some(existing) = self.defense_windows.get(&target)
            && existing.len() >= self.config.max_defense_windows_per_entity
        {
            return Err(HitWindowLedgerError::DefenseWindowCapacityExceeded);
        }

        let window_id = DefenseWindowId(self.next_defense_window_id);
        self.next_defense_window_id = self.next_defense_window_id.saturating_add(1);

        let start_tick = self.current_tick.saturating_add(u64::from(delay_ticks));
        let end_tick = start_tick.saturating_add(u64::from(duration_ticks));
        let window = DefenseWindowState {
            window_id,
            target,
            kind,
            start_tick,
            end_tick,
            source_tag,
        };
        self.defense_windows
            .entry(target)
            .or_default()
            .insert(window_id, window);
        Ok(window_id)
    }

    pub fn revoke_defense_window(
        &mut self,
        target: CombatEntityId,
        window_id: DefenseWindowId,
    ) -> bool {
        let mut removed = false;
        let mut empty = false;
        if let Some(windows) = self.defense_windows.get_mut(&target) {
            removed = windows.remove(&window_id).is_some();
            empty = windows.is_empty();
        }
        if empty {
            self.defense_windows.remove(&target);
        }
        removed
    }

    #[must_use]
    pub fn active_invulnerability_window(
        &self,
        target: CombatEntityId,
        tick: u64,
    ) -> Option<DefenseWindowId> {
        let windows = self.defense_windows.get(&target)?;
        for (&window_id, window) in windows {
            if window.kind == DefenseWindowKind::Invulnerable && window.is_active_at(tick) {
                return Some(window_id);
            }
        }
        None
    }

    #[must_use]
    pub fn is_invulnerable(&self, target: CombatEntityId) -> bool {
        self.active_invulnerability_window(target, self.current_tick)
            .is_some()
    }

    #[must_use]
    pub fn active_super_armor_threshold(&self, target: CombatEntityId, tick: u64) -> Option<u32> {
        let windows = self.defense_windows.get(&target)?;
        let mut strongest: Option<u32> = None;
        for window in windows.values() {
            if window.is_active_at(tick)
                && let DefenseWindowKind::SuperArmor { poise_threshold } = window.kind
            {
                strongest = Some(match strongest {
                    Some(current) => current.max(poise_threshold),
                    None => poise_threshold,
                });
            }
        }
        strongest
    }

    pub fn reset_combo_hit_dedup(
        &mut self,
        attack_id: AttackInstanceId,
        next_combo_stage: u16,
        extend_active_ticks: u32,
        override_damage: Option<u32>,
    ) -> Result<u32, HitWindowLedgerError> {
        let attack = self
            .attacks
            .get_mut(&attack_id)
            .ok_or(HitWindowLedgerError::UnknownAttack(attack_id))?;

        attack.hit_records.clear();
        attack.combo_stage = next_combo_stage;
        attack.combo_generation = attack.combo_generation.saturating_add(1);
        attack.active_ticks = attack.active_ticks.saturating_add(extend_active_ticks);
        if let Some(damage) = override_damage {
            attack.damage = damage;
        }
        self.stats.total_combo_resets = self.stats.total_combo_resets.saturating_add(1);
        Ok(attack.combo_generation)
    }

    pub fn evaluate_hit(
        &mut self,
        attack_id: AttackInstanceId,
        target: CombatEntityId,
    ) -> HitResolutionRecord {
        self.evaluate_hit_internal(attack_id, target)
    }

    pub fn resolve_hit_batch(
        &mut self,
        candidates: &[HitCandidate],
        policy: HitArbitrationPolicy,
    ) -> Vec<HitResolutionRecord> {
        let mut ordered: Vec<(u16, AttackInstanceId, CombatEntityId, usize)> = candidates
            .iter()
            .enumerate()
            .map(|(idx, candidate)| {
                let priority = self
                    .attacks
                    .get(&candidate.attack_id)
                    .map_or(0, |attack| attack.priority);
                (priority, candidate.attack_id, candidate.target, idx)
            })
            .collect();

        ordered.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
        });

        let mut target_winners: BTreeMap<CombatEntityId, (AttackInstanceId, u16)> = BTreeMap::new();
        let mut results = Vec::with_capacity(ordered.len());

        for (priority, attack_id, target, _) in ordered {
            if policy == HitArbitrationPolicy::HighestPriorityPerTarget
                && let Some(&(winning_attack_id, winning_priority)) = target_winners.get(&target)
            {
                let attacker = self.attacks.get(&attack_id).map(|attack| attack.attacker);
                self.stats.total_hits_outprioritized =
                    self.stats.total_hits_outprioritized.saturating_add(1);
                results.push(HitResolutionRecord {
                    tick: self.current_tick,
                    attack_id,
                    attacker,
                    target,
                    priority,
                    outcome: HitResolutionOutcome::Outprioritized {
                        winning_attack_id,
                        winning_priority,
                    },
                });
                continue;
            }

            let record = self.evaluate_hit_internal(attack_id, target);
            if policy == HitArbitrationPolicy::HighestPriorityPerTarget
                && matches!(record.outcome, HitResolutionOutcome::HitLanded { .. })
            {
                target_winners.insert(target, (attack_id, record.priority));
            }
            results.push(record);
        }

        results
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> TickCleanupReport {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);
        self.cleanup_expired_windows()
    }

    pub fn advance_to_tick(
        &mut self,
        target_tick: u64,
    ) -> Result<TickCleanupReport, HitWindowLedgerError> {
        if target_tick < self.current_tick {
            return Err(HitWindowLedgerError::TickRegression {
                current_tick: self.current_tick,
                requested_tick: target_tick,
            });
        }
        self.current_tick = target_tick;
        Ok(self.cleanup_expired_windows())
    }

    pub fn cleanup_expired_windows(&mut self) -> TickCleanupReport {
        let now = self.current_tick;

        let before_attacks = self.attacks.len();
        self.attacks
            .retain(|_, attack| attack.phase_at(now) != HitWindowPhase::Expired);
        let expired_attacks = before_attacks.saturating_sub(self.attacks.len());

        let mut expired_defense_windows = 0_usize;
        self.defense_windows.retain(|_, windows| {
            let before = windows.len();
            windows.retain(|_, window| now < window.end_tick);
            expired_defense_windows =
                expired_defense_windows.saturating_add(before.saturating_sub(windows.len()));
            !windows.is_empty()
        });

        self.stats.total_expired_attacks = self
            .stats
            .total_expired_attacks
            .saturating_add(expired_attacks as u64);
        self.stats.total_expired_defense_windows = self
            .stats
            .total_expired_defense_windows
            .saturating_add(expired_defense_windows as u64);

        TickCleanupReport {
            current_tick: now,
            expired_attacks,
            expired_defense_windows,
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.next_attack_id = 1;
        self.next_defense_window_id = 1;
        self.attacks.clear();
        self.defense_windows.clear();
        self.stats = CombatHitLedgerStats::default();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(COMBAT_HIT_WINDOW_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_active_attacks as u64);
        hasher.write_u64(self.config.max_defenders as u64);
        hasher.write_u64(self.config.max_defense_windows_per_entity as u64);
        hasher.write_u64(self.config.max_dedup_targets_per_attack as u64);
        hasher.write_bool(self.config.allow_self_hit);

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_attack_id);
        hasher.write_u64(self.next_defense_window_id);

        hasher.write_u64(self.stats.total_hits_landed);
        hasher.write_u64(self.stats.total_hits_blocked_invulnerable);
        hasher.write_u64(self.stats.total_hits_deduplicated);
        hasher.write_u64(self.stats.total_hits_outprioritized);
        hasher.write_u64(self.stats.total_combo_resets);
        hasher.write_u64(self.stats.total_expired_attacks);
        hasher.write_u64(self.stats.total_expired_defense_windows);

        hasher.write_u64(self.attacks.len() as u64);
        for (&attack_id, attack) in &self.attacks {
            hasher.write_u64(attack_id.0);
            hasher.write_u64(attack.attacker.0);
            hasher.write_u32(attack.action_id);
            hasher.write_u32(u32::from(attack.priority));
            hasher.write_u32(attack.damage);
            hasher.write_u32(attack.poise_damage);
            hasher.write_u64(attack.start_tick);
            hasher.write_u32(attack.startup_ticks);
            hasher.write_u32(attack.active_ticks);
            hasher.write_u32(attack.recovery_ticks);
            hasher.write_u32(u32::from(attack.combo_stage));
            hasher.write_u32(attack.combo_generation);
            hasher.write_u32(u32::from(attack.max_hits_per_target));
            hasher.write_u64(attack.hit_records.len() as u64);
            for (&target_id, record) in &attack.hit_records {
                hasher.write_u64(target_id.0);
                hasher.write_u32(u32::from(record.hits_in_stage));
                hasher.write_u64(record.last_hit_tick);
            }
        }

        hasher.write_u64(self.defense_windows.len() as u64);
        for (&defender_id, windows) in &self.defense_windows {
            hasher.write_u64(defender_id.0);
            hasher.write_u64(windows.len() as u64);
            for (&window_id, window) in windows {
                hasher.write_u64(window_id.0);
                hasher.write_u64(window.target.0);
                match window.kind {
                    DefenseWindowKind::Invulnerable => {
                        hasher.write_u32(0);
                        hasher.write_u32(0);
                    }
                    DefenseWindowKind::SuperArmor { poise_threshold } => {
                        hasher.write_u32(1);
                        hasher.write_u32(poise_threshold);
                    }
                }
                hasher.write_u64(window.start_tick);
                hasher.write_u64(window.end_tick);
                hasher.write_u32(window.source_tag);
            }
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn evaluate_hit_internal(
        &mut self,
        attack_id: AttackInstanceId,
        target: CombatEntityId,
    ) -> HitResolutionRecord {
        let now = self.current_tick;
        let Some(attack_snapshot) = self.attacks.get(&attack_id).map(|attack| {
            (
                attack.attacker,
                attack.priority,
                attack.damage,
                attack.poise_damage,
                attack.phase_at(now),
                attack.combo_stage,
                attack.combo_generation,
                attack.max_hits_per_target,
                attack.hit_records.get(&target).copied(),
                attack.hit_records.len(),
            )
        }) else {
            return HitResolutionRecord {
                tick: now,
                attack_id,
                attacker: None,
                target,
                priority: 0,
                outcome: HitResolutionOutcome::UnknownAttack,
            };
        };

        let (
            attacker,
            priority,
            damage,
            poise_damage,
            phase,
            combo_stage,
            combo_generation,
            max_hits_per_target,
            existing_record,
            dedup_len,
        ) = attack_snapshot;

        if !self.config.allow_self_hit && attacker == target {
            return HitResolutionRecord {
                tick: now,
                attack_id,
                attacker: Some(attacker),
                target,
                priority,
                outcome: HitResolutionOutcome::SelfHitIgnored,
            };
        }

        match phase {
            HitWindowPhase::Startup => {
                return HitResolutionRecord {
                    tick: now,
                    attack_id,
                    attacker: Some(attacker),
                    target,
                    priority,
                    outcome: HitResolutionOutcome::NotActiveYet { phase },
                };
            }
            HitWindowPhase::Recovery | HitWindowPhase::Expired => {
                return HitResolutionRecord {
                    tick: now,
                    attack_id,
                    attacker: Some(attacker),
                    target,
                    priority,
                    outcome: HitResolutionOutcome::WindowClosed { phase },
                };
            }
            HitWindowPhase::Active => {}
        }

        if let Some(record) = existing_record
            && record.hits_in_stage >= max_hits_per_target
        {
            self.stats.total_hits_deduplicated =
                self.stats.total_hits_deduplicated.saturating_add(1);
            return HitResolutionRecord {
                tick: now,
                attack_id,
                attacker: Some(attacker),
                target,
                priority,
                outcome: HitResolutionOutcome::DuplicateHitIgnored {
                    previous_hit_tick: record.last_hit_tick,
                    hits_recorded: record.hits_in_stage,
                },
            };
        }

        if let Some(defense_window_id) = self.active_invulnerability_window(target, now) {
            self.stats.total_hits_blocked_invulnerable =
                self.stats.total_hits_blocked_invulnerable.saturating_add(1);
            return HitResolutionRecord {
                tick: now,
                attack_id,
                attacker: Some(attacker),
                target,
                priority,
                outcome: HitResolutionOutcome::BlockedByInvulnerability { defense_window_id },
            };
        }

        if existing_record.is_none() && dedup_len >= self.config.max_dedup_targets_per_attack {
            return HitResolutionRecord {
                tick: now,
                attack_id,
                attacker: Some(attacker),
                target,
                priority,
                outcome: HitResolutionOutcome::DedupCapacityExceeded,
            };
        }

        let armor_threshold = self.active_super_armor_threshold(target, now);
        let (staggered, super_armor_absorbed, super_armor_broken) = match armor_threshold {
            Some(threshold) => {
                if poise_damage >= threshold {
                    (true, false, true)
                } else {
                    (false, true, false)
                }
            }
            None => (true, false, false),
        };

        if let Some(attack) = self.attacks.get_mut(&attack_id) {
            let entry = attack.hit_records.entry(target).or_insert(HitDedupRecord {
                hits_in_stage: 0,
                last_hit_tick: now,
            });
            entry.hits_in_stage = entry.hits_in_stage.saturating_add(1);
            entry.last_hit_tick = now;
        }
        self.stats.total_hits_landed = self.stats.total_hits_landed.saturating_add(1);

        HitResolutionRecord {
            tick: now,
            attack_id,
            attacker: Some(attacker),
            target,
            priority,
            outcome: HitResolutionOutcome::HitLanded {
                damage,
                poise_damage,
                staggered,
                super_armor_absorbed,
                super_armor_broken,
                combo_stage,
                combo_generation,
            },
        }
    }
}

impl PieParticipant for DeterministicCombatHitWindowLedger {
    fn participant_name(&self) -> &'static str {
        "deterministic_combat_hit_window_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(CombatHitLedgerPieSnapshot {
            current_tick: self.current_tick,
            next_attack_id: self.next_attack_id,
            next_defense_window_id: self.next_defense_window_id,
            attacks: self.attacks.clone(),
            defense_windows: self.defense_windows.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.next_attack_id = saved.next_attack_id;
            self.next_defense_window_id = saved.next_defense_window_id;
            self.attacks = saved.attacks;
            self.defense_windows = saved.defense_windows;
            self.stats = saved.stats;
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

    fn slash_spec(attacker: u64, priority: u16, damage: u32) -> HitboxWindowSpec {
        HitboxWindowSpec {
            attacker: CombatEntityId(attacker),
            action_id: 101,
            priority,
            damage,
            poise_damage: 30,
            startup_ticks: 2,
            active_ticks: 3,
            recovery_ticks: 2,
            combo_stage: 1,
            max_hits_per_target: 1,
        }
    }

    #[test]
    fn active_frame_hit_respects_startup_active_recovery_and_expiry() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let target = CombatEntityId(20);
        let attack_id = ledger
            .register_attack(slash_spec(10, 50, 120))
            .expect("valid attack spec");

        // Tick 0..2: Startup
        assert_eq!(
            ledger.attack_phase(attack_id),
            Some(HitWindowPhase::Startup)
        );
        let startup_hit = ledger.evaluate_hit(attack_id, target);
        assert_eq!(
            startup_hit.outcome,
            HitResolutionOutcome::NotActiveYet {
                phase: HitWindowPhase::Startup
            }
        );

        // Tick 2..5: Active
        ledger.advance_ticks(2);
        assert_eq!(ledger.attack_phase(attack_id), Some(HitWindowPhase::Active));
        let active_hit = ledger.evaluate_hit(attack_id, target);
        assert_eq!(
            active_hit.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 120,
                poise_damage: 30,
                staggered: true,
                super_armor_absorbed: false,
                super_armor_broken: false,
                combo_stage: 1,
                combo_generation: 0,
            }
        );

        // Tick 5..7: Recovery
        ledger.advance_ticks(3);
        assert_eq!(
            ledger.attack_phase(attack_id),
            Some(HitWindowPhase::Recovery)
        );
        let recovery_hit = ledger.evaluate_hit(attack_id, CombatEntityId(21));
        assert_eq!(
            recovery_hit.outcome,
            HitResolutionOutcome::WindowClosed {
                phase: HitWindowPhase::Recovery
            }
        );

        // Tick 7: Expired and cleaned up automatically
        let cleanup = ledger.advance_ticks(2);
        assert_eq!(cleanup.expired_attacks, 1);
        assert_eq!(ledger.active_attack_count(), 0);
        assert_eq!(ledger.attack_phase(attack_id), None);
    }

    #[test]
    fn same_attack_deduplicates_multi_frame_hits_on_same_target() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let target = CombatEntityId(42);
        let attack_id = ledger
            .register_attack(slash_spec(1, 100, 85))
            .expect("valid attack");

        ledger.advance_ticks(2); // Enter active window (ticks 2, 3, 4)
        let first = ledger.evaluate_hit(attack_id, target);
        assert!(matches!(
            first.outcome,
            HitResolutionOutcome::HitLanded { .. }
        ));

        // Next active tick must deduplicate
        ledger.advance_ticks(1);
        let second = ledger.evaluate_hit(attack_id, target);
        assert_eq!(
            second.outcome,
            HitResolutionOutcome::DuplicateHitIgnored {
                previous_hit_tick: 2,
                hits_recorded: 1,
            }
        );
        assert_eq!(ledger.stats().total_hits_landed, 1);
        assert_eq!(ledger.stats().total_hits_deduplicated, 1);
    }

    #[test]
    fn invulnerability_blocks_hit_without_consuming_dedup_and_super_armor_absorbs_stagger() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let defender = CombatEntityId(77);
        let attack_id = ledger
            .register_attack(HitboxWindowSpec {
                attacker: CombatEntityId(7),
                action_id: 202,
                priority: 80,
                damage: 50,
                poise_damage: 25,
                startup_ticks: 0,
                active_ticks: 5,
                recovery_ticks: 1,
                combo_stage: 1,
                max_hits_per_target: 1,
            })
            .expect("valid attack");

        // Invulnerable for ticks [0, 2)
        let iframe_id = ledger
            .grant_defense_window(defender, DefenseWindowKind::Invulnerable, 0, 2, 1)
            .expect("valid iframe");
        // Super armor active for ticks [2, 5) with poise threshold 40
        ledger
            .grant_defense_window(
                defender,
                DefenseWindowKind::SuperArmor {
                    poise_threshold: 40,
                },
                2,
                3,
                2,
            )
            .expect("valid super armor");

        assert!(ledger.is_invulnerable(defender));
        let blocked = ledger.evaluate_hit(attack_id, defender);
        assert_eq!(
            blocked.outcome,
            HitResolutionOutcome::BlockedByInvulnerability {
                defense_window_id: iframe_id
            }
        );

        // Advance to tick 2: i-frames expire, super armor is active, dedup was NOT consumed
        let cleanup = ledger.advance_ticks(2);
        assert_eq!(cleanup.expired_defense_windows, 1);
        assert!(!ledger.is_invulnerable(defender));

        let absorbed = ledger.evaluate_hit(attack_id, defender);
        assert_eq!(
            absorbed.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 50,
                poise_damage: 25,
                staggered: false,
                super_armor_absorbed: true,
                super_armor_broken: false,
                combo_stage: 1,
                combo_generation: 0,
            }
        );
    }

    #[test]
    fn multi_stage_combo_reset_clears_dedup_table_and_advances_generation() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let target = CombatEntityId(99);
        let attack_id = ledger
            .register_attack(HitboxWindowSpec {
                attacker: CombatEntityId(9),
                action_id: 303,
                priority: 60,
                damage: 40,
                poise_damage: 15,
                startup_ticks: 0,
                active_ticks: 4,
                recovery_ticks: 1,
                combo_stage: 1,
                max_hits_per_target: 1,
            })
            .expect("valid attack");

        let hit1 = ledger.evaluate_hit(attack_id, target);
        assert!(matches!(
            hit1.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 40,
                combo_stage: 1,
                combo_generation: 0,
                ..
            }
        ));

        let dup = ledger.evaluate_hit(attack_id, target);
        assert!(matches!(
            dup.outcome,
            HitResolutionOutcome::DuplicateHitIgnored { .. }
        ));

        // Reset dedup for stage 2 of multi-hit combo and extend active ticks
        let generation = ledger
            .reset_combo_hit_dedup(attack_id, 2, 3, Some(65))
            .expect("combo reset");
        assert_eq!(generation, 1);

        ledger.advance_ticks(1);
        let hit2 = ledger.evaluate_hit(attack_id, target);
        assert_eq!(
            hit2.outcome,
            HitResolutionOutcome::HitLanded {
                damage: 65,
                poise_damage: 15,
                staggered: true,
                super_armor_absorbed: false,
                super_armor_broken: false,
                combo_stage: 2,
                combo_generation: 1,
            }
        );
        assert_eq!(ledger.stats().total_combo_resets, 1);
    }

    #[test]
    fn priority_arbitration_selects_highest_priority_attack_deterministically() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let target = CombatEntityId(500);

        let low_attack = ledger
            .register_attack(HitboxWindowSpec {
                attacker: CombatEntityId(1),
                action_id: 10,
                priority: 20,
                damage: 25,
                poise_damage: 10,
                startup_ticks: 0,
                active_ticks: 3,
                recovery_ticks: 1,
                combo_stage: 1,
                max_hits_per_target: 1,
            })
            .expect("low attack");
        let high_attack = ledger
            .register_attack(HitboxWindowSpec {
                attacker: CombatEntityId(2),
                action_id: 20,
                priority: 90,
                damage: 150,
                poise_damage: 80,
                startup_ticks: 0,
                active_ticks: 3,
                recovery_ticks: 1,
                combo_stage: 1,
                max_hits_per_target: 1,
            })
            .expect("high attack");

        // Pass low priority first in input slice; arbitration must still award high priority
        let records = ledger.resolve_hit_batch(
            &[
                HitCandidate {
                    attack_id: low_attack,
                    target,
                },
                HitCandidate {
                    attack_id: high_attack,
                    target,
                },
            ],
            HitArbitrationPolicy::HighestPriorityPerTarget,
        );

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].attack_id, high_attack);
        assert!(matches!(
            records[0].outcome,
            HitResolutionOutcome::HitLanded { damage: 150, .. }
        ));
        assert_eq!(records[1].attack_id, low_attack);
        assert_eq!(
            records[1].outcome,
            HitResolutionOutcome::Outprioritized {
                winning_attack_id: high_attack,
                winning_priority: 90,
            }
        );
    }

    #[test]
    fn deterministic_state_hash_and_pie_snapshot_reset_restore_zero_leak() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        let atk = ledger
            .register_attack(slash_spec(1, 50, 100))
            .expect("baseline attack");
        ledger
            .grant_defense_window(CombatEntityId(2), DefenseWindowKind::Invulnerable, 0, 5, 7)
            .expect("baseline defense");
        ledger.advance_ticks(2);

        let baseline_hash = ledger.state_hash();
        assert_eq!(ledger.state_hash_hex().len(), 64);

        // Capture PIE snapshot without mutating observable state hash
        ledger.capture_pie_snapshot();
        assert_eq!(ledger.state_hash(), baseline_hash);

        // Mutate state heavily during PIE run
        let _ = ledger.evaluate_hit(atk, CombatEntityId(2));
        let _ = ledger.evaluate_hit(atk, CombatEntityId(3));
        let _ = ledger.register_attack(slash_spec(4, 99, 250));
        ledger.advance_ticks(10);
        assert_ne!(ledger.state_hash(), baseline_hash);

        // Reset + restore must yield exact baseline hash with zero residual state
        ledger.reset_pie_state();
        assert_eq!(ledger.current_tick(), 0);
        assert_eq!(ledger.active_attack_count(), 0);
        assert_eq!(ledger.tracked_defender_count(), 0);

        ledger.restore_pie_snapshot();
        assert_eq!(ledger.state_hash(), baseline_hash);
        assert_eq!(ledger.current_tick(), 2);
        assert_eq!(ledger.active_attack_count(), 1);
        assert_eq!(ledger.tracked_defender_count(), 1);
        assert_eq!(
            ledger.participant_name(),
            "deterministic_combat_hit_window_ledger"
        );
    }

    #[test]
    fn saturating_tick_arithmetic_and_validation_never_overflow_or_panic() {
        let mut ledger = DeterministicCombatHitWindowLedger::default();
        assert_eq!(
            ledger.register_attack(HitboxWindowSpec {
                active_ticks: 0,
                ..slash_spec(1, 10, 10)
            }),
            Err(HitWindowLedgerError::InvalidActiveDuration)
        );
        assert_eq!(
            ledger.grant_defense_window(
                CombatEntityId(1),
                DefenseWindowKind::Invulnerable,
                0,
                0,
                1
            ),
            Err(HitWindowLedgerError::InvalidDefenseDuration)
        );

        ledger
            .advance_to_tick(u64::MAX - 2)
            .expect("advance near u64::MAX");
        let atk = ledger
            .register_attack(HitboxWindowSpec {
                startup_ticks: 10,
                active_ticks: 10,
                recovery_ticks: 10,
                ..slash_spec(1, 10, 50)
            })
            .expect("saturating attack");
        let state = ledger.get_attack(atk).expect("attack exists");
        assert_eq!(state.active_start_tick(), u64::MAX);
        assert_eq!(state.active_end_tick(), u64::MAX);
        assert_eq!(state.recovery_end_tick(), u64::MAX);

        assert!(matches!(
            ledger.advance_to_tick(10),
            Err(HitWindowLedgerError::TickRegression { .. })
        ));
    }
}
