use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::Blake3Hasher;
use crate::pie::PieParticipant;

pub const FACTION_REPUTATION_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.faction_reputation_ledger.v1";

pub const SPILLOVER_BPS_SCALE: i32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FactionId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActorId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StandingTier {
    Hated,
    Hostile,
    Unfriendly,
    Neutral,
    Friendly,
    Honored,
    Exalted,
}

impl StandingTier {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Hated => 0,
            Self::Hostile => 1,
            Self::Unfriendly => 2,
            Self::Neutral => 3,
            Self::Friendly => 4,
            Self::Honored => 5,
            Self::Exalted => 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingThresholds {
    pub hostile_min: i64,
    pub unfriendly_min: i64,
    pub neutral_min: i64,
    pub friendly_min: i64,
    pub honored_min: i64,
    pub exalted_min: i64,
    pub hysteresis_margin: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactionReputationConfig {
    pub min_reputation: i64,
    pub max_reputation: i64,
    pub neutral_baseline: i64,
    pub decay_per_tick: i64,
    pub thresholds: StandingThresholds,
    pub max_actors: usize,
    pub max_factions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactionRelationRule {
    pub target_faction: FactionId,
    /// 万分比系数（-10_000..=10_000），正值为盟友正向联动，负值为宿敌反向联动
    pub spillover_bps: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReputationChangeEvent {
    pub actor: ActorId,
    pub faction: FactionId,
    pub old_value: i64,
    pub new_value: i64,
    pub old_tier: StandingTier,
    pub new_tier: StandingTier,
    pub is_spillover: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReputationError {
    InvalidConfig(&'static str),
    CapacityExceeded,
    SelfRelationNotAllowed,
    SpilloverOutOfRange(i32),
}

impl fmt::Display for ReputationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid reputation config: {reason}"),
            Self::CapacityExceeded => write!(f, "reputation ledger capacity exceeded"),
            Self::SelfRelationNotAllowed => write!(f, "faction self-relation is not allowed"),
            Self::SpilloverOutOfRange(bps) => {
                write!(
                    f,
                    "spillover_bps {bps} out of range (-{SPILLOVER_BPS_SCALE}..={SPILLOVER_BPS_SCALE})"
                )
            }
        }
    }
}

impl std::error::Error for ReputationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StandingState {
    value: i64,
    tier: StandingTier,
}

#[derive(Debug, Clone)]
struct FactionReputationPieSnapshot {
    current_tick: u64,
    relations: BTreeMap<FactionId, BTreeMap<FactionId, i32>>,
    standings: BTreeMap<(ActorId, FactionId), StandingState>,
}

#[derive(Debug, Clone)]
pub struct FactionReputationLedger {
    config: FactionReputationConfig,
    current_tick: u64,
    relations: BTreeMap<FactionId, BTreeMap<FactionId, i32>>,
    standings: BTreeMap<(ActorId, FactionId), StandingState>,
    pie_snapshot: Option<FactionReputationPieSnapshot>,
}

impl FactionReputationLedger {
    pub fn new(config: FactionReputationConfig) -> Result<Self, ReputationError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            current_tick: 0,
            relations: BTreeMap::new(),
            standings: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    pub fn register_relation(
        &mut self,
        source: FactionId,
        rule: FactionRelationRule,
    ) -> Result<(), ReputationError> {
        if source == rule.target_faction {
            return Err(ReputationError::SelfRelationNotAllowed);
        }
        if !(-SPILLOVER_BPS_SCALE..=SPILLOVER_BPS_SCALE).contains(&rule.spillover_bps) {
            return Err(ReputationError::SpilloverOutOfRange(rule.spillover_bps));
        }

        let mut known_factions = self.known_factions();
        known_factions.insert(source);
        known_factions.insert(rule.target_faction);
        if known_factions.len() > self.config.max_factions {
            return Err(ReputationError::CapacityExceeded);
        }

        self.relations
            .entry(source)
            .or_default()
            .insert(rule.target_faction, rule.spillover_bps);
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        actor: ActorId,
        faction: FactionId,
        delta: i64,
    ) -> Result<Vec<ReputationChangeEvent>, ReputationError> {
        let mut known_actors = self.known_actors();
        known_actors.insert(actor);
        if known_actors.len() > self.config.max_actors {
            return Err(ReputationError::CapacityExceeded);
        }

        let mut known_factions = self.known_factions();
        known_factions.insert(faction);
        if known_factions.len() > self.config.max_factions {
            return Err(ReputationError::CapacityExceeded);
        }

        let mut events = Vec::new();

        if let Some(event) = self.apply_single_delta(actor, faction, delta, false) {
            events.push(event);
        }

        let spillovers: Vec<(FactionId, i32)> = self
            .relations
            .get(&faction)
            .map(|targets| targets.iter().map(|(&t, &bps)| (t, bps)).collect())
            .unwrap_or_default();

        for (target_faction, spillover_bps) in spillovers {
            let scaled =
                (i128::from(delta) * i128::from(spillover_bps)) / i128::from(SPILLOVER_BPS_SCALE);
            if scaled == 0 {
                continue;
            }
            let spillover_delta = scaled.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            if let Some(event) =
                self.apply_single_delta(actor, target_faction, spillover_delta, true)
            {
                events.push(event);
            }
        }

        events.sort_by_key(|e| (e.is_spillover, e.faction, e.actor));
        Ok(events)
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> Vec<ReputationChangeEvent> {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);
        if delta_ticks == 0 || self.config.decay_per_tick == 0 {
            return Vec::new();
        }

        let total_decay =
            (self.config.decay_per_tick as u128).saturating_mul(u128::from(delta_ticks));
        let baseline = self.config.neutral_baseline;
        let thresholds = self.config.thresholds.clone();
        let mut events = Vec::new();

        for (&(actor, faction), state) in &mut self.standings {
            let old_value = state.value;
            let old_tier = state.tier;
            let new_value = decay_toward_baseline(old_value, baseline, total_decay);
            let new_tier = resolve_tier_with_hysteresis(&thresholds, old_tier, new_value);
            if new_value != old_value || new_tier != old_tier {
                state.value = new_value;
                state.tier = new_tier;
                events.push(ReputationChangeEvent {
                    actor,
                    faction,
                    old_value,
                    new_value,
                    old_tier,
                    new_tier,
                    is_spillover: false,
                });
            }
        }

        events.sort_by_key(|e| (e.is_spillover, e.faction, e.actor));
        events
    }

    #[must_use]
    pub fn standing_of(&self, actor: ActorId, faction: FactionId) -> (i64, StandingTier) {
        if let Some(state) = self.standings.get(&(actor, faction)) {
            (state.value, state.tier)
        } else {
            let baseline = self.config.neutral_baseline;
            (
                baseline,
                tier_for_value_unbiased(&self.config.thresholds, baseline),
            )
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FACTION_REPUTATION_LEDGER_HASH_DOMAIN);

        hasher.write_i64(self.config.min_reputation);
        hasher.write_i64(self.config.max_reputation);
        hasher.write_i64(self.config.neutral_baseline);
        hasher.write_i64(self.config.decay_per_tick);
        hasher.write_i64(self.config.thresholds.hostile_min);
        hasher.write_i64(self.config.thresholds.unfriendly_min);
        hasher.write_i64(self.config.thresholds.neutral_min);
        hasher.write_i64(self.config.thresholds.friendly_min);
        hasher.write_i64(self.config.thresholds.honored_min);
        hasher.write_i64(self.config.thresholds.exalted_min);
        hasher.write_i64(self.config.thresholds.hysteresis_margin);
        hasher.write_u64(self.config.max_actors as u64);
        hasher.write_u64(self.config.max_factions as u64);

        hasher.write_u64(self.current_tick);

        hasher.write_u64(self.relations.len() as u64);
        for (&source, targets) in &self.relations {
            hasher.write_u32(source.0);
            hasher.write_u64(targets.len() as u64);
            for (&target, &bps) in targets {
                hasher.write_u32(target.0);
                hasher.write_i32(bps);
            }
        }

        hasher.write_u64(self.standings.len() as u64);
        for (&(actor, faction), state) in &self.standings {
            hasher.write_u64(actor.0);
            hasher.write_u32(faction.0);
            hasher.write_i64(state.value);
            hasher.write_bytes(&[state.tier.as_u8()]);
        }

        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.standings.clear();
    }

    fn apply_single_delta(
        &mut self,
        actor: ActorId,
        faction: FactionId,
        delta: i64,
        is_spillover: bool,
    ) -> Option<ReputationChangeEvent> {
        let (old_value, old_tier) = self.standing_of(actor, faction);
        let clamped = (i128::from(old_value) + i128::from(delta)).clamp(
            i128::from(self.config.min_reputation),
            i128::from(self.config.max_reputation),
        ) as i64;
        let new_tier = resolve_tier_with_hysteresis(&self.config.thresholds, old_tier, clamped);

        if clamped == old_value && new_tier == old_tier {
            return None;
        }

        self.standings.insert(
            (actor, faction),
            StandingState {
                value: clamped,
                tier: new_tier,
            },
        );

        Some(ReputationChangeEvent {
            actor,
            faction,
            old_value,
            new_value: clamped,
            old_tier,
            new_tier,
            is_spillover,
        })
    }

    fn known_actors(&self) -> BTreeSet<ActorId> {
        self.standings.keys().map(|&(actor, _)| actor).collect()
    }

    fn known_factions(&self) -> BTreeSet<FactionId> {
        let mut factions = BTreeSet::new();
        for (&source, targets) in &self.relations {
            factions.insert(source);
            for &target in targets.keys() {
                factions.insert(target);
            }
        }
        for &(_, faction) in self.standings.keys() {
            factions.insert(faction);
        }
        factions
    }
}

impl PieParticipant for FactionReputationLedger {
    fn participant_name(&self) -> &'static str {
        "faction_reputation_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FactionReputationPieSnapshot {
            current_tick: self.current_tick,
            relations: self.relations.clone(),
            standings: self.standings.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.relations = saved.relations;
            self.standings = saved.standings;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &FactionReputationConfig) -> Result<(), ReputationError> {
    let t = &config.thresholds;
    if config.min_reputation > t.hostile_min {
        return Err(ReputationError::InvalidConfig(
            "min_reputation must be <= hostile_min",
        ));
    }
    if !(t.hostile_min < t.unfriendly_min
        && t.unfriendly_min < t.neutral_min
        && t.neutral_min < t.friendly_min
        && t.friendly_min < t.honored_min
        && t.honored_min < t.exalted_min)
    {
        return Err(ReputationError::InvalidConfig(
            "standing thresholds must be strictly increasing",
        ));
    }
    if t.exalted_min > config.max_reputation {
        return Err(ReputationError::InvalidConfig(
            "exalted_min must be <= max_reputation",
        ));
    }
    if config.neutral_baseline < config.min_reputation
        || config.neutral_baseline > config.max_reputation
    {
        return Err(ReputationError::InvalidConfig(
            "neutral_baseline must be within [min_reputation, max_reputation]",
        ));
    }
    if t.hysteresis_margin < 0 {
        return Err(ReputationError::InvalidConfig(
            "hysteresis_margin must be >= 0",
        ));
    }
    if config.decay_per_tick < 0 {
        return Err(ReputationError::InvalidConfig(
            "decay_per_tick must be >= 0",
        ));
    }
    if config.max_actors == 0 {
        return Err(ReputationError::InvalidConfig("max_actors must be > 0"));
    }
    if config.max_factions == 0 {
        return Err(ReputationError::InvalidConfig("max_factions must be > 0"));
    }
    Ok(())
}

fn tier_for_value_unbiased(thresholds: &StandingThresholds, value: i64) -> StandingTier {
    if value >= thresholds.exalted_min {
        StandingTier::Exalted
    } else if value >= thresholds.honored_min {
        StandingTier::Honored
    } else if value >= thresholds.friendly_min {
        StandingTier::Friendly
    } else if value >= thresholds.neutral_min {
        StandingTier::Neutral
    } else if value >= thresholds.unfriendly_min {
        StandingTier::Unfriendly
    } else if value >= thresholds.hostile_min {
        StandingTier::Hostile
    } else {
        StandingTier::Hated
    }
}

fn next_tier_above(
    thresholds: &StandingThresholds,
    tier: StandingTier,
) -> Option<(StandingTier, i64)> {
    match tier {
        StandingTier::Hated => Some((StandingTier::Hostile, thresholds.hostile_min)),
        StandingTier::Hostile => Some((StandingTier::Unfriendly, thresholds.unfriendly_min)),
        StandingTier::Unfriendly => Some((StandingTier::Neutral, thresholds.neutral_min)),
        StandingTier::Neutral => Some((StandingTier::Friendly, thresholds.friendly_min)),
        StandingTier::Friendly => Some((StandingTier::Honored, thresholds.honored_min)),
        StandingTier::Honored => Some((StandingTier::Exalted, thresholds.exalted_min)),
        StandingTier::Exalted => None,
    }
}

fn prev_tier_below(
    thresholds: &StandingThresholds,
    tier: StandingTier,
) -> Option<(StandingTier, i64)> {
    match tier {
        StandingTier::Hated => None,
        StandingTier::Hostile => Some((StandingTier::Hated, thresholds.hostile_min)),
        StandingTier::Unfriendly => Some((StandingTier::Hostile, thresholds.unfriendly_min)),
        StandingTier::Neutral => Some((StandingTier::Unfriendly, thresholds.neutral_min)),
        StandingTier::Friendly => Some((StandingTier::Neutral, thresholds.friendly_min)),
        StandingTier::Honored => Some((StandingTier::Friendly, thresholds.honored_min)),
        StandingTier::Exalted => Some((StandingTier::Honored, thresholds.exalted_min)),
    }
}

fn resolve_tier_with_hysteresis(
    thresholds: &StandingThresholds,
    current_tier: StandingTier,
    value: i64,
) -> StandingTier {
    let mut tier = current_tier;
    while let Some((next_tier, next_min)) = next_tier_above(thresholds, tier) {
        if value >= next_min {
            tier = next_tier;
        } else {
            break;
        }
    }
    while let Some((prev_tier, current_min)) = prev_tier_below(thresholds, tier) {
        if value < current_min.saturating_sub(thresholds.hysteresis_margin) {
            tier = prev_tier;
        } else {
            break;
        }
    }
    tier
}

fn decay_toward_baseline(value: i64, baseline: i64, total_decay: u128) -> i64 {
    if value > baseline {
        let distance = (i128::from(value) - i128::from(baseline)) as u128;
        let step = total_decay.min(distance);
        (i128::from(value) - (step as i128)) as i64
    } else if value < baseline {
        let distance = (i128::from(baseline) - i128::from(value)) as u128;
        let step = total_decay.min(distance);
        (i128::from(value) + (step as i128)) as i64
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> FactionReputationConfig {
        FactionReputationConfig {
            min_reputation: -42_000,
            max_reputation: 42_000,
            neutral_baseline: 0,
            decay_per_tick: 10,
            thresholds: StandingThresholds {
                hostile_min: -6_000,
                unfriendly_min: -3_000,
                neutral_min: 0,
                friendly_min: 3_000,
                honored_min: 9_000,
                exalted_min: 21_000,
                hysteresis_margin: 500,
            },
            max_actors: 16,
            max_factions: 8,
        }
    }

    #[test]
    fn rejects_invalid_configs_without_panic() {
        let mut cfg = sample_config();
        cfg.thresholds.friendly_min = cfg.thresholds.neutral_min;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));

        let mut cfg = sample_config();
        cfg.thresholds.hysteresis_margin = -1;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));

        let mut cfg = sample_config();
        cfg.decay_per_tick = -5;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));

        let mut cfg = sample_config();
        cfg.max_actors = 0;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));

        let mut cfg = sample_config();
        cfg.max_factions = 0;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));

        let mut cfg = sample_config();
        cfg.neutral_baseline = cfg.max_reputation + 1;
        assert!(matches!(
            FactionReputationLedger::new(cfg),
            Err(ReputationError::InvalidConfig(_))
        ));
    }

    #[test]
    fn hysteresis_prevents_boundary_oscillation() {
        let mut ledger = FactionReputationLedger::new(sample_config()).unwrap();
        let actor = ActorId(1);
        let faction = FactionId(10);

        assert_eq!(
            ledger.standing_of(actor, faction),
            (0, StandingTier::Neutral)
        );

        let events = ledger.apply_delta(actor, faction, 3_000).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].old_tier, StandingTier::Neutral);
        assert_eq!(events[0].new_tier, StandingTier::Friendly);

        // Drop within hysteresis band [2500, 3000): remains Friendly
        let events = ledger.apply_delta(actor, faction, -500).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].new_value, 2_500);
        assert_eq!(events[0].new_tier, StandingTier::Friendly);

        // Drop 1 more below 2500: downgrades to Neutral
        let events = ledger.apply_delta(actor, faction, -1).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].new_value, 2_499);
        assert_eq!(events[0].new_tier, StandingTier::Neutral);

        // Rising back to 2999 does not re-upgrade yet
        let events = ledger.apply_delta(actor, faction, 500).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].new_value, 2_999);
        assert_eq!(events[0].new_tier, StandingTier::Neutral);
    }

    #[test]
    fn spillover_is_single_hop_and_order_independent() {
        let mut a = FactionReputationLedger::new(sample_config()).unwrap();
        let mut b = FactionReputationLedger::new(sample_config()).unwrap();

        // Register in opposite orders, including a cycle A -> B -> C -> A
        a.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(3),
                spillover_bps: -5_000,
            },
        )
        .unwrap();
        a.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: 2_500,
            },
        )
        .unwrap();
        a.register_relation(
            FactionId(2),
            FactionRelationRule {
                target_faction: FactionId(1),
                spillover_bps: 5_000,
            },
        )
        .unwrap();

        b.register_relation(
            FactionId(2),
            FactionRelationRule {
                target_faction: FactionId(1),
                spillover_bps: 5_000,
            },
        )
        .unwrap();
        b.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(2),
                spillover_bps: 2_500,
            },
        )
        .unwrap();
        b.register_relation(
            FactionId(1),
            FactionRelationRule {
                target_faction: FactionId(3),
                spillover_bps: -5_000,
            },
        )
        .unwrap();

        assert_eq!(a.state_hash(), b.state_hash());

        let ev_a = a.apply_delta(ActorId(7), FactionId(1), 4_000).unwrap();
        let ev_b = b.apply_delta(ActorId(7), FactionId(1), 4_000).unwrap();
        assert_eq!(ev_a, ev_b);
        assert_eq!(ev_a.len(), 3);
        assert!(!ev_a[0].is_spillover);
        assert_eq!(ev_a[0].faction, FactionId(1));
        assert_eq!(ev_a[0].new_value, 4_000);
        assert!(ev_a[1].is_spillover);
        assert_eq!(ev_a[1].faction, FactionId(2));
        assert_eq!(ev_a[1].new_value, 1_000);
        assert!(ev_a[2].is_spillover);
        assert_eq!(ev_a[2].faction, FactionId(3));
        assert_eq!(ev_a[2].new_value, -2_000);
        assert_eq!(a.state_hash(), b.state_hash());
    }

    #[test]
    fn decay_and_overflow_bounds_are_safe() {
        let mut ledger = FactionReputationLedger::new(sample_config()).unwrap();
        let actor = ActorId(9);
        let f1 = FactionId(1);
        let f2 = FactionId(2);

        ledger.apply_delta(actor, f1, i64::MAX).unwrap();
        assert_eq!(
            ledger.standing_of(actor, f1),
            (42_000, StandingTier::Exalted)
        );

        ledger.apply_delta(actor, f2, i64::MIN).unwrap();
        assert_eq!(
            ledger.standing_of(actor, f2),
            (-42_000, StandingTier::Hated)
        );

        // Huge tick jump saturates safely to neutral_baseline without crossing it
        let events = ledger.advance_ticks(u64::MAX);
        assert_eq!(events.len(), 2);
        assert_eq!(ledger.standing_of(actor, f1), (0, StandingTier::Neutral));
        assert_eq!(ledger.standing_of(actor, f2), (0, StandingTier::Neutral));
    }

    #[test]
    fn pie_participant_roundtrip_and_reset_restore_exact_hash() {
        let mut ledger = FactionReputationLedger::new(sample_config()).unwrap();
        ledger
            .register_relation(
                FactionId(1),
                FactionRelationRule {
                    target_faction: FactionId(2),
                    spillover_bps: 5_000,
                },
            )
            .unwrap();
        let baseline_hash = ledger.state_hash();

        ledger.capture_pie_snapshot();
        ledger
            .apply_delta(ActorId(42), FactionId(1), 6_000)
            .unwrap();
        ledger.advance_ticks(25);
        assert_ne!(ledger.state_hash(), baseline_hash);

        ledger.reset_pie_state();
        assert_eq!(ledger.state_hash(), baseline_hash);
        assert_eq!(
            ledger.standing_of(ActorId(42), FactionId(1)),
            (0, StandingTier::Neutral)
        );

        ledger
            .apply_delta(ActorId(42), FactionId(1), 1_000)
            .unwrap();
        ledger.restore_pie_snapshot();
        assert_eq!(ledger.participant_name(), "faction_reputation_ledger");
        assert_eq!(ledger.state_hash(), baseline_hash);
    }
}
