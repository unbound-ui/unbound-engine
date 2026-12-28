use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const POSE_LOD_UPDATE_BUDGETER_HASH_DOMAIN: &[u8] =
    b"unbound.animation.pose_lod_update_budgeter.v1";
pub const POSE_LOD_BPS_SCALE: u32 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AnimActorId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum PoseLodTier {
    #[default]
    FullRate,
    HalfRate,
    QuarterRate,
    CulledDormant,
}

impl PoseLodTier {
    #[must_use]
    pub const fn interval_ticks(self) -> Option<u32> {
        match self {
            Self::FullRate => Some(1),
            Self::HalfRate => Some(2),
            Self::QuarterRate => Some(4),
            Self::CulledDormant => None,
        }
    }

    #[must_use]
    const fn discriminant(self) -> u32 {
        match self {
            Self::FullRate => 0,
            Self::HalfRate => 1,
            Self::QuarterRate => 2,
            Self::CulledDormant => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoseLodBudgetConfig {
    pub max_evals_per_tick: usize,
    pub lod1_dist_sq_mm2: u64,
    pub lod2_dist_sq_mm2: u64,
    pub cull_dist_sq_mm2: u64,
    pub hysteresis_bps: u32,
    pub max_catchup_dt_us: u32,
    pub starvation_max_ticks: u32,
}

impl PoseLodBudgetConfig {
    #[must_use]
    pub const fn normalized(self) -> Self {
        let (a, b) = if self.lod1_dist_sq_mm2 > self.lod2_dist_sq_mm2 {
            (self.lod2_dist_sq_mm2, self.lod1_dist_sq_mm2)
        } else {
            (self.lod1_dist_sq_mm2, self.lod2_dist_sq_mm2)
        };
        let (b, c) = if b > self.cull_dist_sq_mm2 {
            (self.cull_dist_sq_mm2, b)
        } else {
            (b, self.cull_dist_sq_mm2)
        };
        let (a, b) = if a > b { (b, a) } else { (a, b) };
        let hysteresis_bps = if self.hysteresis_bps > POSE_LOD_BPS_SCALE {
            POSE_LOD_BPS_SCALE
        } else {
            self.hysteresis_bps
        };
        Self {
            max_evals_per_tick: self.max_evals_per_tick,
            lod1_dist_sq_mm2: a,
            lod2_dist_sq_mm2: b,
            cull_dist_sq_mm2: c,
            hysteresis_bps,
            max_catchup_dt_us: self.max_catchup_dt_us,
            starvation_max_ticks: self.starvation_max_ticks,
        }
    }
}

impl Default for PoseLodBudgetConfig {
    fn default() -> Self {
        Self {
            max_evals_per_tick: 64,
            lod1_dist_sq_mm2: 100_000_000,
            lod2_dist_sq_mm2: 400_000_000,
            cull_dist_sq_mm2: 1_600_000_000,
            hysteresis_bps: 1_000,
            max_catchup_dt_us: 250_000,
            starvation_max_ticks: 8,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoseLodActorInput {
    pub actor_id: AnimActorId,
    pub dist_sq_mm2: u64,
    pub visible: bool,
    pub priority: u16,
    pub force_full_rate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoseLodTickDecision {
    pub actor_id: AnimActorId,
    pub tier: PoseLodTier,
    pub should_evaluate: bool,
    pub eval_dt_us: u32,
    pub deferred_by_budget: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct ActorLodRuntimeState {
    tier: PoseLodTier,
    accumulated_dt_us: u32,
    skipped_ticks: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoseLodBudgetSnapshot {
    config: PoseLodBudgetConfig,
    current_tick: u64,
    actors: BTreeMap<AnimActorId, ActorLodRuntimeState>,
}

impl PoseLodBudgetSnapshot {
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(self.config, self.current_tick, &self.actors)
    }
}

#[derive(Debug, Clone, Copy)]
struct EvalCandidate {
    actor_id: AnimActorId,
    force_full_rate: bool,
    starved: bool,
    priority: u16,
    accumulated_dt_us: u32,
}

#[must_use]
const fn hysteresis_threshold(threshold: u64, hysteresis_bps: u32) -> u64 {
    let keep_bps = POSE_LOD_BPS_SCALE.saturating_sub(hysteresis_bps) as u128;
    let scaled = (threshold as u128) * keep_bps / (POSE_LOD_BPS_SCALE as u128);
    scaled as u64
}

#[must_use]
const fn can_upgrade_across(dist_sq_mm2: u64, threshold: u64, hysteresis_bps: u32) -> bool {
    let up_threshold = hysteresis_threshold(threshold, hysteresis_bps);
    dist_sq_mm2 < threshold && dist_sq_mm2 <= up_threshold
}

#[must_use]
const fn raw_tier_for_distance(dist_sq_mm2: u64, config: PoseLodBudgetConfig) -> PoseLodTier {
    if dist_sq_mm2 >= config.cull_dist_sq_mm2 {
        PoseLodTier::CulledDormant
    } else if dist_sq_mm2 >= config.lod2_dist_sq_mm2 {
        PoseLodTier::QuarterRate
    } else if dist_sq_mm2 >= config.lod1_dist_sq_mm2 {
        PoseLodTier::HalfRate
    } else {
        PoseLodTier::FullRate
    }
}

#[must_use]
const fn resolve_tier(
    prev_tier: PoseLodTier,
    input: PoseLodActorInput,
    config: PoseLodBudgetConfig,
) -> PoseLodTier {
    if input.force_full_rate {
        return PoseLodTier::FullRate;
    }
    if !input.visible {
        return PoseLodTier::CulledDormant;
    }
    let raw = raw_tier_for_distance(input.dist_sq_mm2, config);
    if raw.discriminant() >= prev_tier.discriminant() {
        return raw;
    }
    let mut tier = prev_tier;
    if matches!(tier, PoseLodTier::CulledDormant)
        && can_upgrade_across(
            input.dist_sq_mm2,
            config.cull_dist_sq_mm2,
            config.hysteresis_bps,
        )
    {
        tier = PoseLodTier::QuarterRate;
    }
    if matches!(tier, PoseLodTier::QuarterRate)
        && can_upgrade_across(
            input.dist_sq_mm2,
            config.lod2_dist_sq_mm2,
            config.hysteresis_bps,
        )
    {
        tier = PoseLodTier::HalfRate;
    }
    if matches!(tier, PoseLodTier::HalfRate)
        && can_upgrade_across(
            input.dist_sq_mm2,
            config.lod1_dist_sq_mm2,
            config.hysteresis_bps,
        )
    {
        tier = PoseLodTier::FullRate;
    }
    tier
}

fn compute_state_hash(
    config: PoseLodBudgetConfig,
    current_tick: u64,
    actors: &BTreeMap<AnimActorId, ActorLodRuntimeState>,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(POSE_LOD_UPDATE_BUDGETER_HASH_DOMAIN);
    hasher.write_u64(config.max_evals_per_tick as u64);
    hasher.write_u64(config.lod1_dist_sq_mm2);
    hasher.write_u64(config.lod2_dist_sq_mm2);
    hasher.write_u64(config.cull_dist_sq_mm2);
    hasher.write_u32(config.hysteresis_bps);
    hasher.write_u32(config.max_catchup_dt_us);
    hasher.write_u32(config.starvation_max_ticks);
    hasher.write_u64(current_tick);
    hasher.write_u64(actors.len() as u64);
    for (&actor_id, state) in actors {
        hasher.write_u64(actor_id.0);
        hasher.write_u32(state.tier.discriminant());
        hasher.write_u32(state.accumulated_dt_us);
        hasher.write_u32(state.skipped_ticks);
    }
    hasher.finalize()
}

#[derive(Debug, Clone)]
pub struct PoseLodUpdateBudgeter {
    config: PoseLodBudgetConfig,
    current_tick: u64,
    actors: BTreeMap<AnimActorId, ActorLodRuntimeState>,
    pie_snapshot: Option<PoseLodBudgetSnapshot>,
}

impl PoseLodUpdateBudgeter {
    #[must_use]
    pub fn new(config: PoseLodBudgetConfig) -> Self {
        Self {
            config: config.normalized(),
            current_tick: 0,
            actors: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> PoseLodBudgetConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn actor_count(&self) -> usize {
        self.actors.len()
    }

    pub fn register_actor(&mut self, actor_id: AnimActorId) {
        self.actors.entry(actor_id).or_default();
    }

    pub fn unregister_actor(&mut self, actor_id: AnimActorId) -> bool {
        self.actors.remove(&actor_id).is_some()
    }

    #[must_use]
    pub fn pending_dt_us(&self, actor_id: AnimActorId) -> u32 {
        self.actors
            .get(&actor_id)
            .map_or(0, |state| state.accumulated_dt_us)
    }

    #[must_use]
    pub fn actor_tier(&self, actor_id: AnimActorId) -> Option<PoseLodTier> {
        self.actors.get(&actor_id).map(|state| state.tier)
    }

    pub fn plan_tick(
        &mut self,
        tick: u64,
        frame_dt_us: u32,
        inputs: &[PoseLodActorInput],
    ) -> Vec<PoseLodTickDecision> {
        self.current_tick = tick;
        if inputs.is_empty() {
            return Vec::new();
        }

        let mut dedup_inputs: BTreeMap<AnimActorId, PoseLodActorInput> = BTreeMap::new();
        for &input in inputs {
            dedup_inputs.insert(input.actor_id, input);
        }

        let mut candidates: Vec<EvalCandidate> = Vec::with_capacity(dedup_inputs.len());
        let mut decisions: BTreeMap<AnimActorId, PoseLodTickDecision> = BTreeMap::new();

        for (&actor_id, &input) in &dedup_inputs {
            let state = self.actors.entry(actor_id).or_default();
            let next_tier = resolve_tier(state.tier, input, self.config);
            state.tier = next_tier;
            state.accumulated_dt_us = state
                .accumulated_dt_us
                .saturating_add(frame_dt_us)
                .min(self.config.max_catchup_dt_us);

            let due = next_tier
                .interval_ticks()
                .is_some_and(|interval| state.skipped_ticks.saturating_add(1) >= interval);

            if due {
                let starved = self.config.starvation_max_ticks > 0
                    && state.skipped_ticks >= self.config.starvation_max_ticks;
                candidates.push(EvalCandidate {
                    actor_id,
                    force_full_rate: input.force_full_rate,
                    starved,
                    priority: input.priority,
                    accumulated_dt_us: state.accumulated_dt_us,
                });
            } else {
                state.skipped_ticks = state.skipped_ticks.saturating_add(1);
                decisions.insert(
                    actor_id,
                    PoseLodTickDecision {
                        actor_id,
                        tier: next_tier,
                        should_evaluate: false,
                        eval_dt_us: 0,
                        deferred_by_budget: false,
                    },
                );
            }
        }

        candidates.sort_by(|a, b| {
            b.force_full_rate
                .cmp(&a.force_full_rate)
                .then_with(|| b.starved.cmp(&a.starved))
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| b.accumulated_dt_us.cmp(&a.accumulated_dt_us))
                .then_with(|| a.actor_id.cmp(&b.actor_id))
        });

        let budget_limit = self.config.max_evals_per_tick;
        for (rank, candidate) in candidates.iter().enumerate() {
            let Some(state) = self.actors.get_mut(&candidate.actor_id) else {
                continue;
            };
            if rank < budget_limit {
                let eval_dt_us = state.accumulated_dt_us;
                state.accumulated_dt_us = 0;
                state.skipped_ticks = 0;
                decisions.insert(
                    candidate.actor_id,
                    PoseLodTickDecision {
                        actor_id: candidate.actor_id,
                        tier: state.tier,
                        should_evaluate: true,
                        eval_dt_us,
                        deferred_by_budget: false,
                    },
                );
            } else {
                state.skipped_ticks = state.skipped_ticks.saturating_add(1);
                decisions.insert(
                    candidate.actor_id,
                    PoseLodTickDecision {
                        actor_id: candidate.actor_id,
                        tier: state.tier,
                        should_evaluate: false,
                        eval_dt_us: 0,
                        deferred_by_budget: true,
                    },
                );
            }
        }

        decisions.into_values().collect()
    }

    #[must_use]
    pub fn capture_snapshot(&self) -> PoseLodBudgetSnapshot {
        PoseLodBudgetSnapshot {
            config: self.config,
            current_tick: self.current_tick,
            actors: self.actors.clone(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &PoseLodBudgetSnapshot) {
        self.config = snapshot.config.normalized();
        self.current_tick = snapshot.current_tick;
        self.actors = snapshot.actors.clone();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        compute_state_hash(self.config, self.current_tick, &self.actors)
    }

    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.actors.clear();
    }
}

impl Default for PoseLodUpdateBudgeter {
    fn default() -> Self {
        Self::new(PoseLodBudgetConfig::default())
    }
}

impl PieParticipant for PoseLodUpdateBudgeter {
    fn participant_name(&self) -> &'static str {
        "pose_lod_update_budgeter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.capture_snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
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
    use super::{
        AnimActorId, POSE_LOD_BPS_SCALE, PoseLodActorInput, PoseLodBudgetConfig, PoseLodTier,
        PoseLodUpdateBudgeter, can_upgrade_across, hysteresis_threshold,
    };

    #[test]
    fn config_normalizes_inverted_thresholds_and_clamps_hysteresis() {
        let raw = PoseLodBudgetConfig {
            max_evals_per_tick: 8,
            lod1_dist_sq_mm2: 900,
            lod2_dist_sq_mm2: 300,
            cull_dist_sq_mm2: 600,
            hysteresis_bps: 25_000,
            max_catchup_dt_us: 100_000,
            starvation_max_ticks: 4,
        };
        let norm = raw.normalized();
        assert_eq!(norm.lod1_dist_sq_mm2, 300);
        assert_eq!(norm.lod2_dist_sq_mm2, 600);
        assert_eq!(norm.cull_dist_sq_mm2, 900);
        assert_eq!(norm.hysteresis_bps, POSE_LOD_BPS_SCALE);
    }

    #[test]
    fn hysteresis_threshold_uses_u128_without_overflow() {
        assert_eq!(hysteresis_threshold(1_000, 1_000), 900);
        assert_eq!(hysteresis_threshold(u64::MAX, 0), u64::MAX);
        assert_eq!(hysteresis_threshold(u64::MAX, 10_000), 0);
        assert!(can_upgrade_across(900, 1_000, 1_000));
        assert!(!can_upgrade_across(901, 1_000, 1_000));
        assert!(!can_upgrade_across(0, 0, 1_000));
    }

    #[test]
    fn register_and_unregister_preserve_existing_state_and_report_presence() {
        let mut budgeter = PoseLodUpdateBudgeter::new(PoseLodBudgetConfig::default());
        let id = AnimActorId(7);
        budgeter.register_actor(id);
        assert_eq!(budgeter.actor_count(), 1);
        assert_eq!(budgeter.actor_tier(id), Some(PoseLodTier::FullRate));

        let decisions = budgeter.plan_tick(
            1,
            16_667,
            &[PoseLodActorInput {
                actor_id: id,
                dist_sq_mm2: 200_000_000,
                visible: true,
                priority: 1,
                force_full_rate: false,
            }],
        );
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].tier, PoseLodTier::HalfRate);
        assert!(!decisions[0].should_evaluate);
        assert_eq!(budgeter.pending_dt_us(id), 16_667);

        budgeter.register_actor(id);
        assert_eq!(budgeter.pending_dt_us(id), 16_667);
        assert!(budgeter.unregister_actor(id));
        assert!(!budgeter.unregister_actor(id));
        assert_eq!(budgeter.pending_dt_us(id), 0);
    }
}
