//! Deterministic navigation corridor congestion heatmap, bottleneck throttling,
//! and budgeted reroute penalty planner.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use unbound_engine_core::PieParticipant;

/// Baseline corridor traversal cost multiplier in basis points (10,000 bps = 1.0x).
pub const BASELINE_COST_MULTIPLIER_BPS: u32 = 10_000;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_congestion_reroute_planner.v1";

/// Stable identifier of a managed navigation corridor edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CorridorEdgeId(pub u32);

/// Stable identifier of a navigating agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NavAgentId(pub u64);

/// Static specification for a registered navigation corridor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorridorSpec {
    pub edge_id: CorridorEdgeId,
    /// Nominal agent capacity before overload penalty applies (`0` is clamped to `1`).
    pub nominal_capacity: u16,
    /// Upper bound of the cost multiplier in bps (`< 10_000` is clamped to `10_000`).
    pub max_penalty_bps: u32,
}

impl CorridorSpec {
    /// Returns a sanitized copy upholding `nominal_capacity >= 1` and
    /// `max_penalty_bps >= BASELINE_COST_MULTIPLIER_BPS`.
    #[must_use]
    pub const fn sanitized(self) -> Self {
        let nominal_capacity = if self.nominal_capacity == 0 {
            1
        } else {
            self.nominal_capacity
        };
        let max_penalty_bps = if self.max_penalty_bps < BASELINE_COST_MULTIPLIER_BPS {
            BASELINE_COST_MULTIPLIER_BPS
        } else {
            self.max_penalty_bps
        };
        Self {
            edge_id: self.edge_id,
            nominal_capacity,
            max_penalty_bps,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.edge_id.0.to_le_bytes());
        hasher.update(&self.nominal_capacity.to_le_bytes());
        hasher.update(&self.max_penalty_bps.to_le_bytes());
    }
}

/// Configuration for congestion detection, hysteresis, heat decay, and reroute budgeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionConfig {
    /// Load/heat threshold in bps at or above which a corridor enters the congested state.
    pub congestion_threshold_bps: u32,
    /// Hysteresis release threshold in bps at or below which a congested corridor clears.
    pub clear_threshold_bps: u32,
    /// Heat decay step in bps applied per tick when instantaneous load is below current heat.
    pub decay_per_tick: u32,
    /// Maximum number of reroute directives emitted per tick.
    pub max_reroutes_per_tick: usize,
    /// Number of subsequent ticks an agent remains ineligible for rerouting after being directed.
    pub reroute_cooldown_ticks: u32,
}

impl Default for CongestionConfig {
    fn default() -> Self {
        Self {
            congestion_threshold_bps: 12_000,
            clear_threshold_bps: 9_000,
            decay_per_tick: 1_000,
            max_reroutes_per_tick: 16,
            reroute_cooldown_ticks: 30,
        }
    }
}

impl CongestionConfig {
    #[must_use]
    const fn sanitized(self) -> Self {
        let clear_threshold_bps = if self.clear_threshold_bps > self.congestion_threshold_bps {
            self.congestion_threshold_bps
        } else {
            self.clear_threshold_bps
        };
        Self {
            congestion_threshold_bps: self.congestion_threshold_bps,
            clear_threshold_bps,
            decay_per_tick: self.decay_per_tick,
            max_reroutes_per_tick: self.max_reroutes_per_tick,
            reroute_cooldown_ticks: self.reroute_cooldown_ticks,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.congestion_threshold_bps.to_le_bytes());
        hasher.update(&self.clear_threshold_bps.to_le_bytes());
        hasher.update(&self.decay_per_tick.to_le_bytes());
        hasher.update(&(self.max_reroutes_per_tick as u64).to_le_bytes());
        hasher.update(&self.reroute_cooldown_ticks.to_le_bytes());
    }
}

/// Budgeted reroute instruction emitted for a single agent on a congested corridor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RerouteDirective {
    pub agent_id: NavAgentId,
    pub congested_edge: CorridorEdgeId,
    pub penalty_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CorridorState {
    spec: CorridorSpec,
    occupants: BTreeMap<NavAgentId, bool>,
    heat_bps: u32,
    congested: bool,
    cost_multiplier_bps: u32,
}

impl CorridorState {
    fn new(spec: CorridorSpec) -> Self {
        Self {
            spec,
            occupants: BTreeMap::new(),
            heat_bps: 0,
            congested: false,
            cost_multiplier_bps: BASELINE_COST_MULTIPLIER_BPS,
        }
    }

    fn reset_runtime(&mut self) {
        self.occupants.clear();
        self.heat_bps = 0;
        self.congested = false;
        self.cost_multiplier_bps = BASELINE_COST_MULTIPLIER_BPS;
    }

    fn instantaneous_load_bps(&self) -> u32 {
        let occupancy = self.occupants.len() as u64;
        let capacity = u64::from(self.spec.nominal_capacity);
        let scaled = occupancy
            .saturating_mul(u64::from(BASELINE_COST_MULTIPLIER_BPS))
            .saturating_div(capacity);
        scaled.min(u64::from(u32::MAX)) as u32
    }

    fn compute_cost_multiplier_bps(&self, config: &CongestionConfig) -> u32 {
        let reference_bps = BASELINE_COST_MULTIPLIER_BPS.min(config.congestion_threshold_bps);
        let raw = if self.heat_bps <= reference_bps {
            BASELINE_COST_MULTIPLIER_BPS
        } else {
            BASELINE_COST_MULTIPLIER_BPS.saturating_add(self.heat_bps - reference_bps)
        };
        raw.clamp(BASELINE_COST_MULTIPLIER_BPS, self.spec.max_penalty_bps)
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.spec.update_hash(hasher);
        hasher.update(&self.heat_bps.to_le_bytes());
        hasher.update(&[u8::from(self.congested)]);
        hasher.update(&self.cost_multiplier_bps.to_le_bytes());
        hasher.update(&(self.occupants.len() as u64).to_le_bytes());
        for (&agent_id, &stalled) in &self.occupants {
            hasher.update(&agent_id.0.to_le_bytes());
            hasher.update(&[u8::from(stalled)]);
        }
    }
}

#[derive(Debug, Clone)]
struct NavCongestionReroutePlannerPieSnapshot {
    corridors: BTreeMap<CorridorEdgeId, CorridorState>,
    agent_corridors: BTreeMap<NavAgentId, CorridorEdgeId>,
    cooldown_until: BTreeMap<NavAgentId, u64>,
    tick_count: u64,
}

/// Deterministic navigation corridor congestion tracker and budgeted reroute planner.
#[derive(Debug, Clone)]
pub struct NavCongestionReroutePlanner {
    config: CongestionConfig,
    corridors: BTreeMap<CorridorEdgeId, CorridorState>,
    agent_corridors: BTreeMap<NavAgentId, CorridorEdgeId>,
    cooldown_until: BTreeMap<NavAgentId, u64>,
    tick_count: u64,
    pie_snapshot: Option<Box<NavCongestionReroutePlannerPieSnapshot>>,
}

impl Default for NavCongestionReroutePlanner {
    fn default() -> Self {
        Self::new(CongestionConfig::default())
    }
}

impl NavCongestionReroutePlanner {
    /// Creates a new planner with the given configuration.
    #[must_use]
    pub fn new(config: CongestionConfig) -> Self {
        Self {
            config: config.sanitized(),
            corridors: BTreeMap::new(),
            agent_corridors: BTreeMap::new(),
            cooldown_until: BTreeMap::new(),
            tick_count: 0,
            pie_snapshot: None,
        }
    }

    /// Registers or updates a corridor specification.
    ///
    /// Invalid bounds are clamped defensively (`nominal_capacity >= 1`,
    /// `max_penalty_bps >= 10_000`).
    pub fn register_corridor(&mut self, spec: CorridorSpec) {
        let sanitized = spec.sanitized();
        if let Some(existing) = self.corridors.get_mut(&sanitized.edge_id) {
            existing.spec = sanitized;
            existing.cost_multiplier_bps = existing
                .cost_multiplier_bps
                .clamp(BASELINE_COST_MULTIPLIER_BPS, sanitized.max_penalty_bps);
        } else {
            self.corridors
                .insert(sanitized.edge_id, CorridorState::new(sanitized));
        }
    }

    /// Reports an agent's current corridor and stall status.
    ///
    /// If the agent was previously tracked on a different corridor, its occupancy is
    /// moved atomically. Reporting an unregistered corridor detaches the agent from any
    /// previous corridor without panicking.
    pub fn report_agent_corridor(
        &mut self,
        agent_id: NavAgentId,
        edge_id: CorridorEdgeId,
        stalled: bool,
    ) {
        if let Some(prev_edge) = self.agent_corridors.get(&agent_id).copied()
            && prev_edge != edge_id
        {
            if let Some(prev_corridor) = self.corridors.get_mut(&prev_edge) {
                prev_corridor.occupants.remove(&agent_id);
            }
            self.agent_corridors.remove(&agent_id);
        }

        if let Some(corridor) = self.corridors.get_mut(&edge_id) {
            corridor.occupants.insert(agent_id, stalled);
            self.agent_corridors.insert(agent_id, edge_id);
        }
    }

    /// Removes an agent from occupancy and cooldown tracking.
    ///
    /// Returns `true` if the agent was occupying a registered corridor.
    pub fn remove_agent(&mut self, agent_id: NavAgentId) -> bool {
        self.cooldown_until.remove(&agent_id);
        let Some(edge_id) = self.agent_corridors.remove(&agent_id) else {
            return false;
        };
        if let Some(corridor) = self.corridors.get_mut(&edge_id) {
            corridor.occupants.remove(&agent_id);
        }
        true
    }

    /// Returns the current cost multiplier in basis points for a corridor.
    ///
    /// Unregistered corridors return [`BASELINE_COST_MULTIPLIER_BPS`] (`10_000`).
    #[must_use]
    pub fn corridor_cost_multiplier_bps(&self, edge_id: CorridorEdgeId) -> u32 {
        self.corridors
            .get(&edge_id)
            .map_or(BASELINE_COST_MULTIPLIER_BPS, |c| c.cost_multiplier_bps)
    }

    /// Returns whether the corridor is currently flagged as congested.
    #[must_use]
    pub fn is_congested(&self, edge_id: CorridorEdgeId) -> bool {
        self.corridors.get(&edge_id).is_some_and(|c| c.congested)
    }

    /// Alias for [`Self::is_congested`].
    #[must_use]
    pub fn is_corrupted_or_congested(&self, edge_id: CorridorEdgeId) -> bool {
        self.is_congested(edge_id)
    }

    /// Advances the planner by one fixed tick:
    /// 1. Updates each corridor's heat, hysteresis congestion flag, and cost multiplier.
    /// 2. Prunes expired agent reroute cooldowns.
    /// 3. Emits up to `max_reroutes_per_tick` deterministic [`RerouteDirective`] items,
    ///    ordered by `(stalled desc, overload_ratio_bps desc, agent_id asc)`.
    pub fn tick(&mut self) -> Vec<RerouteDirective> {
        self.tick_count = self.tick_count.saturating_add(1);
        let current_tick = self.tick_count;

        self.cooldown_until
            .retain(|_, &mut until_tick| until_tick >= current_tick);

        for corridor in self.corridors.values_mut() {
            let load_bps = corridor.instantaneous_load_bps();
            if load_bps >= corridor.heat_bps {
                corridor.heat_bps = load_bps;
            } else {
                corridor.heat_bps = corridor
                    .heat_bps
                    .saturating_sub(self.config.decay_per_tick)
                    .max(load_bps);
            }

            if corridor.congested {
                if corridor.heat_bps <= self.config.clear_threshold_bps {
                    corridor.congested = false;
                }
            } else if corridor.heat_bps > 0
                && corridor.heat_bps >= self.config.congestion_threshold_bps
            {
                corridor.congested = true;
            }

            corridor.cost_multiplier_bps = corridor.compute_cost_multiplier_bps(&self.config);
        }

        if self.config.max_reroutes_per_tick == 0 {
            return Vec::new();
        }

        let mut candidates: Vec<(bool, u32, NavAgentId, CorridorEdgeId, u32)> = Vec::new();
        for (&edge_id, corridor) in &self.corridors {
            if !corridor.congested {
                continue;
            }
            let overload_bps = corridor.heat_bps;
            let penalty_bps = corridor.cost_multiplier_bps;
            for (&agent_id, &stalled) in &corridor.occupants {
                if self.cooldown_until.contains_key(&agent_id) {
                    continue;
                }
                candidates.push((stalled, overload_bps, agent_id, edge_id, penalty_bps));
            }
        }

        candidates.sort_by_key(|&(stalled, overload_bps, agent_id, _, _)| {
            (Reverse(stalled), Reverse(overload_bps), agent_id)
        });
        candidates.truncate(self.config.max_reroutes_per_tick);

        let mut directives = Vec::with_capacity(candidates.len());
        for (_, _, agent_id, congested_edge, penalty_bps) in candidates {
            if self.config.reroute_cooldown_ticks > 0 {
                let until_tick =
                    current_tick.saturating_add(u64::from(self.config.reroute_cooldown_ticks));
                self.cooldown_until.insert(agent_id, until_tick);
            }
            directives.push(RerouteDirective {
                agent_id,
                congested_edge,
                penalty_bps,
            });
        }
        directives
    }

    /// Computes a domain-separated BLAKE3 digest of all planner state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        self.config.update_hash(&mut hasher);
        hasher.update(&self.tick_count.to_le_bytes());

        hasher.update(&(self.corridors.len() as u64).to_le_bytes());
        for corridor in self.corridors.values() {
            corridor.update_hash(&mut hasher);
        }

        hasher.update(&(self.agent_corridors.len() as u64).to_le_bytes());
        for (&agent_id, &edge_id) in &self.agent_corridors {
            hasher.update(&agent_id.0.to_le_bytes());
            hasher.update(&edge_id.0.to_le_bytes());
        }

        hasher.update(&(self.cooldown_until.len() as u64).to_le_bytes());
        for (&agent_id, &until_tick) in &self.cooldown_until {
            hasher.update(&agent_id.0.to_le_bytes());
            hasher.update(&until_tick.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }

    /// Resets dynamic runtime state (agent occupancy, heat, congestion flags, cooldowns,
    /// and tick counter) while preserving registered corridor specifications.
    pub fn reset_for_pie(&mut self) {
        for corridor in self.corridors.values_mut() {
            corridor.reset_runtime();
        }
        self.agent_corridors.clear();
        self.cooldown_until.clear();
        self.tick_count = 0;
    }

    /// Returns the sanitized planner configuration.
    #[must_use]
    pub const fn config(&self) -> CongestionConfig {
        self.config
    }

    /// Returns the number of completed ticks since creation or PIE reset.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.tick_count
    }

    /// Returns the number of registered corridors.
    #[must_use]
    pub fn corridor_count(&self) -> usize {
        self.corridors.len()
    }

    /// Returns the sanitized specification of a registered corridor, if present.
    #[must_use]
    pub fn corridor_spec(&self, edge_id: CorridorEdgeId) -> Option<CorridorSpec> {
        self.corridors.get(&edge_id).map(|c| c.spec)
    }

    /// Returns the number of agents currently occupying the corridor.
    #[must_use]
    pub fn corridor_occupancy(&self, edge_id: CorridorEdgeId) -> usize {
        self.corridors
            .get(&edge_id)
            .map_or(0, |c| c.occupants.len())
    }

    /// Returns the current congestion heat in basis points for the corridor.
    #[must_use]
    pub fn corridor_heat_bps(&self, edge_id: CorridorEdgeId) -> u32 {
        self.corridors.get(&edge_id).map_or(0, |c| c.heat_bps)
    }

    /// Returns the total number of tracked agents across all registered corridors.
    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agent_corridors.len()
    }

    /// Returns whether an agent is currently on reroute cooldown.
    #[must_use]
    pub fn is_agent_on_cooldown(&self, agent_id: NavAgentId) -> bool {
        self.cooldown_until
            .get(&agent_id)
            .is_some_and(|&until_tick| until_tick > self.tick_count)
    }
}

impl PieParticipant for NavCongestionReroutePlanner {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_congestion_reroute_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavCongestionReroutePlannerPieSnapshot {
            corridors: self.corridors.clone(),
            agent_corridors: self.agent_corridors.clone(),
            cooldown_until: self.cooldown_until.clone(),
            tick_count: self.tick_count,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.corridors = snapshot.corridors;
            self.agent_corridors = snapshot.agent_corridors;
            self.cooldown_until = snapshot.cooldown_until;
            self.tick_count = snapshot.tick_count;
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
    fn corridor_spec_sanitizes_zero_capacity_and_sub_baseline_penalty() {
        let spec = CorridorSpec {
            edge_id: CorridorEdgeId(7),
            nominal_capacity: 0,
            max_penalty_bps: 4_200,
        }
        .sanitized();
        assert_eq!(spec.nominal_capacity, 1);
        assert_eq!(spec.max_penalty_bps, BASELINE_COST_MULTIPLIER_BPS);
    }

    #[test]
    fn config_clamps_clear_threshold_to_congestion_threshold() {
        let cfg = CongestionConfig {
            congestion_threshold_bps: 11_000,
            clear_threshold_bps: 15_000,
            decay_per_tick: 500,
            max_reroutes_per_tick: 4,
            reroute_cooldown_ticks: 2,
        };
        let planner = NavCongestionReroutePlanner::new(cfg);
        assert_eq!(planner.config().clear_threshold_bps, 11_000);
    }
}
