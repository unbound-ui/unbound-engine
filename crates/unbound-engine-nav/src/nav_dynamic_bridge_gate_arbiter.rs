use std::cmp::{Ordering, Reverse};
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_dynamic_bridge_gate_arbiter.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BridgeGateId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BridgeGateState {
    Open,
    Closing,
    Closed,
    Opening,
}

impl BridgeGateState {
    const fn tag(self) -> u8 {
        match self {
            Self::Open => 1,
            Self::Closing => 2,
            Self::Closed => 3,
            Self::Opening => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeGateConfig {
    pub initial_state: BridgeGateState,
    pub max_concurrent_agents: u32,
    pub max_load_units: u32,
    pub close_transition_ticks: u32,
    pub open_transition_ticks: u32,
    pub closing_safety_margin_ticks: u32,
    pub max_queue_len: u32,
}

impl BridgeGateConfig {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&[self.initial_state.tag()]);
        hasher.update(&self.max_concurrent_agents.to_le_bytes());
        hasher.update(&self.max_load_units.to_le_bytes());
        hasher.update(&self.close_transition_ticks.to_le_bytes());
        hasher.update(&self.open_transition_ticks.to_le_bytes());
        hasher.update(&self.closing_safety_margin_ticks.to_le_bytes());
        hasher.update(&self.max_queue_len.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePassageRequest {
    pub agent_id: NavAgentId,
    pub priority: u32,
    pub arrival_tick: u64,
    pub load_cost: u32,
    pub crossing_ticks: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RerouteReason {
    GateClosed,
    InsufficientClosingMargin,
    ExceedsMaxLoad,
    ZeroCapacity,
    QueueFull,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeArbiterDecision {
    PermitGranted {
        expires_tick: u64,
        remaining_load_units: u32,
    },
    Queued {
        position: u32,
        estimated_wait_ticks: u32,
    },
    RerouteRequired {
        reason: RerouteReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BridgeTickReport {
    pub promoted: Vec<(BridgeGateId, NavAgentId)>,
    pub rerouted: Vec<(BridgeGateId, NavAgentId, RerouteReason)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeGateError {
    DuplicateGate(BridgeGateId),
    GateNotFound(BridgeGateId),
    InvalidTransitionTicks,
    InvalidRequestLoadCost,
    InvalidCrossingTicks,
}

impl fmt::Display for BridgeGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateGate(id) => write!(f, "bridge gate {} is already registered", id.0),
            Self::GateNotFound(id) => write!(f, "bridge gate {} is not registered", id.0),
            Self::InvalidTransitionTicks => {
                write!(
                    f,
                    "close_transition_ticks and open_transition_ticks must be at least 1"
                )
            }
            Self::InvalidRequestLoadCost => {
                write!(f, "request load_cost must be at least 1")
            }
            Self::InvalidCrossingTicks => {
                write!(f, "request crossing_ticks must be at least 1")
            }
        }
    }
}

impl std::error::Error for BridgeGateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActivePermit {
    agent_id: NavAgentId,
    priority: u32,
    arrival_tick: u64,
    load_cost: u32,
    crossing_ticks: u32,
    granted_tick: u64,
    expires_tick: u64,
}

impl ActivePermit {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&self.priority.to_le_bytes());
        hasher.update(&self.arrival_tick.to_le_bytes());
        hasher.update(&self.load_cost.to_le_bytes());
        hasher.update(&self.crossing_ticks.to_le_bytes());
        hasher.update(&self.granted_tick.to_le_bytes());
        hasher.update(&self.expires_tick.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedPassage {
    agent_id: NavAgentId,
    priority: u32,
    arrival_tick: u64,
    load_cost: u32,
    crossing_ticks: u32,
}

impl QueuedPassage {
    fn sort_key(&self) -> (Reverse<u32>, u64, u32, NavAgentId) {
        (
            Reverse(self.priority),
            self.arrival_tick,
            self.load_cost,
            self.agent_id,
        )
    }

    fn cmp_order(&self, other: &Self) -> Ordering {
        self.sort_key().cmp(&other.sort_key())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&self.priority.to_le_bytes());
        hasher.update(&self.arrival_tick.to_le_bytes());
        hasher.update(&self.load_cost.to_le_bytes());
        hasher.update(&self.crossing_ticks.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GateRuntimeState {
    config: BridgeGateConfig,
    state: BridgeGateState,
    transition_remaining_ticks: u32,
    active_permits: BTreeMap<NavAgentId, ActivePermit>,
    wait_queue: BTreeMap<NavAgentId, QueuedPassage>,
}

impl GateRuntimeState {
    fn new(config: BridgeGateConfig) -> Self {
        let transition_remaining_ticks = match config.initial_state {
            BridgeGateState::Open | BridgeGateState::Closed => 0,
            BridgeGateState::Closing => config.close_transition_ticks,
            BridgeGateState::Opening => config.open_transition_ticks,
        };
        Self {
            config,
            state: config.initial_state,
            transition_remaining_ticks,
            active_permits: BTreeMap::new(),
            wait_queue: BTreeMap::new(),
        }
    }

    fn active_load_units(&self) -> u32 {
        self.active_permits
            .values()
            .fold(0_u32, |acc, permit| acc.saturating_add(permit.load_cost))
    }

    fn remaining_load_units(&self) -> u32 {
        self.config
            .max_load_units
            .saturating_sub(self.active_load_units())
    }

    fn has_closing_safety_margin(&self, crossing_ticks: u32) -> bool {
        match self.state {
            BridgeGateState::Open => true,
            BridgeGateState::Closing => {
                let required =
                    crossing_ticks.saturating_add(self.config.closing_safety_margin_ticks);
                self.transition_remaining_ticks >= required
            }
            BridgeGateState::Closed | BridgeGateState::Opening => false,
        }
    }

    fn sorted_wait_queue(&self) -> Vec<QueuedPassage> {
        let mut entries: Vec<QueuedPassage> = self.wait_queue.values().copied().collect();
        entries.sort_by(QueuedPassage::cmp_order);
        entries
    }

    fn queue_position_of(&self, agent_id: NavAgentId) -> Option<u32> {
        self.sorted_wait_queue()
            .iter()
            .position(|entry| entry.agent_id == agent_id)
            .map(|idx| u32::try_from(idx).unwrap_or(u32::MAX))
    }

    fn estimated_wait_ticks(&self, current_tick: u64) -> u32 {
        match self.state {
            BridgeGateState::Opening => self.transition_remaining_ticks,
            BridgeGateState::Open | BridgeGateState::Closing => self
                .active_permits
                .values()
                .map(|permit| permit.expires_tick.saturating_sub(current_tick))
                .min()
                .map_or(0, |ticks| u32::try_from(ticks).unwrap_or(u32::MAX)),
            BridgeGateState::Closed => u32::MAX,
        }
    }

    fn expire_permits(&mut self, current_tick: u64) {
        self.active_permits
            .retain(|_, permit| permit.expires_tick > current_tick);
    }

    fn evict_unsafe_queued(&mut self) -> Vec<NavAgentId> {
        if self.state != BridgeGateState::Closing {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        let margin = self.config.closing_safety_margin_ticks;
        let remaining = self.transition_remaining_ticks;
        for (&agent_id, &entry) in &self.wait_queue {
            if entry.crossing_ticks.saturating_add(margin) > remaining {
                evicted.push(agent_id);
            }
        }
        for agent_id in &evicted {
            self.wait_queue.remove(agent_id);
        }
        evicted
    }

    fn evict_all_queued(&mut self) -> Vec<NavAgentId> {
        let evicted: Vec<NavAgentId> = self.wait_queue.keys().copied().collect();
        self.wait_queue.clear();
        evicted
    }

    fn dispatch_permits(&mut self, current_tick: u64) -> Vec<NavAgentId> {
        if !matches!(self.state, BridgeGateState::Open | BridgeGateState::Closing) {
            return Vec::new();
        }
        let max_agents = self.config.max_concurrent_agents as usize;
        if max_agents == 0 || self.config.max_load_units == 0 {
            return Vec::new();
        }

        let sorted = self.sorted_wait_queue();
        let mut granted = Vec::new();
        let mut current_load = self.active_load_units();

        for entry in sorted {
            if self.active_permits.len() >= max_agents {
                break;
            }
            if !self.has_closing_safety_margin(entry.crossing_ticks) {
                continue;
            }
            let next_load = current_load.saturating_add(entry.load_cost);
            if next_load > self.config.max_load_units {
                break;
            }

            self.wait_queue.remove(&entry.agent_id);
            let expires_tick = current_tick.saturating_add(u64::from(entry.crossing_ticks));
            self.active_permits.insert(
                entry.agent_id,
                ActivePermit {
                    agent_id: entry.agent_id,
                    priority: entry.priority,
                    arrival_tick: entry.arrival_tick,
                    load_cost: entry.load_cost,
                    crossing_ticks: entry.crossing_ticks,
                    granted_tick: current_tick,
                    expires_tick,
                },
            );
            current_load = next_load;
            granted.push(entry.agent_id);
        }

        granted
    }

    fn rebalance_same_tick(&mut self, current_tick: u64) {
        let mut same_tick_agents = Vec::new();
        for (&agent_id, &permit) in &self.active_permits {
            if permit.granted_tick == current_tick {
                same_tick_agents.push(agent_id);
            }
        }
        for agent_id in same_tick_agents {
            if let Some(permit) = self.active_permits.remove(&agent_id) {
                self.wait_queue.insert(
                    agent_id,
                    QueuedPassage {
                        agent_id: permit.agent_id,
                        priority: permit.priority,
                        arrival_tick: permit.arrival_tick,
                        load_cost: permit.load_cost,
                        crossing_ticks: permit.crossing_ticks,
                    },
                );
            }
        }
        let _ = self.dispatch_permits(current_tick);
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.config.update_hash(hasher);
        hasher.update(&[self.state.tag()]);
        hasher.update(&self.transition_remaining_ticks.to_le_bytes());

        hasher.update(&(self.active_permits.len() as u64).to_le_bytes());
        for permit in self.active_permits.values() {
            permit.update_hash(hasher);
        }

        hasher.update(&(self.wait_queue.len() as u64).to_le_bytes());
        for entry in self.wait_queue.values() {
            entry.update_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NavDynamicBridgeGateArbiterPieSnapshot {
    current_tick: u64,
    gates: BTreeMap<BridgeGateId, GateRuntimeState>,
}

#[derive(Debug, Clone)]
pub struct NavDynamicBridgeGateArbiter {
    current_tick: u64,
    gates: BTreeMap<BridgeGateId, GateRuntimeState>,
    pie_snapshot: Option<Box<NavDynamicBridgeGateArbiterPieSnapshot>>,
}

impl PartialEq for NavDynamicBridgeGateArbiter {
    fn eq(&self, other: &Self) -> bool {
        self.current_tick == other.current_tick && self.gates == other.gates
    }
}

impl Eq for NavDynamicBridgeGateArbiter {}

impl Default for NavDynamicBridgeGateArbiter {
    fn default() -> Self {
        Self::new()
    }
}

impl NavDynamicBridgeGateArbiter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_tick: 0,
            gates: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn gate_count(&self) -> usize {
        self.gates.len()
    }

    pub fn register_gate(
        &mut self,
        id: BridgeGateId,
        config: BridgeGateConfig,
    ) -> Result<(), BridgeGateError> {
        if config.close_transition_ticks == 0 || config.open_transition_ticks == 0 {
            return Err(BridgeGateError::InvalidTransitionTicks);
        }
        if self.gates.contains_key(&id) {
            return Err(BridgeGateError::DuplicateGate(id));
        }
        self.gates.insert(id, GateRuntimeState::new(config));
        Ok(())
    }

    pub fn remove_gate(&mut self, id: BridgeGateId) -> bool {
        self.gates.remove(&id).is_some()
    }

    pub fn begin_closing(&mut self, id: BridgeGateId) -> Result<Vec<NavAgentId>, BridgeGateError> {
        let gate = self
            .gates
            .get_mut(&id)
            .ok_or(BridgeGateError::GateNotFound(id))?;

        match gate.state {
            BridgeGateState::Open | BridgeGateState::Opening => {
                gate.state = BridgeGateState::Closing;
                gate.transition_remaining_ticks = gate.config.close_transition_ticks;
                Ok(gate.evict_unsafe_queued())
            }
            BridgeGateState::Closing | BridgeGateState::Closed => Ok(Vec::new()),
        }
    }

    pub fn begin_opening(&mut self, id: BridgeGateId) -> Result<(), BridgeGateError> {
        let gate = self
            .gates
            .get_mut(&id)
            .ok_or(BridgeGateError::GateNotFound(id))?;

        match gate.state {
            BridgeGateState::Closed | BridgeGateState::Closing => {
                gate.state = BridgeGateState::Opening;
                gate.transition_remaining_ticks = gate.config.open_transition_ticks;
            }
            BridgeGateState::Open | BridgeGateState::Opening => {}
        }
        Ok(())
    }

    pub fn emergency_reopen(
        &mut self,
        id: BridgeGateId,
    ) -> Result<Vec<NavAgentId>, BridgeGateError> {
        let current_tick = self.current_tick;
        let gate = self
            .gates
            .get_mut(&id)
            .ok_or(BridgeGateError::GateNotFound(id))?;

        gate.state = BridgeGateState::Open;
        gate.transition_remaining_ticks = 0;
        Ok(gate.dispatch_permits(current_tick))
    }

    pub fn request_passage(
        &mut self,
        gate_id: BridgeGateId,
        req: BridgePassageRequest,
    ) -> Result<BridgeArbiterDecision, BridgeGateError> {
        if req.load_cost == 0 {
            return Err(BridgeGateError::InvalidRequestLoadCost);
        }
        if req.crossing_ticks == 0 {
            return Err(BridgeGateError::InvalidCrossingTicks);
        }

        let current_tick = self.current_tick;
        let gate = self
            .gates
            .get_mut(&gate_id)
            .ok_or(BridgeGateError::GateNotFound(gate_id))?;

        if gate.config.max_concurrent_agents == 0 || gate.config.max_load_units == 0 {
            return Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::ZeroCapacity,
            });
        }
        if req.load_cost > gate.config.max_load_units {
            return Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::ExceedsMaxLoad,
            });
        }

        if let Some(existing) = gate.active_permits.get(&req.agent_id).copied() {
            if existing.granted_tick < current_tick {
                return Ok(BridgeArbiterDecision::PermitGranted {
                    expires_tick: existing.expires_tick,
                    remaining_load_units: gate.remaining_load_units(),
                });
            }
            gate.active_permits.remove(&req.agent_id);
        }

        match gate.state {
            BridgeGateState::Closed => {
                gate.wait_queue.remove(&req.agent_id);
                return Ok(BridgeArbiterDecision::RerouteRequired {
                    reason: RerouteReason::GateClosed,
                });
            }
            BridgeGateState::Closing => {
                if !gate.has_closing_safety_margin(req.crossing_ticks) {
                    gate.wait_queue.remove(&req.agent_id);
                    return Ok(BridgeArbiterDecision::RerouteRequired {
                        reason: RerouteReason::InsufficientClosingMargin,
                    });
                }
            }
            BridgeGateState::Open | BridgeGateState::Opening => {}
        }

        let already_queued = gate.wait_queue.contains_key(&req.agent_id);
        if !already_queued
            && gate.state == BridgeGateState::Opening
            && gate.wait_queue.len() >= gate.config.max_queue_len as usize
        {
            return Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::QueueFull,
            });
        }

        let entry = QueuedPassage {
            agent_id: req.agent_id,
            priority: req.priority,
            arrival_tick: req.arrival_tick,
            load_cost: req.load_cost,
            crossing_ticks: req.crossing_ticks,
        };

        if gate.state == BridgeGateState::Opening {
            gate.wait_queue.insert(req.agent_id, entry);
            let position = gate.queue_position_of(req.agent_id).unwrap_or(0);
            return Ok(BridgeArbiterDecision::Queued {
                position,
                estimated_wait_ticks: gate.estimated_wait_ticks(current_tick),
            });
        }

        gate.wait_queue.insert(req.agent_id, entry);
        gate.rebalance_same_tick(current_tick);

        if let Some(permit) = gate.active_permits.get(&req.agent_id).copied() {
            return Ok(BridgeArbiterDecision::PermitGranted {
                expires_tick: permit.expires_tick,
                remaining_load_units: gate.remaining_load_units(),
            });
        }

        if !already_queued && gate.wait_queue.len() > gate.config.max_queue_len as usize {
            gate.wait_queue.remove(&req.agent_id);
            return Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::QueueFull,
            });
        }

        let position = gate.queue_position_of(req.agent_id).unwrap_or(0);
        Ok(BridgeArbiterDecision::Queued {
            position,
            estimated_wait_ticks: gate.estimated_wait_ticks(current_tick),
        })
    }

    pub fn complete_passage(&mut self, gate_id: BridgeGateId, agent_id: NavAgentId) -> bool {
        let current_tick = self.current_tick;
        let Some(gate) = self.gates.get_mut(&gate_id) else {
            return false;
        };
        if gate.active_permits.remove(&agent_id).is_none() {
            return false;
        }
        let _ = gate.dispatch_permits(current_tick);
        true
    }

    pub fn cancel_request(&mut self, gate_id: BridgeGateId, agent_id: NavAgentId) -> bool {
        let current_tick = self.current_tick;
        let Some(gate) = self.gates.get_mut(&gate_id) else {
            return false;
        };
        let removed_wait = gate.wait_queue.remove(&agent_id).is_some();
        let removed_active = gate.active_permits.remove(&agent_id).is_some();
        if !removed_wait && !removed_active {
            return false;
        }
        let _ = gate.dispatch_permits(current_tick);
        true
    }

    pub fn advance_tick(&mut self, delta_ticks: u32) -> BridgeTickReport {
        if delta_ticks == 0 {
            return BridgeTickReport::default();
        }
        self.current_tick = self.current_tick.saturating_add(u64::from(delta_ticks));
        let current_tick = self.current_tick;
        let mut report = BridgeTickReport::default();

        for (&gate_id, gate) in &mut self.gates {
            gate.expire_permits(current_tick);

            match gate.state {
                BridgeGateState::Closing => {
                    gate.transition_remaining_ticks =
                        gate.transition_remaining_ticks.saturating_sub(delta_ticks);
                    if gate.transition_remaining_ticks == 0 {
                        gate.state = BridgeGateState::Closed;
                        for agent_id in gate.evict_all_queued() {
                            report
                                .rerouted
                                .push((gate_id, agent_id, RerouteReason::GateClosed));
                        }
                    } else {
                        for agent_id in gate.evict_unsafe_queued() {
                            report.rerouted.push((
                                gate_id,
                                agent_id,
                                RerouteReason::InsufficientClosingMargin,
                            ));
                        }
                    }
                }
                BridgeGateState::Opening => {
                    gate.transition_remaining_ticks =
                        gate.transition_remaining_ticks.saturating_sub(delta_ticks);
                    if gate.transition_remaining_ticks == 0 {
                        gate.state = BridgeGateState::Open;
                    }
                }
                BridgeGateState::Open | BridgeGateState::Closed => {}
            }

            if matches!(gate.state, BridgeGateState::Open | BridgeGateState::Closing) {
                for agent_id in gate.dispatch_permits(current_tick) {
                    report.promoted.push((gate_id, agent_id));
                }
            }
        }

        report
    }

    #[must_use]
    pub fn gate_state(&self, gate_id: BridgeGateId) -> Option<BridgeGateState> {
        self.gates.get(&gate_id).map(|gate| gate.state)
    }

    #[must_use]
    pub fn transition_remaining_ticks(&self, gate_id: BridgeGateId) -> Option<u32> {
        self.gates
            .get(&gate_id)
            .map(|gate| gate.transition_remaining_ticks)
    }

    #[must_use]
    pub fn active_count(&self, gate_id: BridgeGateId) -> usize {
        self.gates
            .get(&gate_id)
            .map_or(0, |gate| gate.active_permits.len())
    }

    #[must_use]
    pub fn active_load_units(&self, gate_id: BridgeGateId) -> u32 {
        self.gates
            .get(&gate_id)
            .map_or(0, GateRuntimeState::active_load_units)
    }

    #[must_use]
    pub fn remaining_load_units(&self, gate_id: BridgeGateId) -> u32 {
        self.gates
            .get(&gate_id)
            .map_or(0, GateRuntimeState::remaining_load_units)
    }

    #[must_use]
    pub fn queue_len(&self, gate_id: BridgeGateId) -> usize {
        self.gates
            .get(&gate_id)
            .map_or(0, |gate| gate.wait_queue.len())
    }

    #[must_use]
    pub fn active_agents(&self, gate_id: BridgeGateId) -> Vec<NavAgentId> {
        self.gates.get(&gate_id).map_or_else(Vec::new, |gate| {
            gate.active_permits.keys().copied().collect()
        })
    }

    #[must_use]
    pub fn queued_agents(&self, gate_id: BridgeGateId) -> Vec<NavAgentId> {
        self.gates.get(&gate_id).map_or_else(Vec::new, |gate| {
            gate.sorted_wait_queue()
                .into_iter()
                .map(|entry| entry.agent_id)
                .collect()
        })
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_tick.to_le_bytes());
        hasher.update(&(self.gates.len() as u64).to_le_bytes());

        for (id, gate) in &self.gates {
            hasher.update(&id.0.to_le_bytes());
            gate.update_hash(&mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.gates.clear();
        self.current_tick = 0;
    }
}

impl PieParticipant for NavDynamicBridgeGateArbiter {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_dynamic_bridge_gate_arbiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavDynamicBridgeGateArbiterPieSnapshot {
            current_tick: self.current_tick,
            gates: self.gates.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.gates = snapshot.gates;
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

    fn standard_gate_config() -> BridgeGateConfig {
        BridgeGateConfig {
            initial_state: BridgeGateState::Open,
            max_concurrent_agents: 2,
            max_load_units: 100,
            close_transition_ticks: 10,
            open_transition_ticks: 6,
            closing_safety_margin_ticks: 3,
            max_queue_len: 8,
        }
    }

    fn make_req(
        agent_id: u64,
        priority: u32,
        arrival_tick: u64,
        load_cost: u32,
        crossing_ticks: u32,
    ) -> BridgePassageRequest {
        BridgePassageRequest {
            agent_id: NavAgentId(agent_id),
            priority,
            arrival_tick,
            load_cost,
            crossing_ticks,
        }
    }

    #[test]
    fn capacity_and_load_queuing_respects_priority_arrival_and_load_order() {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let gate = BridgeGateId(1);
        assert_eq!(arbiter.register_gate(gate, standard_gate_config()), Ok(()));

        let d1 = arbiter.request_passage(gate, make_req(10, 5, 0, 60, 4));
        let d2 = arbiter.request_passage(gate, make_req(20, 5, 0, 30, 4));
        let d3 = arbiter.request_passage(gate, make_req(30, 5, 1, 20, 4));
        let d4 = arbiter.request_passage(gate, make_req(40, 10, 2, 50, 4));

        assert!(matches!(
            d1,
            Ok(BridgeArbiterDecision::PermitGranted { .. })
        ));
        assert!(matches!(
            d2,
            Ok(BridgeArbiterDecision::PermitGranted { .. })
        ));
        assert!(matches!(d3, Ok(BridgeArbiterDecision::Queued { .. })));
        assert!(matches!(
            d4,
            Ok(BridgeArbiterDecision::PermitGranted { .. })
        ));

        // Same-tick rebalance should grant highest-priority agent 40 (load 50)
        // and next-best fitting agent 20 (prio 5, arrival 0, load 30), totaling 80 <= 100.
        assert_eq!(
            arbiter.active_agents(gate),
            vec![NavAgentId(20), NavAgentId(40)]
        );
        assert_eq!(arbiter.active_load_units(gate), 80);
        assert_eq!(arbiter.remaining_load_units(gate), 20);
        assert_eq!(
            arbiter.queued_agents(gate),
            vec![NavAgentId(10), NavAgentId(30)]
        );

        assert!(arbiter.complete_passage(gate, NavAgentId(40)));
        assert_eq!(
            arbiter.active_agents(gate),
            vec![NavAgentId(10), NavAgentId(20)]
        );
        assert_eq!(arbiter.active_load_units(gate), 90);
        assert_eq!(arbiter.queued_agents(gate), vec![NavAgentId(30)]);
    }

    #[test]
    fn closing_safety_margin_rejects_late_requests_and_evicts_unsafe_queued() {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let gate = BridgeGateId(2);
        assert_eq!(arbiter.register_gate(gate, standard_gate_config()), Ok(()));

        // Occupy full load so agent 2 waits in queue.
        let _ = arbiter.request_passage(gate, make_req(1, 10, 0, 100, 3));
        let _ = arbiter.advance_tick(1);
        let q = arbiter.request_passage(gate, make_req(2, 5, 1, 40, 8));
        assert!(matches!(q, Ok(BridgeArbiterDecision::Queued { .. })));

        // Begin closing: 10 ticks remaining, margin 3. Agent 2 needs 8 + 3 = 11 > 10 -> evicted.
        let evicted = arbiter.begin_closing(gate);
        assert_eq!(evicted, Ok(vec![NavAgentId(2)]));
        assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Closing));
        assert_eq!(arbiter.transition_remaining_ticks(gate), Some(10));

        // Request needing 8 + 3 = 11 ticks is rejected early.
        let denied = arbiter.request_passage(gate, make_req(3, 50, 1, 20, 8));
        assert_eq!(
            denied,
            Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::InsufficientClosingMargin,
            })
        );

        // Request needing 7 + 3 = 10 ticks fits margin and queues behind agent 1.
        let allowed = arbiter.request_passage(gate, make_req(4, 50, 1, 20, 7));
        assert!(matches!(allowed, Ok(BridgeArbiterDecision::Queued { .. })));

        // Advance 1 tick: remaining = 9, agent 4 now needs 10 > 9 -> evicted with InsufficientClosingMargin.
        let report = arbiter.advance_tick(1);
        assert_eq!(
            report.rerouted,
            vec![(
                gate,
                NavAgentId(4),
                RerouteReason::InsufficientClosingMargin
            )]
        );
    }

    #[test]
    fn emergency_reopen_immediately_opens_gate_and_releases_queued_agents() {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let gate = BridgeGateId(3);
        let mut cfg = standard_gate_config();
        cfg.initial_state = BridgeGateState::Opening;
        assert_eq!(arbiter.register_gate(gate, cfg), Ok(()));
        assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Opening));
        assert_eq!(arbiter.transition_remaining_ticks(gate), Some(6));

        let q1 = arbiter.request_passage(gate, make_req(101, 20, 0, 40, 5));
        let q2 = arbiter.request_passage(gate, make_req(102, 10, 0, 50, 5));
        let q3 = arbiter.request_passage(gate, make_req(103, 5, 0, 30, 5));
        assert_eq!(
            q1,
            Ok(BridgeArbiterDecision::Queued {
                position: 0,
                estimated_wait_ticks: 6,
            })
        );
        assert!(matches!(q2, Ok(BridgeArbiterDecision::Queued { .. })));
        assert!(matches!(q3, Ok(BridgeArbiterDecision::Queued { .. })));
        assert_eq!(arbiter.active_count(gate), 0);

        let promoted = arbiter.emergency_reopen(gate);
        assert_eq!(promoted, Ok(vec![NavAgentId(101), NavAgentId(102)]));
        assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Open));
        assert_eq!(arbiter.transition_remaining_ticks(gate), Some(0));
        assert_eq!(arbiter.active_load_units(gate), 90);
        assert_eq!(arbiter.queued_agents(gate), vec![NavAgentId(103)]);
    }

    #[test]
    fn deterministic_replay_produces_identical_blake3_state_hashes() {
        let run = || -> Vec<[u8; 32]> {
            let mut arbiter = NavDynamicBridgeGateArbiter::new();
            let g1 = BridgeGateId(1);
            let g2 = BridgeGateId(2);
            assert_eq!(arbiter.register_gate(g1, standard_gate_config()), Ok(()));
            let mut cfg2 = standard_gate_config();
            cfg2.initial_state = BridgeGateState::Closed;
            assert_eq!(arbiter.register_gate(g2, cfg2), Ok(()));

            let mut hashes = Vec::new();
            let _ = arbiter.request_passage(g1, make_req(1, 10, 0, 50, 4));
            let _ = arbiter.request_passage(g1, make_req(2, 20, 0, 60, 4));
            let _ = arbiter.begin_opening(g2);
            let _ = arbiter.request_passage(g2, make_req(3, 15, 0, 40, 3));
            hashes.push(arbiter.state_hash());

            for tick in 1_u64..=8 {
                let _ = arbiter.advance_tick(1);
                if tick == 3 {
                    let _ = arbiter.begin_closing(g1);
                }
                if tick == 5 {
                    let _ = arbiter.emergency_reopen(g1);
                }
                let _ = arbiter.request_passage(g1, make_req(10 + tick, 12, tick, 30, 3));
                hashes.push(arbiter.state_hash());
            }
            hashes
        };

        let run_a = run();
        let run_b = run();
        assert_eq!(run_a, run_b);
        assert_ne!(run_a[0], run_a[run_a.len() - 1]);
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore_zero_residue() {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let gate = BridgeGateId(7);
        assert_eq!(arbiter.register_gate(gate, standard_gate_config()), Ok(()));
        let _ = arbiter.request_passage(gate, make_req(1, 10, 0, 40, 5));
        let _ = arbiter.advance_tick(2);

        let before_hash = arbiter.state_hash();
        assert_eq!(
            arbiter.participant_name(),
            "unbound_engine_nav::nav_dynamic_bridge_gate_arbiter"
        );
        arbiter.capture_pie_snapshot();

        let _ = arbiter.begin_closing(gate);
        let _ = arbiter.advance_tick(10);
        assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Closed));
        assert_ne!(arbiter.state_hash(), before_hash);

        arbiter.reset_pie_state();
        assert_eq!(arbiter.current_tick(), 0);
        assert_eq!(arbiter.gate_count(), 0);
        assert_eq!(
            arbiter.state_hash(),
            NavDynamicBridgeGateArbiter::new().state_hash()
        );

        arbiter.restore_pie_snapshot();
        assert_eq!(arbiter.state_hash(), before_hash);
        assert_eq!(arbiter.current_tick(), 2);
        assert_eq!(arbiter.gate_count(), 1);
        assert_eq!(arbiter.gate_state(gate), Some(BridgeGateState::Open));
    }

    #[test]
    fn validation_errors_and_saturating_extreme_ticks_never_panic() {
        let mut arbiter = NavDynamicBridgeGateArbiter::new();
        let mut bad_cfg = standard_gate_config();
        bad_cfg.close_transition_ticks = 0;
        assert_eq!(
            arbiter.register_gate(BridgeGateId(1), bad_cfg),
            Err(BridgeGateError::InvalidTransitionTicks)
        );

        assert_eq!(
            arbiter.register_gate(BridgeGateId(1), standard_gate_config()),
            Ok(())
        );
        assert_eq!(
            arbiter.register_gate(BridgeGateId(1), standard_gate_config()),
            Err(BridgeGateError::DuplicateGate(BridgeGateId(1)))
        );
        assert_eq!(
            arbiter.request_passage(BridgeGateId(1), make_req(1, 1, 0, 0, 3)),
            Err(BridgeGateError::InvalidRequestLoadCost)
        );
        assert_eq!(
            arbiter.request_passage(BridgeGateId(1), make_req(1, 1, 0, 10, 0)),
            Err(BridgeGateError::InvalidCrossingTicks)
        );
        assert_eq!(
            arbiter.request_passage(BridgeGateId(1), make_req(1, 1, 0, 200, 3)),
            Ok(BridgeArbiterDecision::RerouteRequired {
                reason: RerouteReason::ExceedsMaxLoad,
            })
        );

        let _ = arbiter.advance_tick(u32::MAX);
        let _ = arbiter.advance_tick(u32::MAX);
        assert_eq!(arbiter.current_tick(), u64::from(u32::MAX) * 2);
    }
}
