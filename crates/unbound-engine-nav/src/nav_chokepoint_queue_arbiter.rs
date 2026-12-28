use std::cmp::{Ordering, Reverse};
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_chokepoint_queue_arbiter.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChokepointId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TraversalDirection {
    Forward,
    Backward,
}

impl TraversalDirection {
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Forward => Self::Backward,
            Self::Backward => Self::Forward,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Forward => 1,
            Self::Backward => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChokepointConfig {
    pub max_concurrent_agents: u32,
    pub lease_ttl_ticks: u32,
    pub max_direction_batch_ticks: u32,
    pub starvation_boost_per_tick: u32,
}

impl ChokepointConfig {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.max_concurrent_agents.to_le_bytes());
        hasher.update(&self.lease_ttl_ticks.to_le_bytes());
        hasher.update(&self.max_direction_batch_ticks.to_le_bytes());
        hasher.update(&self.starvation_boost_per_tick.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitRequest {
    pub agent_id: NavAgentId,
    pub direction: TraversalDirection,
    pub base_priority: u32,
    pub dist_to_entry_mm: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChokepointDecision {
    Granted {
        lease_expires_tick: u64,
    },
    Queued {
        position: u32,
        yield_for_opposite: bool,
    },
    DeniedCapacityZero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChokepointError {
    DuplicateChokepoint(ChokepointId),
    ChokepointNotFound(ChokepointId),
    InvalidLeaseTtlTicks,
}

impl fmt::Display for ChokepointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateChokepoint(id) => {
                write!(f, "chokepoint {} is already registered", id.0)
            }
            Self::ChokepointNotFound(id) => {
                write!(f, "chokepoint {} is not registered", id.0)
            }
            Self::InvalidLeaseTtlTicks => {
                write!(f, "lease_ttl_ticks must be at least 1")
            }
        }
    }
}

impl std::error::Error for ChokepointError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveLease {
    agent_id: NavAgentId,
    direction: TraversalDirection,
    granted_tick: u64,
    lease_expires_tick: u64,
    base_priority: u32,
    dist_to_entry_mm: u64,
    enqueued_tick: u64,
}

impl ActiveLease {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.granted_tick.to_le_bytes());
        hasher.update(&self.lease_expires_tick.to_le_bytes());
        hasher.update(&self.base_priority.to_le_bytes());
        hasher.update(&self.dist_to_entry_mm.to_le_bytes());
        hasher.update(&self.enqueued_tick.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedEntry {
    agent_id: NavAgentId,
    direction: TraversalDirection,
    base_priority: u32,
    dist_to_entry_mm: u64,
    enqueued_tick: u64,
}

impl QueuedEntry {
    fn effective_priority(&self, current_tick: u64, starvation_boost_per_tick: u32) -> u128 {
        let waited_ticks = u128::from(current_tick.saturating_sub(self.enqueued_tick));
        let boost = waited_ticks.saturating_mul(u128::from(starvation_boost_per_tick));
        u128::from(self.base_priority).saturating_add(boost)
    }

    fn sort_key(
        &self,
        current_tick: u64,
        starvation_boost_per_tick: u32,
    ) -> (Reverse<u128>, u64, NavAgentId) {
        (
            Reverse(self.effective_priority(current_tick, starvation_boost_per_tick)),
            self.dist_to_entry_mm,
            self.agent_id,
        )
    }

    fn cmp_order(
        &self,
        other: &Self,
        current_tick: u64,
        starvation_boost_per_tick: u32,
    ) -> Ordering {
        self.sort_key(current_tick, starvation_boost_per_tick)
            .cmp(&other.sort_key(current_tick, starvation_boost_per_tick))
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.base_priority.to_le_bytes());
        hasher.update(&self.dist_to_entry_mm.to_le_bytes());
        hasher.update(&self.enqueued_tick.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChokepointState {
    config: ChokepointConfig,
    active_direction: Option<TraversalDirection>,
    direction_batch_started_tick: u64,
    batch_switched_on_current_tick: bool,
    active_leases: BTreeMap<NavAgentId, ActiveLease>,
    wait_queue: BTreeMap<NavAgentId, QueuedEntry>,
}

impl ChokepointState {
    fn new(config: ChokepointConfig) -> Self {
        Self {
            config,
            active_direction: None,
            direction_batch_started_tick: 0,
            batch_switched_on_current_tick: false,
            active_leases: BTreeMap::new(),
            wait_queue: BTreeMap::new(),
        }
    }

    fn has_waiting_in_direction(&self, direction: TraversalDirection) -> bool {
        self.wait_queue
            .values()
            .any(|entry| entry.direction == direction)
    }

    fn batch_elapsed(&self, current_tick: u64) -> u64 {
        current_tick.saturating_sub(self.direction_batch_started_tick)
    }

    fn is_batch_budget_exhausted(&self, current_tick: u64) -> bool {
        self.batch_elapsed(current_tick) >= u64::from(self.config.max_direction_batch_ticks)
    }

    fn is_yielding_for_opposite(&self, current_tick: u64) -> bool {
        let Some(active_dir) = self.active_direction else {
            return false;
        };
        if self.active_leases.is_empty() {
            return false;
        }
        self.has_waiting_in_direction(active_dir.opposite())
            && self.is_batch_budget_exhausted(current_tick)
    }

    fn sorted_wait_queue(&self, current_tick: u64) -> Vec<QueuedEntry> {
        let boost = self.config.starvation_boost_per_tick;
        let mut entries: Vec<QueuedEntry> = self.wait_queue.values().copied().collect();
        entries.sort_by(|a, b| a.cmp_order(b, current_tick, boost));
        entries
    }

    fn sorted_candidates_for_direction(
        &self,
        direction: TraversalDirection,
        current_tick: u64,
    ) -> Vec<QueuedEntry> {
        let boost = self.config.starvation_boost_per_tick;
        let mut entries: Vec<QueuedEntry> = self
            .wait_queue
            .values()
            .copied()
            .filter(|entry| entry.direction == direction)
            .collect();
        entries.sort_by(|a, b| a.cmp_order(b, current_tick, boost));
        entries
    }

    fn queue_position_of(&self, agent_id: NavAgentId, current_tick: u64) -> Option<u32> {
        let sorted = self.sorted_wait_queue(current_tick);
        sorted
            .iter()
            .position(|entry| entry.agent_id == agent_id)
            .map(|idx| u32::try_from(idx).unwrap_or(u32::MAX))
    }

    fn expire_leases(&mut self, current_tick: u64) {
        self.active_leases
            .retain(|_, lease| lease.lease_expires_tick > current_tick);
    }

    fn rebalance_for_current_tick(&mut self, current_tick: u64) {
        let mut same_tick_leases = Vec::new();
        for (&agent_id, &lease) in &self.active_leases {
            if lease.granted_tick == current_tick {
                same_tick_leases.push(agent_id);
            }
        }
        for agent_id in same_tick_leases {
            if let Some(lease) = self.active_leases.remove(&agent_id) {
                self.wait_queue.insert(
                    agent_id,
                    QueuedEntry {
                        agent_id: lease.agent_id,
                        direction: lease.direction,
                        base_priority: lease.base_priority,
                        dist_to_entry_mm: lease.dist_to_entry_mm,
                        enqueued_tick: lease.enqueued_tick,
                    },
                );
            }
        }

        if self.active_leases.is_empty()
            && self.direction_batch_started_tick == current_tick
            && !self.batch_switched_on_current_tick
        {
            self.active_direction = None;
        }

        let _ = self.dispatch_grants(current_tick);
    }

    fn select_next_direction_when_empty(&self, current_tick: u64) -> Option<TraversalDirection> {
        if self.wait_queue.is_empty() {
            return None;
        }

        if let Some(prev_dir) = self.active_direction {
            let opposite = prev_dir.opposite();
            let has_opposite = self.has_waiting_in_direction(opposite);
            let has_prev = self.has_waiting_in_direction(prev_dir);

            if has_opposite && (!has_prev || self.is_batch_budget_exhausted(current_tick)) {
                return Some(opposite);
            }
            if has_prev {
                return Some(prev_dir);
            }
            if has_opposite {
                return Some(opposite);
            }
        }

        let sorted = self.sorted_wait_queue(current_tick);
        sorted.first().map(|entry| entry.direction)
    }

    fn dispatch_grants(&mut self, current_tick: u64) -> Vec<NavAgentId> {
        let capacity = self.config.max_concurrent_agents as usize;
        if capacity == 0 {
            return Vec::new();
        }

        if self.active_leases.is_empty() {
            let Some(next_dir) = self.select_next_direction_when_empty(current_tick) else {
                self.active_direction = None;
                self.batch_switched_on_current_tick = false;
                return Vec::new();
            };

            let switched_from_prior = matches!(
                self.active_direction,
                Some(prev_dir) if prev_dir != next_dir
            );
            if self.active_direction != Some(next_dir) {
                self.active_direction = Some(next_dir);
                self.direction_batch_started_tick = current_tick;
                self.batch_switched_on_current_tick = switched_from_prior;
            }
        }

        let Some(active_dir) = self.active_direction else {
            return Vec::new();
        };

        if !self.active_leases.is_empty()
            && self.has_waiting_in_direction(active_dir.opposite())
            && self.is_batch_budget_exhausted(current_tick)
        {
            return Vec::new();
        }

        let available_slots = capacity.saturating_sub(self.active_leases.len());
        if available_slots == 0 {
            return Vec::new();
        }

        let candidates = self.sorted_candidates_for_direction(active_dir, current_tick);
        let mut granted = Vec::new();
        let lease_expires_tick =
            current_tick.saturating_add(u64::from(self.config.lease_ttl_ticks));

        for entry in candidates.into_iter().take(available_slots) {
            self.wait_queue.remove(&entry.agent_id);
            self.active_leases.insert(
                entry.agent_id,
                ActiveLease {
                    agent_id: entry.agent_id,
                    direction: entry.direction,
                    granted_tick: current_tick,
                    lease_expires_tick,
                    base_priority: entry.base_priority,
                    dist_to_entry_mm: entry.dist_to_entry_mm,
                    enqueued_tick: entry.enqueued_tick,
                },
            );
            granted.push(entry.agent_id);
        }

        granted
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.config.update_hash(hasher);
        let dir_tag = self.active_direction.map_or(0_u8, TraversalDirection::tag);
        hasher.update(&[dir_tag]);
        hasher.update(&self.direction_batch_started_tick.to_le_bytes());
        hasher.update(&[u8::from(self.batch_switched_on_current_tick)]);

        hasher.update(&(self.active_leases.len() as u64).to_le_bytes());
        for lease in self.active_leases.values() {
            lease.update_hash(hasher);
        }

        hasher.update(&(self.wait_queue.len() as u64).to_le_bytes());
        for entry in self.wait_queue.values() {
            entry.update_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NavChokepointQueueArbiterPieSnapshot {
    current_tick: u64,
    chokepoints: BTreeMap<ChokepointId, ChokepointState>,
}

#[derive(Debug, Clone)]
pub struct NavChokepointQueueArbiter {
    current_tick: u64,
    chokepoints: BTreeMap<ChokepointId, ChokepointState>,
    pie_snapshot: Option<Box<NavChokepointQueueArbiterPieSnapshot>>,
}

impl PartialEq for NavChokepointQueueArbiter {
    fn eq(&self, other: &Self) -> bool {
        self.current_tick == other.current_tick && self.chokepoints == other.chokepoints
    }
}

impl Eq for NavChokepointQueueArbiter {}

impl Default for NavChokepointQueueArbiter {
    fn default() -> Self {
        Self::new()
    }
}

impl NavChokepointQueueArbiter {
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_tick: 0,
            chokepoints: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn chokepoint_count(&self) -> usize {
        self.chokepoints.len()
    }

    pub fn register_chokepoint(
        &mut self,
        id: ChokepointId,
        config: ChokepointConfig,
    ) -> Result<(), ChokepointError> {
        if config.lease_ttl_ticks == 0 {
            return Err(ChokepointError::InvalidLeaseTtlTicks);
        }
        if self.chokepoints.contains_key(&id) {
            return Err(ChokepointError::DuplicateChokepoint(id));
        }
        self.chokepoints.insert(id, ChokepointState::new(config));
        Ok(())
    }

    pub fn remove_chokepoint(&mut self, id: ChokepointId) -> bool {
        self.chokepoints.remove(&id).is_some()
    }

    pub fn request_transit(
        &mut self,
        chokepoint_id: ChokepointId,
        req: TransitRequest,
    ) -> Result<ChokepointDecision, ChokepointError> {
        let current_tick = self.current_tick;
        let state = self
            .chokepoints
            .get_mut(&chokepoint_id)
            .ok_or(ChokepointError::ChokepointNotFound(chokepoint_id))?;

        if state.config.max_concurrent_agents == 0 {
            return Ok(ChokepointDecision::DeniedCapacityZero);
        }

        if let Some(existing_lease) = state.active_leases.get(&req.agent_id).copied() {
            if existing_lease.granted_tick < current_tick {
                return Ok(ChokepointDecision::Granted {
                    lease_expires_tick: existing_lease.lease_expires_tick,
                });
            }
            state.active_leases.remove(&req.agent_id);
            state.wait_queue.insert(
                req.agent_id,
                QueuedEntry {
                    agent_id: req.agent_id,
                    direction: req.direction,
                    base_priority: req.base_priority,
                    dist_to_entry_mm: req.dist_to_entry_mm,
                    enqueued_tick: existing_lease.enqueued_tick,
                },
            );
        } else {
            let enqueued_tick = state
                .wait_queue
                .get(&req.agent_id)
                .map_or(current_tick, |entry| entry.enqueued_tick);
            state.wait_queue.insert(
                req.agent_id,
                QueuedEntry {
                    agent_id: req.agent_id,
                    direction: req.direction,
                    base_priority: req.base_priority,
                    dist_to_entry_mm: req.dist_to_entry_mm,
                    enqueued_tick,
                },
            );
        }

        state.rebalance_for_current_tick(current_tick);

        if let Some(lease) = state.active_leases.get(&req.agent_id) {
            return Ok(ChokepointDecision::Granted {
                lease_expires_tick: lease.lease_expires_tick,
            });
        }

        let position = state
            .queue_position_of(req.agent_id, current_tick)
            .unwrap_or(0);
        let yield_for_opposite = match state.active_direction {
            Some(active_dir) if active_dir != req.direction => true,
            Some(_) => state.is_yielding_for_opposite(current_tick),
            None => false,
        };

        Ok(ChokepointDecision::Queued {
            position,
            yield_for_opposite,
        })
    }

    pub fn complete_transit(&mut self, chokepoint_id: ChokepointId, agent_id: NavAgentId) -> bool {
        let current_tick = self.current_tick;
        let Some(state) = self.chokepoints.get_mut(&chokepoint_id) else {
            return false;
        };
        if state.active_leases.remove(&agent_id).is_none() {
            return false;
        }
        let _ = state.dispatch_grants(current_tick);
        true
    }

    pub fn cancel_request(&mut self, chokepoint_id: ChokepointId, agent_id: NavAgentId) -> bool {
        let current_tick = self.current_tick;
        let Some(state) = self.chokepoints.get_mut(&chokepoint_id) else {
            return false;
        };
        let removed_wait = state.wait_queue.remove(&agent_id).is_some();
        let removed_active = state.active_leases.remove(&agent_id).is_some();
        if !removed_wait && !removed_active {
            return false;
        }
        let _ = state.dispatch_grants(current_tick);
        true
    }

    pub fn advance_tick(&mut self, delta_ticks: u32) -> Vec<(ChokepointId, NavAgentId)> {
        if delta_ticks == 0 {
            return Vec::new();
        }
        self.current_tick = self.current_tick.saturating_add(u64::from(delta_ticks));
        let current_tick = self.current_tick;

        let mut promoted = Vec::new();
        for (&chokepoint_id, state) in &mut self.chokepoints {
            state.batch_switched_on_current_tick = false;
            state.expire_leases(current_tick);
            for agent_id in state.dispatch_grants(current_tick) {
                promoted.push((chokepoint_id, agent_id));
            }
        }
        promoted
    }

    #[must_use]
    pub fn active_direction(&self, chokepoint_id: ChokepointId) -> Option<TraversalDirection> {
        self.chokepoints
            .get(&chokepoint_id)
            .and_then(|state| state.active_direction)
    }

    #[must_use]
    pub fn active_count(&self, chokepoint_id: ChokepointId) -> usize {
        self.chokepoints
            .get(&chokepoint_id)
            .map_or(0, |state| state.active_leases.len())
    }

    #[must_use]
    pub fn queue_len(&self, chokepoint_id: ChokepointId) -> usize {
        self.chokepoints
            .get(&chokepoint_id)
            .map_or(0, |state| state.wait_queue.len())
    }

    #[must_use]
    pub fn active_lease_expires_tick(
        &self,
        chokepoint_id: ChokepointId,
        agent_id: NavAgentId,
    ) -> Option<u64> {
        self.chokepoints
            .get(&chokepoint_id)
            .and_then(|state| state.active_leases.get(&agent_id))
            .map(|lease| lease.lease_expires_tick)
    }

    #[must_use]
    pub fn queue_position(&self, chokepoint_id: ChokepointId, agent_id: NavAgentId) -> Option<u32> {
        self.chokepoints
            .get(&chokepoint_id)
            .and_then(|state| state.queue_position_of(agent_id, self.current_tick))
    }

    #[must_use]
    pub fn active_agents(&self, chokepoint_id: ChokepointId) -> Vec<NavAgentId> {
        self.chokepoints
            .get(&chokepoint_id)
            .map_or_else(Vec::new, |state| {
                state.active_leases.keys().copied().collect()
            })
    }

    #[must_use]
    pub fn queued_agents(&self, chokepoint_id: ChokepointId) -> Vec<NavAgentId> {
        self.chokepoints
            .get(&chokepoint_id)
            .map_or_else(Vec::new, |state| {
                state
                    .sorted_wait_queue(self.current_tick)
                    .into_iter()
                    .map(|entry| entry.agent_id)
                    .collect()
            })
    }

    #[must_use]
    pub fn is_yielding_for_opposite(&self, chokepoint_id: ChokepointId) -> bool {
        self.chokepoints
            .get(&chokepoint_id)
            .is_some_and(|state| state.is_yielding_for_opposite(self.current_tick))
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_tick.to_le_bytes());
        hasher.update(&(self.chokepoints.len() as u64).to_le_bytes());

        for (id, state) in &self.chokepoints {
            hasher.update(&id.0.to_le_bytes());
            state.update_hash(&mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.chokepoints.clear();
        self.current_tick = 0;
    }
}

impl PieParticipant for NavChokepointQueueArbiter {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_chokepoint_queue_arbiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavChokepointQueueArbiterPieSnapshot {
            current_tick: self.current_tick,
            chokepoints: self.chokepoints.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.chokepoints = snapshot.chokepoints;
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

    fn standard_config() -> ChokepointConfig {
        ChokepointConfig {
            max_concurrent_agents: 2,
            lease_ttl_ticks: 4,
            max_direction_batch_ticks: 5,
            starvation_boost_per_tick: 10,
        }
    }

    #[test]
    fn register_rejects_zero_lease_ttl_and_duplicates() {
        let mut arbiter = NavChokepointQueueArbiter::new();
        let bad_cfg = ChokepointConfig {
            max_concurrent_agents: 1,
            lease_ttl_ticks: 0,
            max_direction_batch_ticks: 3,
            starvation_boost_per_tick: 5,
        };
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(1), bad_cfg),
            Err(ChokepointError::InvalidLeaseTtlTicks)
        );
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(1), standard_config()),
            Ok(())
        );
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(1), standard_config()),
            Err(ChokepointError::DuplicateChokepoint(ChokepointId(1)))
        );
        assert!(arbiter.remove_chokepoint(ChokepointId(1)));
        assert!(!arbiter.remove_chokepoint(ChokepointId(1)));
    }

    #[test]
    fn zero_capacity_returns_denied_without_panic() {
        let mut arbiter = NavChokepointQueueArbiter::new();
        let zero_cfg = ChokepointConfig {
            max_concurrent_agents: 0,
            lease_ttl_ticks: 5,
            max_direction_batch_ticks: 2,
            starvation_boost_per_tick: 1,
        };
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(7), zero_cfg),
            Ok(())
        );
        let decision = arbiter.request_transit(
            ChokepointId(7),
            TransitRequest {
                agent_id: NavAgentId(10),
                direction: TraversalDirection::Forward,
                base_priority: 100,
                dist_to_entry_mm: 200,
            },
        );
        assert_eq!(decision, Ok(ChokepointDecision::DeniedCapacityZero));
        assert_eq!(arbiter.active_count(ChokepointId(7)), 0);
        assert_eq!(arbiter.queue_len(ChokepointId(7)), 0);
        assert_eq!(arbiter.active_direction(ChokepointId(7)), None);
    }

    #[test]
    fn saturating_arithmetic_handles_extreme_ticks_and_priorities() {
        let mut arbiter = NavChokepointQueueArbiter::new();
        let extreme_cfg = ChokepointConfig {
            max_concurrent_agents: 1,
            lease_ttl_ticks: u32::MAX,
            max_direction_batch_ticks: u32::MAX,
            starvation_boost_per_tick: u32::MAX,
        };
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(1), extreme_cfg),
            Ok(())
        );
        let d1 = arbiter.request_transit(
            ChokepointId(1),
            TransitRequest {
                agent_id: NavAgentId(1),
                direction: TraversalDirection::Forward,
                base_priority: u32::MAX,
                dist_to_entry_mm: u64::MAX,
            },
        );
        assert_eq!(
            d1,
            Ok(ChokepointDecision::Granted {
                lease_expires_tick: u64::from(u32::MAX),
            })
        );
        let d2 = arbiter.request_transit(
            ChokepointId(1),
            TransitRequest {
                agent_id: NavAgentId(2),
                direction: TraversalDirection::Forward,
                base_priority: u32::MAX,
                dist_to_entry_mm: 0,
            },
        );
        assert!(matches!(d2, Ok(ChokepointDecision::Granted { .. })));
        let _ = arbiter.advance_tick(u32::MAX);
        let _ = arbiter.advance_tick(u32::MAX);
        assert_eq!(arbiter.current_tick(), u64::from(u32::MAX) * 2);
    }

    #[test]
    fn same_tick_submission_order_invariance() {
        let requests = [
            TransitRequest {
                agent_id: NavAgentId(30),
                direction: TraversalDirection::Forward,
                base_priority: 50,
                dist_to_entry_mm: 1_000,
            },
            TransitRequest {
                agent_id: NavAgentId(10),
                direction: TraversalDirection::Forward,
                base_priority: 50,
                dist_to_entry_mm: 500,
            },
            TransitRequest {
                agent_id: NavAgentId(20),
                direction: TraversalDirection::Forward,
                base_priority: 50,
                dist_to_entry_mm: 500,
            },
            TransitRequest {
                agent_id: NavAgentId(40),
                direction: TraversalDirection::Backward,
                base_priority: 40,
                dist_to_entry_mm: 100,
            },
        ];

        let cfg = ChokepointConfig {
            max_concurrent_agents: 1,
            lease_ttl_ticks: 5,
            max_direction_batch_ticks: 4,
            starvation_boost_per_tick: 10,
        };

        let mut arbiter_a = NavChokepointQueueArbiter::new();
        assert_eq!(arbiter_a.register_chokepoint(ChokepointId(1), cfg), Ok(()));
        for &req in &requests {
            assert!(arbiter_a.request_transit(ChokepointId(1), req).is_ok());
        }

        let mut arbiter_b = NavChokepointQueueArbiter::new();
        assert_eq!(arbiter_b.register_chokepoint(ChokepointId(1), cfg), Ok(()));
        for &req in requests.iter().rev() {
            assert!(arbiter_b.request_transit(ChokepointId(1), req).is_ok());
        }

        assert_eq!(arbiter_a, arbiter_b);
        assert_eq!(arbiter_a.state_hash(), arbiter_b.state_hash());
        assert_eq!(
            arbiter_a.active_agents(ChokepointId(1)),
            vec![NavAgentId(10)]
        );
        assert_eq!(
            arbiter_a.queued_agents(ChokepointId(1)),
            vec![NavAgentId(20), NavAgentId(30), NavAgentId(40)]
        );
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore() {
        let mut arbiter = NavChokepointQueueArbiter::new();
        assert_eq!(
            arbiter.register_chokepoint(ChokepointId(1), standard_config()),
            Ok(())
        );
        assert!(
            arbiter
                .request_transit(
                    ChokepointId(1),
                    TransitRequest {
                        agent_id: NavAgentId(1),
                        direction: TraversalDirection::Forward,
                        base_priority: 20,
                        dist_to_entry_mm: 100,
                    },
                )
                .is_ok()
        );
        let before_hash = arbiter.state_hash();
        arbiter.capture_pie_snapshot();

        let _ = arbiter.advance_tick(3);
        assert_ne!(arbiter.state_hash(), before_hash);

        arbiter.reset_pie_state();
        assert_eq!(arbiter.current_tick(), 0);
        assert_eq!(arbiter.chokepoint_count(), 0);
        assert_eq!(
            arbiter.state_hash(),
            NavChokepointQueueArbiter::new().state_hash()
        );

        arbiter.restore_pie_snapshot();
        assert_eq!(arbiter.state_hash(), before_hash);
        assert_eq!(arbiter.chokepoint_count(), 1);
    }
}
