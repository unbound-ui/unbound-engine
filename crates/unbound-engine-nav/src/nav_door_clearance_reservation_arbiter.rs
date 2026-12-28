//! Deterministic doorway clearance reservation arbiter (`nav_door_clearance_reservation_arbiter`).
//!
//! Resolves concurrent multi-agent passage through narrow doorways, airlocks, and gates using
//! strictly deterministic integer/fixed-point arithmetic (`BTreeMap`/`BTreeSet`, zero `f32`/`f64`,
//! zero system clocks or randomness).
//!
//! Supported capabilities:
//! - Physical doorway width clearance accounting (agent body widths + lateral safety margins)
//!   combined with a concurrent occupant cap.
//! - Bidirectional direction locking with anti-starvation batch limits and deterministic
//!   head-on deadlock resolution.
//! - Emergency priority preemption that evicts non-emergency active reservations back to the
//!   wait queue while preserving their original enqueue tick for fairness.
//! - Automatic lease timeout reclamation on deterministic ticks.
//! - Domain-separated `blake3` state digest (`state_digest` / `state_hash`) and full
//!   `PieParticipant` snapshot/reset/rollback support.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_door_clearance_reservation_arbiter.v1";

/// Unique identifier for a managed doorway or narrow gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DoorwayId(pub u64);

/// Passage direction through a doorway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DoorTraversalDirection {
    /// Entering through the doorway from side A to side B.
    Inbound,
    /// Exiting through the doorway from side B to side A.
    Outbound,
}

impl DoorTraversalDirection {
    /// Returns the opposite traversal direction.
    #[must_use]
    pub const fn opposite(self) -> Self {
        match self {
            Self::Inbound => Self::Outbound,
            Self::Outbound => Self::Inbound,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Inbound => 1,
            Self::Outbound => 2,
        }
    }
}

/// Configuration for a doorway managed by [`NavDoorClearanceReservationArbiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorClearanceConfig {
    /// Clear opening width of the doorway in millimeters (must be `>= 1`).
    pub door_clearance_width_mm: u32,
    /// Required lateral safety gap in millimeters between adjacent concurrent agents.
    pub lateral_margin_mm: u32,
    /// Hard cap on simultaneously active agents inside the doorway (must be `>= 1`).
    pub max_concurrent_agents: u32,
    /// Lease duration in simulation ticks before automatic timeout release (must be `>= 1`).
    pub lease_ttl_ticks: u32,
    /// Maximum ticks one direction may keep admitting new agents while opposite traffic waits.
    pub max_direction_batch_ticks: u32,
    /// Priority boost gained per waiting tick to guarantee fair queueing and prevent starvation.
    pub starvation_boost_per_tick: u32,
    /// Whether emergency requests may preempt active non-emergency reservations.
    pub allow_emergency_preemption: bool,
    /// Maximum wait-queue length (`0` means unbounded).
    pub max_queue_len: u32,
}

impl DoorClearanceConfig {
    fn validate(&self) -> Result<(), DoorClearanceError> {
        if self.door_clearance_width_mm == 0 {
            return Err(DoorClearanceError::InvalidDoorWidth);
        }
        if self.max_concurrent_agents == 0 {
            return Err(DoorClearanceError::InvalidMaxConcurrentAgents);
        }
        if self.lease_ttl_ticks == 0 {
            return Err(DoorClearanceError::InvalidLeaseTtlTicks);
        }
        Ok(())
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.door_clearance_width_mm.to_le_bytes());
        hasher.update(&self.lateral_margin_mm.to_le_bytes());
        hasher.update(&self.max_concurrent_agents.to_le_bytes());
        hasher.update(&self.lease_ttl_ticks.to_le_bytes());
        hasher.update(&self.max_direction_batch_ticks.to_le_bytes());
        hasher.update(&self.starvation_boost_per_tick.to_le_bytes());
        hasher.update(&[u8::from(self.allow_emergency_preemption)]);
        hasher.update(&self.max_queue_len.to_le_bytes());
    }
}

/// Request submitted by an agent to reserve clearance through a doorway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorPassageRequest {
    /// Requesting navigation agent identifier.
    pub agent_id: NavAgentId,
    /// Desired direction of travel through the doorway.
    pub direction: DoorTraversalDirection,
    /// Agent physical body width in millimeters (must be `>= 1`).
    pub agent_width_mm: u32,
    /// Base scheduling priority (higher value = higher priority).
    pub base_priority: u32,
    /// Emergency flag allowing priority jump and optional preemption of non-emergency occupants.
    pub emergency: bool,
    /// Current distance from the agent to the doorway threshold in millimeters (tie-breaker).
    pub dist_to_door_mm: u64,
}

/// Immediate arbitration outcome for a [`DoorPassageRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorClearanceDecision {
    /// Passage reservation was granted until `lease_expires_tick`.
    Granted {
        /// Simulation tick at which this lease automatically expires if not released or renewed.
        lease_expires_tick: u64,
        /// Number of non-emergency active reservations preempted to satisfy this grant.
        preempted_count: u32,
    },
    /// Agent was placed in the deterministic wait queue.
    Queued {
        /// Zero-based position in the sorted wait queue.
        position: u32,
        /// Whether the doorway is currently yielding or locked to the opposite direction.
        yield_for_opposite: bool,
    },
    /// Agent body width exceeds the doorway's total clear opening width.
    DeniedInsufficientWidth {
        /// Width required by the agent in millimeters.
        required_width_mm: u32,
        /// Total clear width of the doorway in millimeters.
        door_width_mm: u32,
    },
    /// Wait queue reached its configured capacity limit.
    DeniedQueueFull {
        /// Configured wait queue capacity.
        max_queue_len: u32,
    },
}

/// Errors returned by [`NavDoorClearanceReservationArbiter`] operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoorClearanceError {
    /// Attempted to register a doorway ID that already exists.
    DuplicateDoorway(DoorwayId),
    /// Referenced doorway ID is not registered.
    DoorwayNotFound(DoorwayId),
    /// `door_clearance_width_mm` must be at least 1 mm.
    InvalidDoorWidth,
    /// `max_concurrent_agents` must be at least 1.
    InvalidMaxConcurrentAgents,
    /// `lease_ttl_ticks` must be at least 1.
    InvalidLeaseTtlTicks,
    /// `agent_width_mm` must be at least 1 mm.
    InvalidAgentWidth,
    /// Active reservation was not found for the specified doorway and agent.
    ReservationNotFound {
        /// Target doorway identifier.
        doorway_id: DoorwayId,
        /// Target navigation agent identifier.
        agent_id: NavAgentId,
    },
}

impl fmt::Display for DoorClearanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateDoorway(id) => write!(f, "doorway {} is already registered", id.0),
            Self::DoorwayNotFound(id) => write!(f, "doorway {} is not registered", id.0),
            Self::InvalidDoorWidth => write!(f, "door_clearance_width_mm must be at least 1"),
            Self::InvalidMaxConcurrentAgents => {
                write!(f, "max_concurrent_agents must be at least 1")
            }
            Self::InvalidLeaseTtlTicks => write!(f, "lease_ttl_ticks must be at least 1"),
            Self::InvalidAgentWidth => write!(f, "agent_width_mm must be at least 1"),
            Self::ReservationNotFound {
                doorway_id,
                agent_id,
            } => write!(
                f,
                "active reservation for agent {} not found on doorway {}",
                agent_id.0, doorway_id.0
            ),
        }
    }
}

impl std::error::Error for DoorClearanceError {}

/// Read-only snapshot of an active reservation inside a doorway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorActiveReservationSnapshot {
    pub agent_id: NavAgentId,
    pub direction: DoorTraversalDirection,
    pub agent_width_mm: u32,
    pub base_priority: u32,
    pub emergency: bool,
    pub granted_tick: u64,
    pub lease_expires_tick: u64,
}

/// Read-only snapshot of an agent waiting in a doorway queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorQueuedAgentSnapshot {
    pub agent_id: NavAgentId,
    pub direction: DoorTraversalDirection,
    pub agent_width_mm: u32,
    pub base_priority: u32,
    pub effective_priority: u32,
    pub emergency: bool,
    pub enqueued_tick: u64,
    pub dist_to_door_mm: u64,
}

/// Read-only status summary of a single managed doorway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoorwayStatusSnapshot {
    pub doorway_id: DoorwayId,
    pub active_direction: Option<DoorTraversalDirection>,
    pub used_width_mm: u32,
    pub available_width_mm: u32,
    pub active_count: u32,
    pub queued_count: u32,
    pub yielding_for_opposite: bool,
}

/// Per-tick deterministic transition report returned by [`NavDoorClearanceReservationArbiter::step_tick`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorArbiterTickReport {
    /// Simulation tick after advancing by 1.
    pub tick: u64,
    /// Reservations automatically reclaimed due to lease timeout.
    pub expired_reservations: Vec<(DoorwayId, NavAgentId)>,
    /// Queued agents promoted to active reservations during this tick.
    pub promoted_reservations: Vec<(DoorwayId, NavAgentId)>,
}

/// Cumulative deterministic arbitration counters across all doorways.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DoorArbiterStats {
    pub total_grants: u64,
    pub total_preemptions: u64,
    pub total_timeouts: u64,
    pub total_releases: u64,
}

impl DoorArbiterStats {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.total_grants.to_le_bytes());
        hasher.update(&self.total_preemptions.to_le_bytes());
        hasher.update(&self.total_timeouts.to_le_bytes());
        hasher.update(&self.total_releases.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ActiveReservation {
    agent_id: NavAgentId,
    direction: DoorTraversalDirection,
    agent_width_mm: u32,
    base_priority: u32,
    emergency: bool,
    granted_tick: u64,
    lease_expires_tick: u64,
    enqueued_tick: u64,
    dist_to_door_mm: u64,
}

impl ActiveReservation {
    fn to_snapshot(self) -> DoorActiveReservationSnapshot {
        DoorActiveReservationSnapshot {
            agent_id: self.agent_id,
            direction: self.direction,
            agent_width_mm: self.agent_width_mm,
            base_priority: self.base_priority,
            emergency: self.emergency,
            granted_tick: self.granted_tick,
            lease_expires_tick: self.lease_expires_tick,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.agent_width_mm.to_le_bytes());
        hasher.update(&self.base_priority.to_le_bytes());
        hasher.update(&[u8::from(self.emergency)]);
        hasher.update(&self.granted_tick.to_le_bytes());
        hasher.update(&self.lease_expires_tick.to_le_bytes());
        hasher.update(&self.enqueued_tick.to_le_bytes());
        hasher.update(&self.dist_to_door_mm.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct QueuedEntry {
    agent_id: NavAgentId,
    direction: DoorTraversalDirection,
    agent_width_mm: u32,
    base_priority: u32,
    emergency: bool,
    enqueued_tick: u64,
    dist_to_door_mm: u64,
}

impl QueuedEntry {
    fn effective_priority(&self, current_tick: u64, starvation_boost_per_tick: u32) -> u32 {
        let waited = current_tick.saturating_sub(self.enqueued_tick);
        let boost_u64 = waited.saturating_mul(u64::from(starvation_boost_per_tick));
        let boost_u32 = u32::try_from(boost_u64).unwrap_or(u32::MAX);
        self.base_priority.saturating_add(boost_u32)
    }

    fn sort_key(
        &self,
        current_tick: u64,
        starvation_boost_per_tick: u32,
    ) -> (Reverse<bool>, Reverse<u32>, u64, u64, NavAgentId) {
        (
            Reverse(self.emergency),
            Reverse(self.effective_priority(current_tick, starvation_boost_per_tick)),
            self.enqueued_tick,
            self.dist_to_door_mm,
            self.agent_id,
        )
    }

    fn to_snapshot(
        self,
        current_tick: u64,
        starvation_boost_per_tick: u32,
    ) -> DoorQueuedAgentSnapshot {
        DoorQueuedAgentSnapshot {
            agent_id: self.agent_id,
            direction: self.direction,
            agent_width_mm: self.agent_width_mm,
            base_priority: self.base_priority,
            effective_priority: self.effective_priority(current_tick, starvation_boost_per_tick),
            emergency: self.emergency,
            enqueued_tick: self.enqueued_tick,
            dist_to_door_mm: self.dist_to_door_mm,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.0.to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.agent_width_mm.to_le_bytes());
        hasher.update(&self.base_priority.to_le_bytes());
        hasher.update(&[u8::from(self.emergency)]);
        hasher.update(&self.enqueued_tick.to_le_bytes());
        hasher.update(&self.dist_to_door_mm.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoorwayState {
    config: DoorClearanceConfig,
    active_direction: Option<DoorTraversalDirection>,
    direction_batch_start_tick: u64,
    active_reservations: BTreeMap<NavAgentId, ActiveReservation>,
    wait_queue: BTreeMap<NavAgentId, QueuedEntry>,
    last_preempted: BTreeSet<NavAgentId>,
}

impl DoorwayState {
    fn new(config: DoorClearanceConfig) -> Self {
        Self {
            config,
            active_direction: None,
            direction_batch_start_tick: 0,
            active_reservations: BTreeMap::new(),
            wait_queue: BTreeMap::new(),
            last_preempted: BTreeSet::new(),
        }
    }

    fn used_width_for(widths_sum: u32, count: u32, lateral_margin_mm: u32) -> u32 {
        if count == 0 {
            return 0;
        }
        let gaps = count.saturating_sub(1);
        widths_sum.saturating_add(gaps.saturating_mul(lateral_margin_mm))
    }

    fn active_width_sum_and_count(&self) -> (u32, u32) {
        let mut sum: u32 = 0;
        let mut count: u32 = 0;
        for res in self.active_reservations.values() {
            sum = sum.saturating_add(res.agent_width_mm);
            count = count.saturating_add(1);
        }
        (sum, count)
    }

    fn used_width_mm(&self) -> u32 {
        let (sum, count) = self.active_width_sum_and_count();
        Self::used_width_for(sum, count, self.config.lateral_margin_mm)
    }

    fn can_fit_additional(&self, agent_width_mm: u32) -> bool {
        let (sum, count) = self.active_width_sum_and_count();
        let next_count = count.saturating_add(1);
        if next_count > self.config.max_concurrent_agents {
            return false;
        }
        let next_used = Self::used_width_for(
            sum.saturating_add(agent_width_mm),
            next_count,
            self.config.lateral_margin_mm,
        );
        next_used <= self.config.door_clearance_width_mm
    }

    fn sorted_wait_queue(&self, current_tick: u64) -> Vec<QueuedEntry> {
        let mut entries: Vec<QueuedEntry> = self.wait_queue.values().copied().collect();
        let boost = self.config.starvation_boost_per_tick;
        entries.sort_by(|a, b| {
            a.sort_key(current_tick, boost)
                .cmp(&b.sort_key(current_tick, boost))
        });
        entries
    }

    fn best_waiter_in_direction(
        &self,
        direction: DoorTraversalDirection,
        current_tick: u64,
    ) -> Option<QueuedEntry> {
        let boost = self.config.starvation_boost_per_tick;
        self.wait_queue
            .values()
            .copied()
            .filter(|e| e.direction == direction)
            .min_by(|a, b| {
                a.sort_key(current_tick, boost)
                    .cmp(&b.sort_key(current_tick, boost))
            })
    }

    fn is_yielding_for_opposite(&self, current_tick: u64) -> bool {
        let Some(active_dir) = self.active_direction else {
            return false;
        };
        let Some(best_opp) = self.best_waiter_in_direction(active_dir.opposite(), current_tick)
        else {
            return false;
        };

        // Yield if opposite direction has an emergency agent waiting.
        if best_opp.emergency {
            return true;
        }

        // Yield if the current direction batch exceeded its time budget.
        let batch_age = current_tick.saturating_sub(self.direction_batch_start_tick);
        if batch_age >= u64::from(self.config.max_direction_batch_ticks) {
            return true;
        }

        // Yield if opposite waiter strictly outranks the best same-direction waiter.
        let boost = self.config.starvation_boost_per_tick;
        if let Some(best_same) = self.best_waiter_in_direction(active_dir, current_tick) {
            let opp_eff = best_opp.effective_priority(current_tick, boost);
            let same_eff = best_same.effective_priority(current_tick, boost);
            if !best_same.emergency && opp_eff > same_eff {
                return true;
            }
        }

        false
    }

    fn queue_position(&self, agent_id: NavAgentId, current_tick: u64) -> u32 {
        let sorted = self.sorted_wait_queue(current_tick);
        let pos = sorted
            .iter()
            .position(|entry| entry.agent_id == agent_id)
            .unwrap_or(sorted.len());
        u32::try_from(pos).unwrap_or(u32::MAX)
    }

    fn try_emergency_preempt(
        &mut self,
        request: DoorPassageRequest,
        enqueued_tick: u64,
        current_tick: u64,
    ) -> Option<(u64, u32)> {
        if !request.emergency || !self.config.allow_emergency_preemption {
            return None;
        }
        if request.agent_width_mm > self.config.door_clearance_width_mm {
            return None;
        }

        let victims: Vec<NavAgentId> = match self.active_direction {
            Some(dir) if dir != request.direction => {
                // Never preempt another active emergency agent.
                if self.active_reservations.values().any(|r| r.emergency) {
                    return None;
                }
                self.active_reservations.keys().copied().collect()
            }
            Some(_) => {
                // Same direction: select lowest-priority non-emergency victims until room opens.
                let mut candidates: Vec<ActiveReservation> = self
                    .active_reservations
                    .values()
                    .copied()
                    .filter(|r| !r.emergency)
                    .collect();
                candidates.sort_by(|a, b| {
                    a.base_priority
                        .cmp(&b.base_priority)
                        .then_with(|| b.granted_tick.cmp(&a.granted_tick))
                        .then_with(|| b.agent_id.cmp(&a.agent_id))
                });

                let (mut sum, mut count) = self.active_width_sum_and_count();
                let mut chosen = Vec::new();
                for cand in candidates {
                    let next_count = count.saturating_add(1);
                    let next_used = Self::used_width_for(
                        sum.saturating_add(request.agent_width_mm),
                        next_count,
                        self.config.lateral_margin_mm,
                    );
                    if next_count <= self.config.max_concurrent_agents
                        && next_used <= self.config.door_clearance_width_mm
                    {
                        break;
                    }
                    sum = sum.saturating_sub(cand.agent_width_mm);
                    count = count.saturating_sub(1);
                    chosen.push(cand.agent_id);
                }

                let final_count = count.saturating_add(1);
                let final_used = Self::used_width_for(
                    sum.saturating_add(request.agent_width_mm),
                    final_count,
                    self.config.lateral_margin_mm,
                );
                if final_count > self.config.max_concurrent_agents
                    || final_used > self.config.door_clearance_width_mm
                {
                    return None;
                }
                chosen
            }
            None => Vec::new(),
        };

        self.last_preempted.clear();
        let mut preempted_count: u32 = 0;
        for victim_id in victims {
            if let Some(evicted) = self.active_reservations.remove(&victim_id) {
                self.wait_queue.insert(
                    victim_id,
                    QueuedEntry {
                        agent_id: evicted.agent_id,
                        direction: evicted.direction,
                        agent_width_mm: evicted.agent_width_mm,
                        base_priority: evicted.base_priority,
                        emergency: evicted.emergency,
                        enqueued_tick: evicted.enqueued_tick,
                        dist_to_door_mm: evicted.dist_to_door_mm,
                    },
                );
                self.last_preempted.insert(victim_id);
                preempted_count = preempted_count.saturating_add(1);
            }
        }

        if self.active_reservations.is_empty() {
            self.active_direction = Some(request.direction);
            self.direction_batch_start_tick = current_tick;
        }

        let lease_expires_tick =
            current_tick.saturating_add(u64::from(self.config.lease_ttl_ticks));
        self.active_reservations.insert(
            request.agent_id,
            ActiveReservation {
                agent_id: request.agent_id,
                direction: request.direction,
                agent_width_mm: request.agent_width_mm,
                base_priority: request.base_priority,
                emergency: request.emergency,
                granted_tick: current_tick,
                lease_expires_tick,
                enqueued_tick,
                dist_to_door_mm: request.dist_to_door_mm,
            },
        );

        Some((lease_expires_tick, preempted_count))
    }

    fn promote_waiters(&mut self, current_tick: u64) -> Vec<NavAgentId> {
        let mut promoted = Vec::new();

        if self.active_reservations.is_empty() {
            self.active_direction = None;
        }

        let sorted = self.sorted_wait_queue(current_tick);
        if sorted.is_empty() {
            return promoted;
        }

        // If doorway is idle, pick the direction of the highest-ranked waiter.
        if self.active_direction.is_none()
            && let Some(leader) = sorted.first()
        {
            self.active_direction = Some(leader.direction);
            self.direction_batch_start_tick = current_tick;
        }

        let Some(target_dir) = self.active_direction else {
            return promoted;
        };

        // Do not admit additional same-direction non-emergency waiters if yielding for opposite.
        let yielding = self.is_yielding_for_opposite(current_tick);

        for entry in sorted {
            if entry.direction != target_dir {
                continue;
            }
            if yielding && !entry.emergency {
                continue;
            }
            if !self.can_fit_additional(entry.agent_width_mm) {
                continue;
            }

            if self.wait_queue.remove(&entry.agent_id).is_some() {
                let lease_expires_tick =
                    current_tick.saturating_add(u64::from(self.config.lease_ttl_ticks));
                self.active_reservations.insert(
                    entry.agent_id,
                    ActiveReservation {
                        agent_id: entry.agent_id,
                        direction: entry.direction,
                        agent_width_mm: entry.agent_width_mm,
                        base_priority: entry.base_priority,
                        emergency: entry.emergency,
                        granted_tick: current_tick,
                        lease_expires_tick,
                        enqueued_tick: entry.enqueued_tick,
                        dist_to_door_mm: entry.dist_to_door_mm,
                    },
                );
                promoted.push(entry.agent_id);
            }
        }

        promoted
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        self.config.update_hash(hasher);
        hasher.update(&[self.active_direction.map_or(0, DoorTraversalDirection::tag)]);
        hasher.update(&self.direction_batch_start_tick.to_le_bytes());

        hasher.update(&(self.active_reservations.len() as u64).to_le_bytes());
        for (agent_id, res) in &self.active_reservations {
            hasher.update(&agent_id.0.to_le_bytes());
            res.update_hash(hasher);
        }

        hasher.update(&(self.wait_queue.len() as u64).to_le_bytes());
        for (agent_id, entry) in &self.wait_queue {
            hasher.update(&agent_id.0.to_le_bytes());
            entry.update_hash(hasher);
        }

        hasher.update(&(self.last_preempted.len() as u64).to_le_bytes());
        for agent_id in &self.last_preempted {
            hasher.update(&agent_id.0.to_le_bytes());
        }
    }
}

#[derive(Debug, Clone)]
struct NavDoorClearanceReservationArbiterPieSnapshot {
    current_tick: u64,
    stats: DoorArbiterStats,
    doorways: BTreeMap<DoorwayId, DoorwayState>,
}

/// Deterministic doorway clearance reservation arbiter.
#[derive(Debug, Clone, Default)]
pub struct NavDoorClearanceReservationArbiter {
    current_tick: u64,
    stats: DoorArbiterStats,
    doorways: BTreeMap<DoorwayId, DoorwayState>,
    pie_snapshot: Option<Box<NavDoorClearanceReservationArbiterPieSnapshot>>,
}

impl NavDoorClearanceReservationArbiter {
    /// Creates a new empty arbiter at tick 0.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a managed doorway with the given clearance configuration.
    pub fn register_doorway(
        &mut self,
        doorway_id: DoorwayId,
        config: DoorClearanceConfig,
    ) -> Result<(), DoorClearanceError> {
        config.validate()?;
        if self.doorways.contains_key(&doorway_id) {
            return Err(DoorClearanceError::DuplicateDoorway(doorway_id));
        }
        self.doorways.insert(doorway_id, DoorwayState::new(config));
        Ok(())
    }

    /// Removes a managed doorway and all its active/queued reservations.
    pub fn unregister_doorway(&mut self, doorway_id: DoorwayId) -> Result<(), DoorClearanceError> {
        if self.doorways.remove(&doorway_id).is_none() {
            return Err(DoorClearanceError::DoorwayNotFound(doorway_id));
        }
        Ok(())
    }

    /// Submits a passage reservation request for an agent at a managed doorway.
    pub fn request_passage(
        &mut self,
        doorway_id: DoorwayId,
        request: DoorPassageRequest,
    ) -> Result<DoorClearanceDecision, DoorClearanceError> {
        if request.agent_width_mm == 0 {
            return Err(DoorClearanceError::InvalidAgentWidth);
        }

        let current_tick = self.current_tick;
        let state = self
            .doorways
            .get_mut(&doorway_id)
            .ok_or(DoorClearanceError::DoorwayNotFound(doorway_id))?;

        if request.agent_width_mm > state.config.door_clearance_width_mm {
            return Ok(DoorClearanceDecision::DeniedInsufficientWidth {
                required_width_mm: request.agent_width_mm,
                door_width_mm: state.config.door_clearance_width_mm,
            });
        }

        // If the agent already holds an active reservation at this doorway, refresh its lease
        // if direction matches and width still fits.
        if let Some(existing) = state.active_reservations.get(&request.agent_id).copied()
            && existing.direction == request.direction
            && existing.agent_width_mm == request.agent_width_mm
        {
            let lease_expires_tick =
                current_tick.saturating_add(u64::from(state.config.lease_ttl_ticks));
            if let Some(res) = state.active_reservations.get_mut(&request.agent_id) {
                res.lease_expires_tick = lease_expires_tick;
                res.base_priority = request.base_priority;
                res.emergency = request.emergency;
                res.dist_to_door_mm = request.dist_to_door_mm;
            }
            return Ok(DoorClearanceDecision::Granted {
                lease_expires_tick,
                preempted_count: 0,
            });
        }

        // Preserve original enqueued_tick if the agent is updating an existing queued request.
        let existing_enqueued_tick = state
            .wait_queue
            .remove(&request.agent_id)
            .map_or(current_tick, |e| e.enqueued_tick);

        let direction_compatible = match state.active_direction {
            None => true,
            Some(dir) => dir == request.direction,
        };
        let yielding = state.is_yielding_for_opposite(current_tick);

        // Fast path: immediate grant if direction matches, width/slots fit, and not yielding
        // (emergency same-direction requests bypass non-emergency yield).
        let can_admit_directly = direction_compatible
            && state.can_fit_additional(request.agent_width_mm)
            && (!yielding || request.emergency)
            && (state.active_direction.is_some()
                || state.wait_queue.is_empty()
                || Self::outranks_wait_queue(state, request, existing_enqueued_tick, current_tick));

        if can_admit_directly {
            if state.active_direction.is_none() {
                state.active_direction = Some(request.direction);
                state.direction_batch_start_tick = current_tick;
            }
            let lease_expires_tick =
                current_tick.saturating_add(u64::from(state.config.lease_ttl_ticks));
            state.active_reservations.insert(
                request.agent_id,
                ActiveReservation {
                    agent_id: request.agent_id,
                    direction: request.direction,
                    agent_width_mm: request.agent_width_mm,
                    base_priority: request.base_priority,
                    emergency: request.emergency,
                    granted_tick: current_tick,
                    lease_expires_tick,
                    enqueued_tick: existing_enqueued_tick,
                    dist_to_door_mm: request.dist_to_door_mm,
                },
            );
            self.stats.total_grants = self.stats.total_grants.saturating_add(1);
            return Ok(DoorClearanceDecision::Granted {
                lease_expires_tick,
                preempted_count: 0,
            });
        }

        // Emergency preemption path.
        if let Some((lease_expires_tick, preempted_count)) =
            state.try_emergency_preempt(request, existing_enqueued_tick, current_tick)
        {
            self.stats.total_grants = self.stats.total_grants.saturating_add(1);
            self.stats.total_preemptions = self
                .stats
                .total_preemptions
                .saturating_add(u64::from(preempted_count));
            return Ok(DoorClearanceDecision::Granted {
                lease_expires_tick,
                preempted_count,
            });
        }

        // Enqueue path: enforce max_queue_len if configured.
        let max_q = state.config.max_queue_len;
        if max_q > 0 && state.wait_queue.len() >= max_q as usize {
            return Ok(DoorClearanceDecision::DeniedQueueFull {
                max_queue_len: max_q,
            });
        }

        state.wait_queue.insert(
            request.agent_id,
            QueuedEntry {
                agent_id: request.agent_id,
                direction: request.direction,
                agent_width_mm: request.agent_width_mm,
                base_priority: request.base_priority,
                emergency: request.emergency,
                enqueued_tick: existing_enqueued_tick,
                dist_to_door_mm: request.dist_to_door_mm,
            },
        );

        let position = state.queue_position(request.agent_id, current_tick);
        let yield_for_opposite = state
            .active_direction
            .is_some_and(|dir| dir != request.direction)
            || state.is_yielding_for_opposite(current_tick);

        Ok(DoorClearanceDecision::Queued {
            position,
            yield_for_opposite,
        })
    }

    fn outranks_wait_queue(
        state: &DoorwayState,
        request: DoorPassageRequest,
        enqueued_tick: u64,
        current_tick: u64,
    ) -> bool {
        let boost = state.config.starvation_boost_per_tick;
        let candidate = QueuedEntry {
            agent_id: request.agent_id,
            direction: request.direction,
            agent_width_mm: request.agent_width_mm,
            base_priority: request.base_priority,
            emergency: request.emergency,
            enqueued_tick,
            dist_to_door_mm: request.dist_to_door_mm,
        };
        let cand_key = candidate.sort_key(current_tick, boost);
        state.wait_queue.values().all(|existing| {
            cand_key.cmp(&existing.sort_key(current_tick, boost)) != Ordering::Greater
        })
    }

    /// Submits a simultaneous batch of requests in order-independent deterministic priority order.
    ///
    /// Useful when opposite-direction agents reach a doorway on the exact same simulation tick:
    /// regardless of input slice order, the same winner is selected and head-on deadlocks are
    /// resolved deterministically.
    pub fn request_passage_batch(
        &mut self,
        doorway_id: DoorwayId,
        requests: &[DoorPassageRequest],
    ) -> Result<BTreeMap<NavAgentId, DoorClearanceDecision>, DoorClearanceError> {
        if !self.doorways.contains_key(&doorway_id) {
            return Err(DoorClearanceError::DoorwayNotFound(doorway_id));
        }

        let mut ordered: Vec<DoorPassageRequest> = requests.to_vec();
        ordered.sort_by(|a, b| {
            b.emergency
                .cmp(&a.emergency)
                .then_with(|| b.base_priority.cmp(&a.base_priority))
                .then_with(|| a.dist_to_door_mm.cmp(&b.dist_to_door_mm))
                .then_with(|| a.agent_id.cmp(&b.agent_id))
        });

        let mut results = BTreeMap::new();
        for req in ordered {
            let decision = self.request_passage(doorway_id, req)?;
            results.insert(req.agent_id, decision);
        }
        Ok(results)
    }

    /// Releases an agent's active reservation and immediately promotes eligible queued waiters.
    ///
    /// Returns the list of newly promoted agent IDs in deterministic grant order.
    pub fn release_reservation(
        &mut self,
        doorway_id: DoorwayId,
        agent_id: NavAgentId,
    ) -> Result<Vec<NavAgentId>, DoorClearanceError> {
        let current_tick = self.current_tick;
        let state = self
            .doorways
            .get_mut(&doorway_id)
            .ok_or(DoorClearanceError::DoorwayNotFound(doorway_id))?;

        if state.active_reservations.remove(&agent_id).is_none() {
            return Err(DoorClearanceError::ReservationNotFound {
                doorway_id,
                agent_id,
            });
        }

        self.stats.total_releases = self.stats.total_releases.saturating_add(1);
        let promoted = state.promote_waiters(current_tick);
        self.stats.total_grants = self
            .stats
            .total_grants
            .saturating_add(promoted.len() as u64);
        Ok(promoted)
    }

    /// Cancels an agent's queued request or active reservation at a doorway.
    ///
    /// Returns `true` if the agent was removed from either active reservations or the wait queue.
    pub fn cancel_request(
        &mut self,
        doorway_id: DoorwayId,
        agent_id: NavAgentId,
    ) -> Result<bool, DoorClearanceError> {
        let current_tick = self.current_tick;
        let state = self
            .doorways
            .get_mut(&doorway_id)
            .ok_or(DoorClearanceError::DoorwayNotFound(doorway_id))?;

        if state.active_reservations.remove(&agent_id).is_some() {
            self.stats.total_releases = self.stats.total_releases.saturating_add(1);
            let promoted = state.promote_waiters(current_tick);
            self.stats.total_grants = self
                .stats
                .total_grants
                .saturating_add(promoted.len() as u64);
            return Ok(true);
        }

        Ok(state.wait_queue.remove(&agent_id).is_some())
    }

    /// Renews an active reservation's lease if the doorway is not yielding to opposite traffic.
    ///
    /// Returns `Ok(Some(new_expires_tick))` on renewal, or `Ok(None)` if renewal is declined
    /// because the doorway is yielding to opposite-direction waiters.
    pub fn renew_reservation(
        &mut self,
        doorway_id: DoorwayId,
        agent_id: NavAgentId,
    ) -> Result<Option<u64>, DoorClearanceError> {
        let current_tick = self.current_tick;
        let state = self
            .doorways
            .get_mut(&doorway_id)
            .ok_or(DoorClearanceError::DoorwayNotFound(doorway_id))?;

        let Some(existing) = state.active_reservations.get(&agent_id).copied() else {
            return Err(DoorClearanceError::ReservationNotFound {
                doorway_id,
                agent_id,
            });
        };

        if !existing.emergency && state.is_yielding_for_opposite(current_tick) {
            return Ok(None);
        }

        let new_expires = current_tick.saturating_add(u64::from(state.config.lease_ttl_ticks));
        if let Some(res) = state.active_reservations.get_mut(&agent_id) {
            res.lease_expires_tick = new_expires;
        }
        Ok(Some(new_expires))
    }

    /// Advances the deterministic simulation clock by 1 tick, expiring timed-out leases and
    /// promoting eligible queued agents across all doorways in deterministic `DoorwayId` order.
    pub fn step_tick(&mut self) -> DoorArbiterTickReport {
        self.current_tick = self.current_tick.saturating_add(1);
        let current_tick = self.current_tick;

        let mut expired_reservations = Vec::new();
        let mut promoted_reservations = Vec::new();

        for (&doorway_id, state) in &mut self.doorways {
            let expired_ids: Vec<NavAgentId> = state
                .active_reservations
                .iter()
                .filter_map(|(&agent_id, res)| {
                    if res.lease_expires_tick <= current_tick {
                        Some(agent_id)
                    } else {
                        None
                    }
                })
                .collect();

            for agent_id in expired_ids {
                state.active_reservations.remove(&agent_id);
                expired_reservations.push((doorway_id, agent_id));
                self.stats.total_timeouts = self.stats.total_timeouts.saturating_add(1);
            }

            let promoted = state.promote_waiters(current_tick);
            for agent_id in promoted {
                promoted_reservations.push((doorway_id, agent_id));
                self.stats.total_grants = self.stats.total_grants.saturating_add(1);
            }
        }

        DoorArbiterTickReport {
            tick: current_tick,
            expired_reservations,
            promoted_reservations,
        }
    }

    /// Advances the simulation clock by `ticks` consecutive deterministic ticks.
    pub fn step_ticks(&mut self, ticks: u32) -> Vec<DoorArbiterTickReport> {
        let mut reports = Vec::with_capacity(ticks as usize);
        for _ in 0..ticks {
            reports.push(self.step_tick());
        }
        reports
    }

    /// Returns the current deterministic simulation tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the number of registered doorways.
    #[must_use]
    pub fn doorway_count(&self) -> usize {
        self.doorways.len()
    }

    /// Returns cumulative arbitration counters.
    #[must_use]
    pub const fn stats(&self) -> DoorArbiterStats {
        self.stats
    }

    /// Returns a read-only status summary for a registered doorway.
    #[must_use]
    pub fn doorway_status(&self, doorway_id: DoorwayId) -> Option<DoorwayStatusSnapshot> {
        let state = self.doorways.get(&doorway_id)?;
        let used = state.used_width_mm();
        let available = state.config.door_clearance_width_mm.saturating_sub(used);
        Some(DoorwayStatusSnapshot {
            doorway_id,
            active_direction: state.active_direction,
            used_width_mm: used,
            available_width_mm: available,
            active_count: u32::try_from(state.active_reservations.len()).unwrap_or(u32::MAX),
            queued_count: u32::try_from(state.wait_queue.len()).unwrap_or(u32::MAX),
            yielding_for_opposite: state.is_yielding_for_opposite(self.current_tick),
        })
    }

    /// Returns active reservations at a doorway in deterministic `NavAgentId` order.
    #[must_use]
    pub fn active_reservations(
        &self,
        doorway_id: DoorwayId,
    ) -> Option<Vec<DoorActiveReservationSnapshot>> {
        let state = self.doorways.get(&doorway_id)?;
        Some(
            state
                .active_reservations
                .values()
                .copied()
                .map(ActiveReservation::to_snapshot)
                .collect(),
        )
    }

    /// Returns the wait queue for a doorway in deterministic scheduling priority order.
    #[must_use]
    pub fn wait_queue(&self, doorway_id: DoorwayId) -> Option<Vec<DoorQueuedAgentSnapshot>> {
        let state = self.doorways.get(&doorway_id)?;
        let boost = state.config.starvation_boost_per_tick;
        let tick = self.current_tick;
        Some(
            state
                .sorted_wait_queue(tick)
                .into_iter()
                .map(|entry| entry.to_snapshot(tick, boost))
                .collect(),
        )
    }

    /// Returns the set of agent IDs preempted during the most recent emergency preemption
    /// on the specified doorway.
    #[must_use]
    pub fn last_preempted_agents(&self, doorway_id: DoorwayId) -> Option<Vec<NavAgentId>> {
        let state = self.doorways.get(&doorway_id)?;
        Some(state.last_preempted.iter().copied().collect())
    }

    /// Computes a domain-separated `blake3` digest of the complete live arbiter state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_tick.to_le_bytes());
        self.stats.update_hash(&mut hasher);
        hasher.update(&(self.doorways.len() as u64).to_le_bytes());
        for (doorway_id, state) in &self.doorways {
            hasher.update(&doorway_id.0.to_le_bytes());
            state.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    /// Alias for [`Self::state_digest`] matching engine-wide replay verification conventions.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    /// Resets all live arbiter state to a clean zeroed state for PIE lifecycle transitions.
    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.stats = DoorArbiterStats::default();
        self.doorways.clear();
    }
}

impl PieParticipant for NavDoorClearanceReservationArbiter {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_door_clearance_reservation_arbiter"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavDoorClearanceReservationArbiterPieSnapshot {
            current_tick: self.current_tick,
            stats: self.stats,
            doorways: self.doorways.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.stats = snapshot.stats;
            self.doorways = snapshot.doorways;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_door_config() -> DoorClearanceConfig {
        DoorClearanceConfig {
            door_clearance_width_mm: 1_800,
            lateral_margin_mm: 200,
            max_concurrent_agents: 3,
            lease_ttl_ticks: 10,
            max_direction_batch_ticks: 6,
            starvation_boost_per_tick: 5,
            allow_emergency_preemption: true,
            max_queue_len: 0,
        }
    }

    #[test]
    fn validates_config_and_agent_width() {
        let mut arbiter = NavDoorClearanceReservationArbiter::new();
        let mut bad = standard_door_config();
        bad.door_clearance_width_mm = 0;
        assert_eq!(
            arbiter.register_doorway(DoorwayId(1), bad),
            Err(DoorClearanceError::InvalidDoorWidth)
        );

        let mut bad_cap = standard_door_config();
        bad_cap.max_concurrent_agents = 0;
        assert_eq!(
            arbiter.register_doorway(DoorwayId(1), bad_cap),
            Err(DoorClearanceError::InvalidMaxConcurrentAgents)
        );

        let mut bad_ttl = standard_door_config();
        bad_ttl.lease_ttl_ticks = 0;
        assert_eq!(
            arbiter.register_doorway(DoorwayId(1), bad_ttl),
            Err(DoorClearanceError::InvalidLeaseTtlTicks)
        );

        assert!(
            arbiter
                .register_doorway(DoorwayId(1), standard_door_config())
                .is_ok()
        );
        assert_eq!(
            arbiter.register_doorway(DoorwayId(1), standard_door_config()),
            Err(DoorClearanceError::DuplicateDoorway(DoorwayId(1)))
        );

        let zero_width_req = DoorPassageRequest {
            agent_id: NavAgentId(1),
            direction: DoorTraversalDirection::Inbound,
            agent_width_mm: 0,
            base_priority: 10,
            emergency: false,
            dist_to_door_mm: 100,
        };
        assert_eq!(
            arbiter.request_passage(DoorwayId(1), zero_width_req),
            Err(DoorClearanceError::InvalidAgentWidth)
        );

        let oversized_req = DoorPassageRequest {
            agent_width_mm: 2_000,
            ..zero_width_req
        };
        assert_eq!(
            arbiter.request_passage(DoorwayId(1), oversized_req),
            Ok(DoorClearanceDecision::DeniedInsufficientWidth {
                required_width_mm: 2_000,
                door_width_mm: 1_800,
            })
        );
    }

    #[test]
    fn width_clearance_with_lateral_margin_enforces_exact_capacity() {
        let mut arbiter = NavDoorClearanceReservationArbiter::new();
        assert!(
            arbiter
                .register_doorway(DoorwayId(7), standard_door_config())
                .is_ok()
        );

        // Doorway width = 1800mm, lateral margin = 200mm.
        // Agent 1 (800mm) -> used 800mm.
        // Agent 2 (800mm) -> used 800 + 200 + 800 = 1800mm (fits exactly).
        // Agent 3 (100mm) -> would need 1800 + 200 + 100 = 2100mm (queued).
        let mk_req = |id: u64, width: u32| DoorPassageRequest {
            agent_id: NavAgentId(id),
            direction: DoorTraversalDirection::Inbound,
            agent_width_mm: width,
            base_priority: 10,
            emergency: false,
            dist_to_door_mm: 500,
        };

        assert_eq!(
            arbiter.request_passage(DoorwayId(7), mk_req(1, 800)),
            Ok(DoorClearanceDecision::Granted {
                lease_expires_tick: 10,
                preempted_count: 0,
            })
        );
        assert_eq!(
            arbiter.request_passage(DoorwayId(7), mk_req(2, 800)),
            Ok(DoorClearanceDecision::Granted {
                lease_expires_tick: 10,
                preempted_count: 0,
            })
        );
        assert_eq!(
            arbiter.request_passage(DoorwayId(7), mk_req(3, 100)),
            Ok(DoorClearanceDecision::Queued {
                position: 0,
                yield_for_opposite: false,
            })
        );

        let status = arbiter.doorway_status(DoorwayId(7));
        assert_eq!(
            status.map(|s| (s.used_width_mm, s.available_width_mm)),
            Some((1_800, 0))
        );
    }
}
