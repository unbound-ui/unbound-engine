use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_elevator_platform_boarding_scheduler.v1";

/// Deterministic identifier for a registered elevator or moving platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ElevatorPlatformId(pub u64);

/// Deterministic identifier for a stop/floor served by a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformStopId(pub u32);

/// Definition of a single stop along a platform's 1D millimeter track/shaft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlatformStopSpec {
    /// Logical stop identifier (must be unique within the platform).
    pub stop_id: PlatformStopId,
    /// Quantized coordinate along the platform axis in millimeters (must be unique per platform).
    pub position_mm: i64,
    /// Minimum door-open dwell duration at this stop in integer ticks.
    pub min_dwell_ticks: u64,
}

impl PlatformStopSpec {
    /// Creates a new platform stop specification.
    #[must_use]
    pub const fn new(stop_id: PlatformStopId, position_mm: i64, min_dwell_ticks: u64) -> Self {
        Self {
            stop_id,
            position_mm,
            min_dwell_ticks,
        }
    }
}

/// Configuration for registering a deterministic elevator or moving platform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevatorPlatformConfig {
    /// Stops served by this platform (must contain at least 2 stops with unique IDs and positions).
    pub stops: Vec<PlatformStopSpec>,
    /// Initial stop where the platform starts idle with doors closed.
    pub initial_stop_id: PlatformStopId,
    /// Maximum passenger load capacity in integer slots (must be `>= 1`).
    pub max_capacity_slots: u32,
    /// Platform travel speed in millimeters per tick (must be `>= 1`).
    pub travel_speed_mm_per_tick: u32,
    /// Duration in ticks required to transition doors from closed to open (must be `>= 1`).
    pub door_opening_ticks: u64,
    /// Duration in ticks required to transition doors from open to closed (must be `>= 1`).
    pub door_closing_ticks: u64,
    /// Default safe boarding/alighting window duration in ticks while doors are open (must be `>= 1`).
    pub boarding_window_ticks: u64,
    /// Maximum ticks an agent may hold a granted boarding reservation before auto-release (must be `>= 1`).
    pub boarding_timeout_ticks: u64,
    /// Anti-starvation age weight added to effective priority per waiting tick.
    pub starvation_age_weight_per_tick: u32,
    /// Optional hard anti-starvation threshold in waiting ticks (`0` disables hard override).
    pub starvation_override_ticks: u64,
    /// Maximum number of queued agents allowed per platform (`0` = unlimited).
    pub max_wait_queue_len: usize,
}

/// Current travel direction of a platform along its millimeter axis.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformTravelDirection {
    #[default]
    Idle,
    Ascending,
    Descending,
}

impl PlatformTravelDirection {
    const fn tag(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Ascending => 1,
            Self::Descending => 2,
        }
    }
}

/// Safety-window state machine for platform doors and motion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlatformDoorPhase {
    /// Doors are locked closed and the platform is stationary with no active dispatch.
    ClosedIdle,
    /// Doors are locked closed and the platform is moving toward its target stop.
    Moving,
    /// Platform has arrived at a stop and doors are opening (boarding/alighting not yet permitted).
    DoorOpening { remaining_ticks: u64 },
    /// Doors are fully open; boarding and alighting are permitted within the safety window.
    BoardingOpen { remaining_ticks: u64 },
    /// Doors are closing; new boarding confirmations are rejected until the next open window.
    DoorClosing { remaining_ticks: u64 },
}

impl PlatformDoorPhase {
    /// Returns `true` only when the door is in the safe open boarding/alighting window.
    #[must_use]
    pub const fn is_boarding_safe(self) -> bool {
        matches!(self, Self::BoardingOpen { .. })
    }

    fn hash_into(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::ClosedIdle => {
                hasher.update(&[1]);
            }
            Self::Moving => {
                hasher.update(&[2]);
            }
            Self::DoorOpening { remaining_ticks } => {
                hasher.update(&[3]);
                hasher.update(&remaining_ticks.to_le_bytes());
            }
            Self::BoardingOpen { remaining_ticks } => {
                hasher.update(&[4]);
                hasher.update(&remaining_ticks.to_le_bytes());
            }
            Self::DoorClosing { remaining_ticks } => {
                hasher.update(&[5]);
                hasher.update(&remaining_ticks.to_le_bytes());
            }
        }
    }
}

/// Request submitted by an agent to call and board a platform from an origin stop to a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BoardingCallRequest {
    pub agent_id: NavAgentId,
    pub origin_stop_id: PlatformStopId,
    pub destination_stop_id: PlatformStopId,
    pub required_slots: u32,
    pub base_priority: u32,
}

impl BoardingCallRequest {
    /// Creates a new boarding call request.
    #[must_use]
    pub const fn new(
        agent_id: NavAgentId,
        origin_stop_id: PlatformStopId,
        destination_stop_id: PlatformStopId,
        required_slots: u32,
        base_priority: u32,
    ) -> Self {
        Self {
            agent_id,
            origin_stop_id,
            destination_stop_id,
            required_slots,
            base_priority,
        }
    }
}

/// Immediate scheduling decision returned when an agent requests boarding on a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoardingDecision {
    /// Agent was immediately granted a boarding slot because the platform is open at the origin stop.
    GrantedBoarding {
        platform_id: ElevatorPlatformId,
        stop_id: PlatformStopId,
        reserved_slots: u32,
        boarding_deadline_tick: u64,
    },
    /// Agent was placed in the deterministic wait queue for its origin stop.
    Queued {
        platform_id: ElevatorPlatformId,
        origin_stop_id: PlatformStopId,
        queue_position: usize,
        waiting_for_capacity: bool,
    },
    /// Agent's required slot count exceeds the platform's maximum capacity.
    DeniedExceedsCapacity {
        required_slots: u32,
        max_capacity_slots: u32,
    },
    /// Platform wait queue has reached its configured maximum length.
    DeniedQueueFull { max_queue_len: usize },
}

/// Lifecycle phase of an agent tracked by `NavElevatorPlatformBoardingScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BoardingAgentPhase {
    /// Waiting at the origin stop for platform arrival or capacity.
    Queued,
    /// Holds a reserved load slot while the platform is in `BoardingOpen` at the origin stop.
    BoardingReserved { boarding_deadline_tick: u64 },
    /// Confirmed onboard and riding toward the destination stop.
    Onboard,
}

impl BoardingAgentPhase {
    fn hash_into(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Queued => {
                hasher.update(&[1]);
            }
            Self::BoardingReserved {
                boarding_deadline_tick,
            } => {
                hasher.update(&[2]);
                hasher.update(&boarding_deadline_tick.to_le_bytes());
            }
            Self::Onboard => {
                hasher.update(&[3]);
            }
        }
    }
}

/// Read-only snapshot of an agent's current boarding/riding state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardingAgentSnapshot {
    pub agent_id: NavAgentId,
    pub platform_id: ElevatorPlatformId,
    pub origin_stop_id: PlatformStopId,
    pub destination_stop_id: PlatformStopId,
    pub required_slots: u32,
    pub base_priority: u32,
    pub enqueued_tick: u64,
    pub effective_priority: u64,
    pub phase: BoardingAgentPhase,
}

/// Read-only status snapshot of a registered platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformStatusSnapshot {
    pub platform_id: ElevatorPlatformId,
    pub position_mm: i64,
    pub current_stop_id: Option<PlatformStopId>,
    pub target_stop_id: Option<PlatformStopId>,
    pub direction: PlatformTravelDirection,
    pub door_phase: PlatformDoorPhase,
    pub max_capacity_slots: u32,
    pub onboard_slots: u32,
    pub reserved_boarding_slots: u32,
    pub available_slots: u32,
    pub onboard_agent_count: usize,
    pub reserved_agent_count: usize,
    pub queued_agent_count: usize,
}

/// Outcome returned when canceling an agent's active call, reservation, or onboard ride.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoardingCancelOutcome {
    pub platform_id: ElevatorPlatformId,
    pub previous_phase: BoardingAgentPhase,
    pub released_slots: u32,
}

/// Deterministic summary emitted after stepping the scheduler by one or more ticks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElevatorBoardingTickReport {
    pub ticks_advanced: u64,
    pub current_tick: u64,
    pub arrived_stops: Vec<(ElevatorPlatformId, PlatformStopId)>,
    pub granted_boardings: Vec<(ElevatorPlatformId, NavAgentId)>,
    pub timed_out_boardings: Vec<(ElevatorPlatformId, NavAgentId)>,
    pub auto_alighted_agents: Vec<(ElevatorPlatformId, NavAgentId)>,
}

/// Cumulative deterministic metrics across all registered platforms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ElevatorBoardingStats {
    pub total_requests: u64,
    pub total_grants: u64,
    pub total_boardings_confirmed: u64,
    pub total_alightings_completed: u64,
    pub total_boarding_timeouts: u64,
    pub total_cancellations: u64,
    pub total_stop_arrivals: u64,
}

/// Validation and runtime errors returned by `NavElevatorPlatformBoardingScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElevatorBoardingError {
    DuplicatePlatform(ElevatorPlatformId),
    PlatformNotFound(ElevatorPlatformId),
    PlatformInUse(ElevatorPlatformId),
    InsufficientStops {
        platform_id: ElevatorPlatformId,
        stop_count: usize,
    },
    DuplicateStopId {
        platform_id: ElevatorPlatformId,
        stop_id: PlatformStopId,
    },
    DuplicateStopPosition {
        platform_id: ElevatorPlatformId,
        position_mm: i64,
    },
    InvalidInitialStop {
        platform_id: ElevatorPlatformId,
        stop_id: PlatformStopId,
    },
    InvalidConfigParameter {
        platform_id: ElevatorPlatformId,
        field: &'static str,
    },
    StopNotFound {
        platform_id: ElevatorPlatformId,
        stop_id: PlatformStopId,
    },
    SameOriginAndDestination {
        stop_id: PlatformStopId,
    },
    ZeroRequiredSlots(NavAgentId),
    DuplicateAgent(NavAgentId),
    AgentNotFound(NavAgentId),
    AgentNotReserved(NavAgentId),
    AgentNotOnboard(NavAgentId),
    BoardingWindowClosed {
        platform_id: ElevatorPlatformId,
        door_phase: PlatformDoorPhase,
    },
    WrongPlatformStop {
        platform_id: ElevatorPlatformId,
        expected_stop_id: PlatformStopId,
        current_stop_id: Option<PlatformStopId>,
    },
}

impl fmt::Display for ElevatorBoardingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePlatform(id) => {
                write!(f, "elevator platform {} is already registered", id.0)
            }
            Self::PlatformNotFound(id) => {
                write!(f, "elevator platform {} is not registered", id.0)
            }
            Self::PlatformInUse(id) => {
                write!(
                    f,
                    "elevator platform {} cannot be unregistered while agents are active or queued",
                    id.0
                )
            }
            Self::InsufficientStops {
                platform_id,
                stop_count,
            } => write!(
                f,
                "elevator platform {} requires at least 2 stops, got {}",
                platform_id.0, stop_count
            ),
            Self::DuplicateStopId {
                platform_id,
                stop_id,
            } => write!(
                f,
                "elevator platform {} has duplicate stop id {}",
                platform_id.0, stop_id.0
            ),
            Self::DuplicateStopPosition {
                platform_id,
                position_mm,
            } => write!(
                f,
                "elevator platform {} has duplicate stop position {}mm",
                platform_id.0, position_mm
            ),
            Self::InvalidInitialStop {
                platform_id,
                stop_id,
            } => write!(
                f,
                "elevator platform {} initial stop {} does not exist",
                platform_id.0, stop_id.0
            ),
            Self::InvalidConfigParameter { platform_id, field } => write!(
                f,
                "elevator platform {} has invalid zero value for config field '{}'",
                platform_id.0, field
            ),
            Self::StopNotFound {
                platform_id,
                stop_id,
            } => write!(
                f,
                "stop {} does not exist on elevator platform {}",
                stop_id.0, platform_id.0
            ),
            Self::SameOriginAndDestination { stop_id } => write!(
                f,
                "origin stop and destination stop cannot both be {}",
                stop_id.0
            ),
            Self::ZeroRequiredSlots(agent_id) => {
                write!(f, "agent {} must request at least 1 load slot", agent_id.0)
            }
            Self::DuplicateAgent(agent_id) => {
                write!(
                    f,
                    "agent {} already has an active elevator request",
                    agent_id.0
                )
            }
            Self::AgentNotFound(agent_id) => {
                write!(
                    f,
                    "agent {} is not tracked by the elevator scheduler",
                    agent_id.0
                )
            }
            Self::AgentNotReserved(agent_id) => {
                write!(
                    f,
                    "agent {} does not hold an active boarding reservation",
                    agent_id.0
                )
            }
            Self::AgentNotOnboard(agent_id) => {
                write!(
                    f,
                    "agent {} is not currently onboard a platform",
                    agent_id.0
                )
            }
            Self::BoardingWindowClosed {
                platform_id,
                door_phase,
            } => write!(
                f,
                "elevator platform {} door is not in BoardingOpen safety window ({door_phase:?})",
                platform_id.0
            ),
            Self::WrongPlatformStop {
                platform_id,
                expected_stop_id,
                current_stop_id,
            } => write!(
                f,
                "elevator platform {} is at {:?}, expected stop {}",
                platform_id.0, current_stop_id, expected_stop_id.0
            ),
        }
    }
}

impl std::error::Error for ElevatorBoardingError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AgentRecord {
    agent_id: NavAgentId,
    origin_stop_id: PlatformStopId,
    destination_stop_id: PlatformStopId,
    required_slots: u32,
    base_priority: u32,
    enqueued_tick: u64,
    phase: BoardingAgentPhase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlatformState {
    platform_id: ElevatorPlatformId,
    config: ElevatorPlatformConfig,
    /// Stops sorted strictly ascending by `position_mm`.
    sorted_stops: Vec<PlatformStopSpec>,
    stop_lookup: BTreeMap<PlatformStopId, PlatformStopSpec>,
    position_mm: i64,
    current_stop_id: Option<PlatformStopId>,
    target_stop_id: Option<PlatformStopId>,
    direction: PlatformTravelDirection,
    door_phase: PlatformDoorPhase,
    /// Minimum dwell ticks remaining before early door closing is permitted.
    min_dwell_remaining_ticks: u64,
    onboard_slots: u32,
    reserved_boarding_slots: u32,
    agents: BTreeMap<NavAgentId, AgentRecord>,
}

impl PlatformState {
    fn available_slots(&self) -> u32 {
        self.config.max_capacity_slots.saturating_sub(
            self.onboard_slots
                .saturating_add(self.reserved_boarding_slots),
        )
    }

    fn queued_count(&self) -> usize {
        self.agents
            .values()
            .filter(|a| a.phase == BoardingAgentPhase::Queued)
            .count()
    }

    fn effective_priority(&self, record: &AgentRecord, current_tick: u64) -> u64 {
        let wait_ticks = current_tick.saturating_sub(record.enqueued_tick);
        u64::from(record.base_priority).saturating_add(
            wait_ticks.saturating_mul(u64::from(self.config.starvation_age_weight_per_tick)),
        )
    }

    fn is_starving(&self, record: &AgentRecord, current_tick: u64) -> bool {
        if self.config.starvation_override_ticks == 0 {
            return false;
        }
        current_tick.saturating_sub(record.enqueued_tick) >= self.config.starvation_override_ticks
    }

    fn request_direction(
        &self,
        origin: PlatformStopId,
        destination: PlatformStopId,
    ) -> PlatformTravelDirection {
        let origin_pos = self.stop_lookup.get(&origin).map_or(0, |s| s.position_mm);
        let dest_pos = self
            .stop_lookup
            .get(&destination)
            .map_or(0, |s| s.position_mm);
        if dest_pos > origin_pos {
            PlatformTravelDirection::Ascending
        } else if dest_pos < origin_pos {
            PlatformTravelDirection::Descending
        } else {
            PlatformTravelDirection::Idle
        }
    }

    fn has_onboard_alighting_at(&self, stop_id: PlatformStopId) -> bool {
        self.agents
            .values()
            .any(|a| a.phase == BoardingAgentPhase::Onboard && a.destination_stop_id == stop_id)
    }

    fn has_reserved_boarding_at(&self, stop_id: PlatformStopId) -> bool {
        self.agents.values().any(|a| {
            matches!(a.phase, BoardingAgentPhase::BoardingReserved { .. })
                && a.origin_stop_id == stop_id
        })
    }

    /// Ordered queue of waiting agents at `stop_id`, highest effective priority first.
    fn ordered_waiters_at(&self, stop_id: PlatformStopId, current_tick: u64) -> Vec<NavAgentId> {
        let mut waiters: Vec<(bool, u64, u64, NavAgentId)> = self
            .agents
            .values()
            .filter(|a| a.phase == BoardingAgentPhase::Queued && a.origin_stop_id == stop_id)
            .map(|a| {
                (
                    self.is_starving(a, current_tick),
                    self.effective_priority(a, current_tick),
                    a.enqueued_tick,
                    a.agent_id,
                )
            })
            .collect();

        waiters.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| a.2.cmp(&b.2))
                .then_with(|| a.3.cmp(&b.3))
        });

        waiters.into_iter().map(|(_, _, _, id)| id).collect()
    }

    /// Attempts to grant boarding slots to queued agents waiting at `stop_id` while doors are open.
    fn grant_boarding_slots_at_stop(
        &mut self,
        stop_id: PlatformStopId,
        current_tick: u64,
        stats: &mut ElevatorBoardingStats,
    ) -> Vec<NavAgentId> {
        if !self.door_phase.is_boarding_safe() || self.current_stop_id != Some(stop_id) {
            return Vec::new();
        }

        let ordered = self.ordered_waiters_at(stop_id, current_tick);
        let mut granted = Vec::new();
        let deadline = current_tick.saturating_add(self.config.boarding_timeout_ticks);

        for agent_id in ordered {
            let Some(record) = self.agents.get(&agent_id).copied() else {
                continue;
            };
            if record.phase != BoardingAgentPhase::Queued {
                continue;
            }
            if record.required_slots <= self.available_slots() {
                if let Some(entry) = self.agents.get_mut(&agent_id) {
                    entry.phase = BoardingAgentPhase::BoardingReserved {
                        boarding_deadline_tick: deadline,
                    };
                }
                self.reserved_boarding_slots = self
                    .reserved_boarding_slots
                    .saturating_add(record.required_slots);
                stats.total_grants = stats.total_grants.saturating_add(1);
                granted.push(agent_id);
            }
        }
        granted
    }

    /// Selects the next destination stop using direction-priority (LOOK) with anti-starvation aging.
    fn select_next_target_stop(
        &self,
        current_tick: u64,
    ) -> Option<(PlatformStopId, PlatformTravelDirection)> {
        let mut onboard_stops: BTreeSet<PlatformStopId> = BTreeSet::new();
        for a in self.agents.values() {
            if a.phase == BoardingAgentPhase::Onboard {
                onboard_stops.insert(a.destination_stop_id);
            }
        }

        // Collect queued stops that can be served (either capacity exists or no onboard passengers).
        let can_board_any = self.available_slots() > 0;
        let mut queued_stop_metrics: BTreeMap<PlatformStopId, (bool, u64, u64)> = BTreeMap::new();
        for a in self.agents.values() {
            if a.phase != BoardingAgentPhase::Queued {
                continue;
            }
            if !can_board_any && !onboard_stops.is_empty() {
                // Full platform must deliver onboard passengers first to free slots.
                continue;
            }
            let starving = self.is_starving(a, current_tick);
            let eff = self.effective_priority(a, current_tick);
            let entry = queued_stop_metrics.entry(a.origin_stop_id).or_insert((
                starving,
                eff,
                a.enqueued_tick,
            ));
            if (starving, eff, u64::MAX - a.enqueued_tick) > (entry.0, entry.1, u64::MAX - entry.2)
            {
                *entry = (starving, eff, a.enqueued_tick);
            }
        }

        // 1. Hard anti-starvation override: if any waiting stop reached starvation threshold and
        //    has capacity (or platform is empty), prioritize the highest-urgency starving stop.
        let mut starving_candidates: Vec<(PlatformStopId, u64, u64, u64)> = queued_stop_metrics
            .iter()
            .filter_map(|(&stop_id, &(starving, eff, enqueued_tick))| {
                if !starving {
                    return None;
                }
                let stop_pos = self.stop_lookup.get(&stop_id)?.position_mm;
                let dist = self.position_mm.abs_diff(stop_pos);
                Some((stop_id, eff, enqueued_tick, dist))
            })
            .collect();
        if !starving_candidates.is_empty() {
            starving_candidates.sort_by(|a, b| {
                b.1.cmp(&a.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
                    .then_with(|| a.0.cmp(&b.0))
            });
            let chosen = starving_candidates[0].0;
            let chosen_pos = self
                .stop_lookup
                .get(&chosen)
                .map_or(self.position_mm, |s| s.position_mm);
            let dir = direction_between(self.position_mm, chosen_pos);
            return Some((chosen, dir));
        }

        // Build unified candidate stop set.
        let mut candidate_stops: BTreeSet<PlatformStopId> = onboard_stops;
        for &stop_id in queued_stop_metrics.keys() {
            candidate_stops.insert(stop_id);
        }
        if candidate_stops.is_empty() {
            return None;
        }

        // If a candidate is right at the current position, serve it immediately.
        if let Some(cur_id) = self.current_stop_id
            && candidate_stops.contains(&cur_id)
        {
            return Some((cur_id, self.direction));
        }

        // 2. Direction-priority LOOK scan when already traveling Ascending or Descending.
        let pick_nearest_in_dir = |dir: PlatformTravelDirection| -> Option<PlatformStopId> {
            let mut best: Option<(u64, PlatformStopId)> = None;
            for &stop_id in &candidate_stops {
                let Some(spec) = self.stop_lookup.get(&stop_id) else {
                    continue;
                };
                let matches_dir = match dir {
                    PlatformTravelDirection::Ascending => spec.position_mm > self.position_mm,
                    PlatformTravelDirection::Descending => spec.position_mm < self.position_mm,
                    PlatformTravelDirection::Idle => false,
                };
                if !matches_dir {
                    continue;
                }
                let dist = self.position_mm.abs_diff(spec.position_mm);
                let cand = (dist, stop_id);
                if best.is_none_or(|b| cand < b) {
                    best = Some(cand);
                }
            }
            best.map(|(_, id)| id)
        };

        match self.direction {
            PlatformTravelDirection::Ascending => {
                if let Some(stop_id) = pick_nearest_in_dir(PlatformTravelDirection::Ascending) {
                    return Some((stop_id, PlatformTravelDirection::Ascending));
                }
                if let Some(stop_id) = pick_nearest_in_dir(PlatformTravelDirection::Descending) {
                    return Some((stop_id, PlatformTravelDirection::Descending));
                }
            }
            PlatformTravelDirection::Descending => {
                if let Some(stop_id) = pick_nearest_in_dir(PlatformTravelDirection::Descending) {
                    return Some((stop_id, PlatformTravelDirection::Descending));
                }
                if let Some(stop_id) = pick_nearest_in_dir(PlatformTravelDirection::Ascending) {
                    return Some((stop_id, PlatformTravelDirection::Ascending));
                }
            }
            PlatformTravelDirection::Idle => {
                // When idle, rank candidate stops by age-weighted effective priority, then nearest
                // distance, then lowest stop ID for deterministic tie-breaking.
                let mut scored: Vec<(u64, u64, PlatformStopId)> = candidate_stops
                    .iter()
                    .filter_map(|&stop_id| {
                        let spec = self.stop_lookup.get(&stop_id)?;
                        let dist = self.position_mm.abs_diff(spec.position_mm);
                        let eff = queued_stop_metrics
                            .get(&stop_id)
                            .map_or(u64::MAX / 2, |&(_, eff, _)| eff);
                        Some((eff, dist, stop_id))
                    })
                    .collect();
                scored.sort_by(|a, b| {
                    b.0.cmp(&a.0)
                        .then_with(|| a.1.cmp(&b.1))
                        .then_with(|| a.2.cmp(&b.2))
                });
                if let Some(&(_, _, chosen)) = scored.first() {
                    let chosen_pos = self
                        .stop_lookup
                        .get(&chosen)
                        .map_or(self.position_mm, |s| s.position_mm);
                    return Some((chosen, direction_between(self.position_mm, chosen_pos)));
                }
            }
        }

        None
    }

    fn begin_door_opening(&mut self, stop_id: PlatformStopId) {
        self.current_stop_id = Some(stop_id);
        self.target_stop_id = None;
        self.door_phase = PlatformDoorPhase::DoorOpening {
            remaining_ticks: self.config.door_opening_ticks,
        };
    }

    fn begin_boarding_open(
        &mut self,
        stop_id: PlatformStopId,
        current_tick: u64,
        stats: &mut ElevatorBoardingStats,
    ) -> Vec<NavAgentId> {
        let stop_dwell = self
            .stop_lookup
            .get(&stop_id)
            .map_or(0, |s| s.min_dwell_ticks);
        let window_ticks = self.config.boarding_window_ticks.max(stop_dwell);
        self.door_phase = PlatformDoorPhase::BoardingOpen {
            remaining_ticks: window_ticks,
        };
        self.min_dwell_remaining_ticks = stop_dwell;
        self.grant_boarding_slots_at_stop(stop_id, current_tick, stats)
    }

    fn status_snapshot(&self) -> PlatformStatusSnapshot {
        let mut onboard_agent_count = 0_usize;
        let mut reserved_agent_count = 0_usize;
        let mut queued_agent_count = 0_usize;
        for a in self.agents.values() {
            match a.phase {
                BoardingAgentPhase::Onboard => onboard_agent_count += 1,
                BoardingAgentPhase::BoardingReserved { .. } => reserved_agent_count += 1,
                BoardingAgentPhase::Queued => queued_agent_count += 1,
            }
        }
        PlatformStatusSnapshot {
            platform_id: self.platform_id,
            position_mm: self.position_mm,
            current_stop_id: self.current_stop_id,
            target_stop_id: self.target_stop_id,
            direction: self.direction,
            door_phase: self.door_phase,
            max_capacity_slots: self.config.max_capacity_slots,
            onboard_slots: self.onboard_slots,
            reserved_boarding_slots: self.reserved_boarding_slots,
            available_slots: self.available_slots(),
            onboard_agent_count,
            reserved_agent_count,
            queued_agent_count,
        }
    }
}

const fn direction_between(from_mm: i64, to_mm: i64) -> PlatformTravelDirection {
    if to_mm > from_mm {
        PlatformTravelDirection::Ascending
    } else if to_mm < from_mm {
        PlatformTravelDirection::Descending
    } else {
        PlatformTravelDirection::Idle
    }
}

#[derive(Debug, Clone)]
struct NavElevatorPlatformBoardingSchedulerPieSnapshot {
    current_tick: u64,
    platforms: BTreeMap<ElevatorPlatformId, PlatformState>,
    agent_platform_index: BTreeMap<NavAgentId, ElevatorPlatformId>,
    stats: ElevatorBoardingStats,
}

/// Pure-integer deterministic elevator and moving-platform boarding reservation scheduler.
///
/// Supports multiple registered platforms and stops, direction-priority (LOOK) dispatch with
/// anti-starvation age weighting, capacity-slot reservation with overflow queuing, safe
/// door-opening/boarding/closing state machine, automatic boarding-timeout release, and
/// cancellation cleanup.
#[derive(Debug, Clone)]
pub struct NavElevatorPlatformBoardingScheduler {
    current_tick: u64,
    platforms: BTreeMap<ElevatorPlatformId, PlatformState>,
    agent_platform_index: BTreeMap<NavAgentId, ElevatorPlatformId>,
    stats: ElevatorBoardingStats,
    pie_snapshot: Option<Box<NavElevatorPlatformBoardingSchedulerPieSnapshot>>,
}

impl Default for NavElevatorPlatformBoardingScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl NavElevatorPlatformBoardingScheduler {
    /// Creates an empty scheduler starting at tick `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            current_tick: 0,
            platforms: BTreeMap::new(),
            agent_platform_index: BTreeMap::new(),
            stats: ElevatorBoardingStats::default(),
            pie_snapshot: None,
        }
    }

    /// Returns the current integer simulation tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the number of registered platforms.
    #[must_use]
    pub fn platform_count(&self) -> usize {
        self.platforms.len()
    }

    /// Returns the total number of currently tracked agents across all platforms.
    #[must_use]
    pub fn tracked_agent_count(&self) -> usize {
        self.agent_platform_index.len()
    }

    /// Returns cumulative scheduler statistics.
    #[must_use]
    pub const fn stats(&self) -> ElevatorBoardingStats {
        self.stats
    }

    /// Registers a new elevator or moving platform after validating its stops and parameters.
    pub fn register_platform(
        &mut self,
        platform_id: ElevatorPlatformId,
        config: ElevatorPlatformConfig,
    ) -> Result<(), ElevatorBoardingError> {
        if self.platforms.contains_key(&platform_id) {
            return Err(ElevatorBoardingError::DuplicatePlatform(platform_id));
        }
        if config.stops.len() < 2 {
            return Err(ElevatorBoardingError::InsufficientStops {
                platform_id,
                stop_count: config.stops.len(),
            });
        }
        if config.max_capacity_slots == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "max_capacity_slots",
            });
        }
        if config.travel_speed_mm_per_tick == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "travel_speed_mm_per_tick",
            });
        }
        if config.door_opening_ticks == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "door_opening_ticks",
            });
        }
        if config.door_closing_ticks == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "door_closing_ticks",
            });
        }
        if config.boarding_window_ticks == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "boarding_window_ticks",
            });
        }
        if config.boarding_timeout_ticks == 0 {
            return Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id,
                field: "boarding_timeout_ticks",
            });
        }

        let mut stop_lookup = BTreeMap::new();
        let mut seen_positions = BTreeSet::new();
        for &stop in &config.stops {
            if stop_lookup.insert(stop.stop_id, stop).is_some() {
                return Err(ElevatorBoardingError::DuplicateStopId {
                    platform_id,
                    stop_id: stop.stop_id,
                });
            }
            if !seen_positions.insert(stop.position_mm) {
                return Err(ElevatorBoardingError::DuplicateStopPosition {
                    platform_id,
                    position_mm: stop.position_mm,
                });
            }
        }

        let initial_stop = *stop_lookup.get(&config.initial_stop_id).ok_or(
            ElevatorBoardingError::InvalidInitialStop {
                platform_id,
                stop_id: config.initial_stop_id,
            },
        )?;

        let mut sorted_stops = config.stops.clone();
        sorted_stops.sort_by_key(|s| (s.position_mm, s.stop_id));

        let mut normalized_config = config;
        normalized_config.stops = sorted_stops.clone();

        let state = PlatformState {
            platform_id,
            config: normalized_config,
            sorted_stops,
            stop_lookup,
            position_mm: initial_stop.position_mm,
            current_stop_id: Some(initial_stop.stop_id),
            target_stop_id: None,
            direction: PlatformTravelDirection::Idle,
            door_phase: PlatformDoorPhase::ClosedIdle,
            min_dwell_remaining_ticks: 0,
            onboard_slots: 0,
            reserved_boarding_slots: 0,
            agents: BTreeMap::new(),
        };
        self.platforms.insert(platform_id, state);
        Ok(())
    }

    /// Unregisters a platform if no agents are currently onboard, reserved, or queued on it.
    pub fn unregister_platform(
        &mut self,
        platform_id: ElevatorPlatformId,
    ) -> Result<(), ElevatorBoardingError> {
        let Some(platform) = self.platforms.get(&platform_id) else {
            return Err(ElevatorBoardingError::PlatformNotFound(platform_id));
        };
        if !platform.agents.is_empty() {
            return Err(ElevatorBoardingError::PlatformInUse(platform_id));
        }
        let _ = self.platforms.remove(&platform_id);
        Ok(())
    }

    /// Returns a status snapshot for the specified platform.
    #[must_use]
    pub fn platform_status(
        &self,
        platform_id: ElevatorPlatformId,
    ) -> Option<PlatformStatusSnapshot> {
        self.platforms
            .get(&platform_id)
            .map(PlatformState::status_snapshot)
    }

    /// Returns a snapshot of an agent's current boarding/riding state.
    #[must_use]
    pub fn agent_status(&self, agent_id: NavAgentId) -> Option<BoardingAgentSnapshot> {
        let platform_id = *self.agent_platform_index.get(&agent_id)?;
        let platform = self.platforms.get(&platform_id)?;
        let record = platform.agents.get(&agent_id)?;
        Some(BoardingAgentSnapshot {
            agent_id: record.agent_id,
            platform_id,
            origin_stop_id: record.origin_stop_id,
            destination_stop_id: record.destination_stop_id,
            required_slots: record.required_slots,
            base_priority: record.base_priority,
            enqueued_tick: record.enqueued_tick,
            effective_priority: platform.effective_priority(record, self.current_tick),
            phase: record.phase,
        })
    }

    /// Returns the deterministic ordered wait queue at a specific platform stop.
    #[must_use]
    pub fn stop_wait_queue(
        &self,
        platform_id: ElevatorPlatformId,
        stop_id: PlatformStopId,
    ) -> Option<Vec<BoardingAgentSnapshot>> {
        let platform = self.platforms.get(&platform_id)?;
        if !platform.stop_lookup.contains_key(&stop_id) {
            return None;
        }
        let ordered = platform.ordered_waiters_at(stop_id, self.current_tick);
        Some(
            ordered
                .into_iter()
                .filter_map(|id| self.agent_status(id))
                .collect(),
        )
    }

    /// Submits a single boarding call request for a platform.
    pub fn request_boarding(
        &mut self,
        platform_id: ElevatorPlatformId,
        request: BoardingCallRequest,
    ) -> Result<BoardingDecision, ElevatorBoardingError> {
        if request.required_slots == 0 {
            return Err(ElevatorBoardingError::ZeroRequiredSlots(request.agent_id));
        }
        if request.origin_stop_id == request.destination_stop_id {
            return Err(ElevatorBoardingError::SameOriginAndDestination {
                stop_id: request.origin_stop_id,
            });
        }
        if self.agent_platform_index.contains_key(&request.agent_id) {
            return Err(ElevatorBoardingError::DuplicateAgent(request.agent_id));
        }

        let current_tick = self.current_tick;
        let platform = self
            .platforms
            .get_mut(&platform_id)
            .ok_or(ElevatorBoardingError::PlatformNotFound(platform_id))?;

        if !platform.stop_lookup.contains_key(&request.origin_stop_id) {
            return Err(ElevatorBoardingError::StopNotFound {
                platform_id,
                stop_id: request.origin_stop_id,
            });
        }
        if !platform
            .stop_lookup
            .contains_key(&request.destination_stop_id)
        {
            return Err(ElevatorBoardingError::StopNotFound {
                platform_id,
                stop_id: request.destination_stop_id,
            });
        }

        self.stats.total_requests = self.stats.total_requests.saturating_add(1);

        if request.required_slots > platform.config.max_capacity_slots {
            return Ok(BoardingDecision::DeniedExceedsCapacity {
                required_slots: request.required_slots,
                max_capacity_slots: platform.config.max_capacity_slots,
            });
        }

        // Check if immediate boarding grant is permitted right now at this stop.
        let at_origin_open = platform.door_phase.is_boarding_safe()
            && platform.current_stop_id == Some(request.origin_stop_id);
        let fits_now = request.required_slots <= platform.available_slots();
        let no_higher_waiters = platform
            .ordered_waiters_at(request.origin_stop_id, current_tick)
            .is_empty();

        if at_origin_open && fits_now && no_higher_waiters {
            let deadline = current_tick.saturating_add(platform.config.boarding_timeout_ticks);
            let record = AgentRecord {
                agent_id: request.agent_id,
                origin_stop_id: request.origin_stop_id,
                destination_stop_id: request.destination_stop_id,
                required_slots: request.required_slots,
                base_priority: request.base_priority,
                enqueued_tick: current_tick,
                phase: BoardingAgentPhase::BoardingReserved {
                    boarding_deadline_tick: deadline,
                },
            };
            platform.agents.insert(request.agent_id, record);
            platform.reserved_boarding_slots = platform
                .reserved_boarding_slots
                .saturating_add(request.required_slots);
            self.agent_platform_index
                .insert(request.agent_id, platform_id);
            self.stats.total_grants = self.stats.total_grants.saturating_add(1);
            return Ok(BoardingDecision::GrantedBoarding {
                platform_id,
                stop_id: request.origin_stop_id,
                reserved_slots: request.required_slots,
                boarding_deadline_tick: deadline,
            });
        }

        if platform.config.max_wait_queue_len > 0
            && platform.queued_count() >= platform.config.max_wait_queue_len
        {
            return Ok(BoardingDecision::DeniedQueueFull {
                max_queue_len: platform.config.max_wait_queue_len,
            });
        }

        let waiting_for_capacity = at_origin_open && !fits_now;
        let record = AgentRecord {
            agent_id: request.agent_id,
            origin_stop_id: request.origin_stop_id,
            destination_stop_id: request.destination_stop_id,
            required_slots: request.required_slots,
            base_priority: request.base_priority,
            enqueued_tick: current_tick,
            phase: BoardingAgentPhase::Queued,
        };
        platform.agents.insert(request.agent_id, record);
        self.agent_platform_index
            .insert(request.agent_id, platform_id);

        // If platform is ClosedIdle at the agent's origin stop, start opening doors immediately
        // on the next dispatch check; if ClosedIdle elsewhere, schedule dispatch.
        if platform.door_phase == PlatformDoorPhase::ClosedIdle {
            if platform.current_stop_id == Some(request.origin_stop_id) {
                platform.direction =
                    platform.request_direction(request.origin_stop_id, request.destination_stop_id);
                platform.begin_door_opening(request.origin_stop_id);
            } else if let Some((target_stop, dir)) = platform.select_next_target_stop(current_tick)
            {
                platform.target_stop_id = Some(target_stop);
                platform.direction = dir;
                platform.door_phase = PlatformDoorPhase::Moving;
            }
        }

        let ordered = platform.ordered_waiters_at(request.origin_stop_id, current_tick);
        let queue_position = ordered
            .iter()
            .position(|&id| id == request.agent_id)
            .unwrap_or(0);

        Ok(BoardingDecision::Queued {
            platform_id,
            origin_stop_id: request.origin_stop_id,
            queue_position,
            waiting_for_capacity,
        })
    }

    /// Submits a batch of boarding requests in canonical deterministic order independent of slice order.
    pub fn request_boarding_batch(
        &mut self,
        platform_id: ElevatorPlatformId,
        requests: &[BoardingCallRequest],
    ) -> Result<BTreeMap<NavAgentId, BoardingDecision>, ElevatorBoardingError> {
        let mut sorted: Vec<BoardingCallRequest> = requests.to_vec();
        sorted.sort_by(|a, b| {
            b.base_priority
                .cmp(&a.base_priority)
                .then_with(|| a.agent_id.cmp(&b.agent_id))
                .then_with(|| a.origin_stop_id.cmp(&b.origin_stop_id))
                .then_with(|| a.destination_stop_id.cmp(&b.destination_stop_id))
                .then_with(|| a.required_slots.cmp(&b.required_slots))
        });

        let mut decisions = BTreeMap::new();
        for req in sorted {
            let decision = self.request_boarding(platform_id, req)?;
            decisions.insert(req.agent_id, decision);
        }
        Ok(decisions)
    }

    /// Confirms that an agent with a `BoardingReserved` slot has physically boarded the platform
    /// while the door is in the `BoardingOpen` safety window.
    pub fn confirm_boarded(&mut self, agent_id: NavAgentId) -> Result<(), ElevatorBoardingError> {
        let platform_id = *self
            .agent_platform_index
            .get(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        let platform = self
            .platforms
            .get_mut(&platform_id)
            .ok_or(ElevatorBoardingError::PlatformNotFound(platform_id))?;

        let record = *platform
            .agents
            .get(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        if !matches!(record.phase, BoardingAgentPhase::BoardingReserved { .. }) {
            return Err(ElevatorBoardingError::AgentNotReserved(agent_id));
        }
        if !platform.door_phase.is_boarding_safe() {
            return Err(ElevatorBoardingError::BoardingWindowClosed {
                platform_id,
                door_phase: platform.door_phase,
            });
        }
        if platform.current_stop_id != Some(record.origin_stop_id) {
            return Err(ElevatorBoardingError::WrongPlatformStop {
                platform_id,
                expected_stop_id: record.origin_stop_id,
                current_stop_id: platform.current_stop_id,
            });
        }

        if let Some(entry) = platform.agents.get_mut(&agent_id) {
            entry.phase = BoardingAgentPhase::Onboard;
        }
        platform.reserved_boarding_slots = platform
            .reserved_boarding_slots
            .saturating_sub(record.required_slots);
        platform.onboard_slots = platform.onboard_slots.saturating_add(record.required_slots);
        self.stats.total_boardings_confirmed =
            self.stats.total_boardings_confirmed.saturating_add(1);
        Ok(())
    }

    /// Confirms that an onboard agent has alighted at its destination stop during `BoardingOpen`,
    /// immediately freeing its load slots and promoting waiting agents if possible.
    ///
    /// Returns the list of newly granted waiting agents promoted by the freed capacity.
    pub fn confirm_alighted(
        &mut self,
        agent_id: NavAgentId,
    ) -> Result<Vec<NavAgentId>, ElevatorBoardingError> {
        let platform_id = *self
            .agent_platform_index
            .get(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        let current_tick = self.current_tick;
        let platform = self
            .platforms
            .get_mut(&platform_id)
            .ok_or(ElevatorBoardingError::PlatformNotFound(platform_id))?;

        let record = *platform
            .agents
            .get(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        if record.phase != BoardingAgentPhase::Onboard {
            return Err(ElevatorBoardingError::AgentNotOnboard(agent_id));
        }
        if !platform.door_phase.is_boarding_safe() {
            return Err(ElevatorBoardingError::BoardingWindowClosed {
                platform_id,
                door_phase: platform.door_phase,
            });
        }
        if platform.current_stop_id != Some(record.destination_stop_id) {
            return Err(ElevatorBoardingError::WrongPlatformStop {
                platform_id,
                expected_stop_id: record.destination_stop_id,
                current_stop_id: platform.current_stop_id,
            });
        }

        let _ = platform.agents.remove(&agent_id);
        let _ = self.agent_platform_index.remove(&agent_id);
        platform.onboard_slots = platform.onboard_slots.saturating_sub(record.required_slots);
        self.stats.total_alightings_completed =
            self.stats.total_alightings_completed.saturating_add(1);

        let promoted = platform.grant_boarding_slots_at_stop(
            record.destination_stop_id,
            current_tick,
            &mut self.stats,
        );
        Ok(promoted)
    }

    /// Cancels an agent's queued call, reserved boarding slot, or onboard ride and cleans up
    /// capacity/state cleanly. If capacity is freed during `BoardingOpen`, promotes waiting agents.
    pub fn cancel_agent(
        &mut self,
        agent_id: NavAgentId,
    ) -> Result<(BoardingCancelOutcome, Vec<NavAgentId>), ElevatorBoardingError> {
        let platform_id = *self
            .agent_platform_index
            .get(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        let current_tick = self.current_tick;
        let platform = self
            .platforms
            .get_mut(&platform_id)
            .ok_or(ElevatorBoardingError::PlatformNotFound(platform_id))?;

        let record = platform
            .agents
            .remove(&agent_id)
            .ok_or(ElevatorBoardingError::AgentNotFound(agent_id))?;
        let _ = self.agent_platform_index.remove(&agent_id);

        let released_slots = match record.phase {
            BoardingAgentPhase::Queued => 0,
            BoardingAgentPhase::BoardingReserved { .. } => {
                platform.reserved_boarding_slots = platform
                    .reserved_boarding_slots
                    .saturating_sub(record.required_slots);
                record.required_slots
            }
            BoardingAgentPhase::Onboard => {
                platform.onboard_slots =
                    platform.onboard_slots.saturating_sub(record.required_slots);
                record.required_slots
            }
        };

        self.stats.total_cancellations = self.stats.total_cancellations.saturating_add(1);

        let mut promoted = Vec::new();
        if released_slots > 0
            && platform.door_phase.is_boarding_safe()
            && let Some(stop_id) = platform.current_stop_id
        {
            promoted =
                platform.grant_boarding_slots_at_stop(stop_id, current_tick, &mut self.stats);
        }

        // If the platform is moving and no agents remain, clear target and become idle on arrival
        // or immediately if already aligned with a stop.
        if platform.agents.is_empty()
            && platform.door_phase == PlatformDoorPhase::Moving
            && let Some(stop) = platform
                .sorted_stops
                .iter()
                .find(|s| s.position_mm == platform.position_mm)
                .copied()
        {
            platform.current_stop_id = Some(stop.stop_id);
            platform.target_stop_id = None;
            platform.direction = PlatformTravelDirection::Idle;
            platform.door_phase = PlatformDoorPhase::ClosedIdle;
        }

        Ok((
            BoardingCancelOutcome {
                platform_id,
                previous_phase: record.phase,
                released_slots,
            },
            promoted,
        ))
    }

    /// Advances all registered platforms by exactly one deterministic integer tick.
    pub fn step_tick(&mut self) -> ElevatorBoardingTickReport {
        self.current_tick = self.current_tick.saturating_add(1);
        let current_tick = self.current_tick;

        let mut report = ElevatorBoardingTickReport {
            ticks_advanced: 1,
            current_tick,
            ..Default::default()
        };

        let platform_ids: Vec<ElevatorPlatformId> = self.platforms.keys().copied().collect();
        for platform_id in platform_ids {
            let Some(platform) = self.platforms.get_mut(&platform_id) else {
                continue;
            };

            match platform.door_phase {
                PlatformDoorPhase::ClosedIdle => {
                    if let Some((target_stop, dir)) = platform.select_next_target_stop(current_tick)
                    {
                        if platform.current_stop_id == Some(target_stop) {
                            platform.direction = dir;
                            platform.begin_door_opening(target_stop);
                        } else {
                            platform.target_stop_id = Some(target_stop);
                            platform.direction = dir;
                            platform.door_phase = PlatformDoorPhase::Moving;
                        }
                    } else {
                        platform.direction = PlatformTravelDirection::Idle;
                    }
                }
                PlatformDoorPhase::Moving => {
                    // Re-evaluate target in case a closer on-the-way stop or starving stop appeared.
                    if let Some((best_stop, best_dir)) =
                        platform.select_next_target_stop(current_tick)
                    {
                        platform.target_stop_id = Some(best_stop);
                        if best_dir != PlatformTravelDirection::Idle {
                            platform.direction = best_dir;
                        }
                    }

                    let Some(target_stop_id) = platform.target_stop_id else {
                        platform.direction = PlatformTravelDirection::Idle;
                        platform.door_phase = PlatformDoorPhase::ClosedIdle;
                        continue;
                    };
                    let Some(target_spec) = platform.stop_lookup.get(&target_stop_id).copied()
                    else {
                        platform.target_stop_id = None;
                        platform.direction = PlatformTravelDirection::Idle;
                        platform.door_phase = PlatformDoorPhase::ClosedIdle;
                        continue;
                    };

                    let speed = i64::from(platform.config.travel_speed_mm_per_tick);
                    let delta = target_spec.position_mm.saturating_sub(platform.position_mm);
                    if delta.abs() <= speed {
                        platform.position_mm = target_spec.position_mm;
                        platform.current_stop_id = Some(target_stop_id);
                        platform.target_stop_id = None;
                        self.stats.total_stop_arrivals =
                            self.stats.total_stop_arrivals.saturating_add(1);
                        report.arrived_stops.push((platform_id, target_stop_id));
                        platform.begin_door_opening(target_stop_id);
                    } else {
                        platform.current_stop_id = None;
                        if delta > 0 {
                            platform.position_mm = platform.position_mm.saturating_add(speed);
                            platform.direction = PlatformTravelDirection::Ascending;
                        } else {
                            platform.position_mm = platform.position_mm.saturating_sub(speed);
                            platform.direction = PlatformTravelDirection::Descending;
                        }
                    }
                }
                PlatformDoorPhase::DoorOpening { remaining_ticks } => {
                    let next_rem = remaining_ticks.saturating_sub(1);
                    if next_rem == 0 {
                        if let Some(stop_id) = platform.current_stop_id {
                            let granted = platform.begin_boarding_open(
                                stop_id,
                                current_tick,
                                &mut self.stats,
                            );
                            for agent_id in granted {
                                report.granted_boardings.push((platform_id, agent_id));
                            }
                        } else {
                            platform.door_phase = PlatformDoorPhase::ClosedIdle;
                        }
                    } else {
                        platform.door_phase = PlatformDoorPhase::DoorOpening {
                            remaining_ticks: next_rem,
                        };
                    }
                }
                PlatformDoorPhase::BoardingOpen { remaining_ticks } => {
                    let stop_id = platform.current_stop_id;

                    // 1. Auto-release expired boarding reservations.
                    let timed_out: Vec<(NavAgentId, u32)> = platform
                        .agents
                        .values()
                        .filter_map(|a| match a.phase {
                            BoardingAgentPhase::BoardingReserved {
                                boarding_deadline_tick,
                            } if current_tick >= boarding_deadline_tick => {
                                Some((a.agent_id, a.required_slots))
                            }
                            _ => None,
                        })
                        .collect();

                    for (agent_id, slots) in timed_out {
                        let _ = platform.agents.remove(&agent_id);
                        let _ = self.agent_platform_index.remove(&agent_id);
                        platform.reserved_boarding_slots =
                            platform.reserved_boarding_slots.saturating_sub(slots);
                        self.stats.total_boarding_timeouts =
                            self.stats.total_boarding_timeouts.saturating_add(1);
                        report.timed_out_boardings.push((platform_id, agent_id));
                    }

                    // 2. Promote waiting agents at this stop into any available slots.
                    if let Some(sid) = stop_id {
                        let granted = platform.grant_boarding_slots_at_stop(
                            sid,
                            current_tick,
                            &mut self.stats,
                        );
                        for agent_id in granted {
                            report.granted_boardings.push((platform_id, agent_id));
                        }
                    }

                    platform.min_dwell_remaining_ticks =
                        platform.min_dwell_remaining_ticks.saturating_sub(1);
                    let next_rem = remaining_ticks.saturating_sub(1);

                    // 3. Check if boarding window ends (either expired or everyone finished & min dwell met).
                    let pending_alighting =
                        stop_id.is_some_and(|sid| platform.has_onboard_alighting_at(sid));
                    let pending_reserved =
                        stop_id.is_some_and(|sid| platform.has_reserved_boarding_at(sid));
                    let can_close_early = platform.min_dwell_remaining_ticks == 0
                        && !pending_alighting
                        && !pending_reserved;

                    if next_rem == 0 || can_close_early {
                        // Any onboard passengers whose destination is this stop auto-alight safely
                        // before doors close, and any remaining unconfirmed reservations expire.
                        if let Some(sid) = stop_id {
                            let auto_alight: Vec<(NavAgentId, u32)> = platform
                                .agents
                                .values()
                                .filter(|a| {
                                    a.phase == BoardingAgentPhase::Onboard
                                        && a.destination_stop_id == sid
                                })
                                .map(|a| (a.agent_id, a.required_slots))
                                .collect();
                            for (agent_id, slots) in auto_alight {
                                let _ = platform.agents.remove(&agent_id);
                                let _ = self.agent_platform_index.remove(&agent_id);
                                platform.onboard_slots =
                                    platform.onboard_slots.saturating_sub(slots);
                                self.stats.total_alightings_completed =
                                    self.stats.total_alightings_completed.saturating_add(1);
                                report.auto_alighted_agents.push((platform_id, agent_id));
                            }

                            let unconfirmed_reserved: Vec<(NavAgentId, u32)> = platform
                                .agents
                                .values()
                                .filter(|a| {
                                    matches!(a.phase, BoardingAgentPhase::BoardingReserved { .. })
                                        && a.origin_stop_id == sid
                                })
                                .map(|a| (a.agent_id, a.required_slots))
                                .collect();
                            for (agent_id, slots) in unconfirmed_reserved {
                                let _ = platform.agents.remove(&agent_id);
                                let _ = self.agent_platform_index.remove(&agent_id);
                                platform.reserved_boarding_slots =
                                    platform.reserved_boarding_slots.saturating_sub(slots);
                                self.stats.total_boarding_timeouts =
                                    self.stats.total_boarding_timeouts.saturating_add(1);
                                report.timed_out_boardings.push((platform_id, agent_id));
                            }
                        }

                        platform.door_phase = PlatformDoorPhase::DoorClosing {
                            remaining_ticks: platform.config.door_closing_ticks,
                        };
                    } else {
                        platform.door_phase = PlatformDoorPhase::BoardingOpen {
                            remaining_ticks: next_rem,
                        };
                    }
                }
                PlatformDoorPhase::DoorClosing { remaining_ticks } => {
                    let next_rem = remaining_ticks.saturating_sub(1);
                    if next_rem == 0 {
                        if let Some((target_stop, dir)) =
                            platform.select_next_target_stop(current_tick)
                        {
                            if platform.current_stop_id == Some(target_stop) {
                                platform.direction = dir;
                                platform.begin_door_opening(target_stop);
                            } else {
                                platform.target_stop_id = Some(target_stop);
                                platform.direction = dir;
                                platform.door_phase = PlatformDoorPhase::Moving;
                            }
                        } else {
                            platform.target_stop_id = None;
                            platform.direction = PlatformTravelDirection::Idle;
                            platform.door_phase = PlatformDoorPhase::ClosedIdle;
                        }
                    } else {
                        platform.door_phase = PlatformDoorPhase::DoorClosing {
                            remaining_ticks: next_rem,
                        };
                    }
                }
            }
        }

        report
    }

    /// Advances the scheduler by `delta_ticks` deterministic integer ticks.
    pub fn step_ticks(&mut self, delta_ticks: u64) -> ElevatorBoardingTickReport {
        let mut combined = ElevatorBoardingTickReport {
            ticks_advanced: 0,
            current_tick: self.current_tick,
            ..Default::default()
        };
        for _ in 0..delta_ticks {
            let step = self.step_tick();
            combined.ticks_advanced = combined.ticks_advanced.saturating_add(step.ticks_advanced);
            combined.current_tick = step.current_tick;
            combined.arrived_stops.extend(step.arrived_stops);
            combined.granted_boardings.extend(step.granted_boardings);
            combined
                .timed_out_boardings
                .extend(step.timed_out_boardings);
            combined
                .auto_alighted_agents
                .extend(step.auto_alighted_agents);
        }
        combined
    }

    /// Computes a domain-separated deterministic `blake3` digest over all live scheduler state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_tick.to_le_bytes());

        hasher.update(&self.stats.total_requests.to_le_bytes());
        hasher.update(&self.stats.total_grants.to_le_bytes());
        hasher.update(&self.stats.total_boardings_confirmed.to_le_bytes());
        hasher.update(&self.stats.total_alightings_completed.to_le_bytes());
        hasher.update(&self.stats.total_boarding_timeouts.to_le_bytes());
        hasher.update(&self.stats.total_cancellations.to_le_bytes());
        hasher.update(&self.stats.total_stop_arrivals.to_le_bytes());

        hasher.update(&(self.platforms.len() as u64).to_le_bytes());
        for (platform_id, p) in &self.platforms {
            hasher.update(&platform_id.0.to_le_bytes());
            hasher.update(&p.config.initial_stop_id.0.to_le_bytes());
            hasher.update(&p.config.max_capacity_slots.to_le_bytes());
            hasher.update(&p.config.travel_speed_mm_per_tick.to_le_bytes());
            hasher.update(&p.config.door_opening_ticks.to_le_bytes());
            hasher.update(&p.config.door_closing_ticks.to_le_bytes());
            hasher.update(&p.config.boarding_window_ticks.to_le_bytes());
            hasher.update(&p.config.boarding_timeout_ticks.to_le_bytes());
            hasher.update(&p.config.starvation_age_weight_per_tick.to_le_bytes());
            hasher.update(&p.config.starvation_override_ticks.to_le_bytes());
            hasher.update(&(p.config.max_wait_queue_len as u64).to_le_bytes());

            hasher.update(&(p.sorted_stops.len() as u64).to_le_bytes());
            for stop in &p.sorted_stops {
                hasher.update(&stop.stop_id.0.to_le_bytes());
                hasher.update(&stop.position_mm.to_le_bytes());
                hasher.update(&stop.min_dwell_ticks.to_le_bytes());
            }

            hasher.update(&p.position_mm.to_le_bytes());
            hash_opt_stop(p.current_stop_id, &mut hasher);
            hash_opt_stop(p.target_stop_id, &mut hasher);
            hasher.update(&[p.direction.tag()]);
            p.door_phase.hash_into(&mut hasher);
            hasher.update(&p.min_dwell_remaining_ticks.to_le_bytes());
            hasher.update(&p.onboard_slots.to_le_bytes());
            hasher.update(&p.reserved_boarding_slots.to_le_bytes());

            hasher.update(&(p.agents.len() as u64).to_le_bytes());
            for (agent_id, a) in &p.agents {
                hasher.update(&agent_id.0.to_le_bytes());
                hasher.update(&a.origin_stop_id.0.to_le_bytes());
                hasher.update(&a.destination_stop_id.0.to_le_bytes());
                hasher.update(&a.required_slots.to_le_bytes());
                hasher.update(&a.base_priority.to_le_bytes());
                hasher.update(&a.enqueued_tick.to_le_bytes());
                a.phase.hash_into(&mut hasher);
            }
        }

        *hasher.finalize().as_bytes()
    }

    /// Alias of [`Self::state_digest`] matching `PieParticipant::state_hash`.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.platforms.clear();
        self.agent_platform_index.clear();
        self.stats = ElevatorBoardingStats::default();
    }
}

fn hash_opt_stop(stop: Option<PlatformStopId>, hasher: &mut blake3::Hasher) {
    match stop {
        None => {
            hasher.update(&[0]);
        }
        Some(id) => {
            hasher.update(&[1]);
            hasher.update(&id.0.to_le_bytes());
        }
    }
}

impl PieParticipant for NavElevatorPlatformBoardingScheduler {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_elevator_platform_boarding_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavElevatorPlatformBoardingSchedulerPieSnapshot {
            current_tick: self.current_tick,
            platforms: self.platforms.clone(),
            agent_platform_index: self.agent_platform_index.clone(),
            stats: self.stats,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.platforms = snapshot.platforms;
            self.agent_platform_index = snapshot.agent_platform_index;
            self.stats = snapshot.stats;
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

    fn sample_config(max_capacity_slots: u32) -> ElevatorPlatformConfig {
        ElevatorPlatformConfig {
            stops: vec![
                PlatformStopSpec::new(PlatformStopId(1), 0, 2),
                PlatformStopSpec::new(PlatformStopId(2), 4_000, 2),
                PlatformStopSpec::new(PlatformStopId(3), 8_000, 2),
            ],
            initial_stop_id: PlatformStopId(1),
            max_capacity_slots,
            travel_speed_mm_per_tick: 2_000,
            door_opening_ticks: 2,
            door_closing_ticks: 2,
            boarding_window_ticks: 5,
            boarding_timeout_ticks: 3,
            starvation_age_weight_per_tick: 5,
            starvation_override_ticks: 15,
            max_wait_queue_len: 0,
        }
    }

    #[test]
    fn platform_registration_validates_stops_and_parameters() {
        let mut sched = NavElevatorPlatformBoardingScheduler::new();
        let mut bad_stops = sample_config(2);
        bad_stops.stops.truncate(1);
        assert_eq!(
            sched.register_platform(ElevatorPlatformId(1), bad_stops),
            Err(ElevatorBoardingError::InsufficientStops {
                platform_id: ElevatorPlatformId(1),
                stop_count: 1,
            })
        );

        let mut dup_pos = sample_config(2);
        dup_pos.stops[1].position_mm = 0;
        assert_eq!(
            sched.register_platform(ElevatorPlatformId(1), dup_pos),
            Err(ElevatorBoardingError::DuplicateStopPosition {
                platform_id: ElevatorPlatformId(1),
                position_mm: 0,
            })
        );

        let mut zero_cap = sample_config(0);
        zero_cap.max_capacity_slots = 0;
        assert_eq!(
            sched.register_platform(ElevatorPlatformId(1), zero_cap),
            Err(ElevatorBoardingError::InvalidConfigParameter {
                platform_id: ElevatorPlatformId(1),
                field: "max_capacity_slots",
            })
        );

        assert!(
            sched
                .register_platform(ElevatorPlatformId(1), sample_config(2))
                .is_ok()
        );
        assert_eq!(
            sched.register_platform(ElevatorPlatformId(1), sample_config(2)),
            Err(ElevatorBoardingError::DuplicatePlatform(
                ElevatorPlatformId(1)
            ))
        );
    }

    #[test]
    fn door_window_safety_blocks_boarding_when_closed_and_allows_when_open() {
        let mut sched = NavElevatorPlatformBoardingScheduler::new();
        let pid = ElevatorPlatformId(10);
        assert!(sched.register_platform(pid, sample_config(2)).is_ok());

        let dec = sched.request_boarding(
            pid,
            BoardingCallRequest::new(NavAgentId(1), PlatformStopId(1), PlatformStopId(2), 1, 10),
        );
        assert!(matches!(dec, Ok(BoardingDecision::Queued { .. })));

        // Platform transitions ClosedIdle -> DoorOpening(2). Boarding must be rejected while opening.
        assert_eq!(
            sched.confirm_boarded(NavAgentId(1)),
            Err(ElevatorBoardingError::AgentNotReserved(NavAgentId(1)))
        );

        // After 2 ticks, doors reach BoardingOpen and agent 1 is granted a boarding slot.
        let r1 = sched.step_tick();
        assert!(r1.granted_boardings.is_empty());
        let r2 = sched.step_tick();
        assert_eq!(r2.granted_boardings, vec![(pid, NavAgentId(1))]);
        assert!(sched.confirm_boarded(NavAgentId(1)).is_ok());
        assert_eq!(
            sched.agent_status(NavAgentId(1)).map(|a| a.phase),
            Some(BoardingAgentPhase::Onboard)
        );
    }

    #[test]
    fn boarding_timeout_auto_releases_and_promotes_waiting_agent() {
        let mut sched = NavElevatorPlatformBoardingScheduler::new();
        let pid = ElevatorPlatformId(20);
        assert!(sched.register_platform(pid, sample_config(1)).is_ok());

        assert!(
            sched
                .request_boarding(
                    pid,
                    BoardingCallRequest::new(
                        NavAgentId(1),
                        PlatformStopId(1),
                        PlatformStopId(2),
                        1,
                        20,
                    ),
                )
                .is_ok()
        );
        assert!(
            sched
                .request_boarding(
                    pid,
                    BoardingCallRequest::new(
                        NavAgentId(2),
                        PlatformStopId(1),
                        PlatformStopId(2),
                        1,
                        10,
                    ),
                )
                .is_ok()
        );

        // 2 ticks to open doors -> agent 1 gets the single slot with timeout=3 (deadline tick 5).
        let open_rep = sched.step_ticks(2);
        assert_eq!(open_rep.granted_boardings, vec![(pid, NavAgentId(1))]);
        assert_eq!(
            sched.agent_status(NavAgentId(2)).map(|a| a.phase),
            Some(BoardingAgentPhase::Queued)
        );

        // Agent 1 never confirms; at tick 5 it times out and agent 2 is promoted automatically.
        let timeout_rep = sched.step_ticks(3);
        assert_eq!(timeout_rep.timed_out_boardings, vec![(pid, NavAgentId(1))]);
        assert_eq!(timeout_rep.granted_boardings, vec![(pid, NavAgentId(2))]);
        assert_eq!(sched.agent_status(NavAgentId(1)), None);
        assert!(matches!(
            sched.agent_status(NavAgentId(2)).map(|a| a.phase),
            Some(BoardingAgentPhase::BoardingReserved { .. })
        ));
    }
}
