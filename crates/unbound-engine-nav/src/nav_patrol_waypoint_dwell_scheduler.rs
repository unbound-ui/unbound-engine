use std::collections::{BTreeMap, VecDeque};
use std::fmt;

use unbound_engine_core::PieParticipant;

pub use crate::nav_congestion_reroute_planner::NavAgentId;

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.nav_patrol_waypoint_dwell_scheduler.v1";

/// Default maximum number of transition events retained in the deterministic ring log.
pub const DEFAULT_PATROL_DWELL_EVENT_LOG_CAPACITY: usize = 4_096;

/// Deterministic identifier for a registered patrol dwell route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatrolDwellRouteId(pub u64);

/// Pure integer 3D position in millimeters for deterministic waypoint distance checks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatrolPointMm {
    pub x_mm: i64,
    pub y_mm: i64,
    pub z_mm: i64,
}

impl PatrolPointMm {
    /// Creates a new millimeter-quantized 3D point.
    #[must_use]
    pub const fn new(x_mm: i64, y_mm: i64, z_mm: i64) -> Self {
        Self { x_mm, y_mm, z_mm }
    }

    /// Computes exact squared Euclidean distance in `mm^2` using `i128` without floating-point ops.
    #[must_use]
    pub const fn distance_squared_mm(self, other: Self) -> u128 {
        let dx = (self.x_mm as i128) - (other.x_mm as i128);
        let dy = (self.y_mm as i128) - (other.y_mm as i128);
        let dz = (self.z_mm as i128) - (other.z_mm as i128);
        (dx * dx + dy * dy + dz * dz) as u128
    }

    /// Returns `true` if `self` is within `radius_mm` (inclusive) of `other`.
    #[must_use]
    pub const fn is_within_radius_mm(self, other: Self, radius_mm: i64) -> bool {
        if radius_mm < 0 {
            return false;
        }
        let r = radius_mm as u128;
        self.distance_squared_mm(other) <= r * r
    }
}

/// Traversal mode for a patrol dwell route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolDwellMode {
    /// Wraps continuously around the waypoint list.
    Loop,
    /// Reverses traversal direction when reaching either endpoint.
    PingPong,
    /// Traverses the route once and stops in `Completed` after the final waypoint dwell.
    Once,
}

impl PatrolDwellMode {
    const fn tag(self) -> u8 {
        match self {
            Self::Loop => 1,
            Self::PingPong => 2,
            Self::Once => 3,
        }
    }
}

/// Traversal direction along a patrol route's ordered waypoints.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolDwellDirection {
    #[default]
    Forward,
    Backward,
}

impl PatrolDwellDirection {
    /// Returns the opposite traversal direction.
    #[must_use]
    pub const fn reversed(self) -> Self {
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

/// Reason why an agent's patrol schedule was interrupted/suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolInterruptReason {
    /// Agent entered an alert/investigation state.
    Alert,
    /// Agent engaged in active combat.
    Combat,
    /// Domain-specific custom interrupt code.
    Custom(u32),
}

impl PatrolInterruptReason {
    fn hash_into(self, hasher: &mut blake3::Hasher) {
        match self {
            Self::Alert => {
                hasher.update(&[1]);
            }
            Self::Combat => {
                hasher.update(&[2]);
            }
            Self::Custom(code) => {
                hasher.update(&[3]);
                hasher.update(&code.to_le_bytes());
            }
        }
    }
}

/// Strategy applied when resuming a suspended patrolling agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolResumePolicy {
    /// Resumes the exact saved phase and remaining dwell ticks on the current waypoint.
    ContinueCurrentWaypoint,
    /// Resumes at the current waypoint with its dwell timer reset to the waypoint's full duration.
    ResetDwellTimer,
}

impl PatrolResumePolicy {
    const fn tag(self) -> u8 {
        match self {
            Self::ContinueCurrentWaypoint => 1,
            Self::ResetDwellTimer => 2,
        }
    }
}

/// Lifecycle phase of a scheduled patrolling agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolDwellPhase {
    /// Moving toward the current target waypoint.
    Moving,
    /// Dwelling at the current waypoint until `remaining_dwell_ticks` reaches zero.
    Dwelling,
    /// Temporarily suspended due to an alert, combat, or custom interrupt.
    Suspended,
    /// Finished a `Once` route and no longer advancing.
    Completed,
}

impl PatrolDwellPhase {
    const fn tag(self) -> u8 {
        match self {
            Self::Moving => 1,
            Self::Dwelling => 2,
            Self::Suspended => 3,
            Self::Completed => 4,
        }
    }
}

/// Single waypoint definition with an independent integer dwell duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatrolDwellWaypoint {
    /// Stable logical waypoint identifier within the route.
    pub waypoint_id: u32,
    /// Quantized world-space position in millimeters.
    pub position_mm: PatrolPointMm,
    /// Independent dwell duration in integer simulation ticks (`0` = immediate pass-through).
    pub dwell_ticks: u64,
    /// Arrival acceptance radius in millimeters (must be `>= 0`).
    pub arrival_radius_mm: i64,
}

impl PatrolDwellWaypoint {
    /// Constructs a waypoint definition with explicit coordinates, dwell duration, and arrival radius.
    #[must_use]
    pub const fn new(
        waypoint_id: u32,
        position_mm: PatrolPointMm,
        dwell_ticks: u64,
        arrival_radius_mm: i64,
    ) -> Self {
        Self {
            waypoint_id,
            position_mm,
            dwell_ticks,
            arrival_radius_mm,
        }
    }
}

/// Ordered patrol route with traversal mode and per-waypoint dwell durations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatrolDwellRoute {
    pub id: PatrolDwellRouteId,
    pub mode: PatrolDwellMode,
    pub waypoints: Vec<PatrolDwellWaypoint>,
}

impl PatrolDwellRoute {
    /// Constructs a new patrol dwell route.
    #[must_use]
    pub fn new(
        id: PatrolDwellRouteId,
        mode: PatrolDwellMode,
        waypoints: Vec<PatrolDwellWaypoint>,
    ) -> Self {
        Self {
            id,
            mode,
            waypoints,
        }
    }
}

/// Saved patrol state captured when an agent is suspended by an interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatrolSuspensionState {
    pub reason: PatrolInterruptReason,
    pub interrupted_tick: u64,
    pub saved_phase: PatrolDwellPhase,
    pub saved_remaining_dwell_ticks: u64,
}

/// Per-agent deterministic patrol schedule state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatrolDwellAgentState {
    pub agent_id: NavAgentId,
    pub route_id: PatrolDwellRouteId,
    pub waypoint_index: usize,
    pub direction: PatrolDwellDirection,
    pub phase: PatrolDwellPhase,
    pub remaining_dwell_ticks: u64,
    pub completed_dwell_count: u64,
    pub waypoints_visited: u64,
    pub suspension: Option<PatrolSuspensionState>,
}

/// Deterministic state transition event kind recorded by `NavPatrolWaypointDwellScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatrolDwellEventKind {
    Assigned {
        direction: PatrolDwellDirection,
    },
    ArrivedWaypoint {
        waypoint_id: u32,
        dwell_ticks: u64,
    },
    DwellStarted {
        waypoint_id: u32,
        duration_ticks: u64,
    },
    DwellCompleted {
        waypoint_id: u32,
    },
    WaypointAdvanced {
        from_index: usize,
        to_index: usize,
        direction: PatrolDwellDirection,
    },
    DirectionReversed {
        new_direction: PatrolDwellDirection,
    },
    PatrolCompleted {
        final_waypoint_index: usize,
    },
    Suspended {
        reason: PatrolInterruptReason,
        saved_phase: PatrolDwellPhase,
        remaining_dwell_ticks: u64,
    },
    InterruptUpdated {
        from: PatrolInterruptReason,
        to: PatrolInterruptReason,
    },
    Resumed {
        policy: PatrolResumePolicy,
        resumed_phase: PatrolDwellPhase,
        remaining_dwell_ticks: u64,
    },
}

/// Timestamped, monotonically sequenced deterministic transition event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatrolDwellEvent {
    pub seq: u64,
    pub tick: u64,
    pub agent_id: NavAgentId,
    pub route_id: PatrolDwellRouteId,
    pub waypoint_index: usize,
    pub kind: PatrolDwellEventKind,
}

/// Summary report returned after advancing the scheduler by one or more ticks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PatrolDwellTickReport {
    pub ticks_advanced: u64,
    pub current_tick: u64,
    pub dwells_completed: u64,
    pub waypoints_advanced: u64,
    pub patrols_completed: u64,
}

/// Validation and runtime errors returned by `NavPatrolWaypointDwellScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatrolDwellError {
    EmptyRoute(PatrolDwellRouteId),
    NegativeArrivalRadius {
        route_id: PatrolDwellRouteId,
        waypoint_index: usize,
        arrival_radius_mm: i64,
    },
    DuplicateRoute(PatrolDwellRouteId),
    RouteNotFound(PatrolDwellRouteId),
    RouteInUse(PatrolDwellRouteId),
    InvalidStartWaypoint {
        route_id: PatrolDwellRouteId,
        start_index: usize,
        waypoint_count: usize,
    },
    AgentNotFound(NavAgentId),
    AgentNotMoving(NavAgentId),
    AgentNotSuspended(NavAgentId),
    AgentAlreadyCompleted(NavAgentId),
}

impl fmt::Display for PatrolDwellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyRoute(route_id) => {
                write!(
                    f,
                    "patrol route {} must contain at least one waypoint",
                    route_id.0
                )
            }
            Self::NegativeArrivalRadius {
                route_id,
                waypoint_index,
                arrival_radius_mm,
            } => write!(
                f,
                "patrol route {} waypoint {} has negative arrival_radius_mm ({})",
                route_id.0, waypoint_index, arrival_radius_mm
            ),
            Self::DuplicateRoute(route_id) => {
                write!(f, "patrol route {} is already registered", route_id.0)
            }
            Self::RouteNotFound(route_id) => {
                write!(f, "patrol route {} is not registered", route_id.0)
            }
            Self::RouteInUse(route_id) => {
                write!(
                    f,
                    "patrol route {} cannot be removed while agents are assigned",
                    route_id.0
                )
            }
            Self::InvalidStartWaypoint {
                route_id,
                start_index,
                waypoint_count,
            } => write!(
                f,
                "start waypoint index {} out of bounds for patrol route {} (len {})",
                start_index, route_id.0, waypoint_count
            ),
            Self::AgentNotFound(agent_id) => {
                write!(f, "patrol agent {} is not registered", agent_id.0)
            }
            Self::AgentNotMoving(agent_id) => {
                write!(f, "patrol agent {} is not currently moving", agent_id.0)
            }
            Self::AgentNotSuspended(agent_id) => {
                write!(f, "patrol agent {} is not currently suspended", agent_id.0)
            }
            Self::AgentAlreadyCompleted(agent_id) => {
                write!(
                    f,
                    "patrol agent {} has already completed its route",
                    agent_id.0
                )
            }
        }
    }
}

impl std::error::Error for PatrolDwellError {}

#[derive(Debug, Clone)]
struct NavPatrolWaypointDwellSchedulerPieSnapshot {
    current_tick: u64,
    next_event_seq: u64,
    max_event_log_len: usize,
    routes: BTreeMap<PatrolDwellRouteId, PatrolDwellRoute>,
    agents: BTreeMap<NavAgentId, PatrolDwellAgentState>,
    event_log: VecDeque<PatrolDwellEvent>,
}

/// Pure-integer deterministic patrol waypoint dwell scheduler.
///
/// Manages multi-waypoint patrol routes (`Loop`, `PingPong`, `Once`) with independent per-waypoint
/// dwell timers, alert/combat interrupt suspension and policy-based resumption, a deterministic
/// state-transition event log, full `PieParticipant` snapshot/reset/rollback support, and
/// domain-separated `blake3` state digests.
#[derive(Debug, Clone)]
pub struct NavPatrolWaypointDwellScheduler {
    current_tick: u64,
    next_event_seq: u64,
    max_event_log_len: usize,
    routes: BTreeMap<PatrolDwellRouteId, PatrolDwellRoute>,
    agents: BTreeMap<NavAgentId, PatrolDwellAgentState>,
    event_log: VecDeque<PatrolDwellEvent>,
    pie_snapshot: Option<Box<NavPatrolWaypointDwellSchedulerPieSnapshot>>,
}

impl Default for NavPatrolWaypointDwellScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl NavPatrolWaypointDwellScheduler {
    /// Creates an empty scheduler with the default deterministic event log capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_event_log_capacity(DEFAULT_PATROL_DWELL_EVENT_LOG_CAPACITY)
    }

    /// Creates an empty scheduler with an explicit maximum retained event log capacity.
    ///
    /// A capacity of `0` disables retaining events in memory while still advancing `next_event_seq`.
    #[must_use]
    pub fn with_event_log_capacity(max_event_log_len: usize) -> Self {
        Self {
            current_tick: 0,
            next_event_seq: 0,
            max_event_log_len,
            routes: BTreeMap::new(),
            agents: BTreeMap::new(),
            event_log: VecDeque::new(),
            pie_snapshot: None,
        }
    }

    /// Returns the current integer simulation tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the configured maximum retained event log capacity.
    #[must_use]
    pub const fn max_event_log_len(&self) -> usize {
        self.max_event_log_len
    }

    /// Returns the number of registered patrol routes.
    #[must_use]
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Returns the number of currently tracked patrolling agents.
    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    /// Looks up a registered patrol route by ID.
    #[must_use]
    pub fn route(&self, route_id: PatrolDwellRouteId) -> Option<&PatrolDwellRoute> {
        self.routes.get(&route_id)
    }

    /// Looks up an agent's current patrol schedule state.
    #[must_use]
    pub fn agent_state(&self, agent_id: NavAgentId) -> Option<&PatrolDwellAgentState> {
        self.agents.get(&agent_id)
    }

    /// Returns the current target waypoint for an agent, if the agent is registered.
    #[must_use]
    pub fn current_waypoint(&self, agent_id: NavAgentId) -> Option<PatrolDwellWaypoint> {
        let agent = self.agents.get(&agent_id)?;
        let route = self.routes.get(&agent.route_id)?;
        route.waypoints.get(agent.waypoint_index).copied()
    }

    /// Returns the currently retained deterministic transition events in chronological order.
    #[must_use]
    pub fn events(&self) -> &VecDeque<PatrolDwellEvent> {
        &self.event_log
    }

    /// Returns the number of currently retained transition events.
    #[must_use]
    pub fn event_count(&self) -> usize {
        self.event_log.len()
    }

    /// Drains and returns all retained transition events in chronological order.
    pub fn drain_events(&mut self) -> Vec<PatrolDwellEvent> {
        self.event_log.drain(..).collect()
    }

    /// Clears all retained transition events without resetting the monotonic event sequence counter.
    pub fn clear_events(&mut self) {
        self.event_log.clear();
    }

    /// Registers a new patrol route after validating its waypoints.
    pub fn register_route(&mut self, route: PatrolDwellRoute) -> Result<(), PatrolDwellError> {
        if route.waypoints.is_empty() {
            return Err(PatrolDwellError::EmptyRoute(route.id));
        }
        for (waypoint_index, wp) in route.waypoints.iter().enumerate() {
            if wp.arrival_radius_mm < 0 {
                return Err(PatrolDwellError::NegativeArrivalRadius {
                    route_id: route.id,
                    waypoint_index,
                    arrival_radius_mm: wp.arrival_radius_mm,
                });
            }
        }
        if self.routes.contains_key(&route.id) {
            return Err(PatrolDwellError::DuplicateRoute(route.id));
        }
        self.routes.insert(route.id, route);
        Ok(())
    }

    /// Unregisters a patrol route if no agents are currently assigned to it.
    pub fn unregister_route(
        &mut self,
        route_id: PatrolDwellRouteId,
    ) -> Result<PatrolDwellRoute, PatrolDwellError> {
        if !self.routes.contains_key(&route_id) {
            return Err(PatrolDwellError::RouteNotFound(route_id));
        }
        if self.agents.values().any(|agent| agent.route_id == route_id) {
            return Err(PatrolDwellError::RouteInUse(route_id));
        }
        self.routes
            .remove(&route_id)
            .ok_or(PatrolDwellError::RouteNotFound(route_id))
    }

    /// Assigns (or reassigns) an agent to a registered patrol route starting in `Moving` phase.
    pub fn assign_agent(
        &mut self,
        agent_id: NavAgentId,
        route_id: PatrolDwellRouteId,
        start_index: usize,
        direction: PatrolDwellDirection,
    ) -> Result<(), PatrolDwellError> {
        let waypoint_count = self
            .routes
            .get(&route_id)
            .ok_or(PatrolDwellError::RouteNotFound(route_id))?
            .waypoints
            .len();
        if start_index >= waypoint_count {
            return Err(PatrolDwellError::InvalidStartWaypoint {
                route_id,
                start_index,
                waypoint_count,
            });
        }

        let state = PatrolDwellAgentState {
            agent_id,
            route_id,
            waypoint_index: start_index,
            direction,
            phase: PatrolDwellPhase::Moving,
            remaining_dwell_ticks: 0,
            completed_dwell_count: 0,
            waypoints_visited: 0,
            suspension: None,
        };
        self.agents.insert(agent_id, state);
        self.push_event(
            agent_id,
            route_id,
            start_index,
            PatrolDwellEventKind::Assigned { direction },
        );
        Ok(())
    }

    /// Removes an agent from the scheduler. Returns `true` if the agent existed.
    pub fn unassign_agent(&mut self, agent_id: NavAgentId) -> bool {
        self.agents.remove(&agent_id).is_some()
    }

    /// Reports an agent's quantized position in millimeters; if the agent is `Moving` and within
    /// its target waypoint's `arrival_radius_mm`, triggers waypoint arrival deterministically.
    ///
    /// Returns `Ok(true)` if arrival was triggered, `Ok(false)` otherwise.
    pub fn report_agent_position(
        &mut self,
        agent_id: NavAgentId,
        position_mm: PatrolPointMm,
    ) -> Result<bool, PatrolDwellError> {
        let (phase, target_wp) = {
            let agent = self
                .agents
                .get(&agent_id)
                .ok_or(PatrolDwellError::AgentNotFound(agent_id))?;
            let route = self
                .routes
                .get(&agent.route_id)
                .ok_or(PatrolDwellError::RouteNotFound(agent.route_id))?;
            (agent.phase, route.waypoints[agent.waypoint_index])
        };

        if phase != PatrolDwellPhase::Moving {
            return Ok(false);
        }

        if position_mm.is_within_radius_mm(target_wp.position_mm, target_wp.arrival_radius_mm) {
            self.notify_waypoint_arrived(agent_id)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Notifies the scheduler that a `Moving` agent has reached its current target waypoint.
    ///
    /// - If the waypoint has `dwell_ticks > 0`, transitions into `Dwelling` for `dwell_ticks`.
    /// - If `dwell_ticks == 0`, immediately advances to the next waypoint (or completes for `Once`).
    pub fn notify_waypoint_arrived(
        &mut self,
        agent_id: NavAgentId,
    ) -> Result<(), PatrolDwellError> {
        let (route_id, waypoint_index, waypoint, mode, waypoint_count) = {
            let agent = self
                .agents
                .get(&agent_id)
                .ok_or(PatrolDwellError::AgentNotFound(agent_id))?;
            if agent.phase != PatrolDwellPhase::Moving {
                return Err(PatrolDwellError::AgentNotMoving(agent_id));
            }
            let route = self
                .routes
                .get(&agent.route_id)
                .ok_or(PatrolDwellError::RouteNotFound(agent.route_id))?;
            (
                agent.route_id,
                agent.waypoint_index,
                route.waypoints[agent.waypoint_index],
                route.mode,
                route.waypoints.len(),
            )
        };

        if let Some(agent) = self.agents.get_mut(&agent_id) {
            agent.waypoints_visited = agent.waypoints_visited.saturating_add(1);
        }

        self.push_event(
            agent_id,
            route_id,
            waypoint_index,
            PatrolDwellEventKind::ArrivedWaypoint {
                waypoint_id: waypoint.waypoint_id,
                dwell_ticks: waypoint.dwell_ticks,
            },
        );

        if waypoint.dwell_ticks > 0 {
            if let Some(agent) = self.agents.get_mut(&agent_id) {
                agent.phase = PatrolDwellPhase::Dwelling;
                agent.remaining_dwell_ticks = waypoint.dwell_ticks;
            }
            self.push_event(
                agent_id,
                route_id,
                waypoint_index,
                PatrolDwellEventKind::DwellStarted {
                    waypoint_id: waypoint.waypoint_id,
                    duration_ticks: waypoint.dwell_ticks,
                },
            );
        } else {
            let _ = self.advance_agent_waypoint(agent_id, route_id, mode, waypoint_count);
        }

        Ok(())
    }

    /// Suspends an agent's patrol schedule due to an alert, combat, or custom interrupt.
    ///
    /// If the agent is already `Suspended`, updates the active interrupt reason while preserving
    /// the original saved patrol phase and remaining dwell ticks.
    pub fn interrupt_agent(
        &mut self,
        agent_id: NavAgentId,
        reason: PatrolInterruptReason,
    ) -> Result<(), PatrolDwellError> {
        let (route_id, waypoint_index, phase, remaining_dwell_ticks, existing_suspension) = {
            let agent = self
                .agents
                .get(&agent_id)
                .ok_or(PatrolDwellError::AgentNotFound(agent_id))?;
            (
                agent.route_id,
                agent.waypoint_index,
                agent.phase,
                agent.remaining_dwell_ticks,
                agent.suspension,
            )
        };

        match phase {
            PatrolDwellPhase::Completed => Err(PatrolDwellError::AgentAlreadyCompleted(agent_id)),
            PatrolDwellPhase::Suspended => {
                if let Some(prev) = existing_suspension
                    && prev.reason != reason
                {
                    if let Some(agent) = self.agents.get_mut(&agent_id) {
                        agent.suspension = Some(PatrolSuspensionState {
                            reason,
                            interrupted_tick: self.current_tick,
                            saved_phase: prev.saved_phase,
                            saved_remaining_dwell_ticks: prev.saved_remaining_dwell_ticks,
                        });
                    }
                    self.push_event(
                        agent_id,
                        route_id,
                        waypoint_index,
                        PatrolDwellEventKind::InterruptUpdated {
                            from: prev.reason,
                            to: reason,
                        },
                    );
                }
                Ok(())
            }
            PatrolDwellPhase::Moving | PatrolDwellPhase::Dwelling => {
                if let Some(agent) = self.agents.get_mut(&agent_id) {
                    agent.phase = PatrolDwellPhase::Suspended;
                    agent.suspension = Some(PatrolSuspensionState {
                        reason,
                        interrupted_tick: self.current_tick,
                        saved_phase: phase,
                        saved_remaining_dwell_ticks: remaining_dwell_ticks,
                    });
                }
                self.push_event(
                    agent_id,
                    route_id,
                    waypoint_index,
                    PatrolDwellEventKind::Suspended {
                        reason,
                        saved_phase: phase,
                        remaining_dwell_ticks,
                    },
                );
                Ok(())
            }
        }
    }

    /// Resumes a previously suspended agent according to the specified `PatrolResumePolicy`.
    ///
    /// - `ContinueCurrentWaypoint`: restores the saved `Moving` or `Dwelling` phase and exact
    ///   remaining dwell ticks.
    /// - `ResetDwellTimer`: if suspended during `Dwelling`, resets `remaining_dwell_ticks` to the
    ///   current waypoint's full configured `dwell_ticks` (or advances immediately if `0`); if
    ///   suspended during `Moving`, resumes `Moving` toward the current waypoint.
    pub fn resume_agent(
        &mut self,
        agent_id: NavAgentId,
        policy: PatrolResumePolicy,
    ) -> Result<(), PatrolDwellError> {
        let (route_id, waypoint_index, saved_state, full_dwell_ticks, mode, waypoint_count) = {
            let agent = self
                .agents
                .get(&agent_id)
                .ok_or(PatrolDwellError::AgentNotFound(agent_id))?;
            if agent.phase != PatrolDwellPhase::Suspended {
                return Err(PatrolDwellError::AgentNotSuspended(agent_id));
            }
            let saved = agent
                .suspension
                .ok_or(PatrolDwellError::AgentNotSuspended(agent_id))?;
            let route = self
                .routes
                .get(&agent.route_id)
                .ok_or(PatrolDwellError::RouteNotFound(agent.route_id))?;
            (
                agent.route_id,
                agent.waypoint_index,
                saved,
                route.waypoints[agent.waypoint_index].dwell_ticks,
                route.mode,
                route.waypoints.len(),
            )
        };

        let (resumed_phase, resumed_remaining, advance_immediately) = match policy {
            PatrolResumePolicy::ContinueCurrentWaypoint => {
                let rem = if saved_state.saved_phase == PatrolDwellPhase::Dwelling {
                    saved_state.saved_remaining_dwell_ticks
                } else {
                    0
                };
                let advance = saved_state.saved_phase == PatrolDwellPhase::Dwelling && rem == 0;
                (saved_state.saved_phase, rem, advance)
            }
            PatrolResumePolicy::ResetDwellTimer => match saved_state.saved_phase {
                PatrolDwellPhase::Dwelling => {
                    if full_dwell_ticks > 0 {
                        (PatrolDwellPhase::Dwelling, full_dwell_ticks, false)
                    } else {
                        (PatrolDwellPhase::Moving, 0, true)
                    }
                }
                _ => (PatrolDwellPhase::Moving, 0, false),
            },
        };

        if let Some(agent) = self.agents.get_mut(&agent_id) {
            agent.phase = resumed_phase;
            agent.remaining_dwell_ticks = resumed_remaining;
            agent.suspension = None;
        }

        self.push_event(
            agent_id,
            route_id,
            waypoint_index,
            PatrolDwellEventKind::Resumed {
                policy,
                resumed_phase,
                remaining_dwell_ticks: resumed_remaining,
            },
        );

        if advance_immediately {
            let _ = self.advance_agent_waypoint(agent_id, route_id, mode, waypoint_count);
        }

        Ok(())
    }

    /// Advances the scheduler by exactly one integer simulation tick.
    pub fn step_one_tick(&mut self) -> PatrolDwellTickReport {
        self.current_tick = self.current_tick.saturating_add(1);

        let mut dwells_completed = 0_u64;
        let mut waypoints_advanced = 0_u64;
        let mut patrols_completed = 0_u64;

        let agent_ids: Vec<NavAgentId> = self.agents.keys().copied().collect();
        for agent_id in agent_ids {
            let completed_dwell_info = {
                let Some(agent) = self.agents.get_mut(&agent_id) else {
                    continue;
                };
                if agent.phase != PatrolDwellPhase::Dwelling {
                    continue;
                }
                agent.remaining_dwell_ticks = agent.remaining_dwell_ticks.saturating_sub(1);
                if agent.remaining_dwell_ticks == 0 {
                    agent.completed_dwell_count = agent.completed_dwell_count.saturating_add(1);
                    Some((agent.route_id, agent.waypoint_index))
                } else {
                    None
                }
            };

            if let Some((route_id, waypoint_index)) = completed_dwell_info {
                dwells_completed = dwells_completed.saturating_add(1);
                let Some((waypoint_id, mode, waypoint_count)) =
                    self.routes.get(&route_id).map(|route| {
                        (
                            route.waypoints[waypoint_index].waypoint_id,
                            route.mode,
                            route.waypoints.len(),
                        )
                    })
                else {
                    continue;
                };

                self.push_event(
                    agent_id,
                    route_id,
                    waypoint_index,
                    PatrolDwellEventKind::DwellCompleted { waypoint_id },
                );

                match self.advance_agent_waypoint(agent_id, route_id, mode, waypoint_count) {
                    AdvanceOutcome::Advanced => {
                        waypoints_advanced = waypoints_advanced.saturating_add(1);
                    }
                    AdvanceOutcome::Completed => {
                        patrols_completed = patrols_completed.saturating_add(1);
                    }
                }
            }
        }

        PatrolDwellTickReport {
            ticks_advanced: 1,
            current_tick: self.current_tick,
            dwells_completed,
            waypoints_advanced,
            patrols_completed,
        }
    }

    /// Advances the scheduler by `delta_ticks` deterministic integer ticks.
    pub fn step_ticks(&mut self, delta_ticks: u64) -> PatrolDwellTickReport {
        let mut report = PatrolDwellTickReport {
            ticks_advanced: 0,
            current_tick: self.current_tick,
            dwells_completed: 0,
            waypoints_advanced: 0,
            patrols_completed: 0,
        };
        for _ in 0..delta_ticks {
            let step = self.step_one_tick();
            report.ticks_advanced = report.ticks_advanced.saturating_add(step.ticks_advanced);
            report.current_tick = step.current_tick;
            report.dwells_completed = report
                .dwells_completed
                .saturating_add(step.dwells_completed);
            report.waypoints_advanced = report
                .waypoints_advanced
                .saturating_add(step.waypoints_advanced);
            report.patrols_completed = report
                .patrols_completed
                .saturating_add(step.patrols_completed);
        }
        report
    }

    /// Computes a domain-separated deterministic `blake3` digest over all live scheduler state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        hasher.update(&self.current_tick.to_le_bytes());
        hasher.update(&self.next_event_seq.to_le_bytes());
        hasher.update(&(self.max_event_log_len as u64).to_le_bytes());

        hasher.update(&(self.routes.len() as u64).to_le_bytes());
        for (route_id, route) in &self.routes {
            hasher.update(&route_id.0.to_le_bytes());
            hasher.update(&[route.mode.tag()]);
            hasher.update(&(route.waypoints.len() as u64).to_le_bytes());
            for wp in &route.waypoints {
                hasher.update(&wp.waypoint_id.to_le_bytes());
                hasher.update(&wp.position_mm.x_mm.to_le_bytes());
                hasher.update(&wp.position_mm.y_mm.to_le_bytes());
                hasher.update(&wp.position_mm.z_mm.to_le_bytes());
                hasher.update(&wp.dwell_ticks.to_le_bytes());
                hasher.update(&wp.arrival_radius_mm.to_le_bytes());
            }
        }

        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for (agent_id, agent) in &self.agents {
            hasher.update(&agent_id.0.to_le_bytes());
            hasher.update(&agent.route_id.0.to_le_bytes());
            hasher.update(&(agent.waypoint_index as u64).to_le_bytes());
            hasher.update(&[agent.direction.tag()]);
            hasher.update(&[agent.phase.tag()]);
            hasher.update(&agent.remaining_dwell_ticks.to_le_bytes());
            hasher.update(&agent.completed_dwell_count.to_le_bytes());
            hasher.update(&agent.waypoints_visited.to_le_bytes());
            match agent.suspension {
                None => {
                    hasher.update(&[0]);
                }
                Some(susp) => {
                    hasher.update(&[1]);
                    susp.reason.hash_into(&mut hasher);
                    hasher.update(&susp.interrupted_tick.to_le_bytes());
                    hasher.update(&[susp.saved_phase.tag()]);
                    hasher.update(&susp.saved_remaining_dwell_ticks.to_le_bytes());
                }
            }
        }

        hasher.update(&(self.event_log.len() as u64).to_le_bytes());
        for event in &self.event_log {
            hasher.update(&event.seq.to_le_bytes());
            hasher.update(&event.tick.to_le_bytes());
            hasher.update(&event.agent_id.0.to_le_bytes());
            hasher.update(&event.route_id.0.to_le_bytes());
            hasher.update(&(event.waypoint_index as u64).to_le_bytes());
            hash_event_kind(event.kind, &mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    /// Alias of [`Self::state_digest`] matching `PieParticipant::state_hash`.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn advance_agent_waypoint(
        &mut self,
        agent_id: NavAgentId,
        route_id: PatrolDwellRouteId,
        mode: PatrolDwellMode,
        waypoint_count: usize,
    ) -> AdvanceOutcome {
        let Some((from_index, current_dir)) = self
            .agents
            .get(&agent_id)
            .map(|agent| (agent.waypoint_index, agent.direction))
        else {
            return AdvanceOutcome::Completed;
        };

        let transition = compute_next_waypoint(mode, waypoint_count, from_index, current_dir);
        match transition {
            WaypointTransition::MoveTo {
                next_index,
                next_direction,
                reversed,
            } => {
                if let Some(agent) = self.agents.get_mut(&agent_id) {
                    agent.waypoint_index = next_index;
                    agent.direction = next_direction;
                    agent.phase = PatrolDwellPhase::Moving;
                    agent.remaining_dwell_ticks = 0;
                }
                if reversed {
                    self.push_event(
                        agent_id,
                        route_id,
                        from_index,
                        PatrolDwellEventKind::DirectionReversed {
                            new_direction: next_direction,
                        },
                    );
                }
                self.push_event(
                    agent_id,
                    route_id,
                    next_index,
                    PatrolDwellEventKind::WaypointAdvanced {
                        from_index,
                        to_index: next_index,
                        direction: next_direction,
                    },
                );
                AdvanceOutcome::Advanced
            }
            WaypointTransition::Complete => {
                if let Some(agent) = self.agents.get_mut(&agent_id) {
                    agent.phase = PatrolDwellPhase::Completed;
                    agent.remaining_dwell_ticks = 0;
                }
                self.push_event(
                    agent_id,
                    route_id,
                    from_index,
                    PatrolDwellEventKind::PatrolCompleted {
                        final_waypoint_index: from_index,
                    },
                );
                AdvanceOutcome::Completed
            }
        }
    }

    fn push_event(
        &mut self,
        agent_id: NavAgentId,
        route_id: PatrolDwellRouteId,
        waypoint_index: usize,
        kind: PatrolDwellEventKind,
    ) {
        let seq = self.next_event_seq;
        self.next_event_seq = self.next_event_seq.saturating_add(1);
        if self.max_event_log_len == 0 {
            return;
        }
        while self.event_log.len() >= self.max_event_log_len {
            let _ = self.event_log.pop_front();
        }
        self.event_log.push_back(PatrolDwellEvent {
            seq,
            tick: self.current_tick,
            agent_id,
            route_id,
            waypoint_index,
            kind,
        });
    }

    fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.next_event_seq = 0;
        self.routes.clear();
        self.agents.clear();
        self.event_log.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AdvanceOutcome {
    Advanced,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaypointTransition {
    MoveTo {
        next_index: usize,
        next_direction: PatrolDwellDirection,
        reversed: bool,
    },
    Complete,
}

const fn compute_next_waypoint(
    mode: PatrolDwellMode,
    waypoint_count: usize,
    current_index: usize,
    direction: PatrolDwellDirection,
) -> WaypointTransition {
    if waypoint_count <= 1 {
        return match mode {
            PatrolDwellMode::Once => WaypointTransition::Complete,
            PatrolDwellMode::Loop => WaypointTransition::MoveTo {
                next_index: 0,
                next_direction: direction,
                reversed: false,
            },
            PatrolDwellMode::PingPong => WaypointTransition::MoveTo {
                next_index: 0,
                next_direction: direction.reversed(),
                reversed: true,
            },
        };
    }

    let last = waypoint_count - 1;
    match mode {
        PatrolDwellMode::Loop => {
            let next_index = match direction {
                PatrolDwellDirection::Forward => {
                    if current_index >= last {
                        0
                    } else {
                        current_index + 1
                    }
                }
                PatrolDwellDirection::Backward => {
                    if current_index == 0 {
                        last
                    } else {
                        current_index - 1
                    }
                }
            };
            WaypointTransition::MoveTo {
                next_index,
                next_direction: direction,
                reversed: false,
            }
        }
        PatrolDwellMode::PingPong => match direction {
            PatrolDwellDirection::Forward => {
                if current_index >= last {
                    WaypointTransition::MoveTo {
                        next_index: last - 1,
                        next_direction: PatrolDwellDirection::Backward,
                        reversed: true,
                    }
                } else {
                    WaypointTransition::MoveTo {
                        next_index: current_index + 1,
                        next_direction: PatrolDwellDirection::Forward,
                        reversed: false,
                    }
                }
            }
            PatrolDwellDirection::Backward => {
                if current_index == 0 {
                    WaypointTransition::MoveTo {
                        next_index: 1,
                        next_direction: PatrolDwellDirection::Forward,
                        reversed: true,
                    }
                } else {
                    WaypointTransition::MoveTo {
                        next_index: current_index - 1,
                        next_direction: PatrolDwellDirection::Backward,
                        reversed: false,
                    }
                }
            }
        },
        PatrolDwellMode::Once => match direction {
            PatrolDwellDirection::Forward => {
                if current_index >= last {
                    WaypointTransition::Complete
                } else {
                    WaypointTransition::MoveTo {
                        next_index: current_index + 1,
                        next_direction: PatrolDwellDirection::Forward,
                        reversed: false,
                    }
                }
            }
            PatrolDwellDirection::Backward => {
                if current_index == 0 {
                    WaypointTransition::Complete
                } else {
                    WaypointTransition::MoveTo {
                        next_index: current_index - 1,
                        next_direction: PatrolDwellDirection::Backward,
                        reversed: false,
                    }
                }
            }
        },
    }
}

fn hash_event_kind(kind: PatrolDwellEventKind, hasher: &mut blake3::Hasher) {
    match kind {
        PatrolDwellEventKind::Assigned { direction } => {
            hasher.update(&[1, direction.tag()]);
        }
        PatrolDwellEventKind::ArrivedWaypoint {
            waypoint_id,
            dwell_ticks,
        } => {
            hasher.update(&[2]);
            hasher.update(&waypoint_id.to_le_bytes());
            hasher.update(&dwell_ticks.to_le_bytes());
        }
        PatrolDwellEventKind::DwellStarted {
            waypoint_id,
            duration_ticks,
        } => {
            hasher.update(&[3]);
            hasher.update(&waypoint_id.to_le_bytes());
            hasher.update(&duration_ticks.to_le_bytes());
        }
        PatrolDwellEventKind::DwellCompleted { waypoint_id } => {
            hasher.update(&[4]);
            hasher.update(&waypoint_id.to_le_bytes());
        }
        PatrolDwellEventKind::WaypointAdvanced {
            from_index,
            to_index,
            direction,
        } => {
            hasher.update(&[5]);
            hasher.update(&(from_index as u64).to_le_bytes());
            hasher.update(&(to_index as u64).to_le_bytes());
            hasher.update(&[direction.tag()]);
        }
        PatrolDwellEventKind::DirectionReversed { new_direction } => {
            hasher.update(&[6, new_direction.tag()]);
        }
        PatrolDwellEventKind::PatrolCompleted {
            final_waypoint_index,
        } => {
            hasher.update(&[7]);
            hasher.update(&(final_waypoint_index as u64).to_le_bytes());
        }
        PatrolDwellEventKind::Suspended {
            reason,
            saved_phase,
            remaining_dwell_ticks,
        } => {
            hasher.update(&[8]);
            reason.hash_into(hasher);
            hasher.update(&[saved_phase.tag()]);
            hasher.update(&remaining_dwell_ticks.to_le_bytes());
        }
        PatrolDwellEventKind::InterruptUpdated { from, to } => {
            hasher.update(&[9]);
            from.hash_into(hasher);
            to.hash_into(hasher);
        }
        PatrolDwellEventKind::Resumed {
            policy,
            resumed_phase,
            remaining_dwell_ticks,
        } => {
            hasher.update(&[10, policy.tag(), resumed_phase.tag()]);
            hasher.update(&remaining_dwell_ticks.to_le_bytes());
        }
    }
}

impl PieParticipant for NavPatrolWaypointDwellScheduler {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_patrol_waypoint_dwell_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavPatrolWaypointDwellSchedulerPieSnapshot {
            current_tick: self.current_tick,
            next_event_seq: self.next_event_seq,
            max_event_log_len: self.max_event_log_len,
            routes: self.routes.clone(),
            agents: self.agents.clone(),
            event_log: self.event_log.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.next_event_seq = snapshot.next_event_seq;
            self.max_event_log_len = snapshot.max_event_log_len;
            self.routes = snapshot.routes;
            self.agents = snapshot.agents;
            self.event_log = snapshot.event_log;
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

    fn sample_route(id: u64, mode: PatrolDwellMode, dwells: &[u64]) -> PatrolDwellRoute {
        let waypoints = dwells
            .iter()
            .enumerate()
            .map(|(idx, &dwell)| {
                PatrolDwellWaypoint::new(
                    (idx + 1) as u32,
                    PatrolPointMm::new((idx as i64) * 5_000, 0, 0),
                    dwell,
                    500,
                )
            })
            .collect();
        PatrolDwellRoute::new(PatrolDwellRouteId(id), mode, waypoints)
    }

    #[test]
    fn route_validation_rejects_empty_duplicate_and_negative_radius() {
        let mut sched = NavPatrolWaypointDwellScheduler::new();
        assert_eq!(
            sched.register_route(PatrolDwellRoute::new(
                PatrolDwellRouteId(1),
                PatrolDwellMode::Loop,
                Vec::new(),
            )),
            Err(PatrolDwellError::EmptyRoute(PatrolDwellRouteId(1)))
        );

        let bad_radius = PatrolDwellRoute::new(
            PatrolDwellRouteId(2),
            PatrolDwellMode::Loop,
            vec![PatrolDwellWaypoint::new(
                1,
                PatrolPointMm::new(0, 0, 0),
                5,
                -10,
            )],
        );
        assert_eq!(
            sched.register_route(bad_radius),
            Err(PatrolDwellError::NegativeArrivalRadius {
                route_id: PatrolDwellRouteId(2),
                waypoint_index: 0,
                arrival_radius_mm: -10,
            })
        );

        let valid = sample_route(3, PatrolDwellMode::Loop, &[4, 8]);
        assert!(sched.register_route(valid.clone()).is_ok());
        assert_eq!(
            sched.register_route(valid),
            Err(PatrolDwellError::DuplicateRoute(PatrolDwellRouteId(3)))
        );
    }

    #[test]
    fn loop_mode_advances_with_per_waypoint_dwell_and_wraps() {
        let mut sched = NavPatrolWaypointDwellScheduler::new();
        assert!(
            sched
                .register_route(sample_route(10, PatrolDwellMode::Loop, &[3, 0, 2]))
                .is_ok()
        );
        let agent = NavAgentId(1);
        assert!(
            sched
                .assign_agent(
                    agent,
                    PatrolDwellRouteId(10),
                    0,
                    PatrolDwellDirection::Forward
                )
                .is_ok()
        );

        // Arrive at wp 0 (dwell 3 ticks)
        assert_eq!(
            sched.report_agent_position(agent, PatrolPointMm::new(250, 0, 0)),
            Ok(true)
        );
        let st = sched.agent_state(agent).copied();
        assert_eq!(st.map(|s| s.phase), Some(PatrolDwellPhase::Dwelling));
        assert_eq!(st.map(|s| s.remaining_dwell_ticks), Some(3));

        let r1 = sched.step_ticks(2);
        assert_eq!(r1.dwells_completed, 0);
        assert_eq!(
            sched.agent_state(agent).map(|s| s.remaining_dwell_ticks),
            Some(1)
        );

        let r2 = sched.step_one_tick();
        assert_eq!(r2.dwells_completed, 1);
        assert_eq!(r2.waypoints_advanced, 1);
        assert_eq!(
            sched
                .agent_state(agent)
                .map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 1))
        );

        // Arrive at wp 1 (dwell 0 -> immediate pass-through to wp 2)
        assert!(sched.notify_waypoint_arrived(agent).is_ok());
        assert_eq!(
            sched
                .agent_state(agent)
                .map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 2))
        );

        // Arrive at wp 2 (dwell 2 -> wraps back to wp 0)
        assert!(sched.notify_waypoint_arrived(agent).is_ok());
        let r3 = sched.step_ticks(2);
        assert_eq!(r3.dwells_completed, 1);
        assert_eq!(r3.waypoints_advanced, 1);
        assert_eq!(
            sched
                .agent_state(agent)
                .map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 0))
        );
    }

    #[test]
    fn ping_pong_and_once_modes_follow_exact_endpoint_semantics() {
        let mut sched = NavPatrolWaypointDwellScheduler::new();
        assert!(
            sched
                .register_route(sample_route(20, PatrolDwellMode::PingPong, &[1, 1, 1]))
                .is_ok()
        );
        assert!(
            sched
                .register_route(sample_route(21, PatrolDwellMode::Once, &[1, 2]))
                .is_ok()
        );

        let pp = NavAgentId(10);
        let once = NavAgentId(20);
        assert!(
            sched
                .assign_agent(pp, PatrolDwellRouteId(20), 0, PatrolDwellDirection::Forward)
                .is_ok()
        );
        assert!(
            sched
                .assign_agent(
                    once,
                    PatrolDwellRouteId(21),
                    0,
                    PatrolDwellDirection::Forward
                )
                .is_ok()
        );

        // PingPong: 0 -> 1 -> 2 -> 1 -> 0 -> 1
        let expected_pp = [1_usize, 2, 1, 0, 1];
        for expected_idx in expected_pp {
            assert!(sched.notify_waypoint_arrived(pp).is_ok());
            let _ = sched.step_one_tick();
            assert_eq!(
                sched.agent_state(pp).map(|s| s.waypoint_index),
                Some(expected_idx)
            );
        }

        // Once: wp 0 (dwell 1) -> wp 1 (dwell 2) -> Completed
        assert!(sched.notify_waypoint_arrived(once).is_ok());
        let _ = sched.step_one_tick();
        assert_eq!(
            sched.agent_state(once).map(|s| (s.phase, s.waypoint_index)),
            Some((PatrolDwellPhase::Moving, 1))
        );
        assert!(sched.notify_waypoint_arrived(once).is_ok());
        let rep = sched.step_ticks(2);
        assert_eq!(rep.patrols_completed, 1);
        assert_eq!(
            sched.agent_state(once).map(|s| s.phase),
            Some(PatrolDwellPhase::Completed)
        );
        assert_eq!(
            sched.interrupt_agent(once, PatrolInterruptReason::Alert),
            Err(PatrolDwellError::AgentAlreadyCompleted(once))
        );
    }

    #[test]
    fn interrupt_and_resume_policies_preserve_or_reset_dwell_deterministically() {
        let mut sched = NavPatrolWaypointDwellScheduler::new();
        assert!(
            sched
                .register_route(sample_route(30, PatrolDwellMode::Loop, &[6, 4]))
                .is_ok()
        );

        let a_continue = NavAgentId(100);
        let a_reset = NavAgentId(101);
        assert!(
            sched
                .assign_agent(
                    a_continue,
                    PatrolDwellRouteId(30),
                    0,
                    PatrolDwellDirection::Forward
                )
                .is_ok()
        );
        assert!(
            sched
                .assign_agent(
                    a_reset,
                    PatrolDwellRouteId(30),
                    0,
                    PatrolDwellDirection::Forward
                )
                .is_ok()
        );

        assert!(sched.notify_waypoint_arrived(a_continue).is_ok());
        assert!(sched.notify_waypoint_arrived(a_reset).is_ok());
        let _ = sched.step_ticks(2);
        assert_eq!(
            sched
                .agent_state(a_continue)
                .map(|s| s.remaining_dwell_ticks),
            Some(4)
        );

        // Suspend both with Alert, then escalate a_continue to Combat
        assert!(
            sched
                .interrupt_agent(a_continue, PatrolInterruptReason::Alert)
                .is_ok()
        );
        assert!(
            sched
                .interrupt_agent(a_continue, PatrolInterruptReason::Combat)
                .is_ok()
        );
        assert!(
            sched
                .interrupt_agent(a_reset, PatrolInterruptReason::Alert)
                .is_ok()
        );

        // Stepping while suspended must not decrement remaining dwell ticks
        let _ = sched.step_ticks(10);
        assert_eq!(
            sched
                .agent_state(a_continue)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Suspended, 4))
        );

        assert!(
            sched
                .resume_agent(a_continue, PatrolResumePolicy::ContinueCurrentWaypoint)
                .is_ok()
        );
        assert!(
            sched
                .resume_agent(a_reset, PatrolResumePolicy::ResetDwellTimer)
                .is_ok()
        );

        assert_eq!(
            sched
                .agent_state(a_continue)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 4))
        );
        assert_eq!(
            sched
                .agent_state(a_reset)
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 6))
        );
    }

    #[test]
    fn pie_participant_snapshot_reset_restore_and_digest_zero_residue() {
        let mut sched = NavPatrolWaypointDwellScheduler::new();
        assert_eq!(
            sched.participant_name(),
            "unbound_engine_nav::nav_patrol_waypoint_dwell_scheduler"
        );
        assert!(
            sched
                .register_route(sample_route(40, PatrolDwellMode::PingPong, &[5, 3]))
                .is_ok()
        );
        assert!(
            sched
                .assign_agent(
                    NavAgentId(7),
                    PatrolDwellRouteId(40),
                    0,
                    PatrolDwellDirection::Forward
                )
                .is_ok()
        );
        assert!(sched.notify_waypoint_arrived(NavAgentId(7)).is_ok());
        let _ = sched.step_ticks(2);

        let before_digest = sched.state_digest();
        assert_eq!(before_digest, sched.state_hash());
        sched.capture_pie_snapshot();

        assert!(
            sched
                .interrupt_agent(NavAgentId(7), PatrolInterruptReason::Combat)
                .is_ok()
        );
        let _ = sched.step_ticks(5);
        assert_ne!(sched.state_digest(), before_digest);

        sched.reset_pie_state();
        assert_eq!(sched.current_tick(), 0);
        assert_eq!(sched.route_count(), 0);
        assert_eq!(sched.agent_count(), 0);
        assert_eq!(sched.event_count(), 0);

        sched.restore_pie_snapshot();
        assert_eq!(sched.state_digest(), before_digest);
        assert_eq!(sched.state_hash(), before_digest);
        assert_eq!(sched.current_tick(), 2);
        assert_eq!(
            sched
                .agent_state(NavAgentId(7))
                .map(|s| (s.phase, s.remaining_dwell_ticks)),
            Some((PatrolDwellPhase::Dwelling, 3))
        );
    }
}
