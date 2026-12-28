use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::math::Vec3;
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

const STATE_HASH_DOMAIN: &[u8] = b"unbound.nav.patrol_route_scheduler.v1";
const MIN_FACING_LEN_SQ: f32 = 1e-8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatrolRouteId(u64);

impl PatrolRouteId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PatrolRouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PatrolRouteId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PatrolAgentId(u64);

impl PatrolAgentId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PatrolAgentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PatrolAgentId({})", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolLoopMode {
    Loop,
    PingPong,
    OneShot,
}

impl PatrolLoopMode {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Loop => 1,
            Self::PingPong => 2,
            Self::OneShot => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolDirection {
    Forward,
    Backward,
}

impl PatrolDirection {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Forward => 1,
            Self::Backward => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PatrolPhase {
    MovingToWaypoint,
    Dwelling,
    Interrupted,
    ReturningToAnchor,
    Completed,
}

impl PatrolPhase {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::MovingToWaypoint => 1,
            Self::Dwelling => 2,
            Self::Interrupted => 3,
            Self::ReturningToAnchor => 4,
            Self::Completed => 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PatrolAnchorPolicy {
    CurrentWaypoint,
    NearestWaypoint,
    InterruptPosition { arrival_radius: f32 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PatrolReturnAnchor {
    pub position: Vec3,
    pub arrival_radius: f32,
    pub resume_waypoint_index: usize,
}

impl PatrolReturnAnchor {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hash_vec3(hasher, self.position);
        hash_f32(hasher, self.arrival_radius);
        hasher.update(&(self.resume_waypoint_index as u64).to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PatrolWaypoint {
    pub position: Vec3,
    pub arrival_radius: f32,
    pub dwell_ticks: u64,
    pub facing: Option<Vec3>,
}

impl PatrolWaypoint {
    pub fn new(
        position: Vec3,
        arrival_radius: f32,
        dwell_ticks: u64,
        facing: Option<Vec3>,
    ) -> Result<Self, PatrolSchedulerError> {
        let candidate = Self {
            position,
            arrival_radius,
            dwell_ticks,
            facing,
        };
        candidate.validated()
    }

    pub fn validated(self) -> Result<Self, PatrolSchedulerError> {
        if !is_finite_vec3(self.position) {
            return Err(PatrolSchedulerError::InvalidPosition);
        }
        if !is_valid_arrival_radius(self.arrival_radius) {
            return Err(PatrolSchedulerError::InvalidArrivalRadius);
        }
        let normalized_facing = match self.facing {
            Some(dir) => Some(normalize_facing(dir)?),
            None => None,
        };
        Ok(Self {
            position: self.position,
            arrival_radius: self.arrival_radius,
            dwell_ticks: self.dwell_ticks,
            facing: normalized_facing,
        })
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hash_vec3(hasher, self.position);
        hash_f32(hasher, self.arrival_radius);
        hasher.update(&self.dwell_ticks.to_le_bytes());
        match self.facing {
            Some(dir) => {
                hasher.update(&[1]);
                hash_vec3(hasher, dir);
            }
            None => {
                hasher.update(&[0]);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PatrolRoute {
    pub id: PatrolRouteId,
    pub loop_mode: PatrolLoopMode,
    pub waypoints: Vec<PatrolWaypoint>,
}

impl PatrolRoute {
    pub fn new(
        id: PatrolRouteId,
        loop_mode: PatrolLoopMode,
        waypoints: Vec<PatrolWaypoint>,
    ) -> Result<Self, PatrolSchedulerError> {
        if waypoints.is_empty() {
            return Err(PatrolSchedulerError::EmptyRoute(id));
        }
        let mut validated_waypoints = Vec::with_capacity(waypoints.len());
        for wp in waypoints {
            validated_waypoints.push(wp.validated()?);
        }
        Ok(Self {
            id,
            loop_mode,
            waypoints: validated_waypoints,
        })
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.raw().to_le_bytes());
        hasher.update(&[self.loop_mode.tag()]);
        hasher.update(&(self.waypoints.len() as u64).to_le_bytes());
        for wp in &self.waypoints {
            wp.update_hash(hasher);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PatrolAgentState {
    pub agent_id: PatrolAgentId,
    pub route_id: PatrolRouteId,
    pub phase: PatrolPhase,
    pub waypoint_index: usize,
    pub direction: PatrolDirection,
    pub remaining_dwell_ticks: u64,
    pub completed_cycles: u64,
    pub return_anchor: Option<PatrolReturnAnchor>,
    pub last_updated_tick: u64,
}

impl PatrolAgentState {
    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.agent_id.raw().to_le_bytes());
        hasher.update(&self.route_id.raw().to_le_bytes());
        hasher.update(&[self.phase.tag()]);
        hasher.update(&(self.waypoint_index as u64).to_le_bytes());
        hasher.update(&[self.direction.tag()]);
        hasher.update(&self.remaining_dwell_ticks.to_le_bytes());
        hasher.update(&self.completed_cycles.to_le_bytes());
        match self.return_anchor {
            Some(anchor) => {
                hasher.update(&[1]);
                anchor.update_hash(hasher);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.last_updated_tick.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PatrolTransitionEvent {
    WaypointReached {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        waypoint_index: usize,
        tick: u64,
    },
    DwellStarted {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        waypoint_index: usize,
        dwell_ticks: u64,
        tick: u64,
    },
    DwellCompleted {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        waypoint_index: usize,
        tick: u64,
    },
    WaypointAdvanced {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        from_waypoint_index: usize,
        to_waypoint_index: usize,
        direction: PatrolDirection,
        tick: u64,
    },
    RouteCompleted {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        final_waypoint_index: usize,
        tick: u64,
    },
    AlertInterrupted {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        anchor: PatrolReturnAnchor,
        tick: u64,
    },
    AlertClearedReturning {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        anchor: PatrolReturnAnchor,
        tick: u64,
    },
    AnchorReached {
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        resume_waypoint_index: usize,
        tick: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatrolSchedulerError {
    InvalidPosition,
    InvalidFacing,
    InvalidArrivalRadius,
    EmptyRoute(PatrolRouteId),
    DuplicateRoute(PatrolRouteId),
    RouteNotFound(PatrolRouteId),
    RouteInUse {
        route_id: PatrolRouteId,
        agent_count: usize,
    },
    DuplicateAgent(PatrolAgentId),
    AgentNotFound(PatrolAgentId),
    InvalidWaypointIndex {
        route_id: PatrolRouteId,
        index: usize,
        len: usize,
    },
    TickRegression {
        previous_tick: u64,
        received_tick: u64,
    },
    AgentAlreadyInterrupted(PatrolAgentId),
    AgentNotInterrupted(PatrolAgentId),
    AgentAlreadyCompleted(PatrolAgentId),
}

impl fmt::Display for PatrolSchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPosition => write!(f, "patrol position must be finite"),
            Self::InvalidFacing => write!(f, "patrol facing direction must be finite and non-zero"),
            Self::InvalidArrivalRadius => {
                write!(
                    f,
                    "patrol arrival radius must be finite and greater than zero"
                )
            }
            Self::EmptyRoute(id) => {
                write!(f, "patrol route {id} must contain at least one waypoint")
            }
            Self::DuplicateRoute(id) => write!(f, "patrol route {id} is already registered"),
            Self::RouteNotFound(id) => write!(f, "patrol route {id} not found"),
            Self::RouteInUse {
                route_id,
                agent_count,
            } => write!(
                f,
                "patrol route {route_id} is still assigned to {agent_count} active agent(s)"
            ),
            Self::DuplicateAgent(id) => write!(f, "patrol agent {id} is already registered"),
            Self::AgentNotFound(id) => write!(f, "patrol agent {id} not found"),
            Self::InvalidWaypointIndex {
                route_id,
                index,
                len,
            } => write!(
                f,
                "waypoint index {index} out of bounds for {route_id} (len {len})"
            ),
            Self::TickRegression {
                previous_tick,
                received_tick,
            } => write!(
                f,
                "patrol scheduler tick regression: received {received_tick} < previous {previous_tick}"
            ),
            Self::AgentAlreadyInterrupted(id) => {
                write!(f, "patrol agent {id} is already interrupted")
            }
            Self::AgentNotInterrupted(id) => write!(f, "patrol agent {id} is not interrupted"),
            Self::AgentAlreadyCompleted(id) => {
                write!(f, "patrol agent {id} has already completed its route")
            }
        }
    }
}

impl std::error::Error for PatrolSchedulerError {}

#[derive(Debug, Clone)]
struct PatrolRouteSchedulerPieSnapshot {
    routes: BTreeMap<PatrolRouteId, PatrolRoute>,
    agents: BTreeMap<PatrolAgentId, PatrolAgentState>,
    last_tick: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct PatrolRouteScheduler {
    routes: BTreeMap<PatrolRouteId, PatrolRoute>,
    agents: BTreeMap<PatrolAgentId, PatrolAgentState>,
    last_tick: Option<u64>,
    pie_snapshot: Option<PatrolRouteSchedulerPieSnapshot>,
}

impl Default for PatrolRouteScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl PatrolRouteScheduler {
    #[must_use]
    pub fn new() -> Self {
        Self {
            routes: BTreeMap::new(),
            agents: BTreeMap::new(),
            last_tick: None,
            pie_snapshot: None,
        }
    }

    pub fn register_route(
        &mut self,
        route_id: PatrolRouteId,
        loop_mode: PatrolLoopMode,
        waypoints: Vec<PatrolWaypoint>,
    ) -> Result<(), PatrolSchedulerError> {
        if self.routes.contains_key(&route_id) {
            return Err(PatrolSchedulerError::DuplicateRoute(route_id));
        }
        let route = PatrolRoute::new(route_id, loop_mode, waypoints)?;
        self.routes.insert(route_id, route);
        Ok(())
    }

    pub fn remove_route(
        &mut self,
        route_id: PatrolRouteId,
    ) -> Result<PatrolRoute, PatrolSchedulerError> {
        if !self.routes.contains_key(&route_id) {
            return Err(PatrolSchedulerError::RouteNotFound(route_id));
        }
        let assigned_count = self
            .agents
            .values()
            .filter(|state| state.route_id == route_id)
            .count();
        if assigned_count > 0 {
            return Err(PatrolSchedulerError::RouteInUse {
                route_id,
                agent_count: assigned_count,
            });
        }
        self.routes
            .remove(&route_id)
            .ok_or(PatrolSchedulerError::RouteNotFound(route_id))
    }

    #[must_use]
    pub fn route(&self, route_id: PatrolRouteId) -> Option<&PatrolRoute> {
        self.routes.get(&route_id)
    }

    #[must_use]
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    pub fn register_agent(
        &mut self,
        agent_id: PatrolAgentId,
        route_id: PatrolRouteId,
        start_waypoint_index: usize,
        tick: u64,
    ) -> Result<PatrolAgentState, PatrolSchedulerError> {
        self.validate_monotonic_tick(tick)?;
        if self.agents.contains_key(&agent_id) {
            return Err(PatrolSchedulerError::DuplicateAgent(agent_id));
        }
        let Some(route) = self.routes.get(&route_id) else {
            return Err(PatrolSchedulerError::RouteNotFound(route_id));
        };
        if start_waypoint_index >= route.waypoints.len() {
            return Err(PatrolSchedulerError::InvalidWaypointIndex {
                route_id,
                index: start_waypoint_index,
                len: route.waypoints.len(),
            });
        }
        let state = PatrolAgentState {
            agent_id,
            route_id,
            phase: PatrolPhase::MovingToWaypoint,
            waypoint_index: start_waypoint_index,
            direction: PatrolDirection::Forward,
            remaining_dwell_ticks: 0,
            completed_cycles: 0,
            return_anchor: None,
            last_updated_tick: tick,
        };
        self.agents.insert(agent_id, state);
        self.last_tick = Some(tick);
        Ok(state)
    }

    pub fn unregister_agent(
        &mut self,
        agent_id: PatrolAgentId,
    ) -> Result<PatrolAgentState, PatrolSchedulerError> {
        self.agents
            .remove(&agent_id)
            .ok_or(PatrolSchedulerError::AgentNotFound(agent_id))
    }

    #[must_use]
    pub fn agent_state(&self, agent_id: PatrolAgentId) -> Option<&PatrolAgentState> {
        self.agents.get(&agent_id)
    }

    #[must_use]
    pub fn agent_count(&self) -> usize {
        self.agents.len()
    }

    #[must_use]
    pub fn agent_ids(&self) -> Vec<PatrolAgentId> {
        self.agents.keys().copied().collect()
    }

    #[must_use]
    pub fn last_tick(&self) -> Option<u64> {
        self.last_tick
    }

    #[must_use]
    pub fn target_position(&self, agent_id: PatrolAgentId) -> Option<Vec3> {
        let state = self.agents.get(&agent_id)?;
        match state.phase {
            PatrolPhase::MovingToWaypoint | PatrolPhase::Dwelling => self
                .routes
                .get(&state.route_id)
                .and_then(|route| route.waypoints.get(state.waypoint_index))
                .map(|wp| wp.position),
            PatrolPhase::ReturningToAnchor => state.return_anchor.map(|anchor| anchor.position),
            PatrolPhase::Interrupted | PatrolPhase::Completed => None,
        }
    }

    #[must_use]
    pub fn target_facing(&self, agent_id: PatrolAgentId) -> Option<Vec3> {
        let state = self.agents.get(&agent_id)?;
        match state.phase {
            PatrolPhase::MovingToWaypoint | PatrolPhase::Dwelling => self
                .routes
                .get(&state.route_id)
                .and_then(|route| route.waypoints.get(state.waypoint_index))
                .and_then(|wp| wp.facing),
            PatrolPhase::Interrupted | PatrolPhase::ReturningToAnchor | PatrolPhase::Completed => {
                None
            }
        }
    }

    pub fn interrupt_agent(
        &mut self,
        agent_id: PatrolAgentId,
        current_position: Vec3,
        anchor_policy: PatrolAnchorPolicy,
        tick: u64,
    ) -> Result<PatrolTransitionEvent, PatrolSchedulerError> {
        self.validate_monotonic_tick(tick)?;
        if !is_finite_vec3(current_position) {
            return Err(PatrolSchedulerError::InvalidPosition);
        }
        let Some(state) = self.agents.get(&agent_id).copied() else {
            return Err(PatrolSchedulerError::AgentNotFound(agent_id));
        };
        match state.phase {
            PatrolPhase::Interrupted => {
                return Err(PatrolSchedulerError::AgentAlreadyInterrupted(agent_id));
            }
            PatrolPhase::Completed => {
                return Err(PatrolSchedulerError::AgentAlreadyCompleted(agent_id));
            }
            PatrolPhase::MovingToWaypoint
            | PatrolPhase::Dwelling
            | PatrolPhase::ReturningToAnchor => {}
        }
        let Some(route) = self.routes.get(&state.route_id) else {
            return Err(PatrolSchedulerError::RouteNotFound(state.route_id));
        };

        let anchor = resolve_return_anchor(route, &state, current_position, anchor_policy)?;
        if let Some(entry) = self.agents.get_mut(&agent_id) {
            entry.phase = PatrolPhase::Interrupted;
            entry.remaining_dwell_ticks = 0;
            entry.return_anchor = Some(anchor);
            entry.last_updated_tick = tick;
        }
        self.last_tick = Some(tick);

        Ok(PatrolTransitionEvent::AlertInterrupted {
            agent_id,
            route_id: state.route_id,
            anchor,
            tick,
        })
    }

    pub fn resume_from_alert(
        &mut self,
        agent_id: PatrolAgentId,
        tick: u64,
    ) -> Result<PatrolTransitionEvent, PatrolSchedulerError> {
        self.validate_monotonic_tick(tick)?;
        let Some(state) = self.agents.get(&agent_id).copied() else {
            return Err(PatrolSchedulerError::AgentNotFound(agent_id));
        };
        if state.phase != PatrolPhase::Interrupted {
            return Err(PatrolSchedulerError::AgentNotInterrupted(agent_id));
        }
        let Some(route) = self.routes.get(&state.route_id) else {
            return Err(PatrolSchedulerError::RouteNotFound(state.route_id));
        };
        let anchor = match state.return_anchor {
            Some(saved) => saved,
            None => resolve_return_anchor(
                route,
                &state,
                Vec3::ZERO,
                PatrolAnchorPolicy::CurrentWaypoint,
            )?,
        };

        if let Some(entry) = self.agents.get_mut(&agent_id) {
            entry.phase = PatrolPhase::ReturningToAnchor;
            entry.return_anchor = Some(anchor);
            entry.last_updated_tick = tick;
        }
        self.last_tick = Some(tick);

        Ok(PatrolTransitionEvent::AlertClearedReturning {
            agent_id,
            route_id: state.route_id,
            anchor,
            tick,
        })
    }

    pub fn step(
        &mut self,
        tick: u64,
        agent_positions: &BTreeMap<PatrolAgentId, Vec3>,
    ) -> Result<Vec<PatrolTransitionEvent>, PatrolSchedulerError> {
        self.validate_monotonic_tick(tick)?;
        for &pos in agent_positions.values() {
            if !is_finite_vec3(pos) {
                return Err(PatrolSchedulerError::InvalidPosition);
            }
        }

        let delta_ticks = self.last_tick.map_or(0, |prev| tick.saturating_sub(prev));
        let mut events = Vec::new();

        for (&agent_id, state) in &mut self.agents {
            let Some(route) = self.routes.get(&state.route_id) else {
                continue;
            };
            let current_pos = agent_positions.get(&agent_id).copied();

            match state.phase {
                PatrolPhase::MovingToWaypoint => {
                    let Some(pos) = current_pos else {
                        continue;
                    };
                    let Some(wp) = route.waypoints.get(state.waypoint_index) else {
                        continue;
                    };
                    if is_within_arrival_radius(pos, wp.position, wp.arrival_radius) {
                        state.last_updated_tick = tick;
                        events.push(PatrolTransitionEvent::WaypointReached {
                            agent_id,
                            route_id: state.route_id,
                            waypoint_index: state.waypoint_index,
                            tick,
                        });
                        if wp.dwell_ticks > 0 {
                            state.phase = PatrolPhase::Dwelling;
                            state.remaining_dwell_ticks = wp.dwell_ticks;
                            events.push(PatrolTransitionEvent::DwellStarted {
                                agent_id,
                                route_id: state.route_id,
                                waypoint_index: state.waypoint_index,
                                dwell_ticks: wp.dwell_ticks,
                                tick,
                            });
                        } else {
                            advance_after_waypoint(state, route, tick, &mut events);
                        }
                    }
                }
                PatrolPhase::Dwelling => {
                    if delta_ticks == 0 {
                        continue;
                    }
                    state.remaining_dwell_ticks =
                        state.remaining_dwell_ticks.saturating_sub(delta_ticks);
                    state.last_updated_tick = tick;
                    if state.remaining_dwell_ticks == 0 {
                        events.push(PatrolTransitionEvent::DwellCompleted {
                            agent_id,
                            route_id: state.route_id,
                            waypoint_index: state.waypoint_index,
                            tick,
                        });
                        advance_after_waypoint(state, route, tick, &mut events);
                    }
                }
                PatrolPhase::ReturningToAnchor => {
                    let Some(pos) = current_pos else {
                        continue;
                    };
                    let Some(anchor) = state.return_anchor else {
                        state.phase = PatrolPhase::MovingToWaypoint;
                        state.last_updated_tick = tick;
                        continue;
                    };
                    if is_within_arrival_radius(pos, anchor.position, anchor.arrival_radius) {
                        let resume_idx = anchor
                            .resume_waypoint_index
                            .min(route.waypoints.len().saturating_sub(1));
                        state.waypoint_index = resume_idx;
                        state.return_anchor = None;
                        state.remaining_dwell_ticks = 0;
                        state.phase = PatrolPhase::MovingToWaypoint;
                        state.last_updated_tick = tick;
                        events.push(PatrolTransitionEvent::AnchorReached {
                            agent_id,
                            route_id: state.route_id,
                            resume_waypoint_index: resume_idx,
                            tick,
                        });
                    }
                }
                PatrolPhase::Interrupted | PatrolPhase::Completed => {}
            }
        }

        self.last_tick = Some(tick);
        Ok(events)
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN);
        match self.last_tick {
            Some(tick) => {
                hasher.update(&[1]);
                hasher.update(&tick.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(&(self.routes.len() as u64).to_le_bytes());
        for route in self.routes.values() {
            route.update_hash(&mut hasher);
        }

        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for agent in self.agents.values() {
            agent.update_hash(&mut hasher);
        }

        *hasher.finalize().as_bytes()
    }

    fn validate_monotonic_tick(&self, tick: u64) -> Result<(), PatrolSchedulerError> {
        if let Some(prev) = self.last_tick
            && tick < prev
        {
            return Err(PatrolSchedulerError::TickRegression {
                previous_tick: prev,
                received_tick: tick,
            });
        }
        Ok(())
    }
}

impl PieParticipant for PatrolRouteScheduler {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::patrol_route_scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(PatrolRouteSchedulerPieSnapshot {
            routes: self.routes.clone(),
            agents: self.agents.clone(),
            last_tick: self.last_tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.agents.clear();
        self.last_tick = None;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.routes = saved.routes;
            self.agents = saved.agents;
            self.last_tick = saved.last_tick;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn resolve_return_anchor(
    route: &PatrolRoute,
    state: &PatrolAgentState,
    current_position: Vec3,
    policy: PatrolAnchorPolicy,
) -> Result<PatrolReturnAnchor, PatrolSchedulerError> {
    let len = route.waypoints.len();
    if len == 0 {
        return Err(PatrolSchedulerError::EmptyRoute(route.id));
    }
    let clamped_current = state.waypoint_index.min(len - 1);
    match policy {
        PatrolAnchorPolicy::CurrentWaypoint => {
            let wp = route.waypoints[clamped_current];
            Ok(PatrolReturnAnchor {
                position: wp.position,
                arrival_radius: wp.arrival_radius,
                resume_waypoint_index: clamped_current,
            })
        }
        PatrolAnchorPolicy::NearestWaypoint => {
            let mut best_index = 0usize;
            let mut best_dist_sq = f32::INFINITY;
            for (idx, wp) in route.waypoints.iter().enumerate() {
                let dist_sq = wp.position.distance_squared(current_position);
                if dist_sq.is_finite() && dist_sq < best_dist_sq {
                    best_dist_sq = dist_sq;
                    best_index = idx;
                }
            }
            let wp = route.waypoints[best_index];
            Ok(PatrolReturnAnchor {
                position: wp.position,
                arrival_radius: wp.arrival_radius,
                resume_waypoint_index: best_index,
            })
        }
        PatrolAnchorPolicy::InterruptPosition { arrival_radius } => {
            if !is_valid_arrival_radius(arrival_radius) {
                return Err(PatrolSchedulerError::InvalidArrivalRadius);
            }
            Ok(PatrolReturnAnchor {
                position: current_position,
                arrival_radius,
                resume_waypoint_index: clamped_current,
            })
        }
    }
}

fn advance_after_waypoint(
    state: &mut PatrolAgentState,
    route: &PatrolRoute,
    tick: u64,
    events: &mut Vec<PatrolTransitionEvent>,
) {
    let len = route.waypoints.len();
    if len == 0 {
        state.phase = PatrolPhase::Completed;
        return;
    }

    let from_index = state.waypoint_index.min(len - 1);
    match route.loop_mode {
        PatrolLoopMode::OneShot => {
            if from_index + 1 < len {
                let next_index = from_index + 1;
                state.waypoint_index = next_index;
                state.phase = PatrolPhase::MovingToWaypoint;
                events.push(PatrolTransitionEvent::WaypointAdvanced {
                    agent_id: state.agent_id,
                    route_id: state.route_id,
                    from_waypoint_index: from_index,
                    to_waypoint_index: next_index,
                    direction: state.direction,
                    tick,
                });
            } else {
                state.completed_cycles = state.completed_cycles.saturating_add(1);
                state.phase = PatrolPhase::Completed;
                events.push(PatrolTransitionEvent::RouteCompleted {
                    agent_id: state.agent_id,
                    route_id: state.route_id,
                    final_waypoint_index: from_index,
                    tick,
                });
            }
        }
        PatrolLoopMode::Loop => {
            let next_index = if from_index + 1 < len {
                from_index + 1
            } else {
                state.completed_cycles = state.completed_cycles.saturating_add(1);
                0
            };
            state.waypoint_index = next_index;
            state.phase = PatrolPhase::MovingToWaypoint;
            events.push(PatrolTransitionEvent::WaypointAdvanced {
                agent_id: state.agent_id,
                route_id: state.route_id,
                from_waypoint_index: from_index,
                to_waypoint_index: next_index,
                direction: state.direction,
                tick,
            });
        }
        PatrolLoopMode::PingPong => {
            if len == 1 {
                state.direction = match state.direction {
                    PatrolDirection::Forward => PatrolDirection::Backward,
                    PatrolDirection::Backward => PatrolDirection::Forward,
                };
                state.completed_cycles = state.completed_cycles.saturating_add(1);
                state.waypoint_index = 0;
                state.phase = PatrolPhase::MovingToWaypoint;
                events.push(PatrolTransitionEvent::WaypointAdvanced {
                    agent_id: state.agent_id,
                    route_id: state.route_id,
                    from_waypoint_index: 0,
                    to_waypoint_index: 0,
                    direction: state.direction,
                    tick,
                });
                return;
            }

            let last_index = len - 1;
            let (next_index, next_dir) = match state.direction {
                PatrolDirection::Forward => {
                    if from_index < last_index {
                        (from_index + 1, PatrolDirection::Forward)
                    } else {
                        (last_index - 1, PatrolDirection::Backward)
                    }
                }
                PatrolDirection::Backward => {
                    if from_index > 0 {
                        (from_index - 1, PatrolDirection::Backward)
                    } else {
                        state.completed_cycles = state.completed_cycles.saturating_add(1);
                        (1, PatrolDirection::Forward)
                    }
                }
            };
            state.waypoint_index = next_index;
            state.direction = next_dir;
            state.phase = PatrolPhase::MovingToWaypoint;
            events.push(PatrolTransitionEvent::WaypointAdvanced {
                agent_id: state.agent_id,
                route_id: state.route_id,
                from_waypoint_index: from_index,
                to_waypoint_index: next_index,
                direction: next_dir,
                tick,
            });
        }
    }
}

#[inline]
fn is_finite_vec3(v: Vec3) -> bool {
    v.x.is_finite() && v.y.is_finite() && v.z.is_finite()
}

#[inline]
fn is_valid_arrival_radius(radius: f32) -> bool {
    radius.is_finite() && radius > 0.0
}

fn normalize_facing(dir: Vec3) -> Result<Vec3, PatrolSchedulerError> {
    if !is_finite_vec3(dir) {
        return Err(PatrolSchedulerError::InvalidFacing);
    }
    let len_sq = dir.length_squared();
    if !len_sq.is_finite() || len_sq < MIN_FACING_LEN_SQ {
        return Err(PatrolSchedulerError::InvalidFacing);
    }
    let inv_len = 1.0 / len_sq.sqrt();
    let unit = dir * inv_len;
    if !is_finite_vec3(unit) {
        return Err(PatrolSchedulerError::InvalidFacing);
    }
    Ok(unit)
}

#[inline]
fn is_within_arrival_radius(pos: Vec3, target: Vec3, radius: f32) -> bool {
    let dist_sq = pos.distance_squared(target);
    let radius_sq = radius * radius;
    dist_sq.is_finite() && radius_sq.is_finite() && dist_sq <= radius_sq
}

#[inline]
fn hash_f32(hasher: &mut blake3::Hasher, value: f32) {
    hasher.update(&canonical_f32_bits(value).to_le_bytes());
}

#[inline]
fn hash_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    hash_f32(hasher, v.x);
    hash_f32(hasher, v.y);
    hash_f32(hasher, v.z);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waypoint_validation_rejects_non_finite_and_non_positive_radius() {
        assert_eq!(
            PatrolWaypoint::new(Vec3::new(f32::NAN, 0.0, 0.0), 1.0, 0, None),
            Err(PatrolSchedulerError::InvalidPosition)
        );
        assert_eq!(
            PatrolWaypoint::new(Vec3::ZERO, 0.0, 0, None),
            Err(PatrolSchedulerError::InvalidArrivalRadius)
        );
        assert_eq!(
            PatrolWaypoint::new(Vec3::ZERO, -0.5, 0, None),
            Err(PatrolSchedulerError::InvalidArrivalRadius)
        );
        assert_eq!(
            PatrolWaypoint::new(Vec3::ZERO, f32::INFINITY, 0, None),
            Err(PatrolSchedulerError::InvalidArrivalRadius)
        );
        assert_eq!(
            PatrolWaypoint::new(Vec3::ZERO, 1.0, 0, Some(Vec3::ZERO)),
            Err(PatrolSchedulerError::InvalidFacing)
        );
    }

    #[test]
    fn state_hash_is_insertion_order_independent() {
        let wp_a = match PatrolWaypoint::new(Vec3::new(0.0, 0.0, 0.0), 0.5, 2, Some(Vec3::X)) {
            Ok(wp) => wp,
            Err(err) => panic!("unexpected waypoint error: {err}"),
        };
        let wp_b = match PatrolWaypoint::new(Vec3::new(10.0, 0.0, 0.0), 0.5, 0, None) {
            Ok(wp) => wp,
            Err(err) => panic!("unexpected waypoint error: {err}"),
        };

        let mut sched_a = PatrolRouteScheduler::new();
        let mut sched_b = PatrolRouteScheduler::new();

        if let Err(err) = sched_a.register_route(
            PatrolRouteId::new(1),
            PatrolLoopMode::Loop,
            vec![wp_a, wp_b],
        ) {
            panic!("register route 1 failed: {err}");
        }
        if let Err(err) = sched_a.register_route(
            PatrolRouteId::new(2),
            PatrolLoopMode::PingPong,
            vec![wp_b, wp_a],
        ) {
            panic!("register route 2 failed: {err}");
        }
        if let Err(err) =
            sched_a.register_agent(PatrolAgentId::new(10), PatrolRouteId::new(1), 0, 1)
        {
            panic!("register agent 10 failed: {err}");
        }
        if let Err(err) =
            sched_a.register_agent(PatrolAgentId::new(20), PatrolRouteId::new(2), 1, 1)
        {
            panic!("register agent 20 failed: {err}");
        }

        if let Err(err) = sched_b.register_route(
            PatrolRouteId::new(2),
            PatrolLoopMode::PingPong,
            vec![wp_b, wp_a],
        ) {
            panic!("register route 2 failed: {err}");
        }
        if let Err(err) = sched_b.register_route(
            PatrolRouteId::new(1),
            PatrolLoopMode::Loop,
            vec![wp_a, wp_b],
        ) {
            panic!("register route 1 failed: {err}");
        }
        if let Err(err) =
            sched_b.register_agent(PatrolAgentId::new(20), PatrolRouteId::new(2), 1, 1)
        {
            panic!("register agent 20 failed: {err}");
        }
        if let Err(err) =
            sched_b.register_agent(PatrolAgentId::new(10), PatrolRouteId::new(1), 0, 1)
        {
            panic!("register agent 10 failed: {err}");
        }

        assert_eq!(sched_a.state_hash(), sched_b.state_hash());
    }
}
