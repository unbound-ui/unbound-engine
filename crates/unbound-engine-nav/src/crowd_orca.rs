use std::cmp::Ordering;
use std::collections::BTreeMap;

use unbound_engine_core::math::{Vec2, Vec3};
use unbound_engine_core::{PieParticipant, canonical_f32_bits};

const SOLVER_HASH_DOMAIN: &[u8] = b"unbound_engine_nav::crowd_orca::solver::v1";
const EPSILON: f32 = 1.0e-5;
const MIN_RADIUS: f32 = 0.05;
const MAX_RADIUS: f32 = 100.0;
const MIN_HEIGHT: f32 = 0.1;
const MAX_HEIGHT: f32 = 100.0;
const MAX_SPEED_CAP: f32 = 1.0e4;
const MIN_TIME_HORIZON: f32 = 1.0e-3;
const MAX_TIME_HORIZON: f32 = 120.0;
const MIN_PRIORITY_WEIGHT: f32 = 0.0;
const MAX_PRIORITY_WEIGHT: f32 = 1.0e4;
const MIN_DT: f32 = 1.0e-4;
const MAX_DT: f32 = 1.0;
const DEFAULT_MIN_Y: f32 = -1.0e5;
const DEFAULT_MAX_Y: f32 = 1.0e5;
const MAX_DEPENETRATION_ITERS: usize = 6;

/// Stable deterministic identifier for an ORCA crowd agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OrcaAgentId(pub u64);

impl OrcaAgentId {
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for OrcaAgentId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<OrcaAgentId> for u64 {
    fn from(value: OrcaAgentId) -> Self {
        value.0
    }
}

/// Stable deterministic identifier for a static obstacle boundary segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct OrcaObstacleId(pub u64);

impl OrcaObstacleId {
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for OrcaObstacleId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<OrcaObstacleId> for u64 {
    fn from(value: OrcaObstacleId) -> Self {
        value.0
    }
}

/// Configuration parameters for the deterministic 2D/2.5D ORCA crowd solver.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrcaConfig {
    /// Time horizon (seconds) for agent-agent reciprocal velocity obstacles.
    pub time_horizon: f32,
    /// Time horizon (seconds) for static obstacle half-planes.
    pub time_horizon_obst: f32,
    /// Maximum horizontal neighbor search distance (meters, beyond combined radii).
    pub neighbor_distance: f32,
    /// Maximum number of agent neighbors considered per solve step.
    pub max_neighbors: usize,
    /// Maximum vertical elevation gap (meters) for 2.5D interaction filtering.
    pub vertical_clearance: f32,
    /// Consecutive stalled ticks before deterministic sidestep deadlock resolution engages.
    pub deadlock_stall_ticks: u32,
    /// Forward progress ratio below which an obstructed agent is considered stalling.
    pub deadlock_progress_ratio: f32,
    /// Lateral sidestep strength (fraction of preferred speed) while resolving a deadlock.
    pub deadlock_sidestep_strength: f32,
    /// Minimum ticks to hold a chosen sidestep direction to prevent oscillation.
    pub deadlock_release_ticks: u32,
    /// Extra safety clearance margin added to agent radii and obstacle boundaries.
    pub min_clearance_margin: f32,
}

impl Default for OrcaConfig {
    fn default() -> Self {
        Self {
            time_horizon: 2.0,
            time_horizon_obst: 1.0,
            neighbor_distance: 6.0,
            max_neighbors: 12,
            vertical_clearance: 2.0,
            deadlock_stall_ticks: 4,
            deadlock_progress_ratio: 0.25,
            deadlock_sidestep_strength: 0.65,
            deadlock_release_ticks: 6,
            min_clearance_margin: 0.02,
        }
    }
}

impl OrcaConfig {
    /// Returns a sanitized copy with all non-finite or out-of-range fields clamped
    /// to safe deterministic bounds.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let defaults = Self::default();
        Self {
            time_horizon: sanitize_range(
                self.time_horizon,
                MIN_TIME_HORIZON,
                MAX_TIME_HORIZON,
                defaults.time_horizon,
            ),
            time_horizon_obst: sanitize_range(
                self.time_horizon_obst,
                MIN_TIME_HORIZON,
                MAX_TIME_HORIZON,
                defaults.time_horizon_obst,
            ),
            neighbor_distance: sanitize_non_negative(
                self.neighbor_distance,
                1.0e4,
                defaults.neighbor_distance,
            ),
            max_neighbors: self.max_neighbors.min(256),
            vertical_clearance: sanitize_non_negative(
                self.vertical_clearance,
                1.0e4,
                defaults.vertical_clearance,
            ),
            deadlock_stall_ticks: self.deadlock_stall_ticks.max(1),
            deadlock_progress_ratio: sanitize_range(
                self.deadlock_progress_ratio,
                0.01,
                0.95,
                defaults.deadlock_progress_ratio,
            ),
            deadlock_sidestep_strength: sanitize_range(
                self.deadlock_sidestep_strength,
                0.05,
                1.0,
                defaults.deadlock_sidestep_strength,
            ),
            deadlock_release_ticks: self.deadlock_release_ticks.max(1),
            min_clearance_margin: sanitize_non_negative(
                self.min_clearance_margin,
                2.0,
                defaults.min_clearance_margin,
            ),
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hash_f32(hasher, self.time_horizon);
        hash_f32(hasher, self.time_horizon_obst);
        hash_f32(hasher, self.neighbor_distance);
        hasher.update(&(self.max_neighbors as u64).to_le_bytes());
        hash_f32(hasher, self.vertical_clearance);
        hasher.update(&self.deadlock_stall_ticks.to_le_bytes());
        hash_f32(hasher, self.deadlock_progress_ratio);
        hash_f32(hasher, self.deadlock_sidestep_strength);
        hasher.update(&self.deadlock_release_ticks.to_le_bytes());
        hash_f32(hasher, self.min_clearance_margin);
    }
}

/// A 2.5D crowd agent managed by [`OrcaCrowdSolver`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrcaAgent {
    pub id: OrcaAgentId,
    /// Position in Y-up world space (horizontal plane is XZ, elevation is Y).
    pub position: Vec3,
    /// Current velocity in Y-up world space.
    pub velocity: Vec3,
    /// Desired velocity toward the agent's waypoint or target.
    pub preferred_velocity: Vec3,
    /// Horizontal collision radius (meters).
    pub radius: f32,
    /// Vertical agent height (meters) used for 2.5D elevation overlap filtering.
    pub height: f32,
    /// Maximum horizontal speed (meters/second).
    pub max_speed: f32,
    /// Priority yield weight: higher weight yields less to lower-weight neighbors.
    /// Equal weights split avoidance responsibility 50/50.
    pub priority_weight: f32,
    /// Optional per-agent override for agent-agent `time_horizon`.
    pub time_horizon_override: Option<f32>,
}

impl OrcaAgent {
    #[must_use]
    pub fn new(
        id: OrcaAgentId,
        position: Vec3,
        preferred_velocity: Vec3,
        radius: f32,
        max_speed: f32,
    ) -> Self {
        Self {
            id,
            position,
            velocity: Vec3::ZERO,
            preferred_velocity,
            radius,
            height: 1.8,
            max_speed,
            priority_weight: 1.0,
            time_horizon_override: None,
        }
    }

    #[must_use]
    pub fn with_velocity(mut self, velocity: Vec3) -> Self {
        self.velocity = velocity;
        self
    }

    #[must_use]
    pub fn with_height(mut self, height: f32) -> Self {
        self.height = height;
        self
    }

    #[must_use]
    pub fn with_priority_weight(mut self, priority_weight: f32) -> Self {
        self.priority_weight = priority_weight;
        self
    }

    #[must_use]
    pub fn with_time_horizon(mut self, time_horizon: f32) -> Self {
        self.time_horizon_override = Some(time_horizon);
        self
    }

    /// Returns a sanitized copy with NaN/Inf values neutralized.
    #[must_use]
    pub fn sanitized(self) -> Self {
        let max_speed = sanitize_non_negative(self.max_speed, MAX_SPEED_CAP, 0.0);
        let velocity = clamp_horizontal_vec3(sanitize_vec3(self.velocity), max_speed);
        let preferred_velocity =
            clamp_horizontal_vec3(sanitize_vec3(self.preferred_velocity), max_speed);
        let time_horizon_override = self.time_horizon_override.and_then(|tau| {
            if tau.is_finite() && tau > 0.0 {
                Some(tau.clamp(MIN_TIME_HORIZON, MAX_TIME_HORIZON))
            } else {
                None
            }
        });
        Self {
            id: self.id,
            position: sanitize_vec3(self.position),
            velocity,
            preferred_velocity,
            radius: sanitize_range(self.radius, MIN_RADIUS, MAX_RADIUS, 0.4),
            height: sanitize_range(self.height, MIN_HEIGHT, MAX_HEIGHT, 1.8),
            max_speed,
            priority_weight: sanitize_range(
                self.priority_weight,
                MIN_PRIORITY_WEIGHT,
                MAX_PRIORITY_WEIGHT,
                1.0,
            ),
            time_horizon_override,
        }
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.0.to_le_bytes());
        hash_vec3(hasher, self.position);
        hash_vec3(hasher, self.velocity);
        hash_vec3(hasher, self.preferred_velocity);
        hash_f32(hasher, self.radius);
        hash_f32(hasher, self.height);
        hash_f32(hasher, self.max_speed);
        hash_f32(hasher, self.priority_weight);
        match self.time_horizon_override {
            Some(tau) => {
                hasher.update(&[1u8]);
                hash_f32(hasher, tau);
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }
}

/// A static wall or boundary line segment in the horizontal XZ plane with a 2.5D vertical band.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrcaStaticSegment {
    pub id: OrcaObstacleId,
    /// Segment start in XZ plane (`x` -> world X, `y` -> world Z).
    pub start: Vec2,
    /// Segment end in XZ plane (`x` -> world X, `y` -> world Z).
    pub end: Vec2,
    /// Minimum elevation (world Y) of the obstacle wall.
    pub min_y: f32,
    /// Maximum elevation (world Y) of the obstacle wall.
    pub max_y: f32,
}

impl OrcaStaticSegment {
    #[must_use]
    pub fn new(id: OrcaObstacleId, start: Vec2, end: Vec2) -> Self {
        Self {
            id,
            start,
            end,
            min_y: DEFAULT_MIN_Y,
            max_y: DEFAULT_MAX_Y,
        }
    }

    #[must_use]
    pub fn with_vertical_bounds(mut self, min_y: f32, max_y: f32) -> Self {
        self.min_y = min_y;
        self.max_y = max_y;
        self
    }

    #[must_use]
    pub fn sanitized(self) -> Self {
        let a = sanitize_f32(self.min_y, DEFAULT_MIN_Y);
        let b = sanitize_f32(self.max_y, DEFAULT_MAX_Y);
        let (min_y, max_y) = if a <= b { (a, b) } else { (b, a) };
        Self {
            id: self.id,
            start: sanitize_vec2(self.start),
            end: sanitize_vec2(self.end),
            min_y,
            max_y,
        }
    }

    fn overlaps_vertical(&self, agent_y: f32, agent_height: f32) -> bool {
        let top = agent_y + agent_height;
        agent_y <= self.max_y && top >= self.min_y
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.id.0.to_le_bytes());
        hash_vec2(hasher, self.start);
        hash_vec2(hasher, self.end);
        hash_f32(hasher, self.min_y);
        hash_f32(hasher, self.max_y);
    }
}

/// An oriented 2D ORCA half-plane constraint: feasible velocities satisfy
/// `det(direction, v - point) >= 0`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrcaHalfPlane {
    pub point: Vec2,
    pub direction: Vec2,
}

/// Publicly observable deadlock state for an individual agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrcaDeadlockStatus {
    Clear,
    Stalling {
        ticks: u32,
    },
    Resolving {
        side: i8,
        remaining_ticks: u32,
        blocker_id: OrcaAgentId,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AgentDeadlockRecord {
    stall_ticks: u32,
    active_side: i8,
    release_ticks: u32,
    blocker_id: Option<OrcaAgentId>,
}

impl AgentDeadlockRecord {
    fn status(self) -> OrcaDeadlockStatus {
        if self.release_ticks > 0 && self.active_side != 0 {
            OrcaDeadlockStatus::Resolving {
                side: self.active_side,
                remaining_ticks: self.release_ticks,
                blocker_id: self.blocker_id.unwrap_or(OrcaAgentId(0)),
            }
        } else if self.stall_ticks > 0 {
            OrcaDeadlockStatus::Stalling {
                ticks: self.stall_ticks,
            }
        } else {
            OrcaDeadlockStatus::Clear
        }
    }

    fn is_clear(self) -> bool {
        self.stall_ticks == 0 && self.release_ticks == 0 && self.active_side == 0
    }

    fn update_hash(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.stall_ticks.to_le_bytes());
        hasher.update(&[self.active_side as u8]);
        hasher.update(&self.release_ticks.to_le_bytes());
        match self.blocker_id {
            Some(id) => {
                hasher.update(&[1u8]);
                hasher.update(&id.0.to_le_bytes());
            }
            None => {
                hasher.update(&[0u8]);
            }
        }
    }
}

/// Per-agent output produced by [`OrcaCrowdSolver::step`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OrcaAgentStepResult {
    pub id: OrcaAgentId,
    pub velocity: Vec3,
    pub position: Vec3,
    pub deadlock_active: bool,
    pub sidestep_sign: i8,
    pub clamped_by_obstacle: bool,
    pub orca_line_count: usize,
}

/// Summary report returned by [`OrcaCrowdSolver::step`].
#[derive(Debug, Clone, PartialEq)]
pub struct OrcaStepReport {
    pub tick: u64,
    pub results: BTreeMap<OrcaAgentId, OrcaAgentStepResult>,
    pub deadlock_resolutions: u32,
    pub obstacle_clamps: u32,
    pub state_hash: [u8; 32],
}

#[derive(Debug, Clone)]
struct OrcaCrowdSolverSnapshot {
    config: OrcaConfig,
    agents: BTreeMap<OrcaAgentId, OrcaAgent>,
    obstacles: BTreeMap<OrcaObstacleId, OrcaStaticSegment>,
    deadlock_states: BTreeMap<OrcaAgentId, AgentDeadlockRecord>,
    tick: u64,
}

/// Pure Rust, headless, deterministic 2D/2.5D ORCA crowd avoidance solver with
/// narrow-corridor deadlock detection, static boundary clamping, BLAKE3 state
/// hashing, and zero-residue `PieParticipant` rollback.
#[derive(Debug, Clone)]
pub struct OrcaCrowdSolver {
    config: OrcaConfig,
    agents: BTreeMap<OrcaAgentId, OrcaAgent>,
    obstacles: BTreeMap<OrcaObstacleId, OrcaStaticSegment>,
    deadlock_states: BTreeMap<OrcaAgentId, AgentDeadlockRecord>,
    tick: u64,
    pie_snapshot: Option<OrcaCrowdSolverSnapshot>,
}

impl Default for OrcaCrowdSolver {
    fn default() -> Self {
        Self::new(OrcaConfig::default())
    }
}

impl OrcaCrowdSolver {
    #[must_use]
    pub fn new(config: OrcaConfig) -> Self {
        Self {
            config: config.sanitized(),
            agents: BTreeMap::new(),
            obstacles: BTreeMap::new(),
            deadlock_states: BTreeMap::new(),
            tick: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub fn config(&self) -> OrcaConfig {
        self.config
    }

    pub fn set_config(&mut self, config: OrcaConfig) {
        self.config = config.sanitized();
    }

    pub fn upsert_agent(&mut self, agent: OrcaAgent) {
        let clean = agent.sanitized();
        self.agents.insert(clean.id, clean);
    }

    pub fn remove_agent(&mut self, id: OrcaAgentId) -> Option<OrcaAgent> {
        self.deadlock_states.remove(&id);
        self.agents.remove(&id)
    }

    #[must_use]
    pub fn agent(&self, id: OrcaAgentId) -> Option<&OrcaAgent> {
        self.agents.get(&id)
    }

    #[must_use]
    pub fn agents(&self) -> &BTreeMap<OrcaAgentId, OrcaAgent> {
        &self.agents
    }

    pub fn set_preferred_velocity(&mut self, id: OrcaAgentId, preferred_velocity: Vec3) -> bool {
        if let Some(agent) = self.agents.get_mut(&id) {
            agent.preferred_velocity =
                clamp_horizontal_vec3(sanitize_vec3(preferred_velocity), agent.max_speed);
            true
        } else {
            false
        }
    }

    pub fn upsert_obstacle(&mut self, obstacle: OrcaStaticSegment) {
        let clean = obstacle.sanitized();
        self.obstacles.insert(clean.id, clean);
    }

    pub fn remove_obstacle(&mut self, id: OrcaObstacleId) -> Option<OrcaStaticSegment> {
        self.obstacles.remove(&id)
    }

    #[must_use]
    pub fn obstacles(&self) -> &BTreeMap<OrcaObstacleId, OrcaStaticSegment> {
        &self.obstacles
    }

    #[must_use]
    pub fn tick(&self) -> u64 {
        self.tick
    }

    #[must_use]
    pub fn deadlock_status(&self, id: OrcaAgentId) -> OrcaDeadlockStatus {
        self.deadlock_states
            .get(&id)
            .copied()
            .map_or(OrcaDeadlockStatus::Clear, AgentDeadlockRecord::status)
    }

    /// Computes deterministic ORCA velocities for all registered agents without
    /// mutating internal solver state.
    #[must_use]
    pub fn solve_velocities(&self, dt: f32) -> BTreeMap<OrcaAgentId, Vec3> {
        let dt_safe = sanitize_dt(dt);
        let mut out = BTreeMap::new();
        for (&id, agent) in &self.agents {
            let record = self.deadlock_states.get(&id).copied().unwrap_or_default();
            let solved = self.solve_single_agent(agent, record, dt_safe);
            out.insert(id, solved.velocity);
        }
        out
    }

    /// Executes one deterministic simulation step:
    /// 1. Builds static obstacle & reciprocal agent ORCA half-planes.
    /// 2. Detects narrow-corridor congestion/head-on deadlocks and applies
    ///    deterministic `agent_id`-tie-broken sidesteps while respecting static walls.
    /// 3. Integrates positions with deterministic swept-segment & circle depenetration.
    /// 4. Advances `tick` and returns an [`OrcaStepReport`] containing the BLAKE3 `state_hash`.
    pub fn step(&mut self, dt: f32) -> OrcaStepReport {
        let dt_safe = sanitize_dt(dt);
        let snapshot_agents = self.agents.clone();
        let mut next_agents = BTreeMap::new();
        let mut next_deadlocks = BTreeMap::new();
        let mut results = BTreeMap::new();
        let mut deadlock_resolutions = 0u32;
        let mut obstacle_clamps = 0u32;

        for (&id, agent) in &snapshot_agents {
            let prev_record = self.deadlock_states.get(&id).copied().unwrap_or_default();
            let outcome =
                self.solve_single_agent_against(agent, &snapshot_agents, prev_record, dt_safe);

            let prev_pos_xz = Vec2::new(agent.position.x, agent.position.z);
            let vel_xz = Vec2::new(outcome.velocity.x, outcome.velocity.z);
            let desired_pos_xz = prev_pos_xz + vel_xz * dt_safe;
            let (clamped_pos_xz, clamped) = self.clamp_position_against_obstacles(
                prev_pos_xz,
                desired_pos_xz,
                agent.radius,
                agent.position.y,
                agent.height,
            );

            let final_vel_xz = if clamped {
                obstacle_clamps = obstacle_clamps.saturating_add(1);
                clamp_vec2_length((clamped_pos_xz - prev_pos_xz) / dt_safe, agent.max_speed)
            } else {
                vel_xz
            };

            let next_y = sanitize_f32(
                agent.position.y + outcome.velocity.y * dt_safe,
                agent.position.y,
            );
            let final_position =
                sanitize_vec3(Vec3::new(clamped_pos_xz.x, next_y, clamped_pos_xz.y));
            let final_velocity = sanitize_vec3(Vec3::new(
                final_vel_xz.x,
                outcome.velocity.y,
                final_vel_xz.y,
            ));

            if outcome.deadlock_active {
                deadlock_resolutions = deadlock_resolutions.saturating_add(1);
            }

            if !outcome.next_record.is_clear() {
                next_deadlocks.insert(id, outcome.next_record);
            }

            let mut updated_agent = *agent;
            updated_agent.position = final_position;
            updated_agent.velocity = final_velocity;
            next_agents.insert(id, updated_agent);

            results.insert(
                id,
                OrcaAgentStepResult {
                    id,
                    velocity: final_velocity,
                    position: final_position,
                    deadlock_active: outcome.deadlock_active,
                    sidestep_sign: outcome.sidestep_sign,
                    clamped_by_obstacle: clamped,
                    orca_line_count: outcome.orca_line_count,
                },
            );
        }

        self.agents = next_agents;
        self.deadlock_states = next_deadlocks;
        self.tick = self.tick.saturating_add(1);
        let state_hash = self.state_hash();

        OrcaStepReport {
            tick: self.tick,
            results,
            deadlock_resolutions,
            obstacle_clamps,
            state_hash,
        }
    }

    pub fn reset(&mut self) {
        self.agents.clear();
        self.obstacles.clear();
        self.deadlock_states.clear();
        self.tick = 0;
    }

    /// Computes a deterministic BLAKE3 digest of the full solver state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SOLVER_HASH_DOMAIN);
        self.config.update_hash(&mut hasher);
        hasher.update(&self.tick.to_le_bytes());
        hasher.update(&(self.agents.len() as u64).to_le_bytes());
        for agent in self.agents.values() {
            agent.update_hash(&mut hasher);
        }
        hasher.update(&(self.obstacles.len() as u64).to_le_bytes());
        for obstacle in self.obstacles.values() {
            obstacle.update_hash(&mut hasher);
        }
        hasher.update(&(self.deadlock_states.len() as u64).to_le_bytes());
        for (&id, record) in &self.deadlock_states {
            hasher.update(&id.0.to_le_bytes());
            record.update_hash(&mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    fn solve_single_agent(
        &self,
        agent: &OrcaAgent,
        prev_record: AgentDeadlockRecord,
        dt: f32,
    ) -> SingleSolveOutcome {
        self.solve_single_agent_against(agent, &self.agents, prev_record, dt)
    }

    fn solve_single_agent_against(
        &self,
        agent: &OrcaAgent,
        all_agents: &BTreeMap<OrcaAgentId, OrcaAgent>,
        prev_record: AgentDeadlockRecord,
        dt: f32,
    ) -> SingleSolveOutcome {
        let pos_xz = Vec2::new(agent.position.x, agent.position.z);
        let vel_xz = Vec2::new(agent.velocity.x, agent.velocity.z);
        let pref_xz = clamp_vec2_length(
            Vec2::new(agent.preferred_velocity.x, agent.preferred_velocity.z),
            agent.max_speed,
        );
        let pref_y = sanitize_f32(agent.preferred_velocity.y, 0.0);

        if agent.max_speed <= EPSILON {
            return SingleSolveOutcome {
                velocity: Vec3::new(0.0, pref_y, 0.0),
                next_record: AgentDeadlockRecord::default(),
                deadlock_active: false,
                sidestep_sign: 0,
                orca_line_count: 0,
            };
        }

        // 1. Collect static obstacle half-planes (hard constraints).
        let mut lines = Vec::new();
        self.collect_obstacle_lines(agent, pos_xz, dt, &mut lines);
        let num_obst_lines = lines.len();

        // 2. Collect 2.5D-filtered nearest agent neighbors in deterministic order.
        let neighbors = self.collect_neighbors(agent, pos_xz, all_agents);
        for neighbor in &neighbors {
            if let Some(line) = self.build_agent_orca_line(agent, neighbor, dt) {
                lines.push(line);
            }
        }

        // 3. Initial ORCA LP solve with original preferred velocity.
        let base_vel = solve_orca_lp(&lines, num_obst_lines, agent.max_speed, pref_xz);

        // 4. Narrow-corridor congestion / head-on deadlock detection and deterministic sidestep.
        let pref_speed = pref_xz.length();
        let (final_vel_xz, next_record, deadlock_active, sidestep_sign) =
            if pref_speed > EPSILON && !neighbors.is_empty() {
                let pref_dir = pref_xz / pref_speed;
                let progress = base_vel.dot(pref_dir);
                let blocker = find_primary_blocker(agent, pos_xz, pref_dir, &neighbors);
                let stalling = blocker.is_some()
                    && progress < pref_speed * self.config.deadlock_progress_ratio;

                let mut rec = prev_record;
                if stalling {
                    rec.stall_ticks = rec.stall_ticks.saturating_add(1);
                    if let Some((blocker_id, _)) = blocker {
                        rec.blocker_id = Some(blocker_id);
                    }
                    if rec.stall_ticks >= self.config.deadlock_stall_ticks {
                        let (blocker_id, is_opposing) = blocker.unwrap_or((agent.id, false));
                        let side = if rec.release_ticks > 0 && rec.active_side != 0 {
                            rec.active_side
                        } else {
                            self.choose_deterministic_sidestep_side(
                                agent,
                                pos_xz,
                                pref_dir,
                                blocker_id,
                                is_opposing,
                            )
                        };
                        rec.active_side = side;
                        rec.release_ticks = self.config.deadlock_release_ticks;
                        rec.blocker_id = Some(blocker_id);
                    }
                } else if rec.release_ticks > 0 {
                    rec.release_ticks = rec.release_ticks.saturating_sub(1);
                    if rec.release_ticks == 0 {
                        rec.active_side = 0;
                        rec.stall_ticks = 0;
                        rec.blocker_id = None;
                    }
                } else {
                    rec.stall_ticks = 0;
                    rec.active_side = 0;
                    rec.blocker_id = None;
                }

                if rec.release_ticks > 0 && rec.active_side != 0 {
                    let right = Vec2::new(-pref_dir.y, pref_dir.x);
                    let lateral = right * f32::from(rec.active_side);
                    let blocker_id = rec.blocker_id.unwrap_or(agent.id);
                    // Lower ID yields slightly more forward speed to let the higher-ID agent pass
                    // cleanly in tight single-file doorways.
                    let forward_scale = if agent.id < blocker_id { 0.45 } else { 0.85 };
                    let biased_pref = clamp_vec2_length(
                        pref_dir * (pref_speed * forward_scale)
                            + lateral * (pref_speed * self.config.deadlock_sidestep_strength),
                        agent.max_speed,
                    );
                    let resolved_vel =
                        solve_orca_lp(&lines, num_obst_lines, agent.max_speed, biased_pref);
                    (resolved_vel, rec, true, rec.active_side)
                } else {
                    (base_vel, rec, false, 0)
                }
            } else {
                (base_vel, AgentDeadlockRecord::default(), false, 0)
            };

        let _ = vel_xz; // kept explicit for readability alongside pos_xz/pref_xz
        let clean_xz = clamp_vec2_length(sanitize_vec2(final_vel_xz), agent.max_speed);
        SingleSolveOutcome {
            velocity: Vec3::new(clean_xz.x, pref_y, clean_xz.y),
            next_record,
            deadlock_active,
            sidestep_sign,
            orca_line_count: lines.len(),
        }
    }

    fn collect_obstacle_lines(
        &self,
        agent: &OrcaAgent,
        pos_xz: Vec2,
        dt: f32,
        lines: &mut Vec<OrcaHalfPlane>,
    ) {
        let effective_radius = agent.radius + self.config.min_clearance_margin;
        let query_dist = self.config.neighbor_distance + effective_radius;
        let query_dist_sq = query_dist * query_dist;
        let inv_tau = 1.0 / self.config.time_horizon_obst;
        let inv_dt = 1.0 / dt;

        for obstacle in self.obstacles.values() {
            if !obstacle.overlaps_vertical(agent.position.y, agent.height) {
                continue;
            }
            let closest = closest_point_on_segment(pos_xz, obstacle.start, obstacle.end);
            let rel = pos_xz - closest;
            let dist_sq = rel.length_squared();
            if dist_sq > query_dist_sq {
                continue;
            }
            let dist = dist_sq.sqrt();
            let normal = if dist > EPSILON {
                rel / dist
            } else {
                deterministic_segment_normal(obstacle, agent.id)
            };
            let min_vn = if dist > effective_radius {
                -((dist - effective_radius) * inv_tau)
            } else {
                ((effective_radius - dist) * inv_dt).min(agent.max_speed)
            };
            // Feasible region is to the left of `direction`: (-dir.y, dir.x) == normal
            let direction = Vec2::new(normal.y, -normal.x);
            let point = normal * min_vn;
            lines.push(OrcaHalfPlane { point, direction });
        }
    }

    fn collect_neighbors(
        &self,
        agent: &OrcaAgent,
        pos_xz: Vec2,
        all_agents: &BTreeMap<OrcaAgentId, OrcaAgent>,
    ) -> Vec<OrcaAgent> {
        if self.config.max_neighbors == 0 {
            return Vec::new();
        }
        let mut candidates: Vec<(f32, OrcaAgentId, OrcaAgent)> = Vec::new();
        let a_min_y = agent.position.y;
        let a_max_y = agent.position.y + agent.height;

        for (&other_id, other) in all_agents {
            if other_id == agent.id {
                continue;
            }
            let b_min_y = other.position.y;
            let b_max_y = other.position.y + other.height;
            if a_min_y > b_max_y || b_min_y > a_max_y {
                continue;
            }
            if (agent.position.y - other.position.y).abs() > self.config.vertical_clearance {
                continue;
            }
            let other_pos = Vec2::new(other.position.x, other.position.z);
            let max_range = self.config.neighbor_distance + agent.radius + other.radius;
            let dist_sq = (other_pos - pos_xz).length_squared();
            if dist_sq <= max_range * max_range {
                candidates.push((dist_sq, other_id, *other));
            }
        }

        candidates.sort_by(|a, b| canonical_f32_cmp(a.0, b.0).then_with(|| a.1.cmp(&b.1)));
        candidates
            .into_iter()
            .take(self.config.max_neighbors)
            .map(|(_, _, other)| other)
            .collect()
    }

    fn build_agent_orca_line(
        &self,
        agent: &OrcaAgent,
        other: &OrcaAgent,
        dt: f32,
    ) -> Option<OrcaHalfPlane> {
        let pos_i = Vec2::new(agent.position.x, agent.position.z);
        let pos_j = Vec2::new(other.position.x, other.position.z);
        let vel_i = Vec2::new(agent.velocity.x, agent.velocity.z);
        let vel_j = Vec2::new(other.velocity.x, other.velocity.z);

        let rel_pos = pos_j - pos_i;
        let rel_vel = vel_i - vel_j;
        let dist_sq = rel_pos.length_squared();
        let combined_radius = agent.radius + other.radius + self.config.min_clearance_margin;
        let combined_radius_sq = combined_radius * combined_radius;

        let tau = agent
            .time_horizon_override
            .unwrap_or(self.config.time_horizon);
        let inv_tau = 1.0 / tau;

        let weight_sum = agent.priority_weight + other.priority_weight;
        let alpha = if weight_sum > EPSILON {
            other.priority_weight / weight_sum
        } else {
            0.5
        };

        let (u, direction) = if dist_sq > combined_radius_sq {
            let w = rel_vel - rel_pos * inv_tau;
            let w_len_sq = w.length_squared();
            let dot_product1 = w.dot(rel_pos);

            if dot_product1 < 0.0 && dot_product1 * dot_product1 > combined_radius_sq * w_len_sq {
                let w_len = w_len_sq.sqrt();
                let unit_w = if w_len > EPSILON {
                    w / w_len
                } else {
                    deterministic_separation_dir(agent.id, other.id, rel_pos)
                };
                let dir = Vec2::new(unit_w.y, -unit_w.x);
                let u_vec = unit_w * (combined_radius * inv_tau - w_len);
                (u_vec, dir)
            } else {
                let leg = (dist_sq - combined_radius_sq).max(0.0).sqrt();
                let cross = det(rel_pos, w);
                let raw_dir = if cross > EPSILON || (cross.abs() <= EPSILON && agent.id < other.id)
                {
                    Vec2::new(
                        rel_pos.x * leg - rel_pos.y * combined_radius,
                        rel_pos.x * combined_radius + rel_pos.y * leg,
                    ) / dist_sq
                } else {
                    -Vec2::new(
                        rel_pos.x * leg + rel_pos.y * combined_radius,
                        -rel_pos.x * combined_radius + rel_pos.y * leg,
                    ) / dist_sq
                };
                let dir = normalize_or_fallback(
                    raw_dir,
                    deterministic_separation_dir(agent.id, other.id, rel_pos),
                );
                let dot_product2 = rel_vel.dot(dir);
                let u_vec = dir * dot_product2 - rel_vel;
                (u_vec, dir)
            }
        } else {
            let inv_dt = 1.0 / dt;
            let w = rel_vel - rel_pos * inv_dt;
            let w_len = w.length();
            let unit_w = if w_len > EPSILON {
                w / w_len
            } else {
                deterministic_separation_dir(agent.id, other.id, rel_pos)
            };
            let dir = Vec2::new(unit_w.y, -unit_w.x);
            let u_vec = unit_w * (combined_radius * inv_dt - w_len);
            (u_vec, dir)
        };

        let point = vel_i + u * alpha;
        if point.is_finite() && direction.is_finite() && direction.length_squared() > EPSILON {
            Some(OrcaHalfPlane {
                point,
                direction: direction.normalize(),
            })
        } else {
            None
        }
    }

    fn choose_deterministic_sidestep_side(
        &self,
        agent: &OrcaAgent,
        pos_xz: Vec2,
        pref_dir: Vec2,
        blocker_id: OrcaAgentId,
        is_opposing: bool,
    ) -> i8 {
        let right = Vec2::new(-pref_dir.y, pref_dir.x);
        let probe_dist = (agent.radius * 2.5 + self.config.min_clearance_margin).max(0.5);
        let right_clearance =
            self.probe_wall_clearance(pos_xz + right * probe_dist, agent.position.y, agent.height);
        let left_clearance =
            self.probe_wall_clearance(pos_xz - right * probe_dist, agent.position.y, agent.height);

        let clearance_diff = right_clearance - left_clearance;
        if clearance_diff.abs() > 0.15 {
            return if clearance_diff > 0.0 { 1 } else { -1 };
        }

        // Strict deterministic tie-breaking based on agent_id:
        // - In head-on opposition, keeping each agent to its own right (+1) separates them
        //   into opposite world lanes with zero ambiguity.
        // - In same-direction / stationary blockage, split cleanly by agent_id ordering.
        if is_opposing || agent.id < blocker_id {
            1
        } else {
            -1
        }
    }

    fn probe_wall_clearance(&self, probe_xz: Vec2, agent_y: f32, agent_height: f32) -> f32 {
        let mut min_dist = self.config.neighbor_distance.max(1.0);
        for obstacle in self.obstacles.values() {
            if !obstacle.overlaps_vertical(agent_y, agent_height) {
                continue;
            }
            let closest = closest_point_on_segment(probe_xz, obstacle.start, obstacle.end);
            let dist = (probe_xz - closest).length();
            if dist < min_dist {
                min_dist = dist;
            }
        }
        min_dist
    }

    fn clamp_position_against_obstacles(
        &self,
        prev_pos: Vec2,
        desired_pos: Vec2,
        radius: f32,
        agent_y: f32,
        agent_height: f32,
    ) -> (Vec2, bool) {
        if self.obstacles.is_empty() {
            return (desired_pos, false);
        }
        let min_dist = radius + self.config.min_clearance_margin;
        let mut pos = desired_pos;
        let mut clamped = false;

        // Swept crossing guard: prevent tunneling across any static segment in a single step.
        for obstacle in self.obstacles.values() {
            if !obstacle.overlaps_vertical(agent_y, agent_height) {
                continue;
            }
            if segments_intersect(prev_pos, pos, obstacle.start, obstacle.end) {
                let closest_prev = closest_point_on_segment(prev_pos, obstacle.start, obstacle.end);
                let prev_rel = prev_pos - closest_prev;
                let side_normal = if prev_rel.length_squared() > EPSILON * EPSILON {
                    prev_rel.normalize()
                } else {
                    deterministic_segment_normal(obstacle, OrcaAgentId(0))
                };
                // Project desired position back onto the original side of the wall.
                let closest_now = closest_point_on_segment(pos, obstacle.start, obstacle.end);
                pos = closest_now + side_normal * min_dist;
                clamped = true;
            }
        }

        // Iterative circle-segment depenetration in deterministic obstacle-ID order.
        for _ in 0..MAX_DEPENETRATION_ITERS {
            let mut moved = false;
            for obstacle in self.obstacles.values() {
                if !obstacle.overlaps_vertical(agent_y, agent_height) {
                    continue;
                }
                let closest = closest_point_on_segment(pos, obstacle.start, obstacle.end);
                let rel = pos - closest;
                let dist_sq = rel.length_squared();
                if dist_sq < min_dist * min_dist {
                    let dist = dist_sq.sqrt();
                    let normal = if dist > EPSILON {
                        rel / dist
                    } else {
                        let prev_rel = prev_pos
                            - closest_point_on_segment(prev_pos, obstacle.start, obstacle.end);
                        if prev_rel.length_squared() > EPSILON * EPSILON {
                            prev_rel.normalize()
                        } else {
                            deterministic_segment_normal(obstacle, OrcaAgentId(0))
                        }
                    };
                    pos = closest + normal * min_dist;
                    clamped = true;
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }

        (sanitize_vec2(pos), clamped)
    }
}

impl PieParticipant for OrcaCrowdSolver {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::crowd_orca::solver"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(OrcaCrowdSolverSnapshot {
            config: self.config,
            agents: self.agents.clone(),
            obstacles: self.obstacles.clone(),
            deadlock_states: self.deadlock_states.clone(),
            tick: self.tick,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.config = saved.config;
            self.agents = saved.agents;
            self.obstacles = saved.obstacles;
            self.deadlock_states = saved.deadlock_states;
            self.tick = saved.tick;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        OrcaCrowdSolver::state_hash(self)
    }
}

struct SingleSolveOutcome {
    velocity: Vec3,
    next_record: AgentDeadlockRecord,
    deadlock_active: bool,
    sidestep_sign: i8,
    orca_line_count: usize,
}

fn find_primary_blocker(
    agent: &OrcaAgent,
    pos_xz: Vec2,
    pref_dir: Vec2,
    neighbors: &[OrcaAgent],
) -> Option<(OrcaAgentId, bool)> {
    let mut best: Option<(f32, OrcaAgentId, bool)> = None;
    for other in neighbors {
        let other_pos = Vec2::new(other.position.x, other.position.z);
        let rel = other_pos - pos_xz;
        let dist = rel.length();
        let interaction_range = (agent.radius + other.radius) * 3.5 + 0.5;
        if dist > interaction_range {
            continue;
        }
        let forward_align = if dist > EPSILON {
            (rel / dist).dot(pref_dir)
        } else {
            1.0
        };
        if forward_align < 0.25 {
            continue;
        }
        let other_pref = Vec2::new(other.preferred_velocity.x, other.preferred_velocity.z);
        let other_pref_len = other_pref.length();
        let is_opposing =
            other_pref_len > EPSILON && (other_pref / other_pref_len).dot(pref_dir) < -0.25;
        let other_vel_len = Vec2::new(other.velocity.x, other.velocity.z).length();
        let is_slow_or_opposing = is_opposing || other_vel_len < agent.max_speed * 0.5;
        if !is_slow_or_opposing {
            continue;
        }
        let candidate = (dist, other.id, is_opposing);
        let replace = match best {
            None => true,
            Some(current) => {
                canonical_f32_cmp(candidate.0, current.0).then_with(|| candidate.1.cmp(&current.1))
                    == Ordering::Less
            }
        };
        if replace {
            best = Some(candidate);
        }
    }
    best.map(|(_, id, opposing)| (id, opposing))
}

fn solve_orca_lp(
    lines: &[OrcaHalfPlane],
    num_obst_lines: usize,
    max_speed: f32,
    pref_velocity: Vec2,
) -> Vec2 {
    let mut result = Vec2::ZERO;
    let line_fail = linear_program2(lines, max_speed, pref_velocity, false, &mut result);
    if line_fail < lines.len() {
        linear_program3(lines, num_obst_lines, line_fail, max_speed, &mut result);
    }
    clamp_vec2_length(sanitize_vec2(result), max_speed)
}

fn linear_program1(
    lines: &[OrcaHalfPlane],
    line_no: usize,
    radius: f32,
    opt_velocity: Vec2,
    direction_opt: bool,
    result: &mut Vec2,
) -> bool {
    let line = lines[line_no];
    let dot_product = line.point.dot(line.direction);
    let discriminant = dot_product * dot_product + radius * radius - line.point.length_squared();
    if discriminant < 0.0 {
        return false;
    }

    let sqrt_discriminant = discriminant.sqrt();
    let mut t_left = -dot_product - sqrt_discriminant;
    let mut t_right = -dot_product + sqrt_discriminant;

    for other in &lines[..line_no] {
        let denominator = det(line.direction, other.direction);
        let numerator = det(other.direction, line.point - other.point);

        if denominator.abs() <= EPSILON {
            if numerator < 0.0 {
                return false;
            }
            continue;
        }

        let t = numerator / denominator;
        if denominator >= 0.0 {
            t_right = t_right.min(t);
        } else {
            t_left = t_left.max(t);
        }

        if t_left > t_right {
            return false;
        }
    }

    if direction_opt {
        if opt_velocity.dot(line.direction) > 0.0 {
            *result = line.point + line.direction * t_right;
        } else {
            *result = line.point + line.direction * t_left;
        }
    } else {
        let t = line.direction.dot(opt_velocity - line.point);
        if t < t_left {
            *result = line.point + line.direction * t_left;
        } else if t > t_right {
            *result = line.point + line.direction * t_right;
        } else {
            *result = line.point + line.direction * t;
        }
    }

    true
}

fn linear_program2(
    lines: &[OrcaHalfPlane],
    radius: f32,
    opt_velocity: Vec2,
    direction_opt: bool,
    result: &mut Vec2,
) -> usize {
    if direction_opt {
        *result = opt_velocity * radius;
    } else if opt_velocity.length_squared() > radius * radius {
        *result = normalize_or_fallback(opt_velocity, Vec2::ZERO) * radius;
    } else {
        *result = opt_velocity;
    }

    for (i, line) in lines.iter().enumerate() {
        if det(line.direction, line.point - *result) > 0.0 {
            let temp_result = *result;
            if !linear_program1(lines, i, radius, opt_velocity, direction_opt, result) {
                *result = temp_result;
                return i;
            }
        }
    }

    lines.len()
}

fn linear_program3(
    lines: &[OrcaHalfPlane],
    num_obst_lines: usize,
    begin_line: usize,
    radius: f32,
    result: &mut Vec2,
) {
    let mut distance = 0.0_f32;
    let mut proj_lines: Vec<OrcaHalfPlane> = Vec::with_capacity(lines.len());

    for i in begin_line..lines.len() {
        let line_i = lines[i];
        if det(line_i.direction, line_i.point - *result) > distance {
            proj_lines.clear();
            proj_lines.extend_from_slice(&lines[..num_obst_lines.min(lines.len())]);

            for line_j in &lines[num_obst_lines.min(i)..i] {
                let determinant = det(line_i.direction, line_j.direction);
                let point = if determinant.abs() <= EPSILON {
                    if line_i.direction.dot(line_j.direction) > 0.0 {
                        continue;
                    }
                    0.5 * (line_i.point + line_j.point)
                } else {
                    line_i.point
                        + line_i.direction
                            * (det(line_j.direction, line_i.point - line_j.point) / determinant)
                };
                let diff = line_j.direction - line_i.direction;
                if diff.length_squared() <= EPSILON * EPSILON {
                    continue;
                }
                let direction = diff.normalize();
                proj_lines.push(OrcaHalfPlane { point, direction });
            }

            let temp_result = *result;
            let opt_dir = Vec2::new(-line_i.direction.y, line_i.direction.x);
            if linear_program2(&proj_lines, radius, opt_dir, true, result) < proj_lines.len() {
                *result = temp_result;
            }
            distance = det(line_i.direction, line_i.point - *result);
        }
    }
}

#[inline]
fn det(a: Vec2, b: Vec2) -> f32 {
    a.x * b.y - a.y * b.x
}

fn closest_point_on_segment(p: Vec2, a: Vec2, b: Vec2) -> Vec2 {
    let ab = b - a;
    let len_sq = ab.length_squared();
    if len_sq <= EPSILON * EPSILON {
        return a;
    }
    let t = ((p - a).dot(ab) / len_sq).clamp(0.0, 1.0);
    a + ab * t
}

fn segments_intersect(p1: Vec2, p2: Vec2, q1: Vec2, q2: Vec2) -> bool {
    let r = p2 - p1;
    let s = q2 - q1;
    let r_x_s = det(r, s);
    let q_minus_p = q1 - p1;
    let qmp_x_r = det(q_minus_p, r);

    if r_x_s.abs() <= EPSILON {
        if qmp_x_r.abs() > EPSILON {
            return false;
        }
        // Collinear overlap check
        let r_len_sq = r.length_squared();
        if r_len_sq <= EPSILON * EPSILON {
            return false;
        }
        let t0 = q_minus_p.dot(r) / r_len_sq;
        let t1 = (q2 - p1).dot(r) / r_len_sq;
        let (min_t, max_t) = if t0 <= t1 { (t0, t1) } else { (t1, t0) };
        return max_t >= 0.0 && min_t <= 1.0;
    }

    let t = det(q_minus_p, s) / r_x_s;
    let u = qmp_x_r / r_x_s;
    (0.0..=1.0).contains(&t) && (0.0..=1.0).contains(&u)
}

fn deterministic_segment_normal(obstacle: &OrcaStaticSegment, agent_id: OrcaAgentId) -> Vec2 {
    let seg = obstacle.end - obstacle.start;
    let base = if seg.length_squared() > EPSILON * EPSILON {
        let dir = seg.normalize();
        Vec2::new(-dir.y, dir.x)
    } else {
        Vec2::X
    };
    if (agent_id.0 ^ obstacle.id.0) & 1 == 0 {
        base
    } else {
        -base
    }
}

fn deterministic_separation_dir(
    agent_id: OrcaAgentId,
    other_id: OrcaAgentId,
    rel_pos: Vec2,
) -> Vec2 {
    if rel_pos.length_squared() > EPSILON * EPSILON {
        return (-rel_pos).normalize();
    }
    if agent_id < other_id {
        Vec2::new(1.0, 0.0)
    } else {
        Vec2::new(-1.0, 0.0)
    }
}

fn normalize_or_fallback(v: Vec2, fallback: Vec2) -> Vec2 {
    let len_sq = v.length_squared();
    if len_sq.is_finite() && len_sq > EPSILON * EPSILON {
        v / len_sq.sqrt()
    } else {
        fallback
    }
}

fn clamp_vec2_length(v: Vec2, max_len: f32) -> Vec2 {
    let clean = sanitize_vec2(v);
    let len_sq = clean.length_squared();
    if !len_sq.is_finite() || max_len <= 0.0 {
        return Vec2::ZERO;
    }
    if len_sq > max_len * max_len {
        clean * (max_len / len_sq.sqrt())
    } else {
        clean
    }
}

fn clamp_horizontal_vec3(v: Vec3, max_speed: f32) -> Vec3 {
    let xz = clamp_vec2_length(Vec2::new(v.x, v.z), max_speed);
    Vec3::new(xz.x, sanitize_f32(v.y, 0.0), xz.y)
}

fn sanitize_f32(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        if value == 0.0 { 0.0 } else { value }
    } else {
        fallback
    }
}

fn sanitize_range(value: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        let clamped = value.clamp(min, max);
        if clamped == 0.0 { 0.0 } else { clamped }
    } else {
        fallback
    }
}

fn sanitize_non_negative(value: f32, max: f32, fallback: f32) -> f32 {
    if value.is_finite() && value >= 0.0 {
        let clamped = value.min(max);
        if clamped == 0.0 { 0.0 } else { clamped }
    } else {
        fallback
    }
}

fn sanitize_dt(dt: f32) -> f32 {
    if dt.is_finite() && dt > 0.0 {
        dt.clamp(MIN_DT, MAX_DT)
    } else {
        1.0 / 60.0
    }
}

fn sanitize_vec2(v: Vec2) -> Vec2 {
    Vec2::new(sanitize_f32(v.x, 0.0), sanitize_f32(v.y, 0.0))
}

fn sanitize_vec3(v: Vec3) -> Vec3 {
    Vec3::new(
        sanitize_f32(v.x, 0.0),
        sanitize_f32(v.y, 0.0),
        sanitize_f32(v.z, 0.0),
    )
}

fn canonical_f32_cmp(a: f32, b: f32) -> Ordering {
    let fa = sanitize_f32(a, f32::MAX);
    let fb = sanitize_f32(b, f32::MAX);
    fa.total_cmp(&fb)
}

fn hash_f32(hasher: &mut blake3::Hasher, value: f32) {
    hasher.update(&canonical_f32_bits(value).to_le_bytes());
}

fn hash_vec2(hasher: &mut blake3::Hasher, v: Vec2) {
    hash_f32(hasher, v.x);
    hash_f32(hasher, v.y);
}

fn hash_vec3(hasher: &mut blake3::Hasher, v: Vec3) {
    hash_f32(hasher, v.x);
    hash_f32(hasher, v.y);
    hash_f32(hasher, v.z);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_on_agents_separate_without_collision_and_respect_max_speed() {
        let mut solver = OrcaCrowdSolver::new(OrcaConfig::default());
        solver.upsert_agent(OrcaAgent::new(
            OrcaAgentId(1),
            Vec3::new(-3.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 0.0),
            0.4,
            2.0,
        ));
        solver.upsert_agent(OrcaAgent::new(
            OrcaAgentId(2),
            Vec3::new(3.0, 0.0, 0.0),
            Vec3::new(-2.0, 0.0, 0.0),
            0.4,
            2.0,
        ));

        let mut min_dist = f32::MAX;
        for _ in 0..80 {
            let report = solver.step(0.05);
            let a = report.results[&OrcaAgentId(1)];
            let b = report.results[&OrcaAgentId(2)];
            assert!(Vec2::new(a.velocity.x, a.velocity.z).length() <= 2.0 + 1.0e-3);
            assert!(Vec2::new(b.velocity.x, b.velocity.z).length() <= 2.0 + 1.0e-3);
            let d = (Vec2::new(a.position.x, a.position.z) - Vec2::new(b.position.x, b.position.z))
                .length();
            min_dist = min_dist.min(d);
        }

        assert!(
            min_dist >= 0.72,
            "agents should maintain separation, got min_dist={min_dist}"
        );
        assert!(solver.agent(OrcaAgentId(1)).unwrap().position.x > 0.5);
        assert!(solver.agent(OrcaAgentId(2)).unwrap().position.x < -0.5);
    }

    #[test]
    fn priority_weight_causes_lower_priority_agent_to_yield_more() {
        let mut solver = OrcaCrowdSolver::new(OrcaConfig::default());
        solver.upsert_agent(
            OrcaAgent::new(
                OrcaAgentId(10),
                Vec3::new(-1.5, 0.0, 0.0),
                Vec3::new(2.0, 0.0, 0.0),
                0.45,
                2.0,
            )
            .with_velocity(Vec3::new(2.0, 0.0, 0.0))
            .with_priority_weight(9.0),
        );
        solver.upsert_agent(
            OrcaAgent::new(
                OrcaAgentId(20),
                Vec3::new(1.5, 0.0, 0.0),
                Vec3::new(-2.0, 0.0, 0.0),
                0.45,
                2.0,
            )
            .with_velocity(Vec3::new(-2.0, 0.0, 0.0))
            .with_priority_weight(1.0),
        );

        let velocities = solver.solve_velocities(0.05);
        let high_v = Vec2::new(
            velocities[&OrcaAgentId(10)].x,
            velocities[&OrcaAgentId(10)].z,
        );
        let low_v = Vec2::new(
            velocities[&OrcaAgentId(20)].x,
            velocities[&OrcaAgentId(20)].z,
        );
        let high_dev = (high_v - Vec2::new(2.0, 0.0)).length();
        let low_dev = (low_v - Vec2::new(-2.0, 0.0)).length();
        assert!(
            low_dev > high_dev * 2.0,
            "expected low priority agent to yield much more: high_dev={high_dev}, low_dev={low_dev}"
        );
    }

    #[test]
    fn vertical_2_5d_separation_ignores_agents_on_different_floors() {
        let mut solver = OrcaCrowdSolver::new(OrcaConfig::default());
        solver.upsert_agent(OrcaAgent::new(
            OrcaAgentId(1),
            Vec3::new(-1.0, 0.0, 0.0),
            Vec3::new(2.0, 0.0, 0.0),
            0.5,
            2.0,
        ));
        solver.upsert_agent(OrcaAgent::new(
            OrcaAgentId(2),
            Vec3::new(1.0, 4.0, 0.0),
            Vec3::new(-2.0, 0.0, 0.0),
            0.5,
            2.0,
        ));

        let velocities = solver.solve_velocities(0.05);
        assert!((velocities[&OrcaAgentId(1)].x - 2.0).abs() < 1.0e-4);
        assert!(velocities[&OrcaAgentId(1)].z.abs() < 1.0e-4);
        assert!((velocities[&OrcaAgentId(2)].x + 2.0).abs() < 1.0e-4);
        assert!(velocities[&OrcaAgentId(2)].z.abs() < 1.0e-4);
    }

    #[test]
    fn nan_and_inf_inputs_never_panic_and_produce_finite_outputs() {
        let mut solver = OrcaCrowdSolver::new(OrcaConfig {
            time_horizon: f32::NAN,
            time_horizon_obst: f32::INFINITY,
            neighbor_distance: f32::NEG_INFINITY,
            max_neighbors: 16,
            vertical_clearance: f32::NAN,
            deadlock_stall_ticks: 0,
            deadlock_progress_ratio: f32::NAN,
            deadlock_sidestep_strength: f32::INFINITY,
            deadlock_release_ticks: 0,
            min_clearance_margin: -5.0,
        });
        solver.upsert_agent(
            OrcaAgent::new(
                OrcaAgentId(1),
                Vec3::new(f32::NAN, f32::INFINITY, f32::NEG_INFINITY),
                Vec3::new(f32::INFINITY, f32::NAN, 1.0),
                f32::NAN,
                f32::INFINITY,
            )
            .with_priority_weight(f32::NAN)
            .with_time_horizon(f32::NEG_INFINITY),
        );
        solver.upsert_obstacle(OrcaStaticSegment::new(
            OrcaObstacleId(1),
            Vec2::new(f32::NAN, 1.0),
            Vec2::new(1.0, f32::INFINITY),
        ));

        let report = solver.step(f32::NAN);
        let res = report.results[&OrcaAgentId(1)];
        assert!(res.position.is_finite());
        assert!(res.velocity.is_finite());
    }
}
