//! Deterministic escort leash tether window and catch-up replanning planner.
//!
//! Uses pure integer millimeter coordinates (`i64`), overflow-safe squared
//! distances (`u128`), and monotonic `u64` ticks with zero floating-point math.

use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::pie::PieParticipant;

const STATE_HASH_DOMAIN_PREFIX: &[u8] = b"unbound.nav.nav_escort_leash_tether_planner.v1";

/// Unique identifier for an escorted NPC agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EscortAgentId(pub u64);

/// Unique identifier for an escort leader (e.g., player or convoy lead).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaderId(pub u64);

/// 3D world position quantized in integer millimeters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pos3Mm {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl Pos3Mm {
    /// Constructs a millimeter-quantized 3D position.
    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }
}

/// Four-state deterministic escort leash state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscortLeashState {
    Follow,
    HoldAndWait,
    CatchUpSprint,
    TeleportRecover,
}

impl EscortLeashState {
    const fn as_u8(self) -> u8 {
        match self {
            Self::Follow => 0,
            Self::HoldAndWait => 1,
            Self::CatchUpSprint => 2,
            Self::TeleportRecover => 3,
        }
    }
}

/// Configuration for [`NavEscortLeashTetherPlanner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscortLeashConfig {
    pub follow_radius_mm: u32,
    pub wait_radius_mm: u32,
    pub catchup_radius_mm: u32,
    pub teleport_radius_mm: u32,
    pub hysteresis_mm: u32,
    pub replan_cooldown_ticks: u32,
    pub max_wait_ticks_before_warn: u32,
    pub max_pairs: usize,
}

/// Per-tick deterministic directive returned for an escort pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EscortDirective {
    pub agent: EscortAgentId,
    pub leader: LeaderId,
    pub state: EscortLeashState,
    pub should_replan: bool,
    pub wait_warning: bool,
    pub dist_sq_mm: u128,
}

/// Error returned by [`NavEscortLeashTetherPlanner`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscortLeashError {
    InvalidConfig(&'static str),
    CapacityExceeded,
    AgentNotRegistered(EscortAgentId),
}

impl fmt::Display for EscortLeashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid escort leash config: {reason}"),
            Self::CapacityExceeded => write!(f, "escort pair capacity exceeded"),
            Self::AgentNotRegistered(agent) => {
                write!(f, "escort agent {} is not registered", agent.0)
            }
        }
    }
}

impl std::error::Error for EscortLeashError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EscortPairRuntime {
    leader: LeaderId,
    state: EscortLeashState,
    wait_ticks: u64,
    last_replan_tick: Option<u64>,
    last_tick: Option<u64>,
}

#[derive(Debug, Clone)]
struct NavEscortLeashTetherPlannerPieSnapshot {
    pairs: BTreeMap<EscortAgentId, EscortPairRuntime>,
}

/// Deterministic escort leash tether window and catch-up replanning planner.
#[derive(Debug, Clone)]
pub struct NavEscortLeashTetherPlanner {
    config: EscortLeashConfig,
    pairs: BTreeMap<EscortAgentId, EscortPairRuntime>,
    pie_snapshot: Option<Box<NavEscortLeashTetherPlannerPieSnapshot>>,
}

impl NavEscortLeashTetherPlanner {
    /// Creates a new planner after validating monotonic radius and capacity invariants.
    pub fn new(config: EscortLeashConfig) -> Result<Self, EscortLeashError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            pairs: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Registers or rebinds an escort agent to a leader.
    pub fn register_pair(
        &mut self,
        agent: EscortAgentId,
        leader: LeaderId,
    ) -> Result<(), EscortLeashError> {
        if !self.pairs.contains_key(&agent) && self.pairs.len() >= self.config.max_pairs {
            return Err(EscortLeashError::CapacityExceeded);
        }
        self.pairs.insert(
            agent,
            EscortPairRuntime {
                leader,
                state: EscortLeashState::Follow,
                wait_ticks: 0,
                last_replan_tick: None,
                last_tick: None,
            },
        );
        Ok(())
    }

    /// Unregisters an escort agent, returning `true` if it existed.
    pub fn unregister_agent(&mut self, agent: EscortAgentId) -> bool {
        self.pairs.remove(&agent).is_some()
    }

    /// Evaluates the escort leash state machine for one agent at `current_tick`.
    pub fn evaluate_tick(
        &mut self,
        current_tick: u64,
        agent: EscortAgentId,
        agent_pos: Pos3Mm,
        leader_pos: Pos3Mm,
    ) -> Result<EscortDirective, EscortLeashError> {
        let entry = self
            .pairs
            .get_mut(&agent)
            .ok_or(EscortLeashError::AgentNotRegistered(agent))?;

        let dist_sq_mm = distance_sq_mm(agent_pos, leader_pos);
        let prev_state = entry.state;
        let next_state = transition_state(prev_state, dist_sq_mm, &self.config);

        let delta_ticks = entry
            .last_tick
            .map_or(0, |prev| current_tick.saturating_sub(prev));
        entry.last_tick = Some(
            entry
                .last_tick
                .map_or(current_tick, |prev| prev.max(current_tick)),
        );

        if next_state == EscortLeashState::HoldAndWait {
            if prev_state == EscortLeashState::HoldAndWait {
                entry.wait_ticks = entry.wait_ticks.saturating_add(delta_ticks);
            } else {
                entry.wait_ticks = 0;
            }
        } else {
            entry.wait_ticks = 0;
        }

        let wait_warning = next_state == EscortLeashState::HoldAndWait
            && entry.wait_ticks >= u64::from(self.config.max_wait_ticks_before_warn);

        let wants_replan = match next_state {
            EscortLeashState::Follow => dist_sq_mm >= radius_sq_mm(self.config.follow_radius_mm),
            EscortLeashState::HoldAndWait => false,
            EscortLeashState::CatchUpSprint | EscortLeashState::TeleportRecover => true,
        };

        let in_cooldown = entry.last_replan_tick.is_some_and(|last| {
            current_tick < last.saturating_add(u64::from(self.config.replan_cooldown_ticks))
        });
        let escalated_to_teleport = prev_state != EscortLeashState::TeleportRecover
            && next_state == EscortLeashState::TeleportRecover;

        let should_replan = escalated_to_teleport || (wants_replan && !in_cooldown);
        if should_replan {
            entry.last_replan_tick = Some(current_tick);
        }

        entry.state = next_state;

        Ok(EscortDirective {
            agent,
            leader: entry.leader,
            state: next_state,
            should_replan,
            wait_warning,
            dist_sq_mm,
        })
    }

    /// Computes a domain-separated BLAKE3 hash of configuration and all active pair states.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(STATE_HASH_DOMAIN_PREFIX);
        hasher.update(&self.config.follow_radius_mm.to_le_bytes());
        hasher.update(&self.config.wait_radius_mm.to_le_bytes());
        hasher.update(&self.config.catchup_radius_mm.to_le_bytes());
        hasher.update(&self.config.teleport_radius_mm.to_le_bytes());
        hasher.update(&self.config.hysteresis_mm.to_le_bytes());
        hasher.update(&self.config.replan_cooldown_ticks.to_le_bytes());
        hasher.update(&self.config.max_wait_ticks_before_warn.to_le_bytes());
        hasher.update(&(self.config.max_pairs as u64).to_le_bytes());

        hasher.update(&(self.pairs.len() as u64).to_le_bytes());
        for (agent_id, runtime) in &self.pairs {
            hasher.update(&agent_id.0.to_le_bytes());
            hasher.update(&runtime.leader.0.to_le_bytes());
            hasher.update(&[runtime.state.as_u8()]);
            hasher.update(&runtime.wait_ticks.to_le_bytes());
            encode_optional_u64(&mut hasher, runtime.last_replan_tick);
            encode_optional_u64(&mut hasher, runtime.last_tick);
        }
        *hasher.finalize().as_bytes()
    }

    /// Clears all registered pairs and runtime timers while preserving initial configuration.
    pub fn reset_for_pie(&mut self) {
        self.pairs.clear();
    }
}

impl PieParticipant for NavEscortLeashTetherPlanner {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::nav_escort_leash_tether_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(NavEscortLeashTetherPlannerPieSnapshot {
            pairs: self.pairs.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.pairs = snapshot.pairs;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &EscortLeashConfig) -> Result<(), EscortLeashError> {
    if config.follow_radius_mm == 0 {
        return Err(EscortLeashError::InvalidConfig(
            "follow_radius_mm must be greater than 0",
        ));
    }
    if config.wait_radius_mm <= config.follow_radius_mm {
        return Err(EscortLeashError::InvalidConfig(
            "wait_radius_mm must be greater than follow_radius_mm",
        ));
    }
    if config.catchup_radius_mm <= config.wait_radius_mm {
        return Err(EscortLeashError::InvalidConfig(
            "catchup_radius_mm must be greater than wait_radius_mm",
        ));
    }
    if config.teleport_radius_mm <= config.catchup_radius_mm {
        return Err(EscortLeashError::InvalidConfig(
            "teleport_radius_mm must be greater than catchup_radius_mm",
        ));
    }
    if config.hysteresis_mm >= config.follow_radius_mm {
        return Err(EscortLeashError::InvalidConfig(
            "hysteresis_mm must be less than follow_radius_mm",
        ));
    }
    if config.max_pairs == 0 {
        return Err(EscortLeashError::InvalidConfig(
            "max_pairs must be greater than 0",
        ));
    }
    Ok(())
}

#[inline]
fn radius_sq_mm(radius_mm: u32) -> u128 {
    let r = u128::from(radius_mm);
    r * r
}

#[inline]
fn distance_sq_mm(a: Pos3Mm, b: Pos3Mm) -> u128 {
    let dx = i128::from(a.x) - i128::from(b.x);
    let dy = i128::from(a.y) - i128::from(b.y);
    let dz = i128::from(a.z) - i128::from(b.z);

    let dx_sq = dx.unsigned_abs().saturating_mul(dx.unsigned_abs());
    let dy_sq = dy.unsigned_abs().saturating_mul(dy.unsigned_abs());
    let dz_sq = dz.unsigned_abs().saturating_mul(dz.unsigned_abs());

    dx_sq.saturating_add(dy_sq).saturating_add(dz_sq)
}

fn transition_state(
    current: EscortLeashState,
    dist_sq_mm: u128,
    config: &EscortLeashConfig,
) -> EscortLeashState {
    let wait_up_sq = radius_sq_mm(config.wait_radius_mm);
    let catchup_up_sq = radius_sq_mm(config.catchup_radius_mm);
    let teleport_up_sq = radius_sq_mm(config.teleport_radius_mm);

    let wait_down_sq = radius_sq_mm(config.wait_radius_mm.saturating_sub(config.hysteresis_mm));
    let catchup_down_sq = radius_sq_mm(
        config
            .catchup_radius_mm
            .saturating_sub(config.hysteresis_mm),
    );
    let teleport_down_sq = radius_sq_mm(
        config
            .teleport_radius_mm
            .saturating_sub(config.hysteresis_mm),
    );

    match current {
        EscortLeashState::Follow => {
            if dist_sq_mm >= teleport_up_sq {
                EscortLeashState::TeleportRecover
            } else if dist_sq_mm >= catchup_up_sq {
                EscortLeashState::CatchUpSprint
            } else if dist_sq_mm >= wait_up_sq {
                EscortLeashState::HoldAndWait
            } else {
                EscortLeashState::Follow
            }
        }
        EscortLeashState::HoldAndWait => {
            if dist_sq_mm >= teleport_up_sq {
                EscortLeashState::TeleportRecover
            } else if dist_sq_mm >= catchup_up_sq {
                EscortLeashState::CatchUpSprint
            } else if dist_sq_mm >= wait_down_sq {
                EscortLeashState::HoldAndWait
            } else {
                EscortLeashState::Follow
            }
        }
        EscortLeashState::CatchUpSprint => {
            if dist_sq_mm >= teleport_up_sq {
                EscortLeashState::TeleportRecover
            } else if dist_sq_mm >= catchup_down_sq {
                EscortLeashState::CatchUpSprint
            } else if dist_sq_mm >= wait_down_sq {
                EscortLeashState::HoldAndWait
            } else {
                EscortLeashState::Follow
            }
        }
        EscortLeashState::TeleportRecover => {
            if dist_sq_mm >= teleport_down_sq {
                EscortLeashState::TeleportRecover
            } else if dist_sq_mm >= catchup_down_sq {
                EscortLeashState::CatchUpSprint
            } else if dist_sq_mm >= wait_down_sq {
                EscortLeashState::HoldAndWait
            } else {
                EscortLeashState::Follow
            }
        }
    }
}

#[inline]
fn encode_optional_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1_u8]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0_u8]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_config() -> EscortLeashConfig {
        EscortLeashConfig {
            follow_radius_mm: 2_000,
            wait_radius_mm: 5_000,
            catchup_radius_mm: 10_000,
            teleport_radius_mm: 20_000,
            hysteresis_mm: 500,
            replan_cooldown_ticks: 10,
            max_wait_ticks_before_warn: 15,
            max_pairs: 4,
        }
    }

    #[test]
    fn config_validation_rejects_non_monotonic_radii_and_invalid_bounds() {
        let mut cfg = default_config();
        cfg.follow_radius_mm = 0;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));

        let mut cfg = default_config();
        cfg.wait_radius_mm = cfg.follow_radius_mm;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));

        let mut cfg = default_config();
        cfg.catchup_radius_mm = cfg.wait_radius_mm;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));

        let mut cfg = default_config();
        cfg.teleport_radius_mm = cfg.catchup_radius_mm;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));

        let mut cfg = default_config();
        cfg.hysteresis_mm = cfg.follow_radius_mm;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));

        let mut cfg = default_config();
        cfg.max_pairs = 0;
        assert!(matches!(
            NavEscortLeashTetherPlanner::new(cfg),
            Err(EscortLeashError::InvalidConfig(_))
        ));
    }

    #[test]
    fn extreme_i64_coordinates_never_overflow_or_panic() {
        let mut planner = NavEscortLeashTetherPlanner::new(default_config())
            .unwrap_or_else(|err| panic!("valid config failed: {err}"));
        let agent = EscortAgentId(1);
        let leader = LeaderId(100);
        assert_eq!(planner.register_pair(agent, leader), Ok(()));

        let directive = planner
            .evaluate_tick(
                1,
                agent,
                Pos3Mm::new(i64::MIN, i64::MIN, i64::MIN),
                Pos3Mm::new(i64::MAX, i64::MAX, i64::MAX),
            )
            .unwrap_or_else(|err| panic!("evaluate_tick failed: {err}"));
        assert_eq!(directive.state, EscortLeashState::TeleportRecover);
        assert!(directive.should_replan);
        assert_eq!(directive.dist_sq_mm, u128::MAX);
    }

    #[test]
    fn hysteresis_prevents_oscillation_on_state_boundaries() {
        let mut planner = NavEscortLeashTetherPlanner::new(default_config())
            .unwrap_or_else(|err| panic!("valid config failed: {err}"));
        let agent = EscortAgentId(7);
        let leader = LeaderId(1);
        assert_eq!(planner.register_pair(agent, leader), Ok(()));

        let d1 = planner
            .evaluate_tick(1, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(5_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 1 failed: {err}"));
        assert_eq!(d1.state, EscortLeashState::HoldAndWait);

        // Inside hysteresis band [4500, 5000): remains HoldAndWait.
        let d2 = planner
            .evaluate_tick(2, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(4_600, 0, 0))
            .unwrap_or_else(|err| panic!("tick 2 failed: {err}"));
        assert_eq!(d2.state, EscortLeashState::HoldAndWait);

        // Drops below wait_radius - hysteresis (4500): returns to Follow.
        let d3 = planner
            .evaluate_tick(3, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(4_499, 0, 0))
            .unwrap_or_else(|err| panic!("tick 3 failed: {err}"));
        assert_eq!(d3.state, EscortLeashState::Follow);
    }

    #[test]
    fn replan_cooldown_throttles_until_expiry_except_teleport_escalation() {
        let mut planner = NavEscortLeashTetherPlanner::new(default_config())
            .unwrap_or_else(|err| panic!("valid config failed: {err}"));
        let agent = EscortAgentId(9);
        let leader = LeaderId(2);
        assert_eq!(planner.register_pair(agent, leader), Ok(()));

        // First CatchUpSprint replans immediately.
        let d1 = planner
            .evaluate_tick(10, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(11_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 10 failed: {err}"));
        assert_eq!(d1.state, EscortLeashState::CatchUpSprint);
        assert!(d1.should_replan);

        // Within cooldown [10, 20): suppressed.
        let d2 = planner
            .evaluate_tick(15, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(12_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 15 failed: {err}"));
        assert_eq!(d2.state, EscortLeashState::CatchUpSprint);
        assert!(!d2.should_replan);

        // Escalation to TeleportRecover bypasses cooldown.
        let d3 = planner
            .evaluate_tick(16, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(21_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 16 failed: {err}"));
        assert_eq!(d3.state, EscortLeashState::TeleportRecover);
        assert!(d3.should_replan);

        // Staying in TeleportRecover during new cooldown [16, 26) is throttled.
        let d4 = planner
            .evaluate_tick(20, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(22_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 20 failed: {err}"));
        assert_eq!(d4.state, EscortLeashState::TeleportRecover);
        assert!(!d4.should_replan);

        // Once cooldown expires at tick 26, replan resumes.
        let d5 = planner
            .evaluate_tick(26, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(22_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 26 failed: {err}"));
        assert_eq!(d5.state, EscortLeashState::TeleportRecover);
        assert!(d5.should_replan);
    }

    #[test]
    fn non_monotonic_tick_regression_uses_saturating_zero_delta() {
        let mut planner = NavEscortLeashTetherPlanner::new(default_config())
            .unwrap_or_else(|err| panic!("valid config failed: {err}"));
        let agent = EscortAgentId(3);
        let leader = LeaderId(4);
        assert_eq!(planner.register_pair(agent, leader), Ok(()));

        let d1 = planner
            .evaluate_tick(100, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(6_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 100 failed: {err}"));
        assert_eq!(d1.state, EscortLeashState::HoldAndWait);
        assert!(!d1.wait_warning);

        // Clock moves backward: must not underflow or prematurely trigger warning.
        let d2 = planner
            .evaluate_tick(50, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(6_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 50 failed: {err}"));
        assert_eq!(d2.state, EscortLeashState::HoldAndWait);
        assert!(!d2.wait_warning);

        // Advancing 15 ticks past the recorded high-water mark (100 -> 115) triggers warning.
        let d3 = planner
            .evaluate_tick(115, agent, Pos3Mm::new(0, 0, 0), Pos3Mm::new(6_000, 0, 0))
            .unwrap_or_else(|err| panic!("tick 115 failed: {err}"));
        assert_eq!(d3.state, EscortLeashState::HoldAndWait);
        assert!(d3.wait_warning);
    }

    #[test]
    fn pie_reset_restores_initial_hash_without_residue() {
        let mut planner = NavEscortLeashTetherPlanner::new(default_config())
            .unwrap_or_else(|err| panic!("valid config failed: {err}"));
        let initial_hash = planner.state_hash();

        assert_eq!(
            planner.register_pair(EscortAgentId(1), LeaderId(10)),
            Ok(())
        );
        let _ = planner.evaluate_tick(
            5,
            EscortAgentId(1),
            Pos3Mm::new(0, 0, 0),
            Pos3Mm::new(12_000, 0, 0),
        );
        assert_ne!(planner.state_hash(), initial_hash);

        planner.reset_for_pie();
        assert_eq!(planner.state_hash(), initial_hash);
        assert!(!planner.unregister_agent(EscortAgentId(1)));
    }
}
