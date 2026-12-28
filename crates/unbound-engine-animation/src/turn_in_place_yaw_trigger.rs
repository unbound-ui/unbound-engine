use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`TurnInPlaceYawTrigger::state_hash`].
pub const TURN_IN_PLACE_HASH_DOMAIN: &[u8] = b"unbound.animation.turn_in_place_yaw_trigger.v1";

/// Full circle in millidegrees (`360°`).
pub const FULL_TURN_MDEG: i32 = 360_000;

/// Half circle in millidegrees (`180°`).
pub const HALF_TURN_MDEG: i32 = 180_000;

const FULL_TURN_MDEG_I64: i64 = 360_000;
const HALF_TURN_MDEG_I64: i64 = 180_000;
const MILLIS_PER_SEC: u128 = 1_000;

/// Stable identifier for a character rig tracked by [`TurnInPlaceYawTrigger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CharacterRigId(pub u64);

/// Deterministic turn-in-place action state emitted for animation state machines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnAction {
    Idle,
    TurnLeft90,
    TurnRight90,
    TurnLeft180,
    TurnRight180,
}

impl TurnAction {
    #[inline]
    const fn discriminant(self) -> u32 {
        match self {
            Self::Idle => 0,
            Self::TurnLeft90 => 1,
            Self::TurnRight90 => 2,
            Self::TurnLeft180 => 3,
            Self::TurnRight180 => 4,
        }
    }
}

/// Pure-integer configuration for [`TurnInPlaceYawTrigger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnInPlaceConfig {
    /// Yaw error threshold in millidegrees to trigger a 90-degree turn.
    pub trigger_90_mdeg: i32,
    /// Yaw error threshold in millidegrees to trigger a 180-degree turn.
    pub trigger_180_mdeg: i32,
    /// Convergence epsilon in millidegrees to snap root yaw to target and finish turning.
    pub settle_epsilon_mdeg: i32,
    /// Maximum root yaw rotation speed in millidegrees per second.
    pub max_turn_rate_mdeg_per_sec: u32,
    /// Minimum cooldown in milliseconds after settling before another turn can trigger.
    pub retrigger_cooldown_ms: u32,
    /// Maximum number of tracked character rigs.
    pub max_rigs: usize,
}

impl Default for TurnInPlaceConfig {
    fn default() -> Self {
        Self {
            trigger_90_mdeg: 65_000,
            trigger_180_mdeg: 135_000,
            settle_epsilon_mdeg: 1_500,
            max_turn_rate_mdeg_per_sec: 360_000,
            retrigger_cooldown_ms: 150,
            max_rigs: 256,
        }
    }
}

/// Per-step output consumed by animation state machines and root-bone blenders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnInPlaceStepOutput {
    pub rig_id: CharacterRigId,
    pub action: TurnAction,
    pub root_yaw_mdeg: i32,
    pub remaining_yaw_error_mdeg: i32,
    pub just_triggered: bool,
    pub just_settled: bool,
}

/// Error returned by [`TurnInPlaceYawTrigger`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TurnInPlaceError {
    InvalidConfig(&'static str),
    CapacityExceeded,
}

impl fmt::Display for TurnInPlaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(reason) => write!(f, "invalid turn-in-place config: {reason}"),
            Self::CapacityExceeded => write!(f, "turn-in-place rig capacity exceeded"),
        }
    }
}

impl std::error::Error for TurnInPlaceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RigTurnState {
    root_yaw_mdeg: i32,
    target_yaw_mdeg: i32,
    action: TurnAction,
    cooldown_remaining_ms: u32,
}

/// Deterministic integer-only turn-in-place yaw trigger and root rotation aligner.
#[derive(Debug, Clone)]
pub struct TurnInPlaceYawTrigger {
    config: TurnInPlaceConfig,
    rigs: BTreeMap<CharacterRigId, RigTurnState>,
    pie_snapshot: Option<BTreeMap<CharacterRigId, RigTurnState>>,
}

impl TurnInPlaceYawTrigger {
    /// Creates a new [`TurnInPlaceYawTrigger`] after validating all configuration invariants.
    pub fn new(config: TurnInPlaceConfig) -> Result<Self, TurnInPlaceError> {
        validate_config(&config)?;
        Ok(Self {
            config,
            rigs: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the immutable configuration of this trigger.
    #[must_use]
    pub fn config(&self) -> &TurnInPlaceConfig {
        &self.config
    }

    /// Returns the number of currently tracked character rigs.
    #[must_use]
    pub fn rig_count(&self) -> usize {
        self.rigs.len()
    }

    /// Removes a tracked rig, returning `true` if it was present.
    pub fn remove_rig(&mut self, rig_id: CharacterRigId) -> bool {
        self.rigs.remove(&rig_id).is_some()
    }

    /// Synchronizes root yaw while the character is moving, immediately aborting any
    /// in-progress turn-in-place action and clearing remaining retrigger cooldown.
    pub fn sync_moving_yaw(
        &mut self,
        rig_id: CharacterRigId,
        yaw_mdeg: i32,
    ) -> Result<(), TurnInPlaceError> {
        let normalized_yaw = normalize_yaw_mdeg_i64(i64::from(yaw_mdeg));
        if !self.rigs.contains_key(&rig_id) && self.rigs.len() >= self.config.max_rigs {
            return Err(TurnInPlaceError::CapacityExceeded);
        }
        self.rigs.insert(
            rig_id,
            RigTurnState {
                root_yaw_mdeg: normalized_yaw,
                target_yaw_mdeg: normalized_yaw,
                action: TurnAction::Idle,
                cooldown_remaining_ms: 0,
            },
        );
        Ok(())
    }

    /// Steps a standing/idle character rig by `dt_ms` toward `aim_yaw_mdeg`.
    pub fn step_idle(
        &mut self,
        rig_id: CharacterRigId,
        aim_yaw_mdeg: i32,
        dt_ms: u32,
    ) -> Result<TurnInPlaceStepOutput, TurnInPlaceError> {
        let aim_yaw = normalize_yaw_mdeg_i64(i64::from(aim_yaw_mdeg));
        if !self.rigs.contains_key(&rig_id) {
            if self.rigs.len() >= self.config.max_rigs {
                return Err(TurnInPlaceError::CapacityExceeded);
            }
            self.rigs.insert(
                rig_id,
                RigTurnState {
                    root_yaw_mdeg: aim_yaw,
                    target_yaw_mdeg: aim_yaw,
                    action: TurnAction::Idle,
                    cooldown_remaining_ms: 0,
                },
            );
        }

        let Some(state) = self.rigs.get_mut(&rig_id) else {
            return Err(TurnInPlaceError::CapacityExceeded);
        };

        let mut just_triggered = false;
        let mut just_settled = false;

        if state.action == TurnAction::Idle {
            state.cooldown_remaining_ms = state.cooldown_remaining_ms.saturating_sub(dt_ms);
            let aim_error = shortest_yaw_delta_mdeg(state.root_yaw_mdeg, aim_yaw);
            if state.cooldown_remaining_ms == 0
                && let Some(triggered_action) = select_turn_action(aim_error, &self.config)
            {
                state.action = triggered_action;
                state.target_yaw_mdeg = aim_yaw;
                just_triggered = true;
            }
        }

        let remaining_yaw_error_mdeg = if state.action != TurnAction::Idle {
            let err = shortest_yaw_delta_mdeg(state.root_yaw_mdeg, state.target_yaw_mdeg);
            let abs_err = u128::from(i64::from(err).unsigned_abs());
            let max_step = (u128::from(self.config.max_turn_rate_mdeg_per_sec) * u128::from(dt_ms))
                / MILLIS_PER_SEC;
            let step_mag = max_step.min(abs_err) as i64;

            let signed_step = if err == HALF_TURN_MDEG && state.action == TurnAction::TurnLeft180 {
                -step_mag
            } else if err >= 0 {
                step_mag
            } else {
                -step_mag
            };

            state.root_yaw_mdeg =
                normalize_yaw_mdeg_i64(i64::from(state.root_yaw_mdeg) + signed_step);
            let remaining = shortest_yaw_delta_mdeg(state.root_yaw_mdeg, state.target_yaw_mdeg);
            if i64::from(remaining).abs() <= i64::from(self.config.settle_epsilon_mdeg) {
                state.root_yaw_mdeg = state.target_yaw_mdeg;
                state.action = TurnAction::Idle;
                state.cooldown_remaining_ms = self.config.retrigger_cooldown_ms;
                just_settled = true;
                0
            } else {
                remaining
            }
        } else {
            shortest_yaw_delta_mdeg(state.root_yaw_mdeg, aim_yaw)
        };

        Ok(TurnInPlaceStepOutput {
            rig_id,
            action: state.action,
            root_yaw_mdeg: state.root_yaw_mdeg,
            remaining_yaw_error_mdeg,
            just_triggered,
            just_settled,
        })
    }

    /// Computes a domain-separated BLAKE3 hash over configuration and all rig states in key order.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(TURN_IN_PLACE_HASH_DOMAIN);
        hasher.write_i64(i64::from(self.config.trigger_90_mdeg));
        hasher.write_i64(i64::from(self.config.trigger_180_mdeg));
        hasher.write_i64(i64::from(self.config.settle_epsilon_mdeg));
        hasher.write_u32(self.config.max_turn_rate_mdeg_per_sec);
        hasher.write_u32(self.config.retrigger_cooldown_ms);
        hasher.write_u64(self.config.max_rigs as u64);
        hasher.write_u64(self.rigs.len() as u64);
        for (&rig_id, state) in &self.rigs {
            hasher.write_u64(rig_id.0);
            hasher.write_i64(i64::from(state.root_yaw_mdeg));
            hasher.write_i64(i64::from(state.target_yaw_mdeg));
            hasher.write_u32(state.action.discriminant());
            hasher.write_u32(state.cooldown_remaining_ms);
        }
        hasher.finalize()
    }

    /// Clears all runtime rig states while preserving immutable configuration for PIE reset.
    pub fn reset_for_pie(&mut self) {
        self.rigs.clear();
    }
}

impl PieParticipant for TurnInPlaceYawTrigger {
    fn participant_name(&self) -> &'static str {
        "turn_in_place_yaw_trigger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.rigs.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.rigs = snapshot;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn validate_config(config: &TurnInPlaceConfig) -> Result<(), TurnInPlaceError> {
    if config.settle_epsilon_mdeg <= 0 {
        return Err(TurnInPlaceError::InvalidConfig(
            "settle_epsilon_mdeg must be > 0",
        ));
    }
    if config.trigger_90_mdeg <= config.settle_epsilon_mdeg {
        return Err(TurnInPlaceError::InvalidConfig(
            "trigger_90_mdeg must be > settle_epsilon_mdeg",
        ));
    }
    if config.trigger_180_mdeg <= config.trigger_90_mdeg {
        return Err(TurnInPlaceError::InvalidConfig(
            "trigger_180_mdeg must be > trigger_90_mdeg",
        ));
    }
    if config.trigger_180_mdeg > HALF_TURN_MDEG {
        return Err(TurnInPlaceError::InvalidConfig(
            "trigger_180_mdeg must be <= 180_000",
        ));
    }
    if config.max_turn_rate_mdeg_per_sec == 0 {
        return Err(TurnInPlaceError::InvalidConfig(
            "max_turn_rate_mdeg_per_sec must be > 0",
        ));
    }
    if config.max_rigs == 0 {
        return Err(TurnInPlaceError::InvalidConfig("max_rigs must be > 0"));
    }
    Ok(())
}

/// Normalizes an arbitrary yaw angle in millidegrees to `(-180_000, 180_000]`.
#[inline]
#[must_use]
pub fn normalize_yaw_mdeg_i64(yaw_mdeg: i64) -> i32 {
    let wrapped = yaw_mdeg.rem_euclid(FULL_TURN_MDEG_I64);
    let centered = if wrapped > HALF_TURN_MDEG_I64 {
        wrapped - FULL_TURN_MDEG_I64
    } else {
        wrapped
    };
    centered as i32
}

/// Computes the shortest signed yaw delta from `from_yaw_mdeg` to `to_yaw_mdeg`
/// normalized to `(-180_000, 180_000]`, breaking exact 180° ties to `+180_000`.
#[inline]
#[must_use]
pub fn shortest_yaw_delta_mdeg(from_yaw_mdeg: i32, to_yaw_mdeg: i32) -> i32 {
    normalize_yaw_mdeg_i64(i64::from(to_yaw_mdeg) - i64::from(from_yaw_mdeg))
}

#[inline]
fn select_turn_action(delta_mdeg: i32, config: &TurnInPlaceConfig) -> Option<TurnAction> {
    if delta_mdeg == HALF_TURN_MDEG || delta_mdeg >= config.trigger_180_mdeg {
        Some(TurnAction::TurnRight180)
    } else if delta_mdeg <= -config.trigger_180_mdeg {
        Some(TurnAction::TurnLeft180)
    } else if delta_mdeg >= config.trigger_90_mdeg {
        Some(TurnAction::TurnRight90)
    } else if delta_mdeg <= -config.trigger_90_mdeg {
        Some(TurnAction::TurnLeft90)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_all_invalid_invariants() {
        let valid = TurnInPlaceConfig::default();
        assert!(TurnInPlaceYawTrigger::new(valid.clone()).is_ok());

        let cases = [
            TurnInPlaceConfig {
                settle_epsilon_mdeg: 0,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                settle_epsilon_mdeg: -10,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                trigger_90_mdeg: valid.settle_epsilon_mdeg,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                trigger_180_mdeg: valid.trigger_90_mdeg,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                trigger_180_mdeg: HALF_TURN_MDEG + 1,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                max_turn_rate_mdeg_per_sec: 0,
                ..valid.clone()
            },
            TurnInPlaceConfig {
                max_rigs: 0,
                ..valid
            },
        ];

        for cfg in cases {
            assert!(matches!(
                TurnInPlaceYawTrigger::new(cfg),
                Err(TurnInPlaceError::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn shortest_arc_normalization_handles_wrap_and_extremes() {
        assert_eq!(normalize_yaw_mdeg_i64(0), 0);
        assert_eq!(normalize_yaw_mdeg_i64(180_000), 180_000);
        assert_eq!(normalize_yaw_mdeg_i64(-180_000), 180_000);
        assert_eq!(normalize_yaw_mdeg_i64(-179_999), -179_999);
        assert_eq!(normalize_yaw_mdeg_i64(180_001), -179_999);
        assert_eq!(normalize_yaw_mdeg_i64(360_000), 0);
        assert_eq!(shortest_yaw_delta_mdeg(170_000, -170_000), 20_000);
        assert_eq!(shortest_yaw_delta_mdeg(-170_000, 170_000), -20_000);
        assert_eq!(shortest_yaw_delta_mdeg(0, -180_000), 180_000);
        assert_eq!(shortest_yaw_delta_mdeg(0, 180_000), 180_000);

        let max_norm = normalize_yaw_mdeg_i64(i64::from(i32::MAX));
        let min_norm = normalize_yaw_mdeg_i64(i64::from(i32::MIN));
        assert!(max_norm > -HALF_TURN_MDEG && max_norm <= HALF_TURN_MDEG);
        assert!(min_norm > -HALF_TURN_MDEG && min_norm <= HALF_TURN_MDEG);
    }

    #[test]
    fn exact_180_tie_breaks_deterministically_to_turn_right_180() {
        let mut trigger = TurnInPlaceYawTrigger::new(TurnInPlaceConfig {
            trigger_90_mdeg: 65_000,
            trigger_180_mdeg: 135_000,
            settle_epsilon_mdeg: 1_000,
            max_turn_rate_mdeg_per_sec: 180_000,
            retrigger_cooldown_ms: 100,
            max_rigs: 4,
        })
        .unwrap();
        let rig = CharacterRigId(1);
        trigger.sync_moving_yaw(rig, 0).unwrap();

        let out = trigger.step_idle(rig, -180_000, 100).unwrap();
        assert_eq!(out.action, TurnAction::TurnRight180);
        assert!(out.just_triggered);
        assert!(!out.just_settled);
        assert_eq!(out.root_yaw_mdeg, 18_000);
        assert_eq!(out.remaining_yaw_error_mdeg, 162_000);
    }

    #[test]
    fn huge_dt_and_turn_rate_never_overflow_or_overshoot() {
        let mut trigger = TurnInPlaceYawTrigger::new(TurnInPlaceConfig {
            trigger_90_mdeg: 60_000,
            trigger_180_mdeg: 130_000,
            settle_epsilon_mdeg: 500,
            max_turn_rate_mdeg_per_sec: u32::MAX,
            retrigger_cooldown_ms: 200,
            max_rigs: 2,
        })
        .unwrap();
        let rig = CharacterRigId(99);
        trigger.sync_moving_yaw(rig, 10_000).unwrap();

        let out = trigger.step_idle(rig, 100_000, u32::MAX).unwrap();
        assert!(out.just_triggered);
        assert!(out.just_settled);
        assert_eq!(out.action, TurnAction::Idle);
        assert_eq!(out.root_yaw_mdeg, 100_000);
        assert_eq!(out.remaining_yaw_error_mdeg, 0);
    }

    #[test]
    fn sync_moving_yaw_aborts_turn_and_clears_cooldown() {
        let mut trigger = TurnInPlaceYawTrigger::new(TurnInPlaceConfig {
            trigger_90_mdeg: 60_000,
            trigger_180_mdeg: 130_000,
            settle_epsilon_mdeg: 1_000,
            max_turn_rate_mdeg_per_sec: 360_000,
            retrigger_cooldown_ms: 500,
            max_rigs: 4,
        })
        .unwrap();
        let rig = CharacterRigId(7);
        trigger.sync_moving_yaw(rig, 0).unwrap();

        let first = trigger.step_idle(rig, 90_000, 100).unwrap();
        assert_eq!(first.action, TurnAction::TurnRight90);
        assert!(first.just_triggered);

        // Moving resets active turn and cooldown immediately.
        trigger.sync_moving_yaw(rig, 45_000).unwrap();
        let after_move = trigger.step_idle(rig, 45_000, 16).unwrap();
        assert_eq!(after_move.action, TurnAction::Idle);
        assert_eq!(after_move.root_yaw_mdeg, 45_000);
        assert_eq!(after_move.remaining_yaw_error_mdeg, 0);
        assert!(!after_move.just_triggered);

        // Because cooldown was cleared, an immediate 90° aim delta triggers right away.
        let immediate = trigger.step_idle(rig, -45_000, 16).unwrap();
        assert_eq!(immediate.action, TurnAction::TurnLeft90);
        assert!(immediate.just_triggered);
    }

    #[test]
    fn pie_participant_roundtrip_and_reset_have_zero_residue() {
        let config = TurnInPlaceConfig::default();
        let mut trigger = TurnInPlaceYawTrigger::new(config.clone()).unwrap();
        let rig = CharacterRigId(5);
        trigger.sync_moving_yaw(rig, 15_000).unwrap();
        let before = PieParticipant::state_hash(&trigger);

        trigger.capture_pie_snapshot();
        trigger.step_idle(rig, 120_000, 16).unwrap();
        assert_ne!(PieParticipant::state_hash(&trigger), before);

        trigger.reset_pie_state();
        assert_eq!(trigger.rig_count(), 0);
        assert_eq!(
            trigger.state_hash(),
            TurnInPlaceYawTrigger::new(config).unwrap().state_hash()
        );

        trigger.restore_pie_snapshot();
        assert_eq!(trigger.participant_name(), "turn_in_place_yaw_trigger");
        assert_eq!(PieParticipant::state_hash(&trigger), before);
    }
}
