use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const FRAME_PACING_WATCHDOG_DOMAIN: &str = "unbound.engine.frame_pacing_watchdog.v1";
pub const FRAME_PACING_WATCHDOG_PARTICIPANT_NAME: &str = "frame_pacing_watchdog";
pub const FRAME_PACING_WATCHDOG_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubsystemKey(String);

impl SubsystemKey {
    pub fn new(name: impl Into<String>) -> Result<Self, WatchdogError> {
        let name = name.into();
        if name.trim().is_empty() {
            return Err(WatchdogError::EmptySubsystemKey);
        }
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SubsystemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetValidationError {
    ZeroSoftLimit,
    ZeroHardLimit,
    InvertedLimits {
        soft_limit_us: u64,
        hard_limit_us: u64,
    },
    ZeroTripThreshold,
    ZeroCooldownFrames,
}

impl fmt::Display for BudgetValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroSoftLimit => f.write_str("soft_limit_us must be greater than zero"),
            Self::ZeroHardLimit => f.write_str("hard_limit_us must be greater than zero"),
            Self::InvertedLimits {
                soft_limit_us,
                hard_limit_us,
            } => write!(
                f,
                "soft_limit_us ({soft_limit_us}) must not exceed hard_limit_us ({hard_limit_us})"
            ),
            Self::ZeroTripThreshold => {
                f.write_str("trip_consecutive_overruns must be greater than zero")
            }
            Self::ZeroCooldownFrames => f.write_str("cooldown_frames must be greater than zero"),
        }
    }
}

impl std::error::Error for BudgetValidationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogError {
    EmptySubsystemKey,
    InvalidBudget {
        reason: BudgetValidationError,
    },
    DuplicateSubsystem {
        subsystem: SubsystemKey,
    },
    UnregisteredSubsystem {
        subsystem: SubsystemKey,
    },
    NonMonotonicFrameIndex {
        subsystem: SubsystemKey,
        last_frame_index: u64,
        received_frame_index: u64,
    },
}

impl fmt::Display for WatchdogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySubsystemKey => f.write_str("subsystem key must not be empty or whitespace"),
            Self::InvalidBudget { reason } => write!(f, "invalid watchdog budget: {reason}"),
            Self::DuplicateSubsystem { subsystem } => {
                write!(f, "subsystem `{subsystem}` is already registered")
            }
            Self::UnregisteredSubsystem { subsystem } => {
                write!(f, "subsystem `{subsystem}` is not registered")
            }
            Self::NonMonotonicFrameIndex {
                subsystem,
                last_frame_index,
                received_frame_index,
            } => write!(
                f,
                "non-monotonic frame_index for subsystem `{subsystem}`: last={last_frame_index}, received={received_frame_index}"
            ),
        }
    }
}

impl std::error::Error for WatchdogError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchdogBudget {
    pub soft_limit_us: u64,
    pub hard_limit_us: u64,
    pub trip_consecutive_overruns: u32,
    pub cooldown_frames: u32,
}

impl WatchdogBudget {
    pub fn try_new(
        soft_limit_us: u64,
        hard_limit_us: u64,
        trip_consecutive_overruns: u32,
        cooldown_frames: u32,
    ) -> Result<Self, WatchdogError> {
        let budget = Self {
            soft_limit_us,
            hard_limit_us,
            trip_consecutive_overruns,
            cooldown_frames,
        };
        budget.validate()?;
        Ok(budget)
    }

    #[must_use]
    pub const fn sanitized(
        soft_limit_us: u64,
        hard_limit_us: u64,
        trip_consecutive_overruns: u32,
        cooldown_frames: u32,
    ) -> Self {
        let soft = if soft_limit_us == 0 { 1 } else { soft_limit_us };
        let hard = if hard_limit_us < soft {
            soft
        } else {
            hard_limit_us
        };
        let trip = if trip_consecutive_overruns == 0 {
            1
        } else {
            trip_consecutive_overruns
        };
        let cooldown = if cooldown_frames == 0 {
            1
        } else {
            cooldown_frames
        };
        Self {
            soft_limit_us: soft,
            hard_limit_us: hard,
            trip_consecutive_overruns: trip,
            cooldown_frames: cooldown,
        }
    }

    pub fn validate(&self) -> Result<(), WatchdogError> {
        if self.soft_limit_us == 0 {
            return Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroSoftLimit,
            });
        }
        if self.hard_limit_us == 0 {
            return Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroHardLimit,
            });
        }
        if self.soft_limit_us > self.hard_limit_us {
            return Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::InvertedLimits {
                    soft_limit_us: self.soft_limit_us,
                    hard_limit_us: self.hard_limit_us,
                },
            });
        }
        if self.trip_consecutive_overruns == 0 {
            return Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroTripThreshold,
            });
        }
        if self.cooldown_frames == 0 {
            return Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroCooldownFrames,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemFrameSample {
    pub subsystem: SubsystemKey,
    pub frame_index: u64,
    pub elapsed_us: u64,
}

impl SubsystemFrameSample {
    #[must_use]
    pub const fn new(subsystem: SubsystemKey, frame_index: u64, elapsed_us: u64) -> Self {
        Self {
            subsystem,
            frame_index,
            elapsed_us,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    #[must_use]
    pub const fn discriminant(&self) -> u32 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::HalfOpen => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WatchdogDecision {
    Normal,
    Warn,
    TripBreaker,
    RecoverProbe,
    Recovered,
}

impl WatchdogDecision {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warn => "warn",
            Self::TripBreaker => "trip_breaker",
            Self::RecoverProbe => "recover_probe",
            Self::Recovered => "recovered",
        }
    }

    #[must_use]
    pub const fn discriminant(&self) -> u32 {
        match self {
            Self::Normal => 0,
            Self::Warn => 1,
            Self::TripBreaker => 2,
            Self::RecoverProbe => 3,
            Self::Recovered => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubsystemBreaker {
    budget: WatchdogBudget,
    state: BreakerState,
    consecutive_overruns: u32,
    total_trip_count: u64,
    total_warn_count: u64,
    total_sample_count: u64,
    peak_elapsed_us: u64,
    last_elapsed_us: u64,
    last_frame_index: Option<u64>,
    cooldown_remaining: u32,
    opened_at_frame: Option<u64>,
    last_decision: Option<WatchdogDecision>,
}

impl SubsystemBreaker {
    #[must_use]
    const fn new(budget: WatchdogBudget) -> Self {
        Self {
            budget,
            state: BreakerState::Closed,
            consecutive_overruns: 0,
            total_trip_count: 0,
            total_warn_count: 0,
            total_sample_count: 0,
            peak_elapsed_us: 0,
            last_elapsed_us: 0,
            last_frame_index: None,
            cooldown_remaining: 0,
            opened_at_frame: None,
            last_decision: None,
        }
    }

    #[must_use]
    pub const fn budget(&self) -> WatchdogBudget {
        self.budget
    }

    #[must_use]
    pub const fn state(&self) -> BreakerState {
        self.state
    }

    #[must_use]
    pub const fn consecutive_overruns(&self) -> u32 {
        self.consecutive_overruns
    }

    #[must_use]
    pub const fn total_trip_count(&self) -> u64 {
        self.total_trip_count
    }

    #[must_use]
    pub const fn total_warn_count(&self) -> u64 {
        self.total_warn_count
    }

    #[must_use]
    pub const fn total_sample_count(&self) -> u64 {
        self.total_sample_count
    }

    #[must_use]
    pub const fn peak_elapsed_us(&self) -> u64 {
        self.peak_elapsed_us
    }

    #[must_use]
    pub const fn last_elapsed_us(&self) -> u64 {
        self.last_elapsed_us
    }

    #[must_use]
    pub const fn last_frame_index(&self) -> Option<u64> {
        self.last_frame_index
    }

    #[must_use]
    pub const fn cooldown_remaining(&self) -> u32 {
        self.cooldown_remaining
    }

    #[must_use]
    pub const fn opened_at_frame(&self) -> Option<u64> {
        self.opened_at_frame
    }

    #[must_use]
    pub const fn last_decision(&self) -> Option<WatchdogDecision> {
        self.last_decision
    }

    #[must_use]
    pub const fn is_clean(&self) -> bool {
        matches!(self.state, BreakerState::Closed)
            && self.consecutive_overruns == 0
            && self.total_trip_count == 0
            && self.total_warn_count == 0
            && self.total_sample_count == 0
            && self.peak_elapsed_us == 0
            && self.last_elapsed_us == 0
            && self.last_frame_index.is_none()
            && self.cooldown_remaining == 0
            && self.opened_at_frame.is_none()
            && self.last_decision.is_none()
    }

    fn reset_runtime_state(&mut self) {
        self.state = BreakerState::Closed;
        self.consecutive_overruns = 0;
        self.total_trip_count = 0;
        self.total_warn_count = 0;
        self.total_sample_count = 0;
        self.peak_elapsed_us = 0;
        self.last_elapsed_us = 0;
        self.last_frame_index = None;
        self.cooldown_remaining = 0;
        self.opened_at_frame = None;
        self.last_decision = None;
    }

    fn evaluate_sample(&mut self, frame_index: u64, elapsed_us: u64) -> WatchdogDecision {
        self.total_sample_count = self.total_sample_count.saturating_add(1);
        self.last_elapsed_us = elapsed_us;
        self.peak_elapsed_us = self.peak_elapsed_us.max(elapsed_us);
        self.last_frame_index = Some(frame_index);

        let over_hard = elapsed_us > self.budget.hard_limit_us;
        let over_soft = elapsed_us > self.budget.soft_limit_us;

        let decision = match self.state {
            BreakerState::Closed => {
                if over_hard {
                    self.consecutive_overruns = self.consecutive_overruns.saturating_add(1);
                    if self.consecutive_overruns >= self.budget.trip_consecutive_overruns {
                        self.state = BreakerState::Open;
                        self.total_trip_count = self.total_trip_count.saturating_add(1);
                        self.cooldown_remaining = self.budget.cooldown_frames;
                        self.opened_at_frame = Some(frame_index);
                        WatchdogDecision::TripBreaker
                    } else {
                        self.total_warn_count = self.total_warn_count.saturating_add(1);
                        WatchdogDecision::Warn
                    }
                } else if over_soft {
                    self.consecutive_overruns = 0;
                    self.total_warn_count = self.total_warn_count.saturating_add(1);
                    WatchdogDecision::Warn
                } else {
                    self.consecutive_overruns = 0;
                    WatchdogDecision::Normal
                }
            }
            BreakerState::Open => {
                self.cooldown_remaining = self.cooldown_remaining.saturating_sub(1);
                if self.cooldown_remaining == 0 {
                    self.state = BreakerState::HalfOpen;
                    self.consecutive_overruns = 0;
                    WatchdogDecision::RecoverProbe
                } else {
                    WatchdogDecision::TripBreaker
                }
            }
            BreakerState::HalfOpen => {
                if over_hard {
                    self.state = BreakerState::Open;
                    self.consecutive_overruns = self.consecutive_overruns.saturating_add(1);
                    self.total_trip_count = self.total_trip_count.saturating_add(1);
                    self.cooldown_remaining = self.budget.cooldown_frames;
                    self.opened_at_frame = Some(frame_index);
                    WatchdogDecision::TripBreaker
                } else if over_soft {
                    self.total_warn_count = self.total_warn_count.saturating_add(1);
                    WatchdogDecision::Warn
                } else {
                    self.state = BreakerState::Closed;
                    self.consecutive_overruns = 0;
                    self.cooldown_remaining = 0;
                    self.opened_at_frame = None;
                    WatchdogDecision::Recovered
                }
            }
        };

        self.last_decision = Some(decision);
        decision
    }
}

#[derive(Debug, Clone)]
struct WatchdogPieSnapshot {
    breakers: BTreeMap<SubsystemKey, SubsystemBreaker>,
}

#[derive(Debug, Clone, Default)]
pub struct FramePacingWatchdog {
    breakers: BTreeMap<SubsystemKey, SubsystemBreaker>,
    pie_snapshot: Option<WatchdogPieSnapshot>,
}

impl FramePacingWatchdog {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            breakers: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    pub fn register_subsystem(
        &mut self,
        subsystem: SubsystemKey,
        budget: WatchdogBudget,
    ) -> Result<(), WatchdogError> {
        budget.validate()?;
        if self.breakers.contains_key(&subsystem) {
            return Err(WatchdogError::DuplicateSubsystem { subsystem });
        }
        self.breakers
            .insert(subsystem, SubsystemBreaker::new(budget));
        Ok(())
    }

    pub fn register_subsystem_sanitized(
        &mut self,
        subsystem: SubsystemKey,
        budget: WatchdogBudget,
    ) -> Result<WatchdogBudget, WatchdogError> {
        let clamped = WatchdogBudget::sanitized(
            budget.soft_limit_us,
            budget.hard_limit_us,
            budget.trip_consecutive_overruns,
            budget.cooldown_frames,
        );
        if self.breakers.contains_key(&subsystem) {
            return Err(WatchdogError::DuplicateSubsystem { subsystem });
        }
        self.breakers
            .insert(subsystem, SubsystemBreaker::new(clamped));
        Ok(clamped)
    }

    pub fn update_budget(
        &mut self,
        subsystem: &SubsystemKey,
        budget: WatchdogBudget,
    ) -> Result<(), WatchdogError> {
        budget.validate()?;
        let Some(breaker) = self.breakers.get_mut(subsystem) else {
            return Err(WatchdogError::UnregisteredSubsystem {
                subsystem: subsystem.clone(),
            });
        };
        breaker.budget = budget;
        if breaker.cooldown_remaining > budget.cooldown_frames {
            breaker.cooldown_remaining = budget.cooldown_frames;
        }
        Ok(())
    }

    pub fn record_sample(
        &mut self,
        sample: &SubsystemFrameSample,
    ) -> Result<WatchdogDecision, WatchdogError> {
        let Some(breaker) = self.breakers.get_mut(&sample.subsystem) else {
            return Err(WatchdogError::UnregisteredSubsystem {
                subsystem: sample.subsystem.clone(),
            });
        };
        if let Some(last_frame_index) = breaker.last_frame_index
            && sample.frame_index <= last_frame_index
        {
            return Err(WatchdogError::NonMonotonicFrameIndex {
                subsystem: sample.subsystem.clone(),
                last_frame_index,
                received_frame_index: sample.frame_index,
            });
        }
        Ok(breaker.evaluate_sample(sample.frame_index, sample.elapsed_us))
    }

    pub fn record_batch(
        &mut self,
        samples: &[SubsystemFrameSample],
    ) -> Result<Vec<(SubsystemKey, WatchdogDecision)>, WatchdogError> {
        let mut results = Vec::with_capacity(samples.len());
        for sample in samples {
            let decision = self.record_sample(sample)?;
            results.push((sample.subsystem.clone(), decision));
        }
        Ok(results)
    }

    #[must_use]
    pub fn breaker(&self, subsystem: &SubsystemKey) -> Option<&SubsystemBreaker> {
        self.breakers.get(subsystem)
    }

    #[must_use]
    pub fn breakers(&self) -> &BTreeMap<SubsystemKey, SubsystemBreaker> {
        &self.breakers
    }

    #[must_use]
    pub fn subsystem_count(&self) -> usize {
        self.breakers.len()
    }

    #[must_use]
    pub fn open_subsystems(&self) -> Vec<SubsystemKey> {
        self.breakers
            .iter()
            .filter(|(_, breaker)| matches!(breaker.state, BreakerState::Open))
            .map(|(key, _)| key.clone())
            .collect()
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.breakers.values().all(SubsystemBreaker::is_clean)
    }

    pub fn reset_all_breakers(&mut self) {
        for breaker in self.breakers.values_mut() {
            breaker.reset_runtime_state();
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(FRAME_PACING_WATCHDOG_DOMAIN);
        hasher.write_u32(FRAME_PACING_WATCHDOG_SCHEMA_VERSION);
        hasher.write_u64(self.breakers.len() as u64);
        for (key, breaker) in &self.breakers {
            hasher.write_str(key.as_str());
            hasher.write_u64(breaker.budget.soft_limit_us);
            hasher.write_u64(breaker.budget.hard_limit_us);
            hasher.write_u32(breaker.budget.trip_consecutive_overruns);
            hasher.write_u32(breaker.budget.cooldown_frames);
            hasher.write_u32(breaker.state.discriminant());
            hasher.write_u32(breaker.consecutive_overruns);
            hasher.write_u64(breaker.total_trip_count);
            hasher.write_u64(breaker.total_warn_count);
            hasher.write_u64(breaker.total_sample_count);
            hasher.write_u64(breaker.peak_elapsed_us);
            hasher.write_u64(breaker.last_elapsed_us);
            match breaker.last_frame_index {
                Some(frame_index) => {
                    hasher.write_bool(true);
                    hasher.write_u64(frame_index);
                }
                None => hasher.write_bool(false),
            }
            hasher.write_u32(breaker.cooldown_remaining);
            match breaker.opened_at_frame {
                Some(frame_index) => {
                    hasher.write_bool(true);
                    hasher.write_u64(frame_index);
                }
                None => hasher.write_bool(false),
            }
            match breaker.last_decision {
                Some(decision) => {
                    hasher.write_bool(true);
                    hasher.write_u32(decision.discriminant());
                }
                None => hasher.write_bool(false),
            }
        }
        hasher.finalize()
    }
}

impl PieParticipant for FramePacingWatchdog {
    fn participant_name(&self) -> &'static str {
        FRAME_PACING_WATCHDOG_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(WatchdogPieSnapshot {
            breakers: self.breakers.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_all_breakers();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.breakers = saved.breakers;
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
    fn subsystem_key_rejects_empty_and_whitespace() {
        assert_eq!(SubsystemKey::new(""), Err(WatchdogError::EmptySubsystemKey));
        assert_eq!(
            SubsystemKey::new("   \t\n "),
            Err(WatchdogError::EmptySubsystemKey)
        );
        let key = SubsystemKey::new("physics");
        assert!(key.is_ok());
    }

    #[test]
    fn budget_validation_and_sanitization_guard_boundaries() {
        assert_eq!(
            WatchdogBudget::try_new(0, 1000, 3, 5),
            Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroSoftLimit
            })
        );
        assert_eq!(
            WatchdogBudget::try_new(1000, 0, 3, 5),
            Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroHardLimit
            })
        );
        assert_eq!(
            WatchdogBudget::try_new(2000, 1000, 3, 5),
            Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::InvertedLimits {
                    soft_limit_us: 2000,
                    hard_limit_us: 1000
                }
            })
        );
        assert_eq!(
            WatchdogBudget::try_new(1000, 2000, 0, 5),
            Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroTripThreshold
            })
        );
        assert_eq!(
            WatchdogBudget::try_new(1000, 2000, 3, 0),
            Err(WatchdogError::InvalidBudget {
                reason: BudgetValidationError::ZeroCooldownFrames
            })
        );

        let sanitized = WatchdogBudget::sanitized(5000, 1000, 0, 0);
        assert_eq!(sanitized.soft_limit_us, 5000);
        assert_eq!(sanitized.hard_limit_us, 5000);
        assert_eq!(sanitized.trip_consecutive_overruns, 1);
        assert_eq!(sanitized.cooldown_frames, 1);
        assert!(sanitized.validate().is_ok());
    }

    #[test]
    fn closed_to_open_to_half_open_to_closed_transition() {
        let mut watchdog = FramePacingWatchdog::new();
        let Ok(physics) = SubsystemKey::new("physics") else {
            panic!("valid key");
        };
        let Ok(budget) = WatchdogBudget::try_new(4000, 8000, 2, 2) else {
            panic!("valid budget");
        };
        assert_eq!(watchdog.register_subsystem(physics.clone(), budget), Ok(()));

        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 1, 3000)),
            Ok(WatchdogDecision::Normal)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 2, 5000)),
            Ok(WatchdogDecision::Warn)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 3, 9000)),
            Ok(WatchdogDecision::Warn)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 4, 9500)),
            Ok(WatchdogDecision::TripBreaker)
        );
        assert_eq!(
            watchdog.breaker(&physics).map(SubsystemBreaker::state),
            Some(BreakerState::Open)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 5, 1000)),
            Ok(WatchdogDecision::TripBreaker)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 6, 1000)),
            Ok(WatchdogDecision::RecoverProbe)
        );
        assert_eq!(
            watchdog.breaker(&physics).map(SubsystemBreaker::state),
            Some(BreakerState::HalfOpen)
        );
        assert_eq!(
            watchdog.record_sample(&SubsystemFrameSample::new(physics.clone(), 7, 2500)),
            Ok(WatchdogDecision::Recovered)
        );
        assert_eq!(
            watchdog.breaker(&physics).map(SubsystemBreaker::state),
            Some(BreakerState::Closed)
        );
    }
}
