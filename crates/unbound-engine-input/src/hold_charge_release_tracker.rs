use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::Blake3Hasher;

pub const HOLD_CHARGE_RELEASE_TRACKER_HASH_DOMAIN: &str =
    "unbound.input.hold_charge_release_tracker.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ChargeActionId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OverchargePolicy {
    HoldAtMax,
    AutoRelease,
    DecayToTier { target_tier: u8, decay_ms: u32 },
    CancelOnOvercharge,
}

impl OverchargePolicy {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::HoldAtMax => {
                hasher.write_u32(1);
            }
            Self::AutoRelease => {
                hasher.write_u32(2);
            }
            Self::DecayToTier {
                target_tier,
                decay_ms,
            } => {
                hasher.write_u32(3);
                hasher.write_u32(u32::from(target_tier));
                hasher.write_u32(decay_ms);
            }
            Self::CancelOnOvercharge => {
                hasher.write_u32(4);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PerfectWindow {
    pub start_ms: u32,
    pub end_ms: u32,
}

impl PerfectWindow {
    #[must_use]
    pub const fn new(start_ms: u32, end_ms: u32) -> Self {
        Self { start_ms, end_ms }
    }

    #[must_use]
    pub const fn contains(self, elapsed_ms: u32) -> bool {
        elapsed_ms >= self.start_ms && elapsed_ms <= self.end_ms
    }

    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.start_ms);
        hasher.write_u32(self.end_ms);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChargeSpecError {
    TooManyTiers {
        action_id: ChargeActionId,
        count: usize,
        max: usize,
    },
    NonMonotonicTierThresholds {
        action_id: ChargeActionId,
        index: usize,
        prev_ms: u32,
        curr_ms: u32,
    },
    TierThresholdExceedsMaxHold {
        action_id: ChargeActionId,
        tier: u8,
        threshold_ms: u32,
        max_hold_ms: u32,
    },
    InvalidPerfectWindowRange {
        action_id: ChargeActionId,
        start_ms: u32,
        end_ms: u32,
    },
    PerfectWindowExceedsMaxHold {
        action_id: ChargeActionId,
        end_ms: u32,
        max_hold_ms: u32,
    },
    ZeroDecayDuration {
        action_id: ChargeActionId,
    },
    DecayTargetTierOutOfRange {
        action_id: ChargeActionId,
        target_tier: u8,
        max_tier: u8,
    },
}

impl fmt::Display for ChargeSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyTiers {
                action_id,
                count,
                max,
            } => write!(
                f,
                "charge action {:?} has {} tiers, exceeding maximum {}",
                action_id, count, max
            ),
            Self::NonMonotonicTierThresholds {
                action_id,
                index,
                prev_ms,
                curr_ms,
            } => write!(
                f,
                "charge action {:?} tier threshold at index {} ({} ms) is not strictly greater than previous ({} ms)",
                action_id, index, curr_ms, prev_ms
            ),
            Self::TierThresholdExceedsMaxHold {
                action_id,
                tier,
                threshold_ms,
                max_hold_ms,
            } => write!(
                f,
                "charge action {:?} tier {} threshold ({} ms) exceeds max_hold_ms ({} ms)",
                action_id, tier, threshold_ms, max_hold_ms
            ),
            Self::InvalidPerfectWindowRange {
                action_id,
                start_ms,
                end_ms,
            } => write!(
                f,
                "charge action {:?} perfect_window start_ms ({}) exceeds end_ms ({})",
                action_id, start_ms, end_ms
            ),
            Self::PerfectWindowExceedsMaxHold {
                action_id,
                end_ms,
                max_hold_ms,
            } => write!(
                f,
                "charge action {:?} perfect_window end_ms ({}) exceeds max_hold_ms ({})",
                action_id, end_ms, max_hold_ms
            ),
            Self::ZeroDecayDuration { action_id } => write!(
                f,
                "charge action {:?} DecayToTier policy requires decay_ms > 0",
                action_id
            ),
            Self::DecayTargetTierOutOfRange {
                action_id,
                target_tier,
                max_tier,
            } => write!(
                f,
                "charge action {:?} DecayToTier target_tier ({}) exceeds max tier ({})",
                action_id, target_tier, max_tier
            ),
        }
    }
}

impl std::error::Error for ChargeSpecError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChargeActionSpec {
    pub action_id: ChargeActionId,
    pub tier_thresholds_ms: Vec<u32>,
    pub max_hold_ms: u32,
    pub overcharge_grace_ms: u32,
    pub overcharge_policy: OverchargePolicy,
    pub perfect_window: Option<PerfectWindow>,
}

impl ChargeActionSpec {
    pub fn validate(&self) -> Result<(), ChargeSpecError> {
        let max_tiers = usize::from(u8::MAX);
        if self.tier_thresholds_ms.len() > max_tiers {
            return Err(ChargeSpecError::TooManyTiers {
                action_id: self.action_id,
                count: self.tier_thresholds_ms.len(),
                max: max_tiers,
            });
        }

        for index in 1..self.tier_thresholds_ms.len() {
            let prev_ms = self.tier_thresholds_ms[index - 1];
            let curr_ms = self.tier_thresholds_ms[index];
            if curr_ms <= prev_ms {
                return Err(ChargeSpecError::NonMonotonicTierThresholds {
                    action_id: self.action_id,
                    index,
                    prev_ms,
                    curr_ms,
                });
            }
        }

        if let Some(&last_threshold_ms) = self.tier_thresholds_ms.last()
            && last_threshold_ms > self.max_hold_ms
        {
            let tier = u8::try_from(self.tier_thresholds_ms.len()).unwrap_or(u8::MAX);
            return Err(ChargeSpecError::TierThresholdExceedsMaxHold {
                action_id: self.action_id,
                tier,
                threshold_ms: last_threshold_ms,
                max_hold_ms: self.max_hold_ms,
            });
        }

        if let Some(window) = self.perfect_window {
            if window.start_ms > window.end_ms {
                return Err(ChargeSpecError::InvalidPerfectWindowRange {
                    action_id: self.action_id,
                    start_ms: window.start_ms,
                    end_ms: window.end_ms,
                });
            }
            if window.end_ms > self.max_hold_ms {
                return Err(ChargeSpecError::PerfectWindowExceedsMaxHold {
                    action_id: self.action_id,
                    end_ms: window.end_ms,
                    max_hold_ms: self.max_hold_ms,
                });
            }
        }

        if let OverchargePolicy::DecayToTier {
            target_tier,
            decay_ms,
        } = self.overcharge_policy
        {
            if decay_ms == 0 {
                return Err(ChargeSpecError::ZeroDecayDuration {
                    action_id: self.action_id,
                });
            }
            let max_tier = u8::try_from(self.tier_thresholds_ms.len()).unwrap_or(u8::MAX);
            if target_tier > max_tier {
                return Err(ChargeSpecError::DecayTargetTierOutOfRange {
                    action_id: self.action_id,
                    target_tier,
                    max_tier,
                });
            }
        }

        Ok(())
    }

    fn max_tier(&self) -> u8 {
        u8::try_from(self.tier_thresholds_ms.len()).unwrap_or(u8::MAX)
    }

    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.action_id.0);
        hasher.write_u64(self.tier_thresholds_ms.len() as u64);
        for &threshold_ms in &self.tier_thresholds_ms {
            hasher.write_u32(threshold_ms);
        }
        hasher.write_u32(self.max_hold_ms);
        hasher.write_u32(self.overcharge_grace_ms);
        self.overcharge_policy.write_blake3(hasher);
        match self.perfect_window {
            Some(window) => {
                hasher.write_bool(true);
                window.write_blake3(hasher);
            }
            None => {
                hasher.write_bool(false);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ChargeState {
    #[default]
    Idle,
    Charging {
        elapsed_ms: u32,
        tier: u8,
    },
    Overcharging {
        over_ms: u32,
        tier: u8,
    },
}

impl ChargeState {
    fn write_blake3(self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Idle => {
                hasher.write_u32(0);
            }
            Self::Charging { elapsed_ms, tier } => {
                hasher.write_u32(1);
                hasher.write_u32(elapsed_ms);
                hasher.write_u32(u32::from(tier));
            }
            Self::Overcharging { over_ms, tier } => {
                hasher.write_u32(2);
                hasher.write_u32(over_ms);
                hasher.write_u32(u32::from(tier));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChargeEvent {
    Started,
    TierReached {
        tier: u8,
    },
    Released {
        tier: u8,
        held_ms: u32,
        perfect: bool,
        auto_triggered: bool,
    },
    OverchargeDecayed {
        new_tier: u8,
    },
    Canceled {
        held_ms: u32,
    },
}

#[derive(Debug, Clone, Default)]
pub struct HoldChargeReleaseTracker {
    specs: BTreeMap<ChargeActionId, ChargeActionSpec>,
    states: BTreeMap<ChargeActionId, ChargeState>,
}

impl HoldChargeReleaseTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_action(&mut self, spec: ChargeActionSpec) -> Result<(), ChargeSpecError> {
        spec.validate()?;
        let action_id = spec.action_id;
        self.specs.insert(action_id, spec);
        self.states.insert(action_id, ChargeState::Idle);
        Ok(())
    }

    pub fn unregister_action(&mut self, action_id: ChargeActionId) -> Option<ChargeActionSpec> {
        self.states.remove(&action_id);
        self.specs.remove(&action_id)
    }

    #[must_use]
    pub fn spec(&self, action_id: ChargeActionId) -> Option<&ChargeActionSpec> {
        self.specs.get(&action_id)
    }

    #[must_use]
    pub fn action_count(&self) -> usize {
        self.specs.len()
    }

    pub fn press(&mut self, action_id: ChargeActionId) -> Option<ChargeEvent> {
        if !self.specs.contains_key(&action_id) {
            return None;
        }
        let state = self.states.entry(action_id).or_insert(ChargeState::Idle);
        if *state != ChargeState::Idle {
            return None;
        }
        *state = ChargeState::Charging {
            elapsed_ms: 0,
            tier: 0,
        };
        Some(ChargeEvent::Started)
    }

    pub fn release(&mut self, action_id: ChargeActionId) -> Option<ChargeEvent> {
        let spec = self.specs.get(&action_id)?;
        let current = self.states.get(&action_id).copied().unwrap_or_default();
        let (tier, held_ms, perfect) = match current {
            ChargeState::Idle => return None,
            ChargeState::Charging { elapsed_ms, tier } => {
                let perfect = spec
                    .perfect_window
                    .is_some_and(|window| window.contains(elapsed_ms));
                (tier, elapsed_ms, perfect)
            }
            ChargeState::Overcharging { over_ms, tier } => {
                let held_ms = spec.max_hold_ms.saturating_add(over_ms);
                let perfect = over_ms == 0
                    && spec
                        .perfect_window
                        .is_some_and(|window| window.contains(spec.max_hold_ms));
                (tier, held_ms, perfect)
            }
        };
        self.states.insert(action_id, ChargeState::Idle);
        Some(ChargeEvent::Released {
            tier,
            held_ms,
            perfect,
            auto_triggered: false,
        })
    }

    pub fn cancel(&mut self, action_id: ChargeActionId) -> Option<ChargeEvent> {
        let spec = self.specs.get(&action_id)?;
        let current = self.states.get(&action_id).copied().unwrap_or_default();
        let held_ms = match current {
            ChargeState::Idle => return None,
            ChargeState::Charging { elapsed_ms, .. } => elapsed_ms,
            ChargeState::Overcharging { over_ms, .. } => spec.max_hold_ms.saturating_add(over_ms),
        };
        self.states.insert(action_id, ChargeState::Idle);
        Some(ChargeEvent::Canceled { held_ms })
    }

    pub fn tick(&mut self, dt_ms: u32) -> Vec<(ChargeActionId, ChargeEvent)> {
        let mut events = Vec::new();
        self.tick_into(dt_ms, &mut events);
        events
    }

    pub fn tick_into(&mut self, dt_ms: u32, out: &mut Vec<(ChargeActionId, ChargeEvent)>) {
        out.clear();
        if dt_ms == 0 {
            return;
        }

        for (&action_id, spec) in &self.specs {
            let current = self.states.get(&action_id).copied().unwrap_or_default();
            let next_state = match current {
                ChargeState::Idle => ChargeState::Idle,
                ChargeState::Charging { elapsed_ms, tier } => {
                    step_charging(action_id, spec, elapsed_ms, tier, dt_ms, out)
                }
                ChargeState::Overcharging { over_ms, tier } => {
                    let next_over_ms = over_ms.saturating_add(dt_ms);
                    step_overcharging(action_id, spec, next_over_ms, tier, out)
                }
            };
            self.states.insert(action_id, next_state);
        }
    }

    #[must_use]
    pub fn state(&self, action_id: ChargeActionId) -> ChargeState {
        self.states.get(&action_id).copied().unwrap_or_default()
    }

    pub fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(HOLD_CHARGE_RELEASE_TRACKER_HASH_DOMAIN);
        hasher.write_u64(self.specs.len() as u64);
        for spec in self.specs.values() {
            spec.write_blake3(hasher);
        }
        hasher.write_u64(self.states.len() as u64);
        for (&action_id, &state) in &self.states {
            hasher.write_u32(action_id.0);
            state.write_blake3(hasher);
        }
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        self.write_blake3(&mut hasher);
        hasher.finalize()
    }

    pub fn reset_for_pie(&mut self) {
        for state in self.states.values_mut() {
            *state = ChargeState::Idle;
        }
    }
}

fn step_charging(
    action_id: ChargeActionId,
    spec: &ChargeActionSpec,
    elapsed_ms: u32,
    mut tier: u8,
    dt_ms: u32,
    out: &mut Vec<(ChargeActionId, ChargeEvent)>,
) -> ChargeState {
    let total_ms = u64::from(elapsed_ms).saturating_add(u64::from(dt_ms));
    let start_idx = usize::from(tier);

    for (offset, &threshold_ms) in spec.tier_thresholds_ms.iter().enumerate().skip(start_idx) {
        if total_ms >= u64::from(threshold_ms) {
            let reached_tier = u8::try_from(offset.saturating_add(1)).unwrap_or(u8::MAX);
            tier = reached_tier;
            out.push((action_id, ChargeEvent::TierReached { tier: reached_tier }));
        } else {
            break;
        }
    }

    let max_hold_u64 = u64::from(spec.max_hold_ms);
    if total_ms < max_hold_u64 {
        let next_elapsed_ms = u32::try_from(total_ms).unwrap_or(u32::MAX);
        return ChargeState::Charging {
            elapsed_ms: next_elapsed_ms,
            tier,
        };
    }

    let over_ms = u32::try_from(total_ms.saturating_sub(max_hold_u64)).unwrap_or(u32::MAX);
    step_overcharging(action_id, spec, over_ms, tier, out)
}

fn step_overcharging(
    action_id: ChargeActionId,
    spec: &ChargeActionSpec,
    over_ms: u32,
    mut tier: u8,
    out: &mut Vec<(ChargeActionId, ChargeEvent)>,
) -> ChargeState {
    match spec.overcharge_policy {
        OverchargePolicy::HoldAtMax => ChargeState::Overcharging { over_ms, tier },
        OverchargePolicy::AutoRelease => {
            if over_ms >= spec.overcharge_grace_ms {
                let held_ms = spec.max_hold_ms.saturating_add(over_ms);
                let perfect = over_ms == 0
                    && spec
                        .perfect_window
                        .is_some_and(|window| window.contains(spec.max_hold_ms));
                out.push((
                    action_id,
                    ChargeEvent::Released {
                        tier,
                        held_ms,
                        perfect,
                        auto_triggered: true,
                    },
                ));
                ChargeState::Idle
            } else {
                ChargeState::Overcharging { over_ms, tier }
            }
        }
        OverchargePolicy::CancelOnOvercharge => {
            if over_ms >= spec.overcharge_grace_ms {
                let held_ms = spec.max_hold_ms.saturating_add(over_ms);
                out.push((action_id, ChargeEvent::Canceled { held_ms }));
                ChargeState::Idle
            } else {
                ChargeState::Overcharging { over_ms, tier }
            }
        }
        OverchargePolicy::DecayToTier {
            target_tier,
            decay_ms,
        } => {
            if decay_ms > 0 && over_ms >= spec.overcharge_grace_ms && tier > target_tier {
                let past_grace_ms = over_ms.saturating_sub(spec.overcharge_grace_ms);
                let decay_steps = past_grace_ms / decay_ms;
                let max_tier = spec.max_tier();
                let desired_tier = if decay_steps >= u32::from(max_tier.saturating_sub(target_tier))
                {
                    target_tier
                } else {
                    let steps_u8 = u8::try_from(decay_steps).unwrap_or(u8::MAX);
                    max_tier.saturating_sub(steps_u8).max(target_tier)
                };
                while tier > desired_tier {
                    tier = tier.saturating_sub(1);
                    out.push((action_id, ChargeEvent::OverchargeDecayed { new_tier: tier }));
                }
            }
            ChargeState::Overcharging { over_ms, tier }
        }
    }
}
