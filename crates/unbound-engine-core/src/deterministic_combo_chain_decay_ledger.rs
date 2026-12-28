use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::hash::{Blake3Hasher, hash_to_hex};
use crate::pie::PieParticipant;

pub const DETERMINISTIC_COMBO_CHAIN_DECAY_LEDGER_HASH_DOMAIN: &[u8] =
    b"unbound.core.deterministic_combo_chain_decay_ledger.v1";
pub const COMBO_MULTIPLIER_BPS_BASE: u32 = 10_000;
pub const COMBO_MAX_MULTIPLIER_BPS: u32 = 100_000;
pub const DEFAULT_MAX_COMBO_ENTITIES: usize = 4_096;
pub const DEFAULT_MAX_COMBO_TIERS: usize = 16;
pub const DEFAULT_MAX_COMBO_EVENTS: usize = 1_024;
pub const DEFAULT_COMBO_DECAY_WINDOW_TICKS: u64 = 60;
pub const DEFAULT_COMBO_GRACE_PERIOD_TICKS: u64 = 15;
pub const DEFAULT_COMBO_STEP_DOWN_INTERVAL_TICKS: u64 = 10;
pub const DEFAULT_COMBO_STEP_DOWN_DELTA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ComboEntityId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ComboTierId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboTierThreshold {
    pub tier_id: ComboTierId,
    pub min_combo: u32,
    pub multiplier_bps: u32,
    pub decay_window_ticks: u64,
    pub grace_period_ticks: u64,
    pub step_down_interval_ticks: u64,
    pub step_down_combo_delta: u32,
}

impl ComboTierThreshold {
    #[must_use]
    pub const fn new(
        tier_id: ComboTierId,
        min_combo: u32,
        multiplier_bps: u32,
        decay_window_ticks: u64,
    ) -> Self {
        Self {
            tier_id,
            min_combo,
            multiplier_bps,
            decay_window_ticks,
            grace_period_ticks: 0,
            step_down_interval_ticks: 0,
            step_down_combo_delta: 0,
        }
    }

    #[must_use]
    pub const fn with_grace_and_step_down(
        mut self,
        grace_period_ticks: u64,
        step_down_interval_ticks: u64,
        step_down_combo_delta: u32,
    ) -> Self {
        self.grace_period_ticks = grace_period_ticks;
        self.step_down_interval_ticks = step_down_interval_ticks;
        self.step_down_combo_delta = step_down_combo_delta;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboChainDecayConfig {
    pub max_entities: usize,
    pub max_event_history: usize,
    pub default_multiplier_bps: u32,
    pub default_decay_window_ticks: u64,
    pub default_grace_period_ticks: u64,
    pub default_step_down_interval_ticks: u64,
    pub default_step_down_combo_delta: u32,
    pub tiers: Vec<ComboTierThreshold>,
}

impl Default for ComboChainDecayConfig {
    fn default() -> Self {
        Self {
            max_entities: DEFAULT_MAX_COMBO_ENTITIES,
            max_event_history: DEFAULT_MAX_COMBO_EVENTS,
            default_multiplier_bps: COMBO_MULTIPLIER_BPS_BASE,
            default_decay_window_ticks: DEFAULT_COMBO_DECAY_WINDOW_TICKS,
            default_grace_period_ticks: DEFAULT_COMBO_GRACE_PERIOD_TICKS,
            default_step_down_interval_ticks: DEFAULT_COMBO_STEP_DOWN_INTERVAL_TICKS,
            default_step_down_combo_delta: DEFAULT_COMBO_STEP_DOWN_DELTA,
            tiers: Vec::new(),
        }
    }
}

impl ComboChainDecayConfig {
    #[must_use]
    pub fn with_tiers(mut self, tiers: Vec<ComboTierThreshold>) -> Self {
        self.tiers = tiers;
        self
    }

    pub fn validate(&self) -> Result<(), ComboChainDecayError> {
        if self.max_entities == 0 {
            return Err(ComboChainDecayError::InvalidMaxEntities);
        }
        if self.default_decay_window_ticks == 0 {
            return Err(ComboChainDecayError::InvalidDefaultDecayWindow);
        }
        if self.default_multiplier_bps < COMBO_MULTIPLIER_BPS_BASE
            || self.default_multiplier_bps > COMBO_MAX_MULTIPLIER_BPS
        {
            return Err(ComboChainDecayError::InvalidDefaultMultiplierBps {
                multiplier_bps: self.default_multiplier_bps,
                min_bps: COMBO_MULTIPLIER_BPS_BASE,
                max_bps: COMBO_MAX_MULTIPLIER_BPS,
            });
        }
        if self.default_step_down_interval_ticks > 0 && self.default_step_down_combo_delta == 0 {
            return Err(ComboChainDecayError::InvalidDefaultStepDownDelta);
        }
        if self.tiers.len() > DEFAULT_MAX_COMBO_TIERS {
            return Err(ComboChainDecayError::TooManyTiers {
                count: self.tiers.len(),
                max_tiers: DEFAULT_MAX_COMBO_TIERS,
            });
        }

        let mut seen_ids = BTreeSet::new();
        let mut previous_min_combo = 0_u32;
        for tier in &self.tiers {
            if tier.min_combo == 0 {
                return Err(ComboChainDecayError::InvalidTierMinCombo {
                    tier_id: tier.tier_id,
                });
            }
            if !seen_ids.insert(tier.tier_id) {
                return Err(ComboChainDecayError::DuplicateTierId(tier.tier_id));
            }
            if tier.min_combo <= previous_min_combo {
                return Err(ComboChainDecayError::NonIncreasingTierCombo {
                    tier_id: tier.tier_id,
                    min_combo: tier.min_combo,
                    previous_min_combo,
                });
            }
            if tier.multiplier_bps < COMBO_MULTIPLIER_BPS_BASE
                || tier.multiplier_bps > COMBO_MAX_MULTIPLIER_BPS
            {
                return Err(ComboChainDecayError::InvalidTierMultiplierBps {
                    tier_id: tier.tier_id,
                    multiplier_bps: tier.multiplier_bps,
                    min_bps: COMBO_MULTIPLIER_BPS_BASE,
                    max_bps: COMBO_MAX_MULTIPLIER_BPS,
                });
            }
            if tier.decay_window_ticks == 0 {
                return Err(ComboChainDecayError::InvalidTierDecayWindow {
                    tier_id: tier.tier_id,
                });
            }
            if tier.step_down_interval_ticks > 0 && tier.step_down_combo_delta == 0 {
                return Err(ComboChainDecayError::InvalidTierStepDownDelta {
                    tier_id: tier.tier_id,
                });
            }
            previous_min_combo = tier.min_combo;
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComboDecayPhase {
    #[default]
    Idle,
    Active,
    Grace,
    Decaying,
}

impl ComboDecayPhase {
    const fn discriminant(self) -> u8 {
        match self {
            Self::Idle => 0,
            Self::Active => 1,
            Self::Grace => 2,
            Self::Decaying => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ComboFreezeState {
    #[default]
    Unfrozen,
    Indefinite,
    Timed {
        remaining_ticks: u64,
    },
}

impl ComboFreezeState {
    const fn discriminant(self) -> u8 {
        match self {
            Self::Unfrozen => 0,
            Self::Indefinite => 1,
            Self::Timed { .. } => 2,
        }
    }

    #[must_use]
    pub const fn is_frozen(self) -> bool {
        !matches!(self, Self::Unfrozen)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityComboState {
    pub entity_id: ComboEntityId,
    pub combo_count: u32,
    pub peak_combo: u32,
    pub current_tier: Option<ComboTierId>,
    pub current_multiplier_bps: u32,
    pub phase: ComboDecayPhase,
    pub remaining_window_ticks: u64,
    pub remaining_grace_ticks: u64,
    pub remaining_step_down_ticks: u64,
    pub freeze_state: ComboFreezeState,
    pub last_hit_tick: Option<u64>,
    pub last_updated_tick: u64,
}

impl EntityComboState {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.combo_count > 0
    }

    #[must_use]
    pub const fn is_frozen(&self) -> bool {
        self.freeze_state.is_frozen()
    }

    #[must_use]
    pub fn scale_value(&self, base_value: u64) -> u64 {
        scale_combo_bps(base_value, self.current_multiplier_bps)
    }
}

#[must_use]
pub fn scale_combo_bps(base_value: u64, multiplier_bps: u32) -> u64 {
    let scaled = u128::from(base_value).saturating_mul(u128::from(multiplier_bps))
        / u128::from(COMBO_MULTIPLIER_BPS_BASE);
    u64::try_from(scaled).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboHitOutcome {
    pub entity_id: ComboEntityId,
    pub previous_combo: u32,
    pub current_combo: u32,
    pub previous_tier: Option<ComboTierId>,
    pub current_tier: Option<ComboTierId>,
    pub multiplier_bps: u32,
    pub tier_promoted: bool,
    pub refreshed_window_ticks: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComboResetReason {
    DecayTimeout,
    StepDownExhausted,
    ForcedClear,
}

impl ComboResetReason {
    const fn discriminant(self) -> u8 {
        match self {
            Self::DecayTimeout => 1,
            Self::StepDownExhausted => 2,
            Self::ForcedClear => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComboChainEventKind {
    ComboIncremented {
        delta: u32,
        previous_combo: u32,
        current_combo: u32,
        multiplier_bps: u32,
    },
    TierTransition {
        previous_tier: Option<ComboTierId>,
        current_tier: Option<ComboTierId>,
        previous_multiplier_bps: u32,
        current_multiplier_bps: u32,
        promoted: bool,
    },
    GraceEntered {
        combo_count: u32,
        grace_ticks: u64,
    },
    ComboDecayed {
        dropped: u32,
        previous_combo: u32,
        current_combo: u32,
        multiplier_bps: u32,
    },
    ComboBroken {
        final_combo: u32,
        peak_combo: u32,
        reason: ComboResetReason,
    },
    FreezeStateChanged {
        frozen: bool,
        duration_ticks: Option<u64>,
    },
}

impl ComboChainEventKind {
    const fn discriminant(self) -> u8 {
        match self {
            Self::ComboIncremented { .. } => 1,
            Self::TierTransition { .. } => 2,
            Self::GraceEntered { .. } => 3,
            Self::ComboDecayed { .. } => 4,
            Self::ComboBroken { .. } => 5,
            Self::FreezeStateChanged { .. } => 6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComboChainEvent {
    pub sequence: u64,
    pub tick: u64,
    pub entity_id: ComboEntityId,
    pub kind: ComboChainEventKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComboDecayTickReport {
    pub from_tick: u64,
    pub to_tick: u64,
    pub ticks_advanced: u64,
    pub entities_decayed: usize,
    pub entities_broken: usize,
    pub entities_unfrozen: usize,
    pub events: Vec<ComboChainEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ComboChainLedgerStats {
    pub total_registrations: u64,
    pub total_hits_recorded: u64,
    pub total_tier_promotions: u64,
    pub total_tier_demotions: u64,
    pub total_decay_steps: u64,
    pub total_combo_breaks: u64,
    pub total_forced_clears: u64,
    pub total_ticks_advanced: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComboChainDecayError {
    InvalidMaxEntities,
    InvalidDefaultDecayWindow,
    InvalidDefaultMultiplierBps {
        multiplier_bps: u32,
        min_bps: u32,
        max_bps: u32,
    },
    InvalidDefaultStepDownDelta,
    TooManyTiers {
        count: usize,
        max_tiers: usize,
    },
    InvalidTierMinCombo {
        tier_id: ComboTierId,
    },
    DuplicateTierId(ComboTierId),
    NonIncreasingTierCombo {
        tier_id: ComboTierId,
        min_combo: u32,
        previous_min_combo: u32,
    },
    InvalidTierMultiplierBps {
        tier_id: ComboTierId,
        multiplier_bps: u32,
        min_bps: u32,
        max_bps: u32,
    },
    InvalidTierDecayWindow {
        tier_id: ComboTierId,
    },
    InvalidTierStepDownDelta {
        tier_id: ComboTierId,
    },
    EntityAlreadyRegistered(ComboEntityId),
    EntityNotFound(ComboEntityId),
    EntityCapacityReached {
        max_entities: usize,
    },
    InvalidHitCount,
    InvalidFreezeDuration,
}

impl fmt::Display for ComboChainDecayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMaxEntities => write!(f, "max_entities must be at least 1"),
            Self::InvalidDefaultDecayWindow => {
                write!(f, "default_decay_window_ticks must be at least 1")
            }
            Self::InvalidDefaultMultiplierBps {
                multiplier_bps,
                min_bps,
                max_bps,
            } => write!(
                f,
                "default_multiplier_bps ({multiplier_bps}) must be within {min_bps}..={max_bps}"
            ),
            Self::InvalidDefaultStepDownDelta => {
                write!(
                    f,
                    "default_step_down_combo_delta must be at least 1 when step-down is enabled"
                )
            }
            Self::TooManyTiers { count, max_tiers } => {
                write!(f, "tier count ({count}) exceeds max allowed ({max_tiers})")
            }
            Self::InvalidTierMinCombo { tier_id } => {
                write!(f, "tier {} min_combo must be at least 1", tier_id.0)
            }
            Self::DuplicateTierId(tier_id) => {
                write!(f, "duplicate combo tier id {}", tier_id.0)
            }
            Self::NonIncreasingTierCombo {
                tier_id,
                min_combo,
                previous_min_combo,
            } => write!(
                f,
                "tier {} min_combo ({min_combo}) must exceed previous tier min_combo ({previous_min_combo})",
                tier_id.0
            ),
            Self::InvalidTierMultiplierBps {
                tier_id,
                multiplier_bps,
                min_bps,
                max_bps,
            } => write!(
                f,
                "tier {} multiplier_bps ({multiplier_bps}) must be within {min_bps}..={max_bps}",
                tier_id.0
            ),
            Self::InvalidTierDecayWindow { tier_id } => {
                write!(
                    f,
                    "tier {} decay_window_ticks must be at least 1",
                    tier_id.0
                )
            }
            Self::InvalidTierStepDownDelta { tier_id } => {
                write!(
                    f,
                    "tier {} step_down_combo_delta must be at least 1 when step-down is enabled",
                    tier_id.0
                )
            }
            Self::EntityAlreadyRegistered(entity_id) => {
                write!(f, "combo entity already registered: {}", entity_id.0)
            }
            Self::EntityNotFound(entity_id) => {
                write!(f, "combo entity not found: {}", entity_id.0)
            }
            Self::EntityCapacityReached { max_entities } => {
                write!(
                    f,
                    "combo entity capacity reached (max_entities={max_entities})"
                )
            }
            Self::InvalidHitCount => write!(f, "hit_count must be at least 1"),
            Self::InvalidFreezeDuration => write!(f, "freeze duration ticks must be at least 1"),
        }
    }
}

impl std::error::Error for ComboChainDecayError {}

#[derive(Debug, Clone, Copy)]
struct ActiveTierPolicy {
    tier_id: Option<ComboTierId>,
    min_combo: u32,
    multiplier_bps: u32,
    decay_window_ticks: u64,
    grace_period_ticks: u64,
    step_down_interval_ticks: u64,
    step_down_combo_delta: u32,
}

#[derive(Debug, Clone)]
struct ComboChainDecayPieSnapshot {
    current_tick: u64,
    next_event_sequence: u64,
    entities: BTreeMap<ComboEntityId, EntityComboState>,
    frozen_entities: BTreeSet<ComboEntityId>,
    event_history: Vec<ComboChainEvent>,
    stats: ComboChainLedgerStats,
}

#[derive(Debug, Clone)]
pub struct DeterministicComboChainDecayLedger {
    config: ComboChainDecayConfig,
    current_tick: u64,
    next_event_sequence: u64,
    entities: BTreeMap<ComboEntityId, EntityComboState>,
    frozen_entities: BTreeSet<ComboEntityId>,
    event_history: Vec<ComboChainEvent>,
    stats: ComboChainLedgerStats,
    pie_snapshot: Option<ComboChainDecayPieSnapshot>,
}

impl Default for DeterministicComboChainDecayLedger {
    fn default() -> Self {
        Self {
            config: ComboChainDecayConfig::default(),
            current_tick: 0,
            next_event_sequence: 1,
            entities: BTreeMap::new(),
            frozen_entities: BTreeSet::new(),
            event_history: Vec::new(),
            stats: ComboChainLedgerStats::default(),
            pie_snapshot: None,
        }
    }
}

impl DeterministicComboChainDecayLedger {
    pub fn try_new(config: ComboChainDecayConfig) -> Result<Self, ComboChainDecayError> {
        config.validate()?;
        Ok(Self {
            config,
            current_tick: 0,
            next_event_sequence: 1,
            entities: BTreeMap::new(),
            frozen_entities: BTreeSet::new(),
            event_history: Vec::new(),
            stats: ComboChainLedgerStats::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn config(&self) -> &ComboChainDecayConfig {
        &self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    #[must_use]
    pub fn frozen_entity_count(&self) -> usize {
        self.frozen_entities.len()
    }

    #[must_use]
    pub const fn frozen_entities(&self) -> &BTreeSet<ComboEntityId> {
        &self.frozen_entities
    }

    #[must_use]
    pub const fn stats(&self) -> ComboChainLedgerStats {
        self.stats
    }

    #[must_use]
    pub fn event_history(&self) -> &[ComboChainEvent] {
        &self.event_history
    }

    #[must_use]
    pub fn entity(&self, entity_id: ComboEntityId) -> Option<&EntityComboState> {
        self.entities.get(&entity_id)
    }

    pub fn register_entity(
        &mut self,
        entity_id: ComboEntityId,
    ) -> Result<EntityComboState, ComboChainDecayError> {
        if self.entities.contains_key(&entity_id) {
            return Err(ComboChainDecayError::EntityAlreadyRegistered(entity_id));
        }
        if self.entities.len() >= self.config.max_entities {
            return Err(ComboChainDecayError::EntityCapacityReached {
                max_entities: self.config.max_entities,
            });
        }

        let state = EntityComboState {
            entity_id,
            combo_count: 0,
            peak_combo: 0,
            current_tier: None,
            current_multiplier_bps: self.config.default_multiplier_bps,
            phase: ComboDecayPhase::Idle,
            remaining_window_ticks: 0,
            remaining_grace_ticks: 0,
            remaining_step_down_ticks: 0,
            freeze_state: ComboFreezeState::Unfrozen,
            last_hit_tick: None,
            last_updated_tick: self.current_tick,
        };
        self.entities.insert(entity_id, state);
        self.stats.total_registrations = self.stats.total_registrations.saturating_add(1);
        Ok(state)
    }

    pub fn unregister_entity(&mut self, entity_id: ComboEntityId) -> Option<EntityComboState> {
        self.frozen_entities.remove(&entity_id);
        self.entities.remove(&entity_id)
    }

    pub fn record_hit(
        &mut self,
        entity_id: ComboEntityId,
        hit_count: u32,
    ) -> Result<ComboHitOutcome, ComboChainDecayError> {
        if hit_count == 0 {
            return Err(ComboChainDecayError::InvalidHitCount);
        }

        let current_tick = self.current_tick;
        let state = self
            .entities
            .get(&entity_id)
            .copied()
            .ok_or(ComboChainDecayError::EntityNotFound(entity_id))?;

        let previous_combo = state.combo_count;
        let previous_tier = state.current_tier;
        let previous_multiplier_bps = state.current_multiplier_bps;
        let current_combo = previous_combo.saturating_add(hit_count);
        let policy = self.resolve_policy(current_combo);

        let updated = EntityComboState {
            entity_id,
            combo_count: current_combo,
            peak_combo: state.peak_combo.max(current_combo),
            current_tier: policy.tier_id,
            current_multiplier_bps: policy.multiplier_bps,
            phase: ComboDecayPhase::Active,
            remaining_window_ticks: policy.decay_window_ticks,
            remaining_grace_ticks: 0,
            remaining_step_down_ticks: 0,
            freeze_state: state.freeze_state,
            last_hit_tick: Some(current_tick),
            last_updated_tick: current_tick,
        };
        self.entities.insert(entity_id, updated);

        self.stats.total_hits_recorded = self.stats.total_hits_recorded.saturating_add(1);
        self.push_event(
            entity_id,
            ComboChainEventKind::ComboIncremented {
                delta: hit_count,
                previous_combo,
                current_combo,
                multiplier_bps: policy.multiplier_bps,
            },
        );

        let tier_promoted = policy.tier_id != previous_tier;
        if tier_promoted {
            self.stats.total_tier_promotions = self.stats.total_tier_promotions.saturating_add(1);
            self.push_event(
                entity_id,
                ComboChainEventKind::TierTransition {
                    previous_tier,
                    current_tier: policy.tier_id,
                    previous_multiplier_bps,
                    current_multiplier_bps: policy.multiplier_bps,
                    promoted: true,
                },
            );
        }

        Ok(ComboHitOutcome {
            entity_id,
            previous_combo,
            current_combo,
            previous_tier,
            current_tier: policy.tier_id,
            multiplier_bps: policy.multiplier_bps,
            tier_promoted,
            refreshed_window_ticks: policy.decay_window_ticks,
        })
    }

    pub fn freeze_entity(
        &mut self,
        entity_id: ComboEntityId,
    ) -> Result<bool, ComboChainDecayError> {
        let state = self
            .entities
            .get_mut(&entity_id)
            .ok_or(ComboChainDecayError::EntityNotFound(entity_id))?;
        if matches!(state.freeze_state, ComboFreezeState::Indefinite) {
            return Ok(false);
        }
        state.freeze_state = ComboFreezeState::Indefinite;
        state.last_updated_tick = self.current_tick;
        self.frozen_entities.insert(entity_id);
        self.push_event(
            entity_id,
            ComboChainEventKind::FreezeStateChanged {
                frozen: true,
                duration_ticks: None,
            },
        );
        Ok(true)
    }

    pub fn freeze_entity_for_ticks(
        &mut self,
        entity_id: ComboEntityId,
        duration_ticks: u64,
    ) -> Result<bool, ComboChainDecayError> {
        if duration_ticks == 0 {
            return Err(ComboChainDecayError::InvalidFreezeDuration);
        }
        let state = self
            .entities
            .get_mut(&entity_id)
            .ok_or(ComboChainDecayError::EntityNotFound(entity_id))?;
        let next_freeze = match state.freeze_state {
            ComboFreezeState::Indefinite => return Ok(false),
            ComboFreezeState::Timed { remaining_ticks } => ComboFreezeState::Timed {
                remaining_ticks: remaining_ticks.max(duration_ticks),
            },
            ComboFreezeState::Unfrozen => ComboFreezeState::Timed {
                remaining_ticks: duration_ticks,
            },
        };
        if state.freeze_state == next_freeze {
            return Ok(false);
        }
        let effective_duration = match next_freeze {
            ComboFreezeState::Timed { remaining_ticks } => Some(remaining_ticks),
            ComboFreezeState::Indefinite | ComboFreezeState::Unfrozen => None,
        };
        state.freeze_state = next_freeze;
        state.last_updated_tick = self.current_tick;
        self.frozen_entities.insert(entity_id);
        self.push_event(
            entity_id,
            ComboChainEventKind::FreezeStateChanged {
                frozen: true,
                duration_ticks: effective_duration,
            },
        );
        Ok(true)
    }

    pub fn unfreeze_entity(
        &mut self,
        entity_id: ComboEntityId,
    ) -> Result<bool, ComboChainDecayError> {
        let state = self
            .entities
            .get_mut(&entity_id)
            .ok_or(ComboChainDecayError::EntityNotFound(entity_id))?;
        if !state.freeze_state.is_frozen() {
            return Ok(false);
        }
        state.freeze_state = ComboFreezeState::Unfrozen;
        state.last_updated_tick = self.current_tick;
        self.frozen_entities.remove(&entity_id);
        self.push_event(
            entity_id,
            ComboChainEventKind::FreezeStateChanged {
                frozen: false,
                duration_ticks: None,
            },
        );
        Ok(true)
    }

    pub fn force_clear_combo(
        &mut self,
        entity_id: ComboEntityId,
    ) -> Result<u32, ComboChainDecayError> {
        let state = self
            .entities
            .get(&entity_id)
            .copied()
            .ok_or(ComboChainDecayError::EntityNotFound(entity_id))?;

        if state.combo_count == 0 {
            return Ok(0);
        }

        let previous_combo = state.combo_count;
        let previous_peak = state.peak_combo;
        let previous_tier = state.current_tier;
        let previous_multiplier_bps = state.current_multiplier_bps;
        let default_bps = self.config.default_multiplier_bps;

        let cleared = EntityComboState {
            entity_id,
            combo_count: 0,
            peak_combo: 0,
            current_tier: None,
            current_multiplier_bps: default_bps,
            phase: ComboDecayPhase::Idle,
            remaining_window_ticks: 0,
            remaining_grace_ticks: 0,
            remaining_step_down_ticks: 0,
            freeze_state: state.freeze_state,
            last_hit_tick: state.last_hit_tick,
            last_updated_tick: self.current_tick,
        };
        self.entities.insert(entity_id, cleared);

        self.stats.total_forced_clears = self.stats.total_forced_clears.saturating_add(1);
        self.stats.total_combo_breaks = self.stats.total_combo_breaks.saturating_add(1);

        if previous_tier.is_some() {
            self.stats.total_tier_demotions = self.stats.total_tier_demotions.saturating_add(1);
            self.push_event(
                entity_id,
                ComboChainEventKind::TierTransition {
                    previous_tier,
                    current_tier: None,
                    previous_multiplier_bps,
                    current_multiplier_bps: default_bps,
                    promoted: false,
                },
            );
        }

        self.push_event(
            entity_id,
            ComboChainEventKind::ComboBroken {
                final_combo: previous_combo,
                peak_combo: previous_peak,
                reason: ComboResetReason::ForcedClear,
            },
        );

        Ok(previous_combo)
    }

    pub fn advance_ticks(&mut self, ticks: u64) -> ComboDecayTickReport {
        let from_tick = self.current_tick;
        if ticks == 0 {
            return ComboDecayTickReport {
                from_tick,
                to_tick: from_tick,
                ticks_advanced: 0,
                entities_decayed: 0,
                entities_broken: 0,
                entities_unfrozen: 0,
                events: Vec::new(),
            };
        }

        self.current_tick = self.current_tick.saturating_add(ticks);
        self.stats.total_ticks_advanced = self.stats.total_ticks_advanced.saturating_add(ticks);

        let entity_ids: Vec<ComboEntityId> = self.entities.keys().copied().collect();
        let mut tick_events = Vec::new();
        let mut entities_decayed = 0_usize;
        let mut entities_broken = 0_usize;
        let mut entities_unfrozen = 0_usize;

        for entity_id in entity_ids {
            let Some(mut state) = self.entities.get(&entity_id).copied() else {
                continue;
            };

            let mut remaining = ticks;
            let mut entity_did_decay = false;
            let mut entity_did_break = false;
            let mut pending_kinds: Vec<ComboChainEventKind> = Vec::new();

            match state.freeze_state {
                ComboFreezeState::Indefinite => {
                    continue;
                }
                ComboFreezeState::Timed { remaining_ticks } => {
                    if remaining < remaining_ticks {
                        state.freeze_state = ComboFreezeState::Timed {
                            remaining_ticks: remaining_ticks - remaining,
                        };
                        state.last_updated_tick = self.current_tick;
                        self.entities.insert(entity_id, state);
                        continue;
                    }
                    remaining -= remaining_ticks;
                    state.freeze_state = ComboFreezeState::Unfrozen;
                    state.last_updated_tick = self.current_tick;
                    self.frozen_entities.remove(&entity_id);
                    entities_unfrozen = entities_unfrozen.saturating_add(1);
                    pending_kinds.push(ComboChainEventKind::FreezeStateChanged {
                        frozen: false,
                        duration_ticks: None,
                    });
                }
                ComboFreezeState::Unfrozen => {}
            }

            while remaining > 0 && state.combo_count > 0 {
                match state.phase {
                    ComboDecayPhase::Idle => {
                        break;
                    }
                    ComboDecayPhase::Active => {
                        if remaining < state.remaining_window_ticks {
                            state.remaining_window_ticks -= remaining;
                            state.last_updated_tick = self.current_tick;
                            remaining = 0;
                        } else {
                            remaining -= state.remaining_window_ticks;
                            state.remaining_window_ticks = 0;
                            state.last_updated_tick = self.current_tick;
                            let policy = self.resolve_policy(state.combo_count);
                            if policy.grace_period_ticks > 0 {
                                state.phase = ComboDecayPhase::Grace;
                                state.remaining_grace_ticks = policy.grace_period_ticks;
                                pending_kinds.push(ComboChainEventKind::GraceEntered {
                                    combo_count: state.combo_count,
                                    grace_ticks: policy.grace_period_ticks,
                                });
                            } else if policy.step_down_interval_ticks > 0 {
                                state.phase = ComboDecayPhase::Decaying;
                                state.remaining_step_down_ticks = policy.step_down_interval_ticks;
                            } else {
                                self.apply_combo_break(
                                    &mut state,
                                    ComboResetReason::DecayTimeout,
                                    &mut pending_kinds,
                                );
                                entity_did_break = true;
                                remaining = 0;
                            }
                        }
                    }
                    ComboDecayPhase::Grace => {
                        if remaining < state.remaining_grace_ticks {
                            state.remaining_grace_ticks -= remaining;
                            state.last_updated_tick = self.current_tick;
                            remaining = 0;
                        } else {
                            remaining -= state.remaining_grace_ticks;
                            state.remaining_grace_ticks = 0;
                            state.last_updated_tick = self.current_tick;
                            let policy = self.resolve_policy(state.combo_count);
                            if policy.step_down_interval_ticks > 0 {
                                state.phase = ComboDecayPhase::Decaying;
                                state.remaining_step_down_ticks = policy.step_down_interval_ticks;
                            } else {
                                self.apply_combo_break(
                                    &mut state,
                                    ComboResetReason::DecayTimeout,
                                    &mut pending_kinds,
                                );
                                entity_did_break = true;
                                remaining = 0;
                            }
                        }
                    }
                    ComboDecayPhase::Decaying => {
                        if remaining < state.remaining_step_down_ticks {
                            state.remaining_step_down_ticks -= remaining;
                            state.last_updated_tick = self.current_tick;
                            remaining = 0;
                        } else {
                            let policy = self.resolve_policy(state.combo_count);
                            let interval = policy.step_down_interval_ticks;
                            if interval == 0 {
                                self.apply_combo_break(
                                    &mut state,
                                    ComboResetReason::StepDownExhausted,
                                    &mut pending_kinds,
                                );
                                entity_did_break = true;
                                remaining = 0;
                                continue;
                            }

                            remaining -= state.remaining_step_down_ticks;
                            let delta = policy.step_down_combo_delta.max(1);
                            let extra_steps = remaining / interval;
                            let available_steps = 1_u64.saturating_add(extra_steps);

                            let steps_to_boundary: u64 = if policy.min_combo > 0 {
                                let above_floor =
                                    state.combo_count.saturating_sub(policy.min_combo);
                                u64::from(above_floor / delta).saturating_add(1)
                            } else {
                                u64::from(state.combo_count.div_ceil(delta))
                            };

                            let applied_steps = available_steps.min(steps_to_boundary.max(1));
                            let extra_consumed = applied_steps.saturating_sub(1);
                            remaining =
                                remaining.saturating_sub(extra_consumed.saturating_mul(interval));

                            let total_drop_u128 =
                                u128::from(applied_steps).saturating_mul(u128::from(delta));
                            let previous_combo = state.combo_count;
                            let previous_tier = state.current_tier;
                            let previous_multiplier_bps = state.current_multiplier_bps;
                            let drop_u32 = u32::try_from(total_drop_u128)
                                .unwrap_or(u32::MAX)
                                .min(previous_combo);
                            let next_combo = previous_combo.saturating_sub(drop_u32);
                            let next_policy = self.resolve_policy(next_combo);

                            state.combo_count = next_combo;
                            state.current_tier = next_policy.tier_id;
                            state.current_multiplier_bps = next_policy.multiplier_bps;
                            state.last_updated_tick = self.current_tick;

                            self.stats.total_decay_steps =
                                self.stats.total_decay_steps.saturating_add(applied_steps);
                            entity_did_decay = true;

                            pending_kinds.push(ComboChainEventKind::ComboDecayed {
                                dropped: drop_u32,
                                previous_combo,
                                current_combo: next_combo,
                                multiplier_bps: next_policy.multiplier_bps,
                            });

                            if next_policy.tier_id != previous_tier {
                                self.stats.total_tier_demotions =
                                    self.stats.total_tier_demotions.saturating_add(1);
                                pending_kinds.push(ComboChainEventKind::TierTransition {
                                    previous_tier,
                                    current_tier: next_policy.tier_id,
                                    previous_multiplier_bps,
                                    current_multiplier_bps: next_policy.multiplier_bps,
                                    promoted: false,
                                });
                            }

                            if next_combo == 0 {
                                let peak = state.peak_combo;
                                state.peak_combo = 0;
                                state.phase = ComboDecayPhase::Idle;
                                state.remaining_window_ticks = 0;
                                state.remaining_grace_ticks = 0;
                                state.remaining_step_down_ticks = 0;
                                self.stats.total_combo_breaks =
                                    self.stats.total_combo_breaks.saturating_add(1);
                                pending_kinds.push(ComboChainEventKind::ComboBroken {
                                    final_combo: previous_combo,
                                    peak_combo: peak,
                                    reason: ComboResetReason::StepDownExhausted,
                                });
                                entity_did_break = true;
                                remaining = 0;
                            } else if next_policy.step_down_interval_ticks == 0 {
                                self.apply_combo_break(
                                    &mut state,
                                    ComboResetReason::StepDownExhausted,
                                    &mut pending_kinds,
                                );
                                entity_did_break = true;
                                remaining = 0;
                            } else {
                                state.remaining_step_down_ticks =
                                    next_policy.step_down_interval_ticks;
                            }
                        }
                    }
                }
            }

            self.entities.insert(entity_id, state);
            if entity_did_decay {
                entities_decayed = entities_decayed.saturating_add(1);
            }
            if entity_did_break {
                entities_broken = entities_broken.saturating_add(1);
            }
            for kind in pending_kinds {
                let event = self.push_event(entity_id, kind);
                tick_events.push(event);
            }
        }

        ComboDecayTickReport {
            from_tick,
            to_tick: self.current_tick,
            ticks_advanced: ticks,
            entities_decayed,
            entities_broken,
            entities_unfrozen,
            events: tick_events,
        }
    }

    pub fn clear_runtime_state(&mut self) {
        self.current_tick = 0;
        self.next_event_sequence = 1;
        self.entities.clear();
        self.frozen_entities.clear();
        self.event_history.clear();
        self.stats = ComboChainLedgerStats::default();
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DETERMINISTIC_COMBO_CHAIN_DECAY_LEDGER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_u64(self.config.max_event_history as u64);
        hasher.write_u32(self.config.default_multiplier_bps);
        hasher.write_u64(self.config.default_decay_window_ticks);
        hasher.write_u64(self.config.default_grace_period_ticks);
        hasher.write_u64(self.config.default_step_down_interval_ticks);
        hasher.write_u32(self.config.default_step_down_combo_delta);
        hasher.write_u64(self.config.tiers.len() as u64);
        for tier in &self.config.tiers {
            hasher.write_u32(u32::from(tier.tier_id.0));
            hasher.write_u32(tier.min_combo);
            hasher.write_u32(tier.multiplier_bps);
            hasher.write_u64(tier.decay_window_ticks);
            hasher.write_u64(tier.grace_period_ticks);
            hasher.write_u64(tier.step_down_interval_ticks);
            hasher.write_u32(tier.step_down_combo_delta);
        }

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_event_sequence);

        hasher.write_u64(self.entities.len() as u64);
        for (&entity_id, state) in &self.entities {
            hasher.write_u64(entity_id.0);
            hasher.write_u32(state.combo_count);
            hasher.write_u32(state.peak_combo);
            write_opt_tier(&mut hasher, state.current_tier);
            hasher.write_u32(state.current_multiplier_bps);
            hasher.write_bytes(&[state.phase.discriminant()]);
            hasher.write_u64(state.remaining_window_ticks);
            hasher.write_u64(state.remaining_grace_ticks);
            hasher.write_u64(state.remaining_step_down_ticks);
            hasher.write_bytes(&[state.freeze_state.discriminant()]);
            if let ComboFreezeState::Timed { remaining_ticks } = state.freeze_state {
                hasher.write_u64(remaining_ticks);
            }
            write_opt_u64(&mut hasher, state.last_hit_tick);
            hasher.write_u64(state.last_updated_tick);
        }

        hasher.write_u64(self.frozen_entities.len() as u64);
        for &entity_id in &self.frozen_entities {
            hasher.write_u64(entity_id.0);
        }

        hasher.write_u64(self.event_history.len() as u64);
        for event in &self.event_history {
            hasher.write_u64(event.sequence);
            hasher.write_u64(event.tick);
            hasher.write_u64(event.entity_id.0);
            hasher.write_bytes(&[event.kind.discriminant()]);
            match event.kind {
                ComboChainEventKind::ComboIncremented {
                    delta,
                    previous_combo,
                    current_combo,
                    multiplier_bps,
                } => {
                    hasher.write_u32(delta);
                    hasher.write_u32(previous_combo);
                    hasher.write_u32(current_combo);
                    hasher.write_u32(multiplier_bps);
                }
                ComboChainEventKind::TierTransition {
                    previous_tier,
                    current_tier,
                    previous_multiplier_bps,
                    current_multiplier_bps,
                    promoted,
                } => {
                    write_opt_tier(&mut hasher, previous_tier);
                    write_opt_tier(&mut hasher, current_tier);
                    hasher.write_u32(previous_multiplier_bps);
                    hasher.write_u32(current_multiplier_bps);
                    hasher.write_bool(promoted);
                }
                ComboChainEventKind::GraceEntered {
                    combo_count,
                    grace_ticks,
                } => {
                    hasher.write_u32(combo_count);
                    hasher.write_u64(grace_ticks);
                }
                ComboChainEventKind::ComboDecayed {
                    dropped,
                    previous_combo,
                    current_combo,
                    multiplier_bps,
                } => {
                    hasher.write_u32(dropped);
                    hasher.write_u32(previous_combo);
                    hasher.write_u32(current_combo);
                    hasher.write_u32(multiplier_bps);
                }
                ComboChainEventKind::ComboBroken {
                    final_combo,
                    peak_combo,
                    reason,
                } => {
                    hasher.write_u32(final_combo);
                    hasher.write_u32(peak_combo);
                    hasher.write_bytes(&[reason.discriminant()]);
                }
                ComboChainEventKind::FreezeStateChanged {
                    frozen,
                    duration_ticks,
                } => {
                    hasher.write_bool(frozen);
                    write_opt_u64(&mut hasher, duration_ticks);
                }
            }
        }

        hasher.write_u64(self.stats.total_registrations);
        hasher.write_u64(self.stats.total_hits_recorded);
        hasher.write_u64(self.stats.total_tier_promotions);
        hasher.write_u64(self.stats.total_tier_demotions);
        hasher.write_u64(self.stats.total_decay_steps);
        hasher.write_u64(self.stats.total_combo_breaks);
        hasher.write_u64(self.stats.total_forced_clears);
        hasher.write_u64(self.stats.total_ticks_advanced);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_digest_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    fn resolve_policy(&self, combo_count: u32) -> ActiveTierPolicy {
        if combo_count > 0 {
            for tier in self.config.tiers.iter().rev() {
                if combo_count >= tier.min_combo {
                    return ActiveTierPolicy {
                        tier_id: Some(tier.tier_id),
                        min_combo: tier.min_combo,
                        multiplier_bps: tier.multiplier_bps,
                        decay_window_ticks: tier.decay_window_ticks,
                        grace_period_ticks: tier.grace_period_ticks,
                        step_down_interval_ticks: tier.step_down_interval_ticks,
                        step_down_combo_delta: tier.step_down_combo_delta,
                    };
                }
            }
        }

        ActiveTierPolicy {
            tier_id: None,
            min_combo: 0,
            multiplier_bps: self.config.default_multiplier_bps,
            decay_window_ticks: self.config.default_decay_window_ticks,
            grace_period_ticks: self.config.default_grace_period_ticks,
            step_down_interval_ticks: self.config.default_step_down_interval_ticks,
            step_down_combo_delta: self.config.default_step_down_combo_delta,
        }
    }

    fn apply_combo_break(
        &mut self,
        state: &mut EntityComboState,
        reason: ComboResetReason,
        pending_kinds: &mut Vec<ComboChainEventKind>,
    ) {
        let final_combo = state.combo_count;
        let peak_combo = state.peak_combo;
        let previous_tier = state.current_tier;
        let previous_multiplier_bps = state.current_multiplier_bps;
        let default_bps = self.config.default_multiplier_bps;

        state.combo_count = 0;
        state.peak_combo = 0;
        state.current_tier = None;
        state.current_multiplier_bps = default_bps;
        state.phase = ComboDecayPhase::Idle;
        state.remaining_window_ticks = 0;
        state.remaining_grace_ticks = 0;
        state.remaining_step_down_ticks = 0;
        state.last_updated_tick = self.current_tick;

        self.stats.total_combo_breaks = self.stats.total_combo_breaks.saturating_add(1);

        if previous_tier.is_some() {
            self.stats.total_tier_demotions = self.stats.total_tier_demotions.saturating_add(1);
            pending_kinds.push(ComboChainEventKind::TierTransition {
                previous_tier,
                current_tier: None,
                previous_multiplier_bps,
                current_multiplier_bps: default_bps,
                promoted: false,
            });
        }

        pending_kinds.push(ComboChainEventKind::ComboBroken {
            final_combo,
            peak_combo,
            reason,
        });
    }

    fn push_event(
        &mut self,
        entity_id: ComboEntityId,
        kind: ComboChainEventKind,
    ) -> ComboChainEvent {
        let sequence = self.next_event_sequence;
        self.next_event_sequence = self.next_event_sequence.saturating_add(1);
        let event = ComboChainEvent {
            sequence,
            tick: self.current_tick,
            entity_id,
            kind,
        };
        if self.config.max_event_history > 0 {
            if self.event_history.len() >= self.config.max_event_history {
                let overflow = self.event_history.len() + 1 - self.config.max_event_history;
                self.event_history.drain(0..overflow);
            }
            self.event_history.push(event);
        }
        event
    }
}

impl PieParticipant for DeterministicComboChainDecayLedger {
    fn participant_name(&self) -> &'static str {
        "deterministic_combo_chain_decay_ledger"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(ComboChainDecayPieSnapshot {
            current_tick: self.current_tick,
            next_event_sequence: self.next_event_sequence,
            entities: self.entities.clone(),
            frozen_entities: self.frozen_entities.clone(),
            event_history: self.event_history.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.clear_runtime_state();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.current_tick = saved.current_tick;
            self.next_event_sequence = saved.next_event_sequence;
            self.entities = saved.entities;
            self.frozen_entities = saved.frozen_entities;
            self.event_history = saved.event_history;
            self.stats = saved.stats;
        } else {
            self.clear_runtime_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

fn write_opt_tier(hasher: &mut Blake3Hasher, tier: Option<ComboTierId>) {
    match tier {
        Some(id) => {
            hasher.write_bool(true);
            hasher.write_u32(u32::from(id.0));
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_bool(false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tiers() -> Vec<ComboTierThreshold> {
        vec![
            ComboTierThreshold::new(ComboTierId(1), 5, 12_500, 30)
                .with_grace_and_step_down(10, 5, 2),
            ComboTierThreshold::new(ComboTierId(2), 15, 15_000, 20)
                .with_grace_and_step_down(5, 4, 3),
            ComboTierThreshold::new(ComboTierId(3), 30, 20_000, 15)
                .with_grace_and_step_down(0, 0, 0),
        ]
    }

    #[test]
    fn config_validation_rejects_invalid_thresholds() {
        let cfg = ComboChainDecayConfig {
            max_entities: 0,
            ..Default::default()
        };
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(cfg).err(),
            Some(ComboChainDecayError::InvalidMaxEntities)
        );

        let cfg = ComboChainDecayConfig {
            default_decay_window_ticks: 0,
            ..Default::default()
        };
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(cfg).err(),
            Some(ComboChainDecayError::InvalidDefaultDecayWindow)
        );

        let cfg = ComboChainDecayConfig {
            default_multiplier_bps: 9_999,
            ..Default::default()
        };
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(cfg).err(),
            Some(ComboChainDecayError::InvalidDefaultMultiplierBps {
                multiplier_bps: 9_999,
                min_bps: COMBO_MULTIPLIER_BPS_BASE,
                max_bps: COMBO_MAX_MULTIPLIER_BPS,
            })
        );

        let dup = ComboChainDecayConfig::default().with_tiers(vec![
            ComboTierThreshold::new(ComboTierId(1), 5, 12_000, 20),
            ComboTierThreshold::new(ComboTierId(1), 10, 15_000, 20),
        ]);
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(dup).err(),
            Some(ComboChainDecayError::DuplicateTierId(ComboTierId(1)))
        );

        let non_inc = ComboChainDecayConfig::default().with_tiers(vec![
            ComboTierThreshold::new(ComboTierId(1), 10, 12_000, 20),
            ComboTierThreshold::new(ComboTierId(2), 10, 15_000, 20),
        ]);
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(non_inc).err(),
            Some(ComboChainDecayError::NonIncreasingTierCombo {
                tier_id: ComboTierId(2),
                min_combo: 10,
                previous_min_combo: 10,
            })
        );

        let bad_delta = ComboChainDecayConfig::default().with_tiers(vec![
            ComboTierThreshold::new(ComboTierId(1), 5, 12_000, 20)
                .with_grace_and_step_down(5, 5, 0),
        ]);
        assert_eq!(
            DeterministicComboChainDecayLedger::try_new(bad_delta).err(),
            Some(ComboChainDecayError::InvalidTierStepDownDelta {
                tier_id: ComboTierId(1),
            })
        );
    }

    #[test]
    fn hit_promotion_and_fixed_point_bps_scaling() {
        let cfg = ComboChainDecayConfig::default().with_tiers(sample_tiers());
        let mut ledger = DeterministicComboChainDecayLedger::try_new(cfg).expect("valid config");
        let hero = ComboEntityId(1);
        ledger.register_entity(hero).expect("register hero");

        let hit1 = ledger.record_hit(hero, 4).expect("4 hits");
        assert_eq!(hit1.current_combo, 4);
        assert_eq!(hit1.current_tier, None);
        assert_eq!(hit1.multiplier_bps, COMBO_MULTIPLIER_BPS_BASE);
        assert!(!hit1.tier_promoted);

        let hit2 = ledger.record_hit(hero, 1).expect("promote to tier 1");
        assert_eq!(hit2.current_combo, 5);
        assert_eq!(hit2.current_tier, Some(ComboTierId(1)));
        assert_eq!(hit2.multiplier_bps, 12_500);
        assert!(hit2.tier_promoted);
        assert_eq!(hit2.refreshed_window_ticks, 30);

        let state = ledger.entity(hero).expect("hero state");
        assert_eq!(state.scale_value(400), 500);
        assert_eq!(scale_combo_bps(1_000, 15_000), 1_500);
    }

    #[test]
    fn grace_period_step_down_and_freeze_protection() {
        let cfg = ComboChainDecayConfig::default().with_tiers(sample_tiers());
        let mut ledger = DeterministicComboChainDecayLedger::try_new(cfg).expect("valid config");
        let hero = ComboEntityId(7);
        ledger.register_entity(hero).expect("register");
        ledger.record_hit(hero, 6).expect("hit 6");

        assert!(ledger.freeze_entity_for_ticks(hero, 10).expect("freeze 10"));
        assert_eq!(ledger.frozen_entity_count(), 1);

        let r1 = ledger.advance_ticks(10);
        assert_eq!(r1.entities_unfrozen, 1);
        assert_eq!(ledger.frozen_entity_count(), 0);
        let state = ledger.entity(hero).expect("state");
        assert_eq!(state.phase, ComboDecayPhase::Active);
        assert_eq!(state.remaining_window_ticks, 30);

        let _ = ledger.advance_ticks(30);
        let state = ledger.entity(hero).expect("state");
        assert_eq!(state.phase, ComboDecayPhase::Grace);
        assert_eq!(state.remaining_grace_ticks, 10);

        let _ = ledger.advance_ticks(10);
        let state = ledger.entity(hero).expect("state");
        assert_eq!(state.phase, ComboDecayPhase::Decaying);
        assert_eq!(state.remaining_step_down_ticks, 5);

        let r_step = ledger.advance_ticks(5);
        assert_eq!(r_step.entities_decayed, 1);
        let state = ledger.entity(hero).expect("state");
        assert_eq!(state.combo_count, 4);
        assert_eq!(state.current_tier, None);
        assert_eq!(state.current_multiplier_bps, COMBO_MULTIPLIER_BPS_BASE);
    }

    #[test]
    fn insertion_order_independence_and_digest_determinism() {
        let cfg = ComboChainDecayConfig::default().with_tiers(sample_tiers());
        let mut a = DeterministicComboChainDecayLedger::try_new(cfg.clone()).expect("a");
        let mut b = DeterministicComboChainDecayLedger::try_new(cfg).expect("b");

        for id in [ComboEntityId(30), ComboEntityId(10), ComboEntityId(20)] {
            a.register_entity(id).expect("reg a");
        }
        for id in [ComboEntityId(10), ComboEntityId(20), ComboEntityId(30)] {
            b.register_entity(id).expect("reg b");
        }

        for id in [ComboEntityId(10), ComboEntityId(20), ComboEntityId(30)] {
            a.record_hit(id, 30).expect("hit a");
            b.record_hit(id, 30).expect("hit b");
        }

        let ra = a.advance_ticks(15);
        let rb = b.advance_ticks(15);
        let ids_a: Vec<ComboEntityId> = ra.events.iter().map(|e| e.entity_id).collect();
        let ids_b: Vec<ComboEntityId> = rb.events.iter().map(|e| e.entity_id).collect();
        assert_eq!(ids_a, ids_b);
        assert_eq!(a.state_digest(), b.state_digest());
        assert_eq!(a.state_digest_hex(), b.state_digest_hex());
    }
}
