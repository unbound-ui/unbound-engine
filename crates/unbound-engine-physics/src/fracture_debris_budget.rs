//! Deterministic fracture debris lifecycle budget pool and sleep/reclaim scheduler.
//!
//! This module is the single source of truth (SSOT) inside `unbound-engine-physics`
//! for managing destructible rigid-body debris lifetimes, global and per-category
//! quotas, low-speed sleep transitions, TTL expiration, and deterministic eviction.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::hash::{Blake3Hasher, hash_to_hex};
use unbound_engine_core::pie::PieParticipant;

/// Domain-separation prefix for [`FractureDebrisBudget::state_hash`].
pub const FRACTURE_DEBRIS_BUDGET_HASH_DOMAIN: &[u8] = b"unbound.physics.fracture_debris_budget.v1";

/// Default global maximum number of live debris entries.
pub const DEFAULT_MAX_TOTAL_DEBRIS: usize = 256;

/// Default per-category maximum number of live debris entries.
pub const DEFAULT_CATEGORY_MAX_DEBRIS: usize = 64;

/// Default squared linear speed threshold (m^2/s^2) below which debris counts as low-speed.
pub const DEFAULT_SLEEP_SPEED_SQ_THRESHOLD: f32 = 0.04;

/// Default number of consecutive low-speed ticks required to transition to [`DebrisState::Sleeping`].
pub const DEFAULT_SLEEP_CONSECUTIVE_TICKS: u32 = 30;

/// Unique deterministic identifier for a managed debris entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DebrisId(pub u64);

impl DebrisId {
    /// Creates a new [`DebrisId`] from a raw integer value.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw `u64` identifier.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for DebrisId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DebrisId({})", self.0)
    }
}

/// Deterministic category identifier used for per-category debris quota enforcement.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub struct DebrisCategoryId(pub u32);

impl DebrisCategoryId {
    /// Default debris category (`0`).
    pub const DEFAULT: Self = Self(0);

    /// Creates a new [`DebrisCategoryId`] from a raw integer value.
    #[must_use]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Returns the raw `u32` category identifier.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl fmt::Display for DebrisCategoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DebrisCategoryId({})", self.0)
    }
}

/// Priority level of a debris entry.
///
/// Lower numeric priorities are evicted before higher numeric priorities when
/// a global or per-category quota is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DebrisPriority(pub u16);

impl DebrisPriority {
    /// Lowest eviction retention priority (`0`).
    pub const LOW: Self = Self(0);
    /// Standard priority (`100`).
    pub const NORMAL: Self = Self(100);
    /// Elevated priority (`200`).
    pub const HIGH: Self = Self(200);
    /// Highest eviction retention priority (`u16::MAX`).
    pub const CRITICAL: Self = Self(u16::MAX);

    /// Creates a new [`DebrisPriority`] from a raw `u16`.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw `u16` priority value.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0
    }
}

impl Default for DebrisPriority {
    fn default() -> Self {
        Self::NORMAL
    }
}

impl fmt::Display for DebrisPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DebrisPriority({})", self.0)
    }
}

/// Lifecycle state of a fracture debris piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DebrisState {
    /// Actively simulating rigid-body debris.
    Active,
    /// Settled below the speed threshold for at least `sleep_consecutive_ticks`.
    Sleeping,
    /// Removed from the live budget pool by quota eviction, TTL expiry, or manual release.
    Evicted,
}

impl DebrisState {
    /// Returns `true` if this state is [`DebrisState::Active`].
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Returns `true` if this state is [`DebrisState::Sleeping`].
    #[must_use]
    pub const fn is_sleeping(self) -> bool {
        matches!(self, Self::Sleeping)
    }

    /// Returns `true` if this state is [`DebrisState::Evicted`].
    #[must_use]
    pub const fn is_evicted(self) -> bool {
        matches!(self, Self::Evicted)
    }

    #[must_use]
    const fn discriminant_byte(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Sleeping => 1,
            Self::Evicted => 2,
        }
    }
}

/// Full deterministic state of a single fracture debris entry.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DebrisEntry {
    /// Unique identifier assigned at spawn time.
    pub id: DebrisId,
    /// Category used for per-category quota accounting.
    pub category: DebrisCategoryId,
    /// Retention priority (lower values are evicted first).
    pub priority: DebrisPriority,
    /// Simulation tick when the debris was spawned.
    pub spawn_tick: u64,
    /// Initial time-to-live duration in integer ticks.
    pub ttl_ticks: u64,
    /// Remaining time-to-live in integer ticks at the pool's current tick.
    pub remaining_ttl_ticks: u64,
    /// Current squared linear speed scalar (`>= 0.0`, finite).
    pub linear_speed_sq: f32,
    /// Number of consecutive ticks spent at or below the sleep speed threshold.
    pub low_speed_ticks: u32,
    /// Current lifecycle state.
    pub state: DebrisState,
}

impl DebrisEntry {
    /// Deterministic eviction ordering key:
    /// `(state == Sleeping DESC, priority ASC, remaining_ttl ASC, debris_id ASC)`.
    #[must_use]
    pub(crate) const fn eviction_key(&self) -> (u8, DebrisPriority, u64, DebrisId) {
        let sleep_rank = if matches!(self.state, DebrisState::Sleeping) {
            0
        } else {
            1
        };
        (sleep_rank, self.priority, self.remaining_ttl_ticks, self.id)
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.id.get());
        hasher.write_u32(self.category.get());
        hasher.write_u32(u32::from(self.priority.get()));
        hasher.write_u64(self.spawn_tick);
        hasher.write_u64(self.ttl_ticks);
        hasher.write_u64(self.remaining_ttl_ticks);
        hasher.write_f32(self.linear_speed_sq);
        hasher.write_u32(self.low_speed_ticks);
        hasher.write_u32(u32::from(self.state.discriminant_byte()));
    }
}

/// Configuration for [`FractureDebrisBudget`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebrisBudgetConfig {
    /// Global hard cap on live debris entries across all categories.
    pub max_total_debris: usize,
    /// Default per-category hard cap when a category has no explicit override.
    pub default_category_max_debris: usize,
    /// Optional per-category hard cap overrides.
    pub category_max_debris: BTreeMap<DebrisCategoryId, usize>,
    /// Squared linear speed threshold (m^2/s^2) at or below which debris counts as low-speed.
    pub sleep_speed_sq_threshold: f32,
    /// Consecutive low-speed integer ticks required before transitioning to [`DebrisState::Sleeping`].
    pub sleep_consecutive_ticks: u32,
}

impl Default for DebrisBudgetConfig {
    fn default() -> Self {
        Self {
            max_total_debris: DEFAULT_MAX_TOTAL_DEBRIS,
            default_category_max_debris: DEFAULT_CATEGORY_MAX_DEBRIS,
            category_max_debris: BTreeMap::new(),
            sleep_speed_sq_threshold: DEFAULT_SLEEP_SPEED_SQ_THRESHOLD,
            sleep_consecutive_ticks: DEFAULT_SLEEP_CONSECUTIVE_TICKS,
        }
    }
}

impl DebrisBudgetConfig {
    /// Validates configuration parameters without mutating them.
    pub fn validate(&self) -> Result<(), DebrisBudgetError> {
        if !self.sleep_speed_sq_threshold.is_finite() || self.sleep_speed_sq_threshold < 0.0 {
            return Err(DebrisBudgetError::InvalidSleepSpeedSqThreshold(
                self.sleep_speed_sq_threshold,
            ));
        }
        if self.sleep_consecutive_ticks == 0 {
            return Err(DebrisBudgetError::ZeroSleepConsecutiveTicks);
        }
        Ok(())
    }

    /// Returns a sanitized copy of this configuration with invalid floating-point
    /// or zero sleep-tick thresholds safely clamped.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let sleep_speed_sq_threshold =
            if self.sleep_speed_sq_threshold.is_finite() && self.sleep_speed_sq_threshold >= 0.0 {
                self.sleep_speed_sq_threshold
            } else {
                0.0
            };
        let sleep_consecutive_ticks = self.sleep_consecutive_ticks.max(1);
        Self {
            max_total_debris: self.max_total_debris,
            default_category_max_debris: self.default_category_max_debris,
            category_max_debris: self.category_max_debris.clone(),
            sleep_speed_sq_threshold,
            sleep_consecutive_ticks,
        }
    }

    /// Returns the effective per-category capacity for `category`.
    #[must_use]
    pub fn category_limit(&self, category: DebrisCategoryId) -> usize {
        self.category_max_debris
            .get(&category)
            .copied()
            .unwrap_or(self.default_category_max_debris)
    }

    /// Sets an explicit per-category capacity override.
    pub fn set_category_limit(&mut self, category: DebrisCategoryId, limit: usize) {
        self.category_max_debris.insert(category, limit);
    }

    fn write_to_hasher(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.max_total_debris as u64);
        hasher.write_u64(self.default_category_max_debris as u64);
        hasher.write_u64(self.category_max_debris.len() as u64);
        for (&category, &limit) in &self.category_max_debris {
            hasher.write_u32(category.get());
            hasher.write_u64(limit as u64);
        }
        hasher.write_f32(self.sleep_speed_sq_threshold);
        hasher.write_u32(self.sleep_consecutive_ticks);
    }
}

/// Outcome returned by [`FractureDebrisBudget::spawn`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DebrisSpawnOutcome {
    /// Newly allocated [`DebrisId`].
    pub id: DebrisId,
    /// Entries deterministically evicted to satisfy category/global quotas, in eviction order.
    pub evicted: Vec<DebrisEntry>,
}

/// Deterministic per-tick transition report returned by [`FractureDebrisBudget::step_tick`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebrisStepReport {
    /// Simulation tick processed by this step.
    pub tick: u64,
    /// Integer ticks elapsed since the previous tick.
    pub delta_ticks: u64,
    /// Debris IDs that transitioned from `Active` to `Sleeping` during this step (sorted ascending).
    pub newly_sleeping_ids: Vec<DebrisId>,
    /// Debris IDs that transitioned from `Sleeping` back to `Active` during this step (sorted ascending).
    pub woken_ids: Vec<DebrisId>,
    /// Debris IDs whose TTL reached zero and were reclaimed during this step (sorted ascending).
    pub reclaimed_ids: Vec<DebrisId>,
    /// Remaining count of `Active` debris entries after this step.
    pub active_count: usize,
    /// Remaining count of `Sleeping` debris entries after this step.
    pub sleeping_count: usize,
    /// Total remaining live debris entries (`active_count + sleeping_count`).
    pub total_live_count: usize,
}

/// Explicit error variants returned by [`FractureDebrisBudget`] operations.
#[derive(Debug, Clone, PartialEq)]
pub enum DebrisBudgetError {
    /// Global capacity is zero so no debris can be admitted.
    ZeroGlobalCapacity,
    /// Target category capacity is zero so no debris in that category can be admitted.
    ZeroCategoryCapacity {
        /// Category whose configured limit is zero.
        category: DebrisCategoryId,
    },
    /// Spawn requested a zero TTL duration.
    ZeroTtl,
    /// Linear speed squared input was non-finite (`NaN`/`Inf`) or negative.
    InvalidLinearSpeedSq(f32),
    /// Configured sleep speed squared threshold was non-finite or negative.
    InvalidSleepSpeedSqThreshold(f32),
    /// Configured consecutive sleep tick count was zero.
    ZeroSleepConsecutiveTicks,
    /// Requested simulation tick regressed behind the scheduler's current tick.
    TickRollback {
        /// Current monotonic tick tracked by the budget pool.
        current_tick: u64,
        /// Smaller tick supplied by the caller.
        requested_tick: u64,
    },
    /// Operation referenced a [`DebrisId`] not present in the live pool.
    UnknownDebrisId(DebrisId),
    /// Monotonic `u64` identifier space reached saturation.
    IdSpaceExhausted,
}

impl fmt::Display for DebrisBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroGlobalCapacity => {
                write!(f, "global debris capacity is zero; cannot spawn debris")
            }
            Self::ZeroCategoryCapacity { category } => {
                write!(
                    f,
                    "debris category {} has zero capacity; cannot spawn debris",
                    category.get()
                )
            }
            Self::ZeroTtl => write!(f, "debris ttl_ticks must be greater than zero"),
            Self::InvalidLinearSpeedSq(value) => {
                write!(
                    f,
                    "linear_speed_sq must be finite and non-negative, got {value}"
                )
            }
            Self::InvalidSleepSpeedSqThreshold(value) => {
                write!(
                    f,
                    "sleep_speed_sq_threshold must be finite and non-negative, got {value}"
                )
            }
            Self::ZeroSleepConsecutiveTicks => {
                write!(f, "sleep_consecutive_ticks must be greater than zero")
            }
            Self::TickRollback {
                current_tick,
                requested_tick,
            } => {
                write!(
                    f,
                    "tick rollback rejected: current_tick={current_tick}, requested_tick={requested_tick}"
                )
            }
            Self::UnknownDebrisId(id) => write!(f, "unknown debris id {}", id.get()),
            Self::IdSpaceExhausted => write!(f, "debris id counter exhausted"),
        }
    }
}

impl std::error::Error for DebrisBudgetError {}

#[derive(Debug, Clone)]
struct FractureDebrisBudgetPieSnapshot {
    config: DebrisBudgetConfig,
    current_tick: u64,
    next_debris_id: u64,
    entries: BTreeMap<DebrisId, DebrisEntry>,
    category_members: BTreeMap<DebrisCategoryId, BTreeSet<DebrisId>>,
}

/// Deterministic fracture debris budget pool and sleep/reclaim scheduler.
///
/// Internally backed exclusively by [`BTreeMap`] and [`BTreeSet`] so iteration,
/// eviction, hashing, and PIE snapshot/restore semantics are 100% deterministic.
#[derive(Debug, Clone)]
pub struct FractureDebrisBudget {
    config: DebrisBudgetConfig,
    initial_config: DebrisBudgetConfig,
    current_tick: u64,
    next_debris_id: u64,
    entries: BTreeMap<DebrisId, DebrisEntry>,
    category_members: BTreeMap<DebrisCategoryId, BTreeSet<DebrisId>>,
    pie_snapshot: Option<FractureDebrisBudgetPieSnapshot>,
}

impl Default for FractureDebrisBudget {
    fn default() -> Self {
        Self::new(DebrisBudgetConfig::default())
    }
}

impl FractureDebrisBudget {
    /// Creates a new [`FractureDebrisBudget`], safely sanitizing any invalid
    /// threshold fields in `config` without panicking.
    #[must_use]
    pub fn new(config: DebrisBudgetConfig) -> Self {
        let sanitized = config.sanitized();
        Self {
            config: sanitized.clone(),
            initial_config: sanitized,
            current_tick: 0,
            next_debris_id: 1,
            entries: BTreeMap::new(),
            category_members: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Creates a new [`FractureDebrisBudget`] after strictly validating `config`.
    pub fn try_new(config: DebrisBudgetConfig) -> Result<Self, DebrisBudgetError> {
        config.validate()?;
        Ok(Self {
            config: config.clone(),
            initial_config: config,
            current_tick: 0,
            next_debris_id: 1,
            entries: BTreeMap::new(),
            category_members: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Returns the active budget configuration.
    #[must_use]
    pub const fn config(&self) -> &DebrisBudgetConfig {
        &self.config
    }

    /// Returns the current monotonic simulation tick.
    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    /// Returns the next [`DebrisId`] raw counter value to be assigned.
    #[must_use]
    pub const fn next_debris_id(&self) -> u64 {
        self.next_debris_id
    }

    /// Returns the number of live debris entries in the pool.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no live debris entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up a live debris entry by [`DebrisId`].
    #[must_use]
    pub fn get(&self, id: DebrisId) -> Option<&DebrisEntry> {
        self.entries.get(&id)
    }

    /// Returns an immutable reference to all live entries ordered by [`DebrisId`].
    #[must_use]
    pub const fn entries(&self) -> &BTreeMap<DebrisId, DebrisEntry> {
        &self.entries
    }

    /// Returns the number of live debris entries currently in `category`.
    #[must_use]
    pub fn category_count(&self, category: DebrisCategoryId) -> usize {
        self.category_members
            .get(&category)
            .map_or(0, BTreeSet::len)
    }

    /// Returns all live [`DebrisId`] values in `category` in ascending order.
    #[must_use]
    pub fn category_ids(&self, category: DebrisCategoryId) -> Vec<DebrisId> {
        self.category_members
            .get(&category)
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Returns the number of live entries currently in [`DebrisState::Active`].
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.state.is_active())
            .count()
    }

    /// Returns the number of live entries currently in [`DebrisState::Sleeping`].
    #[must_use]
    pub fn sleeping_count(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.state.is_sleeping())
            .count()
    }

    /// Updates the budget configuration and deterministically evicts any entries
    /// that exceed the newly configured per-category or global limits.
    pub fn update_config(
        &mut self,
        config: DebrisBudgetConfig,
    ) -> Result<Vec<DebrisEntry>, DebrisBudgetError> {
        config.validate()?;
        self.config = config;

        let mut evicted = Vec::new();
        let categories: Vec<DebrisCategoryId> = self.category_members.keys().copied().collect();
        for category in categories {
            let limit = self.config.category_limit(category);
            while self.category_count(category) > limit {
                if let Some(victim) = self.evict_one_in_category(category) {
                    evicted.push(victim);
                } else {
                    break;
                }
            }
        }

        while self.entries.len() > self.config.max_total_debris {
            if let Some(victim) = self.evict_one_global() {
                evicted.push(victim);
            } else {
                break;
            }
        }

        Ok(evicted)
    }

    /// Spawns a new debris entry, deterministically evicting existing entries if
    /// per-category or global quotas would otherwise be exceeded.
    pub fn spawn(
        &mut self,
        category: DebrisCategoryId,
        priority: DebrisPriority,
        spawn_tick: u64,
        ttl_ticks: u64,
        linear_speed_sq: f32,
    ) -> Result<DebrisSpawnOutcome, DebrisBudgetError> {
        if ttl_ticks == 0 {
            return Err(DebrisBudgetError::ZeroTtl);
        }
        if !linear_speed_sq.is_finite() || linear_speed_sq < 0.0 {
            return Err(DebrisBudgetError::InvalidLinearSpeedSq(linear_speed_sq));
        }
        if spawn_tick < self.current_tick {
            return Err(DebrisBudgetError::TickRollback {
                current_tick: self.current_tick,
                requested_tick: spawn_tick,
            });
        }
        if self.config.max_total_debris == 0 {
            return Err(DebrisBudgetError::ZeroGlobalCapacity);
        }
        let category_limit = self.config.category_limit(category);
        if category_limit == 0 {
            return Err(DebrisBudgetError::ZeroCategoryCapacity { category });
        }
        let next_id = self
            .next_debris_id
            .checked_add(1)
            .ok_or(DebrisBudgetError::IdSpaceExhausted)?;

        if spawn_tick > self.current_tick {
            self.current_tick = spawn_tick;
            self.refresh_remaining_ttl_for_current_tick();
        }

        let mut evicted = Vec::new();
        while self.category_count(category) >= category_limit {
            if let Some(victim) = self.evict_one_in_category(category) {
                evicted.push(victim);
            } else {
                break;
            }
        }
        while self.entries.len() >= self.config.max_total_debris {
            if let Some(victim) = self.evict_one_global() {
                evicted.push(victim);
            } else {
                break;
            }
        }

        let id = DebrisId::new(self.next_debris_id);
        self.next_debris_id = next_id;

        let normalized_speed_sq = if linear_speed_sq == 0.0 {
            0.0
        } else {
            linear_speed_sq
        };

        let entry = DebrisEntry {
            id,
            category,
            priority,
            spawn_tick,
            ttl_ticks,
            remaining_ttl_ticks: ttl_ticks,
            linear_speed_sq: normalized_speed_sq,
            low_speed_ticks: 0,
            state: DebrisState::Active,
        };

        self.entries.insert(id, entry);
        self.category_members
            .entry(category)
            .or_default()
            .insert(id);

        Ok(DebrisSpawnOutcome { id, evicted })
    }

    /// Updates the squared linear speed of an existing debris entry.
    ///
    /// If the new speed exceeds `sleep_speed_sq_threshold`, the entry's low-speed
    /// counter resets to `0` and any `Sleeping` entry wakes up to `Active`.
    pub fn update_linear_speed_sq(
        &mut self,
        id: DebrisId,
        linear_speed_sq: f32,
    ) -> Result<DebrisState, DebrisBudgetError> {
        if !linear_speed_sq.is_finite() || linear_speed_sq < 0.0 {
            return Err(DebrisBudgetError::InvalidLinearSpeedSq(linear_speed_sq));
        }
        let threshold = self.config.sleep_speed_sq_threshold;
        let entry = self
            .entries
            .get_mut(&id)
            .ok_or(DebrisBudgetError::UnknownDebrisId(id))?;

        let normalized_speed_sq = if linear_speed_sq == 0.0 {
            0.0
        } else {
            linear_speed_sq
        };
        entry.linear_speed_sq = normalized_speed_sq;

        if normalized_speed_sq > threshold {
            entry.low_speed_ticks = 0;
            if entry.state == DebrisState::Sleeping {
                entry.state = DebrisState::Active;
            }
        }

        Ok(entry.state)
    }

    /// Manually releases a live debris entry from the pool.
    ///
    /// Returns [`DebrisBudgetError::UnknownDebrisId`] if the entry does not exist
    /// or was already released/evicted.
    pub fn release(&mut self, id: DebrisId) -> Result<DebrisEntry, DebrisBudgetError> {
        let mut entry = self
            .entries
            .remove(&id)
            .ok_or(DebrisBudgetError::UnknownDebrisId(id))?;
        self.remove_from_category_index(entry.category, id);
        entry.state = DebrisState::Evicted;
        Ok(entry)
    }

    /// Advances the budget scheduler to `current_tick`, updating remaining TTLs,
    /// low-speed sleep counters, and reclaiming expired entries in deterministic order.
    pub fn step_tick(&mut self, current_tick: u64) -> Result<DebrisStepReport, DebrisBudgetError> {
        if current_tick < self.current_tick {
            return Err(DebrisBudgetError::TickRollback {
                current_tick: self.current_tick,
                requested_tick: current_tick,
            });
        }

        let delta_ticks = current_tick - self.current_tick;
        self.current_tick = current_tick;

        let sleep_threshold = self.config.sleep_speed_sq_threshold;
        let sleep_required = self.config.sleep_consecutive_ticks.max(1);
        let delta_u32 = u32::try_from(delta_ticks).unwrap_or(u32::MAX);

        let mut newly_sleeping_ids = Vec::new();
        let mut woken_ids = Vec::new();
        let mut reclaimed_ids = Vec::new();

        for (&id, entry) in &mut self.entries {
            let expire_tick = entry.spawn_tick.saturating_add(entry.ttl_ticks);
            entry.remaining_ttl_ticks = expire_tick.saturating_sub(current_tick);

            if entry.remaining_ttl_ticks == 0 {
                entry.state = DebrisState::Evicted;
                reclaimed_ids.push(id);
                continue;
            }

            if delta_ticks > 0 {
                if entry.linear_speed_sq <= sleep_threshold {
                    entry.low_speed_ticks = entry.low_speed_ticks.saturating_add(delta_u32);
                    if entry.state == DebrisState::Active && entry.low_speed_ticks >= sleep_required
                    {
                        entry.state = DebrisState::Sleeping;
                        newly_sleeping_ids.push(id);
                    }
                } else {
                    entry.low_speed_ticks = 0;
                    if entry.state == DebrisState::Sleeping {
                        entry.state = DebrisState::Active;
                        woken_ids.push(id);
                    }
                }
            }
        }

        for &id in &reclaimed_ids {
            if let Some(removed) = self.entries.remove(&id) {
                self.remove_from_category_index(removed.category, id);
            }
        }

        let mut active_count = 0usize;
        let mut sleeping_count = 0usize;
        for entry in self.entries.values() {
            match entry.state {
                DebrisState::Active => active_count += 1,
                DebrisState::Sleeping => sleeping_count += 1,
                DebrisState::Evicted => {}
            }
        }

        Ok(DebrisStepReport {
            tick: current_tick,
            delta_ticks,
            newly_sleeping_ids,
            woken_ids,
            reclaimed_ids,
            active_count,
            sleeping_count,
            total_live_count: active_count + sleeping_count,
        })
    }

    /// Computes a domain-isolated BLAKE3 hash covering the configuration,
    /// current tick, monotonic ID counter, and all live debris entries.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(FRACTURE_DEBRIS_BUDGET_HASH_DOMAIN);
        self.config.write_to_hasher(&mut hasher);
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_debris_id);

        hasher.write_u64(self.entries.len() as u64);
        for entry in self.entries.values() {
            entry.write_to_hasher(&mut hasher);
        }

        hasher.finalize()
    }

    /// Returns the lowercase hexadecimal representation of [`Self::state_hash`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn refresh_remaining_ttl_for_current_tick(&mut self) {
        let now = self.current_tick;
        for entry in self.entries.values_mut() {
            let expire_tick = entry.spawn_tick.saturating_add(entry.ttl_ticks);
            entry.remaining_ttl_ticks = expire_tick.saturating_sub(now);
        }
    }

    fn evict_one_in_category(&mut self, category: DebrisCategoryId) -> Option<DebrisEntry> {
        let victim_id = self
            .category_members
            .get(&category)?
            .iter()
            .filter_map(|id| self.entries.get(id))
            .min_by_key(|entry| entry.eviction_key())
            .map(|entry| entry.id)?;
        self.remove_entry_as_evicted(victim_id)
    }

    fn evict_one_global(&mut self) -> Option<DebrisEntry> {
        let victim_id = self
            .entries
            .values()
            .min_by_key(|entry| entry.eviction_key())
            .map(|entry| entry.id)?;
        self.remove_entry_as_evicted(victim_id)
    }

    fn remove_entry_as_evicted(&mut self, id: DebrisId) -> Option<DebrisEntry> {
        let mut entry = self.entries.remove(&id)?;
        self.remove_from_category_index(entry.category, id);
        entry.state = DebrisState::Evicted;
        Some(entry)
    }

    fn remove_from_category_index(&mut self, category: DebrisCategoryId, id: DebrisId) {
        let should_remove_category = if let Some(members) = self.category_members.get_mut(&category)
        {
            members.remove(&id);
            members.is_empty()
        } else {
            false
        };
        if should_remove_category {
            self.category_members.remove(&category);
        }
    }
}

impl PieParticipant for FractureDebrisBudget {
    fn participant_name(&self) -> &'static str {
        "physics.fracture_debris_budget"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(FractureDebrisBudgetPieSnapshot {
            config: self.config.clone(),
            current_tick: self.current_tick,
            next_debris_id: self.next_debris_id,
            entries: self.entries.clone(),
            category_members: self.category_members.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.config = self.initial_config.clone();
        self.current_tick = 0;
        self.next_debris_id = 1;
        self.entries.clear();
        self.category_members.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.clone() {
            self.config = snapshot.config;
            self.current_tick = snapshot.current_tick;
            self.next_debris_id = snapshot.next_debris_id;
            self.entries = snapshot.entries;
            self.category_members = snapshot.category_members;
        } else {
            self.reset_pie_state();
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
    fn eviction_key_orders_sleeping_priority_ttl_and_id() {
        let sleeping_high = DebrisEntry {
            id: DebrisId::new(10),
            category: DebrisCategoryId::DEFAULT,
            priority: DebrisPriority::HIGH,
            spawn_tick: 0,
            ttl_ticks: 100,
            remaining_ttl_ticks: 100,
            linear_speed_sq: 0.0,
            low_speed_ticks: 30,
            state: DebrisState::Sleeping,
        };
        let active_low = DebrisEntry {
            id: DebrisId::new(1),
            category: DebrisCategoryId::DEFAULT,
            priority: DebrisPriority::LOW,
            spawn_tick: 0,
            ttl_ticks: 5,
            remaining_ttl_ticks: 5,
            linear_speed_sq: 4.0,
            low_speed_ticks: 0,
            state: DebrisState::Active,
        };
        assert!(sleeping_high.eviction_key() < active_low.eviction_key());
    }

    #[test]
    fn negative_zero_speed_hashes_identically_to_positive_zero() {
        let mut a = FractureDebrisBudget::default();
        let mut b = FractureDebrisBudget::default();
        assert!(
            a.spawn(
                DebrisCategoryId::DEFAULT,
                DebrisPriority::NORMAL,
                0,
                10,
                0.0
            )
            .is_ok()
        );
        assert!(
            b.spawn(
                DebrisCategoryId::DEFAULT,
                DebrisPriority::NORMAL,
                0,
                10,
                -0.0
            )
            .is_ok()
        );
        assert_eq!(a.state_hash(), b.state_hash());
    }
}
