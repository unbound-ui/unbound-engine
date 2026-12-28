//! Deterministic network interest-grid relevance culler and per-client byte-budget allocator.
//!
//! Pure integer implementation (`i64` grid coordinates, `u128` Manhattan/Chebyshev/squared
//! Euclidean distances, `u64` byte budgets, `u32` priorities) using only deterministic ordered
//! collections (`BTreeMap`/`BTreeSet`). Provides per-tick relevance scoring with starvation
//! aging, per-observer byte-budget culling, diagnostic queries, BLAKE3 state hashing, and full
//! 5-method [`PieParticipant`] snapshot/rollback support.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::interest_management::{NetEntityId, QuantizedPosition};

/// Domain separation tag for deterministic BLAKE3 state hashing.
pub const NET_INTEREST_GRID_RELEVANCE_CULLER_HASH_DOMAIN: &[u8] =
    b"unbound-engine-net::net_interest_grid_relevance_culler::v1";

/// Default uniform cell size when mapping world [`QuantizedPosition`] to [`InterestGridCoord`].
pub const DEFAULT_CULLER_CELL_SIZE: i64 = 1_000;
/// Default maximum number of registered observers.
pub const DEFAULT_CULLER_MAX_OBSERVERS: usize = 64;
/// Hard ceiling on registered observers.
pub const MAX_ALLOWED_CULLER_OBSERVERS: usize = 512;
/// Default maximum number of registered replicable entities.
pub const DEFAULT_CULLER_MAX_ENTITIES: usize = 4_096;
/// Hard ceiling on registered replicable entities.
pub const MAX_ALLOWED_CULLER_ENTITIES: usize = 65_536;
/// Default maximum number of entities replicated per observer per tick.
pub const DEFAULT_CULLER_MAX_ENTITIES_PER_TICK: usize = 64;
/// Default multiplier applied to `base_priority`.
pub const DEFAULT_CULLER_PRIORITY_WEIGHT: u32 = 100;
/// Default bonus added when an entity is marked dirty.
pub const DEFAULT_CULLER_DIRTY_BONUS: u32 = 250;
/// Default bonus added when an entity is marked `always_relevant`.
pub const DEFAULT_CULLER_ALWAYS_RELEVANT_BONUS: u32 = 10_000;
/// Default score penalty per unit of active distance.
pub const DEFAULT_CULLER_DISTANCE_PENALTY_PER_UNIT: u32 = 10;
/// Default starvation aging bonus added per culled tick.
pub const DEFAULT_CULLER_STARVATION_BONUS_PER_TICK: u32 = 150;
/// Default cap on accumulated starvation ticks per (observer, entity).
pub const DEFAULT_CULLER_MAX_STARVATION_TICKS: u32 = 128;
/// Default starvation tick threshold that promotes an entity ahead of normal priority.
pub const DEFAULT_CULLER_STARVATION_PROMOTE_TICKS: u32 = 8;

/// Stable deterministic observer (client) identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct InterestObserverId(pub u64);

impl InterestObserverId {
    /// Creates a new [`InterestObserverId`].
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the raw `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for InterestObserverId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Observer({})", self.0)
    }
}

/// Pure-integer 3D interest grid coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct InterestGridCoord {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl InterestGridCoord {
    /// Constructs a new 3D integer grid coordinate.
    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    /// Maps a quantized world position to a grid coordinate using Euclidean division.
    ///
    /// Returns `None` if `cell_size <= 0`.
    #[must_use]
    pub const fn from_world_position(pos: QuantizedPosition, cell_size: i64) -> Option<Self> {
        if cell_size <= 0 {
            return None;
        }
        Some(Self {
            x: pos.x.div_euclid(cell_size),
            y: pos.y.div_euclid(cell_size),
            z: pos.z.div_euclid(cell_size),
        })
    }

    /// Computes overflow-safe Manhattan (`L1`) distance in `u128`.
    #[must_use]
    pub const fn manhattan_distance(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        dx.saturating_add(dy).saturating_add(dz)
    }

    /// Computes overflow-safe Chebyshev (`L_infinity`) distance in `u128`.
    #[must_use]
    pub const fn chebyshev_distance(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        let max_xy = if dx > dy { dx } else { dy };
        if max_xy > dz { max_xy } else { dz }
    }

    /// Computes overflow-safe squared Euclidean (`L2^2`) distance in `u128`.
    #[must_use]
    pub const fn squared_euclidean_distance(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        dx.saturating_mul(dx)
            .saturating_add(dy.saturating_mul(dy))
            .saturating_add(dz.saturating_mul(dz))
    }

    /// Computes all three integer distance metrics simultaneously.
    #[must_use]
    pub const fn distance_metrics(self, other: Self) -> GridDistanceMetrics {
        GridDistanceMetrics {
            manhattan: self.manhattan_distance(other),
            chebyshev: self.chebyshev_distance(other),
            squared_euclidean: self.squared_euclidean_distance(other),
        }
    }
}

/// Pure-integer distance triple between an observer and an entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GridDistanceMetrics {
    pub manhattan: u128,
    pub chebyshev: u128,
    pub squared_euclidean: u128,
}

/// Distance metric used for interest-radius filtering and relevance decay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum RelevanceDistanceMetric {
    /// `L1` grid distance (`|dx| + |dy| + |dz|`).
    Manhattan,
    /// `L_infinity` grid distance (`max(|dx|, |dy|, |dz|)`).
    #[default]
    Chebyshev,
    /// Squared `L2` grid distance (`dx^2 + dy^2 + dz^2`), compared against `radius^2`.
    SquaredEuclidean,
}

impl RelevanceDistanceMetric {
    /// Returns a stable integer tag for deterministic hashing.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Manhattan => 0,
            Self::Chebyshev => 1,
            Self::SquaredEuclidean => 2,
        }
    }

    /// Extracts the active distance value from a [`GridDistanceMetrics`] bundle.
    #[must_use]
    pub const fn active_distance(self, metrics: GridDistanceMetrics) -> u128 {
        match self {
            Self::Manhattan => metrics.manhattan,
            Self::Chebyshev => metrics.chebyshev,
            Self::SquaredEuclidean => metrics.squared_euclidean,
        }
    }

    /// Checks whether `metrics` falls within `radius` under this distance metric.
    #[must_use]
    pub const fn within_radius(self, metrics: GridDistanceMetrics, radius: u64) -> bool {
        let r = radius as u128;
        match self {
            Self::Manhattan => metrics.manhattan <= r,
            Self::Chebyshev => metrics.chebyshev <= r,
            Self::SquaredEuclidean => metrics.squared_euclidean <= r.saturating_mul(r),
        }
    }

    /// Returns the linear-scale integer distance used for score penalty calculation.
    #[must_use]
    pub const fn penalty_units(self, metrics: GridDistanceMetrics) -> u128 {
        match self {
            Self::Manhattan => metrics.manhattan,
            Self::Chebyshev => metrics.chebyshev,
            Self::SquaredEuclidean => isqrt_u128(metrics.squared_euclidean),
        }
    }
}

/// Pure-integer floor square root for `u128` using binary restoring algorithm.
#[must_use]
const fn isqrt_u128(value: u128) -> u128 {
    if value < 2 {
        return value;
    }
    let mut bit: u128 = 1u128 << 126;
    while bit > value {
        bit >>= 2;
    }
    let mut rem = value;
    let mut res = 0u128;
    while bit != 0 {
        let candidate = res + bit;
        if rem >= candidate {
            rem -= candidate;
            res = (res >> 1) + bit;
        } else {
            res >>= 1;
        }
        bit >>= 2;
    }
    res
}

/// Configuration for [`NetInterestGridRelevanceCuller`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelevanceCullerConfig {
    /// Distance metric used for radius filtering and tie-breaking.
    pub distance_metric: RelevanceDistanceMetric,
    /// Maximum number of tracked observers.
    pub max_observers: usize,
    /// Maximum number of tracked replicable entities.
    pub max_entities: usize,
    /// Default entity cap per observer per tick (can be tightened per observer).
    pub default_max_entities_per_tick: usize,
    /// Weight multiplied by `entity.base_priority`.
    pub priority_weight: u32,
    /// Bonus score added for dirty entities.
    pub dirty_bonus: u32,
    /// Bonus score added for `always_relevant` entities.
    pub always_relevant_bonus: u32,
    /// Penalty subtracted per unit of distance.
    pub distance_penalty_per_unit: u32,
    /// Aging bonus added per tick an in-range entity was culled by budget or entity cap.
    pub starvation_bonus_per_tick: u32,
    /// Upper clamp on accumulated starvation ticks.
    pub max_starvation_ticks: u32,
    /// Starvation ticks required to promote an entity to the high-priority starvation tier
    /// (`0` disables hard tier promotion while retaining linear starvation bonus).
    pub starvation_promote_ticks: u32,
}

impl Default for RelevanceCullerConfig {
    fn default() -> Self {
        Self {
            distance_metric: RelevanceDistanceMetric::Chebyshev,
            max_observers: DEFAULT_CULLER_MAX_OBSERVERS,
            max_entities: DEFAULT_CULLER_MAX_ENTITIES,
            default_max_entities_per_tick: DEFAULT_CULLER_MAX_ENTITIES_PER_TICK,
            priority_weight: DEFAULT_CULLER_PRIORITY_WEIGHT,
            dirty_bonus: DEFAULT_CULLER_DIRTY_BONUS,
            always_relevant_bonus: DEFAULT_CULLER_ALWAYS_RELEVANT_BONUS,
            distance_penalty_per_unit: DEFAULT_CULLER_DISTANCE_PENALTY_PER_UNIT,
            starvation_bonus_per_tick: DEFAULT_CULLER_STARVATION_BONUS_PER_TICK,
            max_starvation_ticks: DEFAULT_CULLER_MAX_STARVATION_TICKS,
            starvation_promote_ticks: DEFAULT_CULLER_STARVATION_PROMOTE_TICKS,
        }
    }
}

impl RelevanceCullerConfig {
    /// Validates configuration invariants.
    pub fn validate(&self) -> Result<(), RelevanceCullerError> {
        if self.max_observers == 0 || self.max_observers > MAX_ALLOWED_CULLER_OBSERVERS {
            return Err(RelevanceCullerError::InvalidConfig(
                "max_observers must be in 1..=MAX_ALLOWED_CULLER_OBSERVERS",
            ));
        }
        if self.max_entities == 0 || self.max_entities > MAX_ALLOWED_CULLER_ENTITIES {
            return Err(RelevanceCullerError::InvalidConfig(
                "max_entities must be in 1..=MAX_ALLOWED_CULLER_ENTITIES",
            ));
        }
        if self.default_max_entities_per_tick == 0 {
            return Err(RelevanceCullerError::InvalidConfig(
                "default_max_entities_per_tick must be >= 1",
            ));
        }
        if self.priority_weight == 0 {
            return Err(RelevanceCullerError::InvalidConfig(
                "priority_weight must be >= 1",
            ));
        }
        if self.max_starvation_ticks == 0 {
            return Err(RelevanceCullerError::InvalidConfig(
                "max_starvation_ticks must be >= 1",
            ));
        }
        if self.starvation_promote_ticks > self.max_starvation_ticks {
            return Err(RelevanceCullerError::InvalidConfig(
                "starvation_promote_ticks must be <= max_starvation_ticks",
            ));
        }
        Ok(())
    }
}

/// Registration and update descriptor for a client observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterestObserverSpec {
    pub observer_id: InterestObserverId,
    pub grid_coord: InterestGridCoord,
    pub interest_radius: u64,
    pub byte_budget: u64,
    pub max_entities_per_tick: Option<usize>,
}

impl InterestObserverSpec {
    /// Creates an observer descriptor with default entity cap from culler config.
    #[must_use]
    pub const fn new(
        observer_id: InterestObserverId,
        grid_coord: InterestGridCoord,
        interest_radius: u64,
        byte_budget: u64,
    ) -> Self {
        Self {
            observer_id,
            grid_coord,
            interest_radius,
            byte_budget,
            max_entities_per_tick: None,
        }
    }

    /// Sets an explicit per-tick entity cap for this observer.
    #[must_use]
    pub const fn with_max_entities_per_tick(mut self, cap: usize) -> Self {
        self.max_entities_per_tick = Some(cap);
        self
    }
}

/// Registration and update descriptor for a replicable entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicableEntitySpec {
    pub entity_id: NetEntityId,
    pub grid_coord: InterestGridCoord,
    pub payload_bytes: u64,
    pub base_priority: u32,
    pub always_relevant: bool,
    pub dirty: bool,
    pub owner_observer: Option<InterestObserverId>,
}

impl ReplicableEntitySpec {
    /// Creates a replicable entity descriptor (defaulting to dirty, not always-relevant, unowned).
    #[must_use]
    pub const fn new(
        entity_id: NetEntityId,
        grid_coord: InterestGridCoord,
        payload_bytes: u64,
        base_priority: u32,
    ) -> Self {
        Self {
            entity_id,
            grid_coord,
            payload_bytes,
            base_priority,
            always_relevant: false,
            dirty: true,
            owner_observer: None,
        }
    }

    /// Marks whether the entity bypasses spatial radius culling.
    #[must_use]
    pub const fn with_always_relevant(mut self, always_relevant: bool) -> Self {
        self.always_relevant = always_relevant;
        self
    }

    /// Sets the initial dirty flag.
    #[must_use]
    pub const fn with_dirty(mut self, dirty: bool) -> Self {
        self.dirty = dirty;
        self
    }

    /// Sets the optional owning observer identifier.
    #[must_use]
    pub const fn with_owner_observer(mut self, owner: Option<InterestObserverId>) -> Self {
        self.owner_observer = owner;
        self
    }
}

/// Reason an entity was excluded from an observer's tick replication set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CullReason {
    /// Entity lies outside the observer's interest radius under the configured distance metric.
    OutOfInterestRadius,
    /// Entity did not fit in the observer's remaining byte budget for this tick.
    ByteBudgetExhausted,
    /// Observer reached its per-tick entity replication cap.
    EntityCapReached,
    /// Entity payload exceeds the observer's entire per-tick byte budget.
    ExceedsTotalBudget,
}

impl CullReason {
    /// Stable integer code for deterministic hashing.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::OutOfInterestRadius => 0,
            Self::ByteBudgetExhausted => 1,
            Self::EntityCapReached => 2,
            Self::ExceedsTotalBudget => 3,
        }
    }
}

/// Entity selected for replication to an observer on a given tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedReplicationEntry {
    pub entity_id: NetEntityId,
    pub grid_coord: InterestGridCoord,
    pub distances: GridDistanceMetrics,
    pub payload_bytes: u64,
    pub base_priority: u32,
    pub starvation_ticks: u32,
    pub starvation_promoted: bool,
    pub relevance_score: u128,
    pub always_relevant: bool,
    pub dirty: bool,
}

/// Entity culled from an observer's replication set on a given tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CulledEntityRecord {
    pub entity_id: NetEntityId,
    pub grid_coord: InterestGridCoord,
    pub distances: GridDistanceMetrics,
    pub payload_bytes: u64,
    pub base_priority: u32,
    pub starvation_ticks_after: u32,
    pub relevance_score: u128,
    pub reason: CullReason,
}

/// Per-observer deterministic culling and bandwidth allocation plan for a single tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserverCullPlan {
    pub observer_id: InterestObserverId,
    pub tick: u64,
    pub byte_budget: u64,
    pub used_bytes: u64,
    pub remaining_bytes: u64,
    pub selected: Vec<SelectedReplicationEntry>,
    pub culled: Vec<CulledEntityRecord>,
    pub out_of_range_count: u64,
    pub budget_culled_count: u64,
    pub entity_cap_culled_count: u64,
    pub oversize_culled_count: u64,
}

/// Aggregate deterministic culling output across all observers for one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickCullBatch {
    pub tick: u64,
    pub plans: BTreeMap<InterestObserverId, ObserverCullPlan>,
    pub total_selected_entities: u64,
    pub total_culled_entities: u64,
    pub total_used_bytes: u64,
}

/// Point-in-time diagnostic view of one entity relative to one observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityRelevanceDiagnostic {
    pub observer_id: InterestObserverId,
    pub entity_id: NetEntityId,
    pub distances: GridDistanceMetrics,
    pub within_radius: bool,
    pub always_relevant: bool,
    pub current_starvation_ticks: u32,
    pub starvation_promoted: bool,
    pub projected_score: u128,
    pub last_replicated_tick: Option<u64>,
    pub last_cull_reason: Option<CullReason>,
}

/// Cumulative diagnostics for a single observer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObserverCullDiagnostics {
    pub observer_id: InterestObserverId,
    pub grid_coord: InterestGridCoord,
    pub interest_radius: u64,
    pub byte_budget: u64,
    pub ticks_evaluated: u64,
    pub total_selected_entities: u64,
    pub total_culled_out_of_range: u64,
    pub total_culled_budget: u64,
    pub total_culled_entity_cap: u64,
    pub total_culled_oversize: u64,
    pub total_used_bytes: u64,
    pub peak_used_bytes: u64,
    pub tracked_starving_entities: usize,
    pub max_starvation_ticks: u32,
    pub most_starved_entity: Option<NetEntityId>,
}

/// Global diagnostic summary for [`NetInterestGridRelevanceCuller`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CullerGlobalDiagnostics {
    pub observer_count: usize,
    pub entity_count: usize,
    pub occupied_grid_cells: usize,
    pub last_evaluated_tick: Option<u64>,
    pub total_ticks_evaluated: u64,
    pub total_selected_entities: u64,
    pub total_culled_entities: u64,
    pub total_used_bytes: u64,
    pub state_hash: [u8; 32],
}

/// Error variants returned by [`NetInterestGridRelevanceCuller`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelevanceCullerError {
    InvalidConfig(&'static str),
    ObserverLimitExceeded { limit: usize },
    EntityLimitExceeded { limit: usize },
    ObserverNotFound(InterestObserverId),
    EntityNotFound(NetEntityId),
    InvalidEntityPayload { entity_id: NetEntityId },
    NonMonotonicTick { requested: u64, last_evaluated: u64 },
}

impl fmt::Display for RelevanceCullerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid relevance culler config: {msg}"),
            Self::ObserverLimitExceeded { limit } => {
                write!(f, "observer capacity exceeded (limit={limit})")
            }
            Self::EntityLimitExceeded { limit } => {
                write!(f, "entity capacity exceeded (limit={limit})")
            }
            Self::ObserverNotFound(id) => write!(f, "observer not found: {id}"),
            Self::EntityNotFound(id) => write!(f, "entity not found: {id}"),
            Self::InvalidEntityPayload { entity_id } => {
                write!(f, "entity {entity_id} payload_bytes must be >= 1")
            }
            Self::NonMonotonicTick {
                requested,
                last_evaluated,
            } => write!(
                f,
                "non-monotonic tick {requested} (last evaluated tick is {last_evaluated})"
            ),
        }
    }
}

impl Error for RelevanceCullerError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObserverRecord {
    spec: InterestObserverSpec,
    ticks_evaluated: u64,
    total_selected_entities: u64,
    total_culled_out_of_range: u64,
    total_culled_budget: u64,
    total_culled_entity_cap: u64,
    total_culled_oversize: u64,
    total_used_bytes: u64,
    peak_used_bytes: u64,
    starvation_ticks: BTreeMap<NetEntityId, u32>,
    last_replicated_tick: BTreeMap<NetEntityId, u64>,
    last_cull_reason: BTreeMap<NetEntityId, CullReason>,
    last_plan: Option<ObserverCullPlan>,
}

impl ObserverRecord {
    fn new(spec: InterestObserverSpec) -> Self {
        Self {
            spec,
            ticks_evaluated: 0,
            total_selected_entities: 0,
            total_culled_out_of_range: 0,
            total_culled_budget: 0,
            total_culled_entity_cap: 0,
            total_culled_oversize: 0,
            total_used_bytes: 0,
            peak_used_bytes: 0,
            starvation_ticks: BTreeMap::new(),
            last_replicated_tick: BTreeMap::new(),
            last_cull_reason: BTreeMap::new(),
            last_plan: None,
        }
    }

    fn effective_entity_cap(&self, config: &RelevanceCullerConfig) -> usize {
        self.spec
            .max_entities_per_tick
            .unwrap_or(config.default_max_entities_per_tick)
            .max(1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CullerPieSnapshot {
    config: RelevanceCullerConfig,
    observers: BTreeMap<InterestObserverId, ObserverRecord>,
    entities: BTreeMap<NetEntityId, ReplicableEntitySpec>,
    spatial_grid: BTreeMap<InterestGridCoord, BTreeSet<NetEntityId>>,
    last_evaluated_tick: Option<u64>,
    total_ticks_evaluated: u64,
    total_selected_entities: u64,
    total_culled_entities: u64,
    total_used_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScoredCandidate {
    entity: ReplicableEntitySpec,
    distances: GridDistanceMetrics,
    active_distance: u128,
    starvation_ticks: u32,
    starvation_promoted: bool,
    relevance_score: u128,
}

/// Deterministic network interest-grid relevance culler and byte-budget allocator.
#[derive(Debug, Clone)]
pub struct NetInterestGridRelevanceCuller {
    config: RelevanceCullerConfig,
    observers: BTreeMap<InterestObserverId, ObserverRecord>,
    entities: BTreeMap<NetEntityId, ReplicableEntitySpec>,
    spatial_grid: BTreeMap<InterestGridCoord, BTreeSet<NetEntityId>>,
    last_evaluated_tick: Option<u64>,
    total_ticks_evaluated: u64,
    total_selected_entities: u64,
    total_culled_entities: u64,
    total_used_bytes: u64,
    pie_snapshot: Option<Box<CullerPieSnapshot>>,
}

impl NetInterestGridRelevanceCuller {
    /// Creates a new culler after validating `config`.
    pub fn new(config: RelevanceCullerConfig) -> Result<Self, RelevanceCullerError> {
        config.validate()?;
        Ok(Self {
            config,
            observers: BTreeMap::new(),
            entities: BTreeMap::new(),
            spatial_grid: BTreeMap::new(),
            last_evaluated_tick: None,
            total_ticks_evaluated: 0,
            total_selected_entities: 0,
            total_culled_entities: 0,
            total_used_bytes: 0,
            pie_snapshot: None,
        })
    }

    /// Creates a new culler with [`RelevanceCullerConfig::default`].
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: RelevanceCullerConfig::default(),
            observers: BTreeMap::new(),
            entities: BTreeMap::new(),
            spatial_grid: BTreeMap::new(),
            last_evaluated_tick: None,
            total_ticks_evaluated: 0,
            total_selected_entities: 0,
            total_culled_entities: 0,
            total_used_bytes: 0,
            pie_snapshot: None,
        }
    }

    /// Returns the active immutable configuration.
    #[must_use]
    pub const fn config(&self) -> RelevanceCullerConfig {
        self.config
    }

    /// Clears all runtime observers, entities, grid cells, and counters while preserving config.
    pub fn clear(&mut self) {
        self.observers.clear();
        self.entities.clear();
        self.spatial_grid.clear();
        self.last_evaluated_tick = None;
        self.total_ticks_evaluated = 0;
        self.total_selected_entities = 0;
        self.total_culled_entities = 0;
        self.total_used_bytes = 0;
    }

    /// Registers a new observer or updates an existing observer's parameters.
    pub fn register_observer(
        &mut self,
        spec: InterestObserverSpec,
    ) -> Result<(), RelevanceCullerError> {
        if let Some(cap) = spec.max_entities_per_tick
            && cap == 0
        {
            return Err(RelevanceCullerError::InvalidConfig(
                "observer max_entities_per_tick must be >= 1",
            ));
        }

        if let Some(existing) = self.observers.get_mut(&spec.observer_id) {
            existing.spec = spec;
            return Ok(());
        }

        if self.observers.len() >= self.config.max_observers {
            return Err(RelevanceCullerError::ObserverLimitExceeded {
                limit: self.config.max_observers,
            });
        }

        self.observers
            .insert(spec.observer_id, ObserverRecord::new(spec));
        Ok(())
    }

    /// Updates an existing observer's grid coordinate.
    pub fn update_observer_coord(
        &mut self,
        observer_id: InterestObserverId,
        grid_coord: InterestGridCoord,
    ) -> Result<(), RelevanceCullerError> {
        let record = self
            .observers
            .get_mut(&observer_id)
            .ok_or(RelevanceCullerError::ObserverNotFound(observer_id))?;
        record.spec.grid_coord = grid_coord;
        Ok(())
    }

    /// Updates an existing observer's per-tick byte budget.
    pub fn update_observer_budget(
        &mut self,
        observer_id: InterestObserverId,
        byte_budget: u64,
    ) -> Result<(), RelevanceCullerError> {
        let record = self
            .observers
            .get_mut(&observer_id)
            .ok_or(RelevanceCullerError::ObserverNotFound(observer_id))?;
        record.spec.byte_budget = byte_budget;
        Ok(())
    }

    /// Updates an existing observer's interest radius.
    pub fn update_observer_radius(
        &mut self,
        observer_id: InterestObserverId,
        interest_radius: u64,
    ) -> Result<(), RelevanceCullerError> {
        let record = self
            .observers
            .get_mut(&observer_id)
            .ok_or(RelevanceCullerError::ObserverNotFound(observer_id))?;
        record.spec.interest_radius = interest_radius;
        Ok(())
    }

    /// Unregisters an observer and discards its per-observer starvation state.
    pub fn unregister_observer(&mut self, observer_id: InterestObserverId) -> bool {
        self.observers.remove(&observer_id).is_some()
    }

    /// Looks up a registered observer specification.
    #[must_use]
    pub fn observer(&self, observer_id: InterestObserverId) -> Option<InterestObserverSpec> {
        self.observers.get(&observer_id).map(|rec| rec.spec)
    }

    /// Registers a new replicable entity or updates an existing entity in place.
    pub fn register_entity(
        &mut self,
        spec: ReplicableEntitySpec,
    ) -> Result<(), RelevanceCullerError> {
        if spec.payload_bytes == 0 {
            return Err(RelevanceCullerError::InvalidEntityPayload {
                entity_id: spec.entity_id,
            });
        }

        if let Some(prev) = self.entities.get_mut(&spec.entity_id) {
            let old_coord = prev.grid_coord;
            *prev = spec;
            if old_coord != spec.grid_coord {
                self.remove_from_grid(old_coord, spec.entity_id);
                self.insert_into_grid(spec.grid_coord, spec.entity_id);
            }
            return Ok(());
        }

        if self.entities.len() >= self.config.max_entities {
            return Err(RelevanceCullerError::EntityLimitExceeded {
                limit: self.config.max_entities,
            });
        }

        self.entities.insert(spec.entity_id, spec);
        self.insert_into_grid(spec.grid_coord, spec.entity_id);
        Ok(())
    }

    /// Moves a registered entity to a new grid coordinate and updates the spatial grid index.
    pub fn update_entity_coord(
        &mut self,
        entity_id: NetEntityId,
        grid_coord: InterestGridCoord,
    ) -> Result<(), RelevanceCullerError> {
        let old_coord = {
            let entry = self
                .entities
                .get_mut(&entity_id)
                .ok_or(RelevanceCullerError::EntityNotFound(entity_id))?;
            let old = entry.grid_coord;
            entry.grid_coord = grid_coord;
            old
        };
        if old_coord != grid_coord {
            self.remove_from_grid(old_coord, entity_id);
            self.insert_into_grid(grid_coord, entity_id);
        }
        Ok(())
    }

    /// Updates a registered entity's serialized byte size.
    pub fn update_entity_payload_bytes(
        &mut self,
        entity_id: NetEntityId,
        payload_bytes: u64,
    ) -> Result<(), RelevanceCullerError> {
        if payload_bytes == 0 {
            return Err(RelevanceCullerError::InvalidEntityPayload { entity_id });
        }
        let entry = self
            .entities
            .get_mut(&entity_id)
            .ok_or(RelevanceCullerError::EntityNotFound(entity_id))?;
        entry.payload_bytes = payload_bytes;
        Ok(())
    }

    /// Updates a registered entity's base priority.
    pub fn update_entity_priority(
        &mut self,
        entity_id: NetEntityId,
        base_priority: u32,
    ) -> Result<(), RelevanceCullerError> {
        let entry = self
            .entities
            .get_mut(&entity_id)
            .ok_or(RelevanceCullerError::EntityNotFound(entity_id))?;
        entry.base_priority = base_priority;
        Ok(())
    }

    /// Sets or clears a registered entity's dirty flag.
    pub fn mark_entity_dirty(
        &mut self,
        entity_id: NetEntityId,
        dirty: bool,
    ) -> Result<(), RelevanceCullerError> {
        let entry = self
            .entities
            .get_mut(&entity_id)
            .ok_or(RelevanceCullerError::EntityNotFound(entity_id))?;
        entry.dirty = dirty;
        Ok(())
    }

    /// Unregisters an entity, removing it from the spatial grid and all observer trackers.
    pub fn unregister_entity(&mut self, entity_id: NetEntityId) -> bool {
        let Some(removed) = self.entities.remove(&entity_id) else {
            return false;
        };
        self.remove_from_grid(removed.grid_coord, entity_id);
        for observer in self.observers.values_mut() {
            observer.starvation_ticks.remove(&entity_id);
            observer.last_replicated_tick.remove(&entity_id);
            observer.last_cull_reason.remove(&entity_id);
        }
        true
    }

    /// Looks up a registered entity specification.
    #[must_use]
    pub fn entity(&self, entity_id: NetEntityId) -> Option<ReplicableEntitySpec> {
        self.entities.get(&entity_id).copied()
    }

    /// Returns all entities currently occupying `coord` in deterministic ascending ID order.
    #[must_use]
    pub fn entities_in_cell(&self, coord: InterestGridCoord) -> Vec<NetEntityId> {
        self.spatial_grid
            .get(&coord)
            .map(|set| set.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Evaluates relevance culling and byte-budget allocation for all registered observers on `tick`.
    ///
    /// Enforces monotonic ticks (`tick >= last_evaluated_tick`).
    pub fn evaluate_tick(&mut self, tick: u64) -> Result<TickCullBatch, RelevanceCullerError> {
        if let Some(last_tick) = self.last_evaluated_tick
            && tick < last_tick
        {
            return Err(RelevanceCullerError::NonMonotonicTick {
                requested: tick,
                last_evaluated: last_tick,
            });
        }

        let config = self.config;
        let entities = &self.entities;
        let mut plans = BTreeMap::new();
        let mut batch_selected = 0u64;
        let mut batch_culled = 0u64;
        let mut batch_used_bytes = 0u64;

        for (&observer_id, observer) in &mut self.observers {
            let plan = evaluate_single_observer(&config, observer, entities, tick);
            batch_selected = batch_selected.saturating_add(plan.selected.len() as u64);
            batch_culled = batch_culled.saturating_add(plan.culled.len() as u64);
            batch_used_bytes = batch_used_bytes.saturating_add(plan.used_bytes);
            observer.last_plan = Some(plan.clone());
            plans.insert(observer_id, plan);
        }

        self.last_evaluated_tick = Some(tick);
        self.total_ticks_evaluated = self.total_ticks_evaluated.saturating_add(1);
        self.total_selected_entities = self.total_selected_entities.saturating_add(batch_selected);
        self.total_culled_entities = self.total_culled_entities.saturating_add(batch_culled);
        self.total_used_bytes = self.total_used_bytes.saturating_add(batch_used_bytes);

        Ok(TickCullBatch {
            tick,
            plans,
            total_selected_entities: batch_selected,
            total_culled_entities: batch_culled,
            total_used_bytes: batch_used_bytes,
        })
    }

    /// Returns the most recent [`ObserverCullPlan`] produced for `observer_id`.
    #[must_use]
    pub fn last_observer_plan(&self, observer_id: InterestObserverId) -> Option<&ObserverCullPlan> {
        self.observers
            .get(&observer_id)
            .and_then(|rec| rec.last_plan.as_ref())
    }

    /// Computes a live relevance diagnostic for `(observer_id, entity_id)`.
    pub fn query_entity_relevance(
        &self,
        observer_id: InterestObserverId,
        entity_id: NetEntityId,
    ) -> Result<EntityRelevanceDiagnostic, RelevanceCullerError> {
        let observer = self
            .observers
            .get(&observer_id)
            .ok_or(RelevanceCullerError::ObserverNotFound(observer_id))?;
        let entity = self
            .entities
            .get(&entity_id)
            .ok_or(RelevanceCullerError::EntityNotFound(entity_id))?;

        let distances = observer.spec.grid_coord.distance_metrics(entity.grid_coord);
        let within_radius = self
            .config
            .distance_metric
            .within_radius(distances, observer.spec.interest_radius);
        let current_starvation_ticks = observer
            .starvation_ticks
            .get(&entity_id)
            .copied()
            .unwrap_or(0);
        let starvation_promoted = is_starvation_promoted(&self.config, current_starvation_ticks);
        let projected_score = if entity.always_relevant || within_radius {
            compute_relevance_score(&self.config, entity, distances, current_starvation_ticks)
        } else {
            0
        };

        Ok(EntityRelevanceDiagnostic {
            observer_id,
            entity_id,
            distances,
            within_radius,
            always_relevant: entity.always_relevant,
            current_starvation_ticks,
            starvation_promoted,
            projected_score,
            last_replicated_tick: observer.last_replicated_tick.get(&entity_id).copied(),
            last_cull_reason: observer.last_cull_reason.get(&entity_id).copied(),
        })
    }

    /// Returns cumulative culling diagnostics for `observer_id`.
    #[must_use]
    pub fn observer_diagnostics(
        &self,
        observer_id: InterestObserverId,
    ) -> Option<ObserverCullDiagnostics> {
        let rec = self.observers.get(&observer_id)?;
        let mut max_starvation_ticks = 0u32;
        let mut most_starved_entity = None;
        let mut tracked_starving_entities = 0usize;

        for (&entity_id, &ticks) in &rec.starvation_ticks {
            if ticks > 0 {
                tracked_starving_entities += 1;
                if ticks > max_starvation_ticks {
                    max_starvation_ticks = ticks;
                    most_starved_entity = Some(entity_id);
                }
            }
        }

        Some(ObserverCullDiagnostics {
            observer_id,
            grid_coord: rec.spec.grid_coord,
            interest_radius: rec.spec.interest_radius,
            byte_budget: rec.spec.byte_budget,
            ticks_evaluated: rec.ticks_evaluated,
            total_selected_entities: rec.total_selected_entities,
            total_culled_out_of_range: rec.total_culled_out_of_range,
            total_culled_budget: rec.total_culled_budget,
            total_culled_entity_cap: rec.total_culled_entity_cap,
            total_culled_oversize: rec.total_culled_oversize,
            total_used_bytes: rec.total_used_bytes,
            peak_used_bytes: rec.peak_used_bytes,
            tracked_starving_entities,
            max_starvation_ticks,
            most_starved_entity,
        })
    }

    /// Returns a global diagnostic snapshot including the current deterministic `state_hash`.
    #[must_use]
    pub fn global_diagnostics(&self) -> CullerGlobalDiagnostics {
        CullerGlobalDiagnostics {
            observer_count: self.observers.len(),
            entity_count: self.entities.len(),
            occupied_grid_cells: self.spatial_grid.len(),
            last_evaluated_tick: self.last_evaluated_tick,
            total_ticks_evaluated: self.total_ticks_evaluated,
            total_selected_entities: self.total_selected_entities,
            total_culled_entities: self.total_culled_entities,
            total_used_bytes: self.total_used_bytes,
            state_hash: self.state_hash(),
        }
    }

    /// Computes a deterministic BLAKE3 digest covering all configuration, grid, entity, observer,
    /// starvation, and cumulative diagnostic state.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NET_INTEREST_GRID_RELEVANCE_CULLER_HASH_DOMAIN);

        // Config
        hasher.write_bytes(&[self.config.distance_metric.code()]);
        hasher.write_bytes(&(self.config.max_observers as u64).to_le_bytes());
        hasher.write_bytes(&(self.config.max_entities as u64).to_le_bytes());
        hasher.write_bytes(&(self.config.default_max_entities_per_tick as u64).to_le_bytes());
        hasher.write_bytes(&self.config.priority_weight.to_le_bytes());
        hasher.write_bytes(&self.config.dirty_bonus.to_le_bytes());
        hasher.write_bytes(&self.config.always_relevant_bonus.to_le_bytes());
        hasher.write_bytes(&self.config.distance_penalty_per_unit.to_le_bytes());
        hasher.write_bytes(&self.config.starvation_bonus_per_tick.to_le_bytes());
        hasher.write_bytes(&self.config.max_starvation_ticks.to_le_bytes());
        hasher.write_bytes(&self.config.starvation_promote_ticks.to_le_bytes());

        // Global counters
        hash_opt_u64(&mut hasher, self.last_evaluated_tick);
        hasher.write_bytes(&self.total_ticks_evaluated.to_le_bytes());
        hasher.write_bytes(&self.total_selected_entities.to_le_bytes());
        hasher.write_bytes(&self.total_culled_entities.to_le_bytes());
        hasher.write_bytes(&self.total_used_bytes.to_le_bytes());

        // Entities (BTreeMap order)
        hasher.write_bytes(&(self.entities.len() as u64).to_le_bytes());
        for (&entity_id, entity) in &self.entities {
            hasher.write_bytes(&entity_id.raw().to_le_bytes());
            hash_coord(&mut hasher, entity.grid_coord);
            hasher.write_bytes(&entity.payload_bytes.to_le_bytes());
            hasher.write_bytes(&entity.base_priority.to_le_bytes());
            hasher.write_bytes(&[u8::from(entity.always_relevant), u8::from(entity.dirty)]);
            hash_opt_u64(
                &mut hasher,
                entity.owner_observer.map(InterestObserverId::raw),
            );
        }

        // Spatial grid (BTreeMap<Coord, BTreeSet<NetEntityId>>)
        hasher.write_bytes(&(self.spatial_grid.len() as u64).to_le_bytes());
        for (&coord, bucket) in &self.spatial_grid {
            hash_coord(&mut hasher, coord);
            hasher.write_bytes(&(bucket.len() as u64).to_le_bytes());
            for &entity_id in bucket {
                hasher.write_bytes(&entity_id.raw().to_le_bytes());
            }
        }

        // Observers (BTreeMap order)
        hasher.write_bytes(&(self.observers.len() as u64).to_le_bytes());
        for (&observer_id, obs) in &self.observers {
            hasher.write_bytes(&observer_id.raw().to_le_bytes());
            hash_coord(&mut hasher, obs.spec.grid_coord);
            hasher.write_bytes(&obs.spec.interest_radius.to_le_bytes());
            hasher.write_bytes(&obs.spec.byte_budget.to_le_bytes());
            hash_opt_u64(
                &mut hasher,
                obs.spec.max_entities_per_tick.map(|v| v as u64),
            );
            hasher.write_bytes(&obs.ticks_evaluated.to_le_bytes());
            hasher.write_bytes(&obs.total_selected_entities.to_le_bytes());
            hasher.write_bytes(&obs.total_culled_out_of_range.to_le_bytes());
            hasher.write_bytes(&obs.total_culled_budget.to_le_bytes());
            hasher.write_bytes(&obs.total_culled_entity_cap.to_le_bytes());
            hasher.write_bytes(&obs.total_culled_oversize.to_le_bytes());
            hasher.write_bytes(&obs.total_used_bytes.to_le_bytes());
            hasher.write_bytes(&obs.peak_used_bytes.to_le_bytes());

            hasher.write_bytes(&(obs.starvation_ticks.len() as u64).to_le_bytes());
            for (&entity_id, &ticks) in &obs.starvation_ticks {
                hasher.write_bytes(&entity_id.raw().to_le_bytes());
                hasher.write_bytes(&ticks.to_le_bytes());
            }

            hasher.write_bytes(&(obs.last_replicated_tick.len() as u64).to_le_bytes());
            for (&entity_id, &tick) in &obs.last_replicated_tick {
                hasher.write_bytes(&entity_id.raw().to_le_bytes());
                hasher.write_bytes(&tick.to_le_bytes());
            }

            hasher.write_bytes(&(obs.last_cull_reason.len() as u64).to_le_bytes());
            for (&entity_id, &reason) in &obs.last_cull_reason {
                hasher.write_bytes(&entity_id.raw().to_le_bytes());
                hasher.write_bytes(&[reason.code()]);
            }

            if let Some(plan) = &obs.last_plan {
                hasher.write_bytes(&[1u8]);
                hasher.write_bytes(&plan.tick.to_le_bytes());
                hasher.write_bytes(&plan.used_bytes.to_le_bytes());
                hasher.write_bytes(&(plan.selected.len() as u64).to_le_bytes());
                for entry in &plan.selected {
                    hasher.write_bytes(&entry.entity_id.raw().to_le_bytes());
                    hasher.write_bytes(&entry.relevance_score.to_le_bytes());
                }
                hasher.write_bytes(&(plan.culled.len() as u64).to_le_bytes());
                for rec in &plan.culled {
                    hasher.write_bytes(&rec.entity_id.raw().to_le_bytes());
                    hasher.write_bytes(&[rec.reason.code()]);
                }
            } else {
                hasher.write_bytes(&[0u8]);
            }
        }

        hasher.finalize()
    }

    /// Returns [`Self::state_hash`] formatted as lowercase hexadecimal.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn insert_into_grid(&mut self, coord: InterestGridCoord, entity_id: NetEntityId) {
        self.spatial_grid
            .entry(coord)
            .or_default()
            .insert(entity_id);
    }

    fn remove_from_grid(&mut self, coord: InterestGridCoord, entity_id: NetEntityId) {
        if let Some(bucket) = self.spatial_grid.get_mut(&coord) {
            bucket.remove(&entity_id);
            if bucket.is_empty() {
                self.spatial_grid.remove(&coord);
            }
        }
    }
}

impl PieParticipant for NetInterestGridRelevanceCuller {
    fn participant_name(&self) -> &'static str {
        "net_interest_grid_relevance_culler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(CullerPieSnapshot {
            config: self.config,
            observers: self.observers.clone(),
            entities: self.entities.clone(),
            spatial_grid: self.spatial_grid.clone(),
            last_evaluated_tick: self.last_evaluated_tick,
            total_ticks_evaluated: self.total_ticks_evaluated,
            total_selected_entities: self.total_selected_entities,
            total_culled_entities: self.total_culled_entities,
            total_used_bytes: self.total_used_bytes,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.observers = snapshot.observers;
            self.entities = snapshot.entities;
            self.spatial_grid = snapshot.spatial_grid;
            self.last_evaluated_tick = snapshot.last_evaluated_tick;
            self.total_ticks_evaluated = snapshot.total_ticks_evaluated;
            self.total_selected_entities = snapshot.total_selected_entities;
            self.total_culled_entities = snapshot.total_culled_entities;
            self.total_used_bytes = snapshot.total_used_bytes;
        } else {
            self.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

fn is_starvation_promoted(config: &RelevanceCullerConfig, starvation_ticks: u32) -> bool {
    config.starvation_promote_ticks > 0 && starvation_ticks >= config.starvation_promote_ticks
}

fn compute_relevance_score(
    config: &RelevanceCullerConfig,
    entity: &ReplicableEntitySpec,
    distances: GridDistanceMetrics,
    starvation_ticks: u32,
) -> u128 {
    let clamped_starvation = starvation_ticks.min(config.max_starvation_ticks);
    let base_component =
        u128::from(entity.base_priority).saturating_mul(u128::from(config.priority_weight));
    let dirty_component = if entity.dirty {
        u128::from(config.dirty_bonus)
    } else {
        0
    };
    let always_component = if entity.always_relevant {
        u128::from(config.always_relevant_bonus)
    } else {
        0
    };
    let starvation_component =
        u128::from(clamped_starvation).saturating_mul(u128::from(config.starvation_bonus_per_tick));
    let gross = base_component
        .saturating_add(dirty_component)
        .saturating_add(always_component)
        .saturating_add(starvation_component);
    let penalty = config
        .distance_metric
        .penalty_units(distances)
        .saturating_mul(u128::from(config.distance_penalty_per_unit));
    gross.saturating_sub(penalty).max(1)
}

fn evaluate_single_observer(
    config: &RelevanceCullerConfig,
    observer: &mut ObserverRecord,
    entities: &BTreeMap<NetEntityId, ReplicableEntitySpec>,
    tick: u64,
) -> ObserverCullPlan {
    let mut candidates = Vec::new();
    let mut culled = Vec::new();
    let mut out_of_range_count = 0u64;
    let mut budget_culled_count = 0u64;
    let mut entity_cap_culled_count = 0u64;
    let mut oversize_culled_count = 0u64;

    for (&entity_id, &entity) in entities {
        let distances = observer.spec.grid_coord.distance_metrics(entity.grid_coord);
        let within_radius = config
            .distance_metric
            .within_radius(distances, observer.spec.interest_radius);

        if !entity.always_relevant && !within_radius {
            observer.starvation_ticks.remove(&entity_id);
            observer
                .last_cull_reason
                .insert(entity_id, CullReason::OutOfInterestRadius);
            out_of_range_count = out_of_range_count.saturating_add(1);
            culled.push(CulledEntityRecord {
                entity_id,
                grid_coord: entity.grid_coord,
                distances,
                payload_bytes: entity.payload_bytes,
                base_priority: entity.base_priority,
                starvation_ticks_after: 0,
                relevance_score: 0,
                reason: CullReason::OutOfInterestRadius,
            });
            continue;
        }

        let starvation_ticks = observer
            .starvation_ticks
            .get(&entity_id)
            .copied()
            .unwrap_or(0);
        let starvation_promoted = is_starvation_promoted(config, starvation_ticks);
        let relevance_score = compute_relevance_score(config, &entity, distances, starvation_ticks);
        let active_distance = config.distance_metric.active_distance(distances);

        candidates.push(ScoredCandidate {
            entity,
            distances,
            active_distance,
            starvation_ticks,
            starvation_promoted,
            relevance_score,
        });
    }

    // Strict deterministic total order:
    // 1. starvation_promoted DESC
    // 2. relevance_score DESC
    // 3. active_distance ASC
    // 4. payload_bytes ASC
    // 5. entity_id ASC
    candidates.sort_by(|a, b| {
        b.starvation_promoted
            .cmp(&a.starvation_promoted)
            .then_with(|| b.relevance_score.cmp(&a.relevance_score))
            .then_with(|| a.active_distance.cmp(&b.active_distance))
            .then_with(|| a.entity.payload_bytes.cmp(&b.entity.payload_bytes))
            .then_with(|| a.entity.entity_id.cmp(&b.entity.entity_id))
    });

    let byte_budget = observer.spec.byte_budget;
    let entity_cap = observer.effective_entity_cap(config);
    let mut used_bytes = 0u64;
    let mut selected = Vec::new();

    for cand in candidates {
        let entity_id = cand.entity.entity_id;

        if cand.entity.payload_bytes > byte_budget {
            let next_starvation = cand
                .starvation_ticks
                .saturating_add(1)
                .min(config.max_starvation_ticks);
            observer.starvation_ticks.insert(entity_id, next_starvation);
            observer
                .last_cull_reason
                .insert(entity_id, CullReason::ExceedsTotalBudget);
            oversize_culled_count = oversize_culled_count.saturating_add(1);
            culled.push(CulledEntityRecord {
                entity_id,
                grid_coord: cand.entity.grid_coord,
                distances: cand.distances,
                payload_bytes: cand.entity.payload_bytes,
                base_priority: cand.entity.base_priority,
                starvation_ticks_after: next_starvation,
                relevance_score: cand.relevance_score,
                reason: CullReason::ExceedsTotalBudget,
            });
            continue;
        }

        if selected.len() >= entity_cap {
            let next_starvation = cand
                .starvation_ticks
                .saturating_add(1)
                .min(config.max_starvation_ticks);
            observer.starvation_ticks.insert(entity_id, next_starvation);
            observer
                .last_cull_reason
                .insert(entity_id, CullReason::EntityCapReached);
            entity_cap_culled_count = entity_cap_culled_count.saturating_add(1);
            culled.push(CulledEntityRecord {
                entity_id,
                grid_coord: cand.entity.grid_coord,
                distances: cand.distances,
                payload_bytes: cand.entity.payload_bytes,
                base_priority: cand.entity.base_priority,
                starvation_ticks_after: next_starvation,
                relevance_score: cand.relevance_score,
                reason: CullReason::EntityCapReached,
            });
            continue;
        }

        if used_bytes.saturating_add(cand.entity.payload_bytes) <= byte_budget {
            used_bytes = used_bytes.saturating_add(cand.entity.payload_bytes);
            observer.starvation_ticks.remove(&entity_id);
            observer.last_replicated_tick.insert(entity_id, tick);
            observer.last_cull_reason.remove(&entity_id);
            selected.push(SelectedReplicationEntry {
                entity_id,
                grid_coord: cand.entity.grid_coord,
                distances: cand.distances,
                payload_bytes: cand.entity.payload_bytes,
                base_priority: cand.entity.base_priority,
                starvation_ticks: cand.starvation_ticks,
                starvation_promoted: cand.starvation_promoted,
                relevance_score: cand.relevance_score,
                always_relevant: cand.entity.always_relevant,
                dirty: cand.entity.dirty,
            });
        } else {
            let next_starvation = cand
                .starvation_ticks
                .saturating_add(1)
                .min(config.max_starvation_ticks);
            observer.starvation_ticks.insert(entity_id, next_starvation);
            observer
                .last_cull_reason
                .insert(entity_id, CullReason::ByteBudgetExhausted);
            budget_culled_count = budget_culled_count.saturating_add(1);
            culled.push(CulledEntityRecord {
                entity_id,
                grid_coord: cand.entity.grid_coord,
                distances: cand.distances,
                payload_bytes: cand.entity.payload_bytes,
                base_priority: cand.entity.base_priority,
                starvation_ticks_after: next_starvation,
                relevance_score: cand.relevance_score,
                reason: CullReason::ByteBudgetExhausted,
            });
        }
    }

    // Sort culled records deterministically by entity_id ascending.
    culled.sort_by_key(|rec| rec.entity_id);

    observer.ticks_evaluated = observer.ticks_evaluated.saturating_add(1);
    observer.total_selected_entities = observer
        .total_selected_entities
        .saturating_add(selected.len() as u64);
    observer.total_culled_out_of_range = observer
        .total_culled_out_of_range
        .saturating_add(out_of_range_count);
    observer.total_culled_budget = observer
        .total_culled_budget
        .saturating_add(budget_culled_count);
    observer.total_culled_entity_cap = observer
        .total_culled_entity_cap
        .saturating_add(entity_cap_culled_count);
    observer.total_culled_oversize = observer
        .total_culled_oversize
        .saturating_add(oversize_culled_count);
    observer.total_used_bytes = observer.total_used_bytes.saturating_add(used_bytes);
    if used_bytes > observer.peak_used_bytes {
        observer.peak_used_bytes = used_bytes;
    }

    ObserverCullPlan {
        observer_id: observer.spec.observer_id,
        tick,
        byte_budget,
        used_bytes,
        remaining_bytes: byte_budget.saturating_sub(used_bytes),
        selected,
        culled,
        out_of_range_count,
        budget_culled_count,
        entity_cap_culled_count,
        oversize_culled_count,
    }
}

fn hash_coord(hasher: &mut Blake3Hasher, coord: InterestGridCoord) {
    hasher.write_bytes(&coord.x.to_le_bytes());
    hasher.write_bytes(&coord.y.to_le_bytes());
    hasher.write_bytes(&coord.z.to_le_bytes());
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bytes(&[1u8]);
            hasher.write_bytes(&v.to_le_bytes());
        }
        None => {
            hasher.write_bytes(&[0u8]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distance_metrics_pure_integer_and_overflow_safe() {
        let a = InterestGridCoord::new(-3, 4, -5);
        let b = InterestGridCoord::new(2, -1, 7);
        let metrics = a.distance_metrics(b);
        // |dx|=5, |dy|=5, |dz|=12
        assert_eq!(metrics.manhattan, 22);
        assert_eq!(metrics.chebyshev, 12);
        assert_eq!(metrics.squared_euclidean, 25 + 25 + 144);
        assert_eq!(
            RelevanceDistanceMetric::SquaredEuclidean.penalty_units(metrics),
            13
        );

        let extreme_a = InterestGridCoord::new(i64::MIN, 0, 0);
        let extreme_b = InterestGridCoord::new(i64::MAX, 0, 0);
        assert_eq!(extreme_a.manhattan_distance(extreme_b), u64::MAX as u128);
        assert_eq!(extreme_a.chebyshev_distance(extreme_b), u64::MAX as u128);
        assert_eq!(
            extreme_a.squared_euclidean_distance(extreme_b),
            u128::from(u64::MAX).saturating_mul(u128::from(u64::MAX))
        );

        let mapped =
            InterestGridCoord::from_world_position(QuantizedPosition::new(-1, 1_500, 0), 1_000)
                .expect("positive cell size");
        assert_eq!(mapped, InterestGridCoord::new(-1, 1, 0));
        assert!(
            InterestGridCoord::from_world_position(QuantizedPosition::new(0, 0, 0), 0).is_none()
        );
    }

    #[test]
    fn spatial_grid_index_and_radius_culling_across_metrics() {
        let config = RelevanceCullerConfig {
            distance_metric: RelevanceDistanceMetric::Manhattan,
            ..RelevanceCullerConfig::default()
        };
        let mut culler = NetInterestGridRelevanceCuller::new(config).expect("valid config");
        let obs = InterestObserverId::new(1);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                4,
                1_000,
            ))
            .expect("register observer");

        // Manhattan = 4 (in range)
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(10),
                InterestGridCoord::new(2, 2, 0),
                64,
                10,
            ))
            .expect("register e10");
        // Manhattan = 5 (out of range under Manhattan, even though Chebyshev=3)
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(20),
                InterestGridCoord::new(3, 2, 0),
                64,
                50,
            ))
            .expect("register e20");

        assert_eq!(
            culler.entities_in_cell(InterestGridCoord::new(2, 2, 0)),
            vec![NetEntityId::new(10)]
        );

        let batch = culler.evaluate_tick(1).expect("eval tick 1");
        let plan = &batch.plans[&obs];
        assert_eq!(plan.selected.len(), 1);
        assert_eq!(plan.selected[0].entity_id, NetEntityId::new(10));
        assert_eq!(plan.culled.len(), 1);
        assert_eq!(plan.culled[0].entity_id, NetEntityId::new(20));
        assert_eq!(plan.culled[0].reason, CullReason::OutOfInterestRadius);
        assert_eq!(plan.out_of_range_count, 1);
    }

    #[test]
    fn byte_budget_greedy_packing_and_oversize_culling() {
        let mut culler = NetInterestGridRelevanceCuller::with_defaults();
        let obs = InterestObserverId::new(7);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                10,
                100,
            ))
            .expect("observer");

        // High priority 70B -> selected (remaining 30B)
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(1),
                InterestGridCoord::new(0, 0, 0),
                70,
                100,
            ))
            .expect("e1");
        // Medium priority 50B -> culled (BudgetExhausted)
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(2),
                InterestGridCoord::new(0, 0, 0),
                50,
                50,
            ))
            .expect("e2");
        // Lower priority 30B -> fits remaining 30B -> selected!
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(3),
                InterestGridCoord::new(0, 0, 0),
                30,
                20,
            ))
            .expect("e3");
        // Oversize 150B > total 100B -> ExceedsTotalBudget
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(4),
                InterestGridCoord::new(0, 0, 0),
                150,
                999,
            ))
            .expect("e4");

        let batch = culler.evaluate_tick(1).expect("eval");
        let plan = &batch.plans[&obs];
        let selected_ids: Vec<NetEntityId> = plan.selected.iter().map(|e| e.entity_id).collect();
        assert_eq!(selected_ids, vec![NetEntityId::new(1), NetEntityId::new(3)]);
        assert_eq!(plan.used_bytes, 100);
        assert_eq!(plan.remaining_bytes, 0);
        assert_eq!(plan.budget_culled_count, 1);
        assert_eq!(plan.oversize_culled_count, 1);
    }

    #[test]
    fn starvation_aging_and_promotion_prevents_indefinite_culling() {
        let config = RelevanceCullerConfig {
            starvation_promote_ticks: 2,
            starvation_bonus_per_tick: 50,
            ..RelevanceCullerConfig::default()
        };
        let mut culler = NetInterestGridRelevanceCuller::new(config).expect("valid config");
        let obs = InterestObserverId::new(1);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                5,
                64,
            ))
            .expect("observer");

        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(1),
                InterestGridCoord::new(0, 0, 0),
                64,
                500,
            ))
            .expect("high prio");
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(2),
                InterestGridCoord::new(0, 0, 0),
                64,
                1,
            ))
            .expect("low prio");

        // Tick 1 & 2: e1 wins, e2 accumulates starvation_ticks=1 then 2
        let b1 = culler.evaluate_tick(1).expect("t1");
        assert_eq!(b1.plans[&obs].selected[0].entity_id, NetEntityId::new(1));
        let b2 = culler.evaluate_tick(2).expect("t2");
        assert_eq!(b2.plans[&obs].selected[0].entity_id, NetEntityId::new(1));

        // Tick 3: e2 hits starvation_promote_ticks == 2 and is promoted ahead of e1!
        let b3 = culler.evaluate_tick(3).expect("t3");
        assert_eq!(b3.plans[&obs].selected[0].entity_id, NetEntityId::new(2));
        assert!(b3.plans[&obs].selected[0].starvation_promoted);
        assert_eq!(b3.plans[&obs].selected[0].starvation_ticks, 2);
    }

    #[test]
    fn always_relevant_bypasses_radius_and_tie_breaking_is_deterministic() {
        let mut culler = NetInterestGridRelevanceCuller::with_defaults();
        let obs = InterestObserverId::new(1);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                1,
                1_000,
            ))
            .expect("observer");

        // Far away but always_relevant
        culler
            .register_entity(
                ReplicableEntitySpec::new(
                    NetEntityId::new(99),
                    InterestGridCoord::new(500, 500, 500),
                    32,
                    10,
                )
                .with_always_relevant(true),
            )
            .expect("always relevant");

        // Two identical entities at same distance/priority/size -> tie-break by entity_id ASC
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(5),
                InterestGridCoord::new(1, 0, 0),
                32,
                10,
            ))
            .expect("e5");
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(3),
                InterestGridCoord::new(1, 0, 0),
                32,
                10,
            ))
            .expect("e3");

        let batch = culler.evaluate_tick(1).expect("eval");
        let ids: Vec<NetEntityId> = batch.plans[&obs]
            .selected
            .iter()
            .map(|e| e.entity_id)
            .collect();
        assert_eq!(
            ids,
            vec![
                NetEntityId::new(99),
                NetEntityId::new(3),
                NetEntityId::new(5)
            ]
        );
    }

    #[test]
    fn diagnostics_queries_and_monotonic_tick_validation() {
        let mut culler = NetInterestGridRelevanceCuller::with_defaults();
        let obs = InterestObserverId::new(1);
        let e1 = NetEntityId::new(1);
        let e2 = NetEntityId::new(2);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                3,
                50,
            ))
            .expect("obs");
        culler
            .register_entity(ReplicableEntitySpec::new(
                e1,
                InterestGridCoord::new(1, 0, 0),
                50,
                100,
            ))
            .expect("e1");
        culler
            .register_entity(ReplicableEntitySpec::new(
                e2,
                InterestGridCoord::new(1, 1, 0),
                50,
                10,
            ))
            .expect("e2");

        culler.evaluate_tick(10).expect("tick 10");
        assert_eq!(
            culler.evaluate_tick(9),
            Err(RelevanceCullerError::NonMonotonicTick {
                requested: 9,
                last_evaluated: 10,
            })
        );

        let diag_e2 = culler.query_entity_relevance(obs, e2).expect("diag e2");
        assert!(diag_e2.within_radius);
        assert_eq!(diag_e2.current_starvation_ticks, 1);
        assert_eq!(
            diag_e2.last_cull_reason,
            Some(CullReason::ByteBudgetExhausted)
        );

        let obs_diag = culler.observer_diagnostics(obs).expect("obs diag");
        assert_eq!(obs_diag.ticks_evaluated, 1);
        assert_eq!(obs_diag.total_selected_entities, 1);
        assert_eq!(obs_diag.total_culled_budget, 1);
        assert_eq!(obs_diag.most_starved_entity, Some(e2));

        let global = culler.global_diagnostics();
        assert_eq!(global.observer_count, 1);
        assert_eq!(global.entity_count, 2);
        assert_eq!(global.occupied_grid_cells, 2);
        assert_eq!(global.state_hash, culler.state_hash());
    }

    #[test]
    fn pie_participant_snapshot_reset_and_restore_preserves_state_hash() {
        let mut culler = NetInterestGridRelevanceCuller::with_defaults();
        let obs = InterestObserverId::new(1);
        culler
            .register_observer(InterestObserverSpec::new(
                obs,
                InterestGridCoord::new(0, 0, 0),
                4,
                64,
            ))
            .expect("obs");
        culler
            .register_entity(ReplicableEntitySpec::new(
                NetEntityId::new(1),
                InterestGridCoord::new(1, 0, 0),
                64,
                50,
            ))
            .expect("e1");
        culler.evaluate_tick(1).expect("t1");

        assert_eq!(
            culler.participant_name(),
            "net_interest_grid_relevance_culler"
        );
        let hash_before = PieParticipant::state_hash(&culler);
        let hex_before = culler.state_hash_hex();
        assert_eq!(hex_before.len(), 64);

        culler.capture_pie_snapshot();
        culler.reset_pie_state();
        assert_ne!(PieParticipant::state_hash(&culler), hash_before);
        assert_eq!(culler.global_diagnostics().entity_count, 0);

        culler.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&culler), hash_before);
        assert_eq!(culler.global_diagnostics().entity_count, 1);
    }
}
