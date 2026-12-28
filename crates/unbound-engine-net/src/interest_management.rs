//! Deterministic spatial/entity interest management and replication priority filter.
//!
//! Evaluates per-client spatial relevance using fixed integer quantized coordinates
//! (uniform grid cells and/or squared distance thresholds), computes integer replication
//! priority scores with anti-starvation staleness aging, and enforces per-client byte and
//! entity budgets without floating-point branches, system clocks, or non-deterministic
//! hash collections (`HashMap`/`HashSet`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::Blake3Hasher;

use crate::bandwidth_shaper::{DEFAULT_MAX_MTU_BYTES, PacketPriority, PriorityWeights};
use crate::types::PlayerHandle;

/// Default uniform grid cell size in quantized coordinate units.
pub const DEFAULT_GRID_CELL_SIZE: i64 = 1_000;
/// Default uniform grid cell search radius (Chebyshev cell distance).
pub const DEFAULT_GRID_CELL_RADIUS: u32 = 2;
/// Default Euclidean relevance radius in quantized coordinate units.
pub const DEFAULT_MAX_RELEVANCE_DISTANCE: u64 = 2_500;
/// Default maximum number of tracked entities in [`InterestManager`].
pub const DEFAULT_MAX_TRACKED_ENTITIES: usize = 4_096;
/// Hard ceiling on tracked entities to prevent unbounded memory growth.
pub const MAX_ALLOWED_TRACKED_ENTITIES: usize = 65_536;
/// Default maximum number of tracked client observers in [`InterestManager`].
pub const DEFAULT_MAX_CLIENTS: usize = 64;
/// Hard ceiling on tracked client observers.
pub const MAX_ALLOWED_CLIENTS: usize = 256;
/// Default maximum number of entities replicated to one client in a single tick.
pub const DEFAULT_MAX_ENTITIES_PER_TICK: usize = 64;
/// Default maximum byte budget replicated to one client in a single tick.
pub const DEFAULT_CLIENT_BYTES_PER_TICK: usize = DEFAULT_MAX_MTU_BYTES;

/// Stable deterministic network entity identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct NetEntityId(pub u64);

impl NetEntityId {
    /// Creates a new [`NetEntityId`].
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

impl fmt::Display for NetEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "E{}", self.0)
    }
}

/// Fixed-point / quantized 3D integer coordinate used for deterministic spatial queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct QuantizedPosition {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl QuantizedPosition {
    /// Constructs a quantized 3D position.
    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    /// Computes exact overflow-safe squared Euclidean distance in `u128`.
    #[must_use]
    pub const fn distance_squared(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        dx.saturating_mul(dx)
            .saturating_add(dy.saturating_mul(dy))
            .saturating_add(dz.saturating_mul(dz))
    }

    /// Computes exact Chebyshev (`L_infinity`) distance in `u128`.
    #[must_use]
    pub const fn chebyshev_distance(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        let max_xy = if dx > dy { dx } else { dy };
        if max_xy > dz { max_xy } else { dz }
    }

    /// Maps this quantized coordinate into a deterministic uniform grid cell via Euclidean division.
    ///
    /// Caller must ensure `cell_size > 0`.
    #[must_use]
    pub const fn grid_cell(self, cell_size: i64) -> GridCell {
        GridCell {
            x: self.x.div_euclid(cell_size),
            y: self.y.div_euclid(cell_size),
            z: self.z.div_euclid(cell_size),
        }
    }
}

/// Deterministic 3D integer grid cell coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct GridCell {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}

impl GridCell {
    /// Constructs a grid cell coordinate.
    #[must_use]
    pub const fn new(x: i64, y: i64, z: i64) -> Self {
        Self { x, y, z }
    }

    /// Computes exact Chebyshev cell distance between two grid cells.
    #[must_use]
    pub const fn chebyshev_distance(self, other: Self) -> u128 {
        let dx = self.x.abs_diff(other.x) as u128;
        let dy = self.y.abs_diff(other.y) as u128;
        let dz = self.z.abs_diff(other.z) as u128;
        let max_xy = if dx > dy { dx } else { dy };
        if max_xy > dz { max_xy } else { dz }
    }
}

/// Spatial evaluation rule used to determine whether an entity is inside a client's interest area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InterestMode {
    /// Uniform integer grid broad-phase only: entity cell Chebyshev distance `<= cell_radius`.
    Grid { cell_size: i64, cell_radius: u32 },
    /// Exact squared Euclidean distance threshold: `distance_squared <= max_distance^2`.
    Distance { max_distance: u64 },
    /// Uniform grid broad-phase followed by exact squared Euclidean distance check.
    GridAndDistance {
        cell_size: i64,
        cell_radius: u32,
        max_distance: u64,
    },
}

impl Default for InterestMode {
    fn default() -> Self {
        Self::GridAndDistance {
            cell_size: DEFAULT_GRID_CELL_SIZE,
            cell_radius: DEFAULT_GRID_CELL_RADIUS,
            max_distance: DEFAULT_MAX_RELEVANCE_DISTANCE,
        }
    }
}

impl InterestMode {
    /// Validates mode parameters.
    pub fn validate(&self) -> Result<(), InterestError> {
        match *self {
            Self::Grid { cell_size, .. } => {
                if cell_size <= 0 {
                    return Err(InterestError::InvalidConfig {
                        field: "mode.cell_size",
                        reason: format!("must be > 0, got {cell_size}"),
                    });
                }
            }
            Self::Distance { .. } => {}
            Self::GridAndDistance { cell_size, .. } => {
                if cell_size <= 0 {
                    return Err(InterestError::InvalidConfig {
                        field: "mode.cell_size",
                        reason: format!("must be > 0, got {cell_size}"),
                    });
                }
            }
        }
        Ok(())
    }

    #[must_use]
    const fn tag(self) -> u8 {
        match self {
            Self::Grid { .. } => 0,
            Self::Distance { .. } => 1,
            Self::GridAndDistance { .. } => 2,
        }
    }

    #[must_use]
    const fn grid_cell_size(self) -> Option<i64> {
        match self {
            Self::Grid { cell_size, .. } | Self::GridAndDistance { cell_size, .. } => {
                Some(cell_size)
            }
            Self::Distance { .. } => None,
        }
    }

    /// Evaluates whether `entity_pos` is spatially relevant to `observer_pos` under this mode.
    #[must_use]
    pub const fn is_spatially_relevant(
        self,
        observer_pos: QuantizedPosition,
        entity_pos: QuantizedPosition,
    ) -> bool {
        match self {
            Self::Grid {
                cell_size,
                cell_radius,
            } => {
                let obs_cell = observer_pos.grid_cell(cell_size);
                let ent_cell = entity_pos.grid_cell(cell_size);
                obs_cell.chebyshev_distance(ent_cell) <= (cell_radius as u128)
            }
            Self::Distance { max_distance } => {
                let max_sq = (max_distance as u128).saturating_mul(max_distance as u128);
                observer_pos.distance_squared(entity_pos) <= max_sq
            }
            Self::GridAndDistance {
                cell_size,
                cell_radius,
                max_distance,
            } => {
                let obs_cell = observer_pos.grid_cell(cell_size);
                let ent_cell = entity_pos.grid_cell(cell_size);
                if obs_cell.chebyshev_distance(ent_cell) > (cell_radius as u128) {
                    return false;
                }
                let max_sq = (max_distance as u128).saturating_mul(max_distance as u128);
                observer_pos.distance_squared(entity_pos) <= max_sq
            }
        }
    }
}

/// Errors returned by deterministic interest management APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterestError {
    InvalidConfig { field: &'static str, reason: String },
    UnknownClient { client: PlayerHandle },
    EntityLimitExceeded { capacity: usize },
    ClientLimitExceeded { capacity: usize },
}

impl fmt::Display for InterestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid interest management config field `{field}`: {reason}"
                )
            }
            Self::UnknownClient { client } => {
                write!(f, "unknown interest observer client {client}")
            }
            Self::EntityLimitExceeded { capacity } => {
                write!(
                    f,
                    "tracked entity capacity ({capacity}) exceeded in interest manager"
                )
            }
            Self::ClientLimitExceeded { capacity } => {
                write!(
                    f,
                    "tracked client observer capacity ({capacity}) exceeded in interest manager"
                )
            }
        }
    }
}

impl Error for InterestError {}

/// Per-client replication budget cap enforced during each evaluation tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientReplicationBudget {
    /// Maximum total wire bytes (payload + per-entity header) sent to this client in one tick.
    pub max_bytes_per_tick: usize,
    /// Maximum number of entities replicated to this client in one tick.
    pub max_entities_per_tick: usize,
    /// Fixed per-entity framing overhead in bytes added to each entity's payload size.
    pub per_entity_header_bytes: usize,
}

impl Default for ClientReplicationBudget {
    fn default() -> Self {
        Self {
            max_bytes_per_tick: DEFAULT_CLIENT_BYTES_PER_TICK,
            max_entities_per_tick: DEFAULT_MAX_ENTITIES_PER_TICK,
            per_entity_header_bytes: 0,
        }
    }
}

impl ClientReplicationBudget {
    /// Validates budget constraints.
    pub fn validate(&self) -> Result<(), InterestError> {
        if self.max_bytes_per_tick == 0 {
            return Err(InterestError::InvalidConfig {
                field: "budget.max_bytes_per_tick",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.max_entities_per_tick == 0 {
            return Err(InterestError::InvalidConfig {
                field: "budget.max_entities_per_tick",
                reason: "must be >= 1".to_string(),
            });
        }
        if self.per_entity_header_bytes >= self.max_bytes_per_tick {
            return Err(InterestError::InvalidConfig {
                field: "budget.per_entity_header_bytes",
                reason: format!(
                    "must be < max_bytes_per_tick ({}), got {}",
                    self.max_bytes_per_tick, self.per_entity_header_bytes
                ),
            });
        }
        Ok(())
    }
}

/// Integer priority scoring parameters aligned with [`PacketPriority`] and [`PriorityWeights`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicationPriorityConfig {
    /// Base weights for [`PacketPriority`] tiers (`critical > reliable > state_delta > unreliable > 0`).
    pub tier_weights: PriorityWeights,
    /// Extra score granted when the entity is owned by the target client.
    pub owner_bonus: u64,
    /// Extra score granted when the entity is marked `always_relevant`.
    pub always_relevant_bonus: u64,
    /// Maximum proximity bonus granted at zero distance (linearly decayed in integer space).
    pub proximity_max_bonus: u64,
    /// Anti-starvation staleness bonus added per tick since the entity was last replicated to this client.
    pub staleness_weight_per_tick: u64,
    /// Upper cap on the staleness bonus accumulated for any single entity.
    pub max_staleness_bonus: u64,
}

impl Default for ReplicationPriorityConfig {
    fn default() -> Self {
        Self {
            tier_weights: PriorityWeights::default(),
            owner_bonus: 150,
            always_relevant_bonus: 200,
            proximity_max_bonus: 200,
            staleness_weight_per_tick: 20,
            max_staleness_bonus: 400,
        }
    }
}

impl ReplicationPriorityConfig {
    /// Validates scoring weights.
    pub fn validate(&self) -> Result<(), InterestError> {
        self.tier_weights
            .validate()
            .map_err(|err| InterestError::InvalidConfig {
                field: "priority_scoring.tier_weights",
                reason: err.to_string(),
            })?;
        Ok(())
    }
}

/// Top-level configuration for [`InterestManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InterestConfig {
    /// Default spatial relevance mode applied to clients without a per-client override.
    pub mode: InterestMode,
    /// Maximum number of entities tracked simultaneously.
    pub max_entities: usize,
    /// Maximum number of client observers tracked simultaneously.
    pub max_clients: usize,
    /// Default replication budget applied to clients without a per-client override.
    pub default_client_budget: ClientReplicationBudget,
    /// Priority scoring weights and anti-starvation aging configuration.
    pub priority_scoring: ReplicationPriorityConfig,
}

impl Default for InterestConfig {
    fn default() -> Self {
        Self {
            mode: InterestMode::default(),
            max_entities: DEFAULT_MAX_TRACKED_ENTITIES,
            max_clients: DEFAULT_MAX_CLIENTS,
            default_client_budget: ClientReplicationBudget::default(),
            priority_scoring: ReplicationPriorityConfig::default(),
        }
    }
}

impl InterestConfig {
    /// Validates all configuration invariants.
    pub fn validate(&self) -> Result<(), InterestError> {
        self.mode.validate()?;
        if !(1..=MAX_ALLOWED_TRACKED_ENTITIES).contains(&self.max_entities) {
            return Err(InterestError::InvalidConfig {
                field: "max_entities",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_TRACKED_ENTITIES}, got {}",
                    self.max_entities
                ),
            });
        }
        if !(1..=MAX_ALLOWED_CLIENTS).contains(&self.max_clients) {
            return Err(InterestError::InvalidConfig {
                field: "max_clients",
                reason: format!(
                    "must be in 1..={MAX_ALLOWED_CLIENTS}, got {}",
                    self.max_clients
                ),
            });
        }
        self.default_client_budget.validate()?;
        self.priority_scoring.validate()?;
        Ok(())
    }
}

/// Replicated entity snapshot descriptor tracked by [`InterestManager`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityInterestState {
    pub entity_id: NetEntityId,
    pub position: QuantizedPosition,
    pub priority: PacketPriority,
    /// Serialized payload size in bytes required to replicate this entity.
    pub payload_bytes: usize,
    /// Bitmask of visibility/relevance layers; entity matches observer iff `(relevance_mask & interest_mask) != 0`.
    pub relevance_mask: u64,
    /// Optional owning player handle (receives `owner_bonus` and is always relevant to its owner).
    pub owner: Option<PlayerHandle>,
    /// When `true`, bypasses spatial range pruning for all clients matching `relevance_mask`.
    pub always_relevant: bool,
    /// When `false`, entity is skipped for already-known clients unless it just entered their interest area.
    pub dirty: bool,
}

impl EntityInterestState {
    /// Creates a dirty entity descriptor visible on all layers with no owner and normal spatial culling.
    #[must_use]
    pub const fn new(
        entity_id: NetEntityId,
        position: QuantizedPosition,
        priority: PacketPriority,
        payload_bytes: usize,
    ) -> Self {
        Self {
            entity_id,
            position,
            priority,
            payload_bytes,
            relevance_mask: u64::MAX,
            owner: None,
            always_relevant: false,
            dirty: true,
        }
    }
}

/// Client observer viewpoint and per-client filtering/budget overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientInterestObserver {
    pub client: PlayerHandle,
    pub position: QuantizedPosition,
    /// Bitmask of visibility/relevance layers this client subscribes to.
    pub interest_mask: u64,
    /// Optional per-client replication budget override.
    pub budget_override: Option<ClientReplicationBudget>,
    /// Optional per-client spatial relevance mode override.
    pub mode_override: Option<InterestMode>,
}

impl ClientInterestObserver {
    /// Creates an observer subscribed to all layers with default budget and mode.
    #[must_use]
    pub const fn new(client: PlayerHandle, position: QuantizedPosition) -> Self {
        Self {
            client,
            position,
            interest_mask: u64::MAX,
            budget_override: None,
            mode_override: None,
        }
    }
}

/// Entity selected for replication to a client during a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityReplicationCandidate {
    pub entity_id: NetEntityId,
    pub priority: PacketPriority,
    pub wire_bytes: usize,
    pub distance_squared: u128,
    pub ticks_since_last_sync: u64,
    pub effective_score: u64,
    pub is_owner: bool,
    pub always_relevant: bool,
}

/// Reason why a relevant candidate entity was deferred by budget pruning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DeferredReason {
    ByteBudgetExceeded = 0,
    EntityCountLimitReached = 1,
}

/// Relevant entity deferred to a subsequent tick due to per-client budget caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredEntity {
    pub entity_id: NetEntityId,
    pub effective_score: u64,
    pub wire_bytes: usize,
    pub reason: DeferredReason,
}

/// Deterministic per-client interest evaluation and budget-pruned replication plan for one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInterestPlan {
    pub client: PlayerHandle,
    pub tick: u64,
    /// Entities chosen for replication this tick, ordered deterministically by descending priority score.
    pub selected: Vec<EntityReplicationCandidate>,
    /// Relevant entities deferred due to byte or entity-count budget caps, in candidate priority order.
    pub deferred: Vec<DeferredEntity>,
    /// Entities that newly entered this client's interest set on this tick (ascending `NetEntityId`).
    pub entered_entities: Vec<NetEntityId>,
    /// Entities that exited this client's interest set on this tick (ascending `NetEntityId`).
    pub exited_entities: Vec<NetEntityId>,
    /// Total number of entities inside this client's interest set on this tick.
    pub total_relevant_entities: usize,
    /// Total wire bytes consumed by `selected`.
    pub total_selected_bytes: usize,
    /// Remaining unused byte budget after packing `selected`.
    pub remaining_byte_budget: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientRecord {
    observer: ClientInterestObserver,
    relevant_set: BTreeSet<NetEntityId>,
    last_replicated_tick: BTreeMap<NetEntityId, u64>,
    total_replicated_entities: u64,
    total_replicated_bytes: u64,
    total_deferred_entities: u64,
}

impl ClientRecord {
    fn new(observer: ClientInterestObserver) -> Self {
        Self {
            observer,
            relevant_set: BTreeSet::new(),
            last_replicated_tick: BTreeMap::new(),
            total_replicated_entities: 0,
            total_replicated_bytes: 0,
            total_deferred_entities: 0,
        }
    }
}

/// Deterministic spatial/entity interest manager and per-client replication priority filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterestManager {
    config: InterestConfig,
    entities: BTreeMap<NetEntityId, EntityInterestState>,
    grid_index: BTreeMap<GridCell, BTreeSet<NetEntityId>>,
    always_relevant_entities: BTreeSet<NetEntityId>,
    clients: BTreeMap<PlayerHandle, ClientRecord>,
    last_evaluated_tick: Option<u64>,
}

impl InterestManager {
    /// Creates a new validated [`InterestManager`].
    pub fn new(config: InterestConfig) -> Result<Self, InterestError> {
        config.validate()?;
        Ok(Self {
            config,
            entities: BTreeMap::new(),
            grid_index: BTreeMap::new(),
            always_relevant_entities: BTreeSet::new(),
            clients: BTreeMap::new(),
            last_evaluated_tick: None,
        })
    }

    /// Returns the immutable base configuration.
    #[must_use]
    pub const fn config(&self) -> InterestConfig {
        self.config
    }

    /// Returns the number of currently tracked entities.
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    /// Returns the number of currently tracked client observers.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Returns the tracked entity state if present.
    #[must_use]
    pub fn entity(&self, entity_id: NetEntityId) -> Option<&EntityInterestState> {
        self.entities.get(&entity_id)
    }

    /// Returns the client observer state if registered.
    #[must_use]
    pub fn client_observer(&self, client: PlayerHandle) -> Option<&ClientInterestObserver> {
        self.clients.get(&client).map(|rec| &rec.observer)
    }

    /// Returns the client's most recently evaluated relevant entity set.
    #[must_use]
    pub fn client_relevant_entities(&self, client: PlayerHandle) -> Option<&BTreeSet<NetEntityId>> {
        self.clients.get(&client).map(|rec| &rec.relevant_set)
    }

    /// Inserts or updates an entity's interest state and keeps the deterministic grid index in sync.
    pub fn upsert_entity(&mut self, state: EntityInterestState) -> Result<(), InterestError> {
        let is_new = !self.entities.contains_key(&state.entity_id);
        if is_new && self.entities.len() >= self.config.max_entities {
            return Err(InterestError::EntityLimitExceeded {
                capacity: self.config.max_entities,
            });
        }

        if let Some(prev) = self.entities.insert(state.entity_id, state) {
            if let Some(cell_size) = self.config.mode.grid_cell_size() {
                let prev_cell = prev.position.grid_cell(cell_size);
                let next_cell = state.position.grid_cell(cell_size);
                if prev_cell != next_cell {
                    self.remove_from_grid_cell(prev_cell, state.entity_id);
                    self.grid_index
                        .entry(next_cell)
                        .or_default()
                        .insert(state.entity_id);
                }
            }
            if prev.always_relevant && !state.always_relevant {
                self.always_relevant_entities.remove(&state.entity_id);
            } else if !prev.always_relevant && state.always_relevant {
                self.always_relevant_entities.insert(state.entity_id);
            }
        } else {
            if let Some(cell_size) = self.config.mode.grid_cell_size() {
                let cell = state.position.grid_cell(cell_size);
                self.grid_index
                    .entry(cell)
                    .or_default()
                    .insert(state.entity_id);
            }
            if state.always_relevant {
                self.always_relevant_entities.insert(state.entity_id);
            }
        }

        Ok(())
    }

    /// Removes an entity from tracking and purges its per-client replication tracking state.
    pub fn remove_entity(&mut self, entity_id: NetEntityId) -> Option<EntityInterestState> {
        let removed = self.entities.remove(&entity_id)?;
        if let Some(cell_size) = self.config.mode.grid_cell_size() {
            let cell = removed.position.grid_cell(cell_size);
            self.remove_from_grid_cell(cell, entity_id);
        }
        self.always_relevant_entities.remove(&entity_id);
        for rec in self.clients.values_mut() {
            rec.last_replicated_tick.remove(&entity_id);
        }
        Some(removed)
    }

    /// Registers or updates a client observer while preserving its isolated replication history.
    pub fn upsert_client(&mut self, observer: ClientInterestObserver) -> Result<(), InterestError> {
        if let Some(budget) = observer.budget_override {
            budget.validate()?;
        }
        if let Some(mode) = observer.mode_override {
            mode.validate()?;
        }

        if let Some(rec) = self.clients.get_mut(&observer.client) {
            rec.observer = observer;
            return Ok(());
        }

        if self.clients.len() >= self.config.max_clients {
            return Err(InterestError::ClientLimitExceeded {
                capacity: self.config.max_clients,
            });
        }

        self.clients
            .insert(observer.client, ClientRecord::new(observer));
        Ok(())
    }

    /// Removes a client observer and all of its isolated tracking state.
    pub fn remove_client(&mut self, client: PlayerHandle) -> bool {
        self.clients.remove(&client).is_some()
    }

    /// Updates a registered client's per-client budget override.
    pub fn set_client_budget(
        &mut self,
        client: PlayerHandle,
        budget: Option<ClientReplicationBudget>,
    ) -> Result<(), InterestError> {
        if let Some(b) = budget {
            b.validate()?;
        }
        let rec = self
            .clients
            .get_mut(&client)
            .ok_or(InterestError::UnknownClient { client })?;
        rec.observer.budget_override = budget;
        Ok(())
    }

    /// Evaluates interest relevance, scores candidates, and applies budget pruning for one client.
    pub fn evaluate_client(
        &mut self,
        client: PlayerHandle,
        tick: u64,
    ) -> Result<ClientInterestPlan, InterestError> {
        let budget = self
            .clients
            .get(&client)
            .ok_or(InterestError::UnknownClient { client })?
            .observer
            .budget_override
            .unwrap_or(self.config.default_client_budget);
        self.evaluate_client_internal(client, tick, budget)
    }

    /// Evaluates one client while overriding the tick's byte budget (e.g. from `TokenBucketShaper`).
    pub fn evaluate_client_with_byte_budget(
        &mut self,
        client: PlayerHandle,
        tick: u64,
        byte_budget_override: usize,
    ) -> Result<ClientInterestPlan, InterestError> {
        let mut budget = self
            .clients
            .get(&client)
            .ok_or(InterestError::UnknownClient { client })?
            .observer
            .budget_override
            .unwrap_or(self.config.default_client_budget);
        budget.max_bytes_per_tick = byte_budget_override;
        self.evaluate_client_internal(client, tick, budget)
    }

    /// Evaluates all registered clients in ascending [`PlayerHandle`] order.
    pub fn evaluate_all_clients(&mut self, tick: u64) -> Vec<ClientInterestPlan> {
        let client_handles: Vec<PlayerHandle> = self.clients.keys().copied().collect();
        let mut plans = Vec::with_capacity(client_handles.len());
        for client in client_handles {
            if let Ok(plan) = self.evaluate_client(client, tick) {
                plans.push(plan);
            }
        }
        plans
    }

    /// Resets all tracked entities, clients, and evaluation history for PIE isolation.
    pub fn reset(&mut self) {
        self.entities.clear();
        self.grid_index.clear();
        self.always_relevant_entities.clear();
        self.clients.clear();
        self.last_evaluated_tick = None;
    }

    /// Computes a deterministic BLAKE3 digest of configuration, entities, and all per-client states.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(b"unbound-net-interest-management-v1");
        hash_mode(&mut hasher, self.config.mode);
        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_u64(self.config.max_clients as u64);
        hash_budget(&mut hasher, self.config.default_client_budget);
        hasher.write_u64(self.config.priority_scoring.tier_weights.critical);
        hasher.write_u64(self.config.priority_scoring.tier_weights.reliable);
        hasher.write_u64(self.config.priority_scoring.tier_weights.state_delta);
        hasher.write_u64(self.config.priority_scoring.tier_weights.unreliable);
        hasher.write_u64(self.config.priority_scoring.owner_bonus);
        hasher.write_u64(self.config.priority_scoring.always_relevant_bonus);
        hasher.write_u64(self.config.priority_scoring.proximity_max_bonus);
        hasher.write_u64(self.config.priority_scoring.staleness_weight_per_tick);
        hasher.write_u64(self.config.priority_scoring.max_staleness_bonus);

        match self.last_evaluated_tick {
            Some(t) => {
                hasher.write_bytes(&[1]);
                hasher.write_u64(t);
            }
            None => hasher.write_bytes(&[0]),
        }

        hasher.write_u64(self.entities.len() as u64);
        for ent in self.entities.values() {
            hasher.write_u64(ent.entity_id.0);
            hasher.write_u64(ent.position.x as u64);
            hasher.write_u64(ent.position.y as u64);
            hasher.write_u64(ent.position.z as u64);
            hasher.write_bytes(&[ent.priority as u8]);
            hasher.write_u64(ent.payload_bytes as u64);
            hasher.write_u64(ent.relevance_mask);
            match ent.owner {
                Some(owner) => {
                    hasher.write_bytes(&[1, owner.0]);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_bytes(&[u8::from(ent.always_relevant), u8::from(ent.dirty)]);
        }

        hasher.write_u64(self.clients.len() as u64);
        for (handle, rec) in &self.clients {
            hasher.write_bytes(&[handle.0]);
            hasher.write_u64(rec.observer.position.x as u64);
            hasher.write_u64(rec.observer.position.y as u64);
            hasher.write_u64(rec.observer.position.z as u64);
            hasher.write_u64(rec.observer.interest_mask);
            match rec.observer.budget_override {
                Some(b) => {
                    hasher.write_bytes(&[1]);
                    hash_budget(&mut hasher, b);
                }
                None => hasher.write_bytes(&[0]),
            }
            match rec.observer.mode_override {
                Some(m) => {
                    hasher.write_bytes(&[1]);
                    hash_mode(&mut hasher, m);
                }
                None => hasher.write_bytes(&[0]),
            }
            hasher.write_u64(rec.relevant_set.len() as u64);
            for id in &rec.relevant_set {
                hasher.write_u64(id.0);
            }
            hasher.write_u64(rec.last_replicated_tick.len() as u64);
            for (id, synced_tick) in &rec.last_replicated_tick {
                hasher.write_u64(id.0);
                hasher.write_u64(*synced_tick);
            }
            hasher.write_u64(rec.total_replicated_entities);
            hasher.write_u64(rec.total_replicated_bytes);
            hasher.write_u64(rec.total_deferred_entities);
        }

        hasher.finalize()
    }

    fn remove_from_grid_cell(&mut self, cell: GridCell, entity_id: NetEntityId) {
        let remove_cell = if let Some(bucket) = self.grid_index.get_mut(&cell) {
            bucket.remove(&entity_id);
            bucket.is_empty()
        } else {
            false
        };
        if remove_cell {
            self.grid_index.remove(&cell);
        }
    }

    fn evaluate_client_internal(
        &mut self,
        client: PlayerHandle,
        tick: u64,
        budget: ClientReplicationBudget,
    ) -> Result<ClientInterestPlan, InterestError> {
        let observer = self
            .clients
            .get(&client)
            .ok_or(InterestError::UnknownClient { client })?
            .observer;
        let effective_mode = observer.mode_override.unwrap_or(self.config.mode);

        let mut next_relevant = BTreeSet::new();

        // Determine whether we can accelerate via `self.grid_index` (only when effective mode uses
        // the same cell_size as the maintained grid_index and radius is small enough to iterate).
        let can_use_grid_index = matches!(
            (self.config.mode.grid_cell_size(), effective_mode),
            (
                Some(indexed_cell_size),
                InterestMode::Grid {
                    cell_size,
                    cell_radius,
                } | InterestMode::GridAndDistance {
                    cell_size,
                    cell_radius,
                    ..
                }
            ) if indexed_cell_size == cell_size && cell_radius <= 8
        );

        if can_use_grid_index {
            let (cell_size, cell_radius) = match effective_mode {
                InterestMode::Grid {
                    cell_size,
                    cell_radius,
                }
                | InterestMode::GridAndDistance {
                    cell_size,
                    cell_radius,
                    ..
                } => (cell_size, i64::from(cell_radius)),
                InterestMode::Distance { .. } => unreachable!(),
            };
            let center = observer.position.grid_cell(cell_size);
            for dx in -cell_radius..=cell_radius {
                for dy in -cell_radius..=cell_radius {
                    for dz in -cell_radius..=cell_radius {
                        let cell = GridCell::new(
                            center.x.saturating_add(dx),
                            center.y.saturating_add(dy),
                            center.z.saturating_add(dz),
                        );
                        if let Some(bucket) = self.grid_index.get(&cell) {
                            for &entity_id in bucket {
                                if let Some(ent) = self.entities.get(&entity_id)
                                    && is_entity_relevant_to_observer(
                                        observer,
                                        *ent,
                                        effective_mode,
                                    )
                                {
                                    next_relevant.insert(entity_id);
                                }
                            }
                        }
                    }
                }
            }
            // Include always-relevant entities and entities owned by this client.
            for &entity_id in &self.always_relevant_entities {
                if let Some(ent) = self.entities.get(&entity_id)
                    && (ent.relevance_mask & observer.interest_mask) != 0
                {
                    next_relevant.insert(entity_id);
                }
            }
            for ent in self.entities.values() {
                if ent.owner == Some(client) && (ent.relevance_mask & observer.interest_mask) != 0 {
                    next_relevant.insert(ent.entity_id);
                }
            }
        } else {
            for ent in self.entities.values() {
                if is_entity_relevant_to_observer(observer, *ent, effective_mode) {
                    next_relevant.insert(ent.entity_id);
                }
            }
        }

        let rec = self
            .clients
            .get_mut(&client)
            .ok_or(InterestError::UnknownClient { client })?;

        let entered_entities: Vec<NetEntityId> = next_relevant
            .difference(&rec.relevant_set)
            .copied()
            .collect();
        let exited_entities: Vec<NetEntityId> = rec
            .relevant_set
            .difference(&next_relevant)
            .copied()
            .collect();

        for exited in &exited_entities {
            rec.last_replicated_tick.remove(exited);
        }

        let mut candidates = Vec::with_capacity(next_relevant.len());
        for &entity_id in &next_relevant {
            let Some(ent) = self.entities.get(&entity_id) else {
                continue;
            };
            let newly_entered = !rec.relevant_set.contains(&entity_id);
            if !ent.dirty && !newly_entered {
                continue;
            }
            let dist_sq = observer.position.distance_squared(ent.position);
            let ticks_since_last_sync = rec
                .last_replicated_tick
                .get(&entity_id)
                .map_or(0, |&last_tick| tick.saturating_sub(last_tick));
            let is_owner = ent.owner == Some(client);
            let score = compute_priority_score(
                &self.config.priority_scoring,
                effective_mode,
                observer.position,
                *ent,
                dist_sq,
                ticks_since_last_sync,
                is_owner,
            );
            let wire_bytes = budget
                .per_entity_header_bytes
                .saturating_add(ent.payload_bytes);
            candidates.push(EntityReplicationCandidate {
                entity_id,
                priority: ent.priority,
                wire_bytes,
                distance_squared: dist_sq,
                ticks_since_last_sync,
                effective_score: score,
                is_owner,
                always_relevant: ent.always_relevant,
            });
        }

        // Strict total order:
        // 1. effective_score DESC
        // 2. priority tier DESC
        // 3. distance_squared ASC
        // 4. entity_id ASC
        candidates.sort_by(|a, b| {
            b.effective_score
                .cmp(&a.effective_score)
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| a.distance_squared.cmp(&b.distance_squared))
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });

        let mut selected = Vec::new();
        let mut deferred = Vec::new();
        let mut used_bytes = 0_usize;

        for cand in candidates {
            if selected.len() >= budget.max_entities_per_tick {
                deferred.push(DeferredEntity {
                    entity_id: cand.entity_id,
                    effective_score: cand.effective_score,
                    wire_bytes: cand.wire_bytes,
                    reason: DeferredReason::EntityCountLimitReached,
                });
                continue;
            }
            if used_bytes.saturating_add(cand.wire_bytes) <= budget.max_bytes_per_tick {
                used_bytes = used_bytes.saturating_add(cand.wire_bytes);
                rec.last_replicated_tick.insert(cand.entity_id, tick);
                selected.push(cand);
            } else {
                deferred.push(DeferredEntity {
                    entity_id: cand.entity_id,
                    effective_score: cand.effective_score,
                    wire_bytes: cand.wire_bytes,
                    reason: DeferredReason::ByteBudgetExceeded,
                });
            }
        }

        let total_relevant_entities = next_relevant.len();
        rec.relevant_set = next_relevant;
        rec.total_replicated_entities = rec
            .total_replicated_entities
            .saturating_add(selected.len() as u64);
        rec.total_replicated_bytes = rec.total_replicated_bytes.saturating_add(used_bytes as u64);
        rec.total_deferred_entities = rec
            .total_deferred_entities
            .saturating_add(deferred.len() as u64);

        self.last_evaluated_tick = Some(tick);

        Ok(ClientInterestPlan {
            client,
            tick,
            selected,
            deferred,
            entered_entities,
            exited_entities,
            total_relevant_entities,
            total_selected_bytes: used_bytes,
            remaining_byte_budget: budget.max_bytes_per_tick.saturating_sub(used_bytes),
        })
    }
}

#[must_use]
const fn is_entity_relevant_to_observer(
    observer: ClientInterestObserver,
    entity: EntityInterestState,
    mode: InterestMode,
) -> bool {
    if (entity.relevance_mask & observer.interest_mask) == 0 {
        return false;
    }
    if entity.always_relevant {
        return true;
    }
    if let Some(owner) = entity.owner
        && owner.0 == observer.client.0
    {
        return true;
    }
    mode.is_spatially_relevant(observer.position, entity.position)
}

#[must_use]
fn compute_priority_score(
    scoring: &ReplicationPriorityConfig,
    mode: InterestMode,
    observer_pos: QuantizedPosition,
    entity: EntityInterestState,
    dist_sq: u128,
    ticks_since_last_sync: u64,
    is_owner: bool,
) -> u64 {
    let base = scoring.tier_weights.weight_for(entity.priority);
    let owner_bonus = if is_owner { scoring.owner_bonus } else { 0 };
    let always_bonus = if entity.always_relevant {
        scoring.always_relevant_bonus
    } else {
        0
    };
    let proximity_bonus = compute_proximity_bonus(
        scoring.proximity_max_bonus,
        mode,
        observer_pos,
        entity.position,
        dist_sq,
    );
    let staleness_bonus = ticks_since_last_sync
        .saturating_mul(scoring.staleness_weight_per_tick)
        .min(scoring.max_staleness_bonus);

    base.saturating_add(owner_bonus)
        .saturating_add(always_bonus)
        .saturating_add(proximity_bonus)
        .saturating_add(staleness_bonus)
}

#[must_use]
fn compute_proximity_bonus(
    max_bonus: u64,
    mode: InterestMode,
    observer_pos: QuantizedPosition,
    entity_pos: QuantizedPosition,
    dist_sq: u128,
) -> u64 {
    if max_bonus == 0 {
        return 0;
    }
    match mode {
        InterestMode::Distance { max_distance }
        | InterestMode::GridAndDistance { max_distance, .. } => {
            if max_distance == 0 {
                return if dist_sq == 0 { max_bonus } else { 0 };
            }
            let max_sq = u128::from(max_distance).saturating_mul(u128::from(max_distance));
            if dist_sq >= max_sq {
                return 0;
            }
            let remaining = max_sq.saturating_sub(dist_sq);
            ((u128::from(max_bonus).saturating_mul(remaining)) / max_sq) as u64
        }
        InterestMode::Grid {
            cell_size,
            cell_radius,
        } => {
            let obs_cell = observer_pos.grid_cell(cell_size);
            let ent_cell = entity_pos.grid_cell(cell_size);
            let cell_dist = obs_cell.chebyshev_distance(ent_cell);
            let denom = u128::from(cell_radius).saturating_add(1);
            if cell_dist >= denom {
                return 0;
            }
            let remaining = denom.saturating_sub(cell_dist);
            ((u128::from(max_bonus).saturating_mul(remaining)) / denom) as u64
        }
    }
}

fn hash_mode(hasher: &mut Blake3Hasher, mode: InterestMode) {
    hasher.write_bytes(&[mode.tag()]);
    match mode {
        InterestMode::Grid {
            cell_size,
            cell_radius,
        } => {
            hasher.write_u64(cell_size as u64);
            hasher.write_u32(cell_radius);
        }
        InterestMode::Distance { max_distance } => {
            hasher.write_u64(max_distance);
        }
        InterestMode::GridAndDistance {
            cell_size,
            cell_radius,
            max_distance,
        } => {
            hasher.write_u64(cell_size as u64);
            hasher.write_u32(cell_radius);
            hasher.write_u64(max_distance);
        }
    }
}

fn hash_budget(hasher: &mut Blake3Hasher, budget: ClientReplicationBudget) {
    hasher.write_u64(budget.max_bytes_per_tick as u64);
    hasher.write_u64(budget.max_entities_per_tick as u64);
    hasher.write_u64(budget.per_entity_header_bytes as u64);
}

#[cfg(test)]
mod tests {
    use super::{
        ClientInterestObserver, ClientReplicationBudget, DeferredReason, EntityInterestState,
        GridCell, InterestConfig, InterestError, InterestManager, InterestMode, NetEntityId,
        QuantizedPosition, ReplicationPriorityConfig,
    };
    use crate::bandwidth_shaper::{PacketPriority, PriorityWeights};
    use crate::types::PlayerHandle;

    #[test]
    fn config_validation_rejects_invalid_fields() {
        let bad_cell = InterestConfig {
            mode: InterestMode::Grid {
                cell_size: 0,
                cell_radius: 1,
            },
            ..InterestConfig::default()
        };
        assert!(matches!(
            InterestManager::new(bad_cell),
            Err(InterestError::InvalidConfig {
                field: "mode.cell_size",
                ..
            })
        ));

        let bad_budget = InterestConfig {
            default_client_budget: ClientReplicationBudget {
                max_bytes_per_tick: 64,
                max_entities_per_tick: 4,
                per_entity_header_bytes: 64,
            },
            ..InterestConfig::default()
        };
        assert!(matches!(
            InterestManager::new(bad_budget),
            Err(InterestError::InvalidConfig {
                field: "budget.per_entity_header_bytes",
                ..
            })
        ));

        let bad_weights = InterestConfig {
            priority_scoring: ReplicationPriorityConfig {
                tier_weights: PriorityWeights {
                    critical: 100,
                    reliable: 200,
                    state_delta: 150,
                    unreliable: 50,
                },
                ..ReplicationPriorityConfig::default()
            },
            ..InterestConfig::default()
        };
        assert!(matches!(
            InterestManager::new(bad_weights),
            Err(InterestError::InvalidConfig {
                field: "priority_scoring.tier_weights",
                ..
            })
        ));
    }

    #[test]
    fn quantized_position_grid_cell_handles_negative_coordinates_deterministically() {
        assert_eq!(
            QuantizedPosition::new(-1, -1000, -1001).grid_cell(1000),
            GridCell::new(-1, -1, -2)
        );
        assert_eq!(
            QuantizedPosition::new(0, 999, 1000).grid_cell(1000),
            GridCell::new(0, 0, 1)
        );
        let extreme_a = QuantizedPosition::new(i64::MIN, 0, 0);
        let extreme_b = QuantizedPosition::new(i64::MAX, 0, 0);
        assert!(extreme_a.distance_squared(extreme_b) > 0);
    }

    #[test]
    fn empty_world_and_empty_clients_behave_cleanly() {
        let mut mgr = InterestManager::new(InterestConfig::default()).unwrap();
        assert!(mgr.evaluate_all_clients(0).is_empty());
        assert!(matches!(
            mgr.evaluate_client(PlayerHandle(0), 0),
            Err(InterestError::UnknownClient { .. })
        ));

        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(0),
            QuantizedPosition::default(),
        ))
        .unwrap();
        let plan = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
        assert!(plan.selected.is_empty());
        assert!(plan.deferred.is_empty());
        assert!(plan.entered_entities.is_empty());
        assert!(plan.exited_entities.is_empty());
        assert_eq!(plan.total_relevant_entities, 0);
        assert_eq!(plan.total_selected_bytes, 0);
        assert_eq!(
            plan.remaining_byte_budget,
            InterestConfig::default()
                .default_client_budget
                .max_bytes_per_tick
        );
    }

    #[test]
    fn distance_threshold_boundary_is_inclusive_and_exact() {
        let cfg = InterestConfig {
            mode: InterestMode::Distance { max_distance: 100 },
            ..InterestConfig::default()
        };
        let mut mgr = InterestManager::new(cfg).unwrap();
        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(0),
            QuantizedPosition::new(0, 0, 0),
        ))
        .unwrap();

        // Exact boundary: 60^2 + 80^2 = 100^2 (included).
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(1),
            QuantizedPosition::new(60, 80, 0),
            PacketPriority::StateDelta,
            32,
        ))
        .unwrap();
        // Just outside boundary: 60^2 + 81^2 = 10161 > 10000 (excluded).
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(2),
            QuantizedPosition::new(60, 81, 0),
            PacketPriority::StateDelta,
            32,
        ))
        .unwrap();

        let plan = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
        let selected_ids: Vec<NetEntityId> = plan.selected.iter().map(|c| c.entity_id).collect();
        assert_eq!(selected_ids, vec![NetEntityId(1)]);
        assert_eq!(plan.entered_entities, vec![NetEntityId(1)]);
    }

    #[test]
    fn grid_cell_boundary_is_inclusive_across_negative_cells() {
        let cfg = InterestConfig {
            mode: InterestMode::Grid {
                cell_size: 100,
                cell_radius: 1,
            },
            ..InterestConfig::default()
        };
        let mut mgr = InterestManager::new(cfg).unwrap();
        // Observer in cell (0, 0, 0)
        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(0),
            QuantizedPosition::new(10, 10, 0),
        ))
        .unwrap();

        // Cell (-1, 1, 0) -> Chebyshev distance 1 (included)
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(10),
            QuantizedPosition::new(-1, 150, 0),
            PacketPriority::StateDelta,
            24,
        ))
        .unwrap();
        // Cell (-2, 0, 0) -> Chebyshev distance 2 (excluded)
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(11),
            QuantizedPosition::new(-101, 0, 0),
            PacketPriority::StateDelta,
            24,
        ))
        .unwrap();

        let plan = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
        let selected_ids: Vec<NetEntityId> = plan.selected.iter().map(|c| c.entity_id).collect();
        assert_eq!(selected_ids, vec![NetEntityId(10)]);
    }

    #[test]
    fn tie_breaking_is_strictly_deterministic_independent_of_insertion_order() {
        let cfg = InterestConfig {
            mode: InterestMode::Distance { max_distance: 500 },
            ..InterestConfig::default()
        };
        let mut mgr_a = InterestManager::new(cfg).unwrap();
        let mut mgr_b = InterestManager::new(cfg).unwrap();

        let obs = ClientInterestObserver::new(PlayerHandle(0), QuantizedPosition::new(0, 0, 0));
        mgr_a.upsert_client(obs).unwrap();
        mgr_b.upsert_client(obs).unwrap();

        let entities = [
            EntityInterestState::new(
                NetEntityId(42),
                QuantizedPosition::new(100, 0, 0),
                PacketPriority::Reliable,
                40,
            ),
            EntityInterestState::new(
                NetEntityId(7),
                QuantizedPosition::new(100, 0, 0),
                PacketPriority::Reliable,
                40,
            ),
            EntityInterestState::new(
                NetEntityId(19),
                QuantizedPosition::new(100, 0, 0),
                PacketPriority::Reliable,
                40,
            ),
        ];

        for ent in entities {
            mgr_a.upsert_entity(ent).unwrap();
        }
        for ent in entities.into_iter().rev() {
            mgr_b.upsert_entity(ent).unwrap();
        }

        let plan_a = mgr_a.evaluate_client(PlayerHandle(0), 1).unwrap();
        let plan_b = mgr_b.evaluate_client(PlayerHandle(0), 1).unwrap();

        assert_eq!(plan_a, plan_b);
        assert_eq!(mgr_a.state_hash(), mgr_b.state_hash());
        let ids: Vec<NetEntityId> = plan_a.selected.iter().map(|c| c.entity_id).collect();
        assert_eq!(ids, vec![NetEntityId(7), NetEntityId(19), NetEntityId(42)]);
    }

    #[test]
    fn budget_pruning_respects_bytes_and_entity_count_caps() {
        let cfg = InterestConfig {
            mode: InterestMode::Distance { max_distance: 500 },
            default_client_budget: ClientReplicationBudget {
                max_bytes_per_tick: 120,
                max_entities_per_tick: 2,
                per_entity_header_bytes: 10,
            },
            ..InterestConfig::default()
        };
        let mut mgr = InterestManager::new(cfg).unwrap();
        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(0),
            QuantizedPosition::new(0, 0, 0),
        ))
        .unwrap();

        // Critical: 70 + 10 = 80 bytes -> fits (used 80)
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(1),
            QuantizedPosition::new(10, 0, 0),
            PacketPriority::Critical,
            70,
        ))
        .unwrap();
        // Reliable: 60 + 10 = 70 bytes -> exceeds remaining 40 bytes -> ByteBudgetExceeded
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(2),
            QuantizedPosition::new(10, 0, 0),
            PacketPriority::Reliable,
            60,
        ))
        .unwrap();
        // StateDelta: 30 + 10 = 40 bytes -> fits (used 120, count = 2)
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(3),
            QuantizedPosition::new(10, 0, 0),
            PacketPriority::StateDelta,
            30,
        ))
        .unwrap();
        // Unreliable: 5 + 10 = 15 bytes -> entity count cap reached -> EntityCountLimitReached
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(4),
            QuantizedPosition::new(10, 0, 0),
            PacketPriority::Unreliable,
            5,
        ))
        .unwrap();

        let plan = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
        let selected_ids: Vec<NetEntityId> = plan.selected.iter().map(|c| c.entity_id).collect();
        assert_eq!(selected_ids, vec![NetEntityId(1), NetEntityId(3)]);
        assert_eq!(plan.total_selected_bytes, 120);
        assert_eq!(plan.remaining_byte_budget, 0);
        assert_eq!(plan.deferred.len(), 2);
        assert_eq!(plan.deferred[0].entity_id, NetEntityId(2));
        assert_eq!(plan.deferred[0].reason, DeferredReason::ByteBudgetExceeded);
        assert_eq!(plan.deferred[1].entity_id, NetEntityId(4));
        assert_eq!(
            plan.deferred[1].reason,
            DeferredReason::EntityCountLimitReached
        );
    }

    #[test]
    fn reset_restores_initial_state_hash() {
        let mut mgr = InterestManager::new(InterestConfig::default()).unwrap();
        let initial_hash = mgr.state_hash();

        mgr.upsert_client(ClientInterestObserver::new(
            PlayerHandle(0),
            QuantizedPosition::new(0, 0, 0),
        ))
        .unwrap();
        mgr.upsert_entity(EntityInterestState::new(
            NetEntityId(1),
            QuantizedPosition::new(10, 0, 0),
            PacketPriority::Critical,
            64,
        ))
        .unwrap();
        let _ = mgr.evaluate_client(PlayerHandle(0), 1).unwrap();
        assert_ne!(mgr.state_hash(), initial_hash);

        mgr.reset();
        assert_eq!(mgr.state_hash(), initial_hash);
        assert_eq!(mgr.entity_count(), 0);
        assert_eq!(mgr.client_count(), 0);
    }
}
