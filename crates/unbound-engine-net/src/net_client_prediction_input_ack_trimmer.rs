use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

/// Domain separator for deterministic `blake3` state digests of
/// [`NetClientPredictionInputAckTrimmer`].
pub const NET_CLIENT_PREDICTION_INPUT_ACK_TRIMMER_HASH_DOMAIN: &[u8] =
    b"unbound-engine-net::net_client_prediction_input_ack_trimmer::v1";

/// Default maximum number of predicted entities tracked concurrently.
pub const DEFAULT_INPUT_ACK_MAX_ENTITIES: usize = 256;

/// Hard upper bound for configured entity capacity.
pub const MAX_ALLOWED_INPUT_ACK_ENTITIES: usize = 4_096;

/// Default maximum number of unacknowledged predicted inputs retained per entity.
pub const DEFAULT_MAX_UNACKED_INPUTS_PER_ENTITY: usize = 128;

/// Hard upper bound for configured per-entity unacknowledged input window depth.
pub const MAX_ALLOWED_UNACKED_INPUTS_PER_ENTITY: usize = 4_096;

/// Default maximum unacknowledged payload bytes retained per entity (16 KiB).
pub const DEFAULT_MAX_UNACKED_BYTES_PER_ENTITY: usize = 16 * 1024;

/// Hard upper bound for configured per-entity unacknowledged byte budget (4 MiB).
pub const MAX_ALLOWED_UNACKED_BYTES_PER_ENTITY: usize = 4 * 1024 * 1024;

/// Default maximum total unacknowledged payload bytes across all entities (1 MiB).
pub const DEFAULT_MAX_TOTAL_UNACKED_BYTES: usize = 1024 * 1024;

/// Hard upper bound for configured global unacknowledged byte budget (64 MiB).
pub const MAX_ALLOWED_TOTAL_UNACKED_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum byte size allowed for a single predicted input payload.
pub const DEFAULT_MAX_SINGLE_INPUT_BYTES: usize = 512;

/// Hard upper bound for a single predicted input payload (64 KiB).
pub const MAX_ALLOWED_SINGLE_INPUT_BYTES: usize = 65_536;

/// Strongly typed entity identifier for [`NetClientPredictionInputAckTrimmer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PredictionEntityId(pub u64);

impl PredictionEntityId {
    /// Creates a new [`PredictionEntityId`] from a raw `u64`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the underlying raw `u64` identifier.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl From<u64> for PredictionEntityId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl fmt::Display for PredictionEntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "entity#{}", self.0)
    }
}

/// Errors produced by [`NetClientPredictionInputAckTrimmer`] configuration and operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputAckTrimmerError {
    /// Configuration parameter is out of allowed bounds or inconsistent.
    InvalidConfig {
        field: &'static str,
        reason: &'static str,
    },
    /// Attempted to register an entity that is already tracked.
    EntityAlreadyRegistered { entity_id: PredictionEntityId },
    /// Attempted to operate on an unregistered entity.
    EntityNotFound { entity_id: PredictionEntityId },
    /// Registering another entity would exceed `max_entities`.
    EntityCapacityExceeded {
        entity_id: PredictionEntityId,
        max_entities: usize,
    },
    /// Input sequence number is invalid (e.g., zero).
    InvalidInputSequence {
        entity_id: PredictionEntityId,
        input_seq: u64,
        reason: &'static str,
    },
    /// Input sequence number is not strictly greater than the last enqueued sequence.
    NonMonotonicInputSequence {
        entity_id: PredictionEntityId,
        input_seq: u64,
        last_enqueued_seq: u64,
    },
    /// Input simulation tick regressed below the last enqueued tick for this entity.
    NonMonotonicInputTick {
        entity_id: PredictionEntityId,
        sim_tick: u64,
        last_enqueued_tick: u64,
    },
    /// Input sequence number has already been acknowledged by the authoritative server.
    InputAlreadyAcked {
        entity_id: PredictionEntityId,
        input_seq: u64,
        last_acked_seq: u64,
    },
    /// Single input payload exceeds `max_single_input_bytes`.
    InputPayloadTooLarge {
        entity_id: PredictionEntityId,
        payload_bytes: usize,
        max_single_input_bytes: usize,
    },
}

impl fmt::Display for InputAckTrimmerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig { field, reason } => {
                write!(
                    f,
                    "invalid input ack trimmer config field `{field}`: {reason}"
                )
            }
            Self::EntityAlreadyRegistered { entity_id } => {
                write!(f, "{entity_id} is already registered")
            }
            Self::EntityNotFound { entity_id } => write!(f, "{entity_id} is not registered"),
            Self::EntityCapacityExceeded {
                entity_id,
                max_entities,
            } => write!(
                f,
                "cannot register {entity_id}: max_entities={max_entities} reached"
            ),
            Self::InvalidInputSequence {
                entity_id,
                input_seq,
                reason,
            } => write!(
                f,
                "invalid input sequence {input_seq} for {entity_id}: {reason}"
            ),
            Self::NonMonotonicInputSequence {
                entity_id,
                input_seq,
                last_enqueued_seq,
            } => write!(
                f,
                "non-monotonic input sequence {input_seq} for {entity_id} (last_enqueued_seq={last_enqueued_seq})"
            ),
            Self::NonMonotonicInputTick {
                entity_id,
                sim_tick,
                last_enqueued_tick,
            } => write!(
                f,
                "non-monotonic input tick {sim_tick} for {entity_id} (last_enqueued_tick={last_enqueued_tick})"
            ),
            Self::InputAlreadyAcked {
                entity_id,
                input_seq,
                last_acked_seq,
            } => write!(
                f,
                "input sequence {input_seq} for {entity_id} is already acknowledged (last_acked_seq={last_acked_seq})"
            ),
            Self::InputPayloadTooLarge {
                entity_id,
                payload_bytes,
                max_single_input_bytes,
            } => write!(
                f,
                "input payload of {payload_bytes} bytes for {entity_id} exceeds max_single_input_bytes={max_single_input_bytes}"
            ),
        }
    }
}

impl Error for InputAckTrimmerError {}

/// Pure-integer configuration for [`NetClientPredictionInputAckTrimmer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputAckTrimmerConfig {
    /// Maximum number of predicted entities tracked simultaneously.
    pub max_entities: usize,
    /// Maximum unacknowledged input frames retained per entity before oldest eviction.
    pub max_unacked_inputs_per_entity: usize,
    /// Maximum unacknowledged payload bytes retained per entity before oldest eviction.
    pub max_unacked_bytes_per_entity: usize,
    /// Maximum total unacknowledged payload bytes across all entities before global eviction.
    pub max_total_unacked_bytes: usize,
    /// Maximum payload byte length allowed for a single input entry.
    pub max_single_input_bytes: usize,
}

impl Default for InputAckTrimmerConfig {
    fn default() -> Self {
        Self {
            max_entities: DEFAULT_INPUT_ACK_MAX_ENTITIES,
            max_unacked_inputs_per_entity: DEFAULT_MAX_UNACKED_INPUTS_PER_ENTITY,
            max_unacked_bytes_per_entity: DEFAULT_MAX_UNACKED_BYTES_PER_ENTITY,
            max_total_unacked_bytes: DEFAULT_MAX_TOTAL_UNACKED_BYTES,
            max_single_input_bytes: DEFAULT_MAX_SINGLE_INPUT_BYTES,
        }
    }
}

impl InputAckTrimmerConfig {
    /// Validates all integer capacity bounds and cross-field invariants.
    pub fn validate(&self) -> Result<(), InputAckTrimmerError> {
        if self.max_entities == 0 || self.max_entities > MAX_ALLOWED_INPUT_ACK_ENTITIES {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_entities",
                reason: "must be in 1..=MAX_ALLOWED_INPUT_ACK_ENTITIES",
            });
        }
        if self.max_unacked_inputs_per_entity == 0
            || self.max_unacked_inputs_per_entity > MAX_ALLOWED_UNACKED_INPUTS_PER_ENTITY
        {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_unacked_inputs_per_entity",
                reason: "must be in 1..=MAX_ALLOWED_UNACKED_INPUTS_PER_ENTITY",
            });
        }
        if self.max_unacked_bytes_per_entity == 0
            || self.max_unacked_bytes_per_entity > MAX_ALLOWED_UNACKED_BYTES_PER_ENTITY
        {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_unacked_bytes_per_entity",
                reason: "must be in 1..=MAX_ALLOWED_UNACKED_BYTES_PER_ENTITY",
            });
        }
        if self.max_total_unacked_bytes == 0
            || self.max_total_unacked_bytes > MAX_ALLOWED_TOTAL_UNACKED_BYTES
        {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_total_unacked_bytes",
                reason: "must be in 1..=MAX_ALLOWED_TOTAL_UNACKED_BYTES",
            });
        }
        if self.max_single_input_bytes == 0
            || self.max_single_input_bytes > MAX_ALLOWED_SINGLE_INPUT_BYTES
        {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_single_input_bytes",
                reason: "must be in 1..=MAX_ALLOWED_SINGLE_INPUT_BYTES",
            });
        }
        if self.max_single_input_bytes > self.max_unacked_bytes_per_entity {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_single_input_bytes",
                reason: "must be <= max_unacked_bytes_per_entity",
            });
        }
        if self.max_unacked_bytes_per_entity > self.max_total_unacked_bytes {
            return Err(InputAckTrimmerError::InvalidConfig {
                field: "max_unacked_bytes_per_entity",
                reason: "must be <= max_total_unacked_bytes",
            });
        }
        Ok(())
    }
}

/// Single buffered client-predicted input record awaiting server acknowledgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PredictedInputEntry {
    /// Strictly monotonic 1-based input sequence number assigned by the client.
    pub input_seq: u64,
    /// Client simulation tick associated with this predicted input.
    pub sim_tick: u64,
    /// Deterministic serialized input payload bytes.
    pub payload: Vec<u8>,
}

impl PredictedInputEntry {
    /// Returns the byte size of `payload`.
    #[must_use]
    pub fn payload_bytes(&self) -> usize {
        self.payload.len()
    }
}

/// Reason why a buffered unacknowledged input was evicted prior to server ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InputEvictionReason {
    /// Per-entity unacknowledged frame depth limit was exceeded.
    EntityDepthLimit,
    /// Per-entity unacknowledged byte budget was exceeded.
    EntityByteBudget,
    /// Global unacknowledged byte budget across all entities was exceeded.
    GlobalByteBudget,
}

/// Record describing a single unacknowledged input evicted due to overflow protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvictedInputRecord {
    /// Entity whose buffered input was evicted.
    pub entity_id: PredictionEntityId,
    /// Sequence number of the evicted input.
    pub input_seq: u64,
    /// Simulation tick of the evicted input.
    pub sim_tick: u64,
    /// Payload byte length released by eviction.
    pub payload_bytes: usize,
    /// Budget or depth limit that triggered eviction.
    pub reason: InputEvictionReason,
}

/// Deterministic summary returned when enqueueing a new predicted input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEnqueueOutcome {
    pub entity_id: PredictionEntityId,
    pub input_seq: u64,
    pub sim_tick: u64,
    pub payload_bytes: usize,
    /// Entries evicted (in deterministic eviction order) to satisfy depth and byte budgets.
    pub evicted: Vec<EvictedInputRecord>,
    /// Total bytes released by eviction during this enqueue.
    pub evicted_bytes: usize,
    /// Entity's unacknowledged input count after enqueue.
    pub entity_unacked_count: usize,
    /// Entity's unacknowledged payload bytes after enqueue.
    pub entity_unacked_bytes: usize,
    /// Global unacknowledged payload bytes across all entities after enqueue.
    pub total_unacked_bytes: usize,
}

/// Disposition of an incoming authoritative server ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AckTrimDisposition {
    /// Server ACK strictly advanced the entity's acknowledged watermark.
    Advanced,
    /// Server ACK matched the already-recorded acknowledged watermark (idempotent no-op).
    DuplicateIgnored,
    /// Server ACK was older than the recorded watermark or zero (idempotent no-op).
    StaleIgnored,
}

/// Deterministic summary returned when applying an authoritative server ACK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckTrimOutcome {
    pub entity_id: PredictionEntityId,
    pub disposition: AckTrimDisposition,
    pub ack_seq: u64,
    pub ack_tick: Option<u64>,
    pub previous_acked_seq: Option<u64>,
    pub latest_acked_seq: Option<u64>,
    /// Number of buffered inputs trimmed (`input_seq <= ack_seq`).
    pub trimmed_count: usize,
    /// Total payload bytes freed by trimming.
    pub trimmed_bytes: usize,
    /// Remaining unacknowledged input count for this entity.
    pub remaining_unacked_count: usize,
    /// Remaining unacknowledged payload bytes for this entity.
    pub remaining_unacked_bytes: usize,
}

/// Read-only point-in-time snapshot of a single entity's prediction input buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityInputBufferSnapshot {
    pub entity_id: PredictionEntityId,
    pub last_enqueued_seq: Option<u64>,
    pub last_enqueued_tick: Option<u64>,
    pub last_acked_seq: Option<u64>,
    pub last_acked_tick: Option<u64>,
    pub oldest_unacked_seq: Option<u64>,
    pub oldest_unacked_tick: Option<u64>,
    pub newest_unacked_seq: Option<u64>,
    pub newest_unacked_tick: Option<u64>,
    pub unacked_count: usize,
    pub unacked_bytes: usize,
    pub peak_unacked_count: usize,
    pub peak_unacked_bytes: usize,
    pub total_enqueued: u64,
    pub total_trimmed: u64,
    pub total_trimmed_bytes: u64,
    pub total_evicted: u64,
    pub total_evicted_bytes: u64,
    pub total_evicted_depth: u64,
    pub total_evicted_entity_bytes: u64,
    pub total_evicted_global_bytes: u64,
    pub total_acks_advanced: u64,
    pub total_duplicate_acks: u64,
    pub total_stale_acks: u64,
}

/// Read-only global diagnostics across all entities in [`NetClientPredictionInputAckTrimmer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputAckTrimmerGlobalTelemetry {
    pub entity_count: usize,
    pub active_unacked_entity_count: usize,
    pub total_unacked_inputs: usize,
    pub total_unacked_bytes: usize,
    pub peak_total_unacked_bytes: usize,
    pub total_enqueued: u64,
    pub total_trimmed: u64,
    pub total_trimmed_bytes: u64,
    pub total_evicted: u64,
    pub total_evicted_bytes: u64,
    pub total_evicted_depth: u64,
    pub total_evicted_entity_bytes: u64,
    pub total_evicted_global_bytes: u64,
    pub total_acks_advanced: u64,
    pub total_duplicate_acks: u64,
    pub total_stale_acks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EntityInputBufferState {
    pending: BTreeMap<u64, PredictedInputEntry>,
    unacked_bytes: usize,
    peak_unacked_count: usize,
    peak_unacked_bytes: usize,
    last_enqueued_seq: Option<u64>,
    last_enqueued_tick: Option<u64>,
    last_acked_seq: Option<u64>,
    last_acked_tick: Option<u64>,
    total_enqueued: u64,
    total_trimmed: u64,
    total_trimmed_bytes: u64,
    total_evicted: u64,
    total_evicted_bytes: u64,
    total_evicted_depth: u64,
    total_evicted_entity_bytes: u64,
    total_evicted_global_bytes: u64,
    total_acks_advanced: u64,
    total_duplicate_acks: u64,
    total_stale_acks: u64,
}

impl EntityInputBufferState {
    fn new() -> Self {
        Self {
            pending: BTreeMap::new(),
            unacked_bytes: 0,
            peak_unacked_count: 0,
            peak_unacked_bytes: 0,
            last_enqueued_seq: None,
            last_enqueued_tick: None,
            last_acked_seq: None,
            last_acked_tick: None,
            total_enqueued: 0,
            total_trimmed: 0,
            total_trimmed_bytes: 0,
            total_evicted: 0,
            total_evicted_bytes: 0,
            total_evicted_depth: 0,
            total_evicted_entity_bytes: 0,
            total_evicted_global_bytes: 0,
            total_acks_advanced: 0,
            total_duplicate_acks: 0,
            total_stale_acks: 0,
        }
    }

    fn record_eviction(&mut self, bytes: usize, reason: InputEvictionReason) {
        self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
        self.total_evicted = self.total_evicted.saturating_add(1);
        self.total_evicted_bytes = self.total_evicted_bytes.saturating_add(bytes as u64);
        match reason {
            InputEvictionReason::EntityDepthLimit => {
                self.total_evicted_depth = self.total_evicted_depth.saturating_add(1);
            }
            InputEvictionReason::EntityByteBudget => {
                self.total_evicted_entity_bytes = self.total_evicted_entity_bytes.saturating_add(1);
            }
            InputEvictionReason::GlobalByteBudget => {
                self.total_evicted_global_bytes = self.total_evicted_global_bytes.saturating_add(1);
            }
        }
    }

    #[must_use]
    fn snapshot(&self, entity_id: PredictionEntityId) -> EntityInputBufferSnapshot {
        let oldest = self.pending.first_key_value().map(|(_, entry)| entry);
        let newest = self.pending.last_key_value().map(|(_, entry)| entry);
        EntityInputBufferSnapshot {
            entity_id,
            last_enqueued_seq: self.last_enqueued_seq,
            last_enqueued_tick: self.last_enqueued_tick,
            last_acked_seq: self.last_acked_seq,
            last_acked_tick: self.last_acked_tick,
            oldest_unacked_seq: oldest.map(|e| e.input_seq),
            oldest_unacked_tick: oldest.map(|e| e.sim_tick),
            newest_unacked_seq: newest.map(|e| e.input_seq),
            newest_unacked_tick: newest.map(|e| e.sim_tick),
            unacked_count: self.pending.len(),
            unacked_bytes: self.unacked_bytes,
            peak_unacked_count: self.peak_unacked_count,
            peak_unacked_bytes: self.peak_unacked_bytes,
            total_enqueued: self.total_enqueued,
            total_trimmed: self.total_trimmed,
            total_trimmed_bytes: self.total_trimmed_bytes,
            total_evicted: self.total_evicted,
            total_evicted_bytes: self.total_evicted_bytes,
            total_evicted_depth: self.total_evicted_depth,
            total_evicted_entity_bytes: self.total_evicted_entity_bytes,
            total_evicted_global_bytes: self.total_evicted_global_bytes,
            total_acks_advanced: self.total_acks_advanced,
            total_duplicate_acks: self.total_duplicate_acks,
            total_stale_acks: self.total_stale_acks,
        }
    }
}

#[derive(Debug, Clone)]
struct InputAckTrimmerPieSnapshot {
    config: InputAckTrimmerConfig,
    entities: BTreeMap<PredictionEntityId, EntityInputBufferState>,
    total_unacked_bytes: usize,
    peak_total_unacked_bytes: usize,
}

/// Pure-integer, deterministic multi-entity client prediction input ACK trimmer and rollback
/// replay window manager.
///
/// Manages per-entity unacknowledged predicted inputs with monotonic sequence validation,
/// authoritative server ACK advancement (idempotently ignoring duplicate/stale ACKs), exact
/// acknowledged-input trimming, per-entity depth & byte budget overflow eviction, global byte
/// budget eviction, rollback replay slicing by target tick, domain-separated `blake3` state
/// digests, and full [`PieParticipant`] snapshot/rollback support.
#[derive(Debug, Clone, Default)]
pub struct NetClientPredictionInputAckTrimmer {
    config: InputAckTrimmerConfig,
    entities: BTreeMap<PredictionEntityId, EntityInputBufferState>,
    total_unacked_bytes: usize,
    peak_total_unacked_bytes: usize,
    pie_snapshot: Option<Box<InputAckTrimmerPieSnapshot>>,
}

impl NetClientPredictionInputAckTrimmer {
    /// Creates a new trimmer with the validated `config`.
    pub fn new(config: InputAckTrimmerConfig) -> Result<Self, InputAckTrimmerError> {
        config.validate()?;
        Ok(Self {
            config,
            entities: BTreeMap::new(),
            total_unacked_bytes: 0,
            peak_total_unacked_bytes: 0,
            pie_snapshot: None,
        })
    }

    /// Returns the active configuration.
    #[must_use]
    pub const fn config(&self) -> InputAckTrimmerConfig {
        self.config
    }

    /// Registers a new predicted entity buffer.
    pub fn register_entity(
        &mut self,
        entity_id: PredictionEntityId,
    ) -> Result<(), InputAckTrimmerError> {
        if self.entities.contains_key(&entity_id) {
            return Err(InputAckTrimmerError::EntityAlreadyRegistered { entity_id });
        }
        if self.entities.len() >= self.config.max_entities {
            return Err(InputAckTrimmerError::EntityCapacityExceeded {
                entity_id,
                max_entities: self.config.max_entities,
            });
        }
        self.entities
            .insert(entity_id, EntityInputBufferState::new());
        Ok(())
    }

    /// Removes an entity buffer and releases its buffered bytes from the global total.
    /// Returns `true` if the entity existed.
    pub fn unregister_entity(&mut self, entity_id: PredictionEntityId) -> bool {
        if let Some(removed) = self.entities.remove(&entity_id) {
            self.total_unacked_bytes = self
                .total_unacked_bytes
                .saturating_sub(removed.unacked_bytes);
            true
        } else {
            false
        }
    }

    /// Returns `true` if `entity_id` is currently registered.
    #[must_use]
    pub fn has_entity(&self, entity_id: PredictionEntityId) -> bool {
        self.entities.contains_key(&entity_id)
    }

    /// Returns the number of registered entities.
    #[must_use]
    pub fn entity_count(&self) -> usize {
        self.entities.len()
    }

    /// Returns all registered entity IDs in deterministic ascending order.
    #[must_use]
    pub fn entity_ids(&self) -> Vec<PredictionEntityId> {
        self.entities.keys().copied().collect()
    }

    /// Returns the deterministic set of entities that currently hold at least one unacknowledged
    /// predicted input.
    #[must_use]
    pub fn active_unacked_entities(&self) -> BTreeSet<PredictionEntityId> {
        self.entities
            .iter()
            .filter_map(|(&id, state)| (!state.pending.is_empty()).then_some(id))
            .collect()
    }

    /// Clears all tracked entity state while preserving the active configuration.
    pub fn clear(&mut self) {
        self.entities.clear();
        self.total_unacked_bytes = 0;
        self.peak_total_unacked_bytes = 0;
    }

    /// Enqueues a new client-predicted input for `entity_id`.
    ///
    /// Enforces:
    /// - `input_seq >= 1`
    /// - strict sequence monotonicity (`input_seq > last_enqueued_seq`)
    /// - sequence strictly ahead of `last_acked_seq`
    /// - non-regressing simulation tick (`sim_tick >= last_enqueued_tick`)
    /// - payload size `<= max_single_input_bytes`
    /// - deterministic oldest-entry eviction when per-entity depth, per-entity byte budget, or
    ///   global byte budget would be exceeded.
    pub fn enqueue_input(
        &mut self,
        entity_id: PredictionEntityId,
        input_seq: u64,
        sim_tick: u64,
        payload: Vec<u8>,
    ) -> Result<InputEnqueueOutcome, InputAckTrimmerError> {
        if input_seq == 0 {
            return Err(InputAckTrimmerError::InvalidInputSequence {
                entity_id,
                input_seq,
                reason: "input_seq must be >= 1",
            });
        }
        let payload_bytes = payload.len();
        if payload_bytes > self.config.max_single_input_bytes {
            return Err(InputAckTrimmerError::InputPayloadTooLarge {
                entity_id,
                payload_bytes,
                max_single_input_bytes: self.config.max_single_input_bytes,
            });
        }

        // Validate against existing entity state before mutating anything.
        {
            let entity = self
                .entities
                .get(&entity_id)
                .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;

            if let Some(last_acked) = entity.last_acked_seq
                && input_seq <= last_acked
            {
                return Err(InputAckTrimmerError::InputAlreadyAcked {
                    entity_id,
                    input_seq,
                    last_acked_seq: last_acked,
                });
            }
            if let Some(last_seq) = entity.last_enqueued_seq
                && input_seq <= last_seq
            {
                return Err(InputAckTrimmerError::NonMonotonicInputSequence {
                    entity_id,
                    input_seq,
                    last_enqueued_seq: last_seq,
                });
            }
            if let Some(last_tick) = entity.last_enqueued_tick
                && sim_tick < last_tick
            {
                return Err(InputAckTrimmerError::NonMonotonicInputTick {
                    entity_id,
                    sim_tick,
                    last_enqueued_tick: last_tick,
                });
            }
        }

        let max_depth = self.config.max_unacked_inputs_per_entity;
        let max_entity_bytes = self.config.max_unacked_bytes_per_entity;
        let max_total_bytes = self.config.max_total_unacked_bytes;

        let mut evicted = Vec::new();
        let mut evicted_bytes = 0_usize;

        // Phase 1: enforce per-entity depth and byte budgets by evicting oldest entries first.
        {
            let entity = self
                .entities
                .get_mut(&entity_id)
                .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;

            while entity.pending.len() >= max_depth {
                let Some((_, oldest)) = entity.pending.pop_first() else {
                    break;
                };
                let freed = oldest.payload.len();
                entity.record_eviction(freed, InputEvictionReason::EntityDepthLimit);
                self.total_unacked_bytes = self.total_unacked_bytes.saturating_sub(freed);
                evicted_bytes = evicted_bytes.saturating_add(freed);
                evicted.push(EvictedInputRecord {
                    entity_id,
                    input_seq: oldest.input_seq,
                    sim_tick: oldest.sim_tick,
                    payload_bytes: freed,
                    reason: InputEvictionReason::EntityDepthLimit,
                });
            }

            while entity.unacked_bytes.saturating_add(payload_bytes) > max_entity_bytes {
                let Some((_, oldest)) = entity.pending.pop_first() else {
                    break;
                };
                let freed = oldest.payload.len();
                entity.record_eviction(freed, InputEvictionReason::EntityByteBudget);
                self.total_unacked_bytes = self.total_unacked_bytes.saturating_sub(freed);
                evicted_bytes = evicted_bytes.saturating_add(freed);
                evicted.push(EvictedInputRecord {
                    entity_id,
                    input_seq: oldest.input_seq,
                    sim_tick: oldest.sim_tick,
                    payload_bytes: freed,
                    reason: InputEvictionReason::EntityByteBudget,
                });
            }
        }

        // Phase 2: enforce global byte budget deterministically by evicting the globally oldest
        // buffered entry ordered by `(sim_tick, input_seq, entity_id)`.
        while self.total_unacked_bytes.saturating_add(payload_bytes) > max_total_bytes {
            let victim_entity_id = self
                .entities
                .iter()
                .filter_map(|(&id, state)| {
                    state
                        .pending
                        .first_key_value()
                        .map(|(&seq, entry)| ((entry.sim_tick, seq, id), id))
                })
                .min_by_key(|(key, _)| *key)
                .map(|(_, id)| id);

            let Some(victim_id) = victim_entity_id else {
                break;
            };
            let Some(victim_state) = self.entities.get_mut(&victim_id) else {
                break;
            };
            let Some((_, oldest)) = victim_state.pending.pop_first() else {
                break;
            };
            let freed = oldest.payload.len();
            victim_state.record_eviction(freed, InputEvictionReason::GlobalByteBudget);
            self.total_unacked_bytes = self.total_unacked_bytes.saturating_sub(freed);
            evicted_bytes = evicted_bytes.saturating_add(freed);
            evicted.push(EvictedInputRecord {
                entity_id: victim_id,
                input_seq: oldest.input_seq,
                sim_tick: oldest.sim_tick,
                payload_bytes: freed,
                reason: InputEvictionReason::GlobalByteBudget,
            });
        }

        // Insert the validated predicted input and update watermarks & peaks.
        let entity = self
            .entities
            .get_mut(&entity_id)
            .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;

        entity.pending.insert(
            input_seq,
            PredictedInputEntry {
                input_seq,
                sim_tick,
                payload,
            },
        );
        entity.unacked_bytes = entity.unacked_bytes.saturating_add(payload_bytes);
        entity.peak_unacked_count = entity.peak_unacked_count.max(entity.pending.len());
        entity.peak_unacked_bytes = entity.peak_unacked_bytes.max(entity.unacked_bytes);
        entity.last_enqueued_seq = Some(input_seq);
        entity.last_enqueued_tick = Some(sim_tick);
        entity.total_enqueued = entity.total_enqueued.saturating_add(1);

        self.total_unacked_bytes = self.total_unacked_bytes.saturating_add(payload_bytes);
        self.peak_total_unacked_bytes = self.peak_total_unacked_bytes.max(self.total_unacked_bytes);

        Ok(InputEnqueueOutcome {
            entity_id,
            input_seq,
            sim_tick,
            payload_bytes,
            evicted,
            evicted_bytes,
            entity_unacked_count: entity.pending.len(),
            entity_unacked_bytes: entity.unacked_bytes,
            total_unacked_bytes: self.total_unacked_bytes,
        })
    }

    /// Applies an authoritative server ACK watermark for `entity_id` and trims all buffered
    /// predicted inputs with `input_seq <= ack_seq`.
    ///
    /// Out-of-order (`ack_seq < last_acked_seq` or `ack_seq == 0`) and duplicate
    /// (`ack_seq == last_acked_seq`) ACKs are idempotently ignored without modifying the buffer.
    pub fn acknowledge_and_trim(
        &mut self,
        entity_id: PredictionEntityId,
        ack_seq: u64,
        ack_tick: Option<u64>,
    ) -> Result<AckTrimOutcome, InputAckTrimmerError> {
        let entity = self
            .entities
            .get_mut(&entity_id)
            .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;

        let previous_acked_seq = entity.last_acked_seq;

        if ack_seq == 0 {
            entity.total_stale_acks = entity.total_stale_acks.saturating_add(1);
            return Ok(AckTrimOutcome {
                entity_id,
                disposition: AckTrimDisposition::StaleIgnored,
                ack_seq,
                ack_tick,
                previous_acked_seq,
                latest_acked_seq: entity.last_acked_seq,
                trimmed_count: 0,
                trimmed_bytes: 0,
                remaining_unacked_count: entity.pending.len(),
                remaining_unacked_bytes: entity.unacked_bytes,
            });
        }

        if let Some(prev_acked) = previous_acked_seq {
            if ack_seq < prev_acked {
                entity.total_stale_acks = entity.total_stale_acks.saturating_add(1);
                return Ok(AckTrimOutcome {
                    entity_id,
                    disposition: AckTrimDisposition::StaleIgnored,
                    ack_seq,
                    ack_tick,
                    previous_acked_seq,
                    latest_acked_seq: entity.last_acked_seq,
                    trimmed_count: 0,
                    trimmed_bytes: 0,
                    remaining_unacked_count: entity.pending.len(),
                    remaining_unacked_bytes: entity.unacked_bytes,
                });
            }
            if ack_seq == prev_acked {
                entity.total_duplicate_acks = entity.total_duplicate_acks.saturating_add(1);
                return Ok(AckTrimOutcome {
                    entity_id,
                    disposition: AckTrimDisposition::DuplicateIgnored,
                    ack_seq,
                    ack_tick,
                    previous_acked_seq,
                    latest_acked_seq: entity.last_acked_seq,
                    trimmed_count: 0,
                    trimmed_bytes: 0,
                    remaining_unacked_count: entity.pending.len(),
                    remaining_unacked_bytes: entity.unacked_bytes,
                });
            }
        }

        // Advance authoritative ACK watermark and trim all inputs with `seq <= ack_seq`.
        entity.last_acked_seq = Some(ack_seq);
        if let Some(tick) = ack_tick
            && entity.last_acked_tick.is_none_or(|prev| tick > prev)
        {
            entity.last_acked_tick = Some(tick);
        }
        entity.total_acks_advanced = entity.total_acks_advanced.saturating_add(1);

        let mut trimmed_count = 0_usize;
        let mut trimmed_bytes = 0_usize;
        while let Some((&oldest_seq, _)) = entity.pending.first_key_value() {
            if oldest_seq > ack_seq {
                break;
            }
            if let Some((_, entry)) = entity.pending.pop_first() {
                let bytes = entry.payload.len();
                trimmed_count = trimmed_count.saturating_add(1);
                trimmed_bytes = trimmed_bytes.saturating_add(bytes);
            }
        }

        entity.unacked_bytes = entity.unacked_bytes.saturating_sub(trimmed_bytes);
        entity.total_trimmed = entity.total_trimmed.saturating_add(trimmed_count as u64);
        entity.total_trimmed_bytes = entity
            .total_trimmed_bytes
            .saturating_add(trimmed_bytes as u64);
        self.total_unacked_bytes = self.total_unacked_bytes.saturating_sub(trimmed_bytes);

        Ok(AckTrimOutcome {
            entity_id,
            disposition: AckTrimDisposition::Advanced,
            ack_seq,
            ack_tick,
            previous_acked_seq,
            latest_acked_seq: entity.last_acked_seq,
            trimmed_count,
            trimmed_bytes,
            remaining_unacked_count: entity.pending.len(),
            remaining_unacked_bytes: entity.unacked_bytes,
        })
    }

    /// Applies a batch of authoritative server ACKs in deterministic order.
    pub fn acknowledge_batch(
        &mut self,
        acks: &[(PredictionEntityId, u64, Option<u64>)],
    ) -> Result<Vec<AckTrimOutcome>, InputAckTrimmerError> {
        let mut outcomes = Vec::with_capacity(acks.len());
        for &(entity_id, ack_seq, ack_tick) in acks {
            outcomes.push(self.acknowledge_and_trim(entity_id, ack_seq, ack_tick)?);
        }
        Ok(outcomes)
    }

    /// Extracts an ordered slice of unacknowledged inputs for `entity_id` starting at or after
    /// `target_rollback_tick` (`sim_tick >= target_rollback_tick`), sorted by ascending
    /// `input_seq`.
    pub fn replay_inputs_from_tick(
        &self,
        entity_id: PredictionEntityId,
        target_rollback_tick: u64,
    ) -> Result<Vec<&PredictedInputEntry>, InputAckTrimmerError> {
        let entity = self
            .entities
            .get(&entity_id)
            .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;
        Ok(entity
            .pending
            .values()
            .filter(|entry| entry.sim_tick >= target_rollback_tick)
            .collect())
    }

    /// Extracts an ordered slice of unacknowledged inputs strictly after `authoritative_tick`
    /// (`sim_tick > authoritative_tick`), sorted by ascending `input_seq`.
    pub fn replay_inputs_after_tick(
        &self,
        entity_id: PredictionEntityId,
        authoritative_tick: u64,
    ) -> Result<Vec<&PredictedInputEntry>, InputAckTrimmerError> {
        let entity = self
            .entities
            .get(&entity_id)
            .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;
        Ok(entity
            .pending
            .values()
            .filter(|entry| entry.sim_tick > authoritative_tick)
            .collect())
    }

    /// Extracts an ordered slice of unacknowledged inputs within the inclusive tick range
    /// `[start_tick_inclusive, end_tick_inclusive]`, sorted by ascending `input_seq`.
    pub fn replay_inputs_in_tick_range(
        &self,
        entity_id: PredictionEntityId,
        start_tick_inclusive: u64,
        end_tick_inclusive: u64,
    ) -> Result<Vec<&PredictedInputEntry>, InputAckTrimmerError> {
        let entity = self
            .entities
            .get(&entity_id)
            .ok_or(InputAckTrimmerError::EntityNotFound { entity_id })?;
        if start_tick_inclusive > end_tick_inclusive {
            return Ok(Vec::new());
        }
        Ok(entity
            .pending
            .values()
            .filter(|entry| {
                entry.sim_tick >= start_tick_inclusive && entry.sim_tick <= end_tick_inclusive
            })
            .collect())
    }

    /// Extracts pending replay inputs (`sim_tick >= target_rollback_tick`) for every registered
    /// entity that has at least one matching entry, keyed in deterministic `PredictionEntityId`
    /// ascending order.
    #[must_use]
    pub fn replay_inputs_all_entities_from_tick(
        &self,
        target_rollback_tick: u64,
    ) -> BTreeMap<PredictionEntityId, Vec<&PredictedInputEntry>> {
        let mut plan = BTreeMap::new();
        for (&entity_id, state) in &self.entities {
            let entries: Vec<&PredictedInputEntry> = state
                .pending
                .values()
                .filter(|entry| entry.sim_tick >= target_rollback_tick)
                .collect();
            if !entries.is_empty() {
                plan.insert(entity_id, entries);
            }
        }
        plan
    }

    /// Returns all currently buffered unacknowledged inputs for `entity_id` in ascending
    /// `input_seq` order.
    #[must_use]
    pub fn pending_inputs(
        &self,
        entity_id: PredictionEntityId,
    ) -> Option<Vec<&PredictedInputEntry>> {
        self.entities
            .get(&entity_id)
            .map(|state| state.pending.values().collect())
    }

    /// Returns the buffered input for `(entity_id, input_seq)` if still unacknowledged.
    #[must_use]
    pub fn get_pending_input(
        &self,
        entity_id: PredictionEntityId,
        input_seq: u64,
    ) -> Option<&PredictedInputEntry> {
        self.entities
            .get(&entity_id)
            .and_then(|state| state.pending.get(&input_seq))
    }

    /// Returns the latest acknowledged input sequence for `entity_id`.
    #[must_use]
    pub fn last_acked_seq(&self, entity_id: PredictionEntityId) -> Option<u64> {
        self.entities
            .get(&entity_id)
            .and_then(|state| state.last_acked_seq)
    }

    /// Returns a point-in-time snapshot of an entity's input buffer and integer statistics.
    #[must_use]
    pub fn entity_snapshot(
        &self,
        entity_id: PredictionEntityId,
    ) -> Option<EntityInputBufferSnapshot> {
        self.entities
            .get(&entity_id)
            .map(|state| state.snapshot(entity_id))
    }

    /// Returns aggregated pure-integer telemetry across all registered entities.
    #[must_use]
    pub fn global_telemetry(&self) -> InputAckTrimmerGlobalTelemetry {
        let mut active_unacked_entity_count = 0_usize;
        let mut total_unacked_inputs = 0_usize;
        let mut total_enqueued = 0_u64;
        let mut total_trimmed = 0_u64;
        let mut total_trimmed_bytes = 0_u64;
        let mut total_evicted = 0_u64;
        let mut total_evicted_bytes = 0_u64;
        let mut total_evicted_depth = 0_u64;
        let mut total_evicted_entity_bytes = 0_u64;
        let mut total_evicted_global_bytes = 0_u64;
        let mut total_acks_advanced = 0_u64;
        let mut total_duplicate_acks = 0_u64;
        let mut total_stale_acks = 0_u64;

        for state in self.entities.values() {
            if !state.pending.is_empty() {
                active_unacked_entity_count = active_unacked_entity_count.saturating_add(1);
            }
            total_unacked_inputs = total_unacked_inputs.saturating_add(state.pending.len());
            total_enqueued = total_enqueued.saturating_add(state.total_enqueued);
            total_trimmed = total_trimmed.saturating_add(state.total_trimmed);
            total_trimmed_bytes = total_trimmed_bytes.saturating_add(state.total_trimmed_bytes);
            total_evicted = total_evicted.saturating_add(state.total_evicted);
            total_evicted_bytes = total_evicted_bytes.saturating_add(state.total_evicted_bytes);
            total_evicted_depth = total_evicted_depth.saturating_add(state.total_evicted_depth);
            total_evicted_entity_bytes =
                total_evicted_entity_bytes.saturating_add(state.total_evicted_entity_bytes);
            total_evicted_global_bytes =
                total_evicted_global_bytes.saturating_add(state.total_evicted_global_bytes);
            total_acks_advanced = total_acks_advanced.saturating_add(state.total_acks_advanced);
            total_duplicate_acks = total_duplicate_acks.saturating_add(state.total_duplicate_acks);
            total_stale_acks = total_stale_acks.saturating_add(state.total_stale_acks);
        }

        InputAckTrimmerGlobalTelemetry {
            entity_count: self.entities.len(),
            active_unacked_entity_count,
            total_unacked_inputs,
            total_unacked_bytes: self.total_unacked_bytes,
            peak_total_unacked_bytes: self.peak_total_unacked_bytes,
            total_enqueued,
            total_trimmed,
            total_trimmed_bytes,
            total_evicted,
            total_evicted_bytes,
            total_evicted_depth,
            total_evicted_entity_bytes,
            total_evicted_global_bytes,
            total_acks_advanced,
            total_duplicate_acks,
            total_stale_acks,
        }
    }

    /// Computes a domain-separated deterministic `blake3` digest over the entire trimmer state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NET_CLIENT_PREDICTION_INPUT_ACK_TRIMMER_HASH_DOMAIN);

        hasher.write_u64(self.config.max_entities as u64);
        hasher.write_u64(self.config.max_unacked_inputs_per_entity as u64);
        hasher.write_u64(self.config.max_unacked_bytes_per_entity as u64);
        hasher.write_u64(self.config.max_total_unacked_bytes as u64);
        hasher.write_u64(self.config.max_single_input_bytes as u64);

        hasher.write_u64(self.total_unacked_bytes as u64);
        hasher.write_u64(self.peak_total_unacked_bytes as u64);

        hasher.write_u64(self.entities.len() as u64);
        for (&entity_id, state) in &self.entities {
            hasher.write_u64(entity_id.raw());
            hasher.write_u64(state.unacked_bytes as u64);
            hasher.write_u64(state.peak_unacked_count as u64);
            hasher.write_u64(state.peak_unacked_bytes as u64);
            write_opt_u64(&mut hasher, state.last_enqueued_seq);
            write_opt_u64(&mut hasher, state.last_enqueued_tick);
            write_opt_u64(&mut hasher, state.last_acked_seq);
            write_opt_u64(&mut hasher, state.last_acked_tick);
            hasher.write_u64(state.total_enqueued);
            hasher.write_u64(state.total_trimmed);
            hasher.write_u64(state.total_trimmed_bytes);
            hasher.write_u64(state.total_evicted);
            hasher.write_u64(state.total_evicted_bytes);
            hasher.write_u64(state.total_evicted_depth);
            hasher.write_u64(state.total_evicted_entity_bytes);
            hasher.write_u64(state.total_evicted_global_bytes);
            hasher.write_u64(state.total_acks_advanced);
            hasher.write_u64(state.total_duplicate_acks);
            hasher.write_u64(state.total_stale_acks);

            hasher.write_u64(state.pending.len() as u64);
            for entry in state.pending.values() {
                hasher.write_u64(entry.input_seq);
                hasher.write_u64(entry.sim_tick);
                hasher.write_u64(entry.payload.len() as u64);
                hasher.write_bytes(&entry.payload);
            }
        }

        hasher.finalize()
    }

    /// Alias for [`Self::state_digest`] matching crate-wide hashing conventions.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    /// Returns the lowercase hexadecimal encoding of [`Self::state_digest`].
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }
}

impl PieParticipant for NetClientPredictionInputAckTrimmer {
    fn participant_name(&self) -> &'static str {
        "net_client_prediction_input_ack_trimmer"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(InputAckTrimmerPieSnapshot {
            config: self.config,
            entities: self.entities.clone(),
            total_unacked_bytes: self.total_unacked_bytes,
            peak_total_unacked_bytes: self.peak_total_unacked_bytes,
        }));
    }

    fn reset_pie_state(&mut self) {
        self.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.entities = snapshot.entities;
            self.total_unacked_bytes = snapshot.total_unacked_bytes;
            self.peak_total_unacked_bytes = snapshot.peak_total_unacked_bytes;
        } else {
            self.clear();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[inline]
fn write_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_bool(true);
            hasher.write_u64(v);
        }
        None => hasher.write_bool(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> InputAckTrimmerConfig {
        InputAckTrimmerConfig {
            max_entities: 8,
            max_unacked_inputs_per_entity: 4,
            max_unacked_bytes_per_entity: 32,
            max_total_unacked_bytes: 64,
            max_single_input_bytes: 16,
        }
    }

    #[test]
    fn config_validation_rejects_invalid_bounds_and_inconsistent_budgets() {
        let mut cfg = test_config();
        cfg.max_entities = 0;
        assert!(matches!(
            NetClientPredictionInputAckTrimmer::new(cfg),
            Err(InputAckTrimmerError::InvalidConfig {
                field: "max_entities",
                ..
            })
        ));

        let mut cfg = test_config();
        cfg.max_unacked_inputs_per_entity = 0;
        assert!(matches!(
            NetClientPredictionInputAckTrimmer::new(cfg),
            Err(InputAckTrimmerError::InvalidConfig {
                field: "max_unacked_inputs_per_entity",
                ..
            })
        ));

        let mut cfg = test_config();
        cfg.max_single_input_bytes = cfg.max_unacked_bytes_per_entity + 1;
        assert!(matches!(
            NetClientPredictionInputAckTrimmer::new(cfg),
            Err(InputAckTrimmerError::InvalidConfig {
                field: "max_single_input_bytes",
                ..
            })
        ));

        let mut cfg = test_config();
        cfg.max_unacked_bytes_per_entity = cfg.max_total_unacked_bytes + 1;
        assert!(matches!(
            NetClientPredictionInputAckTrimmer::new(cfg),
            Err(InputAckTrimmerError::InvalidConfig {
                field: "max_unacked_bytes_per_entity",
                ..
            })
        ));
    }

    #[test]
    fn enqueue_ack_trim_and_idempotent_duplicate_or_stale_ack() {
        let mut trimmer = NetClientPredictionInputAckTrimmer::new(test_config()).unwrap();
        let entity = PredictionEntityId::new(1);
        trimmer.register_entity(entity).unwrap();

        trimmer.enqueue_input(entity, 1, 10, vec![1, 2, 3]).unwrap();
        trimmer.enqueue_input(entity, 2, 11, vec![4, 5, 6]).unwrap();
        trimmer.enqueue_input(entity, 3, 12, vec![7, 8, 9]).unwrap();

        let ack = trimmer.acknowledge_and_trim(entity, 2, Some(11)).unwrap();
        assert_eq!(ack.disposition, AckTrimDisposition::Advanced);
        assert_eq!(ack.trimmed_count, 2);
        assert_eq!(ack.trimmed_bytes, 6);
        assert_eq!(ack.remaining_unacked_count, 1);
        assert_eq!(ack.remaining_unacked_bytes, 3);

        let digest_after_ack = trimmer.state_digest();

        // Duplicate ACK is ignored without changing buffer contents.
        let dup = trimmer.acknowledge_and_trim(entity, 2, Some(11)).unwrap();
        assert_eq!(dup.disposition, AckTrimDisposition::DuplicateIgnored);
        assert_eq!(dup.trimmed_count, 0);
        assert_eq!(dup.remaining_unacked_count, 1);

        // Stale ACK is ignored without changing buffer contents.
        let stale = trimmer.acknowledge_and_trim(entity, 1, Some(10)).unwrap();
        assert_eq!(stale.disposition, AckTrimDisposition::StaleIgnored);
        assert_eq!(stale.trimmed_count, 0);
        assert_eq!(stale.remaining_unacked_count, 1);

        // Counters recorded duplicate/stale acks, so digest reflects telemetry while buffer stays intact.
        assert_ne!(trimmer.state_digest(), digest_after_ack);
        let snap = trimmer.entity_snapshot(entity).unwrap();
        assert_eq!(snap.total_duplicate_acks, 1);
        assert_eq!(snap.total_stale_acks, 1);
        assert_eq!(snap.oldest_unacked_seq, Some(3));
    }

    #[test]
    fn replay_slice_extracts_ordered_inputs_for_rollback_tick() {
        let mut trimmer = NetClientPredictionInputAckTrimmer::new(test_config()).unwrap();
        let entity = PredictionEntityId::new(7);
        trimmer.register_entity(entity).unwrap();

        trimmer.enqueue_input(entity, 1, 100, vec![1]).unwrap();
        trimmer.enqueue_input(entity, 2, 101, vec![2]).unwrap();
        trimmer.enqueue_input(entity, 3, 102, vec![3]).unwrap();
        trimmer.enqueue_input(entity, 4, 102, vec![4]).unwrap();

        let from_101: Vec<u64> = trimmer
            .replay_inputs_from_tick(entity, 101)
            .unwrap()
            .into_iter()
            .map(|e| e.input_seq)
            .collect();
        assert_eq!(from_101, vec![2, 3, 4]);

        let after_101: Vec<u64> = trimmer
            .replay_inputs_after_tick(entity, 101)
            .unwrap()
            .into_iter()
            .map(|e| e.input_seq)
            .collect();
        assert_eq!(after_101, vec![3, 4]);

        let range: Vec<u64> = trimmer
            .replay_inputs_in_tick_range(entity, 101, 101)
            .unwrap()
            .into_iter()
            .map(|e| e.input_seq)
            .collect();
        assert_eq!(range, vec![2]);
    }
}
