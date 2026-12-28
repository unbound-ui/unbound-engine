use std::collections::{BTreeMap, btree_map::Entry};

use unbound_engine_core::{Blake3Hasher, PieParticipant};

/// Domain separator for [`SnapshotPriorityAccumulator::state_hash`].
pub const SNAPSHOT_PRIORITY_ACCUMULATOR_HASH_DOMAIN: &[u8] =
    b"unbound.net.snapshot_priority_accumulator.v1";

/// Basis-point fixed-point denominator (`10_000 == 1.0x`).
pub const PRIORITY_BPS_SCALE: u64 = 10_000;

/// Default dirty-entity multiplier in basis points (`20_000 == 2.0x`).
pub const DEFAULT_DIRTY_BOOST_BPS: u32 = 20_000;

/// Default upper clamp for per-entity accumulated replication score.
pub const DEFAULT_MAX_ACCUMULATED_SCORE: u64 = 1_000_000_000;

/// Default consecutive unsent ticks required to trigger starvation rescue.
pub const DEFAULT_STARVATION_TICKS: u32 = 15;

/// Policy governing candidates whose `estimated_bytes` exceeds the tick's total `budget_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[repr(u8)]
pub enum OversizePolicy {
    /// Skip candidates that exceed `budget_bytes`; keep their accumulated score and advance starvation counters.
    #[default]
    Skip = 0,
    /// When `budget_bytes > 0` and no entity has been selected yet in the current packet,
    /// force-include the single highest-priority oversize candidate so oversized entities cannot starve forever.
    ForceWhenEmpty = 1,
}

impl OversizePolicy {
    #[must_use]
    const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Configuration for [`SnapshotPriorityAccumulator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityAccumulatorConfig {
    /// Multiplier applied to dirty entities in basis points (`10_000 == 1.0x`).
    pub dirty_boost_bps: u32,
    /// Upper clamp for per-entity accumulated priority score.
    pub max_accumulated_score: u64,
    /// Consecutive unsent ticks after which an entity enters starvation rescue (`0` disables rescue).
    pub starvation_ticks: u32,
    /// Behavior when a candidate's `estimated_bytes` exceeds the tick's `budget_bytes`.
    pub oversize_policy: OversizePolicy,
}

impl Default for PriorityAccumulatorConfig {
    fn default() -> Self {
        Self {
            dirty_boost_bps: DEFAULT_DIRTY_BOOST_BPS,
            max_accumulated_score: DEFAULT_MAX_ACCUMULATED_SCORE,
            starvation_ticks: DEFAULT_STARVATION_TICKS,
            oversize_policy: OversizePolicy::Skip,
        }
    }
}

impl PriorityAccumulatorConfig {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u32(self.dirty_boost_bps);
        hasher.write_u64(self.max_accumulated_score);
        hasher.write_u32(self.starvation_ticks);
        hasher.write_bytes(&[self.oversize_policy.as_u8()]);
    }
}

/// Per-tick entity replication candidate submitted to [`SnapshotPriorityAccumulator::schedule_tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntityReplicationCandidate {
    /// Stable deterministic entity identifier.
    pub entity_id: u64,
    /// Base replication priority weight.
    pub base_priority: u32,
    /// Distance attenuation/boost factor in basis points (`10_000 == 1.0x`).
    pub distance_weight_bps: u16,
    /// Estimated serialized payload size in bytes for this tick.
    pub estimated_bytes: u32,
    /// Whether the entity's replicated state changed since last observation.
    pub is_dirty: bool,
    /// Hard override placing the entity ahead of normal priority and starvation tiers.
    pub must_send_immediate: bool,
}

/// Deterministic packet packing plan produced by [`SnapshotPriorityAccumulator::schedule_tick`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PacketSchedulePlan {
    /// Entity IDs selected for transmission this tick, in deterministic priority order.
    pub selected_entities: Vec<u64>,
    /// Total estimated bytes consumed by `selected_entities`.
    pub used_bytes: u32,
    /// Unused budget bytes remaining after packing (`0` when an oversize entity was force-packed).
    pub remaining_bytes: u32,
    /// Number of selected entities that were rescued via the starvation threshold.
    pub starved_rescued: u32,
    /// Number of deduplicated candidates deferred to a future tick.
    pub deferred_count: u32,
}

/// Per-entity accumulated priority and starvation state for a specific peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntityAccumulatorState {
    /// Current accumulated priority score (clamped to `max_accumulated_score`, reset to `0` on send).
    pub accumulated_score: u64,
    /// Consecutive ticks this entity has been considered without being sent (reset to `0` on send).
    pub ticks_since_last_send: u32,
    /// Lifetime count of ticks in which this entity was selected for transmission.
    pub total_sent_count: u64,
    /// Lifetime count of starvation rescues granted to this entity.
    pub total_starved_rescues: u64,
    /// Lifetime count of ticks in which this entity was deferred.
    pub total_deferred_count: u64,
}

impl EntityAccumulatorState {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.accumulated_score);
        hasher.write_u32(self.ticks_since_last_send);
        hasher.write_u64(self.total_sent_count);
        hasher.write_u64(self.total_starved_rescues);
        hasher.write_u64(self.total_deferred_count);
    }
}

/// Cumulative scheduling telemetry tracked per peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerAccumulatorStats {
    /// Total calls to `schedule_tick` for this peer.
    pub total_ticks_scheduled: u64,
    /// Cumulative entities selected across all scheduled ticks.
    pub total_entities_selected: u64,
    /// Cumulative entities deferred across all scheduled ticks.
    pub total_entities_deferred: u64,
    /// Cumulative starved entities rescued across all scheduled ticks.
    pub total_starved_rescued: u64,
    /// Cumulative estimated bytes scheduled across all ticks.
    pub total_bytes_scheduled: u64,
}

impl PeerAccumulatorStats {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        hasher.write_u64(self.total_ticks_scheduled);
        hasher.write_u64(self.total_entities_selected);
        hasher.write_u64(self.total_entities_deferred);
        hasher.write_u64(self.total_starved_rescued);
        hasher.write_u64(self.total_bytes_scheduled);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PeerAccumulatorTable {
    entities: BTreeMap<u64, EntityAccumulatorState>,
    stats: PeerAccumulatorStats,
}

impl PeerAccumulatorTable {
    fn write_blake3(&self, hasher: &mut Blake3Hasher) {
        self.stats.write_blake3(hasher);
        hasher.write_u64(self.entities.len() as u64);
        for (&entity_id, state) in &self.entities {
            hasher.write_u64(entity_id);
            state.write_blake3(hasher);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScoredCandidate {
    entity_id: u64,
    estimated_bytes: u32,
    must_send_immediate: bool,
    is_starved: bool,
    accumulated_score: u64,
}

#[derive(Debug, Clone)]
struct AccumulatorPieSnapshot {
    config: PriorityAccumulatorConfig,
    peers: BTreeMap<u64, PeerAccumulatorTable>,
}

/// Pure-integer deterministic entity replication priority accumulator, byte-budget packer,
/// and starvation-guard scheduler.
#[derive(Debug, Clone)]
pub struct SnapshotPriorityAccumulator {
    config: PriorityAccumulatorConfig,
    peers: BTreeMap<u64, PeerAccumulatorTable>,
    pie_snapshot: Option<Box<AccumulatorPieSnapshot>>,
}

impl Default for SnapshotPriorityAccumulator {
    fn default() -> Self {
        Self::new(PriorityAccumulatorConfig::default())
    }
}

impl SnapshotPriorityAccumulator {
    /// Creates a new accumulator with the given configuration.
    #[must_use]
    pub fn new(config: PriorityAccumulatorConfig) -> Self {
        Self {
            config,
            peers: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Returns the immutable configuration of this accumulator.
    #[must_use]
    pub const fn config(&self) -> PriorityAccumulatorConfig {
        self.config
    }

    /// Registers a peer entry if not already present. Returns `true` if newly inserted.
    pub fn register_peer(&mut self, peer_id: u64) -> bool {
        match self.peers.entry(peer_id) {
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => {
                slot.insert(PeerAccumulatorTable::default());
                true
            }
        }
    }

    /// Removes a peer and all of its accumulated entity state. Returns `true` if it existed.
    pub fn remove_peer(&mut self, peer_id: u64) -> bool {
        self.peers.remove(&peer_id).is_some()
    }

    /// Removes a single entity's accumulated state for `peer_id`. Returns `true` if it existed.
    pub fn remove_entity(&mut self, peer_id: u64, entity_id: u64) -> bool {
        self.peers
            .get_mut(&peer_id)
            .and_then(|peer| peer.entities.remove(&entity_id))
            .is_some()
    }

    /// Returns the number of tracked peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Returns the number of tracked entities for `peer_id` (`0` if peer is unknown).
    #[must_use]
    pub fn peer_entity_count(&self, peer_id: u64) -> usize {
        self.peers
            .get(&peer_id)
            .map_or(0, |peer| peer.entities.len())
    }

    /// Returns cumulative scheduling telemetry for `peer_id`, if registered.
    #[must_use]
    pub fn peer_stats(&self, peer_id: u64) -> Option<PeerAccumulatorStats> {
        self.peers.get(&peer_id).map(|peer| peer.stats)
    }

    /// Returns the current accumulator state for `(peer_id, entity_id)`, if present.
    #[must_use]
    pub fn entity_accumulator_state(
        &self,
        peer_id: u64,
        entity_id: u64,
    ) -> Option<EntityAccumulatorState> {
        self.peers
            .get(&peer_id)
            .and_then(|peer| peer.entities.get(&entity_id).copied())
    }

    /// Executes one deterministic scheduling tick for `peer_id`:
    ///
    /// 1. Deduplicates `candidates` by `entity_id` using commutative/associative merging so input order never affects output.
    /// 2. Accumulates pure-integer priority deltas (clamped to `max_accumulated_score`) and increments `ticks_since_last_send`.
    /// 3. Sorts candidates strictly by:
    ///    `must_send_immediate` (true first) > starvation threshold reached (true first) > `accumulated_score` (desc) > `entity_id` (asc).
    /// 4. Greedily packs entities into `budget_bytes` honoring [`OversizePolicy`], resetting sent entities' score and starvation counters.
    pub fn schedule_tick(
        &mut self,
        peer_id: u64,
        budget_bytes: u32,
        candidates: &[EntityReplicationCandidate],
    ) -> PacketSchedulePlan {
        let peer = self.peers.entry(peer_id).or_default();

        if candidates.is_empty() {
            peer.stats.total_ticks_scheduled = peer.stats.total_ticks_scheduled.saturating_add(1);
            return PacketSchedulePlan {
                selected_entities: Vec::new(),
                used_bytes: 0,
                remaining_bytes: budget_bytes,
                starved_rescued: 0,
                deferred_count: 0,
            };
        }

        // Order-independent deterministic deduplication by entity_id.
        let mut deduped: BTreeMap<u64, EntityReplicationCandidate> = BTreeMap::new();
        for &candidate in candidates {
            deduped
                .entry(candidate.entity_id)
                .and_modify(|existing| {
                    existing.base_priority = existing.base_priority.max(candidate.base_priority);
                    existing.distance_weight_bps = existing
                        .distance_weight_bps
                        .max(candidate.distance_weight_bps);
                    existing.estimated_bytes =
                        existing.estimated_bytes.max(candidate.estimated_bytes);
                    existing.is_dirty |= candidate.is_dirty;
                    existing.must_send_immediate |= candidate.must_send_immediate;
                })
                .or_insert(candidate);
        }

        // Phase 1: Accumulate scores and advance unsent tick counters.
        let mut scored: Vec<ScoredCandidate> = Vec::with_capacity(deduped.len());
        for (&entity_id, candidate) in &deduped {
            let state = peer.entities.entry(entity_id).or_default();
            let delta = compute_tick_delta_score(candidate, &self.config);
            state.accumulated_score = state
                .accumulated_score
                .saturating_add(delta)
                .min(self.config.max_accumulated_score);
            state.ticks_since_last_send = state.ticks_since_last_send.saturating_add(1);

            let is_starved = self.config.starvation_ticks > 0
                && state.ticks_since_last_send >= self.config.starvation_ticks;

            scored.push(ScoredCandidate {
                entity_id,
                estimated_bytes: candidate.estimated_bytes,
                must_send_immediate: candidate.must_send_immediate,
                is_starved,
                accumulated_score: state.accumulated_score,
            });
        }

        // Phase 2: Strict total-order sort.
        scored.sort_by(|a, b| {
            b.must_send_immediate
                .cmp(&a.must_send_immediate)
                .then_with(|| b.is_starved.cmp(&a.is_starved))
                .then_with(|| b.accumulated_score.cmp(&a.accumulated_score))
                .then_with(|| a.entity_id.cmp(&b.entity_id))
        });

        // Phase 3: Greedy byte-budget packing.
        let mut selected_entities = Vec::new();
        let mut used_bytes: u32 = 0;
        let mut remaining_bytes: u32 = budget_bytes;
        let mut starved_rescued: u32 = 0;
        let mut deferred_count: u32 = 0;
        let mut forced_oversize_used = false;

        if budget_bytes == 0 {
            for item in &scored {
                deferred_count = deferred_count.saturating_add(1);
                if let Some(state) = peer.entities.get_mut(&item.entity_id) {
                    state.total_deferred_count = state.total_deferred_count.saturating_add(1);
                }
            }
        } else {
            for item in &scored {
                let fits_budget = !forced_oversize_used && item.estimated_bytes <= remaining_bytes;
                let force_oversize = !fits_budget
                    && self.config.oversize_policy == OversizePolicy::ForceWhenEmpty
                    && selected_entities.is_empty()
                    && item.estimated_bytes > budget_bytes;

                if fits_budget || force_oversize {
                    if force_oversize {
                        used_bytes = item.estimated_bytes;
                        remaining_bytes = 0;
                        forced_oversize_used = true;
                    } else {
                        used_bytes = used_bytes.saturating_add(item.estimated_bytes);
                        remaining_bytes = budget_bytes.saturating_sub(used_bytes);
                    }

                    selected_entities.push(item.entity_id);
                    if let Some(state) = peer.entities.get_mut(&item.entity_id) {
                        state.accumulated_score = 0;
                        state.ticks_since_last_send = 0;
                        state.total_sent_count = state.total_sent_count.saturating_add(1);
                        if item.is_starved {
                            starved_rescued = starved_rescued.saturating_add(1);
                            state.total_starved_rescues =
                                state.total_starved_rescues.saturating_add(1);
                        }
                    }
                } else {
                    deferred_count = deferred_count.saturating_add(1);
                    if let Some(state) = peer.entities.get_mut(&item.entity_id) {
                        state.total_deferred_count = state.total_deferred_count.saturating_add(1);
                    }
                }
            }
        }

        peer.stats.total_ticks_scheduled = peer.stats.total_ticks_scheduled.saturating_add(1);
        peer.stats.total_entities_selected = peer
            .stats
            .total_entities_selected
            .saturating_add(selected_entities.len() as u64);
        peer.stats.total_entities_deferred = peer
            .stats
            .total_entities_deferred
            .saturating_add(u64::from(deferred_count));
        peer.stats.total_starved_rescued = peer
            .stats
            .total_starved_rescued
            .saturating_add(u64::from(starved_rescued));
        peer.stats.total_bytes_scheduled = peer
            .stats
            .total_bytes_scheduled
            .saturating_add(u64::from(used_bytes));

        PacketSchedulePlan {
            selected_entities,
            used_bytes,
            remaining_bytes,
            starved_rescued,
            deferred_count,
        }
    }

    /// Computes a domain-separated BLAKE3 digest over configuration, all peers, entities, and telemetry.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(SNAPSHOT_PRIORITY_ACCUMULATOR_HASH_DOMAIN);
        self.config.write_blake3(&mut hasher);
        hasher.write_u64(self.peers.len() as u64);
        for (&peer_id, peer_table) in &self.peers {
            hasher.write_u64(peer_id);
            peer_table.write_blake3(&mut hasher);
        }
        hasher.finalize()
    }

    /// Clears all per-peer and per-entity runtime state for Play-in-Editor (PIE) teardown,
    /// leaving `state_hash()` byte-identical to a freshly constructed instance with the same config.
    pub fn reset_for_pie(&mut self) {
        self.peers.clear();
    }
}

impl PieParticipant for SnapshotPriorityAccumulator {
    fn participant_name(&self) -> &'static str {
        "net_snapshot_priority_accumulator"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(Box::new(AccumulatorPieSnapshot {
            config: self.config,
            peers: self.peers.clone(),
        }));
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.peers = snapshot.peers;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[must_use]
fn compute_tick_delta_score(
    candidate: &EntityReplicationCandidate,
    config: &PriorityAccumulatorConfig,
) -> u64 {
    let base = u128::from(candidate.base_priority);
    let dist = u128::from(candidate.distance_weight_bps);
    let scale = u128::from(PRIORITY_BPS_SCALE);
    let raw = if candidate.is_dirty {
        let boost = u128::from(config.dirty_boost_bps);
        base.saturating_mul(dist).saturating_mul(boost) / (scale * scale)
    } else {
        base.saturating_mul(dist) / scale
    };
    let clamped = raw.min(u128::from(config.max_accumulated_score));
    u64::try_from(clamped).unwrap_or(config.max_accumulated_score)
}
