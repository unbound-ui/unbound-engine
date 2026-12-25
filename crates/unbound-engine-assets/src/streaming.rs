//! Deterministic CPU-only asset streaming budget scheduler and priority prefetch queue.
//!
//! Zero `HashMap`, zero `HashSet`, zero `Instant::now`, and zero `SystemTime`:
//! - Pending load/prefetch requests are ordered strictly by `(priority, logical_tick, asset_uid)`.
//! - Resident memory is bounded by [`StreamingBudgetConfig::max_resident_bytes`].
//! - Pinned assets (`pin_count > 0`) are reference-count protected and cannot be evicted.
//! - Unpinned resident assets are evicted deterministically in LRU order `(last_used_tick, asset_uid)`.
//! - [`AssetStreamingScheduler::reset_for_pie`] wipes all runtime residency, queue, pin, and
//!   telemetry state with zero residual while preserving the budget configuration.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::uid::AssetUid;

/// Default maximum resident asset memory budget (64 MiB).
pub const DEFAULT_MAX_RESIDENT_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum bytes admitted per scheduler step (4 MiB).
pub const DEFAULT_MAX_BYTES_PER_STEP: u64 = 4 * 1024 * 1024;

/// Default maximum asset loads admitted per scheduler step.
pub const DEFAULT_MAX_LOADS_PER_STEP: usize = 16;

/// Deterministic streaming priority tier.
///
/// Smaller discriminant values have higher scheduling urgency (`Critical < High < Normal < Low < Background`).
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum StreamingPriority {
    /// Immediate gameplay-critical assets.
    Critical = 0,
    /// High-priority visible or player-proximate assets.
    High = 1,
    /// Standard streaming priority.
    #[default]
    Normal = 2,
    /// Low-priority background prefetching.
    Low = 3,
    /// Speculative cache warming.
    Background = 4,
}

impl StreamingPriority {
    const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Byte and per-step admission budget configuration for [`AssetStreamingScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingBudgetConfig {
    /// Maximum resident memory budget in bytes.
    pub max_resident_bytes: u64,
    /// Maximum bytes admitted in a single `step` (`0` means unlimited per step, still bounded by `max_resident_bytes`).
    pub max_bytes_per_step: u64,
    /// Maximum number of assets admitted in a single `step` (`0` means unlimited per step).
    pub max_loads_per_step: usize,
}

impl Default for StreamingBudgetConfig {
    fn default() -> Self {
        Self {
            max_resident_bytes: DEFAULT_MAX_RESIDENT_BYTES,
            max_bytes_per_step: DEFAULT_MAX_BYTES_PER_STEP,
            max_loads_per_step: DEFAULT_MAX_LOADS_PER_STEP,
        }
    }
}

impl StreamingBudgetConfig {
    /// Constructs a new [`StreamingBudgetConfig`].
    #[must_use]
    pub const fn new(
        max_resident_bytes: u64,
        max_bytes_per_step: u64,
        max_loads_per_step: usize,
    ) -> Self {
        Self {
            max_resident_bytes,
            max_bytes_per_step,
            max_loads_per_step,
        }
    }
}

/// Pending streaming or prefetch request in [`AssetStreamingScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingRequest {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Scheduling priority tier.
    pub priority: StreamingPriority,
    /// Logical tick when the request was enqueued (or upgraded).
    pub logical_tick: u64,
    /// Estimated or exact resident byte footprint of the asset.
    pub byte_len: u64,
}

/// Resident asset record tracked by [`AssetStreamingScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentAsset {
    /// Stable asset unique identifier.
    pub uid: AssetUid,
    /// Resident memory footprint in bytes.
    pub byte_len: u64,
    /// Active pin reference count (`> 0` prevents eviction).
    pub pin_count: u32,
    /// Logical tick when this asset became resident.
    pub loaded_tick: u64,
    /// Most recent logical tick when this asset was loaded or touched.
    pub last_used_tick: u64,
}

/// Cumulative deterministic telemetry counters for [`AssetStreamingScheduler`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingTelemetry {
    /// Total new requests inserted into the priority queue.
    pub requests_enqueued: u64,
    /// Requests deduplicated against an already-queued asset (including priority upgrades).
    pub deduped_requests: u64,
    /// Requests satisfied immediately because the asset was already resident.
    pub cache_hits: u64,
    /// Total assets admitted into residency.
    pub loads_completed: u64,
    /// Cumulative bytes admitted into residency.
    pub bytes_loaded: u64,
    /// Total unpinned resident assets evicted to satisfy budget constraints.
    pub evictions: u64,
    /// Cumulative bytes reclaimed via deterministic LRU eviction.
    pub bytes_evicted: u64,
    /// Number of scheduling attempts blocked because remaining resident bytes were pinned.
    pub eviction_blocked_by_pins: u64,
    /// Number of requests rejected because `byte_len > max_resident_bytes`.
    pub rejected_oversized: u64,
    /// High-water mark of resident bytes observed since creation or last PIE reset.
    pub peak_resident_bytes: u64,
    /// Total `step` invocations executed.
    pub steps_executed: u64,
}

/// Structured per-step outcome returned by [`AssetStreamingScheduler::step`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingStepReport {
    /// Logical tick supplied to `step`.
    pub tick: u64,
    /// Assets admitted into residency during this step, in exact dispatch order.
    pub loaded: Vec<AssetUid>,
    /// Unpinned assets evicted during this step, in exact deterministic LRU order.
    pub evicted: Vec<AssetUid>,
    /// Pending assets deferred because pinned residency prevented freeing enough bytes.
    pub deferred_budget_exhausted: Vec<AssetUid>,
    /// Pending assets dropped because their byte size exceeds `max_resident_bytes`.
    pub rejected_oversized: Vec<AssetUid>,
    /// Total bytes admitted during this step.
    pub bytes_loaded: u64,
    /// Total bytes evicted during this step.
    pub bytes_evicted: u64,
    /// Resident bytes after this step completes.
    pub resident_bytes_after: u64,
    /// Pinned resident bytes after this step completes.
    pub pinned_bytes_after: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct QueueKey {
    priority: StreamingPriority,
    logical_tick: u64,
    uid: AssetUid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingEntry {
    key: QueueKey,
    byte_len: u64,
}

/// Deterministic CPU-only asset streaming scheduler with priority prefetch queue,
/// byte budget enforcement, reference-counted pin protection, and LRU eviction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetStreamingScheduler {
    config: StreamingBudgetConfig,
    queue: BTreeSet<QueueKey>,
    pending_by_uid: BTreeMap<AssetUid, PendingEntry>,
    resident: BTreeMap<AssetUid, ResidentAsset>,
    /// Unpinned resident assets indexed strictly by `(last_used_tick, uid)`.
    lru_unpinned: BTreeSet<(u64, AssetUid)>,
    /// Reference counts for pinned assets (supports pre-pinning before residency).
    pin_counts: BTreeMap<AssetUid, u32>,
    resident_bytes: u64,
    pinned_bytes: u64,
    telemetry: StreamingTelemetry,
}

impl Default for AssetStreamingScheduler {
    fn default() -> Self {
        Self::new(StreamingBudgetConfig::default())
    }
}

impl AssetStreamingScheduler {
    /// Creates a new scheduler with the specified [`StreamingBudgetConfig`].
    #[must_use]
    pub fn new(config: StreamingBudgetConfig) -> Self {
        Self {
            config,
            queue: BTreeSet::new(),
            pending_by_uid: BTreeMap::new(),
            resident: BTreeMap::new(),
            lru_unpinned: BTreeSet::new(),
            pin_counts: BTreeMap::new(),
            resident_bytes: 0,
            pinned_bytes: 0,
            telemetry: StreamingTelemetry::default(),
        }
    }

    /// Returns the active budget configuration.
    #[must_use]
    pub const fn config(&self) -> StreamingBudgetConfig {
        self.config
    }

    /// Updates the budget configuration and immediately evicts unpinned LRU entries if needed.
    ///
    /// Returns evicted asset UIDs in deterministic LRU order.
    pub fn set_config(&mut self, config: StreamingBudgetConfig) -> Vec<AssetUid> {
        self.config = config;
        self.evict_to_budget()
    }

    /// Enqueues a streaming/prefetch request ordered by `(priority, logical_tick, uid)`.
    ///
    /// - If `uid` is already resident, touches its `last_used_tick` and records a cache hit.
    /// - If `uid` is already pending, deduplicates and upgrades the queue key when the new
    ///   `(priority, logical_tick)` sorts earlier.
    pub fn enqueue(
        &mut self,
        uid: AssetUid,
        priority: StreamingPriority,
        logical_tick: u64,
        byte_len: u64,
    ) {
        if self.touch(uid, logical_tick) {
            self.telemetry.cache_hits = self.telemetry.cache_hits.saturating_add(1);
            return;
        }

        let new_key = QueueKey {
            priority,
            logical_tick,
            uid,
        };

        if let Some(existing) = self.pending_by_uid.get_mut(&uid) {
            self.telemetry.deduped_requests = self.telemetry.deduped_requests.saturating_add(1);
            existing.byte_len = byte_len;
            if new_key < existing.key {
                self.queue.remove(&existing.key);
                existing.key = new_key;
                self.queue.insert(new_key);
            }
            return;
        }

        self.queue.insert(new_key);
        self.pending_by_uid.insert(
            uid,
            PendingEntry {
                key: new_key,
                byte_len,
            },
        );
        self.telemetry.requests_enqueued = self.telemetry.requests_enqueued.saturating_add(1);
    }

    /// Cancels a pending request if present, returning `true` when removed.
    pub fn cancel_request(&mut self, uid: AssetUid) -> bool {
        let Some(entry) = self.pending_by_uid.remove(&uid) else {
            return false;
        };
        self.queue.remove(&entry.key);
        true
    }

    /// Increments the pin reference count for `uid`, protecting it from LRU eviction.
    ///
    /// May be called either before or after the asset becomes resident. Returns the updated count.
    pub fn pin(&mut self, uid: AssetUid) -> u32 {
        let count = self
            .pin_counts
            .entry(uid)
            .and_modify(|c| *c = c.saturating_add(1))
            .or_insert(1);
        let updated = *count;

        if let Some(entry) = self.resident.get_mut(&uid) {
            let was_unpinned = entry.pin_count == 0;
            entry.pin_count = updated;
            if was_unpinned {
                self.lru_unpinned.remove(&(entry.last_used_tick, uid));
                self.pinned_bytes = self.pinned_bytes.saturating_add(entry.byte_len);
            }
        }
        updated
    }

    /// Decrements the pin reference count for `uid`.
    ///
    /// When the count reaches `0` and the asset is resident, it re-enters the deterministic LRU pool.
    /// Returns the remaining pin count (`0` if unpinned).
    pub fn unpin(&mut self, uid: AssetUid) -> u32 {
        let Some(current) = self.pin_counts.get(&uid).copied() else {
            return 0;
        };
        let next = current.saturating_sub(1);
        if next == 0 {
            self.pin_counts.remove(&uid);
        } else {
            self.pin_counts.insert(uid, next);
        }

        if let Some(entry) = self.resident.get_mut(&uid) {
            let was_pinned = entry.pin_count > 0;
            entry.pin_count = next;
            if was_pinned && next == 0 {
                self.pinned_bytes = self.pinned_bytes.saturating_sub(entry.byte_len);
                self.lru_unpinned.insert((entry.last_used_tick, uid));
            }
        }
        next
    }

    /// Returns the active pin reference count for `uid`.
    #[must_use]
    pub fn pin_count(&self, uid: AssetUid) -> u32 {
        self.pin_counts.get(&uid).copied().unwrap_or(0)
    }

    /// Returns `true` when `uid` has an active pin reference (`pin_count > 0`).
    #[must_use]
    pub fn is_pinned(&self, uid: AssetUid) -> bool {
        self.pin_count(uid) > 0
    }

    /// Refreshes the LRU timestamp of a resident asset to `max(last_used_tick, logical_tick)`.
    ///
    /// Returns `true` if `uid` is currently resident.
    pub fn touch(&mut self, uid: AssetUid, logical_tick: u64) -> bool {
        let Some(entry) = self.resident.get_mut(&uid) else {
            return false;
        };
        if logical_tick > entry.last_used_tick {
            if entry.pin_count == 0 {
                self.lru_unpinned.remove(&(entry.last_used_tick, uid));
                self.lru_unpinned.insert((logical_tick, uid));
            }
            entry.last_used_tick = logical_tick;
        }
        true
    }

    /// Explicitly unloads a resident asset (clearing any pin residency accounting for that slot).
    ///
    /// Returns `true` if the asset was resident and removed.
    pub fn unload(&mut self, uid: AssetUid) -> bool {
        let Some(entry) = self.resident.remove(&uid) else {
            return false;
        };
        self.resident_bytes = self.resident_bytes.saturating_sub(entry.byte_len);
        if entry.pin_count > 0 {
            self.pinned_bytes = self.pinned_bytes.saturating_sub(entry.byte_len);
        } else {
            self.lru_unpinned.remove(&(entry.last_used_tick, uid));
        }
        true
    }

    /// Evicts unpinned resident assets in deterministic `(last_used_tick, uid)` LRU order
    /// until `resident_bytes <= config.max_resident_bytes` or no unpinned assets remain.
    pub fn evict_to_budget(&mut self) -> Vec<AssetUid> {
        let mut evicted = Vec::new();
        while self.resident_bytes > self.config.max_resident_bytes {
            let Some((_tick, uid)) = self.lru_unpinned.pop_first() else {
                break;
            };
            if let Some(removed) = self.resident.remove(&uid) {
                self.resident_bytes = self.resident_bytes.saturating_sub(removed.byte_len);
                self.telemetry.evictions = self.telemetry.evictions.saturating_add(1);
                self.telemetry.bytes_evicted = self
                    .telemetry
                    .bytes_evicted
                    .saturating_add(removed.byte_len);
                evicted.push(uid);
            }
        }
        evicted
    }

    /// Executes one deterministic scheduling step at `current_tick`.
    ///
    /// Dispatches pending requests in strict `(priority, logical_tick, uid)` order while
    /// enforcing per-step load/byte caps, total resident byte budget, pin protection,
    /// and deterministic LRU eviction.
    pub fn step(&mut self, current_tick: u64) -> StreamingStepReport {
        self.telemetry.steps_executed = self.telemetry.steps_executed.saturating_add(1);

        let mut report = StreamingStepReport {
            tick: current_tick,
            ..StreamingStepReport::default()
        };

        // Reclaim any over-budget unpinned entries first (for instance after a budget reduction).
        let pre_evicted = self.evict_to_budget();
        for uid in pre_evicted {
            report.evicted.push(uid);
        }

        let initial_bytes_evicted = self.telemetry.bytes_evicted;
        let ordered_keys: Vec<QueueKey> = self.queue.iter().copied().collect();

        for key in ordered_keys {
            if self.config.max_loads_per_step > 0
                && report.loaded.len() >= self.config.max_loads_per_step
            {
                break;
            }

            let Some(pending) = self.pending_by_uid.get(&key.uid).copied() else {
                self.queue.remove(&key);
                continue;
            };

            // Reject requests that can never fit inside the total resident budget.
            if pending.byte_len > self.config.max_resident_bytes {
                self.queue.remove(&key);
                self.pending_by_uid.remove(&key.uid);
                self.telemetry.rejected_oversized =
                    self.telemetry.rejected_oversized.saturating_add(1);
                report.rejected_oversized.push(key.uid);
                continue;
            }

            // Respect per-step byte cap (allow the first asset in the step to avoid starvation).
            if self.config.max_bytes_per_step > 0
                && report.bytes_loaded > 0
                && report.bytes_loaded.saturating_add(pending.byte_len)
                    > self.config.max_bytes_per_step
            {
                break;
            }

            // Ensure resident memory headroom via deterministic unpinned LRU eviction.
            let target_total = self.resident_bytes.saturating_add(pending.byte_len);
            if target_total > self.config.max_resident_bytes {
                let needed = target_total - self.config.max_resident_bytes;
                if self.evictable_bytes() < needed {
                    self.telemetry.eviction_blocked_by_pins =
                        self.telemetry.eviction_blocked_by_pins.saturating_add(1);
                    report.deferred_budget_exhausted.push(key.uid);
                    continue;
                }

                while self.resident_bytes.saturating_add(pending.byte_len)
                    > self.config.max_resident_bytes
                {
                    let Some((_lru_tick, evict_uid)) = self.lru_unpinned.pop_first() else {
                        break;
                    };
                    if let Some(removed) = self.resident.remove(&evict_uid) {
                        self.resident_bytes = self.resident_bytes.saturating_sub(removed.byte_len);
                        self.telemetry.evictions = self.telemetry.evictions.saturating_add(1);
                        self.telemetry.bytes_evicted = self
                            .telemetry
                            .bytes_evicted
                            .saturating_add(removed.byte_len);
                        report.evicted.push(evict_uid);
                    }
                }
            }

            // Admit the request into residency.
            self.queue.remove(&key);
            self.pending_by_uid.remove(&key.uid);

            let pin_count = self.pin_count(key.uid);
            let resident_entry = ResidentAsset {
                uid: key.uid,
                byte_len: pending.byte_len,
                pin_count,
                loaded_tick: current_tick,
                last_used_tick: current_tick,
            };
            self.resident.insert(key.uid, resident_entry);
            self.resident_bytes = self.resident_bytes.saturating_add(pending.byte_len);
            if pin_count > 0 {
                self.pinned_bytes = self.pinned_bytes.saturating_add(pending.byte_len);
            } else {
                self.lru_unpinned.insert((current_tick, key.uid));
            }

            if self.resident_bytes > self.telemetry.peak_resident_bytes {
                self.telemetry.peak_resident_bytes = self.resident_bytes;
            }
            self.telemetry.loads_completed = self.telemetry.loads_completed.saturating_add(1);
            self.telemetry.bytes_loaded = self
                .telemetry
                .bytes_loaded
                .saturating_add(pending.byte_len);

            report.bytes_loaded = report.bytes_loaded.saturating_add(pending.byte_len);
            report.loaded.push(key.uid);
        }

        report.bytes_evicted = self
            .telemetry
            .bytes_evicted
            .saturating_sub(initial_bytes_evicted);
        report.resident_bytes_after = self.resident_bytes;
        report.pinned_bytes_after = self.pinned_bytes;
        report
    }

    /// Resets all runtime residency, pending queue, pin counts, and telemetry for PIE exit/re-entry.
    ///
    /// Preserves [`StreamingBudgetConfig`] and guarantees zero residual state across sessions.
    pub fn reset_for_pie(&mut self) {
        self.queue.clear();
        self.pending_by_uid.clear();
        self.resident.clear();
        self.lru_unpinned.clear();
        self.pin_counts.clear();
        self.resident_bytes = 0;
        self.pinned_bytes = 0;
        self.telemetry = StreamingTelemetry::default();
    }

    /// Returns `true` if `uid` is currently resident.
    #[must_use]
    pub fn is_resident(&self, uid: AssetUid) -> bool {
        self.resident.contains_key(&uid)
    }

    /// Returns the resident asset metadata for `uid`, if loaded.
    #[must_use]
    pub fn resident(&self, uid: AssetUid) -> Option<&ResidentAsset> {
        self.resident.get(&uid)
    }

    /// Returns the number of currently resident assets.
    #[must_use]
    pub fn resident_len(&self) -> usize {
        self.resident.len()
    }

    /// Returns the number of pending requests in the prefetch queue.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending_by_uid.len()
    }

    /// Returns total currently resident bytes.
    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }

    /// Returns total currently pinned resident bytes.
    #[must_use]
    pub const fn pinned_bytes(&self) -> u64 {
        self.pinned_bytes
    }

    /// Returns total unpinned resident bytes eligible for LRU eviction.
    #[must_use]
    pub const fn evictable_bytes(&self) -> u64 {
        self.resident_bytes.saturating_sub(self.pinned_bytes)
    }

    /// Returns cumulative structured telemetry counters.
    #[must_use]
    pub const fn telemetry(&self) -> &StreamingTelemetry {
        &self.telemetry
    }

    /// Returns pending requests in exact deterministic `(priority, logical_tick, uid)` order.
    #[must_use]
    pub fn pending_requests(&self) -> Vec<StreamingRequest> {
        self.queue
            .iter()
            .filter_map(|key| {
                let entry = self.pending_by_uid.get(&key.uid)?;
                Some(StreamingRequest {
                    uid: key.uid,
                    priority: key.priority,
                    logical_tick: key.logical_tick,
                    byte_len: entry.byte_len,
                })
            })
            .collect()
    }

    /// Returns resident asset UIDs in deterministic ascending order.
    #[must_use]
    pub fn resident_uids(&self) -> Vec<AssetUid> {
        self.resident.keys().copied().collect()
    }

    /// Computes a bit-exact `BLAKE3` digest over the entire scheduler state.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"unbound-engine-streaming-state-v1:");
        hasher.update(&self.config.max_resident_bytes.to_le_bytes());
        hasher.update(&self.config.max_bytes_per_step.to_le_bytes());
        hasher.update(&(self.config.max_loads_per_step as u64).to_le_bytes());
        hasher.update(&self.resident_bytes.to_le_bytes());
        hasher.update(&self.pinned_bytes.to_le_bytes());

        hasher.update(&self.telemetry.requests_enqueued.to_le_bytes());
        hasher.update(&self.telemetry.deduped_requests.to_le_bytes());
        hasher.update(&self.telemetry.cache_hits.to_le_bytes());
        hasher.update(&self.telemetry.loads_completed.to_le_bytes());
        hasher.update(&self.telemetry.bytes_loaded.to_le_bytes());
        hasher.update(&self.telemetry.evictions.to_le_bytes());
        hasher.update(&self.telemetry.bytes_evicted.to_le_bytes());
        hasher.update(&self.telemetry.eviction_blocked_by_pins.to_le_bytes());
        hasher.update(&self.telemetry.rejected_oversized.to_le_bytes());
        hasher.update(&self.telemetry.peak_resident_bytes.to_le_bytes());
        hasher.update(&self.telemetry.steps_executed.to_le_bytes());

        hasher.update(&(self.queue.len() as u64).to_le_bytes());
        for key in &self.queue {
            hasher.update(&[key.priority.as_u8()]);
            hasher.update(&key.logical_tick.to_le_bytes());
            hasher.update(&key.uid.as_u128().to_le_bytes());
            if let Some(entry) = self.pending_by_uid.get(&key.uid) {
                hasher.update(&entry.byte_len.to_le_bytes());
            }
        }

        hasher.update(&(self.resident.len() as u64).to_le_bytes());
        for (uid, entry) in &self.resident {
            hasher.update(&uid.as_u128().to_le_bytes());
            hasher.update(&entry.byte_len.to_le_bytes());
            hasher.update(&entry.pin_count.to_le_bytes());
            hasher.update(&entry.loaded_tick.to_le_bytes());
            hasher.update(&entry.last_used_tick.to_le_bytes());
        }

        hasher.update(&(self.pin_counts.len() as u64).to_le_bytes());
        for (uid, count) in &self.pin_counts {
            hasher.update(&uid.as_u128().to_le_bytes());
            hasher.update(&count.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{AssetStreamingScheduler, StreamingBudgetConfig, StreamingPriority};
    use crate::uid::AssetUid;

    #[test]
    fn queue_orders_by_priority_then_tick_then_uid() {
        let mut scheduler = AssetStreamingScheduler::new(StreamingBudgetConfig::new(10_000, 0, 0));
        let u1 = AssetUid::from_u128(10);
        let u2 = AssetUid::from_u128(5);
        let u3 = AssetUid::from_u128(20);
        let u4 = AssetUid::from_u128(1);

        scheduler.enqueue(u1, StreamingPriority::Normal, 2, 100);
        scheduler.enqueue(u2, StreamingPriority::Normal, 2, 100);
        scheduler.enqueue(u3, StreamingPriority::High, 5, 100);
        scheduler.enqueue(u4, StreamingPriority::Normal, 1, 100);

        let report = scheduler.step(10);
        assert_eq!(report.loaded, vec![u3, u4, u2, u1]);
        assert_eq!(scheduler.telemetry().loads_completed, 4);
    }

    #[test]
    fn pinned_assets_cannot_be_evicted_and_pie_reset_clears_all_state() {
        let cfg = StreamingBudgetConfig::new(200, 0, 0);
        let fresh_digest = AssetStreamingScheduler::new(cfg).state_digest();

        let mut scheduler = AssetStreamingScheduler::new(cfg);
        let a = AssetUid::from_u128(1);
        let b = AssetUid::from_u128(2);
        let c = AssetUid::from_u128(3);

        scheduler.pin(a);
        scheduler.enqueue(a, StreamingPriority::Critical, 1, 120);
        scheduler.enqueue(b, StreamingPriority::Normal, 1, 80);
        let step1 = scheduler.step(1);
        assert_eq!(step1.loaded, vec![a, b]);
        assert_eq!(scheduler.resident_bytes(), 200);
        assert_eq!(scheduler.pinned_bytes(), 120);

        // Requesting 100 bytes cannot fit even after evicting unpinned `b` (80 bytes).
        scheduler.enqueue(c, StreamingPriority::High, 2, 100);
        let step2 = scheduler.step(2);
        assert!(step2.loaded.is_empty());
        assert!(step2.evicted.is_empty());
        assert_eq!(step2.deferred_budget_exhausted, vec![c]);
        assert!(scheduler.is_resident(a));
        assert!(scheduler.is_resident(b));
        assert_eq!(scheduler.telemetry().eviction_blocked_by_pins, 1);

        scheduler.reset_for_pie();
        assert_eq!(scheduler.resident_len(), 0);
        assert_eq!(scheduler.pending_len(), 0);
        assert_eq!(scheduler.resident_bytes(), 0);
        assert_eq!(scheduler.pinned_bytes(), 0);
        assert_eq!(scheduler.pin_count(a), 0);
        assert_eq!(scheduler.state_digest(), fresh_digest);
    }
}
