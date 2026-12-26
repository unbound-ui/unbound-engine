use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::uid::AssetUid;

pub const DEFAULT_MAX_RESIDENT_BYTES: u64 = 64 * 1024 * 1024;

pub const DEFAULT_MAX_BYTES_PER_STEP: u64 = 4 * 1024 * 1024;

pub const DEFAULT_MAX_LOADS_PER_STEP: usize = 16;

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum StreamingPriority {
    Critical = 0,
    High = 1,
    #[default]
    Normal = 2,
    Low = 3,
    Background = 4,
}

impl StreamingPriority {
    const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingBudgetConfig {
    pub max_resident_bytes: u64,
    pub max_bytes_per_step: u64,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingRequest {
    pub uid: AssetUid,
    pub priority: StreamingPriority,
    pub logical_tick: u64,
    pub byte_len: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidentAsset {
    pub uid: AssetUid,
    pub byte_len: u64,
    pub pin_count: u32,
    pub loaded_tick: u64,
    pub last_used_tick: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingTelemetry {
    pub requests_enqueued: u64,
    pub deduped_requests: u64,
    pub cache_hits: u64,
    pub loads_completed: u64,
    pub bytes_loaded: u64,
    pub evictions: u64,
    pub bytes_evicted: u64,
    pub eviction_blocked_by_pins: u64,
    pub rejected_oversized: u64,
    pub peak_resident_bytes: u64,
    pub steps_executed: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingStepReport {
    pub tick: u64,
    pub loaded: Vec<AssetUid>,
    pub evicted: Vec<AssetUid>,
    pub deferred_budget_exhausted: Vec<AssetUid>,
    pub rejected_oversized: Vec<AssetUid>,
    pub bytes_loaded: u64,
    pub bytes_evicted: u64,
    pub resident_bytes_after: u64,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetStreamingScheduler {
    config: StreamingBudgetConfig,
    queue: BTreeSet<QueueKey>,
    pending_by_uid: BTreeMap<AssetUid, PendingEntry>,
    resident: BTreeMap<AssetUid, ResidentAsset>,
    lru_unpinned: BTreeSet<(u64, AssetUid)>,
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

    #[must_use]
    pub const fn config(&self) -> StreamingBudgetConfig {
        self.config
    }

    pub fn set_config(&mut self, config: StreamingBudgetConfig) -> Vec<AssetUid> {
        self.config = config;
        self.evict_to_budget()
    }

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

    pub fn cancel_request(&mut self, uid: AssetUid) -> bool {
        let Some(entry) = self.pending_by_uid.remove(&uid) else {
            return false;
        };
        self.queue.remove(&entry.key);
        true
    }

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

    #[must_use]
    pub fn pin_count(&self, uid: AssetUid) -> u32 {
        self.pin_counts.get(&uid).copied().unwrap_or(0)
    }

    #[must_use]
    pub fn is_pinned(&self, uid: AssetUid) -> bool {
        self.pin_count(uid) > 0
    }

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

    pub fn step(&mut self, current_tick: u64) -> StreamingStepReport {
        self.telemetry.steps_executed = self.telemetry.steps_executed.saturating_add(1);

        let mut report = StreamingStepReport {
            tick: current_tick,
            ..StreamingStepReport::default()
        };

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

            if pending.byte_len > self.config.max_resident_bytes {
                self.queue.remove(&key);
                self.pending_by_uid.remove(&key.uid);
                self.telemetry.rejected_oversized =
                    self.telemetry.rejected_oversized.saturating_add(1);
                report.rejected_oversized.push(key.uid);
                continue;
            }

            if self.config.max_bytes_per_step > 0
                && report.bytes_loaded > 0
                && report.bytes_loaded.saturating_add(pending.byte_len)
                    > self.config.max_bytes_per_step
            {
                break;
            }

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
            self.telemetry.bytes_loaded =
                self.telemetry.bytes_loaded.saturating_add(pending.byte_len);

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

    #[must_use]
    pub fn is_resident(&self, uid: AssetUid) -> bool {
        self.resident.contains_key(&uid)
    }

    #[must_use]
    pub fn resident(&self, uid: AssetUid) -> Option<&ResidentAsset> {
        self.resident.get(&uid)
    }

    #[must_use]
    pub fn resident_len(&self) -> usize {
        self.resident.len()
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending_by_uid.len()
    }

    #[must_use]
    pub const fn resident_bytes(&self) -> u64 {
        self.resident_bytes
    }

    #[must_use]
    pub const fn pinned_bytes(&self) -> u64 {
        self.pinned_bytes
    }

    #[must_use]
    pub const fn evictable_bytes(&self) -> u64 {
        self.resident_bytes.saturating_sub(self.pinned_bytes)
    }

    #[must_use]
    pub const fn telemetry(&self) -> &StreamingTelemetry {
        &self.telemetry
    }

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

    #[must_use]
    pub fn resident_uids(&self) -> Vec<AssetUid> {
        self.resident.keys().copied().collect()
    }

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
