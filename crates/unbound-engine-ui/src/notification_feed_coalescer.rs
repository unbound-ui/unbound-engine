use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const NOTIFICATION_FEED_COALESCER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.notification_feed_coalescer.v1";

pub const NOTIFICATION_FEED_COALESCER_PIE_PARTICIPANT_NAME: &str = "ui_notification_feed_coalescer";

pub const DEFAULT_FEED_MAX_VISIBLE: usize = 5;

pub const DEFAULT_FEED_MAX_PENDING: usize = 64;

pub const DEFAULT_FEED_COALESCE_WINDOW_MS: u32 = 2_000;

pub const DEFAULT_FEED_DEFAULT_TTL_MS: u32 = 4_000;

pub const DEFAULT_FEED_MIN_EMIT_INTERVAL_MS: u32 = 150;

const MIN_RECENT_COALESCE_CAPACITY: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotificationId(pub u64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CoalesceKey(pub u64);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NotificationChannel(pub u16);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NotificationPriority {
    Low,
    #[default]
    Normal,
    High,
    Critical,
}

impl NotificationPriority {
    #[inline]
    const fn hash_discriminant(self) -> u32 {
        match self {
            Self::Low => 1,
            Self::Normal => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FeedConfig {
    pub max_visible: usize,
    pub max_pending: usize,
    pub coalesce_window_ms: u32,
    pub default_ttl_ms: u32,
    pub min_emit_interval_ms: u32,
}

impl Default for FeedConfig {
    fn default() -> Self {
        Self {
            max_visible: DEFAULT_FEED_MAX_VISIBLE,
            max_pending: DEFAULT_FEED_MAX_PENDING,
            coalesce_window_ms: DEFAULT_FEED_COALESCE_WINDOW_MS,
            default_ttl_ms: DEFAULT_FEED_DEFAULT_TTL_MS,
            min_emit_interval_ms: DEFAULT_FEED_MIN_EMIT_INTERVAL_MS,
        }
    }
}

impl FeedConfig {
    #[must_use]
    pub const fn new(
        max_visible: usize,
        max_pending: usize,
        coalesce_window_ms: u32,
        default_ttl_ms: u32,
        min_emit_interval_ms: u32,
    ) -> Self {
        Self {
            max_visible,
            max_pending,
            coalesce_window_ms,
            default_ttl_ms,
            min_emit_interval_ms,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IncomingNotification {
    pub key: Option<CoalesceKey>,
    pub channel: NotificationChannel,
    pub priority: NotificationPriority,
    pub delta_count: u32,
    pub ttl_override_ms: Option<u32>,
    pub payload_tag: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VisibleNotification {
    pub id: NotificationId,
    pub key: Option<CoalesceKey>,
    pub channel: NotificationChannel,
    pub priority: NotificationPriority,
    pub accumulated_count: u64,
    pub remaining_ttl_ms: u32,
    pub merge_hits: u32,
    pub payload_tag: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedSnapshot {
    pub visible: Vec<VisibleNotification>,
    pub pending_count: usize,
    pub dropped_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NotificationEntry {
    id: NotificationId,
    key: Option<CoalesceKey>,
    channel: NotificationChannel,
    priority: NotificationPriority,
    accumulated_count: u64,
    remaining_ttl_ms: u32,
    merge_hits: u32,
    payload_tag: u32,
    last_update_seq: u64,
    enqueued_seq: u64,
    last_updated_ms: u64,
}

impl NotificationEntry {
    #[inline]
    const fn to_visible(self) -> VisibleNotification {
        VisibleNotification {
            id: self.id,
            key: self.key,
            channel: self.channel,
            priority: self.priority,
            accumulated_count: self.accumulated_count,
            remaining_ttl_ms: self.remaining_ttl_ms,
            merge_hits: self.merge_hits,
            payload_tag: self.payload_tag,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecentCoalesceRecord {
    id: NotificationId,
    channel: NotificationChannel,
    priority: NotificationPriority,
    accumulated_count: u64,
    merge_hits: u32,
    payload_tag: u32,
    last_updated_ms: u64,
}

#[derive(Debug, Clone)]
struct NotificationFeedPieSnapshot {
    config: FeedConfig,
    visible: Vec<NotificationEntry>,
    pending: Vec<NotificationEntry>,
    recent_coalesce: BTreeMap<CoalesceKey, RecentCoalesceRecord>,
    logical_clock_ms: u64,
    emit_cooldown_remaining_ms: u32,
    next_notification_id: u64,
    next_update_seq: u64,
    next_enqueued_seq: u64,
    dropped_count: u64,
}

#[derive(Debug, Clone)]
pub struct NotificationFeedCoalescer {
    config: FeedConfig,
    visible: Vec<NotificationEntry>,
    pending: Vec<NotificationEntry>,
    recent_coalesce: BTreeMap<CoalesceKey, RecentCoalesceRecord>,
    logical_clock_ms: u64,
    emit_cooldown_remaining_ms: u32,
    next_notification_id: u64,
    next_update_seq: u64,
    next_enqueued_seq: u64,
    dropped_count: u64,
    pie_snapshot: Option<NotificationFeedPieSnapshot>,
}

impl NotificationFeedCoalescer {
    #[must_use]
    pub fn new(config: FeedConfig) -> Self {
        Self {
            config,
            visible: Vec::new(),
            pending: Vec::new(),
            recent_coalesce: BTreeMap::new(),
            logical_clock_ms: 0,
            emit_cooldown_remaining_ms: 0,
            next_notification_id: 1,
            next_update_seq: 1,
            next_enqueued_seq: 1,
            dropped_count: 0,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> FeedConfig {
        self.config
    }

    #[must_use]
    pub const fn logical_clock_ms(&self) -> u64 {
        self.logical_clock_ms
    }

    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn visible_count(&self) -> usize {
        self.visible.len()
    }

    pub fn push(&mut self, item: IncomingNotification) -> NotificationId {
        let resolved_ttl_ms = item.ttl_override_ms.unwrap_or(self.config.default_ttl_ms);

        if let Some(key) = item.key {
            if let Some(idx) = self.visible.iter().position(|e| e.key == Some(key)) {
                let update_seq = self.alloc_update_seq();
                let entry = &mut self.visible[idx];
                entry.accumulated_count = entry
                    .accumulated_count
                    .saturating_add(u64::from(item.delta_count));
                entry.merge_hits = entry.merge_hits.saturating_add(1);
                entry.remaining_ttl_ms = resolved_ttl_ms;
                entry.priority = entry.priority.max(item.priority);
                entry.payload_tag = item.payload_tag;
                entry.last_update_seq = update_seq;
                entry.last_updated_ms = self.logical_clock_ms;
                let id = entry.id;
                self.sort_visible();
                return id;
            }

            if let Some(idx) = self.pending.iter().position(|e| e.key == Some(key)) {
                let update_seq = self.alloc_update_seq();
                let mut entry = self.pending.remove(idx);
                entry.accumulated_count = entry
                    .accumulated_count
                    .saturating_add(u64::from(item.delta_count));
                entry.merge_hits = entry.merge_hits.saturating_add(1);
                entry.remaining_ttl_ms = resolved_ttl_ms;
                entry.priority = entry.priority.max(item.priority);
                entry.payload_tag = item.payload_tag;
                entry.last_update_seq = update_seq;
                entry.last_updated_ms = self.logical_clock_ms;
                let id = entry.id;
                self.admit_entry(entry);
                return id;
            }

            if let Some(record) = self.recent_coalesce.remove(&key) {
                let within_window = self.config.coalesce_window_ms > 0
                    && self.logical_clock_ms.saturating_sub(record.last_updated_ms)
                        <= u64::from(self.config.coalesce_window_ms);
                if within_window {
                    let update_seq = self.alloc_update_seq();
                    let enqueued_seq = self.alloc_enqueued_seq();
                    let entry = NotificationEntry {
                        id: record.id,
                        key: Some(key),
                        channel: item.channel,
                        priority: record.priority.max(item.priority),
                        accumulated_count: record
                            .accumulated_count
                            .saturating_add(u64::from(item.delta_count)),
                        remaining_ttl_ms: resolved_ttl_ms,
                        merge_hits: record.merge_hits.saturating_add(1),
                        payload_tag: item.payload_tag,
                        last_update_seq: update_seq,
                        enqueued_seq,
                        last_updated_ms: self.logical_clock_ms,
                    };
                    let id = entry.id;
                    self.admit_entry(entry);
                    return id;
                }
            }
        }

        let id = self.alloc_notification_id();
        let update_seq = self.alloc_update_seq();
        let enqueued_seq = self.alloc_enqueued_seq();
        let entry = NotificationEntry {
            id,
            key: item.key,
            channel: item.channel,
            priority: item.priority,
            accumulated_count: u64::from(item.delta_count),
            remaining_ttl_ms: resolved_ttl_ms,
            merge_hits: 0,
            payload_tag: item.payload_tag,
            last_update_seq: update_seq,
            enqueued_seq,
            last_updated_ms: self.logical_clock_ms,
        };
        self.admit_entry(entry);
        id
    }

    pub fn dismiss(&mut self, id: NotificationId) -> bool {
        if let Some(idx) = self.visible.iter().position(|e| e.id == id) {
            let removed = self.visible.remove(idx);
            if let Some(key) = removed.key {
                self.recent_coalesce.remove(&key);
            }
            return true;
        }
        if let Some(idx) = self.pending.iter().position(|e| e.id == id) {
            let removed = self.pending.remove(idx);
            if let Some(key) = removed.key {
                self.recent_coalesce.remove(&key);
            }
            return true;
        }
        false
    }

    pub fn tick(&mut self, dt_ms: u32) -> FeedSnapshot {
        self.logical_clock_ms = self.logical_clock_ms.saturating_add(u64::from(dt_ms));
        self.emit_cooldown_remaining_ms = self.emit_cooldown_remaining_ms.saturating_sub(dt_ms);

        let mut expired_entries = Vec::new();
        let mut retained_visible = Vec::with_capacity(self.visible.len());
        for mut entry in self.visible.drain(..) {
            entry.remaining_ttl_ms = entry.remaining_ttl_ms.saturating_sub(dt_ms);
            if entry.remaining_ttl_ms == 0 {
                expired_entries.push(entry);
            } else {
                retained_visible.push(entry);
            }
        }
        self.visible = retained_visible;

        if self.config.coalesce_window_ms > 0 {
            for entry in expired_entries {
                if let Some(key) = entry.key {
                    self.record_recent_coalesce(key, entry);
                }
            }
        }

        self.prune_recent_coalesce();
        self.promote_pending();
        self.sort_visible();
        self.snapshot()
    }

    #[must_use]
    pub fn snapshot(&self) -> FeedSnapshot {
        FeedSnapshot {
            visible: self
                .visible
                .iter()
                .map(|entry| entry.to_visible())
                .collect(),
            pending_count: self.pending.len(),
            dropped_count: self.dropped_count,
        }
    }

    pub fn reset_for_pie(&mut self) {
        self.visible.clear();
        self.pending.clear();
        self.recent_coalesce.clear();
        self.logical_clock_ms = 0;
        self.emit_cooldown_remaining_ms = 0;
        self.next_notification_id = 1;
        self.next_update_seq = 1;
        self.next_enqueued_seq = 1;
        self.dropped_count = 0;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(NOTIFICATION_FEED_COALESCER_STATE_HASH_DOMAIN);

        hasher.write_u64(self.config.max_visible as u64);
        hasher.write_u64(self.config.max_pending as u64);
        hasher.write_u32(self.config.coalesce_window_ms);
        hasher.write_u32(self.config.default_ttl_ms);
        hasher.write_u32(self.config.min_emit_interval_ms);

        hasher.write_u64(self.logical_clock_ms);
        hasher.write_u32(self.emit_cooldown_remaining_ms);
        hasher.write_u64(self.next_notification_id);
        hasher.write_u64(self.next_update_seq);
        hasher.write_u64(self.next_enqueued_seq);
        hasher.write_u64(self.dropped_count);

        hasher.write_u64(self.visible.len() as u64);
        for entry in &self.visible {
            write_entry_hash(&mut hasher, *entry);
        }

        hasher.write_u64(self.pending.len() as u64);
        for entry in &self.pending {
            write_entry_hash(&mut hasher, *entry);
        }

        hasher.write_u64(self.recent_coalesce.len() as u64);
        for (key, record) in &self.recent_coalesce {
            hasher.write_u64(key.0);
            hasher.write_u64(record.id.0);
            hasher.write_u32(u32::from(record.channel.0));
            hasher.write_u32(record.priority.hash_discriminant());
            hasher.write_u64(record.accumulated_count);
            hasher.write_u32(record.merge_hits);
            hasher.write_u32(record.payload_tag);
            hasher.write_u64(record.last_updated_ms);
        }

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_hash())
    }

    fn admit_entry(&mut self, entry: NotificationEntry) {
        if self.config.max_visible == 0 {
            self.enqueue_pending(entry);
            return;
        }

        if entry.priority == NotificationPriority::Critical {
            if self.visible.len() < self.config.max_visible {
                self.visible.push(entry);
                self.sort_visible();
                return;
            }
            if let Some(victim_idx) = self.find_preemptible_visible_victim() {
                let victim = self.visible.remove(victim_idx);
                self.visible.push(entry);
                self.sort_visible();
                self.enqueue_pending(victim);
                return;
            }
            self.enqueue_pending(entry);
            return;
        }

        if self.visible.len() < self.config.max_visible && self.emit_cooldown_remaining_ms == 0 {
            self.visible.push(entry);
            self.sort_visible();
            self.emit_cooldown_remaining_ms = self.config.min_emit_interval_ms;
        } else {
            self.enqueue_pending(entry);
        }
    }

    fn promote_pending(&mut self) {
        if self.config.max_visible == 0 || self.pending.is_empty() {
            return;
        }

        while let Some(best_idx) = self.find_best_pending_index() {
            let candidate_priority = self.pending[best_idx].priority;

            if candidate_priority == NotificationPriority::Critical {
                if self.visible.len() < self.config.max_visible {
                    let mut entry = self.pending.remove(best_idx);
                    entry.last_update_seq = self.alloc_update_seq();
                    entry.last_updated_ms = self.logical_clock_ms;
                    self.visible.push(entry);
                    continue;
                }
                if let Some(victim_idx) = self.find_preemptible_visible_victim() {
                    let mut entry = self.pending.remove(best_idx);
                    entry.last_update_seq = self.alloc_update_seq();
                    entry.last_updated_ms = self.logical_clock_ms;
                    let victim = self.visible.remove(victim_idx);
                    self.visible.push(entry);
                    self.enqueue_pending(victim);
                    continue;
                }
                break;
            }

            if self.visible.len() >= self.config.max_visible || self.emit_cooldown_remaining_ms > 0
            {
                break;
            }

            let mut entry = self.pending.remove(best_idx);
            entry.last_update_seq = self.alloc_update_seq();
            entry.last_updated_ms = self.logical_clock_ms;
            self.visible.push(entry);
            self.emit_cooldown_remaining_ms = self.config.min_emit_interval_ms;
        }
    }

    fn enqueue_pending(&mut self, entry: NotificationEntry) {
        if self.config.max_pending == 0 {
            self.dropped_count = self.dropped_count.saturating_add(1);
            return;
        }

        if self.pending.len() >= self.config.max_pending {
            if let Some(victim_idx) = self.find_pending_eviction_victim() {
                let victim = self.pending[victim_idx];
                if entry.priority < victim.priority {
                    self.dropped_count = self.dropped_count.saturating_add(1);
                    return;
                }
                self.pending.remove(victim_idx);
                self.dropped_count = self.dropped_count.saturating_add(1);
            } else {
                self.dropped_count = self.dropped_count.saturating_add(1);
                return;
            }
        }

        self.pending.push(entry);
        self.sort_pending();
    }

    fn find_preemptible_visible_victim(&self) -> Option<usize> {
        self.visible
            .iter()
            .enumerate()
            .filter(|(_, e)| e.priority < NotificationPriority::Critical)
            .min_by(|(_, a), (_, b)| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.last_update_seq.cmp(&b.last_update_seq))
                    .then_with(|| a.id.cmp(&b.id))
            })
            .map(|(idx, _)| idx)
    }

    fn find_best_pending_index(&self) -> Option<usize> {
        self.pending
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| a.enqueued_seq.cmp(&b.enqueued_seq))
                    .then_with(|| a.id.cmp(&b.id))
            })
            .map(|(idx, _)| idx)
    }

    fn find_pending_eviction_victim(&self) -> Option<usize> {
        self.pending
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| a.enqueued_seq.cmp(&b.enqueued_seq))
                    .then_with(|| a.id.cmp(&b.id))
            })
            .map(|(idx, _)| idx)
    }

    fn sort_visible(&mut self) {
        self.visible.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.last_update_seq.cmp(&a.last_update_seq))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    fn sort_pending(&mut self) {
        self.pending.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.enqueued_seq.cmp(&b.enqueued_seq))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    fn record_recent_coalesce(&mut self, key: CoalesceKey, entry: NotificationEntry) {
        let cap = self
            .config
            .max_visible
            .saturating_add(self.config.max_pending)
            .max(MIN_RECENT_COALESCE_CAPACITY);
        if self.recent_coalesce.len() >= cap
            && !self.recent_coalesce.contains_key(&key)
            && let Some(oldest_key) = self
                .recent_coalesce
                .iter()
                .min_by(|(ka, ra), (kb, rb)| {
                    ra.last_updated_ms
                        .cmp(&rb.last_updated_ms)
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, _)| *k)
        {
            self.recent_coalesce.remove(&oldest_key);
        }

        self.recent_coalesce.insert(
            key,
            RecentCoalesceRecord {
                id: entry.id,
                channel: entry.channel,
                priority: entry.priority,
                accumulated_count: entry.accumulated_count,
                merge_hits: entry.merge_hits,
                payload_tag: entry.payload_tag,
                last_updated_ms: entry.last_updated_ms,
            },
        );
    }

    fn prune_recent_coalesce(&mut self) {
        if self.config.coalesce_window_ms == 0 {
            self.recent_coalesce.clear();
            return;
        }
        let window = u64::from(self.config.coalesce_window_ms);
        let now = self.logical_clock_ms;
        self.recent_coalesce
            .retain(|_, record| now.saturating_sub(record.last_updated_ms) <= window);
    }

    #[inline]
    fn alloc_notification_id(&mut self) -> NotificationId {
        let id = NotificationId(self.next_notification_id);
        self.next_notification_id = self.next_notification_id.saturating_add(1);
        id
    }

    #[inline]
    fn alloc_update_seq(&mut self) -> u64 {
        let seq = self.next_update_seq;
        self.next_update_seq = self.next_update_seq.saturating_add(1);
        seq
    }

    #[inline]
    fn alloc_enqueued_seq(&mut self) -> u64 {
        let seq = self.next_enqueued_seq;
        self.next_enqueued_seq = self.next_enqueued_seq.saturating_add(1);
        seq
    }
}

impl PieParticipant for NotificationFeedCoalescer {
    fn participant_name(&self) -> &'static str {
        NOTIFICATION_FEED_COALESCER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(NotificationFeedPieSnapshot {
            config: self.config,
            visible: self.visible.clone(),
            pending: self.pending.clone(),
            recent_coalesce: self.recent_coalesce.clone(),
            logical_clock_ms: self.logical_clock_ms,
            emit_cooldown_remaining_ms: self.emit_cooldown_remaining_ms,
            next_notification_id: self.next_notification_id,
            next_update_seq: self.next_update_seq,
            next_enqueued_seq: self.next_enqueued_seq,
            dropped_count: self.dropped_count,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.visible = snapshot.visible;
            self.pending = snapshot.pending;
            self.recent_coalesce = snapshot.recent_coalesce;
            self.logical_clock_ms = snapshot.logical_clock_ms;
            self.emit_cooldown_remaining_ms = snapshot.emit_cooldown_remaining_ms;
            self.next_notification_id = snapshot.next_notification_id;
            self.next_update_seq = snapshot.next_update_seq;
            self.next_enqueued_seq = snapshot.next_enqueued_seq;
            self.dropped_count = snapshot.dropped_count;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        NotificationFeedCoalescer::state_hash(self)
    }
}

#[inline]
fn write_entry_hash(hasher: &mut Blake3Hasher, entry: NotificationEntry) {
    hasher.write_u64(entry.id.0);
    match entry.key {
        None => hasher.write_bool(false),
        Some(key) => {
            hasher.write_bool(true);
            hasher.write_u64(key.0);
        }
    }
    hasher.write_u32(u32::from(entry.channel.0));
    hasher.write_u32(entry.priority.hash_discriminant());
    hasher.write_u64(entry.accumulated_count);
    hasher.write_u32(entry.remaining_ttl_ms);
    hasher.write_u32(entry.merge_hits);
    hasher.write_u32(entry.payload_tag);
    hasher.write_u64(entry.last_update_seq);
    hasher.write_u64(entry.enqueued_seq);
    hasher.write_u64(entry.last_updated_ms);
}
