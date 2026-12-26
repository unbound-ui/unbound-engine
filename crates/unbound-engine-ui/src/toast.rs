use unbound_engine_core::{DeterministicHasher, TimeMachineError};

use crate::time_machine::{BinReader, BinWriter};

pub const DEFAULT_TOAST_MAX_CAPACITY: usize = 8;
pub const DEFAULT_TOAST_TTL_TICKS: u64 = 180;

const TOAST_SNAPSHOT_MAGIC: [u8; 4] = *b"UTST";
const TOAST_SNAPSHOT_VERSION: u16 = 1;
const TOAST_PARTICIPANT_NAME: &str = "unbound_engine_ui::ToastQueue";
const MAX_TOAST_ENTRIES: usize = 4096;
const MAX_TOAST_TEXT_BYTES: usize = 16_384;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToastPriority {
    Low = 0,
    #[default]
    Normal = 1,
    High = 2,
    Critical = 3,
}

impl ToastPriority {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Low),
            1 => Some(Self::Normal),
            2 => Some(Self::High),
            3 => Some(Self::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ToastOverflowPolicy {
    #[default]
    EvictLowestPriorityOldest,
    RejectIncoming,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ToastQueueConfig {
    pub max_capacity: usize,
    pub default_ttl_ticks: u64,
    pub overflow_policy: ToastOverflowPolicy,
}

impl Default for ToastQueueConfig {
    fn default() -> Self {
        Self {
            max_capacity: DEFAULT_TOAST_MAX_CAPACITY,
            default_ttl_ticks: DEFAULT_TOAST_TTL_TICKS,
            overflow_policy: ToastOverflowPolicy::EvictLowestPriorityOldest,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastRequest {
    pub title: String,
    pub message: String,
    pub priority: ToastPriority,
    pub ttl_ticks: Option<u64>,
    pub dedupe_key: Option<String>,
}

impl ToastRequest {
    #[must_use]
    pub fn new(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            priority: ToastPriority::Normal,
            ttl_ticks: None,
            dedupe_key: None,
        }
    }

    #[must_use]
    pub const fn with_priority(mut self, priority: ToastPriority) -> Self {
        self.priority = priority;
        self
    }

    #[must_use]
    pub const fn with_ttl_ticks(mut self, ttl_ticks: u64) -> Self {
        self.ttl_ticks = Some(ttl_ticks);
        self
    }

    #[must_use]
    pub fn with_dedupe_key(mut self, key: impl Into<String>) -> Self {
        self.dedupe_key = Some(key.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastEntry {
    pub id: u64,
    pub title: String,
    pub message: String,
    pub priority: ToastPriority,
    pub created_tick: u64,
    pub expires_at_tick: u64,
    pub dedupe_key: Option<String>,
}

impl ToastEntry {
    #[must_use]
    pub const fn remaining_ticks(&self, current_tick: u64) -> u64 {
        self.expires_at_tick.saturating_sub(current_tick)
    }

    #[must_use]
    pub const fn is_expired(&self, current_tick: u64) -> bool {
        current_tick >= self.expires_at_tick
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToastPushOutcome {
    Enqueued { id: u64, evicted_id: Option<u64> },
    ReplacedDuplicate { id: u64 },
    RejectedFull,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastQueue {
    config: ToastQueueConfig,
    current_tick: u64,
    next_id: u64,
    entries: Vec<ToastEntry>,
}

impl Default for ToastQueue {
    fn default() -> Self {
        Self::with_config(ToastQueueConfig::default())
    }
}

impl ToastQueue {
    #[must_use]
    pub fn new(max_capacity: usize, default_ttl_ticks: u64) -> Self {
        Self::with_config(ToastQueueConfig {
            max_capacity,
            default_ttl_ticks,
            overflow_policy: ToastOverflowPolicy::EvictLowestPriorityOldest,
        })
    }

    #[must_use]
    pub fn with_config(config: ToastQueueConfig) -> Self {
        Self {
            config: ToastQueueConfig {
                max_capacity: config.max_capacity,
                default_ttl_ticks: config.default_ttl_ticks.max(1),
                overflow_policy: config.overflow_policy,
            },
            current_tick: 0,
            next_id: 1,
            entries: Vec::with_capacity(config.max_capacity.min(64)),
        }
    }

    #[must_use]
    pub const fn config(&self) -> ToastQueueConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.config.max_capacity
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[ToastEntry] {
        &self.entries
    }

    #[must_use]
    pub fn top(&self) -> Option<&ToastEntry> {
        self.entries.first()
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&ToastEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    pub fn push(&mut self, request: ToastRequest) -> ToastPushOutcome {
        if self.config.max_capacity == 0 {
            return ToastPushOutcome::RejectedFull;
        }
        let ttl = request
            .ttl_ticks
            .unwrap_or(self.config.default_ttl_ticks)
            .max(1);
        let expires_at_tick = self.current_tick.saturating_add(ttl);

        if let Some(ref key) = request.dedupe_key
            && let Some(existing) = self
                .entries
                .iter_mut()
                .find(|entry| entry.dedupe_key.as_deref() == Some(key.as_str()))
        {
            existing.title = request.title;
            existing.message = request.message;
            existing.priority = request.priority;
            existing.created_tick = self.current_tick;
            existing.expires_at_tick = expires_at_tick;
            let id = existing.id;
            self.sort_entries();
            return ToastPushOutcome::ReplacedDuplicate { id };
        }

        let mut evicted_id = None;
        if self.entries.len() >= self.config.max_capacity {
            match self.config.overflow_policy {
                ToastOverflowPolicy::RejectIncoming => {
                    return ToastPushOutcome::RejectedFull;
                }
                ToastOverflowPolicy::EvictLowestPriorityOldest => {
                    let Some((victim_idx, victim_priority)) = self
                        .entries
                        .iter()
                        .enumerate()
                        .min_by(|(_, a), (_, b)| {
                            a.priority
                                .cmp(&b.priority)
                                .then_with(|| a.created_tick.cmp(&b.created_tick))
                                .then_with(|| a.id.cmp(&b.id))
                        })
                        .map(|(idx, entry)| (idx, entry.priority))
                    else {
                        return ToastPushOutcome::RejectedFull;
                    };
                    if request.priority < victim_priority {
                        return ToastPushOutcome::RejectedFull;
                    }
                    let removed = self.entries.remove(victim_idx);
                    evicted_id = Some(removed.id);
                }
            }
        }

        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.push(ToastEntry {
            id,
            title: request.title,
            message: request.message,
            priority: request.priority,
            created_tick: self.current_tick,
            expires_at_tick,
            dedupe_key: request.dedupe_key,
        });
        self.sort_entries();
        ToastPushOutcome::Enqueued { id, evicted_id }
    }

    pub fn advance_to_tick(&mut self, tick: u64) -> Vec<u64> {
        let mut expired = Vec::new();
        self.advance_to_tick_into(tick, &mut expired);
        expired
    }

    pub fn advance_to_tick_into(&mut self, tick: u64, expired_out: &mut Vec<u64>) {
        if tick > self.current_tick {
            self.current_tick = tick;
        }
        let now = self.current_tick;
        expired_out.clear();
        self.entries.retain(|entry| {
            if entry.is_expired(now) {
                expired_out.push(entry.id);
                false
            } else {
                true
            }
        });
    }

    pub fn advance_by(&mut self, delta_ticks: u64) -> Vec<u64> {
        let target = self.current_tick.saturating_add(delta_ticks);
        self.advance_to_tick(target)
    }

    pub fn advance_by_into(&mut self, delta_ticks: u64, expired_out: &mut Vec<u64>) {
        let target = self.current_tick.saturating_add(delta_ticks);
        self.advance_to_tick_into(target, expired_out);
    }

    pub fn dismiss(&mut self, id: u64) -> bool {
        let before = self.entries.len();
        self.entries.retain(|entry| entry.id != id);
        self.entries.len() != before
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.config.max_capacity as u64);
        hasher.write_u64(self.config.default_ttl_ticks);
        hasher.write_u64(match self.config.overflow_policy {
            ToastOverflowPolicy::EvictLowestPriorityOldest => 1,
            ToastOverflowPolicy::RejectIncoming => 2,
        });
        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_id);
        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_u64(entry.id);
            write_len_str_hash(&mut hasher, &entry.title);
            write_len_str_hash(&mut hasher, &entry.message);
            hasher.write_u64(u64::from(entry.priority.as_u8()));
            hasher.write_u64(entry.created_tick);
            hasher.write_u64(entry.expires_at_tick);
            match entry.dedupe_key.as_deref() {
                Some(key) => {
                    hasher.write_u64(1);
                    write_len_str_hash(&mut hasher, key);
                }
                None => hasher.write_u64(0),
            }
        }
        hasher.finish()
    }

    #[must_use]
    pub fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut writer = BinWriter::new();
        writer.write_raw_bytes(&TOAST_SNAPSHOT_MAGIC);
        writer.write_u16(TOAST_SNAPSHOT_VERSION);
        writer.write_u16(0);
        writer.write_u64(self.config.max_capacity as u64);
        writer.write_u64(self.config.default_ttl_ticks);
        writer.write_u8(match self.config.overflow_policy {
            ToastOverflowPolicy::EvictLowestPriorityOldest => 1,
            ToastOverflowPolicy::RejectIncoming => 2,
        });
        writer.write_u64(self.current_tick);
        writer.write_u64(self.next_id);
        writer.write_len(self.entries.len());
        for entry in &self.entries {
            writer.write_u64(entry.id);
            writer.write_str(&entry.title);
            writer.write_str(&entry.message);
            writer.write_u8(entry.priority.as_u8());
            writer.write_u64(entry.created_tick);
            writer.write_u64(entry.expires_at_tick);
            writer.write_opt_str(entry.dedupe_key.as_deref());
        }
        writer.into_bytes()
    }

    pub fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        let mut reader = BinReader::new(bytes, TOAST_PARTICIPANT_NAME);
        let magic = reader.read_exact(4)?;
        if magic != TOAST_SNAPSHOT_MAGIC {
            return Err(reader.err("invalid ToastQueue snapshot magic"));
        }
        let version = reader.read_u16()?;
        if version != TOAST_SNAPSHOT_VERSION {
            return Err(reader.err(format!(
                "unsupported ToastQueue snapshot version: {version}"
            )));
        }
        let _reserved = reader.read_u16()?;
        let max_capacity =
            usize::try_from(reader.read_u64()?).map_err(|_| reader.err("max_capacity overflow"))?;
        let default_ttl_ticks = reader.read_u64()?.max(1);
        let overflow_policy = match reader.read_u8()? {
            1 => ToastOverflowPolicy::EvictLowestPriorityOldest,
            2 => ToastOverflowPolicy::RejectIncoming,
            other => return Err(reader.err(format!("invalid ToastOverflowPolicy tag: {other}"))),
        };
        let current_tick = reader.read_u64()?;
        let next_id = reader.read_u64()?;
        let count = reader.read_len(MAX_TOAST_ENTRIES, "toast_entries")?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let id = reader.read_u64()?;
            let title = reader.read_string(MAX_TOAST_TEXT_BYTES)?;
            let message = reader.read_string(MAX_TOAST_TEXT_BYTES)?;
            let raw_prio = reader.read_u8()?;
            let priority = ToastPriority::from_u8(raw_prio)
                .ok_or_else(|| reader.err(format!("invalid ToastPriority tag: {raw_prio}")))?;
            let created_tick = reader.read_u64()?;
            let expires_at_tick = reader.read_u64()?;
            let dedupe_key = reader.read_opt_string(MAX_TOAST_TEXT_BYTES)?;
            entries.push(ToastEntry {
                id,
                title,
                message,
                priority,
                created_tick,
                expires_at_tick,
                dedupe_key,
            });
        }
        reader.finish()?;

        self.config = ToastQueueConfig {
            max_capacity,
            default_ttl_ticks,
            overflow_policy,
        };
        self.current_tick = current_tick;
        self.next_id = next_id;
        self.entries = entries;
        self.sort_entries();
        Ok(())
    }

    fn sort_entries(&mut self) {
        self.entries.sort_unstable_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.created_tick.cmp(&b.created_tick))
                .then_with(|| a.id.cmp(&b.id))
        });
    }
}

fn write_len_str_hash(hasher: &mut DeterministicHasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::{ToastPriority, ToastPushOutcome, ToastQueue, ToastRequest};

    #[test]
    fn toast_queue_priority_eviction_dedupe_and_tick_expiration() {
        let mut queue = ToastQueue::new(2, 10);
        let first =
            queue.push(ToastRequest::new("Info", "Saved").with_priority(ToastPriority::Low));
        let ToastPushOutcome::Enqueued { id: id1, .. } = first else {
            panic!("expected enqueued");
        };

        let _ = queue.advance_by(2);
        let second = queue.push(
            ToastRequest::new("Loot", "Sword")
                .with_priority(ToastPriority::Normal)
                .with_ttl_ticks(6),
        );
        let ToastPushOutcome::Enqueued { id: id2, .. } = second else {
            panic!("expected enqueued");
        };

        let third = queue.push(
            ToastRequest::new("Alert", "Boss")
                .with_priority(ToastPriority::Critical)
                .with_ttl_ticks(20),
        );
        assert_eq!(
            third,
            ToastPushOutcome::Enqueued {
                id: 3,
                evicted_id: Some(id1),
            }
        );
        assert_eq!(queue.top().map(|e| e.id), Some(3));

        let rejected =
            queue.push(ToastRequest::new("Tip", "Low").with_priority(ToastPriority::Low));
        assert_eq!(rejected, ToastPushOutcome::RejectedFull);

        let expired_early = queue.advance_to_tick(7);
        assert!(expired_early.is_empty());

        let expired_mid = queue.advance_to_tick(8);
        assert_eq!(expired_mid, vec![id2]);
        assert_eq!(queue.len(), 1);

        let blob = queue.encode_snapshot_blob();
        let hash = queue.state_hash();
        let mut restored = ToastQueue::default();
        restored
            .decode_snapshot_blob(&blob)
            .expect("decode toast queue");
        assert_eq!(restored, queue);
        assert_eq!(restored.state_hash(), hash);
    }
}
