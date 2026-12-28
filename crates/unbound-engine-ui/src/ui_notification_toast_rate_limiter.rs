use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;

use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

pub const UI_NOTIFICATION_TOAST_RATE_LIMITER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.ui.notification_toast_rate_limiter.v1";

pub const UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME: &str =
    "ui_notification_toast_rate_limiter";

pub const DEFAULT_TOAST_RATE_LIMITER_MAX_ACTIVE_SLOTS: usize = 4;
pub const MAX_TOAST_RATE_LIMITER_ACTIVE_SLOTS: usize = 64;
pub const DEFAULT_TOAST_RATE_LIMITER_COOLDOWN_TICKS: u64 = 30;
pub const DEFAULT_TOAST_RATE_LIMITER_DEFAULT_TTL_TICKS: u64 = 180;
pub const DEFAULT_TOAST_RATE_LIMITER_MIN_TTL_TICKS: u64 = 1;
pub const DEFAULT_TOAST_RATE_LIMITER_MAX_TTL_TICKS: u64 = 216_000;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToastRateLimiterId(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToastMessageKey(pub u64);

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ToastRateLimiterPriority {
    Low = 0,
    Normal = 1,
    High = 2,
    Critical = 3,
}

impl ToastRateLimiterPriority {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ToastCooldownPolicy {
    DropDuringCooldown = 0,
    AllowCriticalBypass = 1,
}

impl ToastCooldownPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ToastPreemptionPolicy {
    RejectWhenFull = 0,
    PreemptStrictlyLowerPriority = 1,
    PreemptLowerOrEqualPriority = 2,
}

impl ToastPreemptionPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ToastMergeTtlPolicy {
    KeepExisting = 0,
    RefreshFromCurrentTick = 1,
    ExtendByHalfTtl = 2,
}

impl ToastMergeTtlPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ToastRateLimiterConfig {
    pub max_active_slots: usize,
    pub cooldown_ticks: u64,
    pub default_ttl_ticks: u64,
    pub min_ttl_ticks: u64,
    pub max_ttl_ticks: u64,
    pub cooldown_policy: ToastCooldownPolicy,
    pub preemption_policy: ToastPreemptionPolicy,
    pub merge_ttl_policy: ToastMergeTtlPolicy,
    pub refresh_cooldown_on_throttle: bool,
}

impl Default for ToastRateLimiterConfig {
    fn default() -> Self {
        Self {
            max_active_slots: DEFAULT_TOAST_RATE_LIMITER_MAX_ACTIVE_SLOTS,
            cooldown_ticks: DEFAULT_TOAST_RATE_LIMITER_COOLDOWN_TICKS,
            default_ttl_ticks: DEFAULT_TOAST_RATE_LIMITER_DEFAULT_TTL_TICKS,
            min_ttl_ticks: DEFAULT_TOAST_RATE_LIMITER_MIN_TTL_TICKS,
            max_ttl_ticks: DEFAULT_TOAST_RATE_LIMITER_MAX_TTL_TICKS,
            cooldown_policy: ToastCooldownPolicy::AllowCriticalBypass,
            preemption_policy: ToastPreemptionPolicy::PreemptStrictlyLowerPriority,
            merge_ttl_policy: ToastMergeTtlPolicy::RefreshFromCurrentTick,
            refresh_cooldown_on_throttle: false,
        }
    }
}

impl ToastRateLimiterConfig {
    pub fn validate(&self) -> Result<(), ToastRateLimiterError> {
        if self.max_active_slots == 0 || self.max_active_slots > MAX_TOAST_RATE_LIMITER_ACTIVE_SLOTS
        {
            return Err(ToastRateLimiterError::InvalidMaxActiveSlots {
                provided: self.max_active_slots,
                max_allowed: MAX_TOAST_RATE_LIMITER_ACTIVE_SLOTS,
            });
        }
        if self.min_ttl_ticks == 0 || self.max_ttl_ticks < self.min_ttl_ticks {
            return Err(ToastRateLimiterError::InvalidTtlRange {
                min_ttl_ticks: self.min_ttl_ticks,
                max_ttl_ticks: self.max_ttl_ticks,
            });
        }
        if self.default_ttl_ticks < self.min_ttl_ticks
            || self.default_ttl_ticks > self.max_ttl_ticks
        {
            return Err(ToastRateLimiterError::InvalidDefaultTtl {
                default_ttl_ticks: self.default_ttl_ticks,
                min_ttl_ticks: self.min_ttl_ticks,
                max_ttl_ticks: self.max_ttl_ticks,
            });
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToastRateLimiterError {
    InvalidMaxActiveSlots {
        provided: usize,
        max_allowed: usize,
    },
    InvalidTtlRange {
        min_ttl_ticks: u64,
        max_ttl_ticks: u64,
    },
    InvalidDefaultTtl {
        default_ttl_ticks: u64,
        min_ttl_ticks: u64,
        max_ttl_ticks: u64,
    },
    InvalidRequestTtl {
        ttl_ticks: u64,
        min_ttl_ticks: u64,
        max_ttl_ticks: u64,
    },
    ZeroCountDelta,
}

impl fmt::Display for ToastRateLimiterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidMaxActiveSlots {
                provided,
                max_allowed,
            } => write!(
                f,
                "invalid max_active_slots {provided}: must be in 1..={max_allowed}"
            ),
            Self::InvalidTtlRange {
                min_ttl_ticks,
                max_ttl_ticks,
            } => write!(
                f,
                "invalid ttl range [{min_ttl_ticks}, {max_ttl_ticks}]: min must be >= 1 and <= max"
            ),
            Self::InvalidDefaultTtl {
                default_ttl_ticks,
                min_ttl_ticks,
                max_ttl_ticks,
            } => write!(
                f,
                "invalid default_ttl_ticks {default_ttl_ticks}: must be in {min_ttl_ticks}..={max_ttl_ticks}"
            ),
            Self::InvalidRequestTtl {
                ttl_ticks,
                min_ttl_ticks,
                max_ttl_ticks,
            } => write!(
                f,
                "invalid request ttl_ticks {ttl_ticks}: must be in {min_ttl_ticks}..={max_ttl_ticks}"
            ),
            Self::ZeroCountDelta => write!(f, "toast submission count_delta must be >= 1"),
        }
    }
}

impl std::error::Error for ToastRateLimiterError {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ToastSubmission {
    pub message_key: ToastMessageKey,
    pub priority: ToastRateLimiterPriority,
    pub count_delta: u32,
    pub ttl_override_ticks: Option<u64>,
    pub payload_tag: u64,
}

impl ToastSubmission {
    #[must_use]
    pub const fn new(
        message_key: ToastMessageKey,
        priority: ToastRateLimiterPriority,
        payload_tag: u64,
    ) -> Self {
        Self {
            message_key,
            priority,
            count_delta: 1,
            ttl_override_ticks: None,
            payload_tag,
        }
    }

    #[must_use]
    pub const fn with_count_delta(mut self, count_delta: u32) -> Self {
        self.count_delta = count_delta;
        self
    }

    #[must_use]
    pub const fn with_ttl_override_ticks(mut self, ttl_ticks: u64) -> Self {
        self.ttl_override_ticks = Some(ttl_ticks);
        self
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ActiveToastSlot {
    pub id: ToastRateLimiterId,
    pub message_key: ToastMessageKey,
    pub priority: ToastRateLimiterPriority,
    pub merged_count: u32,
    pub merge_hits: u32,
    pub payload_tag: u64,
    pub created_at_tick: u64,
    pub updated_at_tick: u64,
    pub expires_at_tick: u64,
}

impl ActiveToastSlot {
    #[must_use]
    pub const fn remaining_ticks(&self, current_tick: u64) -> u64 {
        self.expires_at_tick.saturating_sub(current_tick)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToastRateLimiterEvent {
    Activated {
        id: ToastRateLimiterId,
        message_key: ToastMessageKey,
        priority: ToastRateLimiterPriority,
        expires_at_tick: u64,
    },
    Merged {
        id: ToastRateLimiterId,
        message_key: ToastMessageKey,
        merged_count: u32,
        merge_hits: u32,
        priority: ToastRateLimiterPriority,
        expires_at_tick: u64,
    },
    Throttled {
        message_key: ToastMessageKey,
        priority: ToastRateLimiterPriority,
        cooldown_until_tick: u64,
    },
    Preempted {
        evicted_id: ToastRateLimiterId,
        evicted_key: ToastMessageKey,
        evicted_priority: ToastRateLimiterPriority,
        replaced_by_id: ToastRateLimiterId,
        replaced_by_key: ToastMessageKey,
    },
    RejectedCapacity {
        message_key: ToastMessageKey,
        priority: ToastRateLimiterPriority,
    },
    Expired {
        id: ToastRateLimiterId,
        message_key: ToastMessageKey,
        merged_count: u32,
        expired_at_tick: u64,
    },
    Dismissed {
        id: ToastRateLimiterId,
        message_key: ToastMessageKey,
        dismissed_at_tick: u64,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ToastSubmitDecision {
    Activated {
        id: ToastRateLimiterId,
        preempted_id: Option<ToastRateLimiterId>,
    },
    Merged {
        id: ToastRateLimiterId,
        merged_count: u32,
        merge_hits: u32,
    },
    Throttled {
        cooldown_until_tick: u64,
    },
    RejectedCapacity,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ToastRateLimiterStats {
    pub total_submitted: u64,
    pub total_activated: u64,
    pub total_merged: u64,
    pub total_throttled: u64,
    pub total_preempted: u64,
    pub total_rejected_capacity: u64,
    pub total_expired: u64,
    pub total_dismissed: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UiNotificationToastRateLimiterPieSnapshot {
    current_tick: u64,
    next_toast_id: u64,
    active_by_id: BTreeMap<ToastRateLimiterId, ActiveToastSlot>,
    active_id_by_key: BTreeMap<ToastMessageKey, ToastRateLimiterId>,
    cooldown_until_by_key: BTreeMap<ToastMessageKey, u64>,
    stats: ToastRateLimiterStats,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiNotificationToastRateLimiter {
    config: ToastRateLimiterConfig,
    current_tick: u64,
    next_toast_id: u64,
    active_by_id: BTreeMap<ToastRateLimiterId, ActiveToastSlot>,
    active_id_by_key: BTreeMap<ToastMessageKey, ToastRateLimiterId>,
    cooldown_until_by_key: BTreeMap<ToastMessageKey, u64>,
    stats: ToastRateLimiterStats,
    pie_snapshot: Option<UiNotificationToastRateLimiterPieSnapshot>,
}

impl Default for UiNotificationToastRateLimiter {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl UiNotificationToastRateLimiter {
    pub fn new(config: ToastRateLimiterConfig) -> Result<Self, ToastRateLimiterError> {
        config.validate()?;
        Ok(Self {
            config,
            current_tick: 0,
            next_toast_id: 1,
            active_by_id: BTreeMap::new(),
            active_id_by_key: BTreeMap::new(),
            cooldown_until_by_key: BTreeMap::new(),
            stats: ToastRateLimiterStats::default(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: ToastRateLimiterConfig::default(),
            current_tick: 0,
            next_toast_id: 1,
            active_by_id: BTreeMap::new(),
            active_id_by_key: BTreeMap::new(),
            cooldown_until_by_key: BTreeMap::new(),
            stats: ToastRateLimiterStats::default(),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> ToastRateLimiterConfig {
        self.config
    }

    #[must_use]
    pub const fn current_tick(&self) -> u64 {
        self.current_tick
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_by_id.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.active_by_id.is_empty()
    }

    #[must_use]
    pub fn active_cooldown_count(&self) -> usize {
        self.cooldown_until_by_key
            .values()
            .filter(|&&until| self.current_tick < until)
            .count()
    }

    #[must_use]
    pub fn cooldown_remaining_ticks(&self, key: ToastMessageKey) -> u64 {
        self.cooldown_until_by_key
            .get(&key)
            .copied()
            .map_or(0, |until| until.saturating_sub(self.current_tick))
    }

    #[must_use]
    pub fn get_active(&self, id: ToastRateLimiterId) -> Option<ActiveToastSlot> {
        self.active_by_id.get(&id).copied()
    }

    #[must_use]
    pub fn get_active_by_key(&self, key: ToastMessageKey) -> Option<ActiveToastSlot> {
        let id = self.active_id_by_key.get(&key).copied()?;
        self.active_by_id.get(&id).copied()
    }

    #[must_use]
    pub const fn stats(&self) -> ToastRateLimiterStats {
        self.stats
    }

    #[must_use]
    pub fn render_queue(&self) -> Vec<ActiveToastSlot> {
        let mut queue: Vec<ActiveToastSlot> = self.active_by_id.values().copied().collect();
        queue.sort_by_key(|slot| {
            (
                Reverse(slot.priority),
                Reverse(slot.updated_at_tick),
                slot.id,
            )
        });
        queue
    }

    pub fn submit(
        &mut self,
        submission: ToastSubmission,
    ) -> Result<(ToastSubmitDecision, Vec<ToastRateLimiterEvent>), ToastRateLimiterError> {
        if submission.count_delta == 0 {
            return Err(ToastRateLimiterError::ZeroCountDelta);
        }

        let effective_ttl = submission
            .ttl_override_ticks
            .unwrap_or(self.config.default_ttl_ticks);
        if effective_ttl < self.config.min_ttl_ticks || effective_ttl > self.config.max_ttl_ticks {
            return Err(ToastRateLimiterError::InvalidRequestTtl {
                ttl_ticks: effective_ttl,
                min_ttl_ticks: self.config.min_ttl_ticks,
                max_ttl_ticks: self.config.max_ttl_ticks,
            });
        }

        self.stats.total_submitted = self.stats.total_submitted.saturating_add(1);

        if let Some(&existing_id) = self.active_id_by_key.get(&submission.message_key)
            && let Some(slot) = self.active_by_id.get_mut(&existing_id)
        {
            slot.merged_count = slot.merged_count.saturating_add(submission.count_delta);
            slot.merge_hits = slot.merge_hits.saturating_add(1);
            if submission.priority > slot.priority {
                slot.priority = submission.priority;
            }
            slot.payload_tag = submission.payload_tag;
            slot.updated_at_tick = self.current_tick;
            slot.expires_at_tick = Self::compute_merged_expires_at(
                self.config,
                self.current_tick,
                slot.expires_at_tick,
                effective_ttl,
            );

            let updated_slot = *slot;
            self.record_key_cooldown(submission.message_key);
            self.stats.total_merged = self.stats.total_merged.saturating_add(1);

            let event = ToastRateLimiterEvent::Merged {
                id: updated_slot.id,
                message_key: updated_slot.message_key,
                merged_count: updated_slot.merged_count,
                merge_hits: updated_slot.merge_hits,
                priority: updated_slot.priority,
                expires_at_tick: updated_slot.expires_at_tick,
            };
            return Ok((
                ToastSubmitDecision::Merged {
                    id: updated_slot.id,
                    merged_count: updated_slot.merged_count,
                    merge_hits: updated_slot.merge_hits,
                },
                vec![event],
            ));
        }

        if let Some(&cooldown_until) = self.cooldown_until_by_key.get(&submission.message_key)
            && self.current_tick < cooldown_until
            && !self.bypasses_cooldown(submission.priority)
        {
            let effective_until =
                if self.config.refresh_cooldown_on_throttle && self.config.cooldown_ticks > 0 {
                    let refreshed = self.current_tick.saturating_add(self.config.cooldown_ticks);
                    self.cooldown_until_by_key
                        .insert(submission.message_key, refreshed);
                    refreshed
                } else {
                    cooldown_until
                };
            self.stats.total_throttled = self.stats.total_throttled.saturating_add(1);
            let event = ToastRateLimiterEvent::Throttled {
                message_key: submission.message_key,
                priority: submission.priority,
                cooldown_until_tick: effective_until,
            };
            return Ok((
                ToastSubmitDecision::Throttled {
                    cooldown_until_tick: effective_until,
                },
                vec![event],
            ));
        }

        let mut events = Vec::new();
        let mut preempted_slot: Option<ActiveToastSlot> = None;

        if self.active_by_id.len() >= self.config.max_active_slots {
            let Some(victim) = self.select_preemption_victim(submission.priority) else {
                self.stats.total_rejected_capacity =
                    self.stats.total_rejected_capacity.saturating_add(1);
                events.push(ToastRateLimiterEvent::RejectedCapacity {
                    message_key: submission.message_key,
                    priority: submission.priority,
                });
                return Ok((ToastSubmitDecision::RejectedCapacity, events));
            };

            self.active_by_id.remove(&victim.id);
            self.active_id_by_key.remove(&victim.message_key);
            self.stats.total_preempted = self.stats.total_preempted.saturating_add(1);
            preempted_slot = Some(victim);
        }

        let id = self.allocate_toast_id();
        let expires_at_tick = self.current_tick.saturating_add(effective_ttl);
        let slot = ActiveToastSlot {
            id,
            message_key: submission.message_key,
            priority: submission.priority,
            merged_count: submission.count_delta,
            merge_hits: 0,
            payload_tag: submission.payload_tag,
            created_at_tick: self.current_tick,
            updated_at_tick: self.current_tick,
            expires_at_tick,
        };

        self.active_by_id.insert(id, slot);
        self.active_id_by_key.insert(submission.message_key, id);
        self.record_key_cooldown(submission.message_key);
        self.stats.total_activated = self.stats.total_activated.saturating_add(1);

        let preempted_id = preempted_slot.map(|victim| {
            events.push(ToastRateLimiterEvent::Preempted {
                evicted_id: victim.id,
                evicted_key: victim.message_key,
                evicted_priority: victim.priority,
                replaced_by_id: id,
                replaced_by_key: submission.message_key,
            });
            victim.id
        });

        events.push(ToastRateLimiterEvent::Activated {
            id,
            message_key: submission.message_key,
            priority: submission.priority,
            expires_at_tick,
        });

        Ok((ToastSubmitDecision::Activated { id, preempted_id }, events))
    }

    pub fn tick(&mut self) -> Vec<ToastRateLimiterEvent> {
        self.advance_ticks(1)
    }

    pub fn advance_ticks(&mut self, delta_ticks: u64) -> Vec<ToastRateLimiterEvent> {
        self.current_tick = self.current_tick.saturating_add(delta_ticks);

        let mut expired_slots: Vec<ActiveToastSlot> = self
            .active_by_id
            .values()
            .copied()
            .filter(|slot| slot.expires_at_tick <= self.current_tick)
            .collect();
        expired_slots.sort_by_key(|slot| (slot.expires_at_tick, slot.id));

        let mut events = Vec::with_capacity(expired_slots.len());
        for slot in expired_slots {
            self.active_by_id.remove(&slot.id);
            self.active_id_by_key.remove(&slot.message_key);
            self.stats.total_expired = self.stats.total_expired.saturating_add(1);
            events.push(ToastRateLimiterEvent::Expired {
                id: slot.id,
                message_key: slot.message_key,
                merged_count: slot.merged_count,
                expired_at_tick: slot.expires_at_tick,
            });
        }

        let current_tick = self.current_tick;
        self.cooldown_until_by_key
            .retain(|_, until| *until > current_tick);

        events
    }

    pub fn dismiss(&mut self, id: ToastRateLimiterId) -> Option<ToastRateLimiterEvent> {
        let slot = self.active_by_id.remove(&id)?;
        self.active_id_by_key.remove(&slot.message_key);
        self.stats.total_dismissed = self.stats.total_dismissed.saturating_add(1);
        Some(ToastRateLimiterEvent::Dismissed {
            id: slot.id,
            message_key: slot.message_key,
            dismissed_at_tick: self.current_tick,
        })
    }

    pub fn dismiss_by_key(&mut self, key: ToastMessageKey) -> Option<ToastRateLimiterEvent> {
        let id = self.active_id_by_key.get(&key).copied()?;
        self.dismiss(id)
    }

    pub fn reset_for_pie(&mut self) {
        self.current_tick = 0;
        self.next_toast_id = 1;
        self.active_by_id.clear();
        self.active_id_by_key.clear();
        self.cooldown_until_by_key.clear();
        self.stats = ToastRateLimiterStats::default();
    }

    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(UI_NOTIFICATION_TOAST_RATE_LIMITER_STATE_HASH_DOMAIN);

        hasher.write_u64(self.config.max_active_slots as u64);
        hasher.write_u64(self.config.cooldown_ticks);
        hasher.write_u64(self.config.default_ttl_ticks);
        hasher.write_u64(self.config.min_ttl_ticks);
        hasher.write_u64(self.config.max_ttl_ticks);
        hasher.write_u32(u32::from(self.config.cooldown_policy.as_u8()));
        hasher.write_u32(u32::from(self.config.preemption_policy.as_u8()));
        hasher.write_u32(u32::from(self.config.merge_ttl_policy.as_u8()));
        hasher.write_u32(u32::from(self.config.refresh_cooldown_on_throttle));

        hasher.write_u64(self.current_tick);
        hasher.write_u64(self.next_toast_id);

        hasher.write_u64(self.active_by_id.len() as u64);
        for (id, slot) in &self.active_by_id {
            hasher.write_u64(id.0);
            hasher.write_u64(slot.message_key.0);
            hasher.write_u32(u32::from(slot.priority.as_u8()));
            hasher.write_u32(slot.merged_count);
            hasher.write_u32(slot.merge_hits);
            hasher.write_u64(slot.payload_tag);
            hasher.write_u64(slot.created_at_tick);
            hasher.write_u64(slot.updated_at_tick);
            hasher.write_u64(slot.expires_at_tick);
        }

        hasher.write_u64(self.active_id_by_key.len() as u64);
        for (key, id) in &self.active_id_by_key {
            hasher.write_u64(key.0);
            hasher.write_u64(id.0);
        }

        hasher.write_u64(self.cooldown_until_by_key.len() as u64);
        for (key, until) in &self.cooldown_until_by_key {
            hasher.write_u64(key.0);
            hasher.write_u64(*until);
        }

        hasher.write_u64(self.stats.total_submitted);
        hasher.write_u64(self.stats.total_activated);
        hasher.write_u64(self.stats.total_merged);
        hasher.write_u64(self.stats.total_throttled);
        hasher.write_u64(self.stats.total_preempted);
        hasher.write_u64(self.stats.total_rejected_capacity);
        hasher.write_u64(self.stats.total_expired);
        hasher.write_u64(self.stats.total_dismissed);

        hasher.finalize()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        hash_to_hex(&self.state_digest())
    }

    fn allocate_toast_id(&mut self) -> ToastRateLimiterId {
        let id = ToastRateLimiterId(self.next_toast_id);
        self.next_toast_id = self.next_toast_id.saturating_add(1);
        id
    }

    fn record_key_cooldown(&mut self, key: ToastMessageKey) {
        if self.config.cooldown_ticks > 0 {
            let until = self.current_tick.saturating_add(self.config.cooldown_ticks);
            self.cooldown_until_by_key.insert(key, until);
        }
    }

    const fn bypasses_cooldown(&self, priority: ToastRateLimiterPriority) -> bool {
        matches!(
            (self.config.cooldown_policy, priority),
            (
                ToastCooldownPolicy::AllowCriticalBypass,
                ToastRateLimiterPriority::Critical
            )
        )
    }

    fn compute_merged_expires_at(
        config: ToastRateLimiterConfig,
        current_tick: u64,
        current_expires_at: u64,
        effective_ttl: u64,
    ) -> u64 {
        match config.merge_ttl_policy {
            ToastMergeTtlPolicy::KeepExisting => current_expires_at,
            ToastMergeTtlPolicy::RefreshFromCurrentTick => {
                let refreshed = current_tick.saturating_add(effective_ttl);
                current_expires_at.max(refreshed)
            }
            ToastMergeTtlPolicy::ExtendByHalfTtl => {
                let extension = (effective_ttl / 2).max(1);
                let max_allowed = current_tick.saturating_add(config.max_ttl_ticks);
                current_expires_at
                    .saturating_add(extension)
                    .min(max_allowed)
            }
        }
    }

    fn select_preemption_victim(
        &self,
        incoming_priority: ToastRateLimiterPriority,
    ) -> Option<ActiveToastSlot> {
        let eligible = |slot: &&ActiveToastSlot| match self.config.preemption_policy {
            ToastPreemptionPolicy::RejectWhenFull => false,
            ToastPreemptionPolicy::PreemptStrictlyLowerPriority => {
                slot.priority < incoming_priority
            }
            ToastPreemptionPolicy::PreemptLowerOrEqualPriority => {
                slot.priority <= incoming_priority
            }
        };

        self.active_by_id
            .values()
            .filter(eligible)
            .min_by_key(|slot| {
                (
                    slot.priority,
                    slot.expires_at_tick,
                    slot.created_at_tick,
                    slot.id,
                )
            })
            .copied()
    }
}

impl PieParticipant for UiNotificationToastRateLimiter {
    fn participant_name(&self) -> &'static str {
        UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(UiNotificationToastRateLimiterPieSnapshot {
            current_tick: self.current_tick,
            next_toast_id: self.next_toast_id,
            active_by_id: self.active_by_id.clone(),
            active_id_by_key: self.active_id_by_key.clone(),
            cooldown_until_by_key: self.cooldown_until_by_key.clone(),
            stats: self.stats,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.current_tick = snapshot.current_tick;
            self.next_toast_id = snapshot.next_toast_id;
            self.active_by_id = snapshot.active_by_id;
            self.active_id_by_key = snapshot.active_id_by_key;
            self.cooldown_until_by_key = snapshot.cooldown_until_by_key;
            self.stats = snapshot.stats;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        self.state_digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validation_rejects_invalid_bounds() {
        let mut cfg = ToastRateLimiterConfig::default();
        assert!(cfg.validate().is_ok());

        cfg.max_active_slots = 0;
        assert!(matches!(
            UiNotificationToastRateLimiter::new(cfg),
            Err(ToastRateLimiterError::InvalidMaxActiveSlots { provided: 0, .. })
        ));

        cfg.max_active_slots = MAX_TOAST_RATE_LIMITER_ACTIVE_SLOTS + 1;
        assert!(matches!(
            UiNotificationToastRateLimiter::new(cfg),
            Err(ToastRateLimiterError::InvalidMaxActiveSlots { .. })
        ));

        cfg = ToastRateLimiterConfig {
            min_ttl_ticks: 0,
            ..ToastRateLimiterConfig::default()
        };
        assert!(matches!(
            UiNotificationToastRateLimiter::new(cfg),
            Err(ToastRateLimiterError::InvalidTtlRange { .. })
        ));

        cfg = ToastRateLimiterConfig {
            min_ttl_ticks: 100,
            max_ttl_ticks: 50,
            default_ttl_ticks: 60,
            ..ToastRateLimiterConfig::default()
        };
        assert!(matches!(
            UiNotificationToastRateLimiter::new(cfg),
            Err(ToastRateLimiterError::InvalidTtlRange { .. })
        ));

        cfg = ToastRateLimiterConfig {
            min_ttl_ticks: 10,
            max_ttl_ticks: 100,
            default_ttl_ticks: 120,
            ..ToastRateLimiterConfig::default()
        };
        assert!(matches!(
            UiNotificationToastRateLimiter::new(cfg),
            Err(ToastRateLimiterError::InvalidDefaultTtl { .. })
        ));
    }

    #[test]
    fn submit_validates_count_delta_and_ttl_override() {
        let cfg = ToastRateLimiterConfig {
            min_ttl_ticks: 5,
            max_ttl_ticks: 50,
            default_ttl_ticks: 20,
            ..ToastRateLimiterConfig::default()
        };
        let mut limiter = UiNotificationToastRateLimiter::new(cfg).expect("valid config");

        let zero = ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 10)
            .with_count_delta(0);
        assert_eq!(
            limiter.submit(zero),
            Err(ToastRateLimiterError::ZeroCountDelta)
        );

        let too_short =
            ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 10)
                .with_ttl_override_ticks(4);
        assert!(matches!(
            limiter.submit(too_short),
            Err(ToastRateLimiterError::InvalidRequestTtl { ttl_ticks: 4, .. })
        ));

        let too_long =
            ToastSubmission::new(ToastMessageKey(1), ToastRateLimiterPriority::Normal, 10)
                .with_ttl_override_ticks(51);
        assert!(matches!(
            limiter.submit(too_long),
            Err(ToastRateLimiterError::InvalidRequestTtl { ttl_ticks: 51, .. })
        ));
    }

    #[test]
    fn same_key_merges_and_applies_merge_ttl_policies() {
        let cfg = ToastRateLimiterConfig {
            default_ttl_ticks: 20,
            merge_ttl_policy: ToastMergeTtlPolicy::RefreshFromCurrentTick,
            ..ToastRateLimiterConfig::default()
        };
        let mut limiter = UiNotificationToastRateLimiter::new(cfg).expect("valid config");

        let (decision_a, events_a) = limiter
            .submit(
                ToastSubmission::new(ToastMessageKey(7), ToastRateLimiterPriority::Low, 100)
                    .with_count_delta(2),
            )
            .expect("first submit");
        let id = match decision_a {
            ToastSubmitDecision::Activated { id, preempted_id } => {
                assert!(preempted_id.is_none());
                id
            }
            other => panic!("expected Activated, got {other:?}"),
        };
        assert_eq!(events_a.len(), 1);

        assert!(limiter.advance_ticks(10).is_empty());

        let (decision_b, events_b) = limiter
            .submit(
                ToastSubmission::new(ToastMessageKey(7), ToastRateLimiterPriority::High, 200)
                    .with_count_delta(3),
            )
            .expect("merged submit");
        assert_eq!(
            decision_b,
            ToastSubmitDecision::Merged {
                id,
                merged_count: 5,
                merge_hits: 1,
            }
        );
        assert_eq!(
            events_b,
            vec![ToastRateLimiterEvent::Merged {
                id,
                message_key: ToastMessageKey(7),
                merged_count: 5,
                merge_hits: 1,
                priority: ToastRateLimiterPriority::High,
                expires_at_tick: 30,
            }]
        );

        let slot = limiter
            .get_active_by_key(ToastMessageKey(7))
            .expect("active slot");
        assert_eq!(slot.merged_count, 5);
        assert_eq!(slot.merge_hits, 1);
        assert_eq!(slot.priority, ToastRateLimiterPriority::High);
        assert_eq!(slot.payload_tag, 200);
        assert_eq!(slot.remaining_ticks(limiter.current_tick()), 20);
    }

    #[test]
    fn cooldown_throttles_after_dismiss_and_critical_bypass_policy() {
        let cfg = ToastRateLimiterConfig {
            cooldown_ticks: 15,
            default_ttl_ticks: 10,
            cooldown_policy: ToastCooldownPolicy::AllowCriticalBypass,
            refresh_cooldown_on_throttle: true,
            ..ToastRateLimiterConfig::default()
        };
        let mut limiter = UiNotificationToastRateLimiter::new(cfg).expect("valid config");

        let (dec, _) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(42),
                ToastRateLimiterPriority::Normal,
                1,
            ))
            .expect("initial activate");
        let ToastSubmitDecision::Activated { id, .. } = dec else {
            panic!("expected activation");
        };
        assert!(limiter.dismiss(id).is_some());

        assert!(limiter.advance_ticks(5).is_empty());
        assert_eq!(limiter.cooldown_remaining_ticks(ToastMessageKey(42)), 10);

        let (throttled, events) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(42),
                ToastRateLimiterPriority::High,
                2,
            ))
            .expect("throttled submit");
        assert_eq!(
            throttled,
            ToastSubmitDecision::Throttled {
                cooldown_until_tick: 20,
            }
        );
        assert_eq!(
            events,
            vec![ToastRateLimiterEvent::Throttled {
                message_key: ToastMessageKey(42),
                priority: ToastRateLimiterPriority::High,
                cooldown_until_tick: 20,
            }]
        );

        let (bypass, _) = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(42),
                ToastRateLimiterPriority::Critical,
                3,
            ))
            .expect("critical bypass");
        assert!(matches!(bypass, ToastSubmitDecision::Activated { .. }));
    }

    #[test]
    fn pie_participant_roundtrip_preserves_state_digest() {
        let mut limiter = UiNotificationToastRateLimiter::with_defaults();
        let _ = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(10),
                ToastRateLimiterPriority::Normal,
                11,
            ))
            .expect("submit");
        let _ = limiter.advance_ticks(5);

        assert_eq!(
            limiter.participant_name(),
            UI_NOTIFICATION_TOAST_RATE_LIMITER_PIE_PARTICIPANT_NAME
        );
        let baseline = limiter.state_digest();
        assert_eq!(baseline, PieParticipant::state_hash(&limiter));
        assert_eq!(limiter.state_hash_hex().len(), 64);

        limiter.capture_pie_snapshot();
        limiter.reset_pie_state();
        assert!(limiter.is_empty());
        assert_eq!(limiter.current_tick(), 0);
        assert_ne!(limiter.state_digest(), baseline);

        let _ = limiter
            .submit(ToastSubmission::new(
                ToastMessageKey(99),
                ToastRateLimiterPriority::Critical,
                999,
            ))
            .expect("pie submit");

        limiter.restore_pie_snapshot();
        assert_eq!(limiter.state_digest(), baseline);
        assert_eq!(limiter.active_count(), 1);
        assert_eq!(limiter.current_tick(), 5);
    }
}
