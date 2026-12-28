use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const AUTOSAVE_ROTATION_POLICY_STATE_DOMAIN: &[u8] =
    b"unbound.persist.autosave_rotation_policy.v1";
pub const MAX_AUTOSAVE_RING_CAPACITY: u16 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AutosaveTriggerReason {
    PeriodicTimer,
    SceneTransition,
    QuestMilestone,
    PreBossEncounter,
    ManualQuickSave,
}

impl AutosaveTriggerReason {
    #[must_use]
    pub const fn priority_rank(self) -> u8 {
        match self {
            Self::PeriodicTimer => 1,
            Self::SceneTransition => 2,
            Self::QuestMilestone => 3,
            Self::PreBossEncounter => 4,
            Self::ManualQuickSave => 5,
        }
    }

    #[must_use]
    pub const fn is_urgent(self) -> bool {
        matches!(
            self,
            Self::QuestMilestone | Self::PreBossEncounter | Self::ManualQuickSave
        )
    }

    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PeriodicTimer => 0,
            Self::SceneTransition => 1,
            Self::QuestMilestone => 2,
            Self::PreBossEncounter => 3,
            Self::ManualQuickSave => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutosaveSlotRecord {
    pub slot_index: u16,
    pub revision: u64,
    pub saved_at_ms: u64,
    pub reason: AutosaveTriggerReason,
    pub pinned: bool,
    pub bytes: u64,
    pub content_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutosavePolicyConfig {
    pub ring_capacity: u16,
    pub max_pinned_slots: u16,
    pub min_interval_ms: u64,
    pub urgent_min_interval_ms: u64,
    pub max_total_bytes: u64,
}

impl AutosavePolicyConfig {
    pub fn new(
        ring_capacity: u16,
        max_pinned_slots: u16,
        min_interval_ms: u64,
        urgent_min_interval_ms: u64,
        max_total_bytes: u64,
    ) -> Result<Self, AutosavePolicyError> {
        let config = Self {
            ring_capacity,
            max_pinned_slots,
            min_interval_ms,
            urgent_min_interval_ms,
            max_total_bytes,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), AutosavePolicyError> {
        if self.ring_capacity == 0 {
            return Err(AutosavePolicyError::ZeroRingCapacity);
        }
        if self.ring_capacity > MAX_AUTOSAVE_RING_CAPACITY {
            return Err(AutosavePolicyError::RingCapacityExceeded {
                actual: self.ring_capacity,
                max_allowed: MAX_AUTOSAVE_RING_CAPACITY,
            });
        }
        if self.max_pinned_slots >= self.ring_capacity {
            return Err(AutosavePolicyError::MaxPinnedSlotsNotLessThanCapacity {
                max_pinned_slots: self.max_pinned_slots,
                ring_capacity: self.ring_capacity,
            });
        }
        if self.max_total_bytes == 0 {
            return Err(AutosavePolicyError::ZeroMaxTotalBytes);
        }
        if self.urgent_min_interval_ms > self.min_interval_ms {
            return Err(AutosavePolicyError::UrgentIntervalExceedsMinInterval {
                urgent_min_interval_ms: self.urgent_min_interval_ms,
                min_interval_ms: self.min_interval_ms,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn clamped(self) -> Self {
        let ring_capacity = self.ring_capacity.clamp(1, MAX_AUTOSAVE_RING_CAPACITY);
        let max_pinned_slots = self.max_pinned_slots.min(ring_capacity.saturating_sub(1));
        let urgent_min_interval_ms = self.urgent_min_interval_ms.min(self.min_interval_ms);
        let max_total_bytes = self.max_total_bytes.max(1);
        Self {
            ring_capacity,
            max_pinned_slots,
            min_interval_ms: self.min_interval_ms,
            urgent_min_interval_ms,
            max_total_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutosavePolicyError {
    ZeroRingCapacity,
    RingCapacityExceeded {
        actual: u16,
        max_allowed: u16,
    },
    MaxPinnedSlotsNotLessThanCapacity {
        max_pinned_slots: u16,
        ring_capacity: u16,
    },
    ZeroMaxTotalBytes,
    UrgentIntervalExceedsMinInterval {
        urgent_min_interval_ms: u64,
        min_interval_ms: u64,
    },
    SlotNotFound {
        slot_index: u16,
    },
    PinnedSlotLimitReached {
        pinned_count: u16,
        max_pinned_slots: u16,
    },
}

impl fmt::Display for AutosavePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroRingCapacity => f.write_str("autosave ring_capacity must be >= 1"),
            Self::RingCapacityExceeded {
                actual,
                max_allowed,
            } => write!(
                f,
                "autosave ring_capacity ({actual}) exceeds maximum ({max_allowed})"
            ),
            Self::MaxPinnedSlotsNotLessThanCapacity {
                max_pinned_slots,
                ring_capacity,
            } => write!(
                f,
                "autosave max_pinned_slots ({max_pinned_slots}) must be strictly less than ring_capacity ({ring_capacity})"
            ),
            Self::ZeroMaxTotalBytes => f.write_str("autosave max_total_bytes must be >= 1"),
            Self::UrgentIntervalExceedsMinInterval {
                urgent_min_interval_ms,
                min_interval_ms,
            } => write!(
                f,
                "autosave urgent_min_interval_ms ({urgent_min_interval_ms}) exceeds min_interval_ms ({min_interval_ms})"
            ),
            Self::SlotNotFound { slot_index } => {
                write!(f, "autosave slot {slot_index} does not exist")
            }
            Self::PinnedSlotLimitReached {
                pinned_count,
                max_pinned_slots,
            } => write!(
                f,
                "autosave pinned slot limit reached ({pinned_count}/{max_pinned_slots})"
            ),
        }
    }
}

impl std::error::Error for AutosavePolicyError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AutosaveDecision {
    WriteToSlot {
        slot_index: u16,
        replaces_revision: Option<u64>,
        evicted_slots: Vec<u16>,
    },
    Debounced {
        retry_after_ms: u64,
    },
    DeferredUnsafeState,
    SkippedIdenticalHash,
    RejectedQuota,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredAutosaveRequest {
    pub requested_at_ms: u64,
    pub reason: AutosaveTriggerReason,
    pub bytes: u64,
    pub content_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AutosaveRotationPolicyState {
    config: AutosavePolicyConfig,
    slots: BTreeMap<u16, AutosaveSlotRecord>,
    in_unsafe_state: bool,
    deferred_request: Option<DeferredAutosaveRequest>,
    last_saved_at_ms: Option<u64>,
    last_content_hash: Option<[u8; 32]>,
    next_revision: u64,
}

impl AutosaveRotationPolicyState {
    fn empty(config: AutosavePolicyConfig) -> Self {
        Self {
            config,
            slots: BTreeMap::new(),
            in_unsafe_state: false,
            deferred_request: None,
            last_saved_at_ms: None,
            last_content_hash: None,
            next_revision: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutosaveRotationPolicy {
    state: AutosaveRotationPolicyState,
    pie_snapshot: Option<AutosaveRotationPolicyState>,
}

impl AutosaveRotationPolicy {
    pub fn new(config: AutosavePolicyConfig) -> Result<Self, AutosavePolicyError> {
        config.validate()?;
        Ok(Self {
            state: AutosaveRotationPolicyState::empty(config),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub fn from_config_clamped(config: AutosavePolicyConfig) -> Self {
        Self {
            state: AutosaveRotationPolicyState::empty(config.clamped()),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> AutosavePolicyConfig {
        self.state.config
    }

    #[must_use]
    pub const fn slots(&self) -> &BTreeMap<u16, AutosaveSlotRecord> {
        &self.state.slots
    }

    #[must_use]
    pub fn get_slot(&self, slot_index: u16) -> Option<&AutosaveSlotRecord> {
        self.state.slots.get(&slot_index)
    }

    #[must_use]
    pub fn slot_count(&self) -> usize {
        self.state.slots.len()
    }

    #[must_use]
    pub fn pinned_slot_count(&self) -> u16 {
        let count = self.state.slots.values().filter(|slot| slot.pinned).count();
        u16::try_from(count).unwrap_or(u16::MAX)
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.state
            .slots
            .values()
            .fold(0u64, |acc, slot| acc.saturating_add(slot.bytes))
    }

    #[must_use]
    pub const fn in_unsafe_state(&self) -> bool {
        self.state.in_unsafe_state
    }

    pub fn set_unsafe_state(&mut self, in_unsafe_state: bool) {
        self.state.in_unsafe_state = in_unsafe_state;
    }

    #[must_use]
    pub const fn deferred_request(&self) -> Option<DeferredAutosaveRequest> {
        self.state.deferred_request
    }

    #[must_use]
    pub const fn last_saved_at_ms(&self) -> Option<u64> {
        self.state.last_saved_at_ms
    }

    #[must_use]
    pub const fn last_content_hash(&self) -> Option<[u8; 32]> {
        self.state.last_content_hash
    }

    #[must_use]
    pub const fn next_revision(&self) -> u64 {
        self.state.next_revision
    }

    #[must_use]
    pub fn latest_slot(&self) -> Option<&AutosaveSlotRecord> {
        self.state
            .slots
            .values()
            .max_by_key(|slot| (slot.saved_at_ms, slot.revision, slot.slot_index))
    }

    pub fn pin_slot(&mut self, slot_index: u16) -> Result<(), AutosavePolicyError> {
        let Some(existing) = self.state.slots.get(&slot_index) else {
            return Err(AutosavePolicyError::SlotNotFound { slot_index });
        };
        if existing.pinned {
            return Ok(());
        }
        let pinned_count = self.pinned_slot_count();
        if pinned_count >= self.state.config.max_pinned_slots {
            return Err(AutosavePolicyError::PinnedSlotLimitReached {
                pinned_count,
                max_pinned_slots: self.state.config.max_pinned_slots,
            });
        }
        if let Some(record) = self.state.slots.get_mut(&slot_index) {
            record.pinned = true;
        }
        Ok(())
    }

    pub fn unpin_slot(&mut self, slot_index: u16) -> bool {
        let Some(record) = self.state.slots.get_mut(&slot_index) else {
            return false;
        };
        if !record.pinned {
            return false;
        }
        record.pinned = false;
        true
    }

    pub fn request_autosave(
        &mut self,
        now_ms: u64,
        reason: AutosaveTriggerReason,
        bytes: u64,
        content_hash: [u8; 32],
    ) -> AutosaveDecision {
        if self.state.in_unsafe_state {
            self.enqueue_deferred_request(DeferredAutosaveRequest {
                requested_at_ms: now_ms,
                reason,
                bytes,
                content_hash,
            });
            return AutosaveDecision::DeferredUnsafeState;
        }
        self.evaluate_save_now(now_ms, reason, bytes, content_hash)
    }

    pub fn evaluate_deferred(&mut self, now_ms: u64) -> Option<AutosaveDecision> {
        self.state.deferred_request?;
        if self.state.in_unsafe_state {
            return Some(AutosaveDecision::DeferredUnsafeState);
        }
        let pending = self.state.deferred_request.take()?;
        let decision =
            self.evaluate_save_now(now_ms, pending.reason, pending.bytes, pending.content_hash);
        if matches!(decision, AutosaveDecision::Debounced { .. }) {
            self.state.deferred_request = Some(pending);
        }
        Some(decision)
    }

    pub fn reset_for_pie(&mut self) {
        self.state = AutosaveRotationPolicyState::empty(self.state.config);
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(AUTOSAVE_ROTATION_POLICY_STATE_DOMAIN);
        hasher.update(b"\0config\0");
        hasher.update(&self.state.config.ring_capacity.to_le_bytes());
        hasher.update(&self.state.config.max_pinned_slots.to_le_bytes());
        hasher.update(&self.state.config.min_interval_ms.to_le_bytes());
        hasher.update(&self.state.config.urgent_min_interval_ms.to_le_bytes());
        hasher.update(&self.state.config.max_total_bytes.to_le_bytes());

        hasher.update(b"\0runtime\0");
        hasher.update(&[u8::from(self.state.in_unsafe_state)]);
        match self.state.last_saved_at_ms {
            Some(ts) => {
                hasher.update(&[1]);
                hasher.update(&ts.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match self.state.last_content_hash {
            Some(digest) => {
                hasher.update(&[1]);
                hasher.update(&digest);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.state.next_revision.to_le_bytes());

        hasher.update(b"\0deferred\0");
        match self.state.deferred_request {
            Some(req) => {
                hasher.update(&[1]);
                hasher.update(&req.requested_at_ms.to_le_bytes());
                hasher.update(&[req.reason.tag()]);
                hasher.update(&req.bytes.to_le_bytes());
                hasher.update(&req.content_hash);
            }
            None => {
                hasher.update(&[0]);
            }
        }

        hasher.update(b"\0slots\0");
        let slot_count = u64::try_from(self.state.slots.len()).unwrap_or(u64::MAX);
        hasher.update(&slot_count.to_le_bytes());
        for (slot_index, record) in &self.state.slots {
            hasher.update(&slot_index.to_le_bytes());
            hasher.update(&record.slot_index.to_le_bytes());
            hasher.update(&record.revision.to_le_bytes());
            hasher.update(&record.saved_at_ms.to_le_bytes());
            hasher.update(&[record.reason.tag()]);
            hasher.update(&[u8::from(record.pinned)]);
            hasher.update(&record.bytes.to_le_bytes());
            hasher.update(&record.content_hash);
        }

        *hasher.finalize().as_bytes()
    }

    fn enqueue_deferred_request(&mut self, incoming: DeferredAutosaveRequest) {
        match self.state.deferred_request {
            None => {
                self.state.deferred_request = Some(incoming);
            }
            Some(existing) => {
                if incoming.reason.priority_rank() >= existing.reason.priority_rank() {
                    self.state.deferred_request = Some(incoming);
                }
            }
        }
    }

    fn evaluate_save_now(
        &mut self,
        now_ms: u64,
        reason: AutosaveTriggerReason,
        bytes: u64,
        content_hash: [u8; 32],
    ) -> AutosaveDecision {
        if self.state.last_content_hash == Some(content_hash) {
            return AutosaveDecision::SkippedIdenticalHash;
        }

        if let Some(last_saved_at_ms) = self.state.last_saved_at_ms {
            let required_interval = if reason.is_urgent() {
                self.state.config.urgent_min_interval_ms
            } else {
                self.state.config.min_interval_ms
            };
            let elapsed_ms = now_ms.saturating_sub(last_saved_at_ms);
            if elapsed_ms < required_interval {
                return AutosaveDecision::Debounced {
                    retry_after_ms: required_interval.saturating_sub(elapsed_ms),
                };
            }
        }

        if bytes > self.state.config.max_total_bytes {
            return AutosaveDecision::RejectedQuota;
        }

        let pinned_bytes = self
            .state
            .slots
            .values()
            .filter(|record| record.pinned)
            .fold(0u64, |acc, record| acc.saturating_add(record.bytes));
        if pinned_bytes.saturating_add(bytes) > self.state.config.max_total_bytes {
            return AutosaveDecision::RejectedQuota;
        }

        let (target_slot, replaces_revision) = if let Some(empty_slot) =
            (0..self.state.config.ring_capacity).find(|idx| !self.state.slots.contains_key(idx))
        {
            (empty_slot, None)
        } else {
            let Some(victim) = self
                .state
                .slots
                .values()
                .filter(|record| !record.pinned)
                .min_by_key(|record| (record.saved_at_ms, record.revision, record.slot_index))
                .copied()
            else {
                return AutosaveDecision::RejectedQuota;
            };
            (victim.slot_index, Some(victim.revision))
        };

        let replaced_bytes = self
            .state
            .slots
            .get(&target_slot)
            .map_or(0u64, |record| record.bytes);
        let mut projected_total = self
            .total_bytes()
            .saturating_sub(replaced_bytes)
            .saturating_add(bytes);

        let mut evicted_slots = Vec::new();
        if projected_total > self.state.config.max_total_bytes {
            let mut candidates: Vec<AutosaveSlotRecord> = self
                .state
                .slots
                .values()
                .filter(|record| !record.pinned && record.slot_index != target_slot)
                .copied()
                .collect();
            candidates
                .sort_by_key(|record| (record.saved_at_ms, record.revision, record.slot_index));

            for candidate in candidates {
                if projected_total <= self.state.config.max_total_bytes {
                    break;
                }
                projected_total = projected_total.saturating_sub(candidate.bytes);
                evicted_slots.push(candidate.slot_index);
            }
        }

        if projected_total > self.state.config.max_total_bytes {
            return AutosaveDecision::RejectedQuota;
        }

        for slot_index in &evicted_slots {
            self.state.slots.remove(slot_index);
        }

        let revision = self.state.next_revision;
        self.state.next_revision = self.state.next_revision.saturating_add(1);
        self.state.slots.insert(
            target_slot,
            AutosaveSlotRecord {
                slot_index: target_slot,
                revision,
                saved_at_ms: now_ms,
                reason,
                pinned: false,
                bytes,
                content_hash,
            },
        );
        self.state.last_saved_at_ms = Some(now_ms);
        self.state.last_content_hash = Some(content_hash);

        AutosaveDecision::WriteToSlot {
            slot_index: target_slot,
            replaces_revision,
            evicted_slots,
        }
    }
}

impl PieParticipant for AutosaveRotationPolicy {
    fn participant_name(&self) -> &'static str {
        "AutosaveRotationPolicy"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.state.clone());
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.state = saved;
        } else {
            self.reset_for_pie();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}
