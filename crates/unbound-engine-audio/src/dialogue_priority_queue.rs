use std::cmp::Reverse;
use std::collections::BTreeMap;

use unbound_engine_core::{Blake3Hasher, PieParticipant};

pub const DIALOGUE_PRIORITY_QUEUE_HASH_DOMAIN: &[u8] = b"unbound.audio.dialogue_priority_queue.v1";
pub const DEFAULT_MAX_CONCURRENT_GLOBAL: u8 = 1;
pub const MAX_CONCURRENT_GLOBAL_LIMIT: u8 = 8;
pub const DEFAULT_MAX_PENDING_CUES: usize = 32;
pub const MAX_PENDING_CUES_LIMIT: usize = 128;
pub const DEFAULT_MIN_GAP_BETWEEN_CUES_MS: u32 = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum DialogueInterruptPolicy {
    #[default]
    Never,
    HigherPriorityOnly,
    AlwaysForSameSpeaker,
}

impl DialogueInterruptPolicy {
    #[must_use]
    const fn discriminant(self) -> u8 {
        match self {
            Self::Never => 0,
            Self::HigherPriorityOnly => 1,
            Self::AlwaysForSameSpeaker => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DialogueCueRequest {
    pub cue_id: u64,
    pub speaker_id: u32,
    pub category_id: u16,
    pub priority: u8,
    pub duration_ms: u32,
    pub max_wait_ms: u32,
    pub cooldown_ms: u32,
    pub interrupt_policy: DialogueInterruptPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DialogueQueueConfig {
    pub max_concurrent_global: u8,
    pub max_pending_cues: usize,
    pub min_gap_between_cues_ms: u32,
    pub same_speaker_exclusive: bool,
}

impl Default for DialogueQueueConfig {
    fn default() -> Self {
        Self {
            max_concurrent_global: DEFAULT_MAX_CONCURRENT_GLOBAL,
            max_pending_cues: DEFAULT_MAX_PENDING_CUES,
            min_gap_between_cues_ms: DEFAULT_MIN_GAP_BETWEEN_CUES_MS,
            same_speaker_exclusive: true,
        }
    }
}

impl DialogueQueueConfig {
    #[must_use]
    pub const fn sanitized(self) -> Self {
        let max_concurrent_global = if self.max_concurrent_global > MAX_CONCURRENT_GLOBAL_LIMIT {
            MAX_CONCURRENT_GLOBAL_LIMIT
        } else {
            self.max_concurrent_global
        };
        let max_pending_cues = if self.max_pending_cues > MAX_PENDING_CUES_LIMIT {
            MAX_PENDING_CUES_LIMIT
        } else {
            self.max_pending_cues
        };
        Self {
            max_concurrent_global,
            max_pending_cues,
            min_gap_between_cues_ms: self.min_gap_between_cues_ms,
            same_speaker_exclusive: self.same_speaker_exclusive,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DialogueEvent {
    Started {
        cue_id: u64,
        speaker_id: u32,
        started_at_ms: u64,
        ends_at_ms: u64,
    },
    Interrupted {
        cue_id: u64,
        by_cue_id: u64,
    },
    Finished {
        cue_id: u64,
    },
    Expired {
        cue_id: u64,
    },
    DroppedCooldown {
        cue_id: u64,
    },
    DroppedQueueFull {
        cue_id: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActiveDialogueCue {
    pub cue_id: u64,
    pub speaker_id: u32,
    pub category_id: u16,
    pub priority: u8,
    pub started_at_ms: u64,
    pub ends_at_ms: u64,
    pub cooldown_ms: u32,
    pub interrupt_policy: DialogueInterruptPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PendingDialogueCue {
    pub request: DialogueCueRequest,
    pub enqueued_at_ms: u64,
}

#[derive(Debug, Clone)]
struct DialogueQueuePieSnapshot {
    config: DialogueQueueConfig,
    active: Vec<ActiveDialogueCue>,
    pending: Vec<PendingDialogueCue>,
    cooldowns: BTreeMap<(u32, u16), u64>,
    next_allowed_start_ms: u64,
    last_tick_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DialoguePriorityQueue {
    config: DialogueQueueConfig,
    active: Vec<ActiveDialogueCue>,
    pending: Vec<PendingDialogueCue>,
    cooldowns: BTreeMap<(u32, u16), u64>,
    next_allowed_start_ms: u64,
    last_tick_ms: Option<u64>,
    pie_snapshot: Option<DialogueQueuePieSnapshot>,
}

impl Default for DialoguePriorityQueue {
    fn default() -> Self {
        Self::new(DialogueQueueConfig::default())
    }
}

impl DialoguePriorityQueue {
    #[must_use]
    pub fn new(config: DialogueQueueConfig) -> Self {
        Self {
            config: config.sanitized(),
            active: Vec::new(),
            pending: Vec::new(),
            cooldowns: BTreeMap::new(),
            next_allowed_start_ms: 0,
            last_tick_ms: None,
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> DialogueQueueConfig {
        self.config
    }

    #[must_use]
    pub fn active_cues(&self) -> &[ActiveDialogueCue] {
        &self.active
    }

    #[must_use]
    pub fn pending_cues(&self) -> &[PendingDialogueCue] {
        &self.pending
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    #[must_use]
    pub fn cooldown_until_ms(&self, speaker_id: u32, category_id: u16) -> Option<u64> {
        self.cooldowns.get(&(speaker_id, category_id)).copied()
    }

    #[must_use]
    pub fn is_on_cooldown(&self, speaker_id: u32, category_id: u16, now_ms: u64) -> bool {
        let now = self.effective_now(now_ms);
        self.cooldowns
            .get(&(speaker_id, category_id))
            .is_some_and(|&ready_at| now < ready_at)
    }

    #[must_use]
    pub const fn next_allowed_start_ms(&self) -> u64 {
        self.next_allowed_start_ms
    }

    #[must_use]
    pub const fn last_tick_ms(&self) -> Option<u64> {
        self.last_tick_ms
    }

    pub fn enqueue(&mut self, request: DialogueCueRequest, now_ms: u64) -> Option<DialogueEvent> {
        let now = self.effective_now(now_ms);

        if self.contains_cue_id(request.cue_id) {
            return None;
        }

        if self.is_on_cooldown_at(request.speaker_id, request.category_id, now) {
            return Some(DialogueEvent::DroppedCooldown {
                cue_id: request.cue_id,
            });
        }

        if self.config.max_pending_cues == 0 {
            return Some(DialogueEvent::DroppedQueueFull {
                cue_id: request.cue_id,
            });
        }

        if self.pending.len() >= self.config.max_pending_cues {
            let weakest_idx = self
                .pending
                .iter()
                .enumerate()
                .min_by_key(|(_, item)| Self::eviction_key(item))
                .map(|(idx, _)| idx);

            let Some(idx) = weakest_idx else {
                return Some(DialogueEvent::DroppedQueueFull {
                    cue_id: request.cue_id,
                });
            };

            if request.priority > self.pending[idx].request.priority {
                let evicted = self.pending.swap_remove(idx);
                self.pending.push(PendingDialogueCue {
                    request,
                    enqueued_at_ms: now,
                });
                self.sort_pending();
                return Some(DialogueEvent::DroppedQueueFull {
                    cue_id: evicted.request.cue_id,
                });
            }

            return Some(DialogueEvent::DroppedQueueFull {
                cue_id: request.cue_id,
            });
        }

        self.pending.push(PendingDialogueCue {
            request,
            enqueued_at_ms: now,
        });
        self.sort_pending();
        None
    }

    pub fn tick(&mut self, now_ms: u64) -> Vec<DialogueEvent> {
        let now = self.effective_now(now_ms);
        self.last_tick_ms = Some(now);
        self.cooldowns.retain(|_, &mut ready_at| ready_at > now);

        let mut events = Vec::new();

        self.finish_completed_cues(now, &mut events);
        self.expire_timed_out_pending(now, &mut events);

        if self.config.max_concurrent_global == 0 {
            return events;
        }

        self.sort_pending();
        let candidates = std::mem::take(&mut self.pending);
        let mut remaining = Vec::with_capacity(candidates.len());

        for candidate in candidates {
            let req = candidate.request;

            if self.is_on_cooldown_at(req.speaker_id, req.category_id, now) {
                events.push(DialogueEvent::DroppedCooldown { cue_id: req.cue_id });
                continue;
            }

            if self.config.same_speaker_exclusive
                && let Some(active_idx) = self
                    .active
                    .iter()
                    .position(|active| active.speaker_id == req.speaker_id)
            {
                let active_priority = self.active[active_idx].priority;
                let can_interrupt = match req.interrupt_policy {
                    DialogueInterruptPolicy::Never => false,
                    DialogueInterruptPolicy::HigherPriorityOnly => req.priority > active_priority,
                    DialogueInterruptPolicy::AlwaysForSameSpeaker => true,
                };
                if can_interrupt {
                    let victim = self.active.remove(active_idx);
                    events.push(DialogueEvent::Interrupted {
                        cue_id: victim.cue_id,
                        by_cue_id: req.cue_id,
                    });
                    self.start_cue(req, now, &mut events);
                } else {
                    remaining.push(candidate);
                }
                continue;
            }

            let max_global = usize::from(self.config.max_concurrent_global);
            if self.active.len() < max_global {
                if now >= self.next_allowed_start_ms {
                    self.start_cue(req, now, &mut events);
                } else {
                    remaining.push(candidate);
                }
                continue;
            }

            let can_preempt_global =
                !matches!(req.interrupt_policy, DialogueInterruptPolicy::Never);
            if can_preempt_global
                && let Some(victim_idx) = self
                    .active
                    .iter()
                    .enumerate()
                    .filter(|(_, active)| req.priority > active.priority)
                    .min_by_key(|(_, active)| {
                        (active.priority, active.started_at_ms, active.cue_id)
                    })
                    .map(|(idx, _)| idx)
            {
                let victim = self.active.remove(victim_idx);
                events.push(DialogueEvent::Interrupted {
                    cue_id: victim.cue_id,
                    by_cue_id: req.cue_id,
                });
                self.start_cue(req, now, &mut events);
                continue;
            }

            remaining.push(candidate);
        }

        self.pending = remaining;
        self.sort_pending();
        self.sort_active();

        events
    }

    pub fn reset_for_pie(&mut self) {
        self.active.clear();
        self.pending.clear();
        self.cooldowns.clear();
        self.next_allowed_start_ms = 0;
        self.last_tick_ms = None;
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(DIALOGUE_PRIORITY_QUEUE_HASH_DOMAIN);

        hasher.write_u32(u32::from(self.config.max_concurrent_global));
        hasher.write_u64(self.config.max_pending_cues as u64);
        hasher.write_u32(self.config.min_gap_between_cues_ms);
        hasher.write_bool(self.config.same_speaker_exclusive);

        hasher.write_u64(self.next_allowed_start_ms);
        write_opt_u64(&mut hasher, self.last_tick_ms);

        let mut active_sorted = self.active.clone();
        active_sorted.sort_by_key(|cue| (cue.ends_at_ms, cue.cue_id));
        hasher.write_u64(active_sorted.len() as u64);
        for cue in &active_sorted {
            hasher.write_u64(cue.cue_id);
            hasher.write_u32(cue.speaker_id);
            hasher.write_u32(u32::from(cue.category_id));
            hasher.write_u32(u32::from(cue.priority));
            hasher.write_u64(cue.started_at_ms);
            hasher.write_u64(cue.ends_at_ms);
            hasher.write_u32(cue.cooldown_ms);
            hasher.write_u32(u32::from(cue.interrupt_policy.discriminant()));
        }

        let mut pending_sorted = self.pending.clone();
        pending_sorted.sort_by_key(Self::dispatch_key);
        hasher.write_u64(pending_sorted.len() as u64);
        for item in &pending_sorted {
            hasher.write_u64(item.request.cue_id);
            hasher.write_u32(item.request.speaker_id);
            hasher.write_u32(u32::from(item.request.category_id));
            hasher.write_u32(u32::from(item.request.priority));
            hasher.write_u32(item.request.duration_ms);
            hasher.write_u32(item.request.max_wait_ms);
            hasher.write_u32(item.request.cooldown_ms);
            hasher.write_u32(u32::from(item.request.interrupt_policy.discriminant()));
            hasher.write_u64(item.enqueued_at_ms);
        }

        hasher.write_u64(self.cooldowns.len() as u64);
        for (&(speaker_id, category_id), &ready_at_ms) in &self.cooldowns {
            hasher.write_u32(speaker_id);
            hasher.write_u32(u32::from(category_id));
            hasher.write_u64(ready_at_ms);
        }

        hasher.finalize()
    }

    #[must_use]
    fn effective_now(&self, now_ms: u64) -> u64 {
        match self.last_tick_ms {
            Some(last) => now_ms.max(last),
            None => now_ms,
        }
    }

    #[must_use]
    fn contains_cue_id(&self, cue_id: u64) -> bool {
        self.active.iter().any(|cue| cue.cue_id == cue_id)
            || self
                .pending
                .iter()
                .any(|item| item.request.cue_id == cue_id)
    }

    #[must_use]
    fn is_on_cooldown_at(&self, speaker_id: u32, category_id: u16, now_ms: u64) -> bool {
        self.cooldowns
            .get(&(speaker_id, category_id))
            .is_some_and(|&ready_at| now_ms < ready_at)
    }

    #[must_use]
    const fn eviction_key(item: &PendingDialogueCue) -> (u8, Reverse<u64>, Reverse<u64>) {
        (
            item.request.priority,
            Reverse(item.enqueued_at_ms),
            Reverse(item.request.cue_id),
        )
    }

    #[must_use]
    const fn dispatch_key(item: &PendingDialogueCue) -> (Reverse<u8>, u64, u64) {
        (
            Reverse(item.request.priority),
            item.enqueued_at_ms,
            item.request.cue_id,
        )
    }

    fn sort_pending(&mut self) {
        self.pending.sort_by_key(Self::dispatch_key);
    }

    fn sort_active(&mut self) {
        self.active.sort_by_key(|cue| (cue.ends_at_ms, cue.cue_id));
    }

    fn finish_completed_cues(&mut self, now_ms: u64, events: &mut Vec<DialogueEvent>) {
        let mut finished = Vec::new();
        let mut still_active = Vec::with_capacity(self.active.len());

        for cue in self.active.drain(..) {
            if now_ms >= cue.ends_at_ms {
                finished.push(cue);
            } else {
                still_active.push(cue);
            }
        }

        finished.sort_by_key(|cue| (cue.ends_at_ms, cue.cue_id));
        for cue in finished {
            let gap_end = cue
                .ends_at_ms
                .saturating_add(u64::from(self.config.min_gap_between_cues_ms));
            self.next_allowed_start_ms = self.next_allowed_start_ms.max(gap_end);
            events.push(DialogueEvent::Finished { cue_id: cue.cue_id });
        }

        self.active = still_active;
        self.sort_active();
    }

    fn expire_timed_out_pending(&mut self, now_ms: u64, events: &mut Vec<DialogueEvent>) {
        let mut expired = Vec::new();
        let mut kept = Vec::with_capacity(self.pending.len());

        for item in self.pending.drain(..) {
            let deadline = item
                .enqueued_at_ms
                .saturating_add(u64::from(item.request.max_wait_ms));
            if now_ms >= deadline {
                expired.push((deadline, item.request.cue_id));
            } else {
                kept.push(item);
            }
        }

        expired.sort_unstable();
        for (_, cue_id) in expired {
            events.push(DialogueEvent::Expired { cue_id });
        }

        self.pending = kept;
    }

    fn start_cue(&mut self, req: DialogueCueRequest, now_ms: u64, events: &mut Vec<DialogueEvent>) {
        let ends_at_ms = now_ms.saturating_add(u64::from(req.duration_ms));
        events.push(DialogueEvent::Started {
            cue_id: req.cue_id,
            speaker_id: req.speaker_id,
            started_at_ms: now_ms,
            ends_at_ms,
        });

        if req.cooldown_ms > 0 {
            let ready_at = now_ms.saturating_add(u64::from(req.cooldown_ms));
            let entry = self
                .cooldowns
                .entry((req.speaker_id, req.category_id))
                .or_insert(0);
            *entry = (*entry).max(ready_at);
        }

        let start_gap_end = now_ms.saturating_add(u64::from(self.config.min_gap_between_cues_ms));
        self.next_allowed_start_ms = self.next_allowed_start_ms.max(start_gap_end);

        if req.duration_ms == 0 {
            events.push(DialogueEvent::Finished { cue_id: req.cue_id });
        } else {
            self.active.push(ActiveDialogueCue {
                cue_id: req.cue_id,
                speaker_id: req.speaker_id,
                category_id: req.category_id,
                priority: req.priority,
                started_at_ms: now_ms,
                ends_at_ms,
                cooldown_ms: req.cooldown_ms,
                interrupt_policy: req.interrupt_policy,
            });
            self.sort_active();
        }
    }
}

impl PieParticipant for DialoguePriorityQueue {
    fn participant_name(&self) -> &'static str {
        "dialogue_priority_queue"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(DialogueQueuePieSnapshot {
            config: self.config,
            active: self.active.clone(),
            pending: self.pending.clone(),
            cooldowns: self.cooldowns.clone(),
            next_allowed_start_ms: self.next_allowed_start_ms,
            last_tick_ms: self.last_tick_ms,
        });
    }

    fn reset_pie_state(&mut self) {
        self.reset_for_pie();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.config = snapshot.config;
            self.active = snapshot.active;
            self.pending = snapshot.pending;
            self.cooldowns = snapshot.cooldowns;
            self.next_allowed_start_ms = snapshot.next_allowed_start_ms;
            self.last_tick_ms = snapshot.last_tick_ms;
        } else {
            self.reset_pie_state();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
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
    use super::{
        DialogueCueRequest, DialogueEvent, DialogueInterruptPolicy, DialoguePriorityQueue,
        DialogueQueueConfig, MAX_CONCURRENT_GLOBAL_LIMIT, MAX_PENDING_CUES_LIMIT,
    };
    use unbound_engine_core::PieParticipant;

    fn sample_cue(cue_id: u64, speaker_id: u32, priority: u8) -> DialogueCueRequest {
        DialogueCueRequest {
            cue_id,
            speaker_id,
            category_id: 1,
            priority,
            duration_ms: 1_000,
            max_wait_ms: 2_000,
            cooldown_ms: 0,
            interrupt_policy: DialogueInterruptPolicy::HigherPriorityOnly,
        }
    }

    #[test]
    fn config_clamps_upper_bounds_and_preserves_zero() {
        let clamped = DialogueQueueConfig {
            max_concurrent_global: 99,
            max_pending_cues: 999,
            min_gap_between_cues_ms: 250,
            same_speaker_exclusive: true,
        }
        .sanitized();
        assert_eq!(clamped.max_concurrent_global, MAX_CONCURRENT_GLOBAL_LIMIT);
        assert_eq!(clamped.max_pending_cues, MAX_PENDING_CUES_LIMIT);

        let zero = DialogueQueueConfig {
            max_concurrent_global: 0,
            max_pending_cues: 0,
            min_gap_between_cues_ms: 0,
            same_speaker_exclusive: false,
        }
        .sanitized();
        assert_eq!(zero.max_concurrent_global, 0);
        assert_eq!(zero.max_pending_cues, 0);
    }

    #[test]
    fn basic_priority_order_and_finish() {
        let mut queue = DialoguePriorityQueue::default();
        assert_eq!(queue.enqueue(sample_cue(1, 10, 5), 0), None);
        assert_eq!(queue.enqueue(sample_cue(2, 11, 20), 0), None);
        assert_eq!(queue.enqueue(sample_cue(3, 12, 20), 0), None);

        let events = queue.tick(0);
        assert_eq!(
            events,
            vec![DialogueEvent::Started {
                cue_id: 2,
                speaker_id: 11,
                started_at_ms: 0,
                ends_at_ms: 1_000,
            }]
        );
        assert_eq!(queue.active_count(), 1);
        assert_eq!(queue.pending_count(), 2);

        let next_events = queue.tick(1_000);
        assert_eq!(
            next_events,
            vec![
                DialogueEvent::Finished { cue_id: 2 },
                DialogueEvent::Started {
                    cue_id: 3,
                    speaker_id: 12,
                    started_at_ms: 1_000,
                    ends_at_ms: 2_000,
                },
            ]
        );
    }

    #[test]
    fn pie_reset_and_restore_roundtrip() {
        let mut queue = DialoguePriorityQueue::new(DialogueQueueConfig::default());
        let baseline = queue.state_hash();
        queue.capture_pie_snapshot();

        let mut cue = sample_cue(10, 1, 10);
        cue.cooldown_ms = 5_000;
        assert_eq!(queue.enqueue(cue, 100), None);
        let _ = queue.tick(100);
        assert_ne!(queue.state_hash(), baseline);

        queue.reset_for_pie();
        assert_eq!(queue.state_hash(), baseline);
        assert_eq!(queue.active_count(), 0);
        assert_eq!(queue.pending_count(), 0);

        queue.restore_pie_snapshot();
        assert_eq!(queue.state_hash(), baseline);
        assert_eq!(queue.participant_name(), "dialogue_priority_queue");
    }
}
