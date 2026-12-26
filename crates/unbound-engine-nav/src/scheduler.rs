use std::cmp::Reverse;
use std::fmt;

use unbound_engine_core::PieParticipant;

const MAX_DISTRIBUTION_STRIDE: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerError {
    ZeroStride,
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ZeroStride => write!(f, "staggered scheduler stride must be greater than zero"),
        }
    }
}

impl std::error::Error for SchedulerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScheduledEntity {
    pub entity_slot: u64,
    pub priority: u32,
}

impl ScheduledEntity {
    #[must_use]
    pub const fn new(entity_slot: u64, priority: u32) -> Self {
        Self {
            entity_slot,
            priority,
        }
    }

    #[must_use]
    pub const fn with_default_priority(entity_slot: u64) -> Self {
        Self {
            entity_slot,
            priority: 0,
        }
    }
}

#[must_use]
pub const fn is_due_on_tick(tick: u64, entity_slot: u64, stride: u64) -> bool {
    if stride == 0 {
        return false;
    }
    tick.wrapping_add(entity_slot).is_multiple_of(stride)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StaggeredSchedulerSnapshot {
    stride: u64,
    max_budget_per_tick: Option<usize>,
    rotation_cursor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaggeredScheduler {
    stride: u64,
    max_budget_per_tick: Option<usize>,
    rotation_cursor: u64,
    pie_snapshot: Option<StaggeredSchedulerSnapshot>,
}

impl StaggeredScheduler {
    pub fn new(stride: u64) -> Result<Self, SchedulerError> {
        if stride == 0 {
            return Err(SchedulerError::ZeroStride);
        }
        Ok(Self {
            stride,
            max_budget_per_tick: None,
            rotation_cursor: 0,
            pie_snapshot: None,
        })
    }

    pub fn with_budget(stride: u64, max_budget_per_tick: usize) -> Result<Self, SchedulerError> {
        if stride == 0 {
            return Err(SchedulerError::ZeroStride);
        }
        Ok(Self {
            stride,
            max_budget_per_tick: Some(max_budget_per_tick),
            rotation_cursor: 0,
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn stride(&self) -> u64 {
        self.stride
    }

    #[must_use]
    pub const fn max_budget_per_tick(&self) -> Option<usize> {
        self.max_budget_per_tick
    }

    #[must_use]
    pub const fn rotation_cursor(&self) -> u64 {
        self.rotation_cursor
    }

    pub fn reset_cursor(&mut self) {
        self.rotation_cursor = 0;
    }

    #[must_use]
    pub const fn is_due(&self, tick: u64, entity_slot: u64) -> bool {
        is_due_on_tick(tick, entity_slot, self.stride)
    }

    #[must_use]
    pub fn select_next_due_entities(&mut self, candidates: &[ScheduledEntity]) -> Vec<u64> {
        let mut out = Vec::new();
        self.select_next_due_into(candidates, &mut out);
        out
    }

    pub fn select_next_due_into(&mut self, candidates: &[ScheduledEntity], out: &mut Vec<u64>) {
        let tick = self.rotation_cursor;
        self.rotation_cursor = self.rotation_cursor.wrapping_add(1);
        self.select_due_into(tick, candidates, out);
    }

    #[must_use]
    pub fn select_due_entities(&self, tick: u64, candidates: &[ScheduledEntity]) -> Vec<u64> {
        let mut out = Vec::new();
        self.select_due_into(tick, candidates, &mut out);
        out
    }

    pub fn select_due_into(&self, tick: u64, candidates: &[ScheduledEntity], out: &mut Vec<u64>) {
        out.clear();
        let mut due: Vec<ScheduledEntity> = candidates
            .iter()
            .copied()
            .filter(|entry| self.is_due(tick, entry.entity_slot))
            .collect();
        due.sort_unstable_by_key(|entry| (Reverse(entry.priority), entry.entity_slot));
        if let Some(limit) = self.max_budget_per_tick {
            due.truncate(limit);
        }
        out.extend(due.into_iter().map(|entry| entry.entity_slot));
    }

    #[must_use]
    pub fn bucket_distribution(&self, entity_slots: &[u64]) -> Vec<usize> {
        let Ok(len) = usize::try_from(self.stride) else {
            return Vec::new();
        };
        if len == 0 || len > MAX_DISTRIBUTION_STRIDE {
            return Vec::new();
        }
        let mut counts = vec![0_usize; len];
        for &slot in entity_slots {
            let rem = slot % self.stride;
            let phase = if rem == 0 { 0 } else { self.stride - rem };
            if let Ok(bucket_idx) = usize::try_from(phase)
                && let Some(cell) = counts.get_mut(bucket_idx)
            {
                *cell += 1;
            }
        }
        counts
    }
}

impl PieParticipant for StaggeredScheduler {
    fn participant_name(&self) -> &'static str {
        "unbound_engine_nav::scheduler"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(StaggeredSchedulerSnapshot {
            stride: self.stride,
            max_budget_per_tick: self.max_budget_per_tick,
            rotation_cursor: self.rotation_cursor,
        });
    }

    fn reset_pie_state(&mut self) {
        self.rotation_cursor = 0;
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(saved) = self.pie_snapshot.take() {
            self.stride = saved.stride;
            self.max_budget_per_tick = saved.max_budget_per_tick;
            self.rotation_cursor = saved.rotation_cursor;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.stride.to_le_bytes());
        match self.max_budget_per_tick {
            Some(limit) => {
                hasher.update(&[1]);
                hasher.update(&(limit as u64).to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hasher.update(&self.rotation_cursor.to_le_bytes());
        *hasher.finalize().as_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_stride_is_rejected() {
        assert_eq!(StaggeredScheduler::new(0), Err(SchedulerError::ZeroStride));
        assert!(!is_due_on_tick(0, 0, 0));
    }

    #[test]
    fn tie_breaking_is_deterministic_by_priority_then_slot() {
        let Ok(scheduler) = StaggeredScheduler::new(4) else {
            return;
        };
        let candidates = [
            ScheduledEntity::new(12, 5),
            ScheduledEntity::new(4, 10),
            ScheduledEntity::new(8, 5),
            ScheduledEntity::new(0, 10),
        ];
        let due = scheduler.select_due_entities(0, &candidates);
        assert_eq!(due, vec![0, 4, 8, 12]);
    }
}
