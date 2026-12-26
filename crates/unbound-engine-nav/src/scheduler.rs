use std::cmp::Reverse;
use std::fmt;

use unbound_engine_core::{HashLayer, PieParticipant, TimeMachineError, TimeMachineParticipant};

const MAX_DISTRIBUTION_STRIDE: usize = 65_536;
const SCHEDULER_SNAPSHOT_MAGIC: [u8; 4] = *b"UESS";
const SCHEDULER_SNAPSHOT_VERSION: u32 = 1;
const SCHEDULER_SNAPSHOT_BYTES: usize = 33;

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

    pub fn select_next_due_with_scratch(
        &mut self,
        candidates: &[ScheduledEntity],
        scratch: &mut Vec<ScheduledEntity>,
        out: &mut Vec<u64>,
    ) {
        let tick = self.rotation_cursor;
        self.rotation_cursor = self.rotation_cursor.wrapping_add(1);
        self.select_due_with_scratch(tick, candidates, scratch, out);
    }

    pub fn select_due_with_scratch(
        &self,
        tick: u64,
        candidates: &[ScheduledEntity],
        scratch: &mut Vec<ScheduledEntity>,
        out: &mut Vec<u64>,
    ) {
        out.clear();
        scratch.clear();
        for &entry in candidates {
            if self.is_due(tick, entry.entity_slot) {
                scratch.push(entry);
            }
        }
        scratch.sort_unstable_by_key(|entry| (Reverse(entry.priority), entry.entity_slot));
        if let Some(limit) = self.max_budget_per_tick {
            scratch.truncate(limit);
        }
        out.reserve(scratch.len());
        for entry in scratch.iter() {
            out.push(entry.entity_slot);
        }
    }

    pub fn select_due_into(&self, tick: u64, candidates: &[ScheduledEntity], out: &mut Vec<u64>) {
        out.clear();
        let mut first_priority: Option<u32> = None;
        let mut uniform_priority = true;
        for &entry in candidates {
            if self.is_due(tick, entry.entity_slot) {
                match first_priority {
                    None => first_priority = Some(entry.priority),
                    Some(p) if p != entry.priority => {
                        uniform_priority = false;
                        break;
                    }
                    Some(_) => {}
                }
            }
        }
        if first_priority.is_none() {
            return;
        }
        if uniform_priority {
            for &entry in candidates {
                if self.is_due(tick, entry.entity_slot) {
                    out.push(entry.entity_slot);
                }
            }
            out.sort_unstable();
            if let Some(limit) = self.max_budget_per_tick {
                out.truncate(limit);
            }
            return;
        }
        let mut due: Vec<ScheduledEntity> = candidates
            .iter()
            .copied()
            .filter(|entry| self.is_due(tick, entry.entity_slot))
            .collect();
        due.sort_unstable_by_key(|entry| (Reverse(entry.priority), entry.entity_slot));
        if let Some(limit) = self.max_budget_per_tick {
            due.truncate(limit);
        }
        out.reserve(due.len());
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

impl TimeMachineParticipant for StaggeredScheduler {
    fn hash_layer(&self) -> HashLayer {
        HashLayer::Nav
    }

    fn encode_snapshot_blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SCHEDULER_SNAPSHOT_BYTES);
        out.extend_from_slice(&SCHEDULER_SNAPSHOT_MAGIC);
        out.extend_from_slice(&SCHEDULER_SNAPSHOT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.stride.to_le_bytes());
        match self.max_budget_per_tick {
            Some(limit) => {
                out.push(1);
                out.extend_from_slice(&(limit as u64).to_le_bytes());
            }
            None => {
                out.push(0);
                out.extend_from_slice(&0_u64.to_le_bytes());
            }
        }
        out.extend_from_slice(&self.rotation_cursor.to_le_bytes());
        out
    }

    fn decode_snapshot_blob(&mut self, bytes: &[u8]) -> Result<(), TimeMachineError> {
        if bytes.len() != SCHEDULER_SNAPSHOT_BYTES {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!(
                    "expected {SCHEDULER_SNAPSHOT_BYTES} bytes, got {}",
                    bytes.len()
                ),
            });
        }
        if bytes[0..4] != SCHEDULER_SNAPSHOT_MAGIC {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "invalid scheduler snapshot magic".to_owned(),
            });
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != SCHEDULER_SNAPSHOT_VERSION {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: format!("unsupported scheduler snapshot version {version}"),
            });
        }
        let stride = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        if stride == 0 {
            return Err(TimeMachineError::ParticipantDecodeFailed {
                participant_name: self.participant_name().to_owned(),
                detail: "scheduler snapshot stride must be greater than zero".to_owned(),
            });
        }
        let has_budget = bytes[16];
        let raw_budget = u64::from_le_bytes([
            bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23], bytes[24],
        ]);
        let max_budget_per_tick = match has_budget {
            0 => None,
            1 => Some(usize::try_from(raw_budget).map_err(|_| {
                TimeMachineError::ParticipantDecodeFailed {
                    participant_name: self.participant_name().to_owned(),
                    detail: "scheduler snapshot budget overflows usize".to_owned(),
                }
            })?),
            other => {
                return Err(TimeMachineError::ParticipantDecodeFailed {
                    participant_name: self.participant_name().to_owned(),
                    detail: format!("invalid scheduler budget flag byte: {other}"),
                });
            }
        };
        let rotation_cursor = u64::from_le_bytes([
            bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31], bytes[32],
        ]);
        self.stride = stride;
        self.max_budget_per_tick = max_budget_per_tick;
        self.rotation_cursor = rotation_cursor;
        self.pie_snapshot = None;
        Ok(())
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
