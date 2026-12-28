use std::collections::VecDeque;
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::pie::PieParticipant;

pub const SAVE_TELEMETRY_RING_JOURNAL_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_telemetry_ring_journal.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SaveOpKind {
    Write,
    Read,
    Migrate,
    Verify,
    Delete,
}

impl SaveOpKind {
    #[must_use]
    const fn hash_tag(self) -> u8 {
        match self {
            Self::Write => 0,
            Self::Read => 1,
            Self::Migrate => 2,
            Self::Verify => 3,
            Self::Delete => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveTelemetryRecord {
    pub seq: u64,
    pub slot_id: u32,
    pub op: SaveOpKind,
    pub duration_us: u64,
    pub bytes: u64,
    pub succeeded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SaveOpSummary {
    pub total_ops: u64,
    pub failed_ops: u64,
    pub failure_rate_bps: u16,
    pub total_bytes: u64,
    pub avg_duration_us: u64,
    pub p95_duration_us: u64,
    pub max_duration_us: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryJournalError {
    ZeroCapacity,
}

impl fmt::Display for TelemetryJournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroCapacity => write!(f, "save telemetry ring journal capacity must be > 0"),
        }
    }
}

impl std::error::Error for TelemetryJournalError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveTelemetryRingJournalState {
    records: VecDeque<SaveTelemetryRecord>,
    next_seq: u64,
}

impl SaveTelemetryRingJournalState {
    const fn empty() -> Self {
        Self {
            records: VecDeque::new(),
            next_seq: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SaveTelemetryRingJournal {
    capacity: usize,
    state: SaveTelemetryRingJournalState,
    pie_snapshot: Option<SaveTelemetryRingJournalState>,
}

impl SaveTelemetryRingJournal {
    pub fn new(capacity: usize) -> Result<Self, TelemetryJournalError> {
        if capacity == 0 {
            return Err(TelemetryJournalError::ZeroCapacity);
        }
        Ok(Self {
            capacity,
            state: SaveTelemetryRingJournalState::empty(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.state.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.state.records.is_empty()
    }

    pub fn record(
        &mut self,
        slot_id: u32,
        op: SaveOpKind,
        duration_us: u64,
        bytes: u64,
        succeeded: bool,
    ) -> u64 {
        let seq = self.state.next_seq;
        self.state.next_seq = self.state.next_seq.saturating_add(1);

        if self.state.records.len() == self.capacity {
            let _ = self.state.records.pop_front();
        }

        self.state.records.push_back(SaveTelemetryRecord {
            seq,
            slot_id,
            op,
            duration_us,
            bytes,
            succeeded,
        });

        seq
    }

    #[must_use]
    pub fn summarize(&self, op: SaveOpKind) -> SaveOpSummary {
        let mut total_ops: u64 = 0;
        let mut failed_ops: u64 = 0;
        let mut total_bytes_u128: u128 = 0;
        let mut total_duration_u128: u128 = 0;
        let mut max_duration_us: u64 = 0;
        let mut durations = Vec::new();

        for record in &self.state.records {
            if record.op != op {
                continue;
            }
            total_ops = total_ops.saturating_add(1);
            if !record.succeeded {
                failed_ops = failed_ops.saturating_add(1);
            }
            total_bytes_u128 = total_bytes_u128.saturating_add(u128::from(record.bytes));
            total_duration_u128 =
                total_duration_u128.saturating_add(u128::from(record.duration_us));
            if record.duration_us > max_duration_us {
                max_duration_us = record.duration_us;
            }
            durations.push(record.duration_us);
        }

        if total_ops == 0 {
            return SaveOpSummary::default();
        }

        durations.sort_unstable();
        let sample_count = durations.len();
        let sample_count_u128 = u128::try_from(sample_count).unwrap_or(u128::MAX);
        let p95_rank = sample_count_u128.saturating_mul(95).saturating_add(99) / 100;
        let p95_idx = usize::try_from(p95_rank.saturating_sub(1))
            .unwrap_or(sample_count.saturating_sub(1))
            .min(sample_count.saturating_sub(1));
        let p95_duration_us = durations[p95_idx];

        let total_ops_u128 = u128::from(total_ops);
        let failure_rate_u128 = (u128::from(failed_ops).saturating_mul(10_000)) / total_ops_u128;
        let failure_rate_bps = u16::try_from(failure_rate_u128.min(10_000)).unwrap_or(10_000);
        let total_bytes = u64::try_from(total_bytes_u128).unwrap_or(u64::MAX);
        let avg_duration_us =
            u64::try_from(total_duration_u128 / total_ops_u128).unwrap_or(u64::MAX);

        SaveOpSummary {
            total_ops,
            failed_ops,
            failure_rate_bps,
            total_bytes,
            avg_duration_us,
            p95_duration_us,
            max_duration_us,
        }
    }

    #[must_use]
    pub fn recent_records(&self, limit: usize) -> Vec<SaveTelemetryRecord> {
        self.state
            .records
            .iter()
            .rev()
            .take(limit)
            .copied()
            .collect()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_TELEMETRY_RING_JOURNAL_STATE_DOMAIN);

        let capacity_u64 = u64::try_from(self.capacity).unwrap_or(u64::MAX);
        hasher.update(&capacity_u64.to_le_bytes());
        hasher.update(&self.state.next_seq.to_le_bytes());

        let record_count = u64::try_from(self.state.records.len()).unwrap_or(u64::MAX);
        hasher.update(&record_count.to_le_bytes());

        for record in &self.state.records {
            hasher.update(&record.seq.to_le_bytes());
            hasher.update(&record.slot_id.to_le_bytes());
            hasher.update(&[record.op.hash_tag()]);
            hasher.update(&record.duration_us.to_le_bytes());
            hasher.update(&record.bytes.to_le_bytes());
            hasher.update(&[u8::from(record.succeeded)]);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.state = SaveTelemetryRingJournalState::empty();
    }
}

impl PieParticipant for SaveTelemetryRingJournal {
    fn participant_name(&self) -> &'static str {
        "SaveTelemetryRingJournal"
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

#[cfg(test)]
mod tests {
    use super::{SaveOpKind, SaveOpSummary, SaveTelemetryRingJournal, TelemetryJournalError};
    use unbound_engine_core::pie::PieParticipant;

    #[test]
    fn zero_capacity_is_rejected() {
        let err = SaveTelemetryRingJournal::new(0);
        assert_eq!(err.err(), Some(TelemetryJournalError::ZeroCapacity));
    }

    #[test]
    fn ring_eviction_and_monotonic_sequence() {
        let Ok(mut journal) = SaveTelemetryRingJournal::new(3) else {
            panic!("journal creation should succeed");
        };
        assert!(journal.is_empty());
        assert_eq!(journal.capacity(), 3);

        let s0 = journal.record(1, SaveOpKind::Write, 100, 1024, true);
        let s1 = journal.record(2, SaveOpKind::Read, 200, 2048, true);
        let s2 = journal.record(3, SaveOpKind::Verify, 300, 512, false);
        let s3 = journal.record(4, SaveOpKind::Write, 400, 4096, true);

        assert_eq!((s0, s1, s2, s3), (0, 1, 2, 3));
        assert_eq!(journal.len(), 3);
        assert!(!journal.is_empty());

        let recent = journal.recent_records(10);
        assert_eq!(recent.len(), 3);
        assert_eq!(recent[0].seq, 3);
        assert_eq!(recent[1].seq, 2);
        assert_eq!(recent[2].seq, 1);

        let top_two = journal.recent_records(2);
        assert_eq!(top_two.len(), 2);
        assert_eq!(top_two[0].seq, 3);
        assert_eq!(top_two[1].seq, 2);
        assert!(journal.recent_records(0).is_empty());
    }

    #[test]
    fn empty_summary_and_p95_calculation() {
        let Ok(mut journal) = SaveTelemetryRingJournal::new(32) else {
            panic!("journal creation should succeed");
        };
        assert_eq!(
            journal.summarize(SaveOpKind::Migrate),
            SaveOpSummary::default()
        );

        for idx in 1_u64..=20 {
            let succeeded = idx % 4 != 0;
            let _ = journal.record(1, SaveOpKind::Write, idx * 10, 100, succeeded);
        }
        let _ = journal.record(2, SaveOpKind::Delete, 9999, 50, false);

        let summary = journal.summarize(SaveOpKind::Write);
        assert_eq!(summary.total_ops, 20);
        assert_eq!(summary.failed_ops, 5);
        assert_eq!(summary.failure_rate_bps, 2500);
        assert_eq!(summary.total_bytes, 2000);
        assert_eq!(summary.avg_duration_us, 105);
        assert_eq!(summary.p95_duration_us, 190);
        assert_eq!(summary.max_duration_us, 200);
    }

    #[test]
    fn large_values_do_not_overflow() {
        let Ok(mut journal) = SaveTelemetryRingJournal::new(4) else {
            panic!("journal creation should succeed");
        };
        let _ = journal.record(1, SaveOpKind::Read, u64::MAX, u64::MAX, false);
        let _ = journal.record(1, SaveOpKind::Read, u64::MAX, u64::MAX, false);

        let summary = journal.summarize(SaveOpKind::Read);
        assert_eq!(summary.total_ops, 2);
        assert_eq!(summary.failed_ops, 2);
        assert_eq!(summary.failure_rate_bps, 10_000);
        assert_eq!(summary.total_bytes, u64::MAX);
        assert_eq!(summary.avg_duration_us, u64::MAX);
        assert_eq!(summary.p95_duration_us, u64::MAX);
        assert_eq!(summary.max_duration_us, u64::MAX);
    }

    #[test]
    fn pie_participant_reset_snapshot_and_restore() {
        let Ok(mut journal) = SaveTelemetryRingJournal::new(8) else {
            panic!("journal creation should succeed");
        };
        let empty_hash = journal.state_hash();

        let _ = journal.record(1, SaveOpKind::Write, 50, 128, true);
        let _ = journal.record(2, SaveOpKind::Verify, 75, 256, false);
        let baseline_hash = journal.state_hash();
        assert_ne!(baseline_hash, empty_hash);

        journal.capture_pie_snapshot();
        let _ = journal.record(3, SaveOpKind::Migrate, 500, 1024, true);
        assert_ne!(journal.state_hash(), baseline_hash);

        journal.reset_pie_state();
        assert_eq!(journal.len(), 0);
        assert_eq!(journal.state_hash(), empty_hash);

        journal.restore_pie_snapshot();
        assert_eq!(journal.len(), 2);
        assert_eq!(journal.state_hash(), baseline_hash);
        assert_eq!(journal.participant_name(), "SaveTelemetryRingJournal");
    }
}
