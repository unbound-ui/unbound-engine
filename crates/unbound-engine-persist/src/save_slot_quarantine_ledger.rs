use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const SAVE_SLOT_QUARANTINE_LEDGER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_slot_quarantine_ledger.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SaveSlotId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BackupGenId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SlotHealthState {
    Healthy,
    Degraded,
    Quarantined,
    RecoveryExhausted,
}

impl SlotHealthState {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Quarantined => 2,
            Self::RecoveryExhausted => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CorruptionReason {
    ChecksumMismatch,
    TruncatedPayload,
    SchemaIncompatible,
    IoReadFault,
}

impl CorruptionReason {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::ChecksumMismatch => 0,
            Self::TruncatedPayload => 1,
            Self::SchemaIncompatible => 2,
            Self::IoReadFault => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineConfig {
    pub max_consecutive_failures: u32,
    pub max_quarantined_records: usize,
    pub cooldown_ticks: u64,
}

impl QuarantineConfig {
    #[must_use]
    pub const fn effective_max_consecutive_failures(self) -> u32 {
        if self.max_consecutive_failures == 0 {
            1
        } else {
            self.max_consecutive_failures
        }
    }
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            max_consecutive_failures: 3,
            max_quarantined_records: 64,
            cooldown_ticks: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupCandidate {
    pub gen_id: BackupGenId,
    pub content_hash: [u8; 32],
    pub verified: bool,
    pub created_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub record_id: u64,
    pub slot_id: SaveSlotId,
    pub corrupt_hash: [u8; 32],
    pub reason: CorruptionReason,
    pub quarantined_at_tick: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryPlan {
    PromoteBackup(BackupGenId),
    WaitCooldown { ready_at_tick: u64 },
    ManualInterventionRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotRuntimeState {
    health: SlotHealthState,
    consecutive_failures: u32,
    active_hash: Option<[u8; 32]>,
    last_corrupt_hash: Option<[u8; 32]>,
    last_failure_tick: Option<u64>,
    quarantined_at_tick: Option<u64>,
    last_success_tick: Option<u64>,
    promoted_gen_id: Option<BackupGenId>,
}

impl Default for SlotRuntimeState {
    fn default() -> Self {
        Self {
            health: SlotHealthState::Healthy,
            consecutive_failures: 0,
            active_hash: None,
            last_corrupt_hash: None,
            last_failure_tick: None,
            quarantined_at_tick: None,
            last_success_tick: None,
            promoted_gen_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveSlotQuarantineLedgerState {
    config: QuarantineConfig,
    slots: BTreeMap<SaveSlotId, SlotRuntimeState>,
    backups: BTreeMap<SaveSlotId, BTreeMap<BackupGenId, BackupCandidate>>,
    quarantined_records: Vec<QuarantineRecord>,
    next_record_id: u64,
}

impl SaveSlotQuarantineLedgerState {
    fn empty(config: QuarantineConfig) -> Self {
        Self {
            config,
            slots: BTreeMap::new(),
            backups: BTreeMap::new(),
            quarantined_records: Vec::new(),
            next_record_id: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveSlotQuarantineLedger {
    state: SaveSlotQuarantineLedgerState,
    pie_snapshot: Option<SaveSlotQuarantineLedgerState>,
}

impl SaveSlotQuarantineLedger {
    #[must_use]
    pub fn new(config: QuarantineConfig) -> Self {
        Self {
            state: SaveSlotQuarantineLedgerState::empty(config),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn config(&self) -> QuarantineConfig {
        self.state.config
    }

    #[must_use]
    pub fn slot_health(&self, slot: SaveSlotId) -> SlotHealthState {
        self.state
            .slots
            .get(&slot)
            .map_or(SlotHealthState::Healthy, |entry| entry.health)
    }

    #[must_use]
    pub fn consecutive_failures(&self, slot: SaveSlotId) -> u32 {
        self.state
            .slots
            .get(&slot)
            .map_or(0, |entry| entry.consecutive_failures)
    }

    #[must_use]
    pub fn active_hash(&self, slot: SaveSlotId) -> Option<[u8; 32]> {
        self.state
            .slots
            .get(&slot)
            .and_then(|entry| entry.active_hash)
    }

    #[must_use]
    pub fn backups_for_slot(
        &self,
        slot: SaveSlotId,
    ) -> Option<&BTreeMap<BackupGenId, BackupCandidate>> {
        self.state.backups.get(&slot)
    }

    pub fn register_backup(&mut self, slot: SaveSlotId, backup: BackupCandidate) {
        self.state
            .backups
            .entry(slot)
            .or_default()
            .insert(backup.gen_id, backup);

        let has_eligible = self.select_best_backup(slot).is_some();
        if has_eligible
            && let Some(slot_state) = self.state.slots.get_mut(&slot)
            && slot_state.health == SlotHealthState::RecoveryExhausted
        {
            slot_state.health = SlotHealthState::Quarantined;
        }
    }

    pub fn record_load_failure(
        &mut self,
        slot: SaveSlotId,
        corrupt_hash: [u8; 32],
        reason: CorruptionReason,
        tick: u64,
    ) -> SlotHealthState {
        let threshold = self.state.config.effective_max_consecutive_failures();
        let was_quarantined_or_exhausted = self.state.slots.get(&slot).is_some_and(|entry| {
            matches!(
                entry.health,
                SlotHealthState::Quarantined | SlotHealthState::RecoveryExhausted
            )
        });

        let entry = self.state.slots.entry(slot).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_corrupt_hash = Some(corrupt_hash);
        entry.last_failure_tick = Some(tick);
        entry.promoted_gen_id = None;

        if entry.consecutive_failures >= threshold {
            entry.quarantined_at_tick = Some(tick);
            self.push_quarantine_record(slot, corrupt_hash, reason, tick);

            let next_health =
                if was_quarantined_or_exhausted && self.select_best_backup(slot).is_none() {
                    SlotHealthState::RecoveryExhausted
                } else {
                    SlotHealthState::Quarantined
                };

            if let Some(slot_state) = self.state.slots.get_mut(&slot) {
                slot_state.health = next_health;
            }
            next_health
        } else {
            entry.health = SlotHealthState::Degraded;
            SlotHealthState::Degraded
        }
    }

    pub fn record_load_success(&mut self, slot: SaveSlotId, active_hash: [u8; 32], tick: u64) {
        let entry = self.state.slots.entry(slot).or_default();
        entry.health = SlotHealthState::Healthy;
        entry.consecutive_failures = 0;
        entry.active_hash = Some(active_hash);
        entry.last_corrupt_hash = None;
        entry.quarantined_at_tick = None;
        entry.last_success_tick = Some(tick);
    }

    #[must_use]
    pub fn plan_recovery(&self, slot: SaveSlotId, current_tick: u64) -> RecoveryPlan {
        let Some(best_backup) = self.select_best_backup(slot) else {
            return RecoveryPlan::ManualInterventionRequired;
        };

        if let Some(quarantined_at_tick) = self
            .state
            .slots
            .get(&slot)
            .and_then(|entry| entry.quarantined_at_tick)
        {
            let ready_at_tick =
                quarantined_at_tick.saturating_add(self.state.config.cooldown_ticks);
            if current_tick < ready_at_tick {
                return RecoveryPlan::WaitCooldown { ready_at_tick };
            }
        }

        RecoveryPlan::PromoteBackup(best_backup.gen_id)
    }

    pub fn commit_backup_promotion(
        &mut self,
        slot: SaveSlotId,
        gen_id: BackupGenId,
        tick: u64,
    ) -> bool {
        let Some(candidate) = self
            .state
            .backups
            .get(&slot)
            .and_then(|candidates| candidates.get(&gen_id))
            .copied()
        else {
            return false;
        };

        if !candidate.verified {
            return false;
        }

        if self.is_corrupt_hash(slot, candidate.content_hash) {
            return false;
        }

        if let Some(slot_state) = self.state.slots.get(&slot) {
            if slot_state.health == SlotHealthState::Healthy
                && slot_state.promoted_gen_id == Some(gen_id)
            {
                return false;
            }
            if let Some(quarantined_at_tick) = slot_state.quarantined_at_tick {
                let ready_at_tick =
                    quarantined_at_tick.saturating_add(self.state.config.cooldown_ticks);
                if tick < ready_at_tick {
                    return false;
                }
            }
        }

        let entry = self.state.slots.entry(slot).or_default();
        entry.health = SlotHealthState::Healthy;
        entry.consecutive_failures = 0;
        entry.active_hash = Some(candidate.content_hash);
        entry.last_corrupt_hash = None;
        entry.quarantined_at_tick = None;
        entry.last_success_tick = Some(tick);
        entry.promoted_gen_id = Some(gen_id);
        true
    }

    #[must_use]
    pub fn quarantined_records(&self) -> &[QuarantineRecord] {
        &self.state.quarantined_records
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_SLOT_QUARANTINE_LEDGER_STATE_DOMAIN);

        hasher.update(b"\0config\0");
        hasher.update(&self.state.config.max_consecutive_failures.to_le_bytes());
        let max_records_u64 =
            u64::try_from(self.state.config.max_quarantined_records).unwrap_or(u64::MAX);
        hasher.update(&max_records_u64.to_le_bytes());
        hasher.update(&self.state.config.cooldown_ticks.to_le_bytes());

        hasher.update(b"\0runtime\0");
        hasher.update(&self.state.next_record_id.to_le_bytes());

        hasher.update(b"\0slots\0");
        let slot_count = u64::try_from(self.state.slots.len()).unwrap_or(u64::MAX);
        hasher.update(&slot_count.to_le_bytes());
        for (slot_id, slot_state) in &self.state.slots {
            hasher.update(&slot_id.0.to_le_bytes());
            hasher.update(&[slot_state.health.tag()]);
            hasher.update(&slot_state.consecutive_failures.to_le_bytes());
            hash_opt_bytes32(&mut hasher, slot_state.active_hash);
            hash_opt_bytes32(&mut hasher, slot_state.last_corrupt_hash);
            hash_opt_u64(&mut hasher, slot_state.last_failure_tick);
            hash_opt_u64(&mut hasher, slot_state.quarantined_at_tick);
            hash_opt_u64(&mut hasher, slot_state.last_success_tick);
            hash_opt_u64(&mut hasher, slot_state.promoted_gen_id.map(|id| id.0));
        }

        hasher.update(b"\0backups\0");
        let backup_slot_count = u64::try_from(self.state.backups.len()).unwrap_or(u64::MAX);
        hasher.update(&backup_slot_count.to_le_bytes());
        for (slot_id, candidates) in &self.state.backups {
            hasher.update(&slot_id.0.to_le_bytes());
            let candidate_count = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
            hasher.update(&candidate_count.to_le_bytes());
            for (gen_id, candidate) in candidates {
                hasher.update(&gen_id.0.to_le_bytes());
                hasher.update(&candidate.gen_id.0.to_le_bytes());
                hasher.update(&candidate.content_hash);
                hasher.update(&[u8::from(candidate.verified)]);
                hasher.update(&candidate.created_tick.to_le_bytes());
            }
        }

        hasher.update(b"\0quarantined_records\0");
        let record_count = u64::try_from(self.state.quarantined_records.len()).unwrap_or(u64::MAX);
        hasher.update(&record_count.to_le_bytes());
        for record in &self.state.quarantined_records {
            hasher.update(&record.record_id.to_le_bytes());
            hasher.update(&record.slot_id.0.to_le_bytes());
            hasher.update(&record.corrupt_hash);
            hasher.update(&[record.reason.tag()]);
            hasher.update(&record.quarantined_at_tick.to_le_bytes());
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.state = SaveSlotQuarantineLedgerState::empty(self.state.config);
    }

    fn push_quarantine_record(
        &mut self,
        slot_id: SaveSlotId,
        corrupt_hash: [u8; 32],
        reason: CorruptionReason,
        quarantined_at_tick: u64,
    ) {
        let record_id = self.state.next_record_id;
        self.state.next_record_id = self.state.next_record_id.saturating_add(1);

        if self.state.config.max_quarantined_records == 0 {
            self.state.quarantined_records.clear();
            return;
        }

        self.state.quarantined_records.push(QuarantineRecord {
            record_id,
            slot_id,
            corrupt_hash,
            reason,
            quarantined_at_tick,
        });

        let overflow = self
            .state
            .quarantined_records
            .len()
            .saturating_sub(self.state.config.max_quarantined_records);
        if overflow > 0 {
            self.state.quarantined_records.drain(..overflow);
        }
    }

    fn is_corrupt_hash(&self, slot: SaveSlotId, content_hash: [u8; 32]) -> bool {
        if self
            .state
            .quarantined_records
            .iter()
            .any(|record| record.corrupt_hash == content_hash)
        {
            return true;
        }

        self.state
            .slots
            .get(&slot)
            .and_then(|entry| entry.last_corrupt_hash)
            == Some(content_hash)
    }

    fn select_best_backup(&self, slot: SaveSlotId) -> Option<BackupCandidate> {
        let candidates = self.state.backups.get(&slot)?;
        candidates
            .values()
            .filter(|candidate| {
                candidate.verified && !self.is_corrupt_hash(slot, candidate.content_hash)
            })
            .max_by_key(|candidate| (candidate.created_tick, candidate.gen_id))
            .copied()
    }
}

impl PieParticipant for SaveSlotQuarantineLedger {
    fn participant_name(&self) -> &'static str {
        "SaveSlotQuarantineLedger"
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

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_bytes32(hasher: &mut blake3::Hasher, value: Option<[u8; 32]>) {
    match value {
        Some(bytes) => {
            hasher.update(&[1]);
            hasher.update(&bytes);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_tag(tag: u8) -> [u8; 32] {
        [tag; 32]
    }

    #[test]
    fn zero_threshold_quarantines_on_first_failure() {
        let mut ledger = SaveSlotQuarantineLedger::new(QuarantineConfig {
            max_consecutive_failures: 0,
            max_quarantined_records: 4,
            cooldown_ticks: 0,
        });
        let slot = SaveSlotId(1);
        let state = ledger.record_load_failure(
            slot,
            hash_tag(0xAA),
            CorruptionReason::ChecksumMismatch,
            10,
        );
        assert_eq!(state, SlotHealthState::Quarantined);
        assert_eq!(ledger.quarantined_records().len(), 1);
    }

    #[test]
    fn zero_capacity_ledger_never_panics_and_blocks_corrupt_backup() {
        let mut ledger = SaveSlotQuarantineLedger::new(QuarantineConfig {
            max_consecutive_failures: 1,
            max_quarantined_records: 0,
            cooldown_ticks: 0,
        });
        let slot = SaveSlotId(2);
        let bad_hash = hash_tag(0xBB);
        ledger.register_backup(
            slot,
            BackupCandidate {
                gen_id: BackupGenId(1),
                content_hash: bad_hash,
                verified: true,
                created_tick: 5,
            },
        );
        let state = ledger.record_load_failure(slot, bad_hash, CorruptionReason::IoReadFault, 12);
        assert_eq!(state, SlotHealthState::Quarantined);
        assert!(ledger.quarantined_records().is_empty());
        assert_eq!(
            ledger.plan_recovery(slot, 12),
            RecoveryPlan::ManualInterventionRequired
        );
        assert!(!ledger.commit_backup_promotion(slot, BackupGenId(1), 12));
    }

    #[test]
    fn u64_max_cooldown_and_clock_regression_never_panic() {
        let mut ledger = SaveSlotQuarantineLedger::new(QuarantineConfig {
            max_consecutive_failures: 1,
            max_quarantined_records: 8,
            cooldown_ticks: 100,
        });
        let slot = SaveSlotId(9);
        ledger.register_backup(
            slot,
            BackupCandidate {
                gen_id: BackupGenId(7),
                content_hash: hash_tag(0x07),
                verified: true,
                created_tick: 1,
            },
        );
        ledger.record_load_failure(
            slot,
            hash_tag(0xEE),
            CorruptionReason::TruncatedPayload,
            u64::MAX - 10,
        );
        assert_eq!(
            ledger.plan_recovery(slot, 5),
            RecoveryPlan::WaitCooldown {
                ready_at_tick: u64::MAX
            }
        );
        assert_eq!(
            ledger.plan_recovery(slot, u64::MAX),
            RecoveryPlan::PromoteBackup(BackupGenId(7))
        );
    }
}
