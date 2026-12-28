use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const SAVE_ATOMIC_STAGING_LEDGER_STATE_DOMAIN: &[u8] =
    b"unbound.persist.save_atomic_staging_ledger.v1";

pub const SAVE_ATOMIC_STAGING_RECOVERY_PLAN_DOMAIN: &[u8] =
    b"unbound.persist.save_atomic_staging_recovery_plan.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StagingTxId(pub u64);

impl StagingTxId {
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum StagingPhase {
    Writing,
    Fsynced,
    Committed,
    Aborted,
}

impl StagingPhase {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Writing => 0,
            Self::Fsynced => 1,
            Self::Committed => 2,
            Self::Aborted => 3,
        }
    }

    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Writing | Self::Fsynced)
    }

    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Committed | Self::Aborted)
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
pub enum RecoveryPolicy {
    #[default]
    FinalizeFsynced,
    RollbackFsynced,
}

impl RecoveryPolicy {
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::FinalizeFsynced => 0,
            Self::RollbackFsynced => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingEntry {
    pub tx_id: StagingTxId,
    pub slot_id: String,
    pub target_generation: u64,
    pub payload_bytes: u64,
    pub payload_blake3: [u8; 32],
    pub temp_token: String,
    pub phase: StagingPhase,
    pub created_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommittedSlotRecord {
    pub slot_id: String,
    pub generation: u64,
    pub payload_bytes: u64,
    pub payload_blake3: [u8; 32],
    pub committed_tx_id: StagingTxId,
    pub committed_tick: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RecoveryAction {
    DeleteOrphanTemp {
        tx_id: Option<StagingTxId>,
        temp_token: String,
    },
    FinalizeReplace {
        tx_id: StagingTxId,
        slot_id: String,
        temp_token: String,
        target_generation: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryAuditRecord {
    pub audit_id: u64,
    pub planned_at_tick: u64,
    pub observed_token_count: u64,
    pub delete_orphan_count: u64,
    pub finalize_replace_count: u64,
    pub plan_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StagingError {
    EmptySlotId,
    EmptyTempToken,
    ZeroPayloadBytes,
    SlotStageInProgress {
        slot_id: String,
        active_tx_id: StagingTxId,
    },
    DuplicateTempToken {
        temp_token: String,
        existing_tx_id: StagingTxId,
    },
    TransactionNotFound {
        tx_id: StagingTxId,
    },
    InvalidPhaseTransition {
        tx_id: StagingTxId,
        current: StagingPhase,
        expected: StagingPhase,
    },
    GenerationOverflow {
        slot_id: String,
        current_generation: u64,
    },
    NonMonotonicGeneration {
        slot_id: String,
        current_generation: u64,
        target_generation: u64,
    },
    TransactionIdOverflow,
}

impl fmt::Display for StagingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySlotId => write!(f, "slot_id must not be empty"),
            Self::EmptyTempToken => write!(f, "temp_token must not be empty"),
            Self::ZeroPayloadBytes => write!(f, "payload_bytes must be greater than zero"),
            Self::SlotStageInProgress {
                slot_id,
                active_tx_id,
            } => write!(
                f,
                "slot '{slot_id}' already has an active staging transaction {}",
                active_tx_id.0
            ),
            Self::DuplicateTempToken {
                temp_token,
                existing_tx_id,
            } => write!(
                f,
                "temp_token '{temp_token}' is already bound to active transaction {}",
                existing_tx_id.0
            ),
            Self::TransactionNotFound { tx_id } => {
                write!(f, "staging transaction {} not found", tx_id.0)
            }
            Self::InvalidPhaseTransition {
                tx_id,
                current,
                expected,
            } => write!(
                f,
                "invalid phase transition for transaction {}: current={current:?}, expected={expected:?}",
                tx_id.0
            ),
            Self::GenerationOverflow {
                slot_id,
                current_generation,
            } => write!(
                f,
                "generation overflow for slot '{slot_id}' at generation {current_generation}"
            ),
            Self::NonMonotonicGeneration {
                slot_id,
                current_generation,
                target_generation,
            } => write!(
                f,
                "non-monotonic generation for slot '{slot_id}': current={current_generation}, target={target_generation}"
            ),
            Self::TransactionIdOverflow => write!(f, "staging transaction id counter overflow"),
        }
    }
}

impl std::error::Error for StagingError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SaveAtomicStagingLedgerState {
    recovery_policy: RecoveryPolicy,
    next_tx_id: u64,
    next_audit_id: u64,
    committed_slots: BTreeMap<String, CommittedSlotRecord>,
    entries: BTreeMap<StagingTxId, StagingEntry>,
    active_slot_txs: BTreeMap<String, StagingTxId>,
    active_token_txs: BTreeMap<String, StagingTxId>,
    recovery_audits: Vec<RecoveryAuditRecord>,
}

impl SaveAtomicStagingLedgerState {
    fn empty(recovery_policy: RecoveryPolicy) -> Self {
        Self {
            recovery_policy,
            next_tx_id: 1,
            next_audit_id: 1,
            committed_slots: BTreeMap::new(),
            entries: BTreeMap::new(),
            active_slot_txs: BTreeMap::new(),
            active_token_txs: BTreeMap::new(),
            recovery_audits: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveAtomicStagingLedger {
    state: SaveAtomicStagingLedgerState,
    pie_snapshot: Option<SaveAtomicStagingLedgerState>,
}

impl Default for SaveAtomicStagingLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl SaveAtomicStagingLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::with_recovery_policy(RecoveryPolicy::FinalizeFsynced)
    }

    #[must_use]
    pub fn with_recovery_policy(recovery_policy: RecoveryPolicy) -> Self {
        Self {
            state: SaveAtomicStagingLedgerState::empty(recovery_policy),
            pie_snapshot: None,
        }
    }

    #[must_use]
    pub const fn recovery_policy(&self) -> RecoveryPolicy {
        self.state.recovery_policy
    }

    pub fn set_recovery_policy(&mut self, recovery_policy: RecoveryPolicy) {
        self.state.recovery_policy = recovery_policy;
    }

    pub fn seed_committed_slot(
        &mut self,
        slot_id: impl Into<String>,
        generation: u64,
        payload_bytes: u64,
        payload_blake3: [u8; 32],
        committed_tick: u64,
    ) -> Result<(), StagingError> {
        let slot_id = slot_id.into();
        if slot_id.trim().is_empty() {
            return Err(StagingError::EmptySlotId);
        }
        if payload_bytes == 0 {
            return Err(StagingError::ZeroPayloadBytes);
        }
        if let Some(&active_tx_id) = self.state.active_slot_txs.get(&slot_id) {
            return Err(StagingError::SlotStageInProgress {
                slot_id,
                active_tx_id,
            });
        }
        if let Some(existing) = self.state.committed_slots.get(&slot_id)
            && generation <= existing.generation
        {
            return Err(StagingError::NonMonotonicGeneration {
                slot_id,
                current_generation: existing.generation,
                target_generation: generation,
            });
        }

        self.state.committed_slots.insert(
            slot_id.clone(),
            CommittedSlotRecord {
                slot_id,
                generation,
                payload_bytes,
                payload_blake3,
                committed_tx_id: StagingTxId(0),
                committed_tick,
            },
        );
        Ok(())
    }

    pub fn begin_stage(
        &mut self,
        slot_id: impl Into<String>,
        payload_bytes: u64,
        payload_blake3: [u8; 32],
        temp_token: impl Into<String>,
        now_tick: u64,
    ) -> Result<StagingTxId, StagingError> {
        let slot_id = slot_id.into();
        let temp_token = temp_token.into();

        if slot_id.trim().is_empty() {
            return Err(StagingError::EmptySlotId);
        }
        if temp_token.trim().is_empty() {
            return Err(StagingError::EmptyTempToken);
        }
        if payload_bytes == 0 {
            return Err(StagingError::ZeroPayloadBytes);
        }

        if let Some(&active_tx_id) = self.state.active_slot_txs.get(&slot_id) {
            return Err(StagingError::SlotStageInProgress {
                slot_id,
                active_tx_id,
            });
        }

        if let Some(&existing_tx_id) = self.state.active_token_txs.get(&temp_token) {
            return Err(StagingError::DuplicateTempToken {
                temp_token,
                existing_tx_id,
            });
        }

        let current_generation = self.committed_generation(&slot_id);
        let target_generation =
            current_generation
                .checked_add(1)
                .ok_or_else(|| StagingError::GenerationOverflow {
                    slot_id: slot_id.clone(),
                    current_generation,
                })?;

        let raw_tx_id = self.state.next_tx_id;
        let next_tx_id = raw_tx_id
            .checked_add(1)
            .ok_or(StagingError::TransactionIdOverflow)?;
        self.state.next_tx_id = next_tx_id;

        let tx_id = StagingTxId(raw_tx_id);
        let entry = StagingEntry {
            tx_id,
            slot_id: slot_id.clone(),
            target_generation,
            payload_bytes,
            payload_blake3,
            temp_token: temp_token.clone(),
            phase: StagingPhase::Writing,
            created_tick: now_tick,
        };

        self.state.entries.insert(tx_id, entry);
        self.state.active_slot_txs.insert(slot_id, tx_id);
        self.state.active_token_txs.insert(temp_token, tx_id);
        Ok(tx_id)
    }

    pub fn mark_fsynced(&mut self, tx_id: StagingTxId) -> Result<&StagingEntry, StagingError> {
        let entry = self
            .state
            .entries
            .get_mut(&tx_id)
            .ok_or(StagingError::TransactionNotFound { tx_id })?;

        if entry.phase != StagingPhase::Writing {
            return Err(StagingError::InvalidPhaseTransition {
                tx_id,
                current: entry.phase,
                expected: StagingPhase::Writing,
            });
        }

        entry.phase = StagingPhase::Fsynced;
        Ok(entry)
    }

    pub fn commit_stage(
        &mut self,
        tx_id: StagingTxId,
    ) -> Result<&CommittedSlotRecord, StagingError> {
        let created_tick = self
            .state
            .entries
            .get(&tx_id)
            .ok_or(StagingError::TransactionNotFound { tx_id })?
            .created_tick;
        self.commit_stage_at_tick(tx_id, created_tick)
    }

    pub fn commit_stage_at_tick(
        &mut self,
        tx_id: StagingTxId,
        committed_tick: u64,
    ) -> Result<&CommittedSlotRecord, StagingError> {
        let (slot_id, target_generation, payload_bytes, payload_blake3, temp_token) = {
            let entry = self
                .state
                .entries
                .get(&tx_id)
                .ok_or(StagingError::TransactionNotFound { tx_id })?;

            if entry.phase != StagingPhase::Fsynced {
                return Err(StagingError::InvalidPhaseTransition {
                    tx_id,
                    current: entry.phase,
                    expected: StagingPhase::Fsynced,
                });
            }

            if let Some(existing) = self.state.committed_slots.get(&entry.slot_id)
                && entry.target_generation <= existing.generation
            {
                return Err(StagingError::NonMonotonicGeneration {
                    slot_id: entry.slot_id.clone(),
                    current_generation: existing.generation,
                    target_generation: entry.target_generation,
                });
            }

            (
                entry.slot_id.clone(),
                entry.target_generation,
                entry.payload_bytes,
                entry.payload_blake3,
                entry.temp_token.clone(),
            )
        };

        if let Some(entry) = self.state.entries.get_mut(&tx_id) {
            entry.phase = StagingPhase::Committed;
        }
        self.state.active_slot_txs.remove(&slot_id);
        self.state.active_token_txs.remove(&temp_token);

        let record = CommittedSlotRecord {
            slot_id: slot_id.clone(),
            generation: target_generation,
            payload_bytes,
            payload_blake3,
            committed_tx_id: tx_id,
            committed_tick,
        };
        self.state.committed_slots.insert(slot_id.clone(), record);

        self.state
            .committed_slots
            .get(&slot_id)
            .ok_or(StagingError::TransactionNotFound { tx_id })
    }

    pub fn abort_stage(&mut self, tx_id: StagingTxId) -> Result<&StagingEntry, StagingError> {
        let (slot_id, temp_token) = {
            let entry = self
                .state
                .entries
                .get(&tx_id)
                .ok_or(StagingError::TransactionNotFound { tx_id })?;

            if !entry.phase.is_active() {
                return Err(StagingError::InvalidPhaseTransition {
                    tx_id,
                    current: entry.phase,
                    expected: StagingPhase::Writing,
                });
            }

            (entry.slot_id.clone(), entry.temp_token.clone())
        };

        self.state.active_slot_txs.remove(&slot_id);
        self.state.active_token_txs.remove(&temp_token);

        let entry = self
            .state
            .entries
            .get_mut(&tx_id)
            .ok_or(StagingError::TransactionNotFound { tx_id })?;
        entry.phase = StagingPhase::Aborted;
        Ok(entry)
    }

    #[must_use]
    pub fn plan_crash_recovery(&self, observed_temp_tokens: &[String]) -> Vec<RecoveryAction> {
        let canonical_tokens: BTreeSet<&str> = observed_temp_tokens
            .iter()
            .map(String::as_str)
            .filter(|token| !token.trim().is_empty())
            .collect();

        let mut latest_by_token: BTreeMap<&str, &StagingEntry> = BTreeMap::new();
        for entry in self.state.entries.values() {
            latest_by_token.insert(entry.temp_token.as_str(), entry);
        }

        let mut actions = Vec::with_capacity(canonical_tokens.len());
        for token in canonical_tokens {
            match latest_by_token.get(token).copied() {
                Some(entry) if entry.phase == StagingPhase::Fsynced => {
                    let current_generation = self.committed_generation(&entry.slot_id);
                    match self.state.recovery_policy {
                        RecoveryPolicy::FinalizeFsynced
                            if entry.target_generation > current_generation =>
                        {
                            actions.push(RecoveryAction::FinalizeReplace {
                                tx_id: entry.tx_id,
                                slot_id: entry.slot_id.clone(),
                                temp_token: entry.temp_token.clone(),
                                target_generation: entry.target_generation,
                            });
                        }
                        RecoveryPolicy::FinalizeFsynced | RecoveryPolicy::RollbackFsynced => {
                            actions.push(RecoveryAction::DeleteOrphanTemp {
                                tx_id: Some(entry.tx_id),
                                temp_token: entry.temp_token.clone(),
                            });
                        }
                    }
                }
                Some(entry) => {
                    actions.push(RecoveryAction::DeleteOrphanTemp {
                        tx_id: Some(entry.tx_id),
                        temp_token: entry.temp_token.clone(),
                    });
                }
                None => {
                    actions.push(RecoveryAction::DeleteOrphanTemp {
                        tx_id: None,
                        temp_token: String::from(token),
                    });
                }
            }
        }

        actions
    }

    pub fn apply_crash_recovery(
        &mut self,
        observed_temp_tokens: &[String],
        now_tick: u64,
    ) -> Result<Vec<RecoveryAction>, StagingError> {
        let actions = self.plan_crash_recovery(observed_temp_tokens);

        let mut delete_orphan_count: u64 = 0;
        let mut finalize_replace_count: u64 = 0;

        for action in &actions {
            match action {
                RecoveryAction::FinalizeReplace { tx_id, .. } => {
                    self.commit_stage_at_tick(*tx_id, now_tick)?;
                    finalize_replace_count = finalize_replace_count.saturating_add(1);
                }
                RecoveryAction::DeleteOrphanTemp { tx_id, .. } => {
                    if let Some(id) = tx_id
                        && self
                            .state
                            .entries
                            .get(id)
                            .is_some_and(|entry| entry.phase.is_active())
                    {
                        self.abort_stage(*id)?;
                    }
                    delete_orphan_count = delete_orphan_count.saturating_add(1);
                }
            }
        }

        let remaining_active_txs: Vec<StagingTxId> =
            self.state.active_slot_txs.values().copied().collect();
        for tx_id in remaining_active_txs {
            self.abort_stage(tx_id)?;
        }

        let audit_id = self.state.next_audit_id;
        self.state.next_audit_id = self.state.next_audit_id.saturating_add(1);
        let observed_token_count = u64::try_from(
            observed_temp_tokens
                .iter()
                .map(String::as_str)
                .filter(|token| !token.trim().is_empty())
                .collect::<BTreeSet<_>>()
                .len(),
        )
        .unwrap_or(u64::MAX);

        let plan_hash = compute_recovery_plan_hash(&actions);
        self.state.recovery_audits.push(RecoveryAuditRecord {
            audit_id,
            planned_at_tick: now_tick,
            observed_token_count,
            delete_orphan_count,
            finalize_replace_count,
            plan_hash,
        });

        Ok(actions)
    }

    #[must_use]
    pub fn entry(&self, tx_id: StagingTxId) -> Option<&StagingEntry> {
        self.state.entries.get(&tx_id)
    }

    #[must_use]
    pub fn active_tx_for_slot(&self, slot_id: &str) -> Option<StagingTxId> {
        self.state.active_slot_txs.get(slot_id).copied()
    }

    #[must_use]
    pub fn committed_slot(&self, slot_id: &str) -> Option<&CommittedSlotRecord> {
        self.state.committed_slots.get(slot_id)
    }

    #[must_use]
    pub fn committed_generation(&self, slot_id: &str) -> u64 {
        self.state
            .committed_slots
            .get(slot_id)
            .map_or(0, |record| record.generation)
    }

    #[must_use]
    pub fn committed_slots(&self) -> &BTreeMap<String, CommittedSlotRecord> {
        &self.state.committed_slots
    }

    #[must_use]
    pub fn entries(&self) -> &BTreeMap<StagingTxId, StagingEntry> {
        &self.state.entries
    }

    #[must_use]
    pub fn recovery_audits(&self) -> &[RecoveryAuditRecord] {
        &self.state.recovery_audits
    }

    #[must_use]
    pub fn active_stage_count(&self) -> usize {
        self.state.active_slot_txs.len()
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAVE_ATOMIC_STAGING_LEDGER_STATE_DOMAIN);

        hasher.update(b"\0config\0");
        hasher.update(&[self.state.recovery_policy.tag()]);

        hasher.update(b"\0counters\0");
        hasher.update(&self.state.next_tx_id.to_le_bytes());
        hasher.update(&self.state.next_audit_id.to_le_bytes());

        hasher.update(b"\0committed_slots\0");
        hash_usize(&mut hasher, self.state.committed_slots.len());
        for (slot_key, record) in &self.state.committed_slots {
            hash_str(&mut hasher, slot_key);
            hash_str(&mut hasher, &record.slot_id);
            hasher.update(&record.generation.to_le_bytes());
            hasher.update(&record.payload_bytes.to_le_bytes());
            hasher.update(&record.payload_blake3);
            hasher.update(&record.committed_tx_id.0.to_le_bytes());
            hasher.update(&record.committed_tick.to_le_bytes());
        }

        hasher.update(b"\0entries\0");
        hash_usize(&mut hasher, self.state.entries.len());
        for (tx_id, entry) in &self.state.entries {
            hasher.update(&tx_id.0.to_le_bytes());
            hasher.update(&entry.tx_id.0.to_le_bytes());
            hash_str(&mut hasher, &entry.slot_id);
            hasher.update(&entry.target_generation.to_le_bytes());
            hasher.update(&entry.payload_bytes.to_le_bytes());
            hasher.update(&entry.payload_blake3);
            hash_str(&mut hasher, &entry.temp_token);
            hasher.update(&[entry.phase.tag()]);
            hasher.update(&entry.created_tick.to_le_bytes());
        }

        hasher.update(b"\0active_slot_txs\0");
        hash_usize(&mut hasher, self.state.active_slot_txs.len());
        for (slot_id, tx_id) in &self.state.active_slot_txs {
            hash_str(&mut hasher, slot_id);
            hasher.update(&tx_id.0.to_le_bytes());
        }

        hasher.update(b"\0active_token_txs\0");
        hash_usize(&mut hasher, self.state.active_token_txs.len());
        for (token, tx_id) in &self.state.active_token_txs {
            hash_str(&mut hasher, token);
            hasher.update(&tx_id.0.to_le_bytes());
        }

        hasher.update(b"\0recovery_audits\0");
        hash_usize(&mut hasher, self.state.recovery_audits.len());
        for audit in &self.state.recovery_audits {
            hasher.update(&audit.audit_id.to_le_bytes());
            hasher.update(&audit.planned_at_tick.to_le_bytes());
            hasher.update(&audit.observed_token_count.to_le_bytes());
            hasher.update(&audit.delete_orphan_count.to_le_bytes());
            hasher.update(&audit.finalize_replace_count.to_le_bytes());
            hasher.update(&audit.plan_hash);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn reset_for_pie(&mut self) {
        self.state = SaveAtomicStagingLedgerState::empty(self.state.recovery_policy);
    }
}

impl PieParticipant for SaveAtomicStagingLedger {
    fn participant_name(&self) -> &'static str {
        "SaveAtomicStagingLedger"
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

fn hash_usize(hasher: &mut blake3::Hasher, value: usize) {
    let len_u64 = u64::try_from(value).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hash_usize(hasher, value.len());
    hasher.update(value.as_bytes());
}

fn compute_recovery_plan_hash(actions: &[RecoveryAction]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SAVE_ATOMIC_STAGING_RECOVERY_PLAN_DOMAIN);
    hash_usize(&mut hasher, actions.len());
    for action in actions {
        match action {
            RecoveryAction::DeleteOrphanTemp { tx_id, temp_token } => {
                hasher.update(&[0]);
                match tx_id {
                    Some(id) => {
                        hasher.update(&[1]);
                        hasher.update(&id.0.to_le_bytes());
                    }
                    None => {
                        hasher.update(&[0]);
                    }
                }
                hash_str(&mut hasher, temp_token);
            }
            RecoveryAction::FinalizeReplace {
                tx_id,
                slot_id,
                temp_token,
                target_generation,
            } => {
                hasher.update(&[1]);
                hasher.update(&tx_id.0.to_le_bytes());
                hash_str(&mut hasher, slot_id);
                hash_str(&mut hasher, temp_token);
                hasher.update(&target_generation.to_le_bytes());
            }
        }
    }
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_hash(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn begin_fsync_commit_increments_generation_monotonically() {
        let mut ledger = SaveAtomicStagingLedger::new();
        let Ok(tx1) = ledger.begin_stage("slot_a", 1024, sample_hash(0x11), "tmp_a_1", 10) else {
            panic!("tx1 begin_stage must succeed");
        };
        assert_eq!(tx1, StagingTxId(1));
        assert_eq!(ledger.active_tx_for_slot("slot_a"), Some(tx1));

        let Ok(fsynced) = ledger.mark_fsynced(tx1) else {
            panic!("tx1 mark_fsynced must succeed");
        };
        assert_eq!(fsynced.phase, StagingPhase::Fsynced);
        assert_eq!(fsynced.target_generation, 1);

        let Ok(committed) = ledger.commit_stage(tx1) else {
            panic!("tx1 commit_stage must succeed");
        };
        assert_eq!(committed.generation, 1);
        assert_eq!(committed.payload_bytes, 1024);
        assert_eq!(committed.payload_blake3, sample_hash(0x11));
        assert_eq!(ledger.active_tx_for_slot("slot_a"), None);

        let Ok(tx2) = ledger.begin_stage("slot_a", 2048, sample_hash(0x22), "tmp_a_2", 20) else {
            panic!("tx2 begin_stage must succeed");
        };
        assert_eq!(tx2, StagingTxId(2));
        assert!(ledger.mark_fsynced(tx2).is_ok());
        let Ok(committed2) = ledger.commit_stage(tx2) else {
            panic!("tx2 commit_stage must succeed");
        };
        assert_eq!(committed2.generation, 2);
        assert_eq!(ledger.committed_generation("slot_a"), 2);
    }

    #[test]
    fn invalid_transitions_and_input_validation_never_panic() {
        let mut ledger = SaveAtomicStagingLedger::new();
        assert_eq!(
            ledger.begin_stage("", 100, sample_hash(1), "tmp_1", 1),
            Err(StagingError::EmptySlotId)
        );
        assert_eq!(
            ledger.begin_stage("   ", 100, sample_hash(1), "tmp_1", 1),
            Err(StagingError::EmptySlotId)
        );
        assert_eq!(
            ledger.begin_stage("slot_1", 100, sample_hash(1), "", 1),
            Err(StagingError::EmptyTempToken)
        );
        assert_eq!(
            ledger.begin_stage("slot_1", 0, sample_hash(1), "tmp_1", 1),
            Err(StagingError::ZeroPayloadBytes)
        );

        let Ok(tx1) = ledger.begin_stage("slot_1", 512, sample_hash(1), "tmp_1", 5) else {
            panic!("tx1 must succeed");
        };
        assert_eq!(
            ledger.begin_stage("slot_1", 512, sample_hash(2), "tmp_2", 6),
            Err(StagingError::SlotStageInProgress {
                slot_id: String::from("slot_1"),
                active_tx_id: tx1,
            })
        );
        assert_eq!(
            ledger.begin_stage("slot_2", 512, sample_hash(2), "tmp_1", 6),
            Err(StagingError::DuplicateTempToken {
                temp_token: String::from("tmp_1"),
                existing_tx_id: tx1,
            })
        );
        assert_eq!(
            ledger.commit_stage(tx1),
            Err(StagingError::InvalidPhaseTransition {
                tx_id: tx1,
                current: StagingPhase::Writing,
                expected: StagingPhase::Fsynced,
            })
        );
        assert!(ledger.mark_fsynced(tx1).is_ok());
        assert_eq!(
            ledger.mark_fsynced(tx1),
            Err(StagingError::InvalidPhaseTransition {
                tx_id: tx1,
                current: StagingPhase::Fsynced,
                expected: StagingPhase::Writing,
            })
        );
        assert!(ledger.commit_stage(tx1).is_ok());
        assert_eq!(
            ledger.commit_stage(tx1),
            Err(StagingError::InvalidPhaseTransition {
                tx_id: tx1,
                current: StagingPhase::Committed,
                expected: StagingPhase::Fsynced,
            })
        );
        assert_eq!(
            ledger.abort_stage(tx1),
            Err(StagingError::InvalidPhaseTransition {
                tx_id: tx1,
                current: StagingPhase::Committed,
                expected: StagingPhase::Writing,
            })
        );
    }

    #[test]
    fn generation_u64_max_overflow_returns_error() {
        let mut ledger = SaveAtomicStagingLedger::new();
        assert!(
            ledger
                .seed_committed_slot("slot_max", u64::MAX, 64, sample_hash(0xaa), 1)
                .is_ok()
        );
        assert_eq!(
            ledger.begin_stage("slot_max", 64, sample_hash(0xbb), "tmp_max", 2),
            Err(StagingError::GenerationOverflow {
                slot_id: String::from("slot_max"),
                current_generation: u64::MAX,
            })
        );
    }

    #[test]
    fn reset_for_pie_matches_fresh_new_state_hash() {
        let fresh = SaveAtomicStagingLedger::new();
        let mut ledger = SaveAtomicStagingLedger::new();
        let Ok(tx1) = ledger.begin_stage("slot_pie", 256, sample_hash(0x77), "tmp_pie", 42) else {
            panic!("begin_stage must succeed");
        };
        assert!(ledger.mark_fsynced(tx1).is_ok());
        assert!(ledger.commit_stage(tx1).is_ok());
        assert_ne!(ledger.state_hash(), fresh.state_hash());

        ledger.reset_for_pie();
        assert_eq!(ledger.state_hash(), fresh.state_hash());
        assert!(ledger.entries().is_empty());
        assert!(ledger.committed_slots().is_empty());
        assert!(ledger.recovery_audits().is_empty());
    }
}
