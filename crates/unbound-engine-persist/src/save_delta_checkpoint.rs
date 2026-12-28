use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canonical_ron::{
    parse_ron_strict_bytes, parse_ron_strict_with_depth, to_canonical_ron_string,
};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};

pub const SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION: u32 = 1;
pub const SAVE_DELTA_CHECKPOINT_CONTENT_DOMAIN: &str =
    "unbound-engine-persist:save-delta-checkpoint:content:v1";
pub const SAVE_DELTA_CHECKPOINT_CHAIN_DOMAIN: &str =
    "unbound-engine-persist:save-delta-checkpoint:chain:v1";
pub const SAVE_DELTA_CHECKPOINT_STATE_DOMAIN: &str =
    "unbound-engine-persist:save-delta-checkpoint:state:v1";
pub const SAVE_DELTA_CHECKPOINT_GENESIS_PARENT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub type SaveStateMap = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CheckpointId(pub u64);

impl CheckpointId {
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for CheckpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cp-{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeltaOp {
    Upsert { key: String, value: String },
    Remove { key: String },
}

impl DeltaOp {
    #[must_use]
    pub fn upsert(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self::Upsert {
            key: key.into(),
            value: value.into(),
        }
    }

    #[must_use]
    pub fn remove(key: impl Into<String>) -> Self {
        Self::Remove { key: key.into() }
    }

    #[must_use]
    pub fn key(&self) -> &str {
        match self {
            Self::Upsert { key, .. } | Self::Remove { key } => key.as_str(),
        }
    }

    #[must_use]
    pub const fn is_upsert(&self) -> bool {
        matches!(self, Self::Upsert { .. })
    }

    #[must_use]
    pub const fn is_remove(&self) -> bool {
        matches!(self, Self::Remove { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CheckpointKind {
    Baseline,
    Delta,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointFrame {
    pub id: CheckpointId,
    pub parent_id: Option<CheckpointId>,
    pub tick: u64,
    pub kind: CheckpointKind,
    pub baseline_state: SaveStateMap,
    pub ops: Vec<DeltaOp>,
    pub content_hash: String,
    pub chain_hash: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainVerificationError {
    EmptyChain,
    MissingRootBaseline {
        root_id: CheckpointId,
    },
    RootHasParent {
        root_id: CheckpointId,
        parent_id: CheckpointId,
    },
    RootNotBaseline {
        root_id: CheckpointId,
    },
    FrameIdKeyMismatch {
        map_key: CheckpointId,
        frame_id: CheckpointId,
    },
    MissingParent {
        id: CheckpointId,
        parent_id: CheckpointId,
    },
    UnexpectedRootFrame {
        id: CheckpointId,
        expected_root_id: CheckpointId,
    },
    CycleDetected {
        id: CheckpointId,
    },
    NonMonotonicTick {
        id: CheckpointId,
        tick: u64,
        parent_id: CheckpointId,
        parent_tick: u64,
    },
    InvalidFramePayload {
        id: CheckpointId,
        reason: String,
    },
    ContentHashMismatch {
        id: CheckpointId,
        expected: String,
        actual: String,
    },
    ChainHashMismatch {
        id: CheckpointId,
        expected: String,
        actual: String,
    },
    DanglingHead {
        head_id: CheckpointId,
    },
    DanglingBookmark {
        name: String,
        target_id: CheckpointId,
    },
}

impl fmt::Display for ChainVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => write!(f, "checkpoint chain contains no frames"),
            Self::MissingRootBaseline { root_id } => {
                write!(f, "missing root baseline frame {root_id}")
            }
            Self::RootHasParent { root_id, parent_id } => {
                write!(
                    f,
                    "root baseline frame {root_id} must not have parent {parent_id}"
                )
            }
            Self::RootNotBaseline { root_id } => {
                write!(f, "root frame {root_id} must have Baseline kind")
            }
            Self::FrameIdKeyMismatch { map_key, frame_id } => {
                write!(
                    f,
                    "frame map key {map_key} does not match embedded frame id {frame_id}"
                )
            }
            Self::MissingParent { id, parent_id } => {
                write!(f, "frame {id} references missing parent {parent_id}")
            }
            Self::UnexpectedRootFrame {
                id,
                expected_root_id,
            } => {
                write!(
                    f,
                    "frame {id} has no parent but chain root is {expected_root_id}"
                )
            }
            Self::CycleDetected { id } => {
                write!(f, "cycle detected while traversing parent chain of {id}")
            }
            Self::NonMonotonicTick {
                id,
                tick,
                parent_id,
                parent_tick,
            } => {
                write!(
                    f,
                    "frame {id} tick {tick} regresses below parent {parent_id} tick {parent_tick}"
                )
            }
            Self::InvalidFramePayload { id, reason } => {
                write!(f, "frame {id} has invalid payload: {reason}")
            }
            Self::ContentHashMismatch {
                id,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "frame {id} content hash mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::ChainHashMismatch {
                id,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "frame {id} chain hash mismatch: expected {expected}, actual {actual}"
                )
            }
            Self::DanglingHead { head_id } => {
                write!(f, "head pointer references missing frame {head_id}")
            }
            Self::DanglingBookmark { name, target_id } => {
                write!(f, "bookmark '{name}' references missing frame {target_id}")
            }
        }
    }
}

impl std::error::Error for ChainVerificationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaveDeltaCheckpointError {
    Verification(ChainVerificationError),
    CheckpointNotFound(CheckpointId),
    TickNotFound { tick: u64 },
    BookmarkNotFound(String),
    InvalidBookmarkName(String),
    InvalidTickOrder { tick: u64, parent_tick: u64 },
    IncompatibleSchemaVersion { expected: u32, actual: u32 },
    Serialization(String),
    Deserialization(String),
    CompactionInvalid(String),
}

impl fmt::Display for SaveDeltaCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verification(err) => write!(f, "chain verification failed: {err}"),
            Self::CheckpointNotFound(id) => write!(f, "checkpoint {id} not found"),
            Self::TickNotFound { tick } => {
                write!(f, "no checkpoint found at or before tick {tick}")
            }
            Self::BookmarkNotFound(name) => write!(f, "bookmark '{name}' not found"),
            Self::InvalidBookmarkName(name) => write!(f, "invalid bookmark name '{name}'"),
            Self::InvalidTickOrder { tick, parent_tick } => {
                write!(
                    f,
                    "delta tick {tick} must be greater than or equal to parent tick {parent_tick}"
                )
            }
            Self::IncompatibleSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "incompatible save delta checkpoint schema version: expected {expected}, got {actual}"
                )
            }
            Self::Serialization(msg) => write!(f, "canonical serialization failed: {msg}"),
            Self::Deserialization(msg) => write!(f, "canonical deserialization failed: {msg}"),
            Self::CompactionInvalid(msg) => write!(f, "invalid compaction request: {msg}"),
        }
    }
}

impl std::error::Error for SaveDeltaCheckpointError {}

impl From<ChainVerificationError> for SaveDeltaCheckpointError {
    fn from(value: ChainVerificationError) -> Self {
        Self::Verification(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub verified_frames: usize,
    pub head_id: CheckpointId,
    pub head_chain_hash: String,
    pub bookmark_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackAuditSummary {
    pub from_id: CheckpointId,
    pub from_tick: u64,
    pub to_id: CheckpointId,
    pub to_tick: u64,
    pub rolled_back_frames: usize,
    pub restored_keys: usize,
    pub removed_keys: usize,
    pub unchanged_keys: usize,
    pub target_chain_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionPolicy {
    pub keep_recent: usize,
    pub preserve_bookmarked: bool,
    pub prune_unreferenced_branches: bool,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            keep_recent: 4,
            preserve_bookmarked: true,
            prune_unreferenced_branches: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionReport {
    pub old_baseline_id: CheckpointId,
    pub new_baseline_id: CheckpointId,
    pub folded_frames: usize,
    pub pruned_branch_frames: usize,
    pub remaining_frames: usize,
    pub retained_bookmarks: usize,
    pub state_digest_before: String,
    pub state_digest_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainDiagnostics {
    pub schema_version: u32,
    pub total_frames: usize,
    pub active_lineage_length: usize,
    pub branch_count: usize,
    pub bookmark_count: usize,
    pub baseline_key_count: usize,
    pub current_key_count: usize,
    pub total_delta_ops: usize,
    pub estimated_full_snapshot_entries: usize,
    pub estimated_stored_entries: usize,
    pub compression_ratio_permille: u32,
    pub head_id: CheckpointId,
    pub head_tick: u64,
    pub head_chain_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaveDeltaCheckpointChain {
    schema_version: u32,
    next_id: u64,
    root_id: CheckpointId,
    head_id: CheckpointId,
    frames: BTreeMap<CheckpointId, CheckpointFrame>,
    bookmarks: BTreeMap<String, CheckpointId>,
}

impl SaveDeltaCheckpointChain {
    #[must_use]
    pub fn new(initial_tick: u64, baseline: SaveStateMap) -> Self {
        Self::new_with_note(initial_tick, baseline, None)
    }

    #[must_use]
    pub fn new_with_note(initial_tick: u64, baseline: SaveStateMap, note: Option<String>) -> Self {
        let root_id = CheckpointId::new(0);
        let content_hash = compute_baseline_content_hash(&baseline);
        let chain_hash = compute_frame_chain_hash(
            SAVE_DELTA_CHECKPOINT_GENESIS_PARENT_HASH,
            root_id,
            initial_tick,
            CheckpointKind::Baseline,
            &content_hash,
            &baseline,
            &[],
        );
        let frame = CheckpointFrame {
            id: root_id,
            parent_id: None,
            tick: initial_tick,
            kind: CheckpointKind::Baseline,
            baseline_state: baseline,
            ops: Vec::new(),
            content_hash,
            chain_hash,
            note,
        };
        let mut frames = BTreeMap::new();
        frames.insert(root_id, frame);
        Self {
            schema_version: SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION,
            next_id: 1,
            root_id,
            head_id: root_id,
            frames,
            bookmarks: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub const fn root_id(&self) -> CheckpointId {
        self.root_id
    }

    #[must_use]
    pub const fn head_id(&self) -> CheckpointId {
        self.head_id
    }

    #[must_use]
    pub fn frame(&self, id: CheckpointId) -> Option<&CheckpointFrame> {
        self.frames.get(&id)
    }

    #[must_use]
    pub fn head_frame(&self) -> Option<&CheckpointFrame> {
        self.frames.get(&self.head_id)
    }

    #[must_use]
    pub const fn frames(&self) -> &BTreeMap<CheckpointId, CheckpointFrame> {
        &self.frames
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.frames.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    #[must_use]
    pub const fn bookmarks(&self) -> &BTreeMap<String, CheckpointId> {
        &self.bookmarks
    }

    #[must_use]
    pub fn bookmark(&self, name: &str) -> Option<CheckpointId> {
        self.bookmarks.get(name).copied()
    }

    pub fn append_delta(
        &mut self,
        tick: u64,
        ops: Vec<DeltaOp>,
    ) -> Result<CheckpointId, SaveDeltaCheckpointError> {
        self.append_delta_from(self.head_id, tick, ops, None)
    }

    pub fn append_delta_with_note(
        &mut self,
        tick: u64,
        ops: Vec<DeltaOp>,
        note: Option<String>,
    ) -> Result<CheckpointId, SaveDeltaCheckpointError> {
        self.append_delta_from(self.head_id, tick, ops, note)
    }

    pub fn append_delta_from(
        &mut self,
        parent_id: CheckpointId,
        tick: u64,
        ops: Vec<DeltaOp>,
        note: Option<String>,
    ) -> Result<CheckpointId, SaveDeltaCheckpointError> {
        let parent = self
            .frames
            .get(&parent_id)
            .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(parent_id))?;
        if tick < parent.tick {
            return Err(SaveDeltaCheckpointError::InvalidTickOrder {
                tick,
                parent_tick: parent.tick,
            });
        }
        let parent_chain_hash = parent.chain_hash.clone();
        let canonical_ops = canonicalize_delta_ops(ops);
        let id = CheckpointId::new(self.next_id);
        let content_hash = compute_delta_content_hash(&canonical_ops);
        let chain_hash = compute_frame_chain_hash(
            &parent_chain_hash,
            id,
            tick,
            CheckpointKind::Delta,
            &content_hash,
            &BTreeMap::new(),
            &canonical_ops,
        );
        let frame = CheckpointFrame {
            id,
            parent_id: Some(parent_id),
            tick,
            kind: CheckpointKind::Delta,
            baseline_state: BTreeMap::new(),
            ops: canonical_ops,
            content_hash,
            chain_hash,
            note,
        };
        self.next_id = self.next_id.saturating_add(1);
        self.frames.insert(id, frame);
        self.head_id = id;
        Ok(id)
    }

    pub fn append_state_diff(
        &mut self,
        tick: u64,
        target_state: &SaveStateMap,
        note: Option<String>,
    ) -> Result<CheckpointId, SaveDeltaCheckpointError> {
        let current = self.materialize_head()?;
        let ops = diff_save_states(&current, target_state);
        self.append_delta_with_note(tick, ops, note)
    }

    pub fn set_bookmark(
        &mut self,
        name: impl Into<String>,
        target_id: CheckpointId,
    ) -> Result<(), SaveDeltaCheckpointError> {
        let name = name.into();
        if !is_valid_bookmark_name(&name) {
            return Err(SaveDeltaCheckpointError::InvalidBookmarkName(name));
        }
        if !self.frames.contains_key(&target_id) {
            return Err(SaveDeltaCheckpointError::CheckpointNotFound(target_id));
        }
        self.bookmarks.insert(name, target_id);
        Ok(())
    }

    pub fn remove_bookmark(
        &mut self,
        name: &str,
    ) -> Result<CheckpointId, SaveDeltaCheckpointError> {
        self.bookmarks
            .remove(name)
            .ok_or_else(|| SaveDeltaCheckpointError::BookmarkNotFound(name.to_owned()))
    }

    pub fn lineage_ids(
        &self,
        target_id: CheckpointId,
    ) -> Result<Vec<CheckpointId>, SaveDeltaCheckpointError> {
        if !self.frames.contains_key(&target_id) {
            return Err(SaveDeltaCheckpointError::CheckpointNotFound(target_id));
        }
        let lineage = self.verify_lineage(target_id)?;
        Ok(lineage)
    }

    #[must_use]
    pub fn find_id_at_or_before_tick(&self, tick: u64) -> Option<CheckpointId> {
        let lineage = self.collect_lineage_unchecked(self.head_id).ok()?;
        let mut best: Option<CheckpointId> = None;
        for id in lineage {
            if let Some(frame) = self.frames.get(&id)
                && frame.tick <= tick
            {
                best = Some(id);
            }
        }
        best
    }

    #[must_use]
    pub fn find_id_by_exact_tick(&self, tick: u64) -> Option<CheckpointId> {
        let lineage = self.collect_lineage_unchecked(self.head_id).ok()?;
        let mut matched: Option<CheckpointId> = None;
        for id in lineage {
            if let Some(frame) = self.frames.get(&id)
                && frame.tick == tick
            {
                matched = Some(id);
            }
        }
        matched
    }

    pub fn verify_chain(&self) -> Result<ChainVerificationReport, ChainVerificationError> {
        if self.frames.is_empty() {
            return Err(ChainVerificationError::EmptyChain);
        }

        let root_frame =
            self.frames
                .get(&self.root_id)
                .ok_or(ChainVerificationError::MissingRootBaseline {
                    root_id: self.root_id,
                })?;
        if let Some(parent_id) = root_frame.parent_id {
            return Err(ChainVerificationError::RootHasParent {
                root_id: self.root_id,
                parent_id,
            });
        }
        if root_frame.kind != CheckpointKind::Baseline {
            return Err(ChainVerificationError::RootNotBaseline {
                root_id: self.root_id,
            });
        }

        for (&map_key, frame) in &self.frames {
            if map_key != frame.id {
                return Err(ChainVerificationError::FrameIdKeyMismatch {
                    map_key,
                    frame_id: frame.id,
                });
            }
        }

        let mut verified = BTreeSet::new();
        for &id in self.frames.keys() {
            self.verify_lineage_with_cache(id, &mut verified)?;
        }

        let head_frame =
            self.frames
                .get(&self.head_id)
                .ok_or(ChainVerificationError::DanglingHead {
                    head_id: self.head_id,
                })?;

        for (name, &target_id) in &self.bookmarks {
            if !self.frames.contains_key(&target_id) {
                return Err(ChainVerificationError::DanglingBookmark {
                    name: name.clone(),
                    target_id,
                });
            }
        }

        Ok(ChainVerificationReport {
            verified_frames: verified.len(),
            head_id: self.head_id,
            head_chain_hash: head_frame.chain_hash.clone(),
            bookmark_count: self.bookmarks.len(),
        })
    }

    pub fn verify_lineage(
        &self,
        target_id: CheckpointId,
    ) -> Result<Vec<CheckpointId>, ChainVerificationError> {
        let mut verified = BTreeSet::new();
        self.verify_lineage_with_cache(target_id, &mut verified)
    }

    pub fn materialize_head(&self) -> Result<SaveStateMap, SaveDeltaCheckpointError> {
        self.materialize_at(self.head_id)
    }

    pub fn materialize_at(
        &self,
        target_id: CheckpointId,
    ) -> Result<SaveStateMap, SaveDeltaCheckpointError> {
        if !self.frames.contains_key(&target_id) {
            return Err(SaveDeltaCheckpointError::CheckpointNotFound(target_id));
        }
        let lineage = self.verify_lineage(target_id)?;
        let mut state = SaveStateMap::new();
        for id in lineage {
            let frame = self
                .frames
                .get(&id)
                .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(id))?;
            match frame.kind {
                CheckpointKind::Baseline => {
                    state = frame.baseline_state.clone();
                }
                CheckpointKind::Delta => {
                    apply_delta_ops(&mut state, &frame.ops);
                }
            }
        }
        Ok(state)
    }

    pub fn materialize_at_tick(&self, tick: u64) -> Result<SaveStateMap, SaveDeltaCheckpointError> {
        let target_id = self
            .find_id_at_or_before_tick(tick)
            .ok_or(SaveDeltaCheckpointError::TickNotFound { tick })?;
        self.materialize_at(target_id)
    }

    pub fn materialize_bookmark(
        &self,
        name: &str,
    ) -> Result<SaveStateMap, SaveDeltaCheckpointError> {
        let target_id = self
            .bookmark(name)
            .ok_or_else(|| SaveDeltaCheckpointError::BookmarkNotFound(name.to_owned()))?;
        self.materialize_at(target_id)
    }

    pub fn rollback_to(
        &mut self,
        target_id: CheckpointId,
    ) -> Result<RollbackAuditSummary, SaveDeltaCheckpointError> {
        self.rollback_internal(target_id, false)
    }

    pub fn rollback_to_pruning_future(
        &mut self,
        target_id: CheckpointId,
    ) -> Result<RollbackAuditSummary, SaveDeltaCheckpointError> {
        self.rollback_internal(target_id, true)
    }

    pub fn rollback_to_tick(
        &mut self,
        tick: u64,
    ) -> Result<RollbackAuditSummary, SaveDeltaCheckpointError> {
        let target_id = self
            .find_id_at_or_before_tick(tick)
            .ok_or(SaveDeltaCheckpointError::TickNotFound { tick })?;
        self.rollback_to(target_id)
    }

    pub fn rollback_to_bookmark(
        &mut self,
        name: &str,
    ) -> Result<RollbackAuditSummary, SaveDeltaCheckpointError> {
        let target_id = self
            .bookmark(name)
            .ok_or_else(|| SaveDeltaCheckpointError::BookmarkNotFound(name.to_owned()))?;
        self.rollback_to(target_id)
    }

    pub fn compact(
        &mut self,
        policy: &CompactionPolicy,
    ) -> Result<CompactionReport, SaveDeltaCheckpointError> {
        if policy.keep_recent == 0 {
            return Err(SaveDeltaCheckpointError::CompactionInvalid(
                "keep_recent must be at least 1".to_owned(),
            ));
        }

        self.verify_chain()?;
        let state_before = self.materialize_head()?;
        let state_digest_before = compute_state_digest_hex(&state_before);

        let active_lineage = self.verify_lineage(self.head_id)?;
        let default_baseline_idx = active_lineage.len().saturating_sub(policy.keep_recent);

        let new_baseline_idx = if policy.preserve_bookmarked {
            let active_set: BTreeMap<CheckpointId, usize> = active_lineage
                .iter()
                .enumerate()
                .map(|(idx, &id)| (id, idx))
                .collect();
            let earliest_bookmarked_idx = self
                .bookmarks
                .values()
                .filter_map(|target_id| {
                    if let Some(&idx) = active_set.get(target_id) {
                        Some(idx)
                    } else {
                        self.find_common_ancestor_idx_on_active(*target_id, &active_set)
                    }
                })
                .min();
            match earliest_bookmarked_idx {
                Some(idx) => default_baseline_idx.min(idx),
                None => default_baseline_idx,
            }
        } else {
            default_baseline_idx
        };

        let old_baseline_id = self.root_id;
        let new_baseline_id = active_lineage[new_baseline_idx];
        let folded_frames = new_baseline_idx;

        let new_baseline_state = self.materialize_at(new_baseline_id)?;
        let new_baseline_orig = self.frames.get(&new_baseline_id).ok_or(
            SaveDeltaCheckpointError::CheckpointNotFound(new_baseline_id),
        )?;

        let mut retained_ids = BTreeSet::new();
        for &id in &active_lineage[new_baseline_idx..] {
            retained_ids.insert(id);
        }

        if !policy.prune_unreferenced_branches {
            for &id in self.frames.keys() {
                if self.is_descendant_of(id, new_baseline_id) {
                    retained_ids.insert(id);
                }
            }
        } else if policy.preserve_bookmarked {
            for &bm_id in self.bookmarks.values() {
                if let Ok(bm_lineage) = self.collect_lineage_unchecked(bm_id)
                    && let Some(pos) = bm_lineage.iter().position(|&id| id == new_baseline_id)
                {
                    for &id in &bm_lineage[pos..] {
                        retained_ids.insert(id);
                    }
                }
            }
        }

        let mut new_frames: BTreeMap<CheckpointId, CheckpointFrame> = BTreeMap::new();
        let baseline_content_hash = compute_baseline_content_hash(&new_baseline_state);
        let baseline_chain_hash = compute_frame_chain_hash(
            SAVE_DELTA_CHECKPOINT_GENESIS_PARENT_HASH,
            new_baseline_id,
            new_baseline_orig.tick,
            CheckpointKind::Baseline,
            &baseline_content_hash,
            &new_baseline_state,
            &[],
        );
        new_frames.insert(
            new_baseline_id,
            CheckpointFrame {
                id: new_baseline_id,
                parent_id: None,
                tick: new_baseline_orig.tick,
                kind: CheckpointKind::Baseline,
                baseline_state: new_baseline_state,
                ops: Vec::new(),
                content_hash: baseline_content_hash,
                chain_hash: baseline_chain_hash,
                note: new_baseline_orig.note.clone(),
            },
        );

        let mut pending: Vec<CheckpointId> = retained_ids
            .iter()
            .copied()
            .filter(|&id| id != new_baseline_id)
            .collect();
        pending.sort_unstable();

        while !pending.is_empty() {
            let mut next_pending = Vec::new();
            let mut progressed = false;
            for id in pending {
                let orig = self
                    .frames
                    .get(&id)
                    .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(id))?;
                let Some(parent_id) = orig.parent_id else {
                    return Err(SaveDeltaCheckpointError::CompactionInvalid(format!(
                        "retained non-root frame {id} has no parent"
                    )));
                };
                if let Some(rebuilt_parent) = new_frames.get(&parent_id) {
                    let parent_chain_hash = rebuilt_parent.chain_hash.clone();
                    let content_hash = compute_delta_content_hash(&orig.ops);
                    let chain_hash = compute_frame_chain_hash(
                        &parent_chain_hash,
                        orig.id,
                        orig.tick,
                        CheckpointKind::Delta,
                        &content_hash,
                        &BTreeMap::new(),
                        &orig.ops,
                    );
                    new_frames.insert(
                        id,
                        CheckpointFrame {
                            id: orig.id,
                            parent_id: Some(parent_id),
                            tick: orig.tick,
                            kind: CheckpointKind::Delta,
                            baseline_state: BTreeMap::new(),
                            ops: orig.ops.clone(),
                            content_hash,
                            chain_hash,
                            note: orig.note.clone(),
                        },
                    );
                    progressed = true;
                } else {
                    next_pending.push(id);
                }
            }
            if !progressed {
                return Err(SaveDeltaCheckpointError::CompactionInvalid(
                    "unable to topologically rebuild retained frames".to_owned(),
                ));
            }
            pending = next_pending;
        }

        let new_bookmarks: BTreeMap<String, CheckpointId> = self
            .bookmarks
            .iter()
            .filter(|(_, target_id)| new_frames.contains_key(target_id))
            .map(|(k, &v)| (k.clone(), v))
            .collect();

        let total_removed = self.frames.len().saturating_sub(new_frames.len());
        let pruned_branch_frames = total_removed.saturating_sub(folded_frames);

        let compacted = Self {
            schema_version: self.schema_version,
            next_id: self.next_id,
            root_id: new_baseline_id,
            head_id: self.head_id,
            frames: new_frames,
            bookmarks: new_bookmarks,
        };

        compacted.verify_chain()?;
        let state_after = compacted.materialize_head()?;
        let state_digest_after = compute_state_digest_hex(&state_after);
        if state_digest_before != state_digest_after {
            return Err(SaveDeltaCheckpointError::CompactionInvalid(format!(
                "compaction state mismatch: before {state_digest_before}, after {state_digest_after}"
            )));
        }

        let report = CompactionReport {
            old_baseline_id,
            new_baseline_id,
            folded_frames,
            pruned_branch_frames,
            remaining_frames: compacted.frames.len(),
            retained_bookmarks: compacted.bookmarks.len(),
            state_digest_before,
            state_digest_after,
        };
        *self = compacted;
        Ok(report)
    }

    pub fn diagnostics(&self) -> Result<ChainDiagnostics, SaveDeltaCheckpointError> {
        self.verify_chain()?;
        let active_lineage = self.verify_lineage(self.head_id)?;
        let current_state = self.materialize_head()?;
        let root_frame = self
            .frames
            .get(&self.root_id)
            .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(self.root_id))?;
        let head_frame = self
            .frames
            .get(&self.head_id)
            .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(self.head_id))?;

        let mut parents = BTreeSet::new();
        let mut total_delta_ops: usize = 0;
        for frame in self.frames.values() {
            if let Some(pid) = frame.parent_id {
                parents.insert(pid);
            }
            if frame.kind == CheckpointKind::Delta {
                total_delta_ops = total_delta_ops.saturating_add(frame.ops.len());
            }
        }
        let branch_count = self
            .frames
            .keys()
            .filter(|id| !parents.contains(id))
            .count()
            .max(1);

        let baseline_key_count = root_frame.baseline_state.len();
        let current_key_count = current_state.len();
        let estimated_stored_entries = baseline_key_count.saturating_add(total_delta_ops);
        let avg_snapshot_entries = baseline_key_count.max(current_key_count);
        let estimated_full_snapshot_entries =
            avg_snapshot_entries.saturating_mul(self.frames.len());
        let compression_ratio_permille = if estimated_full_snapshot_entries == 0 {
            1000
        } else {
            let scaled = (estimated_stored_entries as u128).saturating_mul(1000)
                / (estimated_full_snapshot_entries as u128);
            u32::try_from(scaled).unwrap_or(u32::MAX)
        };

        Ok(ChainDiagnostics {
            schema_version: self.schema_version,
            total_frames: self.frames.len(),
            active_lineage_length: active_lineage.len(),
            branch_count,
            bookmark_count: self.bookmarks.len(),
            baseline_key_count,
            current_key_count,
            total_delta_ops,
            estimated_full_snapshot_entries,
            estimated_stored_entries,
            compression_ratio_permille,
            head_id: self.head_id,
            head_tick: head_frame.tick,
            head_chain_hash: head_frame.chain_hash.clone(),
        })
    }

    pub fn to_canonical_ron_string(&self) -> Result<String, SaveDeltaCheckpointError> {
        to_canonical_ron_string(self)
            .map_err(|err| SaveDeltaCheckpointError::Serialization(err.to_string()))
    }

    pub fn from_canonical_ron_str(input: &str) -> Result<Self, SaveDeltaCheckpointError> {
        let parsed = Self::parse_canonical_ron_unverified(input)?;
        parsed.verify_chain()?;
        Ok(parsed)
    }

    pub fn from_canonical_ron_bytes(bytes: &[u8]) -> Result<Self, SaveDeltaCheckpointError> {
        let parsed: Self = parse_ron_strict_bytes(bytes, "save delta checkpoint chain")
            .map_err(|err| SaveDeltaCheckpointError::Deserialization(err.to_string()))?;
        if parsed.schema_version != SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION {
            return Err(SaveDeltaCheckpointError::IncompatibleSchemaVersion {
                expected: SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION,
                actual: parsed.schema_version,
            });
        }
        parsed.verify_chain()?;
        Ok(parsed)
    }

    pub fn parse_canonical_ron_unverified(input: &str) -> Result<Self, SaveDeltaCheckpointError> {
        let parsed: Self = parse_ron_strict_with_depth(
            input,
            "save delta checkpoint chain",
            DEFAULT_MAX_NESTING_DEPTH,
        )
        .map_err(|err| SaveDeltaCheckpointError::Deserialization(err.to_string()))?;
        if parsed.schema_version != SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION {
            return Err(SaveDeltaCheckpointError::IncompatibleSchemaVersion {
                expected: SAVE_DELTA_CHECKPOINT_SCHEMA_VERSION,
                actual: parsed.schema_version,
            });
        }
        Ok(parsed)
    }

    fn rollback_internal(
        &mut self,
        target_id: CheckpointId,
        prune_future: bool,
    ) -> Result<RollbackAuditSummary, SaveDeltaCheckpointError> {
        if !self.frames.contains_key(&target_id) {
            return Err(SaveDeltaCheckpointError::CheckpointNotFound(target_id));
        }

        // Phase 1: Fully verify and materialize the target lineage BEFORE mutating anything.
        let target_lineage = self.verify_lineage(target_id)?;
        let target_state = self.materialize_at(target_id)?;
        let target_frame = self
            .frames
            .get(&target_id)
            .ok_or(SaveDeltaCheckpointError::CheckpointNotFound(target_id))?;
        let target_tick = target_frame.tick;
        let target_chain_hash = target_frame.chain_hash.clone();

        let from_id = self.head_id;
        let from_tick = self.frames.get(&from_id).map_or(0, |frame| frame.tick);

        // Compute diff stats against previous head state if previous head is valid;
        // if previous head was corrupted, still allow atomic recovery to the verified target.
        let (rolled_back_frames, restored_keys, removed_keys, unchanged_keys) =
            if let Ok(from_lineage) = self.verify_lineage(from_id)
                && let Ok(from_state) = self.materialize_at(from_id)
            {
                let common_prefix = from_lineage
                    .iter()
                    .zip(target_lineage.iter())
                    .take_while(|(a, b)| a == b)
                    .count();
                let frames_rolled_back = from_lineage.len().saturating_sub(common_prefix);
                let (restored, removed, unchanged) =
                    count_state_transition(&from_state, &target_state);
                (frames_rolled_back, restored, removed, unchanged)
            } else {
                let fallback_frames =
                    self.collect_lineage_unchecked(from_id)
                        .map_or(0, |from_lin| {
                            let common = from_lin
                                .iter()
                                .zip(target_lineage.iter())
                                .take_while(|(a, b)| a == b)
                                .count();
                            from_lin.len().saturating_sub(common)
                        });
                (fallback_frames, target_state.len(), 0, 0)
            };

        if prune_future {
            let mut next_frames = self.frames.clone();
            let descendants: Vec<CheckpointId> = self
                .frames
                .keys()
                .copied()
                .filter(|&id| id != target_id && self.is_descendant_of(id, target_id))
                .collect();
            for id in descendants {
                next_frames.remove(&id);
            }
            let next_bookmarks: BTreeMap<String, CheckpointId> = self
                .bookmarks
                .iter()
                .filter(|(_, bm_id)| next_frames.contains_key(bm_id))
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            self.frames = next_frames;
            self.bookmarks = next_bookmarks;
        }

        // Phase 2: Atomic commit of head pointer.
        self.head_id = target_id;

        Ok(RollbackAuditSummary {
            from_id,
            from_tick,
            to_id: target_id,
            to_tick: target_tick,
            rolled_back_frames,
            restored_keys,
            removed_keys,
            unchanged_keys,
            target_chain_hash,
        })
    }

    fn verify_lineage_with_cache(
        &self,
        target_id: CheckpointId,
        verified_cache: &mut BTreeSet<CheckpointId>,
    ) -> Result<Vec<CheckpointId>, ChainVerificationError> {
        let lineage = self.collect_lineage_unchecked(target_id)?;

        let mut expected_parent_hash = SAVE_DELTA_CHECKPOINT_GENESIS_PARENT_HASH.to_owned();
        let mut prev_tick: Option<(CheckpointId, u64)> = None;

        for &id in &lineage {
            let frame = self
                .frames
                .get(&id)
                .ok_or(ChainVerificationError::MissingRootBaseline { root_id: id })?;

            if !verified_cache.contains(&id) {
                if let Some((parent_id, parent_tick)) = prev_tick {
                    if frame.tick < parent_tick {
                        return Err(ChainVerificationError::NonMonotonicTick {
                            id,
                            tick: frame.tick,
                            parent_id,
                            parent_tick,
                        });
                    }
                    if frame.kind != CheckpointKind::Delta {
                        return Err(ChainVerificationError::InvalidFramePayload {
                            id,
                            reason: "non-root frame must have Delta kind".to_owned(),
                        });
                    }
                    if !frame.baseline_state.is_empty() {
                        return Err(ChainVerificationError::InvalidFramePayload {
                            id,
                            reason: "delta frame must not carry baseline_state".to_owned(),
                        });
                    }
                    if !is_canonical_delta_ops(&frame.ops) {
                        return Err(ChainVerificationError::InvalidFramePayload {
                            id,
                            reason: "delta ops must be strictly sorted with unique keys".to_owned(),
                        });
                    }
                    let expected_content = compute_delta_content_hash(&frame.ops);
                    if frame.content_hash != expected_content {
                        return Err(ChainVerificationError::ContentHashMismatch {
                            id,
                            expected: expected_content,
                            actual: frame.content_hash.clone(),
                        });
                    }
                    let expected_chain = compute_frame_chain_hash(
                        &expected_parent_hash,
                        frame.id,
                        frame.tick,
                        frame.kind,
                        &frame.content_hash,
                        &frame.baseline_state,
                        &frame.ops,
                    );
                    if frame.chain_hash != expected_chain {
                        return Err(ChainVerificationError::ChainHashMismatch {
                            id,
                            expected: expected_chain,
                            actual: frame.chain_hash.clone(),
                        });
                    }
                } else {
                    if id != self.root_id {
                        return Err(ChainVerificationError::UnexpectedRootFrame {
                            id,
                            expected_root_id: self.root_id,
                        });
                    }
                    if frame.kind != CheckpointKind::Baseline {
                        return Err(ChainVerificationError::RootNotBaseline { root_id: id });
                    }
                    if !frame.ops.is_empty() {
                        return Err(ChainVerificationError::InvalidFramePayload {
                            id,
                            reason: "baseline frame must not carry delta ops".to_owned(),
                        });
                    }
                    let expected_content = compute_baseline_content_hash(&frame.baseline_state);
                    if frame.content_hash != expected_content {
                        return Err(ChainVerificationError::ContentHashMismatch {
                            id,
                            expected: expected_content,
                            actual: frame.content_hash.clone(),
                        });
                    }
                    let expected_chain = compute_frame_chain_hash(
                        SAVE_DELTA_CHECKPOINT_GENESIS_PARENT_HASH,
                        frame.id,
                        frame.tick,
                        frame.kind,
                        &frame.content_hash,
                        &frame.baseline_state,
                        &frame.ops,
                    );
                    if frame.chain_hash != expected_chain {
                        return Err(ChainVerificationError::ChainHashMismatch {
                            id,
                            expected: expected_chain,
                            actual: frame.chain_hash.clone(),
                        });
                    }
                }
                verified_cache.insert(id);
            }

            expected_parent_hash.clone_from(&frame.chain_hash);
            prev_tick = Some((id, frame.tick));
        }

        Ok(lineage)
    }

    fn collect_lineage_unchecked(
        &self,
        target_id: CheckpointId,
    ) -> Result<Vec<CheckpointId>, ChainVerificationError> {
        let mut reverse_lineage = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cursor = Some(target_id);

        while let Some(id) = cursor {
            if !visited.insert(id) {
                return Err(ChainVerificationError::CycleDetected { id });
            }
            let frame = self.frames.get(&id).ok_or_else(|| {
                if let Some(&child_id) = reverse_lineage.last() {
                    ChainVerificationError::MissingParent {
                        id: child_id,
                        parent_id: id,
                    }
                } else {
                    ChainVerificationError::MissingRootBaseline { root_id: id }
                }
            })?;
            reverse_lineage.push(id);
            cursor = frame.parent_id;
        }

        reverse_lineage.reverse();
        Ok(reverse_lineage)
    }

    fn is_descendant_of(&self, candidate: CheckpointId, ancestor: CheckpointId) -> bool {
        let mut visited = BTreeSet::new();
        let mut cursor = Some(candidate);
        while let Some(id) = cursor {
            if id == ancestor {
                return true;
            }
            if !visited.insert(id) {
                return false;
            }
            cursor = self.frames.get(&id).and_then(|frame| frame.parent_id);
        }
        false
    }

    fn find_common_ancestor_idx_on_active(
        &self,
        target_id: CheckpointId,
        active_set: &BTreeMap<CheckpointId, usize>,
    ) -> Option<usize> {
        let mut visited = BTreeSet::new();
        let mut cursor = Some(target_id);
        while let Some(id) = cursor {
            if let Some(&idx) = active_set.get(&id) {
                return Some(idx);
            }
            if !visited.insert(id) {
                return None;
            }
            cursor = self.frames.get(&id).and_then(|frame| frame.parent_id);
        }
        None
    }
}

#[must_use]
pub fn diff_save_states(before: &SaveStateMap, after: &SaveStateMap) -> Vec<DeltaOp> {
    let mut ops = Vec::new();
    for key in before.keys() {
        if !after.contains_key(key) {
            ops.push(DeltaOp::Remove { key: key.clone() });
        }
    }
    for (key, after_val) in after {
        match before.get(key) {
            Some(before_val) if before_val == after_val => {}
            _ => ops.push(DeltaOp::Upsert {
                key: key.clone(),
                value: after_val.clone(),
            }),
        }
    }
    canonicalize_delta_ops(ops)
}

#[must_use]
pub fn compute_state_digest_hex(state: &SaveStateMap) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_len_prefixed_str(&mut hasher, SAVE_DELTA_CHECKPOINT_STATE_DOMAIN);
    hasher.update(&(state.len() as u64).to_le_bytes());
    for (key, value) in state {
        hash_len_prefixed_str(&mut hasher, key);
        hash_len_prefixed_str(&mut hasher, value);
    }
    encode_hex(hasher.finalize().as_bytes())
}

fn canonicalize_delta_ops(ops: Vec<DeltaOp>) -> Vec<DeltaOp> {
    let mut by_key: BTreeMap<String, Option<String>> = BTreeMap::new();
    for op in ops {
        match op {
            DeltaOp::Upsert { key, value } => {
                by_key.insert(key, Some(value));
            }
            DeltaOp::Remove { key } => {
                by_key.insert(key, None);
            }
        }
    }
    by_key
        .into_iter()
        .map(|(key, value)| match value {
            Some(v) => DeltaOp::Upsert { key, value: v },
            None => DeltaOp::Remove { key },
        })
        .collect()
}

fn is_canonical_delta_ops(ops: &[DeltaOp]) -> bool {
    let mut prev_key: Option<&str> = None;
    for op in ops {
        let key = op.key();
        if let Some(prev) = prev_key
            && key <= prev
        {
            return false;
        }
        prev_key = Some(key);
    }
    true
}

fn apply_delta_ops(state: &mut SaveStateMap, ops: &[DeltaOp]) {
    for op in ops {
        match op {
            DeltaOp::Upsert { key, value } => {
                state.insert(key.clone(), value.clone());
            }
            DeltaOp::Remove { key } => {
                state.remove(key);
            }
        }
    }
}

fn count_state_transition(before: &SaveStateMap, after: &SaveStateMap) -> (usize, usize, usize) {
    let mut restored_keys = 0usize;
    let mut removed_keys = 0usize;
    let mut unchanged_keys = 0usize;

    for (key, before_val) in before {
        match after.get(key) {
            Some(after_val) if after_val == before_val => {
                unchanged_keys = unchanged_keys.saturating_add(1);
            }
            Some(_) => {
                restored_keys = restored_keys.saturating_add(1);
            }
            None => {
                removed_keys = removed_keys.saturating_add(1);
            }
        }
    }
    for key in after.keys() {
        if !before.contains_key(key) {
            restored_keys = restored_keys.saturating_add(1);
        }
    }
    (restored_keys, removed_keys, unchanged_keys)
}

fn is_valid_bookmark_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

fn hash_len_prefixed_str(hasher: &mut blake3::Hasher, text: &str) {
    hasher.update(&(text.len() as u64).to_le_bytes());
    hasher.update(text.as_bytes());
}

fn compute_baseline_content_hash(baseline: &SaveStateMap) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_len_prefixed_str(&mut hasher, SAVE_DELTA_CHECKPOINT_CONTENT_DOMAIN);
    hasher.update(&[0u8]);
    hasher.update(&(baseline.len() as u64).to_le_bytes());
    for (key, value) in baseline {
        hash_len_prefixed_str(&mut hasher, key);
        hash_len_prefixed_str(&mut hasher, value);
    }
    encode_hex(hasher.finalize().as_bytes())
}

fn compute_delta_content_hash(ops: &[DeltaOp]) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_len_prefixed_str(&mut hasher, SAVE_DELTA_CHECKPOINT_CONTENT_DOMAIN);
    hasher.update(&[1u8]);
    hasher.update(&(ops.len() as u64).to_le_bytes());
    for op in ops {
        match op {
            DeltaOp::Upsert { key, value } => {
                hasher.update(&[1u8]);
                hash_len_prefixed_str(&mut hasher, key);
                hash_len_prefixed_str(&mut hasher, value);
            }
            DeltaOp::Remove { key } => {
                hasher.update(&[2u8]);
                hash_len_prefixed_str(&mut hasher, key);
            }
        }
    }
    encode_hex(hasher.finalize().as_bytes())
}

fn compute_frame_chain_hash(
    parent_chain_hash: &str,
    id: CheckpointId,
    tick: u64,
    kind: CheckpointKind,
    content_hash: &str,
    baseline: &SaveStateMap,
    ops: &[DeltaOp],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_len_prefixed_str(&mut hasher, SAVE_DELTA_CHECKPOINT_CHAIN_DOMAIN);
    hash_len_prefixed_str(&mut hasher, parent_chain_hash);
    hasher.update(&id.as_u64().to_le_bytes());
    hasher.update(&tick.to_le_bytes());
    let kind_tag = match kind {
        CheckpointKind::Baseline => 0u8,
        CheckpointKind::Delta => 1u8,
    };
    hasher.update(&[kind_tag]);
    hash_len_prefixed_str(&mut hasher, content_hash);
    match kind {
        CheckpointKind::Baseline => {
            hasher.update(&(baseline.len() as u64).to_le_bytes());
            for (key, value) in baseline {
                hash_len_prefixed_str(&mut hasher, key);
                hash_len_prefixed_str(&mut hasher, value);
            }
        }
        CheckpointKind::Delta => {
            hasher.update(&(ops.len() as u64).to_le_bytes());
            for op in ops {
                match op {
                    DeltaOp::Upsert { key, value } => {
                        hasher.update(&[1u8]);
                        hash_len_prefixed_str(&mut hasher, key);
                        hash_len_prefixed_str(&mut hasher, value);
                    }
                    DeltaOp::Remove { key } => {
                        hasher.update(&[2u8]);
                        hash_len_prefixed_str(&mut hasher, key);
                    }
                }
            }
        }
    }
    encode_hex(hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_baseline() -> SaveStateMap {
        let mut map = SaveStateMap::new();
        map.insert("player.hp".to_owned(), "100".to_owned());
        map.insert("player.zone".to_owned(), "town_square".to_owned());
        map.insert("quest.intro".to_owned(), "active".to_owned());
        map
    }

    #[test]
    fn baseline_and_multi_step_delta_materialization() {
        let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
        let cp1 = chain
            .append_delta(
                10,
                vec![
                    DeltaOp::upsert("player.hp", "85"),
                    DeltaOp::upsert("inventory.potion", "3"),
                ],
            )
            .expect("append cp1");
        let cp2 = chain
            .append_delta(
                25,
                vec![
                    DeltaOp::remove("quest.intro"),
                    DeltaOp::upsert("player.zone", "forest_edge"),
                    DeltaOp::upsert("player.hp", "90"),
                ],
            )
            .expect("append cp2");

        let report = chain.verify_chain().expect("chain valid");
        assert_eq!(report.verified_frames, 3);
        assert_eq!(report.head_id, cp2);

        let s0 = chain.materialize_at(chain.root_id()).expect("mat root");
        assert_eq!(s0.get("player.hp").map(String::as_str), Some("100"));
        assert_eq!(s0.get("quest.intro").map(String::as_str), Some("active"));

        let s1 = chain.materialize_at(cp1).expect("mat cp1");
        assert_eq!(s1.get("player.hp").map(String::as_str), Some("85"));
        assert_eq!(s1.get("inventory.potion").map(String::as_str), Some("3"));

        let s2 = chain.materialize_head().expect("mat head");
        assert_eq!(s2.get("player.hp").map(String::as_str), Some("90"));
        assert_eq!(
            s2.get("player.zone").map(String::as_str),
            Some("forest_edge")
        );
        assert!(!s2.contains_key("quest.intro"));

        let s_tick_15 = chain.materialize_at_tick(15).expect("mat tick 15");
        assert_eq!(s_tick_15, s1);
    }

    #[test]
    fn canonicalizes_unsorted_and_duplicate_delta_ops() {
        let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
        let cp1 = chain
            .append_delta(
                5,
                vec![
                    DeltaOp::upsert("z.key", "1"),
                    DeltaOp::upsert("a.key", "first"),
                    DeltaOp::upsert("a.key", "second"),
                    DeltaOp::remove("player.hp"),
                ],
            )
            .expect("append");

        let frame = chain.frame(cp1).expect("frame");
        assert_eq!(
            frame.ops,
            vec![
                DeltaOp::upsert("a.key", "second"),
                DeltaOp::remove("player.hp"),
                DeltaOp::upsert("z.key", "1"),
            ]
        );
        chain.verify_chain().expect("verified");
    }

    #[test]
    fn detects_content_and_chain_tampering_with_exact_frame_id() {
        let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
        let cp1 = chain
            .append_delta(10, vec![DeltaOp::upsert("player.hp", "70")])
            .expect("cp1");
        let cp2 = chain
            .append_delta(20, vec![DeltaOp::upsert("player.hp", "50")])
            .expect("cp2");

        let mut tampered_content = chain.clone();
        tampered_content
            .frames
            .get_mut(&cp1)
            .expect("cp1")
            .ops
            .push(DeltaOp::upsert("zzz", "cheat"));
        let err = tampered_content.verify_chain().expect_err("must fail");
        assert!(matches!(
            err,
            ChainVerificationError::ContentHashMismatch { id, .. } if id == cp1
        ));

        let mut tampered_chain = chain.clone();
        tampered_chain.frames.get_mut(&cp2).expect("cp2").chain_hash = "deadbeef".to_owned();
        let err = tampered_chain.verify_chain().expect_err("must fail");
        assert!(matches!(
            err,
            ChainVerificationError::ChainHashMismatch { id, .. } if id == cp2
        ));
    }

    #[test]
    fn atomic_rollback_is_zero_tear_on_corrupted_target() {
        let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
        let cp1 = chain
            .append_delta(10, vec![DeltaOp::upsert("player.hp", "60")])
            .expect("cp1");
        let cp2 = chain
            .append_delta(20, vec![DeltaOp::upsert("gold", "500")])
            .expect("cp2");

        // Corrupt cp1's content hash; rolling back to cp1 must fail and preserve head == cp2.
        let mut corrupted = chain.clone();
        corrupted.frames.get_mut(&cp1).expect("cp1").content_hash = "00".to_owned();
        let before_snapshot = corrupted.clone();
        let err = corrupted.rollback_to(cp1).expect_err("must reject");
        assert!(matches!(
            err,
            SaveDeltaCheckpointError::Verification(
                ChainVerificationError::ContentHashMismatch { id, .. }
            ) if id == cp1
        ));
        assert_eq!(corrupted, before_snapshot);
        assert_eq!(corrupted.head_id(), cp2);

        // Valid rollback on clean chain produces accurate audit summary.
        let audit = chain.rollback_to(cp1).expect("rollback ok");
        assert_eq!(audit.from_id, cp2);
        assert_eq!(audit.to_id, cp1);
        assert_eq!(audit.rolled_back_frames, 1);
        assert_eq!(audit.removed_keys, 1);
        assert_eq!(audit.restored_keys, 0);
        assert_eq!(chain.head_id(), cp1);
    }

    #[test]
    fn compaction_preserves_bookmarks_and_final_state_equivalence() {
        let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
        let cp1 = chain
            .append_delta(10, vec![DeltaOp::upsert("step", "1")])
            .expect("cp1");
        let cp2 = chain
            .append_delta(20, vec![DeltaOp::upsert("step", "2")])
            .expect("cp2");
        chain.set_bookmark("boss_entry", cp2).expect("bookmark");
        let _cp3 = chain
            .append_delta(30, vec![DeltaOp::upsert("step", "3")])
            .expect("cp3");
        let _cp4 = chain
            .append_delta(40, vec![DeltaOp::upsert("step", "4")])
            .expect("cp4");
        let cp5 = chain
            .append_delta(50, vec![DeltaOp::upsert("step", "5")])
            .expect("cp5");

        let state_before = chain.materialize_head().expect("before");
        let bm_state_before = chain.materialize_bookmark("boss_entry").expect("bm before");

        let report = chain
            .compact(&CompactionPolicy {
                keep_recent: 2,
                preserve_bookmarked: true,
                prune_unreferenced_branches: true,
            })
            .expect("compact");

        assert_eq!(report.new_baseline_id, cp2);
        assert_eq!(report.folded_frames, 2);
        assert_eq!(report.state_digest_before, report.state_digest_after);
        assert!(chain.frame(cp1).is_none());
        assert_eq!(chain.root_id(), cp2);
        assert_eq!(chain.head_id(), cp5);
        assert_eq!(chain.materialize_head().expect("after"), state_before);
        assert_eq!(
            chain.materialize_bookmark("boss_entry").expect("bm after"),
            bm_state_before
        );
    }

    #[test]
    fn canonical_ron_roundtrip_uses_lf_and_is_byte_deterministic() {
        let build = || {
            let mut chain = SaveDeltaCheckpointChain::new(0, sample_baseline());
            let cp1 = chain
                .append_delta_with_note(
                    10,
                    vec![DeltaOp::upsert("b", "2"), DeltaOp::upsert("a", "1")],
                    Some("autosave-1".to_owned()),
                )
                .expect("cp1");
            chain.set_bookmark("safe", cp1).expect("bm");
            chain
        };

        let c1 = build();
        let c2 = build();
        let ron1 = c1.to_canonical_ron_string().expect("ron1");
        let ron2 = c2.to_canonical_ron_string().expect("ron2");
        assert_eq!(ron1, ron2);
        assert!(!ron1.contains('\r'));

        let decoded = SaveDeltaCheckpointChain::from_canonical_ron_str(&ron1).expect("decode");
        assert_eq!(decoded, c1);

        let diag = decoded.diagnostics().expect("diag");
        assert_eq!(diag.total_frames, 2);
        assert_eq!(diag.baseline_key_count, 3);
        assert_eq!(diag.total_delta_ops, 2);
    }
}
