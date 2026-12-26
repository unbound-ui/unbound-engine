use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::cas::CookedPayloadHash;
use crate::dep_graph::AssetDependencyGraph;
use crate::dependency_closure::{
    HotReloadTransaction, HotReloadTxError, SafepointContext, StagedOutcome, VersionedAssetStore,
};
use crate::diagnostics::{AssetDiagnostic, DiagnosticCategory, DiagnosticSeverity};
use crate::error::AssetError;
use crate::reload::{
    AssetReloadFailed, AssetReloaded, DEFAULT_RELOAD_DEBOUNCE_MS, DEFAULT_RELOAD_RETRY_BACKOFF_MS,
    ReloadDebounceQueue, is_slang_shader_path,
};
use crate::uid::{AssetKind, AssetUid, normalize_asset_path, normalize_asset_path_cow};
use crate::virtual_mounts::VirtualMountStack;

pub const DIAG_CODE_HOT_RELOAD_SHADOWED: &str = "HotReloadShadowed";
pub const DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY: &str = "HotReloadDeferredDuringReplay";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountFileChange {
    pub path: String,
    pub source_mount_id: String,
}

impl MountFileChange {
    #[must_use]
    pub fn new(source_mount_id: impl Into<String>, path: impl Into<String>) -> Self {
        let raw = path.into();
        let normalized = normalize_asset_path(&raw).unwrap_or(raw);
        Self {
            path: normalized,
            source_mount_id: source_mount_id.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotReloadShadowed {
    pub path: String,
    pub source_mount_id: String,
    pub winning_mount_id: String,
    pub winning_priority: i32,
}

impl HotReloadShadowed {
    #[must_use]
    pub fn to_diagnostic(&self) -> AssetDiagnostic {
        AssetDiagnostic {
            code: String::from(DIAG_CODE_HOT_RELOAD_SHADOWED),
            severity: DiagnosticSeverity::Info,
            category: DiagnosticCategory::HotReload,
            asset_uid: None,
            asset_path: Some(self.path.clone()),
            field: Some(String::from("winning_mount_id")),
            message: format!(
                "skipped hot reload for `{}` from mount `{}` because higher-priority mount `{}` (priority {}) wins",
                self.path, self.source_mount_id, self.winning_mount_id, self.winning_priority
            ),
            hint: format!(
                "Edit `{}` in the active winning mount `{}` or unmount the overriding layer to observe changes.",
                self.path, self.winning_mount_id
            ),
            related_assets: vec![self.source_mount_id.clone(), self.winning_mount_id.clone()],
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Phase0FilterReport {
    pub accepted_paths: Vec<String>,
    pub slang_paths: Vec<PathBuf>,
    pub shadowed: Vec<HotReloadShadowed>,
    pub diagnostics: Vec<AssetDiagnostic>,
}

#[must_use]
pub fn filter_winning_layer_changes(
    mount_stack: &VirtualMountStack,
    changes: &[MountFileChange],
) -> Phase0FilterReport {
    let mut report = Phase0FilterReport::default();
    let mut accepted_set = BTreeSet::new();
    let mut slang_set = BTreeSet::new();

    for change in changes {
        let normalized =
            normalize_asset_path_cow(&change.path).unwrap_or(Cow::Borrowed(change.path.as_str()));
        if is_slang_shader_path(normalized.as_ref()) {
            slang_set.insert(PathBuf::from(normalized.into_owned()));
            continue;
        }

        if mount_stack.mount_count() > 0
            && let Ok(winning) = mount_stack.resolve_metadata(normalized.as_ref())
            && winning.mount_id != change.source_mount_id
        {
            let shadowed = HotReloadShadowed {
                path: normalized.into_owned(),
                source_mount_id: change.source_mount_id.clone(),
                winning_mount_id: winning.mount_id,
                winning_priority: winning.priority,
            };
            report.diagnostics.push(shadowed.to_diagnostic());
            report.shadowed.push(shadowed);
            continue;
        }

        accepted_set.insert(normalized.into_owned());
    }

    report.accepted_paths = accepted_set.into_iter().collect();
    report.slang_paths = slang_set.into_iter().collect();
    report
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotReloadStageFailure {
    pub error: AssetError,
    pub retryable: bool,
}

impl HotReloadStageFailure {
    #[must_use]
    pub const fn permanent(error: AssetError) -> Self {
        Self {
            error,
            retryable: false,
        }
    }

    #[must_use]
    pub const fn retryable(error: AssetError) -> Self {
        Self {
            error,
            retryable: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedReloadStatus {
    Updated {
        cooked_hash: CookedPayloadHash,
        payload_len: usize,
    },
    SkippedUnchanged {
        cooked_hash: CookedPayloadHash,
    },
    Failed {
        error: AssetError,
        retryable: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedReloadEntry {
    pub uid: AssetUid,
    pub path: String,
    pub kind: AssetKind,
    pub status: StagedReloadStatus,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HotReloadStagingTable {
    entries: BTreeMap<AssetUid, StagedReloadEntry>,
}

impl HotReloadStagingTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: StagedReloadEntry) {
        self.entries.insert(entry.uid, entry);
    }

    #[must_use]
    pub fn get(&self, uid: AssetUid) -> Option<&StagedReloadEntry> {
        self.entries.get(&uid)
    }

    #[must_use]
    pub fn entries(&self) -> &BTreeMap<AssetUid, StagedReloadEntry> {
        &self.entries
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
    pub fn first_failure(&self, ordered_uids: &[AssetUid]) -> Option<&StagedReloadEntry> {
        for &uid in ordered_uids {
            if let Some(entry) = self.entries.get(&uid)
                && matches!(entry.status, StagedReloadStatus::Failed { .. })
            {
                return Some(entry);
            }
        }
        None
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetReloadBatchCommitted {
    pub batch_id: u64,
    pub committed: Vec<AssetReloaded>,
    pub skipped_unchanged: Vec<AssetUid>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadBatchOutcome {
    Idle,
    ShadowedOnly {
        shadowed: Vec<HotReloadShadowed>,
        diagnostics: Vec<AssetDiagnostic>,
    },
    DeferredDuringReplay {
        batch_id: u64,
        pending_uids: Vec<AssetUid>,
        diagnostics: Vec<AssetDiagnostic>,
    },
    RetryScheduled {
        batch_id: u64,
        failed_uid: AssetUid,
        failed_path: String,
        retry_due_ms: u64,
        attempt: usize,
        kept_versions: BTreeMap<AssetUid, u64>,
    },
    Committed {
        receipt: AssetReloadBatchCommitted,
        shadowed: Vec<HotReloadShadowed>,
        diagnostics: Vec<AssetDiagnostic>,
    },
    RolledBack {
        batch_id: u64,
        failed: Vec<AssetReloadFailed>,
        kept_versions: BTreeMap<AssetUid, u64>,
        diagnostics: Vec<AssetDiagnostic>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RegisteredAssetMeta {
    path: String,
    kind: AssetKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DeferredChangeBatch {
    batch_id: u64,
    changes: Vec<MountFileChange>,
}

#[derive(Debug, Clone)]
pub struct HotReloadTxCoordinator {
    queue: ReloadDebounceQueue,
    change_origins: BTreeMap<String, String>,
    next_batch_id: u64,
    deferred_batches: Vec<DeferredChangeBatch>,
    meta_by_uid: BTreeMap<AssetUid, RegisteredAssetMeta>,
    uid_by_path: BTreeMap<String, AssetUid>,
    candidate_changes_scratch: Vec<MountFileChange>,
    staging_scratch: HotReloadStagingTable,
}

impl Default for HotReloadTxCoordinator {
    fn default() -> Self {
        Self::new(DEFAULT_RELOAD_DEBOUNCE_MS)
    }
}

impl HotReloadTxCoordinator {
    #[must_use]
    pub fn new(debounce_ms: u64) -> Self {
        Self::with_retry_backoff(debounce_ms, DEFAULT_RELOAD_RETRY_BACKOFF_MS.to_vec())
    }

    #[must_use]
    pub fn with_retry_backoff(debounce_ms: u64, retry_backoff_ms: Vec<u64>) -> Self {
        Self {
            queue: ReloadDebounceQueue::with_retry_backoff(debounce_ms, retry_backoff_ms),
            change_origins: BTreeMap::new(),
            next_batch_id: 1,
            deferred_batches: Vec::new(),
            meta_by_uid: BTreeMap::new(),
            uid_by_path: BTreeMap::new(),
            candidate_changes_scratch: Vec::new(),
            staging_scratch: HotReloadStagingTable::new(),
        }
    }

    pub fn register_asset(
        &mut self,
        uid: AssetUid,
        raw_path: impl AsRef<str>,
        kind: AssetKind,
    ) -> Result<(), AssetError> {
        let normalized = normalize_asset_path(raw_path.as_ref())?;
        if let Some(prev) = self.meta_by_uid.insert(
            uid,
            RegisteredAssetMeta {
                path: normalized.clone(),
                kind,
            },
        ) && prev.path != normalized
            && self.uid_by_path.get(&prev.path) == Some(&uid)
        {
            self.uid_by_path.remove(&prev.path);
        }
        self.uid_by_path.insert(normalized, uid);
        Ok(())
    }

    pub fn enqueue_change(
        &mut self,
        source_mount_id: impl Into<String>,
        raw_path: &str,
        now_ms: u64,
    ) {
        let key = normalize_asset_path(raw_path).unwrap_or_else(|_| raw_path.to_owned());
        self.change_origins
            .insert(key.clone(), source_mount_id.into());
        self.queue.enqueue(&key, now_ms);
    }

    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.queue.pending_len()
    }

    #[must_use]
    pub fn deferred_batch_count(&self) -> usize {
        self.deferred_batches.len()
    }

    pub fn reset_for_pie(&mut self) {
        self.queue.clear();
        self.change_origins.clear();
        self.deferred_batches.clear();
        self.candidate_changes_scratch.clear();
        self.staging_scratch.clear();
    }

    pub fn route_ready_slang_only<F>(
        &mut self,
        now_ms: u64,
        asset_root: Option<&Path>,
        notify_shader_paths_changed: F,
    ) -> Vec<String>
    where
        F: FnOnce(&[PathBuf]),
    {
        self.queue
            .route_ready_slang_paths(now_ms, asset_root, notify_shader_paths_changed)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn step_at_safepoint<F, S>(
        &mut self,
        now_ms: u64,
        ctx: SafepointContext,
        mount_stack: &VirtualMountStack,
        graph: &AssetDependencyGraph,
        store: &mut VersionedAssetStore,
        mut stage_loader: F,
        mut on_slang_paths: S,
    ) -> Result<HotReloadBatchOutcome, HotReloadTxError>
    where
        F: FnMut(AssetUid, &str, AssetKind) -> Result<Vec<u8>, HotReloadStageFailure>,
        S: FnMut(&[PathBuf]),
    {
        if !ctx.at_frame_boundary {
            return Err(HotReloadTxError::NotAtFrameBoundary);
        }
        if self.queue.pending_len() == 0 && (ctx.replay_locked || self.deferred_batches.is_empty())
        {
            return Ok(HotReloadBatchOutcome::Idle);
        }

        let ready_with_attempts = self.queue.drain_ready_with_attempts(now_ms);
        let mut max_completed_retries = 0_usize;
        self.candidate_changes_scratch.clear();
        let mut ready_attempts_by_path: BTreeMap<String, usize> = BTreeMap::new();

        if !ctx.replay_locked && !self.deferred_batches.is_empty() {
            for deferred in std::mem::take(&mut self.deferred_batches) {
                self.candidate_changes_scratch.extend(deferred.changes);
            }
        }

        for (path, attempts) in ready_with_attempts {
            max_completed_retries = max_completed_retries.max(attempts);
            ready_attempts_by_path.insert(path.clone(), attempts);
            let source_mount_id = self
                .change_origins
                .remove(&path)
                .unwrap_or_else(|| String::from("dev:workspace"));
            self.candidate_changes_scratch.push(MountFileChange {
                path,
                source_mount_id,
            });
        }

        if self.candidate_changes_scratch.is_empty() {
            return Ok(HotReloadBatchOutcome::Idle);
        }

        // Phase 0: partition `.slang` shader paths and filter shadowed lower-priority mounts.
        let phase0 = filter_winning_layer_changes(mount_stack, &self.candidate_changes_scratch);
        if !phase0.slang_paths.is_empty() {
            on_slang_paths(&phase0.slang_paths);
        }

        if phase0.accepted_paths.is_empty() {
            self.candidate_changes_scratch.clear();
            if phase0.shadowed.is_empty() {
                return Ok(HotReloadBatchOutcome::Idle);
            }
            return Ok(HotReloadBatchOutcome::ShadowedOnly {
                shadowed: phase0.shadowed,
                diagnostics: phase0.diagnostics,
            });
        }

        let mut accepted_origin_by_path: BTreeMap<String, String> = BTreeMap::new();
        for change in &self.candidate_changes_scratch {
            let normalized = normalize_asset_path_cow(&change.path)
                .unwrap_or(Cow::Borrowed(change.path.as_str()));
            let is_shadowed = phase0.shadowed.iter().any(|s| {
                s.path == normalized.as_ref() && s.source_mount_id == change.source_mount_id
            });
            if !is_shadowed
                && phase0
                    .accepted_paths
                    .binary_search_by(|p| p.as_str().cmp(normalized.as_ref()))
                    .is_ok()
            {
                accepted_origin_by_path
                    .insert(normalized.into_owned(), change.source_mount_id.clone());
            }
        }
        self.candidate_changes_scratch.clear();

        let changed_uids: Vec<AssetUid> = phase0
            .accepted_paths
            .iter()
            .map(|path| self.resolve_uid_for_path(path))
            .collect();

        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.saturating_add(1);

        if ctx.replay_locked {
            let deferred_changes: Vec<MountFileChange> = phase0
                .accepted_paths
                .iter()
                .map(|path| MountFileChange {
                    path: path.clone(),
                    source_mount_id: accepted_origin_by_path
                        .get(path)
                        .cloned()
                        .unwrap_or_else(|| String::from("dev:workspace")),
                })
                .collect();
            self.deferred_batches.push(DeferredChangeBatch {
                batch_id,
                changes: deferred_changes,
            });
            let mut diagnostics = phase0.diagnostics;
            diagnostics.push(AssetDiagnostic {
                code: String::from(DIAG_CODE_HOT_RELOAD_DEFERRED_REPLAY),
                severity: DiagnosticSeverity::Info,
                category: DiagnosticCategory::HotReload,
                asset_uid: None,
                asset_path: phase0.accepted_paths.first().cloned(),
                field: None,
                message: format!(
                    "deferred hot-reload batch #{batch_id} ({} asset(s)) while deterministic replay is active",
                    changed_uids.len()
                ),
                hint: String::from(
                    "Exit replay recording/playback to apply deferred asset reloads at the next frame-boundary safepoint.",
                ),
                related_assets: phase0.accepted_paths,
            });
            return Ok(HotReloadBatchOutcome::DeferredDuringReplay {
                batch_id,
                pending_uids: changed_uids,
                diagnostics,
            });
        }

        // Phase 1: off-slot staging across the full transitive impact closure.
        let mut tx = HotReloadTransaction::begin(batch_id, graph, &changed_uids, ctx)?
            .with_attempt_index(max_completed_retries);
        let ordered_closure = tx.plan().topological_order.clone();
        self.staging_scratch.clear();

        for &uid in &ordered_closure {
            let (path, kind) = self.meta_for_uid(uid);
            match stage_loader(uid, &path, kind) {
                Ok(payload) => {
                    let payload_len = payload.len();
                    let staged = tx.stage_entry(uid, store, Ok(payload), false)?;
                    let status = match staged {
                        StagedOutcome::Updated { cooked_blake3, .. } => {
                            StagedReloadStatus::Updated {
                                cooked_hash: CookedPayloadHash::from_digest(cooked_blake3),
                                payload_len,
                            }
                        }
                        StagedOutcome::SkippedUnchanged { cooked_blake3 } => {
                            StagedReloadStatus::SkippedUnchanged {
                                cooked_hash: CookedPayloadHash::from_digest(cooked_blake3),
                            }
                        }
                        StagedOutcome::Failed { reason, retryable } => StagedReloadStatus::Failed {
                            error: AssetError::Deserialize {
                                path: path.clone(),
                                message: reason,
                            },
                            retryable,
                        },
                    };
                    self.staging_scratch.insert(StagedReloadEntry {
                        uid,
                        path,
                        kind,
                        status,
                    });
                }
                Err(failure) => {
                    tx.stage_entry(
                        uid,
                        store,
                        Err(failure.error.to_string()),
                        failure.retryable,
                    )?;
                    self.staging_scratch.insert(StagedReloadEntry {
                        uid,
                        path,
                        kind,
                        status: StagedReloadStatus::Failed {
                            error: failure.error,
                            retryable: failure.retryable,
                        },
                    });
                }
            }
        }

        if let Some(failed_entry) = self
            .staging_scratch
            .first_failure(&ordered_closure)
            .cloned()
        {
            let has_permanent_failure = ordered_closure.iter().any(|&uid| {
                matches!(
                    self.staging_scratch.get(uid).map(|entry| &entry.status),
                    Some(StagedReloadStatus::Failed {
                        retryable: false,
                        ..
                    })
                )
            });
            let is_retryable = !has_permanent_failure
                && matches!(
                    failed_entry.status,
                    StagedReloadStatus::Failed {
                        retryable: true,
                        ..
                    }
                );
            if is_retryable {
                let mut scheduled_due: Option<u64> = None;
                for root_path in &phase0.accepted_paths {
                    let completed = ready_attempts_by_path.get(root_path).copied().unwrap_or(0);
                    if let Some(due_ms) = self.queue.schedule_retry(root_path, now_ms, completed) {
                        if let Some(origin) = accepted_origin_by_path.get(root_path) {
                            self.change_origins
                                .insert(root_path.clone(), origin.clone());
                        }
                        scheduled_due = Some(scheduled_due.map_or(due_ms, |prev| prev.max(due_ms)));
                    }
                }
                if let Some(retry_due_ms) = scheduled_due {
                    let rollback = tx.abort_and_rollback(
                        store,
                        format!("retryable staging failure on `{}`", failed_entry.path),
                    )?;
                    self.staging_scratch.clear();
                    return Ok(HotReloadBatchOutcome::RetryScheduled {
                        batch_id,
                        failed_uid: failed_entry.uid,
                        failed_path: failed_entry.path,
                        retry_due_ms,
                        attempt: max_completed_retries + 1,
                        kept_versions: rollback.kept_versions,
                    });
                }
            }

            let rollback = match tx.finalize_staging(store) {
                Ok(()) => tx.abort_and_rollback(store, "unexpected staging failure")?,
                Err(receipt) => receipt,
            };

            let mut failed_events = Vec::new();
            let mut diagnostics = phase0.diagnostics;
            for &uid in &ordered_closure {
                if let Some(entry) = self.staging_scratch.get(uid)
                    && let StagedReloadStatus::Failed { error, .. } = &entry.status
                {
                    let kept_version = rollback.kept_versions.get(&uid).copied().unwrap_or(0);
                    let failed_event = AssetReloadFailed {
                        uid,
                        path: entry.path.clone(),
                        kept_version,
                        error: error.clone(),
                    };
                    diagnostics.push(failed_event.to_diagnostic());
                    failed_events.push(failed_event);
                }
            }
            self.staging_scratch.clear();

            return Ok(HotReloadBatchOutcome::RolledBack {
                batch_id,
                failed: failed_events,
                kept_versions: rollback.kept_versions,
                diagnostics,
            });
        }

        // Phase 2: atomic commit at frame-boundary safepoint.
        if let Err(rollback) = tx.finalize_staging(store) {
            self.staging_scratch.clear();
            return Ok(HotReloadBatchOutcome::RolledBack {
                batch_id,
                failed: Vec::new(),
                kept_versions: rollback.kept_versions,
                diagnostics: phase0.diagnostics,
            });
        }
        self.staging_scratch.clear();

        let commit_receipt = tx.commit_at_safepoint(store, ctx)?;
        let mut committed = Vec::with_capacity(commit_receipt.committed_uids.len());
        for uid in commit_receipt.committed_uids {
            let (path, kind) = self.meta_for_uid(uid);
            let new_version = commit_receipt
                .new_versions
                .get(&uid)
                .copied()
                .unwrap_or_else(|| store.get(uid).map_or(1, |slot| slot.version));
            committed.push(AssetReloaded {
                uid,
                kind,
                path,
                new_version,
            });
        }

        Ok(HotReloadBatchOutcome::Committed {
            receipt: AssetReloadBatchCommitted {
                batch_id: commit_receipt.batch_id,
                committed,
                skipped_unchanged: commit_receipt.skipped_unchanged,
            },
            shadowed: phase0.shadowed,
            diagnostics: phase0.diagnostics,
        })
    }

    fn resolve_uid_for_path(&self, normalized_path: &str) -> AssetUid {
        self.uid_by_path
            .get(normalized_path)
            .copied()
            .unwrap_or_else(|| AssetUid::from_path(normalized_path))
    }

    fn meta_for_uid(&self, uid: AssetUid) -> (String, AssetKind) {
        self.meta_by_uid.get(&uid).map_or_else(
            || (uid.to_hex(), AssetKind::Binary),
            |meta| (meta.path.clone(), meta.kind),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{
        DIAG_CODE_HOT_RELOAD_SHADOWED, HotReloadBatchOutcome, HotReloadStageFailure,
        HotReloadTxCoordinator, MountFileChange, filter_winning_layer_changes,
    };
    use crate::dep_graph::AssetDependencyGraph;
    use crate::dependency_closure::{HotReloadTxError, SafepointContext, VersionedAssetStore};
    use crate::diagnostics::{DiagnosticCategory, DiagnosticSeverity};
    use crate::error::AssetError;
    use crate::uid::{AssetKind, AssetUid};
    use crate::virtual_mounts::{
        MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MemoryMount, VirtualMountStack,
    };

    #[test]
    fn phase0_filters_shadowed_mounts_and_partitions_slang_paths() {
        let mut base = MemoryMount::new();
        base.insert("config/weapons.ron", b"base").expect("base");
        base.insert("config/items.ron", b"base").expect("base");

        let mut mod_layer = MemoryMount::new();
        mod_layer
            .insert("config/weapons.ron", b"mod-override")
            .expect("mod");

        let mut stack = VirtualMountStack::new();
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        stack
            .mount_memory("mod:balance", MOUNT_PRIORITY_MOD, mod_layer)
            .expect("mount mod");

        let changes = vec![
            MountFileChange::new("base", "config/weapons.ron"),
            MountFileChange::new("base", "config/items.ron"),
            MountFileChange::new("base", "shaders/toon_body.slang"),
        ];

        let report = filter_winning_layer_changes(&stack, &changes);
        assert_eq!(
            report.accepted_paths,
            vec![String::from("config/items.ron")]
        );
        assert_eq!(
            report.slang_paths,
            vec![PathBuf::from("shaders/toon_body.slang")]
        );
        assert_eq!(report.shadowed.len(), 1);
        assert_eq!(report.shadowed[0].winning_mount_id, "mod:balance");
        assert_eq!(report.diagnostics.len(), 1);
        assert_eq!(report.diagnostics[0].code, DIAG_CODE_HOT_RELOAD_SHADOWED);
        assert_eq!(
            report.diagnostics[0].category,
            DiagnosticCategory::HotReload
        );
        assert_eq!(report.diagnostics[0].severity, DiagnosticSeverity::Info);
    }

    #[test]
    fn coordinator_commits_atomically_rolls_back_on_error_and_routes_slang() {
        let leaf = AssetUid::from_path("prefabs/weapon.prefab.ron");
        let scene = AssetUid::from_path("scenes/arena.scene.ron");

        let mut graph = AssetDependencyGraph::new();
        graph.add_dependency(scene, leaf);

        let mut store = VersionedAssetStore::new();
        store.insert_initial(leaf, b"weapon-v1".to_vec());
        store.insert_initial(scene, b"arena-v1".to_vec());
        let before_digest = store.snapshot_blake3();

        let mut mount = MemoryMount::new();
        mount
            .insert("prefabs/weapon.prefab.ron", b"weapon-v1")
            .expect("insert");
        mount
            .insert("scenes/arena.scene.ron", b"arena-v1")
            .expect("insert");
        let mut stack = VirtualMountStack::new();
        stack
            .mount_memory("dev:workspace", 250, mount)
            .expect("mount");

        let mut coord = HotReloadTxCoordinator::new(150);
        coord
            .register_asset(leaf, "prefabs/weapon.prefab.ron", AssetKind::Prefab)
            .expect("reg leaf");
        coord
            .register_asset(scene, "scenes/arena.scene.ron", AssetKind::Scene)
            .expect("reg scene");

        // Enqueue both an asset change and a `.slang` shader change.
        coord.enqueue_change("dev:workspace", "prefabs/weapon.prefab.ron", 10);
        coord.enqueue_change("dev:workspace", "shaders/pbr_main.slang", 10);

        // Mid-FixedUpdate must be rejected without mutating store.
        let err = coord
            .step_at_safepoint(
                200,
                SafepointContext::mid_fixed_update(),
                &stack,
                &graph,
                &mut store,
                |_, _, _| Ok(Vec::new()),
                |_| {},
            )
            .expect_err("mid-FixedUpdate rejected");
        assert_eq!(err, HotReloadTxError::NotAtFrameBoundary);

        // Fail scene decode permanently -> full rollback, `.slang` still routed cleanly.
        let mut routed_slang = Vec::new();
        let outcome = coord
            .step_at_safepoint(
                200,
                SafepointContext::frame_boundary(),
                &stack,
                &graph,
                &mut store,
                |uid, path, _| {
                    if uid == leaf {
                        Ok(b"weapon-v2".to_vec())
                    } else {
                        Err(HotReloadStageFailure::permanent(AssetError::Deserialize {
                            path: path.to_owned(),
                            message: String::from("syntax error"),
                        }))
                    }
                },
                |paths| routed_slang.extend_from_slice(paths),
            )
            .expect("rollback outcome");
        assert_eq!(routed_slang, vec![PathBuf::from("shaders/pbr_main.slang")]);
        assert!(matches!(outcome, HotReloadBatchOutcome::RolledBack { .. }));
        assert_eq!(store.snapshot_blake3(), before_digest);

        // Next batch succeeds atomically.
        coord.enqueue_change("dev:workspace", "prefabs/weapon.prefab.ron", 300);
        let committed = coord
            .step_at_safepoint(
                450,
                SafepointContext::frame_boundary(),
                &stack,
                &graph,
                &mut store,
                |uid, _, _| {
                    if uid == leaf {
                        Ok(b"weapon-v2".to_vec())
                    } else {
                        Ok(b"arena-v2".to_vec())
                    }
                },
                |_| {},
            )
            .expect("commit outcome");
        match committed {
            HotReloadBatchOutcome::Committed { receipt, .. } => {
                assert_eq!(receipt.committed.len(), 2);
                assert_eq!(receipt.committed[0].uid, leaf);
                assert_eq!(receipt.committed[0].new_version, 2);
                assert_eq!(receipt.committed[1].uid, scene);
                assert_eq!(receipt.committed[1].new_version, 2);
            }
            other => panic!("expected Committed, got {other:?}"),
        }
    }
}
