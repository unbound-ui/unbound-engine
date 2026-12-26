use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::dep_graph::{AssetDependencyGraph, ImpactClosure};
use crate::error::AssetError;
use crate::patch_bundle::{
    ContentDigest, compute_cooked_payload_hash, compute_deps_merkle_root,
};
use crate::reload::DEFAULT_RELOAD_RETRY_BACKOFF_MS;
use crate::uid::AssetUid;

const LIVE_STORE_SNAPSHOT_DOMAIN: &[u8] = b"unbound-hotreload-store-v2:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadTxError {
    DependencyCycle {
        chain: Vec<AssetUid>,
    },
    EmptyClosure,
    UnexpectedAsset {
        uid: AssetUid,
    },
    InvalidStateTransition {
        current: HotReloadTxState,
        action: &'static str,
    },
    NotAtFrameBoundary,
    DeferredDuringReplay,
    Asset(AssetError),
}

impl fmt::Display for HotReloadTxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DependencyCycle { chain } => {
                let rendered: Vec<String> = chain.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "cyclic asset dependency in impact closure: {}",
                    rendered.join(" -> ")
                )
            }
            Self::EmptyClosure => write!(f, "hot-reload impact closure is empty"),
            Self::UnexpectedAsset { uid } => {
                write!(f, "asset `{uid}` is not part of this transaction closure")
            }
            Self::InvalidStateTransition { current, action } => write!(
                f,
                "invalid hot-reload transaction transition: cannot `{action}` in state `{current:?}`"
            ),
            Self::NotAtFrameBoundary => write!(
                f,
                "hot-reload commit rejected outside frame-boundary safepoint"
            ),
            Self::DeferredDuringReplay => {
                write!(f, "hot-reload transaction is deferred during active replay")
            }
            Self::Asset(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HotReloadTxError {}

impl From<AssetError> for HotReloadTxError {
    fn from(value: AssetError) -> Self {
        match value {
            AssetError::DependencyCycle { chain } => Self::DependencyCycle { chain },
            other => Self::Asset(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureNodeReason {
    DirectChange,
    TransitiveDependent { triggered_by: Vec<AssetUid> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosureEvaluationPlan {
    pub impact: ImpactClosure,
    pub topological_order: Vec<AssetUid>,
    pub depth_map: BTreeMap<AssetUid, usize>,
    pub reasons: BTreeMap<AssetUid, ClosureNodeReason>,
}

impl ClosureEvaluationPlan {
    #[must_use]
    pub fn len(&self) -> usize {
        self.topological_order.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.topological_order.is_empty()
    }

    #[must_use]
    pub fn contains(&self, uid: AssetUid) -> bool {
        self.depth_map.contains_key(&uid)
    }
}

pub fn compute_impact_plan(
    graph: &AssetDependencyGraph,
    changed: &[AssetUid],
) -> Result<ClosureEvaluationPlan, HotReloadTxError> {
    let impact = graph.impact_closure(changed)?;
    let direct_set: BTreeSet<AssetUid> = impact.direct_roots.iter().copied().collect();
    let closure_set: BTreeSet<AssetUid> = impact.ordered_closure.iter().copied().collect();

    let mut depth_map: BTreeMap<AssetUid, usize> = BTreeMap::new();
    let mut reasons: BTreeMap<AssetUid, ClosureNodeReason> = BTreeMap::new();

    for &uid in &impact.ordered_closure {
        if direct_set.contains(&uid) {
            depth_map.insert(uid, 0);
            reasons.insert(uid, ClosureNodeReason::DirectChange);
            continue;
        }

        let mut triggered_by = Vec::new();
        let mut max_dep_depth = 0_usize;
        for dep in graph.dependencies_of(uid) {
            if closure_set.contains(&dep) {
                triggered_by.push(dep);
                if let Some(&dep_depth) = depth_map.get(&dep) {
                    max_dep_depth = max_dep_depth.max(dep_depth + 1);
                }
            }
        }
        triggered_by.sort();
        triggered_by.dedup();
        depth_map.insert(uid, max_dep_depth.max(1));
        reasons.insert(uid, ClosureNodeReason::TransitiveDependent { triggered_by });
    }

    let topological_order = impact.ordered_closure.clone();
    Ok(ClosureEvaluationPlan {
        impact,
        topological_order,
        depth_map,
        reasons,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MerkleInvalidationReport {
    pub invalidated: Vec<AssetUid>,
    pub early_cutoff_skipped: Vec<AssetUid>,
    pub deps_merkle_roots: BTreeMap<AssetUid, ContentDigest>,
}

pub fn compute_merkle_invalidation_closure(
    graph: &AssetDependencyGraph,
    changed: &[AssetUid],
    previous_cooked_hashes: &BTreeMap<AssetUid, ContentDigest>,
    candidate_cooked_hashes: &BTreeMap<AssetUid, ContentDigest>,
) -> Result<MerkleInvalidationReport, HotReloadTxError> {
    let plan = compute_impact_plan(graph, changed)?;
    if plan.is_empty() {
        return Ok(MerkleInvalidationReport::default());
    }

    let direct_set: BTreeSet<AssetUid> = plan.impact.direct_roots.iter().copied().collect();
    let mut effective_cooked = previous_cooked_hashes.clone();
    let mut actually_changed: BTreeSet<AssetUid> = BTreeSet::new();
    let mut invalidated = Vec::new();
    let mut early_cutoff_skipped = Vec::new();
    let mut deps_merkle_roots = BTreeMap::new();

    for &uid in &plan.topological_order {
        let mut prev_deps_map = BTreeMap::new();
        let mut next_deps_map = BTreeMap::new();
        for dep in graph.dependencies_of(uid) {
            let prev_hash = previous_cooked_hashes
                .get(&dep)
                .copied()
                .unwrap_or(ContentDigest::ZERO);
            let next_hash = effective_cooked
                .get(&dep)
                .copied()
                .unwrap_or(prev_hash);
            prev_deps_map.insert(dep, prev_hash);
            next_deps_map.insert(dep, next_hash);
        }

        let prev_merkle = compute_deps_merkle_root(&prev_deps_map);
        let next_merkle = compute_deps_merkle_root(&next_deps_map);
        deps_merkle_roots.insert(uid, next_merkle);

        let prev_self = previous_cooked_hashes
            .get(&uid)
            .copied()
            .unwrap_or(ContentDigest::ZERO);
        let candidate_self = candidate_cooked_hashes.get(&uid).copied().unwrap_or(prev_self);

        let self_payload_changed = direct_set.contains(&uid) && candidate_self != prev_self;
        let dep_merkle_changed = next_merkle != prev_merkle;
        let any_dep_invalidated = graph
            .dependencies_of(uid)
            .into_iter()
            .any(|dep| actually_changed.contains(&dep));

        if self_payload_changed || dep_merkle_changed || any_dep_invalidated {
            let effective_next = if self_payload_changed {
                candidate_self
            } else {
                candidate_cooked_hashes
                    .get(&uid)
                    .copied()
                    .filter(|&h| h != prev_self)
                    .unwrap_or_else(|| {
                        let mut hasher = blake3::Hasher::new();
                        hasher.update(prev_self.as_bytes());
                        hasher.update(next_merkle.as_bytes());
                        ContentDigest::from_bytes(*hasher.finalize().as_bytes())
                    })
            };
            effective_cooked.insert(uid, effective_next);
            actually_changed.insert(uid);
            invalidated.push(uid);
        } else {
            early_cutoff_skipped.push(uid);
        }
    }

    Ok(MerkleInvalidationReport {
        invalidated,
        early_cutoff_skipped,
        deps_merkle_roots,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotReloadTxState {
    Idle,
    DeferredDuringReplay,
    Staging,
    ReadyToCommit,
    Committed,
    RolledBack,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SafepointContext {
    pub at_frame_boundary: bool,
    pub replay_locked: bool,
}

impl SafepointContext {
    #[must_use]
    pub const fn frame_boundary() -> Self {
        Self {
            at_frame_boundary: true,
            replay_locked: false,
        }
    }

    #[must_use]
    pub const fn mid_fixed_update() -> Self {
        Self {
            at_frame_boundary: false,
            replay_locked: false,
        }
    }

    #[must_use]
    pub const fn replay_active() -> Self {
        Self {
            at_frame_boundary: true,
            replay_locked: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetSlotState {
    pub uid: AssetUid,
    pub generation: u32,
    pub version: u64,
    pub cooked_blake3: ContentDigest,
    pub payload: Vec<u8>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct VersionedAssetStore {
    slots: BTreeMap<AssetUid, AssetSlotState>,
}

impl VersionedAssetStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_initial(&mut self, uid: AssetUid, payload: Vec<u8>) -> AssetSlotState {
        let cooked_blake3 = compute_cooked_payload_hash(&payload);
        let generation = self.slots.get(&uid).map_or(1, |s| s.generation);
        let slot = AssetSlotState {
            uid,
            generation,
            version: 1,
            cooked_blake3,
            payload,
        };
        self.slots.insert(uid, slot.clone());
        slot
    }

    #[must_use]
    pub fn get(&self, uid: AssetUid) -> Option<&AssetSlotState> {
        self.slots.get(&uid)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[must_use]
    pub fn snapshot_blake3(&self) -> ContentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(LIVE_STORE_SNAPSHOT_DOMAIN);
        let count = self.slots.len() as u64;
        hasher.update(&count.to_le_bytes());
        for (uid, slot) in &self.slots {
            hasher.update(&uid.as_u128().to_be_bytes());
            hasher.update(&slot.generation.to_le_bytes());
            hasher.update(&slot.version.to_le_bytes());
            hasher.update(slot.cooked_blake3.as_bytes());
        }
        ContentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedOutcome {
    Updated {
        cooked_blake3: ContentDigest,
        payload: Vec<u8>,
    },
    SkippedUnchanged {
        cooked_blake3: ContentDigest,
    },
    Failed {
        reason: String,
        retryable: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitReceipt {
    pub batch_id: u64,
    pub committed_uids: Vec<AssetUid>,
    pub skipped_unchanged: Vec<AssetUid>,
    pub new_versions: BTreeMap<AssetUid, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReceipt {
    pub batch_id: u64,
    pub failed_uid: Option<AssetUid>,
    pub reason: String,
    pub retryable: bool,
    pub retry_backoff_ms: Option<u64>,
    pub kept_versions: BTreeMap<AssetUid, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotReloadTransaction {
    batch_id: u64,
    attempt_index: usize,
    state: HotReloadTxState,
    plan: ClosureEvaluationPlan,
    staged: BTreeMap<AssetUid, StagedOutcome>,
}

impl HotReloadTransaction {
    pub fn begin(
        batch_id: u64,
        graph: &AssetDependencyGraph,
        changed: &[AssetUid],
        ctx: SafepointContext,
    ) -> Result<Self, HotReloadTxError> {
        let plan = compute_impact_plan(graph, changed)?;
        if plan.is_empty() {
            return Err(HotReloadTxError::EmptyClosure);
        }
        let state = if ctx.replay_locked {
            HotReloadTxState::DeferredDuringReplay
        } else {
            HotReloadTxState::Staging
        };
        Ok(Self {
            batch_id,
            attempt_index: 0,
            state,
            plan,
            staged: BTreeMap::new(),
        })
    }

    #[must_use]
    pub const fn with_attempt_index(mut self, attempt_index: usize) -> Self {
        self.attempt_index = attempt_index;
        self
    }

    #[must_use]
    pub const fn batch_id(&self) -> u64 {
        self.batch_id
    }

    #[must_use]
    pub const fn state(&self) -> HotReloadTxState {
        self.state
    }

    #[must_use]
    pub const fn plan(&self) -> &ClosureEvaluationPlan {
        &self.plan
    }

    #[must_use]
    pub fn staged_entries(&self) -> &BTreeMap<AssetUid, StagedOutcome> {
        &self.staged
    }

    pub fn resume_after_replay(&mut self, ctx: SafepointContext) -> Result<(), HotReloadTxError> {
        if self.state != HotReloadTxState::DeferredDuringReplay {
            return Err(HotReloadTxError::InvalidStateTransition {
                current: self.state,
                action: "resume_after_replay",
            });
        }
        if ctx.replay_locked {
            return Err(HotReloadTxError::DeferredDuringReplay);
        }
        self.state = HotReloadTxState::Staging;
        Ok(())
    }

    pub fn stage_entry(
        &mut self,
        uid: AssetUid,
        store: &VersionedAssetStore,
        decoded_payload: Result<Vec<u8>, String>,
        retryable_on_err: bool,
    ) -> Result<StagedOutcome, HotReloadTxError> {
        if self.state != HotReloadTxState::Staging {
            return Err(HotReloadTxError::InvalidStateTransition {
                current: self.state,
                action: "stage_entry",
            });
        }
        if !self.plan.contains(uid) {
            return Err(HotReloadTxError::UnexpectedAsset { uid });
        }

        let outcome = match decoded_payload {
            Ok(payload) => {
                let cooked_blake3 = compute_cooked_payload_hash(&payload);
                let unchanged = store
                    .get(uid)
                    .is_some_and(|slot| slot.cooked_blake3 == cooked_blake3);
                if unchanged {
                    StagedOutcome::SkippedUnchanged { cooked_blake3 }
                } else {
                    StagedOutcome::Updated {
                        cooked_blake3,
                        payload,
                    }
                }
            }
            Err(reason) => StagedOutcome::Failed {
                reason,
                retryable: retryable_on_err,
            },
        };

        self.staged.insert(uid, outcome.clone());
        Ok(outcome)
    }

    pub fn finalize_staging(
        &mut self,
        store: &VersionedAssetStore,
    ) -> Result<(), RollbackReceipt> {
        if self.state != HotReloadTxState::Staging {
            return Err(self.build_rollback(
                store,
                None,
                format!("cannot finalize staging from state {:?}", self.state),
                false,
            ));
        }

        for &uid in &self.plan.topological_order {
            match self.staged.get(&uid) {
                Some(StagedOutcome::Failed { reason, retryable }) => {
                    let reason_clone = reason.clone();
                    let retryable_flag = *retryable;
                    self.staged.clear();
                    self.state = HotReloadTxState::RolledBack;
                    return Err(self.build_rollback(
                        store,
                        Some(uid),
                        reason_clone,
                        retryable_flag,
                    ));
                }
                None => {
                    self.staged.clear();
                    self.state = HotReloadTxState::RolledBack;
                    return Err(self.build_rollback(
                        store,
                        Some(uid),
                        format!("missing staged entry for closure asset `{uid}`"),
                        false,
                    ));
                }
                Some(StagedOutcome::Updated { .. } | StagedOutcome::SkippedUnchanged { .. }) => {}
            }
        }

        self.state = HotReloadTxState::ReadyToCommit;
        Ok(())
    }

    pub fn commit_at_safepoint(
        &mut self,
        store: &mut VersionedAssetStore,
        ctx: SafepointContext,
    ) -> Result<CommitReceipt, HotReloadTxError> {
        if ctx.replay_locked {
            return Err(HotReloadTxError::DeferredDuringReplay);
        }
        if !ctx.at_frame_boundary {
            return Err(HotReloadTxError::NotAtFrameBoundary);
        }
        if self.state != HotReloadTxState::ReadyToCommit {
            return Err(HotReloadTxError::InvalidStateTransition {
                current: self.state,
                action: "commit_at_safepoint",
            });
        }

        let mut committed_uids = Vec::new();
        let mut skipped_unchanged = Vec::new();
        let mut new_versions = BTreeMap::new();

        for &uid in &self.plan.topological_order {
            if let Some(outcome) = self.staged.remove(&uid) {
                match outcome {
                    StagedOutcome::Updated {
                        cooked_blake3,
                        payload,
                    } => {
                        let next_version = match store.slots.get_mut(&uid) {
                            Some(slot) => {
                                slot.version += 1;
                                slot.cooked_blake3 = cooked_blake3;
                                slot.payload = payload;
                                slot.version
                            }
                            None => {
                                let slot = AssetSlotState {
                                    uid,
                                    generation: 1,
                                    version: 1,
                                    cooked_blake3,
                                    payload,
                                };
                                store.slots.insert(uid, slot);
                                1
                            }
                        };
                        committed_uids.push(uid);
                        new_versions.insert(uid, next_version);
                    }
                    StagedOutcome::SkippedUnchanged { .. } => {
                        skipped_unchanged.push(uid);
                        if let Some(slot) = store.get(uid) {
                            new_versions.insert(uid, slot.version);
                        }
                    }
                    StagedOutcome::Failed { .. } => {
                        return Err(HotReloadTxError::InvalidStateTransition {
                            current: self.state,
                            action: "commit_at_safepoint",
                        });
                    }
                }
            }
        }

        self.state = HotReloadTxState::Committed;
        Ok(CommitReceipt {
            batch_id: self.batch_id,
            committed_uids,
            skipped_unchanged,
            new_versions,
        })
    }

    pub fn abort_and_rollback(
        &mut self,
        store: &VersionedAssetStore,
        reason: impl Into<String>,
    ) -> Result<RollbackReceipt, HotReloadTxError> {
        match self.state {
            HotReloadTxState::Staging
            | HotReloadTxState::ReadyToCommit
            | HotReloadTxState::DeferredDuringReplay => {
                self.staged.clear();
                self.state = HotReloadTxState::RolledBack;
                Ok(self.build_rollback(store, None, reason.into(), false))
            }
            other => Err(HotReloadTxError::InvalidStateTransition {
                current: other,
                action: "abort_and_rollback",
            }),
        }
    }

    fn build_rollback(
        &self,
        store: &VersionedAssetStore,
        failed_uid: Option<AssetUid>,
        reason: String,
        retryable: bool,
    ) -> RollbackReceipt {
        let mut kept_versions = BTreeMap::new();
        for &uid in &self.plan.topological_order {
            if let Some(slot) = store.get(uid) {
                kept_versions.insert(uid, slot.version);
            }
        }
        let retry_backoff_ms = if retryable {
            DEFAULT_RELOAD_RETRY_BACKOFF_MS
                .get(self.attempt_index)
                .copied()
        } else {
            None
        };
        RollbackReceipt {
            batch_id: self.batch_id,
            failed_uid,
            reason,
            retryable,
            retry_backoff_ms,
            kept_versions,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ClosureNodeReason, HotReloadTransaction, HotReloadTxError, HotReloadTxState,
        SafepointContext, StagedOutcome, VersionedAssetStore, compute_impact_plan,
        compute_merkle_invalidation_closure,
    };
    use crate::dep_graph::AssetDependencyGraph;
    use crate::patch_bundle::compute_cooked_payload_hash;
    use crate::uid::AssetUid;

    fn sample_dag() -> (AssetDependencyGraph, AssetUid, AssetUid, AssetUid) {
        let tex = AssetUid::from_path("textures/hero.png");
        let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
        let scene = AssetUid::from_path("scenes/level1.scene.ron");
        let mut graph = AssetDependencyGraph::new();
        graph.add_dependency(prefab, tex);
        graph.add_dependency(scene, prefab);
        (graph, tex, prefab, scene)
    }

    #[test]
    fn impact_plan_orders_dependencies_before_dependents_and_tracks_depths() {
        let (graph, tex, prefab, scene) = sample_dag();
        let plan = compute_impact_plan(&graph, &[tex]).expect("plan");
        assert_eq!(plan.topological_order, vec![tex, prefab, scene]);
        assert_eq!(plan.depth_map.get(&tex), Some(&0));
        assert_eq!(plan.depth_map.get(&prefab), Some(&1));
        assert_eq!(plan.depth_map.get(&scene), Some(&2));
        assert_eq!(plan.reasons.get(&tex), Some(&ClosureNodeReason::DirectChange));
        assert_eq!(
            plan.reasons.get(&prefab),
            Some(&ClosureNodeReason::TransitiveDependent {
                triggered_by: vec![tex],
            })
        );
    }

    #[test]
    fn merkle_invalidation_supports_early_cutoff_when_cooked_hash_unchanged() {
        let (graph, tex, prefab, scene) = sample_dag();
        let mut prev = BTreeMap::new();
        prev.insert(tex, compute_cooked_payload_hash(b"tex-v1"));
        prev.insert(prefab, compute_cooked_payload_hash(b"prefab-v1"));
        prev.insert(scene, compute_cooked_payload_hash(b"scene-v1"));

        // Candidate has identical cooked hash -> Early-Cutoff skips entire closure.
        let report_same =
            compute_merkle_invalidation_closure(&graph, &[tex], &prev, &prev).expect("same");
        assert!(report_same.invalidated.is_empty());
        assert_eq!(report_same.early_cutoff_skipped, vec![tex, prefab, scene]);

        // Candidate changes tex cooked hash -> invalidates tex, prefab, scene in topo order.
        let mut next = prev.clone();
        next.insert(tex, compute_cooked_payload_hash(b"tex-v2"));
        let report_changed =
            compute_merkle_invalidation_closure(&graph, &[tex], &prev, &next).expect("changed");
        assert_eq!(report_changed.invalidated, vec![tex, prefab, scene]);
        assert!(report_changed.early_cutoff_skipped.is_empty());
    }

    #[test]
    fn two_phase_commit_preserves_generation_and_rolls_back_atomically_on_failure() {
        let (graph, tex, prefab, scene) = sample_dag();
        let mut store = VersionedAssetStore::new();
        let tex_init = store.insert_initial(tex, b"tex-v1".to_vec());
        let prefab_init = store.insert_initial(prefab, b"prefab-v1".to_vec());
        let scene_init = store.insert_initial(scene, b"scene-v1".to_vec());
        let before_digest = store.snapshot_blake3();

        // Batch 1: scene fails decode -> entire batch rolls back, live store bit-identical.
        let mut tx_fail =
            HotReloadTransaction::begin(1, &graph, &[tex], SafepointContext::frame_boundary())
                .expect("begin tx 1");
        assert_eq!(tx_fail.state(), HotReloadTxState::Staging);
        assert!(matches!(
            tx_fail
                .stage_entry(tex, &store, Ok(b"tex-v2".to_vec()), false)
                .expect("stage tex"),
            StagedOutcome::Updated { .. }
        ));
        assert!(matches!(
            tx_fail
                .stage_entry(prefab, &store, Ok(b"prefab-v2".to_vec()), false)
                .expect("stage prefab"),
            StagedOutcome::Updated { .. }
        ));
        assert!(matches!(
            tx_fail
                .stage_entry(scene, &store, Err(String::from("truncated RON")), true)
                .expect("stage scene"),
            StagedOutcome::Failed {
                retryable: true,
                ..
            }
        ));
        let rollback = tx_fail
            .finalize_staging(&store)
            .expect_err("must roll back on failed entry");
        assert_eq!(tx_fail.state(), HotReloadTxState::RolledBack);
        assert_eq!(rollback.failed_uid, Some(scene));
        assert_eq!(rollback.retry_backoff_ms, Some(50));
        assert_eq!(store.snapshot_blake3(), before_digest);

        // Batch 2: all succeed, mid-FixedUpdate commit is rejected, safepoint commit succeeds.
        let mut tx_ok =
            HotReloadTransaction::begin(2, &graph, &[tex], SafepointContext::frame_boundary())
                .expect("begin tx 2");
        tx_ok
            .stage_entry(tex, &store, Ok(b"tex-v2".to_vec()), false)
            .expect("stage tex");
        tx_ok
            .stage_entry(prefab, &store, Ok(b"prefab-v1".to_vec()), false)
            .expect("stage prefab unchanged");
        tx_ok
            .stage_entry(scene, &store, Ok(b"scene-v2".to_vec()), false)
            .expect("stage scene");
        tx_ok.finalize_staging(&store).expect("finalize");
        assert_eq!(tx_ok.state(), HotReloadTxState::ReadyToCommit);

        let err = tx_ok
            .commit_at_safepoint(&mut store, SafepointContext::mid_fixed_update())
            .expect_err("must reject mid-FixedUpdate");
        assert_eq!(err, HotReloadTxError::NotAtFrameBoundary);
        assert_eq!(store.snapshot_blake3(), before_digest);

        let receipt = tx_ok
            .commit_at_safepoint(&mut store, SafepointContext::frame_boundary())
            .expect("commit");
        assert_eq!(tx_ok.state(), HotReloadTxState::Committed);
        assert_eq!(receipt.committed_uids, vec![tex, scene]);
        assert_eq!(receipt.skipped_unchanged, vec![prefab]);
        assert_eq!(store.get(tex).expect("tex").generation, tex_init.generation);
        assert_eq!(store.get(tex).expect("tex").version, 2);
        assert_eq!(
            store.get(prefab).expect("prefab").generation,
            prefab_init.generation
        );
        assert_eq!(store.get(prefab).expect("prefab").version, 1);
        assert_eq!(
            store.get(scene).expect("scene").generation,
            scene_init.generation
        );
        assert_eq!(store.get(scene).expect("scene").version, 2);
    }
}
