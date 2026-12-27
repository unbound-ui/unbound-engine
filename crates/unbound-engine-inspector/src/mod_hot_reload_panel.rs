//! Deterministic Mod hot-reload impact closure and transaction history inspection panel.
//!
//! Aggregates active [`ModHotReloadPlan`] impact closures (triggering change events,
//! direct and transitive affected Mods, cascading invalidated assets, shadowed changes,
//! cold-restart blockers, and rollback checkpoint baselines) alongside historical
//! hot-reload transaction records (committed, rolled back, or blocked) into a
//! strongly-typed, read-only snapshot with deterministic multi-dimensional filtering,
//! domain-separated `blake3` state digests, canonical LF JSON serialization (including
//! reusable-buffer `*_into` interfaces), and dual-snapshot diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    AssetInvalidationReason, ModChangeEventKind, ModHotReloadPlan, ModHotReloadStrategy, ModId,
    ModImpactKind, ModSemVer, normalize_virtual_path,
};

use crate::error::InspectorError;
use crate::mod_stack_panel::ModConflictSeverity;
use crate::protocol::deserialize_json;

/// Schema version for serialized [`ModHotReloadPanelSnapshot`] documents.
pub const MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModHotReloadPanelSnapshot`] `blake3` state digests.
pub const MOD_HOT_RELOAD_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-hot-reload-panel:v1\0";

/// Outcome status of a recorded Mod hot-reload transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadTransactionOutcome {
    /// Transaction staged, validated, and committed cleanly.
    Committed,
    /// Transaction failed during staging/validation/commit and rolled back to checkpoint.
    RolledBack,
    /// Transaction was blocked or deferred before mutation (e.g. cold restart or replay).
    Blocked,
}

impl ModHotReloadTransactionOutcome {
    /// Returns the canonical snake_case label for this transaction outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::Blocked => "blocked",
        }
    }

    /// Returns `true` if the transaction committed successfully.
    #[must_use]
    pub const fn is_committed(self) -> bool {
        matches!(self, Self::Committed)
    }

    /// Returns `true` if the transaction rolled back.
    #[must_use]
    pub const fn is_rolled_back(self) -> bool {
        matches!(self, Self::RolledBack)
    }

    /// Returns `true` if the transaction was blocked before commit.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::RolledBack => 1,
            Self::Blocked => 2,
        }
    }

    const fn severity_rank(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::Blocked => 1,
            Self::RolledBack => 2,
        }
    }
}

/// Structured reason code explaining a Mod hot-reload transaction outcome.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModHotReloadReasonCode {
    /// Normal commit with no error or block condition.
    #[default]
    None,
    /// Blocked because the hot-reload plan requires a cold restart (e.g. manifest topology change).
    ColdRestartRequired,
    /// Blocked/deferred because deterministic replay or lockstep playback is active.
    DeferredDuringReplay,
    /// Blocked because the engine safepoint precondition was not satisfied.
    SafepointRejected,
    /// Blocked/skipped because all candidate changes were shadowed by higher-priority mounts.
    AllChangesShadowed,
    /// Rolled back because staging or decoding one or more assets failed.
    StagingDecodeFailed,
    /// Rolled back because asset or config patch validation failed.
    ValidationFailed,
    /// Rolled back because the dependency closure became inconsistent during reload.
    DependencyClosureBroken,
    /// Rolled back because atomic commit failed and reverted to baseline checkpoint.
    CommitFailedRolledBack,
    /// Explicitly rolled back by developer or diagnostic command.
    ManualRollback,
    /// Unclassified failure or block reason.
    Unknown,
}

impl ModHotReloadReasonCode {
    /// Returns the canonical snake_case label for this reason code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ColdRestartRequired => "cold_restart_required",
            Self::DeferredDuringReplay => "deferred_during_replay",
            Self::SafepointRejected => "safepoint_rejected",
            Self::AllChangesShadowed => "all_changes_shadowed",
            Self::StagingDecodeFailed => "staging_decode_failed",
            Self::ValidationFailed => "validation_failed",
            Self::DependencyClosureBroken => "dependency_closure_broken",
            Self::CommitFailedRolledBack => "commit_failed_rolled_back",
            Self::ManualRollback => "manual_rollback",
            Self::Unknown => "unknown",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::None => 0,
            Self::ColdRestartRequired => 1,
            Self::DeferredDuringReplay => 2,
            Self::SafepointRejected => 3,
            Self::AllChangesShadowed => 4,
            Self::StagingDecodeFailed => 5,
            Self::ValidationFailed => 6,
            Self::DependencyClosureBroken => 7,
            Self::CommitFailedRolledBack => 8,
            Self::ManualRollback => 9,
            Self::Unknown => 10,
        }
    }
}

/// Deterministic ordering mode for [`HotReloadTransactionEntry`] history rows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModHotReloadSortOrder {
    /// Sort chronologically by `(sequence, tx_id)` ascending.
    #[default]
    SequenceAscending,
    /// Sort reverse-chronologically by `(sequence, tx_id)` descending.
    SequenceDescending,
    /// Sort by outcome severity (`RolledBack` > `Blocked` > `Committed`), then `(sequence, tx_id)` descending.
    OutcomeSeverityDescending,
    /// Sort by invalidated asset count descending, then `(sequence, tx_id)` ascending.
    AffectedAssetCountDescending,
}

/// Maps a [`ModHotReloadStrategy`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_hot_reload_strategy_severity(
    strategy: ModHotReloadStrategy,
) -> ModConflictSeverity {
    match strategy {
        ModHotReloadStrategy::HotSwap => ModConflictSeverity::Info,
        ModHotReloadStrategy::CascadeReload => ModConflictSeverity::Warning,
        ModHotReloadStrategy::ColdRestartRequired => ModConflictSeverity::Error,
    }
}

/// Maps a [`ModHotReloadTransactionOutcome`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_transaction_outcome_severity(
    outcome: ModHotReloadTransactionOutcome,
) -> ModConflictSeverity {
    match outcome {
        ModHotReloadTransactionOutcome::Committed => ModConflictSeverity::Info,
        ModHotReloadTransactionOutcome::Blocked => ModConflictSeverity::Warning,
        ModHotReloadTransactionOutcome::RolledBack => ModConflictSeverity::Error,
    }
}

/// Maps an [`AssetInvalidationReason`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_invalidation_reason_severity(
    reason: AssetInvalidationReason,
) -> ModConflictSeverity {
    match reason {
        AssetInvalidationReason::DirectAssetChange => ModConflictSeverity::Info,
        AssetInvalidationReason::ConfigPatchCascade
        | AssetInvalidationReason::UpstreamModCascade => ModConflictSeverity::Warning,
        AssetInvalidationReason::TopologyChangeInvalidation => ModConflictSeverity::Error,
    }
}

/// Caller-supplied historical Mod hot-reload transaction record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadTransactionInput {
    /// Monotonic deterministic transaction identifier.
    pub tx_id: u64,
    /// Deterministic logical sequence or tick index (no wall-clock timestamps).
    pub sequence: u64,
    /// Strategy determined for this transaction's reload plan.
    pub strategy: ModHotReloadStrategy,
    /// Final transaction outcome (`Committed`, `RolledBack`, or `Blocked`).
    pub outcome: ModHotReloadTransactionOutcome,
    /// Structured reason code explaining the outcome.
    pub reason_code: ModHotReloadReasonCode,
    /// Optional human-readable diagnostic detail.
    pub reason_detail: Option<String>,
    /// Lowercase hex `blake3` digest of the associated [`ModHotReloadPlan`], if available.
    pub plan_digest_blake3: Option<String>,
    /// Lowercase hex `blake3` digest of the rollback checkpoint, if available.
    pub checkpoint_digest_blake3: Option<String>,
    /// Mod IDs that directly triggered this transaction.
    pub trigger_mods: Vec<ModId>,
    /// All Mod IDs in the impact closure (direct and transitive dependents).
    pub affected_mods: Vec<ModId>,
    /// Virtual asset paths invalidated by this transaction.
    pub invalidated_paths: Vec<String>,
    /// Virtual asset paths whose changes were shadowed by higher-priority mounts.
    pub shadowed_paths: Vec<String>,
    /// Number of assets successfully committed during this transaction.
    pub committed_asset_count: usize,
    /// Number of baseline assets restored during rollback.
    pub rolled_back_asset_count: usize,
    /// Number of newly added asset paths removed during rollback.
    pub removed_added_path_count: usize,
    /// Whether rollback successfully restored the baseline checkpoint.
    pub checkpoint_restored: bool,
}

impl ModHotReloadTransactionInput {
    /// Creates a minimal transaction input record.
    #[must_use]
    pub const fn new(
        tx_id: u64,
        sequence: u64,
        strategy: ModHotReloadStrategy,
        outcome: ModHotReloadTransactionOutcome,
    ) -> Self {
        Self {
            tx_id,
            sequence,
            strategy,
            outcome,
            reason_code: ModHotReloadReasonCode::None,
            reason_detail: None,
            plan_digest_blake3: None,
            checkpoint_digest_blake3: None,
            trigger_mods: Vec::new(),
            affected_mods: Vec::new(),
            invalidated_paths: Vec::new(),
            shadowed_paths: Vec::new(),
            committed_asset_count: 0,
            rolled_back_asset_count: 0,
            removed_added_path_count: 0,
            checkpoint_restored: false,
        }
    }

    /// Builds a transaction input record directly from a [`ModHotReloadPlan`].
    #[must_use]
    pub fn from_plan(
        tx_id: u64,
        sequence: u64,
        plan: &ModHotReloadPlan,
        outcome: ModHotReloadTransactionOutcome,
        reason_code: ModHotReloadReasonCode,
    ) -> Self {
        let mut trigger_set = BTreeSet::new();
        for event in &plan.normalized_events {
            trigger_set.insert(event.mod_id.clone());
        }
        for record in &plan.affected_mods {
            if record.impact_kind == ModImpactKind::Direct {
                trigger_set.insert(record.mod_id.clone());
            }
        }
        let affected_mods: Vec<ModId> = plan
            .affected_mods
            .iter()
            .map(|r| r.mod_id.clone())
            .collect();
        let invalidated_paths: Vec<String> = plan
            .invalidation_assets
            .iter()
            .map(|a| a.path.clone())
            .collect();
        let shadowed_paths: Vec<String> = plan
            .shadowed_events
            .iter()
            .map(|s| s.path.clone())
            .collect();
        let committed_asset_count = if outcome.is_committed() {
            invalidated_paths.len()
        } else {
            0
        };
        let rolled_back_asset_count = if outcome.is_rolled_back() {
            plan.rollback_checkpoint.asset_baselines.len()
        } else {
            0
        };
        let removed_added_path_count = if outcome.is_rolled_back() {
            plan.rollback_checkpoint.newly_added_paths.len()
        } else {
            0
        };

        Self {
            tx_id,
            sequence,
            strategy: plan.strategy,
            outcome,
            reason_code,
            reason_detail: None,
            plan_digest_blake3: Some(plan.plan_digest_hex()),
            checkpoint_digest_blake3: Some(plan.rollback_checkpoint.checkpoint_digest_hex()),
            trigger_mods: trigger_set.into_iter().collect(),
            affected_mods,
            invalidated_paths,
            shadowed_paths,
            committed_asset_count,
            rolled_back_asset_count,
            removed_added_path_count,
            checkpoint_restored: outcome.is_rolled_back(),
        }
    }

    /// Sets the structured reason code.
    #[must_use]
    pub const fn with_reason_code(mut self, reason_code: ModHotReloadReasonCode) -> Self {
        self.reason_code = reason_code;
        self
    }

    /// Sets the optional human-readable diagnostic detail.
    #[must_use]
    pub fn with_reason_detail(mut self, detail: impl Into<String>) -> Self {
        self.reason_detail = Some(detail.into());
        self
    }

    /// Appends a triggering Mod ID.
    #[must_use]
    pub fn with_trigger_mod(mut self, mod_id: ModId) -> Self {
        self.trigger_mods.push(mod_id);
        self
    }

    /// Appends an affected Mod ID.
    #[must_use]
    pub fn with_affected_mod(mut self, mod_id: ModId) -> Self {
        self.affected_mods.push(mod_id);
        self
    }

    /// Appends an invalidated virtual asset path.
    #[must_use]
    pub fn with_invalidated_path(mut self, path: impl Into<String>) -> Self {
        self.invalidated_paths.push(path.into());
        self
    }

    /// Appends a shadowed virtual asset path.
    #[must_use]
    pub fn with_shadowed_path(mut self, path: impl Into<String>) -> Self {
        self.shadowed_paths.push(path.into());
        self
    }

    /// Sets the committed asset count.
    #[must_use]
    pub const fn with_committed_asset_count(mut self, count: usize) -> Self {
        self.committed_asset_count = count;
        self
    }

    /// Sets rollback recovery metrics.
    #[must_use]
    pub const fn with_rollback_metrics(
        mut self,
        rolled_back_asset_count: usize,
        removed_added_path_count: usize,
        checkpoint_restored: bool,
    ) -> Self {
        self.rolled_back_asset_count = rolled_back_asset_count;
        self.removed_added_path_count = removed_added_path_count;
        self.checkpoint_restored = checkpoint_restored;
        self
    }
}

/// Borrowed inputs used to construct a canonical [`ModHotReloadPanelSnapshot`].
#[derive(Default)]
pub struct ModHotReloadPanelInput<'a> {
    /// Active or most recent Mod hot-reload plan, if available.
    pub active_plan: Option<&'a ModHotReloadPlan>,
    /// Historical hot-reload transaction records (order-independent).
    pub transactions: &'a [ModHotReloadTransactionInput],
}

/// Normalized Mod change event that triggered the active hot-reload plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HotReloadTriggerEventEntry {
    /// Mod ID originating the change event.
    pub mod_id: ModId,
    /// Kind of change event (`AssetFileChanged`, `ConfigPatchChanged`, `ManifestTopologyChanged`).
    pub kind: ModChangeEventKind,
    /// Normalized virtual asset path affected by the event, if any.
    pub virtual_path: Option<String>,
    /// Config patch key path affected by the event, if any.
    pub config_key_path: Option<String>,
    /// Optional content `blake3` hex digest of the new asset payload.
    pub new_content_blake3: Option<String>,
    /// Optional human-readable event reason.
    pub reason: Option<String>,
}

/// A Mod inside the active hot-reload impact closure with aggregated metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadAffectedModEntry {
    /// Canonical Mod identifier.
    pub mod_id: ModId,
    /// Resolved semantic version of the Mod, if known.
    pub version: Option<ModSemVer>,
    /// Topological load index of the Mod, if present in the active load plan.
    pub load_index: Option<usize>,
    /// Distance in the dependency graph from the triggering Mod (`0` for direct triggers).
    pub depth: usize,
    /// Impact classification (`Direct` or `TransitiveDependent`).
    pub impact_kind: ModImpactKind,
    /// Upstream triggering Mod IDs sorted ascending.
    pub triggered_by: Vec<ModId>,
    /// Change event kinds associated with this Mod sorted ascending.
    pub event_kinds: Vec<ModChangeEventKind>,
    /// Number of invalidated assets owned by this Mod in the current view.
    pub invalidated_asset_count: usize,
    /// Number of shadowed change events involving this Mod in the current view.
    pub shadowed_event_count: usize,
    /// Number of cold-restart blocker reasons attributed to this Mod.
    pub cold_restart_reason_count: usize,
    /// Number of recorded transactions in this view involving this Mod.
    pub transaction_count: usize,
    /// Number of rolled-back transactions in this view involving this Mod.
    pub rollback_count: usize,
    /// Number of blocked transactions in this view involving this Mod.
    pub blocked_count: usize,
}

/// A single asset invalidated in the active hot-reload impact closure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadInvalidationAssetEntry {
    /// Normalized virtual asset path.
    pub path: String,
    /// Winning owner Mod ID, if owned by a Mod layer.
    pub owner_mod_id: Option<ModId>,
    /// Winning owner mount identifier, if known.
    pub owner_mount_id: Option<String>,
    /// Invalidation reason classification.
    pub reason: AssetInvalidationReason,
    /// Unified severity level derived from `reason`.
    pub severity: ModConflictSeverity,
    /// Dependency depth at which this asset was invalidated.
    pub dependency_depth: usize,
    /// Previous winning asset content `blake3` hex digest, if known.
    pub previous_content_blake3: Option<String>,
    /// Previous winning asset payload length in bytes, if known.
    pub previous_byte_len: Option<u64>,
}

/// A Mod change event shadowed by a higher-priority mount layer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HotReloadShadowedEventEntry {
    /// Mod ID whose change was shadowed.
    pub mod_id: ModId,
    /// Normalized virtual asset path.
    pub path: String,
    /// Higher-priority winning mount identifier.
    pub winning_mount_id: String,
    /// Winning Mod ID, if the winning layer is a Mod.
    pub winning_mod_id: Option<ModId>,
    /// Priority of the winning mount layer.
    pub winning_priority: i32,
}

/// A cold-restart requirement reason from the active hot-reload plan.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HotReloadColdRestartEntry {
    /// Mod ID that triggered the cold-restart requirement.
    pub mod_id: ModId,
    /// Change event kind that triggered the cold-restart requirement.
    pub kind: ModChangeEventKind,
    /// Deterministic explanation message.
    pub message: String,
}

/// Read-only view of the active plan's rollback checkpoint baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadCheckpointView {
    /// Schema version of the underlying checkpoint summary.
    pub schema_version: u32,
    /// Lowercase hex `blake3` digest of the baseline Mod load plan.
    pub baseline_load_plan_digest_blake3: String,
    /// Lowercase hex `blake3` digest of the baseline overlay snapshot.
    pub baseline_overlay_digest_blake3: String,
    /// Lowercase hex `blake3` digest of the checkpoint summary itself.
    pub checkpoint_digest_blake3: String,
    /// Guarded Mod IDs covered by this checkpoint, sorted ascending.
    pub guarded_mods: Vec<ModId>,
    /// Number of existing asset baselines captured for rollback.
    pub asset_baseline_count: usize,
    /// Newly added asset paths to remove on rollback, sorted ascending.
    pub newly_added_paths: Vec<String>,
}

/// Canonical historical Mod hot-reload transaction record in the panel snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadTransactionEntry {
    /// Monotonic deterministic transaction identifier.
    pub tx_id: u64,
    /// Deterministic logical sequence or tick index.
    pub sequence: u64,
    /// Reload strategy evaluated for this transaction.
    pub strategy: ModHotReloadStrategy,
    /// Final transaction outcome (`Committed`, `RolledBack`, or `Blocked`).
    pub outcome: ModHotReloadTransactionOutcome,
    /// Unified severity level derived from `outcome`.
    pub severity: ModConflictSeverity,
    /// Structured reason code explaining the outcome.
    pub reason_code: ModHotReloadReasonCode,
    /// Optional human-readable diagnostic detail.
    pub reason_detail: Option<String>,
    /// Lowercase hex `blake3` digest of the associated reload plan, if known.
    pub plan_digest_blake3: Option<String>,
    /// Lowercase hex `blake3` digest of the rollback checkpoint, if known.
    pub checkpoint_digest_blake3: Option<String>,
    /// Triggering Mod IDs, sorted ascending and deduplicated.
    pub trigger_mods: Vec<ModId>,
    /// All affected Mod IDs in the impact closure, sorted ascending and deduplicated.
    pub affected_mods: Vec<ModId>,
    /// Normalized virtual asset paths invalidated by this transaction, sorted ascending.
    pub invalidated_paths: Vec<String>,
    /// Normalized virtual asset paths shadowed during this transaction, sorted ascending.
    pub shadowed_paths: Vec<String>,
    /// Number of assets committed during this transaction.
    pub committed_asset_count: usize,
    /// Number of baseline assets restored during rollback.
    pub rolled_back_asset_count: usize,
    /// Number of newly added asset paths removed during rollback.
    pub removed_added_path_count: usize,
    /// Whether rollback successfully restored the baseline checkpoint.
    pub checkpoint_restored: bool,
}

/// Aggregated transaction outcome and rollback recovery statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadRollbackStats {
    /// Total number of recorded transactions in this view.
    pub total_transactions: usize,
    /// Number of transactions with outcome [`ModHotReloadTransactionOutcome::Committed`].
    pub committed_transactions: usize,
    /// Number of transactions with outcome [`ModHotReloadTransactionOutcome::RolledBack`].
    pub rolled_back_transactions: usize,
    /// Number of transactions with outcome [`ModHotReloadTransactionOutcome::Blocked`].
    pub blocked_transactions: usize,
    /// Number of transactions blocked specifically due to cold-restart requirements.
    pub cold_restart_blocked_transactions: usize,
    /// Number of rolled-back transactions where the checkpoint was successfully restored.
    pub checkpoint_restored_count: usize,
    /// Number of rolled-back transactions where checkpoint restoration failed.
    pub checkpoint_restore_failed_count: usize,
    /// Sum of committed assets across all transactions in this view.
    pub total_committed_assets: usize,
    /// Sum of restored baseline assets across all rolled-back transactions.
    pub total_rolled_back_assets: usize,
    /// Sum of removed newly added asset paths across all rolled-back transactions.
    pub total_removed_added_paths: usize,
    /// Transaction counts keyed by canonical outcome label (`"blocked"`, `"committed"`, `"rolled_back"`).
    pub outcome_counts: BTreeMap<String, usize>,
    /// Transaction counts keyed by canonical reason code label (only observed codes).
    pub reason_code_counts: BTreeMap<String, usize>,
}

/// Aggregate summary metrics computed deterministically for a [`ModHotReloadPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPanelSummary {
    /// Strategy of the active hot-reload plan, if any.
    pub active_strategy: Option<ModHotReloadStrategy>,
    /// Whether the active plan is hot-reloadable (or `true` when no plan requires cold restart).
    pub hot_reloadable: bool,
    /// Whether the active plan requires a cold restart.
    pub requires_cold_restart: bool,
    /// Number of trigger events in `trigger_events`.
    pub trigger_event_count: usize,
    /// Number of directly triggered Mods in `affected_mods`.
    pub direct_mod_count: usize,
    /// Number of transitively impacted downstream Mods in `affected_mods`.
    pub transitive_mod_count: usize,
    /// Total number of Mods in `affected_mods`.
    pub total_affected_mod_count: usize,
    /// Total number of invalidated assets in `invalidation_assets`.
    pub invalidation_asset_count: usize,
    /// Total number of shadowed change events in `shadowed_events`.
    pub shadowed_event_count: usize,
    /// Total number of cold-restart reasons in `cold_restart_reasons`.
    pub cold_restart_reason_count: usize,
    /// Invalidated asset counts keyed by canonical [`AssetInvalidationReason`] label.
    pub invalidation_reason_counts: BTreeMap<String, usize>,
    /// Aggregated transaction outcome and rollback statistics.
    pub rollback_stats: ModHotReloadRollbackStats,
    /// Highest severity observed across active strategy, invalidations, and transactions.
    pub highest_severity: Option<ModConflictSeverity>,
    /// Canonical health status (`"clean"`, `"advisory"`, `"warning"`, or `"error"`).
    pub health_status: String,
    /// Compact deterministic one-line status summary.
    pub one_line_summary: String,
}

/// Filter criteria for querying a deterministic sub-view of [`ModHotReloadPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPanelFilter {
    /// Exact Mod ID allow-list (empty means all Mods).
    pub mod_ids: BTreeSet<ModId>,
    /// Case-insensitive Mod ID or mount ID prefix filter.
    pub mod_id_prefix: Option<String>,
    /// Transaction outcome allow-list (empty means all outcomes).
    pub transaction_outcomes: BTreeSet<ModHotReloadTransactionOutcome>,
    /// Mod impact category allow-list (`Direct`, `TransitiveDependent`; empty means all).
    pub impact_kinds: BTreeSet<ModImpactKind>,
    /// Asset invalidation reason allow-list (empty means all reasons).
    pub invalidation_reasons: BTreeSet<AssetInvalidationReason>,
    /// Transaction reason code allow-list (empty means all reason codes).
    pub reason_codes: BTreeSet<ModHotReloadReasonCode>,
    /// Reload strategy allow-list for transactions (empty means all strategies).
    pub strategies: BTreeSet<ModHotReloadStrategy>,
    /// Normalized virtual asset path prefix filter.
    pub asset_path_prefix: Option<String>,
    /// Keep only non-committed (`RolledBack` or `Blocked`) transactions.
    pub only_non_committed_transactions: bool,
    /// Deterministic sort order for `transactions`.
    pub sort_order: ModHotReloadSortOrder,
}

impl ModHotReloadPanelFilter {
    /// Creates an empty filter that retains all records in default order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an exact Mod ID to the allow-list.
    #[must_use]
    pub fn with_mod_id(mut self, mod_id: ModId) -> Self {
        self.mod_ids.insert(mod_id);
        self
    }

    /// Sets a case-insensitive Mod ID or mount ID prefix filter.
    #[must_use]
    pub fn with_mod_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mod_id_prefix = Some(prefix.into());
        self
    }

    /// Adds a transaction outcome to the allow-list.
    #[must_use]
    pub fn with_transaction_outcome(mut self, outcome: ModHotReloadTransactionOutcome) -> Self {
        self.transaction_outcomes.insert(outcome);
        self
    }

    /// Adds a Mod impact kind to the allow-list.
    #[must_use]
    pub fn with_impact_kind(mut self, impact_kind: ModImpactKind) -> Self {
        self.impact_kinds.insert(impact_kind);
        self
    }

    /// Adds an asset invalidation reason to the allow-list.
    #[must_use]
    pub fn with_invalidation_reason(mut self, reason: AssetInvalidationReason) -> Self {
        self.invalidation_reasons.insert(reason);
        self
    }

    /// Adds a transaction reason code to the allow-list.
    #[must_use]
    pub fn with_reason_code(mut self, reason_code: ModHotReloadReasonCode) -> Self {
        self.reason_codes.insert(reason_code);
        self
    }

    /// Adds a reload strategy to the transaction allow-list.
    #[must_use]
    pub fn with_strategy(mut self, strategy: ModHotReloadStrategy) -> Self {
        self.strategies.insert(strategy);
        self
    }

    /// Sets a virtual asset path prefix filter.
    #[must_use]
    pub fn with_asset_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.asset_path_prefix = Some(prefix.into());
        self
    }

    /// Toggles filtering to only non-committed (`RolledBack` or `Blocked`) transactions.
    #[must_use]
    pub const fn with_only_non_committed_transactions(mut self, only_non_committed: bool) -> Self {
        self.only_non_committed_transactions = only_non_committed;
        self
    }

    /// Sets the deterministic sort order for transaction history rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModHotReloadSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` if no filtering predicates are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mod_ids.is_empty()
            && self.normalized_mod_id_prefix().is_none()
            && self.transaction_outcomes.is_empty()
            && self.impact_kinds.is_empty()
            && self.invalidation_reasons.is_empty()
            && self.reason_codes.is_empty()
            && self.strategies.is_empty()
            && self.normalized_asset_path_prefix().is_none()
            && !self.only_non_committed_transactions
    }

    fn normalized_mod_id_prefix(&self) -> Option<String> {
        self.mod_id_prefix
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn normalized_asset_path_prefix(&self) -> Option<String> {
        self.asset_path_prefix
            .as_deref()
            .map(normalize_filter_prefix)
            .filter(|s| !s.is_empty())
    }

    fn matches_single_mod_id(&self, mod_id: &ModId) -> bool {
        if !self.mod_ids.is_empty() && !self.mod_ids.contains(mod_id) {
            return false;
        }
        if let Some(prefix) = self.normalized_mod_id_prefix()
            && !mod_id.as_str().to_ascii_lowercase().starts_with(&prefix)
        {
            return false;
        }
        true
    }

    fn matches_any_mod_or_mount(&self, mod_ids: &[&ModId], mount_ids: &[&str]) -> bool {
        if !self.mod_ids.is_empty() && !mod_ids.iter().any(|id| self.mod_ids.contains(*id)) {
            return false;
        }
        if let Some(prefix) = self.normalized_mod_id_prefix() {
            let matched = mod_ids
                .iter()
                .any(|id| id.as_str().to_ascii_lowercase().starts_with(&prefix))
                || mount_ids
                    .iter()
                    .any(|m| m.to_ascii_lowercase().starts_with(&prefix));
            if !matched {
                return false;
            }
        }
        true
    }

    fn matches_impact_kind(&self, impact_kind: ModImpactKind) -> bool {
        self.impact_kinds.is_empty() || self.impact_kinds.contains(&impact_kind)
    }

    fn matches_invalidation_reason(&self, reason: AssetInvalidationReason) -> bool {
        self.invalidation_reasons.is_empty() || self.invalidation_reasons.contains(&reason)
    }

    fn matches_transaction_outcome(&self, outcome: ModHotReloadTransactionOutcome) -> bool {
        if self.only_non_committed_transactions && outcome.is_committed() {
            return false;
        }
        self.transaction_outcomes.is_empty() || self.transaction_outcomes.contains(&outcome)
    }

    fn matches_reason_code(&self, reason_code: ModHotReloadReasonCode) -> bool {
        self.reason_codes.is_empty() || self.reason_codes.contains(&reason_code)
    }

    fn matches_strategy(&self, strategy: ModHotReloadStrategy) -> bool {
        self.strategies.is_empty() || self.strategies.contains(&strategy)
    }
}

/// Strongly-typed, read-only Mod hot-reload impact closure and transaction history snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPanelSnapshot {
    /// Schema version (always [`MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Lowercase hex `blake3` digest of the active [`ModHotReloadPlan`], if provided.
    pub active_plan_digest_blake3: Option<String>,
    /// Strategy of the active [`ModHotReloadPlan`], if provided.
    pub active_strategy: Option<ModHotReloadStrategy>,
    /// Rollback checkpoint baseline summary of the active plan, if provided.
    pub rollback_checkpoint: Option<HotReloadCheckpointView>,
    /// Normalized triggering change events from the active plan, sorted deterministically.
    pub trigger_events: Vec<HotReloadTriggerEventEntry>,
    /// Direct and transitive affected Mods in the active impact closure, sorted deterministically.
    pub affected_mods: Vec<HotReloadAffectedModEntry>,
    /// Cascading invalidated assets in the active impact closure, sorted deterministically.
    pub invalidation_assets: Vec<HotReloadInvalidationAssetEntry>,
    /// Change events shadowed by higher-priority mounts, sorted deterministically.
    pub shadowed_events: Vec<HotReloadShadowedEventEntry>,
    /// Cold-restart blocking reasons from the active plan, sorted deterministically.
    pub cold_restart_reasons: Vec<HotReloadColdRestartEntry>,
    /// Historical hot-reload transactions, sorted deterministically.
    pub transactions: Vec<HotReloadTransactionEntry>,
    /// Aggregate summary and rollback metrics.
    pub summary: ModHotReloadPanelSummary,
    /// Domain-separated lowercase hex `blake3` state digest.
    pub state_hash_blake3: String,
}

/// Change in an affected Mod's impact classification or depth between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadModImpactChange {
    /// Canonical Mod identifier.
    pub mod_id: ModId,
    /// Previous impact kind.
    pub before_impact_kind: ModImpactKind,
    /// New impact kind.
    pub after_impact_kind: ModImpactKind,
    /// Previous dependency depth.
    pub before_depth: usize,
    /// New dependency depth.
    pub after_depth: usize,
}

/// Change in a recorded transaction's outcome, reason code, or rollback count between snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotReloadTransactionStatusChange {
    /// Transaction identifier.
    pub tx_id: u64,
    /// Previous transaction outcome.
    pub before_outcome: ModHotReloadTransactionOutcome,
    /// New transaction outcome.
    pub after_outcome: ModHotReloadTransactionOutcome,
    /// Previous structured reason code.
    pub before_reason_code: ModHotReloadReasonCode,
    /// New structured reason code.
    pub after_reason_code: ModHotReloadReasonCode,
    /// Previous rolled-back asset count.
    pub before_rolled_back_assets: usize,
    /// New rolled-back asset count.
    pub after_rolled_back_assets: usize,
}

/// Deterministic difference report between two [`ModHotReloadPanelSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPanelDiff {
    /// State hash of the `before` snapshot.
    pub before_state_hash: String,
    /// State hash of the `after` snapshot.
    pub after_state_hash: String,
    /// Whether the canonical state hash changed.
    pub state_hash_changed: bool,
    /// Active reload strategy in `before`.
    pub before_strategy: Option<ModHotReloadStrategy>,
    /// Active reload strategy in `after`.
    pub after_strategy: Option<ModHotReloadStrategy>,
    /// Whether the active reload strategy changed.
    pub strategy_changed: bool,
    /// Mod IDs newly added to the impact closure in `after`, sorted ascending.
    pub added_affected_mods: Vec<ModId>,
    /// Mod IDs removed from the impact closure since `before`, sorted ascending.
    pub removed_affected_mods: Vec<ModId>,
    /// Affected Mods whose impact kind or depth changed, sorted by Mod ID ascending.
    pub changed_affected_mods: Vec<HotReloadModImpactChange>,
    /// Virtual asset paths newly added to `invalidation_assets`, sorted ascending.
    pub added_invalidation_paths: Vec<String>,
    /// Virtual asset paths removed from `invalidation_assets`, sorted ascending.
    pub removed_invalidation_paths: Vec<String>,
    /// Virtual asset paths whose invalidation reason, owner, or depth changed, sorted ascending.
    pub changed_invalidation_paths: Vec<String>,
    /// Shadowed virtual asset paths newly added in `after`, sorted ascending.
    pub added_shadowed_paths: Vec<String>,
    /// Shadowed virtual asset paths removed since `before`, sorted ascending.
    pub removed_shadowed_paths: Vec<String>,
    /// Mod IDs newly present in `cold_restart_reasons`, sorted ascending.
    pub added_cold_restart_mods: Vec<ModId>,
    /// Mod IDs removed from `cold_restart_reasons`, sorted ascending.
    pub removed_cold_restart_mods: Vec<ModId>,
    /// Transaction IDs newly recorded in `after`, sorted ascending.
    pub added_transaction_ids: Vec<u64>,
    /// Transaction IDs removed since `before`, sorted ascending.
    pub removed_transaction_ids: Vec<u64>,
    /// Transactions whose outcome, reason code, or rollback count changed, sorted by `tx_id` ascending.
    pub changed_transactions: Vec<HotReloadTransactionStatusChange>,
    /// Signed delta in committed transaction count (`after - before`).
    pub committed_tx_delta: i64,
    /// Signed delta in rolled-back transaction count (`after - before`).
    pub rolled_back_tx_delta: i64,
    /// Signed delta in blocked transaction count (`after - before`).
    pub blocked_tx_delta: i64,
    /// Signed delta in total rolled-back assets (`after - before`).
    pub rolled_back_asset_delta: i64,
}

impl ModHotReloadPanelDiff {
    /// Returns `true` if no structural or state-hash differences were detected.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.state_hash_changed
            && !self.strategy_changed
            && self.added_affected_mods.is_empty()
            && self.removed_affected_mods.is_empty()
            && self.changed_affected_mods.is_empty()
            && self.added_invalidation_paths.is_empty()
            && self.removed_invalidation_paths.is_empty()
            && self.changed_invalidation_paths.is_empty()
            && self.added_shadowed_paths.is_empty()
            && self.removed_shadowed_paths.is_empty()
            && self.added_cold_restart_mods.is_empty()
            && self.removed_cold_restart_mods.is_empty()
            && self.added_transaction_ids.is_empty()
            && self.removed_transaction_ids.is_empty()
            && self.changed_transactions.is_empty()
            && self.committed_tx_delta == 0
            && self.rolled_back_tx_delta == 0
            && self.blocked_tx_delta == 0
            && self.rolled_back_asset_delta == 0
    }

    /// Serializes this diff into `out` as pretty LF-terminated deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_pretty_lf_json_into(self, out)
    }

    /// Serializes this diff to a pretty LF-terminated deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(512);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serializes this diff into `out` as compact single-line deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_compact_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_compact_json_into(self, out)
    }

    /// Serializes this diff to a compact single-line deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_compact_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(512);
        self.to_compact_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserializes a diff report from JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Deserialization`] if the JSON input is malformed.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }
}

impl ModHotReloadPanelSnapshot {
    /// Builds a canonical [`ModHotReloadPanelSnapshot`] from the given plan and transaction history.
    #[must_use]
    pub fn from_input(input: ModHotReloadPanelInput<'_>) -> Self {
        let mut active_plan_digest_blake3 = None;
        let mut active_strategy = None;
        let mut rollback_checkpoint = None;
        let mut trigger_events = Vec::new();
        let mut affected_mods = Vec::new();
        let mut invalidation_assets = Vec::new();
        let mut shadowed_events = Vec::new();
        let mut cold_restart_reasons = Vec::new();

        if let Some(plan) = input.active_plan {
            active_plan_digest_blake3 = Some(plan.plan_digest_hex());
            active_strategy = Some(plan.strategy);

            let mut guarded_mods: Vec<ModId> = plan.rollback_checkpoint.guarded_mods.clone();
            guarded_mods.sort();
            guarded_mods.dedup();

            let mut newly_added_paths: Vec<String> = plan
                .rollback_checkpoint
                .newly_added_paths
                .iter()
                .map(|path| normalize_panel_path(path))
                .filter(|path| !path.is_empty())
                .collect();
            newly_added_paths.sort();
            newly_added_paths.dedup();

            rollback_checkpoint = Some(HotReloadCheckpointView {
                schema_version: plan.rollback_checkpoint.schema_version,
                baseline_load_plan_digest_blake3: encode_lower_hex(
                    &plan.rollback_checkpoint.baseline_load_plan_digest_blake3,
                ),
                baseline_overlay_digest_blake3: encode_lower_hex(
                    &plan.rollback_checkpoint.baseline_overlay_digest_blake3,
                ),
                checkpoint_digest_blake3: plan.rollback_checkpoint.checkpoint_digest_hex(),
                guarded_mods,
                asset_baseline_count: plan.rollback_checkpoint.asset_baselines.len(),
                newly_added_paths,
            });

            trigger_events = plan
                .normalized_events
                .iter()
                .map(|event| HotReloadTriggerEventEntry {
                    mod_id: event.mod_id.clone(),
                    kind: event.kind,
                    virtual_path: event
                        .virtual_path
                        .as_deref()
                        .map(normalize_panel_path)
                        .filter(|p| !p.is_empty()),
                    config_key_path: trim_non_empty(event.config_key_path.as_deref()),
                    new_content_blake3: trim_non_empty(event.new_content_blake3.as_deref()),
                    reason: trim_non_empty(event.reason.as_deref()),
                })
                .collect();
            trigger_events.sort();
            trigger_events.dedup();

            let mut affected_map: BTreeMap<ModId, HotReloadAffectedModEntry> = BTreeMap::new();
            for record in &plan.affected_mods {
                let mut triggered_by = record.triggered_by.clone();
                triggered_by.sort();
                triggered_by.dedup();

                let mut event_kinds = record.event_kinds.clone();
                event_kinds.sort();
                event_kinds.dedup();

                affected_map
                    .entry(record.mod_id.clone())
                    .and_modify(|existing| {
                        existing.depth = existing.depth.min(record.depth);
                        if record.impact_kind == ModImpactKind::Direct {
                            existing.impact_kind = ModImpactKind::Direct;
                        }
                        if existing.version.is_none() {
                            existing.version = record.version.clone();
                        }
                        if existing.load_index.is_none() {
                            existing.load_index = record.load_index;
                        }
                        existing.triggered_by.extend(triggered_by.iter().cloned());
                        existing.triggered_by.sort();
                        existing.triggered_by.dedup();
                        existing.event_kinds.extend(event_kinds.iter().copied());
                        existing.event_kinds.sort();
                        existing.event_kinds.dedup();
                    })
                    .or_insert_with(|| HotReloadAffectedModEntry {
                        mod_id: record.mod_id.clone(),
                        version: record.version.clone(),
                        load_index: record.load_index,
                        depth: record.depth,
                        impact_kind: record.impact_kind,
                        triggered_by,
                        event_kinds,
                        invalidated_asset_count: 0,
                        shadowed_event_count: 0,
                        cold_restart_reason_count: 0,
                        transaction_count: 0,
                        rollback_count: 0,
                        blocked_count: 0,
                    });
            }
            affected_mods = affected_map.into_values().collect();
            affected_mods.sort_by(compare_affected_mods);

            let mut inv_map: BTreeMap<String, HotReloadInvalidationAssetEntry> = BTreeMap::new();
            for asset in &plan.invalidation_assets {
                let path = normalize_panel_path(&asset.path);
                if path.is_empty() {
                    continue;
                }
                let candidate = HotReloadInvalidationAssetEntry {
                    path: path.clone(),
                    owner_mod_id: asset.owner_mod_id.clone(),
                    owner_mount_id: trim_non_empty(asset.owner_mount_id.as_deref()),
                    reason: asset.reason,
                    severity: classify_invalidation_reason_severity(asset.reason),
                    dependency_depth: asset.dependency_depth,
                    previous_content_blake3: trim_non_empty(
                        asset.previous_content_blake3.as_deref(),
                    ),
                    previous_byte_len: asset.previous_byte_len,
                };
                inv_map
                    .entry(path)
                    .and_modify(|existing| {
                        let cand_key = (
                            candidate.severity,
                            std::cmp::Reverse(candidate.dependency_depth),
                        );
                        let exist_key = (
                            existing.severity,
                            std::cmp::Reverse(existing.dependency_depth),
                        );
                        if cand_key > exist_key {
                            *existing = candidate.clone();
                        }
                    })
                    .or_insert(candidate);
            }
            invalidation_assets = inv_map.into_values().collect();
            invalidation_assets.sort_by(compare_invalidation_assets);

            shadowed_events = plan
                .shadowed_events
                .iter()
                .map(|shadowed| HotReloadShadowedEventEntry {
                    mod_id: shadowed.mod_id.clone(),
                    path: normalize_panel_path(&shadowed.path),
                    winning_mount_id: shadowed.winning_mount_id.trim().to_owned(),
                    winning_mod_id: shadowed.winning_mod_id.clone(),
                    winning_priority: shadowed.winning_priority,
                })
                .collect();
            shadowed_events.sort();
            shadowed_events.dedup();

            cold_restart_reasons = plan
                .cold_restart_reasons
                .iter()
                .map(|reason| HotReloadColdRestartEntry {
                    mod_id: reason.mod_id.clone(),
                    kind: reason.kind,
                    message: reason.message.trim().to_owned(),
                })
                .collect();
            cold_restart_reasons.sort();
            cold_restart_reasons.dedup();
        }

        let mut tx_by_id: BTreeMap<u64, HotReloadTransactionEntry> = BTreeMap::new();
        for raw_tx in input.transactions {
            let entry = normalize_transaction_input(raw_tx);
            tx_by_id
                .entry(entry.tx_id)
                .and_modify(|existing| {
                    if compare_transaction_tiebreak(&entry, existing) == Ordering::Greater {
                        *existing = entry.clone();
                    }
                })
                .or_insert(entry);
        }
        let mut transactions: Vec<HotReloadTransactionEntry> = tx_by_id.into_values().collect();
        sort_transactions(&mut transactions, ModHotReloadSortOrder::default());

        let mut snapshot = Self {
            schema_version: MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION,
            active_plan_digest_blake3,
            active_strategy,
            rollback_checkpoint,
            trigger_events,
            affected_mods,
            invalidation_assets,
            shadowed_events,
            cold_restart_reasons,
            transactions,
            summary: empty_summary(),
            state_hash_blake3: String::new(),
        };
        snapshot.recompute_mod_metrics();
        snapshot.recompute_summary_and_hash();
        snapshot
    }

    /// Returns a deterministically filtered and re-hashed sub-view of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModHotReloadPanelFilter) -> Self {
        let asset_prefix = filter.normalized_asset_path_prefix();

        let original_impact_by_mod: BTreeMap<ModId, ModImpactKind> = self
            .affected_mods
            .iter()
            .map(|entry| (entry.mod_id.clone(), entry.impact_kind))
            .collect();

        let mut affected_mods: Vec<HotReloadAffectedModEntry> = self
            .affected_mods
            .iter()
            .filter(|entry| {
                filter.matches_single_mod_id(&entry.mod_id)
                    && filter.matches_impact_kind(entry.impact_kind)
            })
            .cloned()
            .collect();
        affected_mods.sort_by(compare_affected_mods);

        let mut trigger_events: Vec<HotReloadTriggerEventEntry> = self
            .trigger_events
            .iter()
            .filter(|event| {
                if !filter.matches_impact_kind(ModImpactKind::Direct) {
                    return false;
                }
                if !filter.matches_single_mod_id(&event.mod_id) {
                    return false;
                }
                if let Some(prefix) = &asset_prefix {
                    match &event.virtual_path {
                        Some(path) if matches_virtual_path_prefix(path, prefix) => {}
                        _ => return false,
                    }
                }
                true
            })
            .cloned()
            .collect();
        trigger_events.sort();

        let mut invalidation_assets: Vec<HotReloadInvalidationAssetEntry> = self
            .invalidation_assets
            .iter()
            .filter(|asset| {
                if !filter.matches_invalidation_reason(asset.reason) {
                    return false;
                }
                let mod_refs: Vec<&ModId> = asset.owner_mod_id.iter().collect();
                let mount_refs: Vec<&str> = asset
                    .owner_mount_id
                    .as_deref()
                    .into_iter()
                    .collect();
                if !filter.matches_any_mod_or_mount(&mod_refs, &mount_refs) {
                    return false;
                }
                if !filter.impact_kinds.is_empty() {
                    let inferred_impact = asset
                        .owner_mod_id
                        .as_ref()
                        .and_then(|id| original_impact_by_mod.get(id).copied())
                        .unwrap_or(match asset.reason {
                            AssetInvalidationReason::UpstreamModCascade => {
                                ModImpactKind::TransitiveDependent
                            }
                            AssetInvalidationReason::DirectAssetChange
                            | AssetInvalidationReason::ConfigPatchCascade
                            | AssetInvalidationReason::TopologyChangeInvalidation => {
                                ModImpactKind::Direct
                            }
                        });
                    if !filter.matches_impact_kind(inferred_impact) {
                        return false;
                    }
                }
                if let Some(prefix) = &asset_prefix
                    && !matches_virtual_path_prefix(&asset.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        invalidation_assets.sort_by(compare_invalidation_assets);

        let mut shadowed_events: Vec<HotReloadShadowedEventEntry> = self
            .shadowed_events
            .iter()
            .filter(|shadowed| {
                let mut mod_refs: Vec<&ModId> = vec![&shadowed.mod_id];
                if let Some(win) = &shadowed.winning_mod_id {
                    mod_refs.push(win);
                }
                let mount_refs = [shadowed.winning_mount_id.as_str()];
                if !filter.matches_any_mod_or_mount(&mod_refs, &mount_refs) {
                    return false;
                }
                if let Some(prefix) = &asset_prefix
                    && !matches_virtual_path_prefix(&shadowed.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        shadowed_events.sort();

        let mut cold_restart_reasons: Vec<HotReloadColdRestartEntry> = self
            .cold_restart_reasons
            .iter()
            .filter(|reason| {
                filter.matches_single_mod_id(&reason.mod_id)
                    && filter.matches_impact_kind(ModImpactKind::Direct)
            })
            .cloned()
            .collect();
        cold_restart_reasons.sort();

        let mut transactions: Vec<HotReloadTransactionEntry> = self
            .transactions
            .iter()
            .filter(|tx| {
                if !filter.matches_transaction_outcome(tx.outcome) {
                    return false;
                }
                if !filter.matches_reason_code(tx.reason_code) {
                    return false;
                }
                if !filter.matches_strategy(tx.strategy) {
                    return false;
                }
                let mut mod_refs: Vec<&ModId> =
                    Vec::with_capacity(tx.trigger_mods.len() + tx.affected_mods.len());
                mod_refs.extend(tx.trigger_mods.iter());
                mod_refs.extend(tx.affected_mods.iter());
                if !filter.matches_any_mod_or_mount(&mod_refs, &[]) {
                    return false;
                }
                if !filter.impact_kinds.is_empty() {
                    let trigger_set: BTreeSet<&ModId> = tx.trigger_mods.iter().collect();
                    let has_direct = !tx.trigger_mods.is_empty();
                    let has_transitive = tx
                        .affected_mods
                        .iter()
                        .any(|id| !trigger_set.contains(id));
                    let matches_impact = (filter.impact_kinds.contains(&ModImpactKind::Direct)
                        && has_direct)
                        || (filter
                            .impact_kinds
                            .contains(&ModImpactKind::TransitiveDependent)
                            && has_transitive);
                    if !matches_impact {
                        return false;
                    }
                }
                if let Some(prefix) = &asset_prefix {
                    let matched_path = tx
                        .invalidated_paths
                        .iter()
                        .chain(tx.shadowed_paths.iter())
                        .any(|p| matches_virtual_path_prefix(p, prefix));
                    if !matched_path {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        sort_transactions(&mut transactions, filter.sort_order);

        let mut out = Self {
            schema_version: self.schema_version,
            active_plan_digest_blake3: self.active_plan_digest_blake3.clone(),
            active_strategy: self.active_strategy,
            rollback_checkpoint: self.rollback_checkpoint.clone(),
            trigger_events,
            affected_mods,
            invalidation_assets,
            shadowed_events,
            cold_restart_reasons,
            transactions,
            summary: empty_summary(),
            state_hash_blake3: String::new(),
        };
        out.recompute_mod_metrics();
        out.recompute_summary_and_hash();
        out
    }

    /// Looks up an affected Mod entry by exact Mod ID.
    #[must_use]
    pub fn affected_mod(&self, mod_id: &ModId) -> Option<&HotReloadAffectedModEntry> {
        self.affected_mods
            .iter()
            .find(|entry| &entry.mod_id == mod_id)
    }

    /// Looks up a transaction entry by exact transaction ID.
    #[must_use]
    pub fn transaction_by_id(&self, tx_id: u64) -> Option<&HotReloadTransactionEntry> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id)
    }

    /// Returns all invalidated assets under the given virtual asset path prefix.
    #[must_use]
    pub fn invalidations_under_prefix(
        &self,
        raw_prefix: &str,
    ) -> Vec<&HotReloadInvalidationAssetEntry> {
        let prefix = normalize_filter_prefix(raw_prefix);
        self.invalidation_assets
            .iter()
            .filter(|entry| prefix.is_empty() || matches_virtual_path_prefix(&entry.path, &prefix))
            .collect()
    }

    /// Returns all transactions involving `mod_id` in the snapshot's canonical order.
    #[must_use]
    pub fn transactions_for_mod(&self, mod_id: &ModId) -> Vec<&HotReloadTransactionEntry> {
        self.transactions
            .iter()
            .filter(|tx| {
                tx.trigger_mods.contains(mod_id) || tx.affected_mods.contains(mod_id)
            })
            .collect()
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for clipboard or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "Mod Hot-Reload Closure & Transaction Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_plan_digest_blake3: {}",
            self.active_plan_digest_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "active_strategy: {}",
            self.active_strategy
                .map_or("-", ModHotReloadStrategy::as_str)
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for affected in &self.affected_mods {
            let _ = writeln!(
                out,
                "mod [{}] {} depth={} assets={} shadowed={} cold={} tx={} rollback={} blocked={}",
                affected.impact_kind.as_str(),
                affected.mod_id,
                affected.depth,
                affected.invalidated_asset_count,
                affected.shadowed_event_count,
                affected.cold_restart_reason_count,
                affected.transaction_count,
                affected.rollback_count,
                affected.blocked_count
            );
        }
        for asset in &self.invalidation_assets {
            let _ = writeln!(
                out,
                "invalidation [{}] {} reason={} owner={} depth={}",
                asset.severity.as_str(),
                asset.path,
                asset.reason.as_str(),
                asset.owner_mod_id.as_ref().map_or("-", ModId::as_str),
                asset.dependency_depth
            );
        }
        for tx in &self.transactions {
            let _ = writeln!(
                out,
                "tx #{} seq={} [{}] strategy={} reason={} committed={} rolled_back={} removed_added={} checkpoint_restored={}",
                tx.tx_id,
                tx.sequence,
                tx.outcome.as_str(),
                tx.strategy.as_str(),
                tx.reason_code.as_str(),
                tx.committed_asset_count,
                tx.rolled_back_asset_count,
                tx.removed_added_path_count,
                tx.checkpoint_restored
            );
        }
        out
    }

    /// Computes the domain-separated `blake3` state digest using a caller-provided scratch buffer.
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        encode_panel_canonical_bytes_into(self, scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// Computes the domain-separated `blake3` state digest of this snapshot.
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// Returns the lowercase hex-encoded `blake3` state digest.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        self.state_hash_blake3.clone()
    }

    /// Serializes this snapshot into `out` as pretty LF-terminated deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_pretty_lf_json_into(self, out)
    }

    /// Serializes this snapshot to a pretty LF-terminated deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(1024);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serializes this snapshot into `out` as compact single-line deterministic JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_compact_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_compact_json_into(self, out)
    }

    /// Serializes this snapshot to a compact single-line deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization or UTF-8 conversion fails.
    pub fn to_compact_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(1024);
        self.to_compact_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserializes a snapshot from JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Deserialization`] if the JSON input is malformed.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    fn recompute_mod_metrics(&mut self) {
        let mut per_mod: BTreeMap<ModId, (usize, usize, usize, usize, usize, usize)> =
            BTreeMap::new();

        for asset in &self.invalidation_assets {
            if let Some(mod_id) = &asset.owner_mod_id {
                let entry = per_mod.entry(mod_id.clone()).or_default();
                entry.0 = entry.0.saturating_add(1);
            }
        }
        for shadowed in &self.shadowed_events {
            let entry = per_mod.entry(shadowed.mod_id.clone()).or_default();
            entry.1 = entry.1.saturating_add(1);
        }
        for cold in &self.cold_restart_reasons {
            let entry = per_mod.entry(cold.mod_id.clone()).or_default();
            entry.2 = entry.2.saturating_add(1);
        }
        for tx in &self.transactions {
            let mut involved: BTreeSet<&ModId> = BTreeSet::new();
            involved.extend(tx.trigger_mods.iter());
            involved.extend(tx.affected_mods.iter());
            for mod_id in involved {
                let entry = per_mod.entry(mod_id.clone()).or_default();
                entry.3 = entry.3.saturating_add(1);
                match tx.outcome {
                    ModHotReloadTransactionOutcome::RolledBack => {
                        entry.4 = entry.4.saturating_add(1);
                    }
                    ModHotReloadTransactionOutcome::Blocked => {
                        entry.5 = entry.5.saturating_add(1);
                    }
                    ModHotReloadTransactionOutcome::Committed => {}
                }
            }
        }

        for affected in &mut self.affected_mods {
            if let Some(&(inv, shadowed, cold, tx_cnt, rb_cnt, blk_cnt)) =
                per_mod.get(&affected.mod_id)
            {
                affected.invalidated_asset_count = inv;
                affected.shadowed_event_count = shadowed;
                affected.cold_restart_reason_count = cold;
                affected.transaction_count = tx_cnt;
                affected.rollback_count = rb_cnt;
                affected.blocked_count = blk_cnt;
            } else {
                affected.invalidated_asset_count = 0;
                affected.shadowed_event_count = 0;
                affected.cold_restart_reason_count = 0;
                affected.transaction_count = 0;
                affected.rollback_count = 0;
                affected.blocked_count = 0;
            }
        }
    }

    fn recompute_summary_and_hash(&mut self) {
        let mut highest_severity: Option<ModConflictSeverity> = None;

        if let Some(strategy) = self.active_strategy {
            bump_max_severity(
                &mut highest_severity,
                classify_hot_reload_strategy_severity(strategy),
            );
        }
        if !self.cold_restart_reasons.is_empty() {
            bump_max_severity(&mut highest_severity, ModConflictSeverity::Error);
        }

        let mut direct_mod_count = 0usize;
        let mut transitive_mod_count = 0usize;
        for affected in &self.affected_mods {
            match affected.impact_kind {
                ModImpactKind::Direct => direct_mod_count = direct_mod_count.saturating_add(1),
                ModImpactKind::TransitiveDependent => {
                    transitive_mod_count = transitive_mod_count.saturating_add(1);
                }
            }
        }

        let mut invalidation_reason_counts: BTreeMap<String, usize> = BTreeMap::new();
        for asset in &self.invalidation_assets {
            *invalidation_reason_counts
                .entry(asset.reason.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, asset.severity);
        }

        let mut outcome_counts: BTreeMap<String, usize> = BTreeMap::new();
        outcome_counts.insert(
            String::from(ModHotReloadTransactionOutcome::Blocked.as_str()),
            0,
        );
        outcome_counts.insert(
            String::from(ModHotReloadTransactionOutcome::Committed.as_str()),
            0,
        );
        outcome_counts.insert(
            String::from(ModHotReloadTransactionOutcome::RolledBack.as_str()),
            0,
        );

        let mut reason_code_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut committed_transactions = 0usize;
        let mut rolled_back_transactions = 0usize;
        let mut blocked_transactions = 0usize;
        let mut cold_restart_blocked_transactions = 0usize;
        let mut checkpoint_restored_count = 0usize;
        let mut checkpoint_restore_failed_count = 0usize;
        let mut total_committed_assets = 0usize;
        let mut total_rolled_back_assets = 0usize;
        let mut total_removed_added_paths = 0usize;

        for tx in &self.transactions {
            *outcome_counts
                .entry(tx.outcome.as_str().to_owned())
                .or_insert(0) += 1;
            *reason_code_counts
                .entry(tx.reason_code.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, tx.severity);

            match tx.outcome {
                ModHotReloadTransactionOutcome::Committed => {
                    committed_transactions = committed_transactions.saturating_add(1);
                }
                ModHotReloadTransactionOutcome::RolledBack => {
                    rolled_back_transactions = rolled_back_transactions.saturating_add(1);
                    if tx.checkpoint_restored {
                        checkpoint_restored_count = checkpoint_restored_count.saturating_add(1);
                    } else {
                        checkpoint_restore_failed_count =
                            checkpoint_restore_failed_count.saturating_add(1);
                    }
                }
                ModHotReloadTransactionOutcome::Blocked => {
                    blocked_transactions = blocked_transactions.saturating_add(1);
                    if tx.reason_code == ModHotReloadReasonCode::ColdRestartRequired
                        || tx.strategy.requires_cold_restart()
                    {
                        cold_restart_blocked_transactions =
                            cold_restart_blocked_transactions.saturating_add(1);
                    }
                }
            }
            total_committed_assets =
                total_committed_assets.saturating_add(tx.committed_asset_count);
            total_rolled_back_assets =
                total_rolled_back_assets.saturating_add(tx.rolled_back_asset_count);
            total_removed_added_paths =
                total_removed_added_paths.saturating_add(tx.removed_added_path_count);
        }

        let requires_cold_restart = self
            .active_strategy
            .is_some_and(ModHotReloadStrategy::requires_cold_restart)
            || !self.cold_restart_reasons.is_empty();
        let hot_reloadable = !requires_cold_restart;

        let health_status = match highest_severity {
            None => String::from("clean"),
            Some(ModConflictSeverity::Info) => String::from("advisory"),
            Some(ModConflictSeverity::Warning) => String::from("warning"),
            Some(ModConflictSeverity::Error) => String::from("error"),
        };

        let rollback_stats = ModHotReloadRollbackStats {
            total_transactions: self.transactions.len(),
            committed_transactions,
            rolled_back_transactions,
            blocked_transactions,
            cold_restart_blocked_transactions,
            checkpoint_restored_count,
            checkpoint_restore_failed_count,
            total_committed_assets,
            total_rolled_back_assets,
            total_removed_added_paths,
            outcome_counts,
            reason_code_counts,
        };

        let one_line_summary = format!(
            "strategy={} affected_mods={}({} direct/{} transitive) invalidated={} shadowed={} cold_reasons={} tx={} (committed={}, rolled_back={}, blocked={}, restored_assets={})",
            self.active_strategy
                .map_or("none", ModHotReloadStrategy::as_str),
            self.affected_mods.len(),
            direct_mod_count,
            transitive_mod_count,
            self.invalidation_assets.len(),
            self.shadowed_events.len(),
            self.cold_restart_reasons.len(),
            rollback_stats.total_transactions,
            rollback_stats.committed_transactions,
            rollback_stats.rolled_back_transactions,
            rollback_stats.blocked_transactions,
            rollback_stats.total_rolled_back_assets
        );

        self.summary = ModHotReloadPanelSummary {
            active_strategy: self.active_strategy,
            hot_reloadable,
            requires_cold_restart,
            trigger_event_count: self.trigger_events.len(),
            direct_mod_count,
            transitive_mod_count,
            total_affected_mod_count: self.affected_mods.len(),
            invalidation_asset_count: self.invalidation_assets.len(),
            shadowed_event_count: self.shadowed_events.len(),
            cold_restart_reason_count: self.cold_restart_reasons.len(),
            invalidation_reason_counts,
            rollback_stats,
            highest_severity,
            health_status,
            one_line_summary,
        };

        let digest = self.compute_state_hash();
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Computes a deterministic structural diff between two [`ModHotReloadPanelSnapshot`] instances.
#[must_use]
pub fn diff_mod_hot_reload_panels(
    before: &ModHotReloadPanelSnapshot,
    after: &ModHotReloadPanelSnapshot,
) -> ModHotReloadPanelDiff {
    let before_mods: BTreeMap<&ModId, &HotReloadAffectedModEntry> = before
        .affected_mods
        .iter()
        .map(|entry| (&entry.mod_id, entry))
        .collect();
    let after_mods: BTreeMap<&ModId, &HotReloadAffectedModEntry> = after
        .affected_mods
        .iter()
        .map(|entry| (&entry.mod_id, entry))
        .collect();

    let mut added_affected_mods = Vec::new();
    let mut removed_affected_mods = Vec::new();
    let mut changed_affected_mods = Vec::new();

    for (&mod_id, &after_entry) in &after_mods {
        match before_mods.get(mod_id) {
            None => added_affected_mods.push(mod_id.clone()),
            Some(&before_entry) => {
                if before_entry.impact_kind != after_entry.impact_kind
                    || before_entry.depth != after_entry.depth
                {
                    changed_affected_mods.push(HotReloadModImpactChange {
                        mod_id: mod_id.clone(),
                        before_impact_kind: before_entry.impact_kind,
                        after_impact_kind: after_entry.impact_kind,
                        before_depth: before_entry.depth,
                        after_depth: after_entry.depth,
                    });
                }
            }
        }
    }
    for &mod_id in before_mods.keys() {
        if !after_mods.contains_key(mod_id) {
            removed_affected_mods.push(mod_id.clone());
        }
    }

    let before_inv: BTreeMap<&str, &HotReloadInvalidationAssetEntry> = before
        .invalidation_assets
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let after_inv: BTreeMap<&str, &HotReloadInvalidationAssetEntry> = after
        .invalidation_assets
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();

    let mut added_invalidation_paths = Vec::new();
    let mut removed_invalidation_paths = Vec::new();
    let mut changed_invalidation_paths = Vec::new();

    for (&path, &after_entry) in &after_inv {
        match before_inv.get(path) {
            None => added_invalidation_paths.push(path.to_owned()),
            Some(&before_entry) => {
                if before_entry.reason != after_entry.reason
                    || before_entry.owner_mod_id != after_entry.owner_mod_id
                    || before_entry.dependency_depth != after_entry.dependency_depth
                {
                    changed_invalidation_paths.push(path.to_owned());
                }
            }
        }
    }
    for &path in before_inv.keys() {
        if !after_inv.contains_key(path) {
            removed_invalidation_paths.push(path.to_owned());
        }
    }

    let before_shadowed: BTreeSet<&str> = before
        .shadowed_events
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    let after_shadowed: BTreeSet<&str> = after
        .shadowed_events
        .iter()
        .map(|e| e.path.as_str())
        .collect();
    let added_shadowed_paths: Vec<String> = after_shadowed
        .difference(&before_shadowed)
        .map(|p| (*p).to_owned())
        .collect();
    let removed_shadowed_paths: Vec<String> = before_shadowed
        .difference(&after_shadowed)
        .map(|p| (*p).to_owned())
        .collect();

    let before_cold: BTreeSet<&ModId> = before
        .cold_restart_reasons
        .iter()
        .map(|r| &r.mod_id)
        .collect();
    let after_cold: BTreeSet<&ModId> = after
        .cold_restart_reasons
        .iter()
        .map(|r| &r.mod_id)
        .collect();
    let added_cold_restart_mods: Vec<ModId> = after_cold
        .difference(&before_cold)
        .map(|id| (*id).clone())
        .collect();
    let removed_cold_restart_mods: Vec<ModId> = before_cold
        .difference(&after_cold)
        .map(|id| (*id).clone())
        .collect();

    let before_tx: BTreeMap<u64, &HotReloadTransactionEntry> = before
        .transactions
        .iter()
        .map(|tx| (tx.tx_id, tx))
        .collect();
    let after_tx: BTreeMap<u64, &HotReloadTransactionEntry> = after
        .transactions
        .iter()
        .map(|tx| (tx.tx_id, tx))
        .collect();

    let mut added_transaction_ids = Vec::new();
    let mut removed_transaction_ids = Vec::new();
    let mut changed_transactions = Vec::new();

    for (&tx_id, &after_entry) in &after_tx {
        match before_tx.get(&tx_id) {
            None => added_transaction_ids.push(tx_id),
            Some(&before_entry) => {
                if before_entry.outcome != after_entry.outcome
                    || before_entry.reason_code != after_entry.reason_code
                    || before_entry.rolled_back_asset_count != after_entry.rolled_back_asset_count
                {
                    changed_transactions.push(HotReloadTransactionStatusChange {
                        tx_id,
                        before_outcome: before_entry.outcome,
                        after_outcome: after_entry.outcome,
                        before_reason_code: before_entry.reason_code,
                        after_reason_code: after_entry.reason_code,
                        before_rolled_back_assets: before_entry.rolled_back_asset_count,
                        after_rolled_back_assets: after_entry.rolled_back_asset_count,
                    });
                }
            }
        }
    }
    for &tx_id in before_tx.keys() {
        if !after_tx.contains_key(&tx_id) {
            removed_transaction_ids.push(tx_id);
        }
    }

    let committed_tx_delta = signed_delta(
        before.summary.rollback_stats.committed_transactions,
        after.summary.rollback_stats.committed_transactions,
    );
    let rolled_back_tx_delta = signed_delta(
        before.summary.rollback_stats.rolled_back_transactions,
        after.summary.rollback_stats.rolled_back_transactions,
    );
    let blocked_tx_delta = signed_delta(
        before.summary.rollback_stats.blocked_transactions,
        after.summary.rollback_stats.blocked_transactions,
    );
    let rolled_back_asset_delta = signed_delta(
        before.summary.rollback_stats.total_rolled_back_assets,
        after.summary.rollback_stats.total_rolled_back_assets,
    );

    ModHotReloadPanelDiff {
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        before_strategy: before.active_strategy,
        after_strategy: after.active_strategy,
        strategy_changed: before.active_strategy != after.active_strategy,
        added_affected_mods,
        removed_affected_mods,
        changed_affected_mods,
        added_invalidation_paths,
        removed_invalidation_paths,
        changed_invalidation_paths,
        added_shadowed_paths,
        removed_shadowed_paths,
        added_cold_restart_mods,
        removed_cold_restart_mods,
        added_transaction_ids,
        removed_transaction_ids,
        changed_transactions,
        committed_tx_delta,
        rolled_back_tx_delta,
        blocked_tx_delta,
        rolled_back_asset_delta,
    }
}

fn normalize_transaction_input(raw: &ModHotReloadTransactionInput) -> HotReloadTransactionEntry {
    let mut trigger_mods = raw.trigger_mods.clone();
    trigger_mods.sort();
    trigger_mods.dedup();

    let mut affected_mods = raw.affected_mods.clone();
    affected_mods.sort();
    affected_mods.dedup();

    let mut invalidated_paths: Vec<String> = raw
        .invalidated_paths
        .iter()
        .map(|p| normalize_panel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    invalidated_paths.sort();
    invalidated_paths.dedup();

    let mut shadowed_paths: Vec<String> = raw
        .shadowed_paths
        .iter()
        .map(|p| normalize_panel_path(p))
        .filter(|p| !p.is_empty())
        .collect();
    shadowed_paths.sort();
    shadowed_paths.dedup();

    HotReloadTransactionEntry {
        tx_id: raw.tx_id,
        sequence: raw.sequence,
        strategy: raw.strategy,
        outcome: raw.outcome,
        severity: classify_transaction_outcome_severity(raw.outcome),
        reason_code: raw.reason_code,
        reason_detail: trim_non_empty(raw.reason_detail.as_deref()),
        plan_digest_blake3: trim_non_empty(raw.plan_digest_blake3.as_deref()),
        checkpoint_digest_blake3: trim_non_empty(raw.checkpoint_digest_blake3.as_deref()),
        trigger_mods,
        affected_mods,
        invalidated_paths,
        shadowed_paths,
        committed_asset_count: raw.committed_asset_count,
        rolled_back_asset_count: raw.rolled_back_asset_count,
        removed_added_path_count: raw.removed_added_path_count,
        checkpoint_restored: raw.checkpoint_restored,
    }
}

fn compare_affected_mods(
    a: &HotReloadAffectedModEntry,
    b: &HotReloadAffectedModEntry,
) -> Ordering {
    a.depth
        .cmp(&b.depth)
        .then_with(|| a.impact_kind.cmp(&b.impact_kind))
        .then_with(|| a.load_index.cmp(&b.load_index))
        .then_with(|| a.mod_id.cmp(&b.mod_id))
}

fn compare_invalidation_assets(
    a: &HotReloadInvalidationAssetEntry,
    b: &HotReloadInvalidationAssetEntry,
) -> Ordering {
    a.dependency_depth
        .cmp(&b.dependency_depth)
        .then_with(|| a.path.cmp(&b.path))
        .then_with(|| a.reason.cmp(&b.reason))
}

fn compare_transaction_tiebreak(
    a: &HotReloadTransactionEntry,
    b: &HotReloadTransactionEntry,
) -> Ordering {
    a.sequence
        .cmp(&b.sequence)
        .then_with(|| a.outcome.severity_rank().cmp(&b.outcome.severity_rank()))
        .then_with(|| a.reason_code.cmp(&b.reason_code))
        .then_with(|| a.invalidated_paths.len().cmp(&b.invalidated_paths.len()))
        .then_with(|| a.rolled_back_asset_count.cmp(&b.rolled_back_asset_count))
}

fn sort_transactions(
    transactions: &mut [HotReloadTransactionEntry],
    sort_order: ModHotReloadSortOrder,
) {
    transactions.sort_by(|a, b| match sort_order {
        ModHotReloadSortOrder::SequenceAscending => {
            a.sequence.cmp(&b.sequence).then_with(|| a.tx_id.cmp(&b.tx_id))
        }
        ModHotReloadSortOrder::SequenceDescending => {
            b.sequence.cmp(&a.sequence).then_with(|| b.tx_id.cmp(&a.tx_id))
        }
        ModHotReloadSortOrder::OutcomeSeverityDescending => b
            .outcome
            .severity_rank()
            .cmp(&a.outcome.severity_rank())
            .then_with(|| b.sequence.cmp(&a.sequence))
            .then_with(|| b.tx_id.cmp(&a.tx_id)),
        ModHotReloadSortOrder::AffectedAssetCountDescending => b
            .invalidated_paths
            .len()
            .cmp(&a.invalidated_paths.len())
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.tx_id.cmp(&b.tx_id)),
    });
}

fn bump_max_severity(slot: &mut Option<ModConflictSeverity>, candidate: ModConflictSeverity) {
    *slot = Some(match *slot {
        Some(existing) if existing >= candidate => existing,
        _ => candidate,
    });
}

fn trim_non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_panel_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    normalize_virtual_path(trimmed)
        .unwrap_or_else(|_| trimmed.replace('\\', "/").trim_matches('/').to_owned())
}

fn normalize_filter_prefix(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_matches('/');
    if stripped.is_empty() {
        return String::new();
    }
    normalize_virtual_path(stripped).unwrap_or_else(|_| stripped.to_owned())
}

fn matches_virtual_path_prefix(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix.is_empty() {
        return true;
    }
    if path == normalized_prefix {
        return true;
    }
    path.starts_with(normalized_prefix)
        && path
            .as_bytes()
            .get(normalized_prefix.len())
            .is_some_and(|&byte| byte == b'/' || normalized_prefix.ends_with('/'))
}

fn signed_delta(before: usize, after: usize) -> i64 {
    let before_i64 = i64::try_from(before).unwrap_or(i64::MAX);
    let after_i64 = i64::try_from(after).unwrap_or(i64::MAX);
    after_i64.saturating_sub(before_i64)
}

fn empty_summary() -> ModHotReloadPanelSummary {
    ModHotReloadPanelSummary {
        active_strategy: None,
        hot_reloadable: true,
        requires_cold_restart: false,
        trigger_event_count: 0,
        direct_mod_count: 0,
        transitive_mod_count: 0,
        total_affected_mod_count: 0,
        invalidation_asset_count: 0,
        shadowed_event_count: 0,
        cold_restart_reason_count: 0,
        invalidation_reason_counts: BTreeMap::new(),
        rollback_stats: ModHotReloadRollbackStats {
            total_transactions: 0,
            committed_transactions: 0,
            rolled_back_transactions: 0,
            blocked_transactions: 0,
            cold_restart_blocked_transactions: 0,
            checkpoint_restored_count: 0,
            checkpoint_restore_failed_count: 0,
            total_committed_assets: 0,
            total_rolled_back_assets: 0,
            total_removed_added_paths: 0,
            outcome_counts: BTreeMap::new(),
            reason_code_counts: BTreeMap::new(),
        },
        highest_severity: None,
        health_status: String::from("clean"),
        one_line_summary: String::new(),
    }
}

fn serialize_pretty_lf_json_into<T: Serialize>(
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), InspectorError> {
    out.clear();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"  ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut *out, formatter);
    if let Err(err) = value.serialize(&mut serializer) {
        out.clear();
        return Err(InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        });
    }
    out.push(b'\n');
    Ok(())
}

fn serialize_compact_json_into<T: Serialize>(
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), InspectorError> {
    out.clear();
    if let Err(err) = serde_json::to_writer(&mut *out, value) {
        out.clear();
        return Err(InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        });
    }
    out.push(b'\n');
    Ok(())
}

fn strategy_tag(strategy: ModHotReloadStrategy) -> u8 {
    match strategy {
        ModHotReloadStrategy::HotSwap => 0,
        ModHotReloadStrategy::CascadeReload => 1,
        ModHotReloadStrategy::ColdRestartRequired => 2,
    }
}

fn change_event_kind_tag(kind: ModChangeEventKind) -> u8 {
    match kind {
        ModChangeEventKind::AssetFileChanged => 0,
        ModChangeEventKind::ConfigPatchChanged => 1,
        ModChangeEventKind::ManifestTopologyChanged => 2,
    }
}

fn impact_kind_tag(kind: ModImpactKind) -> u8 {
    match kind {
        ModImpactKind::Direct => 0,
        ModImpactKind::TransitiveDependent => 1,
    }
}

fn invalidation_reason_tag(reason: AssetInvalidationReason) -> u8 {
    match reason {
        AssetInvalidationReason::DirectAssetChange => 0,
        AssetInvalidationReason::ConfigPatchCascade => 1,
        AssetInvalidationReason::UpstreamModCascade => 2,
        AssetInvalidationReason::TopologyChangeInvalidation => 3,
    }
}

fn severity_tag(severity: ModConflictSeverity) -> u8 {
    match severity {
        ModConflictSeverity::Info => 0,
        ModConflictSeverity::Warning => 1,
        ModConflictSeverity::Error => 2,
    }
}

fn encode_panel_canonical_bytes_into(snapshot: &ModHotReloadPanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_HOT_RELOAD_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    write_opt_str(out, snapshot.active_plan_digest_blake3.as_deref());
    match snapshot.active_strategy {
        Some(strategy) => {
            out.push(1);
            out.push(strategy_tag(strategy));
        }
        None => out.push(0),
    }

    match &snapshot.rollback_checkpoint {
        Some(cp) => {
            out.push(1);
            out.extend_from_slice(&cp.schema_version.to_le_bytes());
            write_len_str(out, &cp.baseline_load_plan_digest_blake3);
            write_len_str(out, &cp.baseline_overlay_digest_blake3);
            write_len_str(out, &cp.checkpoint_digest_blake3);
            out.extend_from_slice(&(cp.guarded_mods.len() as u64).to_le_bytes());
            for id in &cp.guarded_mods {
                write_len_str(out, id.as_str());
            }
            out.extend_from_slice(&(cp.asset_baseline_count as u64).to_le_bytes());
            out.extend_from_slice(&(cp.newly_added_paths.len() as u64).to_le_bytes());
            for path in &cp.newly_added_paths {
                write_len_str(out, path);
            }
        }
        None => out.push(0),
    }

    out.extend_from_slice(&(snapshot.trigger_events.len() as u64).to_le_bytes());
    for event in &snapshot.trigger_events {
        write_len_str(out, event.mod_id.as_str());
        out.push(change_event_kind_tag(event.kind));
        write_opt_str(out, event.virtual_path.as_deref());
        write_opt_str(out, event.config_key_path.as_deref());
        write_opt_str(out, event.new_content_blake3.as_deref());
        write_opt_str(out, event.reason.as_deref());
    }

    out.extend_from_slice(&(snapshot.affected_mods.len() as u64).to_le_bytes());
    for affected in &snapshot.affected_mods {
        write_len_str(out, affected.mod_id.as_str());
        match &affected.version {
            Some(ver) => {
                out.push(1);
                write_semver(out, ver);
            }
            None => out.push(0),
        }
        match affected.load_index {
            Some(idx) => {
                out.push(1);
                out.extend_from_slice(&(idx as u64).to_le_bytes());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(affected.depth as u64).to_le_bytes());
        out.push(impact_kind_tag(affected.impact_kind));
        out.extend_from_slice(&(affected.triggered_by.len() as u64).to_le_bytes());
        for src in &affected.triggered_by {
            write_len_str(out, src.as_str());
        }
        out.extend_from_slice(&(affected.event_kinds.len() as u64).to_le_bytes());
        for kind in &affected.event_kinds {
            out.push(change_event_kind_tag(*kind));
        }
        out.extend_from_slice(&(affected.invalidated_asset_count as u64).to_le_bytes());
        out.extend_from_slice(&(affected.shadowed_event_count as u64).to_le_bytes());
        out.extend_from_slice(&(affected.cold_restart_reason_count as u64).to_le_bytes());
        out.extend_from_slice(&(affected.transaction_count as u64).to_le_bytes());
        out.extend_from_slice(&(affected.rollback_count as u64).to_le_bytes());
        out.extend_from_slice(&(affected.blocked_count as u64).to_le_bytes());
    }

    out.extend_from_slice(&(snapshot.invalidation_assets.len() as u64).to_le_bytes());
    for asset in &snapshot.invalidation_assets {
        write_len_str(out, &asset.path);
        write_opt_str(out, asset.owner_mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, asset.owner_mount_id.as_deref());
        out.push(invalidation_reason_tag(asset.reason));
        out.push(severity_tag(asset.severity));
        out.extend_from_slice(&(asset.dependency_depth as u64).to_le_bytes());
        write_opt_str(out, asset.previous_content_blake3.as_deref());
        match asset.previous_byte_len {
            Some(len) => {
                out.push(1);
                out.extend_from_slice(&len.to_le_bytes());
            }
            None => out.push(0),
        }
    }

    out.extend_from_slice(&(snapshot.shadowed_events.len() as u64).to_le_bytes());
    for shadowed in &snapshot.shadowed_events {
        write_len_str(out, shadowed.mod_id.as_str());
        write_len_str(out, &shadowed.path);
        write_len_str(out, &shadowed.winning_mount_id);
        write_opt_str(out, shadowed.winning_mod_id.as_ref().map(ModId::as_str));
        out.extend_from_slice(&shadowed.winning_priority.to_le_bytes());
    }

    out.extend_from_slice(&(snapshot.cold_restart_reasons.len() as u64).to_le_bytes());
    for cold in &snapshot.cold_restart_reasons {
        write_len_str(out, cold.mod_id.as_str());
        out.push(change_event_kind_tag(cold.kind));
        write_len_str(out, &cold.message);
    }

    out.extend_from_slice(&(snapshot.transactions.len() as u64).to_le_bytes());
    for tx in &snapshot.transactions {
        out.extend_from_slice(&tx.tx_id.to_le_bytes());
        out.extend_from_slice(&tx.sequence.to_le_bytes());
        out.push(strategy_tag(tx.strategy));
        out.push(tx.outcome.tag());
        out.push(severity_tag(tx.severity));
        out.push(tx.reason_code.tag());
        write_opt_str(out, tx.reason_detail.as_deref());
        write_opt_str(out, tx.plan_digest_blake3.as_deref());
        write_opt_str(out, tx.checkpoint_digest_blake3.as_deref());
        out.extend_from_slice(&(tx.trigger_mods.len() as u64).to_le_bytes());
        for id in &tx.trigger_mods {
            write_len_str(out, id.as_str());
        }
        out.extend_from_slice(&(tx.affected_mods.len() as u64).to_le_bytes());
        for id in &tx.affected_mods {
            write_len_str(out, id.as_str());
        }
        out.extend_from_slice(&(tx.invalidated_paths.len() as u64).to_le_bytes());
        for path in &tx.invalidated_paths {
            write_len_str(out, path);
        }
        out.extend_from_slice(&(tx.shadowed_paths.len() as u64).to_le_bytes());
        for path in &tx.shadowed_paths {
            write_len_str(out, path);
        }
        out.extend_from_slice(&(tx.committed_asset_count as u64).to_le_bytes());
        out.extend_from_slice(&(tx.rolled_back_asset_count as u64).to_le_bytes());
        out.extend_from_slice(&(tx.removed_added_path_count as u64).to_le_bytes());
        out.push(u8::from(tx.checkpoint_restored));
    }

    out.push(u8::from(snapshot.summary.hot_reloadable));
    out.push(u8::from(snapshot.summary.requires_cold_restart));
    write_len_str(out, &snapshot.summary.health_status);
    write_len_str(out, &snapshot.summary.one_line_summary);
}

fn write_len_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            write_len_str(out, s);
        }
        None => out.push(0),
    }
}

fn write_semver(out: &mut Vec<u8>, version: &ModSemVer) {
    out.extend_from_slice(&version.major.to_le_bytes());
    out.extend_from_slice(&version.minor.to_le_bytes());
    out.extend_from_slice(&version.patch.to_le_bytes());
    write_opt_str(out, version.pre_release.as_deref());
}

fn encode_lower_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{
        AffectedModRecord, ColdRestartReason, InvalidationAssetEntry,
        MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION, ModChangeEvent, RollbackAssetBaseline,
        RollbackCheckpointSummary, ShadowedModChangeEvent,
    };

    fn sample_plan(strategy: ModHotReloadStrategy) -> ModHotReloadPlan {
        let core = ModId::parse("core_lib").expect("valid mod id");
        let weapons = ModId::parse("weapons_pack").expect("valid mod id");
        let ui = ModId::parse("ui_pack").expect("valid mod id");

        let mut plan = ModHotReloadPlan {
            schema_version: MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION,
            strategy,
            normalized_events: vec![
                ModChangeEvent::asset_file(core.clone(), "data/core/stats.ron"),
                ModChangeEvent::config_patch(
                    core.clone(),
                    Some(String::from("configs/balance.ron")),
                    "combat.damage_scale",
                ),
            ],
            affected_mods: vec![
                AffectedModRecord {
                    mod_id: weapons.clone(),
                    version: Some(ModSemVer::new(1, 0, 0)),
                    load_index: Some(1),
                    depth: 1,
                    impact_kind: ModImpactKind::TransitiveDependent,
                    triggered_by: vec![core.clone()],
                    event_kinds: vec![ModChangeEventKind::ConfigPatchChanged],
                },
                AffectedModRecord {
                    mod_id: core.clone(),
                    version: Some(ModSemVer::new(1, 2, 0)),
                    load_index: Some(0),
                    depth: 0,
                    impact_kind: ModImpactKind::Direct,
                    triggered_by: vec![core.clone()],
                    event_kinds: vec![
                        ModChangeEventKind::AssetFileChanged,
                        ModChangeEventKind::ConfigPatchChanged,
                    ],
                },
            ],
            invalidation_assets: vec![
                InvalidationAssetEntry {
                    path: String::from("mods/weapons/swords.ron"),
                    owner_mod_id: Some(weapons.clone()),
                    owner_mount_id: Some(String::from("mod:weapons_pack")),
                    reason: AssetInvalidationReason::UpstreamModCascade,
                    dependency_depth: 1,
                    previous_content_blake3: Some(String::from("aa".repeat(32))),
                    previous_byte_len: Some(256),
                },
                InvalidationAssetEntry {
                    path: String::from("data/core/stats.ron"),
                    owner_mod_id: Some(core.clone()),
                    owner_mount_id: Some(String::from("mod:core_lib")),
                    reason: AssetInvalidationReason::DirectAssetChange,
                    dependency_depth: 0,
                    previous_content_blake3: Some(String::from("bb".repeat(32))),
                    previous_byte_len: Some(128),
                },
            ],
            shadowed_events: vec![ShadowedModChangeEvent {
                mod_id: ui,
                path: String::from("ui/hud.ron"),
                winning_mount_id: String::from("patch:hotfix"),
                winning_mod_id: None,
                winning_priority: 900,
            }],
            cold_restart_reasons: if strategy.requires_cold_restart() {
                vec![ColdRestartReason {
                    mod_id: core.clone(),
                    kind: ModChangeEventKind::ManifestTopologyChanged,
                    message: String::from("manifest dependency graph changed"),
                }]
            } else {
                Vec::new()
            },
            rollback_checkpoint: RollbackCheckpointSummary {
                schema_version: MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION,
                baseline_load_plan_digest_blake3: [0x11; 32],
                baseline_overlay_digest_blake3: [0x22; 32],
                guarded_mods: vec![weapons, core],
                asset_baselines: vec![RollbackAssetBaseline {
                    path: String::from("data/core/stats.ron"),
                    mount_id: String::from("mod:core_lib"),
                    mod_id: Some(ModId::parse("core_lib").expect("valid mod id")),
                    content_blake3: String::from("bb".repeat(32)),
                    byte_len: 128,
                }],
                newly_added_paths: vec![String::from("data/core/new_item.ron")],
                checkpoint_digest_blake3: [0x33; 32],
            },
            plan_digest_blake3: [0x44; 32],
        };
        let mut scratch = Vec::new();
        plan.rollback_checkpoint.checkpoint_digest_blake3 =
            plan.rollback_checkpoint.compute_digest_blake3_into(&mut scratch);
        plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
        plan
    }

    #[test]
    fn empty_panel_is_clean_and_roundtrips_json() {
        let snap = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput::default());
        assert_eq!(snap.schema_version, MOD_HOT_RELOAD_PANEL_SCHEMA_VERSION);
        assert_eq!(snap.summary.health_status, "clean");
        assert!(snap.summary.hot_reloadable);
        assert!(!snap.summary.requires_cold_restart);
        assert_eq!(snap.state_hash_blake3.len(), 64);

        let pretty = snap.to_deterministic_json().expect("pretty json");
        assert!(pretty.ends_with('\n'));
        assert!(!pretty.contains("\r\n"));
        assert_eq!(
            ModHotReloadPanelSnapshot::from_json(&pretty).expect("roundtrip pretty"),
            snap
        );

        let compact = snap.to_compact_json().expect("compact json");
        assert!(compact.ends_with('\n'));
        assert!(!compact.contains("\r\n"));
        assert_eq!(
            ModHotReloadPanelSnapshot::from_json(&compact).expect("roundtrip compact"),
            snap
        );
    }

    #[test]
    fn transaction_input_order_invariance_and_reusable_buffer_exports() {
        let plan = sample_plan(ModHotReloadStrategy::CascadeReload);
        let tx_1 = ModHotReloadTransactionInput::from_plan(
            1,
            10,
            &plan,
            ModHotReloadTransactionOutcome::Committed,
            ModHotReloadReasonCode::None,
        );
        let tx_2 = ModHotReloadTransactionInput::from_plan(
            2,
            20,
            &plan,
            ModHotReloadTransactionOutcome::RolledBack,
            ModHotReloadReasonCode::ValidationFailed,
        )
        .with_reason_detail("invalid damage_scale range");
        let tx_3 = ModHotReloadTransactionInput::new(
            3,
            30,
            ModHotReloadStrategy::ColdRestartRequired,
            ModHotReloadTransactionOutcome::Blocked,
        )
        .with_reason_code(ModHotReloadReasonCode::ColdRestartRequired)
        .with_trigger_mod(ModId::parse("core_lib").expect("valid mod id"))
        .with_affected_mod(ModId::parse("core_lib").expect("valid mod id"));

        let snap_a = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
            active_plan: Some(&plan),
            transactions: &[tx_1.clone(), tx_2.clone(), tx_3.clone()],
        });
        let snap_b = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
            active_plan: Some(&plan),
            transactions: &[tx_3, tx_1, tx_2],
        });

        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
        assert_eq!(snap_a.summary.rollback_stats.total_transactions, 3);
        assert_eq!(snap_a.summary.rollback_stats.committed_transactions, 1);
        assert_eq!(snap_a.summary.rollback_stats.rolled_back_transactions, 1);
        assert_eq!(snap_a.summary.rollback_stats.blocked_transactions, 1);
        assert_eq!(snap_a.summary.rollback_stats.checkpoint_restored_count, 1);
        assert_eq!(snap_a.summary.rollback_stats.total_rolled_back_assets, 1);
        assert_eq!(snap_a.summary.rollback_stats.total_removed_added_paths, 1);

        let mut scratch = b"dirty-scratch".to_vec();
        let h_a = snap_a.compute_state_hash_into(&mut scratch);
        let h_b = snap_b.compute_state_hash_into(&mut scratch);
        assert_eq!(h_a, h_b);

        let mut pretty_buf = b"dirty-pretty".to_vec();
        snap_a
            .to_deterministic_json_into(&mut pretty_buf)
            .expect("pretty a");
        let pretty_a = pretty_buf.clone();
        snap_b
            .to_deterministic_json_into(&mut pretty_buf)
            .expect("pretty b");
        assert_eq!(pretty_a, pretty_buf);
        assert!(pretty_a.ends_with(b"\n"));
        assert!(!pretty_a.windows(2).any(|w| w == b"\r\n"));

        let mut compact_buf = b"dirty-compact".to_vec();
        snap_a
            .to_compact_json_into(&mut compact_buf)
            .expect("compact a");
        let compact_a = compact_buf.clone();
        snap_b
            .to_compact_json_into(&mut compact_buf)
            .expect("compact b");
        assert_eq!(compact_a, compact_buf);
        assert!(compact_a.ends_with(b"\n"));
        assert!(!compact_a.windows(2).any(|w| w == b"\r\n"));
    }

    #[test]
    fn filter_and_diff_detect_closure_and_transaction_transitions() {
        let before_plan = sample_plan(ModHotReloadStrategy::CascadeReload);
        let after_plan = sample_plan(ModHotReloadStrategy::ColdRestartRequired);

        let tx_1 = ModHotReloadTransactionInput::from_plan(
            1,
            10,
            &before_plan,
            ModHotReloadTransactionOutcome::Committed,
            ModHotReloadReasonCode::None,
        );
        let tx_2 = ModHotReloadTransactionInput::from_plan(
            2,
            20,
            &after_plan,
            ModHotReloadTransactionOutcome::Blocked,
            ModHotReloadReasonCode::ColdRestartRequired,
        );

        let before = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
            active_plan: Some(&before_plan),
            transactions: std::slice::from_ref(&tx_1),
        });
        let after = ModHotReloadPanelSnapshot::from_input(ModHotReloadPanelInput {
            active_plan: Some(&after_plan),
            transactions: &[tx_1, tx_2],
        });

        let empty_diff = diff_mod_hot_reload_panels(&before, &before);
        assert!(empty_diff.is_empty());

        let diff = diff_mod_hot_reload_panels(&before, &after);
        assert!(!diff.is_empty());
        assert!(diff.state_hash_changed);
        assert!(diff.strategy_changed);
        assert_eq!(diff.before_strategy, Some(ModHotReloadStrategy::CascadeReload));
        assert_eq!(
            diff.after_strategy,
            Some(ModHotReloadStrategy::ColdRestartRequired)
        );
        assert_eq!(diff.added_transaction_ids, vec![2]);
        assert_eq!(diff.blocked_tx_delta, 1);
        assert_eq!(
            diff.added_cold_restart_mods,
            vec![ModId::parse("core_lib").expect("valid mod id")]
        );

        let filtered = after.filtered(
            &ModHotReloadPanelFilter::new()
                .with_mod_id_prefix("weapons")
                .with_impact_kind(ModImpactKind::TransitiveDependent)
                .with_asset_path_prefix("mods/weapons")
                .with_transaction_outcome(ModHotReloadTransactionOutcome::Blocked),
        );
        assert_eq!(filtered.affected_mods.len(), 1);
        assert_eq!(filtered.affected_mods[0].mod_id.as_str(), "weapons_pack");
        assert_eq!(filtered.invalidation_assets.len(), 1);
        assert_eq!(filtered.invalidation_assets[0].path, "mods/weapons/swords.ron");
        assert_eq!(filtered.transactions.len(), 1);
        assert_eq!(filtered.transactions[0].tx_id, 2);
    }
}
