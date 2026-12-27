//! Deterministic narrative and localization hot-reload transaction checkpoint & rollback inspection panel.
//!
//! Projects narrative hot-reload transaction checkpoints, lifecycle states (active / committed /
//! rolled back / quarantined), inter-generation diffs, corrupted or tampered quarantine records,
//! and rollback preflight checks into a strongly-typed [`NarrativeCheckpointPanelSnapshot`].
//! Supports multi-dimensional filtering and sorting, pure-integer health/rate metrics (permille and
//! bps), domain-separated BLAKE3 integrity digests, and canonical LF-only RON/JSON round-trip
//! serialization (including reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Schema version for serialized [`NarrativeCheckpointPanelSnapshot`] documents.
pub const NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`NarrativeCheckpointPanelSnapshot`] BLAKE3 state digests.
pub const NARRATIVE_CHECKPOINT_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:narrative-checkpoint-panel:v1\0";

/// Domain separation prefix for [`NarrativeCheckpointVersionDiff`] BLAKE3 digests.
pub const NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:narrative-checkpoint-diff:v1\0";

/// Pure-integer basis-point scale (`10_000` bps = 100.00%).
pub const NARRATIVE_CHECKPOINT_BPS_SCALE: u32 = 10_000;

/// Diagnostic alert severity for narrative checkpoint inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeCheckpointPanelSeverity {
    /// Informational observation (for example, cleaned temp artifacts or generation gaps).
    Info,
    /// Non-fatal warning (for example, unresolved orphan anchors, backup restore, or anchor regression).
    Warning,
    /// Structural error (for example, quarantined record, duplicate generation, or blocked rollback).
    Error,
    /// Critical integrity hazard (for example, digest mismatch or quarantined active checkpoint).
    Critical,
}

impl NarrativeCheckpointPanelSeverity {
    /// Returns the canonical lowercase label for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Info .. `3` = Critical).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Critical => 3,
        }
    }

    /// Returns `true` when this severity represents a blocking error or critical hazard.
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }
}

/// Overall health status for the narrative checkpoint inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeCheckpointHealthStatus {
    /// Active checkpoint is intact, all digests verify, and no quarantine/error alerts exist.
    Healthy,
    /// Usable state with non-blocking warnings (for example, orphan anchors or backup recovery).
    Degraded,
    /// Blocking integrity or quarantine issues detected.
    Unhealthy,
}

impl NarrativeCheckpointHealthStatus {
    /// Returns the canonical lowercase label for this health status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Healthy .. `2` = Unhealthy).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        }
    }
}

/// Transaction lifecycle state for a narrative hot-reload checkpoint.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeCheckpointLifecycleStatus {
    /// Currently active checkpoint governing live narrative & localization state.
    Active,
    /// Historical committed checkpoint retained in the ring buffer.
    #[default]
    Committed,
    /// Checkpoint superseded or created via a rollback operation.
    RolledBack,
    /// Corrupted or tampered checkpoint isolated into quarantine.
    Quarantined,
}

impl NarrativeCheckpointLifecycleStatus {
    /// Returns the canonical snake_case label for this lifecycle status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
            Self::Quarantined => "quarantined",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Active .. `3` = Quarantined).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::Committed => 1,
            Self::RolledBack => 2,
            Self::Quarantined => 3,
        }
    }

    /// Returns `true` when this checkpoint is isolated in quarantine.
    #[must_use]
    pub const fn is_quarantined(self) -> bool {
        matches!(self, Self::Quarantined)
    }
}

/// Pure-data view of the orphan narrative anchor re-anchoring policy.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeOrphanAnchorPolicyView {
    /// Fall back to the narrative graph entry node.
    #[default]
    FallbackToEntry,
    /// Fall back to the most recent safe anchor node.
    FallbackToLastSafe,
    /// Strictly reject the hot-reload and abort the transaction.
    FailHard,
    /// Defer resolution until the next compatible asset hot-reload.
    DeferUntilReload,
}

impl NarrativeOrphanAnchorPolicyView {
    /// Returns the canonical snake_case label for this policy.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FallbackToEntry => "fallback_to_entry",
            Self::FallbackToLastSafe => "fallback_to_last_safe",
            Self::FailHard => "fail_hard",
            Self::DeferUntilReload => "defer_until_reload",
        }
    }

    /// Returns a deterministic numeric rank (`0` = FallbackToEntry .. `3` = DeferUntilReload).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::FallbackToEntry => 0,
            Self::FallbackToLastSafe => 1,
            Self::FailHard => 2,
            Self::DeferUntilReload => 3,
        }
    }
}

/// Change kind for an individual active narrative anchor between two checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeCheckpointDiffKind {
    /// Anchor was added in the target checkpoint.
    Added,
    /// Anchor was removed in the target checkpoint.
    Removed,
    /// Anchor existed in both checkpoints with changed graph, node, or visit count.
    Modified,
}

impl NarrativeCheckpointDiffKind {
    /// Returns the canonical lowercase label for this diff kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// Returns a deterministic numeric rank (`1` = Added, `2` = Removed, `3` = Modified).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// Preflight readiness verdict for rolling back to a candidate checkpoint generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeCheckpointRollbackReadiness {
    /// Target checkpoint is verified and rollback carries no blocking issues or warnings.
    Ready,
    /// Target checkpoint is verified and rollback can proceed with non-blocking warnings.
    ReadyWithWarnings,
    /// Target generation is already active; rollback would be a no-op.
    NoOpAlreadyActive,
    /// Rollback is blocked (target missing, invalid generation, quarantined, or digest mismatch).
    Blocked,
}

impl NarrativeCheckpointRollbackReadiness {
    /// Returns the canonical snake_case label for this readiness verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::ReadyWithWarnings => "ready_with_warnings",
            Self::NoOpAlreadyActive => "no_op_already_active",
            Self::Blocked => "blocked",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Ready .. `3` = Blocked).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::ReadyWithWarnings => 1,
            Self::NoOpAlreadyActive => 2,
            Self::Blocked => 3,
        }
    }

    /// Returns `true` when rollback is permitted to execute.
    #[must_use]
    pub const fn is_executable(self) -> bool {
        matches!(self, Self::Ready | Self::ReadyWithWarnings)
    }
}

/// Classification of diagnostic alerts emitted by the narrative checkpoint panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeCheckpointAlertKind {
    /// No active checkpoint generation is set while checkpoints exist.
    ActiveCheckpointMissing,
    /// Configured `active_generation` does not match any retained checkpoint.
    ActiveGenerationNotFound,
    /// The active checkpoint itself is quarantined.
    ActiveCheckpointQuarantined,
    /// A checkpoint failed its BLAKE3 content integrity digest verification.
    CheckpointDigestMismatch,
    /// One or more corrupted or tampered checkpoint artifacts were quarantined.
    QuarantinedCheckpointRecord,
    /// Duplicate logical `generation` entries were detected in the input stream.
    DuplicateCheckpointGeneration,
    /// Non-contiguous logical generation gap was observed between adjacent retained checkpoints.
    GenerationGapDetected,
    /// A checkpoint contains unresolved orphan narrative anchor audits (`resolved_node_id == None`).
    UnresolvedOrphanAnchor,
    /// A checkpoint uses strict `FailHard` orphan re-anchor policy alongside orphan audits.
    FailHardOrphanPolicyActive,
    /// Compared checkpoints changed `active_locale`.
    LocaleChangedInDiff,
    /// Compared checkpoints changed `locale_bundle_blake3_hex`.
    LocaleBundleDigestChanged,
    /// Compared checkpoints show a reduction in active anchor count.
    AnchorCountRegressed,
    /// Requested rollback target failed preflight validation and is blocked.
    RollbackBlocked,
    /// Crash recovery had to restore the checkpoint index from a `.bak` backup.
    RecoveryIndexRestored,
    /// Crash recovery had to restore one or more checkpoints from `.bak` backups.
    RecoveryCheckpointsRestored,
    /// Stale `.tmp` or `.bak` artifacts were cleaned during crash recovery.
    RecoveryArtifactsCleaned,
}

impl NarrativeCheckpointAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveCheckpointMissing => "active_checkpoint_missing",
            Self::ActiveGenerationNotFound => "active_generation_not_found",
            Self::ActiveCheckpointQuarantined => "active_checkpoint_quarantined",
            Self::CheckpointDigestMismatch => "checkpoint_digest_mismatch",
            Self::QuarantinedCheckpointRecord => "quarantined_checkpoint_record",
            Self::DuplicateCheckpointGeneration => "duplicate_checkpoint_generation",
            Self::GenerationGapDetected => "generation_gap_detected",
            Self::UnresolvedOrphanAnchor => "unresolved_orphan_anchor",
            Self::FailHardOrphanPolicyActive => "fail_hard_orphan_policy_active",
            Self::LocaleChangedInDiff => "locale_changed_in_diff",
            Self::LocaleBundleDigestChanged => "locale_bundle_digest_changed",
            Self::AnchorCountRegressed => "anchor_count_regressed",
            Self::RollbackBlocked => "rollback_blocked",
            Self::RecoveryIndexRestored => "recovery_index_restored",
            Self::RecoveryCheckpointsRestored => "recovery_checkpoints_restored",
            Self::RecoveryArtifactsCleaned => "recovery_artifacts_cleaned",
        }
    }

    /// Returns a deterministic numeric rank for sorting and hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ActiveCheckpointMissing => 0,
            Self::ActiveGenerationNotFound => 1,
            Self::ActiveCheckpointQuarantined => 2,
            Self::CheckpointDigestMismatch => 3,
            Self::QuarantinedCheckpointRecord => 4,
            Self::DuplicateCheckpointGeneration => 5,
            Self::GenerationGapDetected => 6,
            Self::UnresolvedOrphanAnchor => 7,
            Self::FailHardOrphanPolicyActive => 8,
            Self::LocaleChangedInDiff => 9,
            Self::LocaleBundleDigestChanged => 10,
            Self::AnchorCountRegressed => 11,
            Self::RollbackBlocked => 12,
            Self::RecoveryIndexRestored => 13,
            Self::RecoveryCheckpointsRestored => 14,
            Self::RecoveryArtifactsCleaned => 15,
        }
    }
}

/// Maps a [`NarrativeCheckpointAlertKind`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_narrative_checkpoint_alert_severity(
    kind: NarrativeCheckpointAlertKind,
) -> NarrativeCheckpointPanelSeverity {
    match kind {
        NarrativeCheckpointAlertKind::GenerationGapDetected
        | NarrativeCheckpointAlertKind::LocaleChangedInDiff
        | NarrativeCheckpointAlertKind::LocaleBundleDigestChanged
        | NarrativeCheckpointAlertKind::RecoveryArtifactsCleaned => {
            NarrativeCheckpointPanelSeverity::Info
        }
        NarrativeCheckpointAlertKind::ActiveCheckpointMissing
        | NarrativeCheckpointAlertKind::UnresolvedOrphanAnchor
        | NarrativeCheckpointAlertKind::FailHardOrphanPolicyActive
        | NarrativeCheckpointAlertKind::AnchorCountRegressed
        | NarrativeCheckpointAlertKind::RecoveryIndexRestored
        | NarrativeCheckpointAlertKind::RecoveryCheckpointsRestored => {
            NarrativeCheckpointPanelSeverity::Warning
        }
        NarrativeCheckpointAlertKind::ActiveGenerationNotFound
        | NarrativeCheckpointAlertKind::QuarantinedCheckpointRecord
        | NarrativeCheckpointAlertKind::DuplicateCheckpointGeneration
        | NarrativeCheckpointAlertKind::RollbackBlocked => NarrativeCheckpointPanelSeverity::Error,
        NarrativeCheckpointAlertKind::ActiveCheckpointQuarantined
        | NarrativeCheckpointAlertKind::CheckpointDigestMismatch => {
            NarrativeCheckpointPanelSeverity::Critical
        }
    }
}

/// Maps a [`NarrativeCheckpointLifecycleStatus`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_narrative_checkpoint_status_severity(
    status: NarrativeCheckpointLifecycleStatus,
) -> NarrativeCheckpointPanelSeverity {
    match status {
        NarrativeCheckpointLifecycleStatus::Active
        | NarrativeCheckpointLifecycleStatus::Committed => NarrativeCheckpointPanelSeverity::Info,
        NarrativeCheckpointLifecycleStatus::RolledBack => NarrativeCheckpointPanelSeverity::Warning,
        NarrativeCheckpointLifecycleStatus::Quarantined => NarrativeCheckpointPanelSeverity::Error,
    }
}

/// Deterministic sort order for checkpoint rows in [`NarrativeCheckpointPanelSnapshot`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeCheckpointSortOrder {
    /// Newest logical generation first (`generation` descending).
    #[default]
    GenerationDesc,
    /// Oldest logical generation first (`generation` ascending).
    GenerationAsc,
    /// Highest simulation tick first, tie-broken by `generation` descending.
    SimTickDesc,
    /// Highest active anchor count first, tie-broken by `generation` descending.
    AnchorCountDesc,
    /// Highest orphan audit count first for triage, tie-broken by `generation` descending.
    OrphanAuditCountDesc,
    /// Grouped by lifecycle status rank ascending (`Active`, `Committed`, `RolledBack`, `Quarantined`),
    /// tie-broken by `generation` descending.
    LifecycleStatusAsc,
}

impl NarrativeCheckpointSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenerationDesc => "generation_desc",
            Self::GenerationAsc => "generation_asc",
            Self::SimTickDesc => "sim_tick_desc",
            Self::AnchorCountDesc => "anchor_count_desc",
            Self::OrphanAuditCountDesc => "orphan_audit_count_desc",
            Self::LifecycleStatusAsc => "lifecycle_status_asc",
        }
    }

    /// Returns a deterministic numeric rank for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::GenerationDesc => 0,
            Self::GenerationAsc => 1,
            Self::SimTickDesc => 2,
            Self::AnchorCountDesc => 3,
            Self::OrphanAuditCountDesc => 4,
            Self::LifecycleStatusAsc => 5,
        }
    }
}

/// Multi-dimensional filter and sort specification for [`NarrativeCheckpointPanelSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NarrativeCheckpointFilter {
    /// Retain only checkpoints with `generation >= min_generation`.
    pub min_generation: Option<u64>,
    /// Retain only checkpoints with `generation <= max_generation`.
    pub max_generation: Option<u64>,
    /// Retain only checkpoints matching this lifecycle status.
    pub status_filter: Option<NarrativeCheckpointLifecycleStatus>,
    /// Retain only checkpoints matching this active locale (case-insensitive).
    pub locale_filter: Option<String>,
    /// Retain only checkpoints matching this orphan re-anchor policy.
    pub policy_filter: Option<NarrativeOrphanAnchorPolicyView>,
    /// Retain only checkpoints carrying the specified tag (exact match).
    pub tag_filter: Option<String>,
    /// Retain only the currently active checkpoint row.
    pub only_active: bool,
    /// Retain only checkpoints with `digest_verified == false`.
    pub only_digest_invalid: bool,
    /// Retain only checkpoints eligible as rollback targets.
    pub only_rollback_eligible: bool,
    /// Retain only checkpoints that carry at least one orphan anchor audit entry.
    pub only_with_orphans: bool,
    /// Retain only alerts whose severity is at least `min_alert_severity`.
    pub min_alert_severity: Option<NarrativeCheckpointPanelSeverity>,
    /// Retain only alerts matching this alert kind.
    pub alert_kind_filter: Option<NarrativeCheckpointAlertKind>,
    /// Retain only version-diff anchor rows matching this diff kind.
    pub diff_kind_filter: Option<NarrativeCheckpointDiffKind>,
    /// Case-insensitive substring query applied across checkpoints, diff rows, quarantine rows, and alerts.
    pub search_query: Option<String>,
    /// Deterministic ordering of checkpoint rows.
    pub sort_order: NarrativeCheckpointSortOrder,
}

impl NarrativeCheckpointFilter {
    /// Creates an empty default filter (`GenerationDesc`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts checkpoints to a logical generation range (inclusive bounds).
    #[must_use]
    pub const fn with_generation_range(
        mut self,
        min_generation: Option<u64>,
        max_generation: Option<u64>,
    ) -> Self {
        self.min_generation = min_generation;
        self.max_generation = max_generation;
        self
    }

    /// Restricts checkpoints to a specific lifecycle status.
    #[must_use]
    pub const fn with_status_filter(mut self, status: NarrativeCheckpointLifecycleStatus) -> Self {
        self.status_filter = Some(status);
        self
    }

    /// Restricts checkpoints to those matching `locale` (case-insensitive).
    #[must_use]
    pub fn with_locale_filter(mut self, locale: impl Into<String>) -> Self {
        self.locale_filter = Some(locale.into());
        self
    }

    /// Restricts checkpoints to those using `policy`.
    #[must_use]
    pub const fn with_policy_filter(mut self, policy: NarrativeOrphanAnchorPolicyView) -> Self {
        self.policy_filter = Some(policy);
        self
    }

    /// Restricts checkpoints to those carrying `tag`.
    #[must_use]
    pub fn with_tag_filter(mut self, tag: impl Into<String>) -> Self {
        self.tag_filter = Some(tag.into());
        self
    }

    /// Restricts output to the active checkpoint row only.
    #[must_use]
    pub const fn with_only_active(mut self, only_active: bool) -> Self {
        self.only_active = only_active;
        self
    }

    /// Restricts output to checkpoints with failed digest verification.
    #[must_use]
    pub const fn with_only_digest_invalid(mut self, only_digest_invalid: bool) -> Self {
        self.only_digest_invalid = only_digest_invalid;
        self
    }

    /// Restricts output to rollback-eligible checkpoints.
    #[must_use]
    pub const fn with_only_rollback_eligible(mut self, only_rollback_eligible: bool) -> Self {
        self.only_rollback_eligible = only_rollback_eligible;
        self
    }

    /// Restricts output to checkpoints carrying orphan anchor audits.
    #[must_use]
    pub const fn with_only_with_orphans(mut self, only_with_orphans: bool) -> Self {
        self.only_with_orphans = only_with_orphans;
        self
    }

    /// Restricts alerts to severity `>= min_severity`.
    #[must_use]
    pub const fn with_min_alert_severity(
        mut self,
        min_severity: NarrativeCheckpointPanelSeverity,
    ) -> Self {
        self.min_alert_severity = Some(min_severity);
        self
    }

    /// Restricts alerts to a specific [`NarrativeCheckpointAlertKind`].
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: NarrativeCheckpointAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// Restricts diff rows to a specific [`NarrativeCheckpointDiffKind`].
    #[must_use]
    pub const fn with_diff_kind_filter(mut self, kind: NarrativeCheckpointDiffKind) -> Self {
        self.diff_kind_filter = Some(kind);
        self
    }

    /// Sets a case-insensitive substring query across checkpoint rows, diff rows, quarantine rows, and alerts.
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// Sets the deterministic sort order for checkpoint rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: NarrativeCheckpointSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filter predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        self.min_generation.is_none()
            && self.max_generation.is_none()
            && self.status_filter.is_none()
            && self.locale_filter.is_none()
            && self.policy_filter.is_none()
            && self.tag_filter.is_none()
            && !self.only_active
            && !self.only_digest_invalid
            && !self.only_rollback_eligible
            && !self.only_with_orphans
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && self.diff_kind_filter.is_none()
            && self.search_query.is_none()
    }
}

/// Pure-data input representation of a single active narrative anchor inside a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointAnchorInput {
    /// Stable dialogue/quest anchor key (for example, `"main_quest"`).
    pub anchor_key: String,
    /// Stable narrative graph identifier.
    pub graph_id: String,
    /// Current resting node identifier.
    pub node_id: String,
    /// Cumulative visit count for this node.
    pub visit_count: u64,
}

/// Pure-data input representation of an orphan narrative anchor re-anchoring audit entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointOrphanAuditInput {
    /// Affected dialogue/quest anchor key.
    pub anchor_key: String,
    /// Narrative graph identifier before the node became orphaned.
    pub previous_graph_id: String,
    /// Node identifier before becoming orphaned.
    pub previous_node_id: String,
    /// Target node identifier after re-anchoring (`None` if deferred or failed hard).
    pub resolved_node_id: Option<String>,
    /// Policy applied to resolve the orphan anchor.
    pub policy_applied: NarrativeOrphanAnchorPolicyView,
    /// Diagnostic explanation string.
    pub reason: String,
}

/// Pure-data input representation of a single narrative hot-reload transaction checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointRecordInput {
    /// Monotonic logical checkpoint generation (`>= 1`).
    pub generation: u64,
    /// Deterministic simulation tick captured with this checkpoint.
    pub sim_tick: u64,
    /// Explicit lifecycle status (`Active` may also be derived from `active_generation`).
    pub lifecycle_status: NarrativeCheckpointLifecycleStatus,
    /// Active canonical BCP-47 locale tag.
    pub active_locale: String,
    /// Active localization bundle BLAKE3 digest hex.
    pub locale_bundle_blake3_hex: String,
    /// Orphan anchor re-anchoring policy active for this transaction.
    pub orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView,
    /// Active narrative anchors captured in this checkpoint.
    pub anchors: Vec<NarrativeCheckpointAnchorInput>,
    /// Orphan anchor re-anchoring audit entries recorded during this transaction.
    pub orphan_audit_entries: Vec<NarrativeCheckpointOrphanAuditInput>,
    /// Deterministic checkpoint tags.
    pub tags: BTreeSet<String>,
    /// Deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Domain-separated BLAKE3 content integrity digest hex.
    pub content_blake3_hex: String,
    /// Whether the checkpoint's stored BLAKE3 integrity digest verified cleanly.
    pub digest_verified: bool,
    /// Optional historical source generation if this checkpoint was created by a rollback.
    pub restored_from_generation: Option<u64>,
}

/// Pure-data input representation of an isolated corrupted or tampered checkpoint record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointQuarantineInput {
    /// Optional logical generation associated with the quarantined artifact.
    pub generation: Option<u64>,
    /// Original file path prior to isolation.
    pub original_path: String,
    /// Quarantined destination path or cleanup marker.
    pub quarantined_path: String,
    /// Raw bytes BLAKE3 digest hex (may be empty if unreadable).
    pub raw_blake3_hex: String,
    /// Machine-readable error code that triggered quarantine.
    pub error_code: String,
    /// Human-readable diagnostic reason.
    pub reason: String,
}

/// Pure-data input representation of an idempotent crash recovery report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointRecoveryInput {
    /// Stale `.tmp` file paths cleaned during recovery.
    pub removed_temp_files: Vec<String>,
    /// Checkpoint generations restored from `.bak` backups.
    pub restored_checkpoints: Vec<u64>,
    /// Whether `checkpoint_index.ron` had to be restored from `.bak`.
    pub index_restored: bool,
    /// Stale `.bak` backup file paths cleaned during recovery.
    pub cleaned_backups: Vec<String>,
    /// Corrupted or uncommitted orphaned checkpoint file paths removed or quarantined.
    pub removed_corrupted_or_orphaned_files: Vec<String>,
}

/// Aggregated projection input for [`NarrativeCheckpointPanel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointPanelInput {
    /// Currently active logical checkpoint generation (`None` if unset).
    pub active_generation: Option<u64>,
    /// Retained or observed transaction checkpoints (order-independent; normalized deterministically).
    pub checkpoints: Vec<NarrativeCheckpointRecordInput>,
    /// Corrupted or tampered checkpoint quarantine records.
    pub quarantined_records: Vec<NarrativeCheckpointQuarantineInput>,
    /// Optional crash recovery report from store initialization.
    pub recovery: Option<NarrativeCheckpointRecoveryInput>,
    /// Optional explicit baseline generation for version diffing.
    pub compare_from_generation: Option<u64>,
    /// Optional explicit target generation for version diffing.
    pub compare_to_generation: Option<u64>,
    /// Optional explicit candidate generation for rollback preflight evaluation.
    pub rollback_target_generation: Option<u64>,
    /// Optional configured ring buffer capacity limit (`max_checkpoints`).
    pub max_checkpoints_limit: Option<usize>,
}

impl NarrativeCheckpointPanelInput {
    /// Creates an empty projection input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the active logical checkpoint generation.
    #[must_use]
    pub const fn with_active_generation(mut self, active_generation: Option<u64>) -> Self {
        self.active_generation = active_generation;
        self
    }

    /// Sets the list of checkpoint records.
    #[must_use]
    pub fn with_checkpoints(mut self, checkpoints: Vec<NarrativeCheckpointRecordInput>) -> Self {
        self.checkpoints = checkpoints;
        self
    }

    /// Sets standalone quarantine records.
    #[must_use]
    pub fn with_quarantined_records(
        mut self,
        quarantined_records: Vec<NarrativeCheckpointQuarantineInput>,
    ) -> Self {
        self.quarantined_records = quarantined_records;
        self
    }

    /// Attaches a crash recovery report.
    #[must_use]
    pub fn with_recovery(mut self, recovery: NarrativeCheckpointRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// Sets explicit `(from_generation, to_generation)` pair for inter-generation diffing.
    #[must_use]
    pub const fn with_compare_pair(mut self, from_generation: u64, to_generation: u64) -> Self {
        self.compare_from_generation = Some(from_generation);
        self.compare_to_generation = Some(to_generation);
        self
    }

    /// Sets an explicit target generation for rollback preflight evaluation.
    #[must_use]
    pub const fn with_rollback_target(mut self, target_generation: u64) -> Self {
        self.rollback_target_generation = Some(target_generation);
        self
    }

    /// Sets the configured bounded ring capacity limit (`max_checkpoints`).
    #[must_use]
    pub const fn with_max_checkpoints_limit(mut self, max_checkpoints_limit: usize) -> Self {
        self.max_checkpoints_limit = Some(max_checkpoints_limit);
        self
    }
}

/// Projected row representing one narrative hot-reload transaction checkpoint in the timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointRow {
    /// Logical checkpoint generation number.
    pub generation: u64,
    /// Deterministic simulation tick.
    pub sim_tick: u64,
    /// Effective transaction lifecycle status.
    pub lifecycle_status: NarrativeCheckpointLifecycleStatus,
    /// Whether this checkpoint is currently active.
    pub is_active: bool,
    /// Active canonical BCP-47 locale tag.
    pub active_locale: String,
    /// Active localization bundle BLAKE3 digest hex.
    pub locale_bundle_blake3_hex: String,
    /// Orphan anchor re-anchoring policy.
    pub orphan_reanchor_policy: NarrativeOrphanAnchorPolicyView,
    /// Number of active narrative anchors in this checkpoint.
    pub anchor_count: usize,
    /// Number of distinct narrative graphs referenced by active anchors.
    pub graph_count: usize,
    /// Sorted list of distinct narrative graph identifiers.
    pub graphs: Vec<String>,
    /// Sum of `visit_count` across all active anchors (saturating).
    pub total_visit_count: u64,
    /// Total number of orphan anchor audit entries recorded.
    pub orphan_audit_count: usize,
    /// Number of orphan anchor audits where `resolved_node_id` is `None`.
    pub unresolved_orphan_count: usize,
    /// Pure-integer anchor re-anchoring survival rate in basis points (`0..=10_000`).
    pub anchor_survival_bps: u32,
    /// Sorted checkpoint tags.
    pub tags: Vec<String>,
    /// Deterministic metadata map.
    pub metadata: BTreeMap<String, String>,
    /// Content integrity BLAKE3 digest hex.
    pub content_blake3_hex: String,
    /// Whether integrity digest verification passed.
    pub digest_verified: bool,
    /// Whether this checkpoint is an eligible rollback target
    /// (`!is_active && digest_verified && !lifecycle_status.is_quarantined()`).
    pub rollback_eligible: bool,
    /// Optional source generation if created by rolling back.
    pub restored_from_generation: Option<u64>,
    /// Deterministically sorted active anchor entries.
    pub anchors: Vec<NarrativeCheckpointAnchorInput>,
    /// Deterministically sorted orphan anchor audit entries.
    pub orphan_audits: Vec<NarrativeCheckpointOrphanAuditInput>,
}

/// Single active narrative anchor difference between two checkpoint generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointAnchorDiffRow {
    /// Stable dialogue/quest anchor key.
    pub anchor_key: String,
    /// Diff classification (`Added`, `Removed`, or `Modified`).
    pub kind: NarrativeCheckpointDiffKind,
    /// Graph identifier in baseline checkpoint (`None` for `Added`).
    pub before_graph_id: Option<String>,
    /// Graph identifier in target checkpoint (`None` for `Removed`).
    pub after_graph_id: Option<String>,
    /// Node identifier in baseline checkpoint (`None` for `Added`).
    pub before_node_id: Option<String>,
    /// Node identifier in target checkpoint (`None` for `Removed`).
    pub after_node_id: Option<String>,
    /// Visit count in baseline checkpoint (`None` for `Added`).
    pub before_visit_count: Option<u64>,
    /// Visit count in target checkpoint (`None` for `Removed`).
    pub after_visit_count: Option<u64>,
    /// Net visit count delta (`after - before`, saturating to `i64`).
    pub visit_count_delta: i64,
}

/// Deterministic structural diff between two narrative checkpoint generations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointVersionDiff {
    /// Baseline checkpoint generation.
    pub from_generation: u64,
    /// Target checkpoint generation.
    pub to_generation: u64,
    /// Baseline simulation tick.
    pub from_sim_tick: u64,
    /// Target simulation tick.
    pub to_sim_tick: u64,
    /// Net simulation tick delta (`to_sim_tick - from_sim_tick`, saturating to `i64`).
    pub sim_tick_delta: i64,
    /// Baseline content integrity digest hex.
    pub from_content_blake3_hex: String,
    /// Target content integrity digest hex.
    pub to_content_blake3_hex: String,
    /// Whether `active_locale` changed between baseline and target.
    pub locale_changed: bool,
    /// Baseline `active_locale`.
    pub from_locale: String,
    /// Target `active_locale`.
    pub to_locale: String,
    /// Whether `locale_bundle_blake3_hex` changed between baseline and target.
    pub locale_bundle_changed: bool,
    /// Baseline localization bundle digest hex.
    pub from_locale_bundle_blake3_hex: String,
    /// Target localization bundle digest hex.
    pub to_locale_bundle_blake3_hex: String,
    /// Whether `orphan_reanchor_policy` changed between baseline and target.
    pub policy_changed: bool,
    /// Baseline orphan re-anchor policy.
    pub from_policy: NarrativeOrphanAnchorPolicyView,
    /// Target orphan re-anchor policy.
    pub to_policy: NarrativeOrphanAnchorPolicyView,
    /// Count of added anchors.
    pub added_anchor_count: usize,
    /// Count of removed anchors.
    pub removed_anchor_count: usize,
    /// Count of modified anchors.
    pub modified_anchor_count: usize,
    /// Count of unchanged anchors.
    pub unchanged_anchor_count: usize,
    /// Net orphan audit count delta (`to - from`, saturating to `i64`).
    pub orphan_audit_count_delta: i64,
    /// Sorted tags added in target checkpoint.
    pub added_tags: Vec<String>,
    /// Sorted tags removed in target checkpoint.
    pub removed_tags: Vec<String>,
    /// Deterministically sorted anchor diffs by `anchor_key`.
    pub anchor_diffs: Vec<NarrativeCheckpointAnchorDiffRow>,
    /// Domain-separated BLAKE3 digest hex covering this version diff.
    pub diff_blake3_hex: String,
}

impl NarrativeCheckpointVersionDiff {
    /// Returns `true` when there are no structural differences between the two checkpoints.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.anchor_diffs.is_empty()
            && !self.locale_changed
            && !self.locale_bundle_changed
            && !self.policy_changed
            && self.orphan_audit_count_delta == 0
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
    }
}

/// Projected row representing an isolated corrupted or tampered checkpoint artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointQuarantineRow {
    /// Optional logical generation associated with the isolated artifact.
    pub generation: Option<u64>,
    /// Original file path before quarantine.
    pub original_path: String,
    /// Destination path inside quarantine or removal marker.
    pub quarantined_path: String,
    /// Raw file content BLAKE3 digest hex.
    pub raw_blake3_hex: String,
    /// Machine-readable error code.
    pub error_code: String,
    /// Diagnostic reason string.
    pub reason: String,
    /// Assigned diagnostic severity.
    pub severity: NarrativeCheckpointPanelSeverity,
}

/// Pre-rollback impact assessment and readiness report for a target checkpoint generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointRollbackPreflight {
    /// Currently active logical generation before rollback (`None` if empty).
    pub active_generation: Option<u64>,
    /// Requested target logical generation to roll back to.
    pub target_generation: u64,
    /// Rollback readiness verdict.
    pub readiness: NarrativeCheckpointRollbackReadiness,
    /// Blocking error explanations preventing rollback (empty unless `Blocked`).
    pub blocking_reasons: Vec<String>,
    /// Non-blocking warnings surfaced prior to rollback.
    pub warnings: Vec<String>,
    /// Total number of anchors that would be added, removed, or modified by rolling back.
    pub affected_anchor_count: usize,
    /// Count of anchors added by rolling back to `target_generation`.
    pub added_anchor_count: usize,
    /// Count of anchors removed by rolling back to `target_generation`.
    pub removed_anchor_count: usize,
    /// Count of anchors modified by rolling back to `target_generation`.
    pub modified_anchor_count: usize,
    /// Whether rolling back would change `active_locale`.
    pub locale_changes: bool,
    /// Whether rolling back would change `locale_bundle_blake3_hex`.
    pub locale_bundle_changes: bool,
    /// Whether rolling back would move `sim_tick` backward.
    pub sim_tick_regresses: bool,
    /// Unresolved orphan anchor count present in the target checkpoint.
    pub target_unresolved_orphan_count: usize,
    /// Target checkpoint content BLAKE3 digest hex (`None` when target is missing).
    pub target_content_blake3_hex: Option<String>,
    /// Full structural diff from active checkpoint to target checkpoint when both exist.
    pub diff: Option<NarrativeCheckpointVersionDiff>,
}

/// Structured diagnostic alert entry emitted by the narrative checkpoint panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointAlert {
    /// Severity level.
    pub severity: NarrativeCheckpointPanelSeverity,
    /// Alert classification kind.
    pub kind: NarrativeCheckpointAlertKind,
    /// Optional associated logical generation.
    pub generation: Option<u64>,
    /// Canonical subject identifier (for example, generation label, locale tag, or file path).
    pub subject: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Aggregated pure-integer summary metrics for [`NarrativeCheckpointPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointSummary {
    /// Total retained checkpoints before filtering.
    pub total_checkpoint_count: usize,
    /// Number of checkpoint rows visible after applying the active filter.
    pub displayed_checkpoint_count: usize,
    /// Number of retained checkpoints in `Active` status.
    pub active_count: usize,
    /// Number of retained checkpoints in `Committed` status.
    pub committed_count: usize,
    /// Number of retained checkpoints in `RolledBack` status.
    pub rolled_back_count: usize,
    /// Number of retained checkpoints in `Quarantined` status.
    pub quarantined_checkpoint_count: usize,
    /// Number of retained checkpoints whose digests verified cleanly.
    pub valid_digest_count: usize,
    /// Number of retained checkpoints whose digests failed verification.
    pub invalid_digest_count: usize,
    /// Number of retained checkpoints eligible as rollback targets.
    pub rollback_eligible_count: usize,
    /// Currently active logical generation.
    pub active_generation: Option<u64>,
    /// Highest logical generation among retained checkpoints.
    pub latest_generation: Option<u64>,
    /// Lowest logical generation among retained checkpoints.
    pub oldest_generation: Option<u64>,
    /// Total orphan anchor audit entries across retained checkpoints.
    pub total_orphan_audit_count: usize,
    /// Total unresolved orphan anchor audit entries across retained checkpoints.
    pub total_unresolved_orphan_count: usize,
    /// Total isolated quarantine artifact rows visible after filtering.
    pub quarantined_record_count: usize,
    /// Count of stale `.tmp` files removed during recovery.
    pub removed_temp_file_count: usize,
    /// Count of stale `.bak` files cleaned during recovery.
    pub cleaned_backup_count: usize,
    /// Count of checkpoints restored from `.bak` backups during recovery.
    pub restored_checkpoint_count: usize,
    /// Whether `checkpoint_index.ron` was restored from `.bak` during recovery.
    pub index_restored: bool,
    /// Optional configured bounded ring retention limit (`max_checkpoints`).
    pub max_checkpoints_limit: Option<usize>,
    /// Pure-integer ring utilization in basis points (`0..=10_000`) when `max_checkpoints_limit` is set.
    pub ring_utilization_bps: Option<u32>,
    /// Pure-integer transaction commit/operational success rate in basis points (`0..=10_000`).
    pub commit_success_bps: u32,
    /// Pure-integer digest integrity pass rate in basis points (`0..=10_000`).
    pub digest_integrity_bps: u32,
    /// Pure-integer orphan anchor re-anchoring success rate in basis points (`0..=10_000`).
    pub reanchor_success_bps: u32,
    /// Overall health score in permille (`0..=1000`, pure integer).
    pub health_score_permille: u32,
    /// Overall health status classification.
    pub health_status: NarrativeCheckpointHealthStatus,
    /// Total number of displayed alerts.
    pub total_alert_count: usize,
    /// Alert counts keyed by severity label (`"info"`, `"warning"`, `"error"`, `"critical"`).
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts keyed by alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Highest severity among displayed alerts (`None` when no alerts exist).
    pub highest_severity: Option<NarrativeCheckpointPanelSeverity>,
    /// Single-line deterministic status summary suitable for logs or status bars.
    pub one_line_summary: String,
}

/// Complete deterministic projection snapshot of the narrative checkpoint & rollback inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeCheckpointPanelSnapshot {
    /// Serialized document schema version (`NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Currently active logical checkpoint generation.
    pub active_generation: Option<u64>,
    /// Active filter and sort specification.
    pub filter: NarrativeCheckpointFilter,
    /// Filtered and deterministically sorted checkpoint timeline rows.
    pub checkpoints: Vec<NarrativeCheckpointRow>,
    /// Optional inter-generation diff between two selected checkpoints.
    pub version_diff: Option<NarrativeCheckpointVersionDiff>,
    /// Filtered and deterministically sorted quarantine records.
    pub quarantined_records: Vec<NarrativeCheckpointQuarantineRow>,
    /// Optional rollback preflight report for the target generation.
    pub rollback_preflight: Option<NarrativeCheckpointRollbackPreflight>,
    /// Filtered and deterministically sorted diagnostic alerts.
    pub alerts: Vec<NarrativeCheckpointAlert>,
    /// Aggregated pure-integer summary counters and health status.
    pub summary: NarrativeCheckpointSummary,
    /// Domain-separated BLAKE3 state digest hex covering the entire snapshot.
    pub state_hash_blake3: String,
}

impl NarrativeCheckpointPanelSnapshot {
    /// Computes the domain-separated BLAKE3 state hash into a caller-provided scratch buffer.
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(NARRATIVE_CHECKPOINT_PANEL_DIGEST_DOMAIN);
        write_u32(scratch, self.schema_version);
        write_opt_u64(scratch, self.active_generation);
        write_filter_bytes(scratch, &self.filter);

        write_usize(scratch, self.checkpoints.len());
        for row in &self.checkpoints {
            write_checkpoint_row_bytes(scratch, row);
        }

        match &self.version_diff {
            Some(diff) => {
                scratch.push(1);
                write_version_diff_bytes(scratch, diff);
            }
            None => scratch.push(0),
        }

        write_usize(scratch, self.quarantined_records.len());
        for q in &self.quarantined_records {
            write_opt_u64(scratch, q.generation);
            write_str(scratch, &q.original_path);
            write_str(scratch, &q.quarantined_path);
            write_str(scratch, &q.raw_blake3_hex);
            write_str(scratch, &q.error_code);
            write_str(scratch, &q.reason);
            scratch.push(q.severity.rank());
        }

        match &self.rollback_preflight {
            Some(pf) => {
                scratch.push(1);
                write_opt_u64(scratch, pf.active_generation);
                write_u64(scratch, pf.target_generation);
                scratch.push(pf.readiness.rank());
                write_str_slice(scratch, &pf.blocking_reasons);
                write_str_slice(scratch, &pf.warnings);
                write_usize(scratch, pf.affected_anchor_count);
                write_usize(scratch, pf.added_anchor_count);
                write_usize(scratch, pf.removed_anchor_count);
                write_usize(scratch, pf.modified_anchor_count);
                scratch.push(u8::from(pf.locale_changes));
                scratch.push(u8::from(pf.locale_bundle_changes));
                scratch.push(u8::from(pf.sim_tick_regresses));
                write_usize(scratch, pf.target_unresolved_orphan_count);
                write_opt_str(scratch, pf.target_content_blake3_hex.as_deref());
                match &pf.diff {
                    Some(diff) => {
                        scratch.push(1);
                        write_version_diff_bytes(scratch, diff);
                    }
                    None => scratch.push(0),
                }
            }
            None => scratch.push(0),
        }

        write_usize(scratch, self.alerts.len());
        for alert in &self.alerts {
            scratch.push(alert.severity.rank());
            scratch.push(alert.kind.rank());
            write_opt_u64(scratch, alert.generation);
            write_str(scratch, &alert.subject);
            write_str(scratch, &alert.message);
        }

        write_summary_bytes(scratch, &self.summary);

        *blake3::hash(scratch).as_bytes()
    }

    /// Computes the domain-separated BLAKE3 state hash of this snapshot.
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// Verifies that `state_hash_blake3` matches the recomputed domain-separated BLAKE3 digest.
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        let expected = encode_lower_hex(&self.compute_state_hash());
        self.state_hash_blake3 == expected
    }

    /// Returns a deterministically filtered and sorted clone of this snapshot with refreshed summary and digest.
    #[must_use]
    pub fn filtered(&self, filter: &NarrativeCheckpointFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let locale_lower = filter.locale_filter.as_deref().map(str::to_ascii_lowercase);
        let query_lower = filter
            .search_query
            .as_deref()
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        next.checkpoints.retain(|row| {
            if let Some(min_gen) = filter.min_generation
                && row.generation < min_gen
            {
                return false;
            }
            if let Some(max_gen) = filter.max_generation
                && row.generation > max_gen
            {
                return false;
            }
            if let Some(status) = filter.status_filter
                && row.lifecycle_status != status
            {
                return false;
            }
            if let Some(ref loc) = locale_lower
                && row.active_locale.to_ascii_lowercase() != *loc
            {
                return false;
            }
            if let Some(policy) = filter.policy_filter
                && row.orphan_reanchor_policy != policy
            {
                return false;
            }
            if let Some(ref tag) = filter.tag_filter
                && !row.tags.iter().any(|candidate| candidate == tag)
            {
                return false;
            }
            if filter.only_active && !row.is_active {
                return false;
            }
            if filter.only_digest_invalid && row.digest_verified {
                return false;
            }
            if filter.only_rollback_eligible && !row.rollback_eligible {
                return false;
            }
            if filter.only_with_orphans && row.orphan_audit_count == 0 {
                return false;
            }
            if let Some(ref q) = query_lower {
                let gen_str = row.generation.to_string();
                let tick_str = row.sim_tick.to_string();
                let hit = gen_str.contains(q.as_str())
                    || tick_str.contains(q.as_str())
                    || row.lifecycle_status.as_str().contains(q.as_str())
                    || row.active_locale.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .locale_bundle_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.orphan_reanchor_policy.as_str().contains(q.as_str())
                    || row
                        .graphs
                        .iter()
                        .any(|g| g.to_ascii_lowercase().contains(q.as_str()))
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                    || row.anchors.iter().any(|a| {
                        a.anchor_key.to_ascii_lowercase().contains(q.as_str())
                            || a.graph_id.to_ascii_lowercase().contains(q.as_str())
                            || a.node_id.to_ascii_lowercase().contains(q.as_str())
                    });
                if !hit {
                    return false;
                }
            }
            true
        });

        sort_checkpoint_rows(&mut next.checkpoints, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.anchor_diffs.retain(|entry| {
                if let Some(kind) = filter.diff_kind_filter
                    && entry.kind != kind
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let hit = entry.anchor_key.to_ascii_lowercase().contains(q.as_str())
                        || entry
                            .before_graph_id
                            .as_deref()
                            .is_some_and(|g| g.to_ascii_lowercase().contains(q.as_str()))
                        || entry
                            .after_graph_id
                            .as_deref()
                            .is_some_and(|g| g.to_ascii_lowercase().contains(q.as_str()))
                        || entry
                            .before_node_id
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(q.as_str()))
                        || entry
                            .after_node_id
                            .as_deref()
                            .is_some_and(|n| n.to_ascii_lowercase().contains(q.as_str()));
                    if !hit {
                        return false;
                    }
                }
                true
            });
            diff.diff_blake3_hex = compute_version_diff_digest_hex(diff);
        }

        if let Some(ref q) = query_lower {
            next.quarantined_records.retain(|row| {
                row.generation
                    .is_some_and(|g| g.to_string().contains(q.as_str()))
                    || row.original_path.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .quarantined_path
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.error_code.to_ascii_lowercase().contains(q.as_str())
                    || row.reason.to_ascii_lowercase().contains(q.as_str())
                    || row.raw_blake3_hex.to_ascii_lowercase().contains(q.as_str())
            });
        }

        next.alerts.retain(|alert| {
            if let Some(min_sev) = filter.min_alert_severity
                && alert.severity < min_sev
            {
                return false;
            }
            if let Some(kind) = filter.alert_kind_filter
                && alert.kind != kind
            {
                return false;
            }
            if let Some(ref q) = query_lower {
                let gen_hit = alert
                    .generation
                    .is_some_and(|g| g.to_string().contains(q.as_str()));
                let hit = gen_hit
                    || alert.subject.to_ascii_lowercase().contains(q.as_str())
                    || alert.message.to_ascii_lowercase().contains(q.as_str())
                    || alert.kind.as_str().contains(q.as_str());
                if !hit {
                    return false;
                }
            }
            true
        });

        next.recompute_summary_and_digest();
        next
    }

    /// Serializes this snapshot to canonical LF-terminated RON into `out` (reusing buffer capacity).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let config = PrettyConfig::new()
            .new_line("\n")
            .indentor("  ")
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        let raw = ron::ser::to_string_pretty(self, config).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// Serializes this snapshot to a canonical LF-terminated RON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// Deserializes a snapshot from RON and validates `schema_version` and self-digest integrity.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] on syntax, schema-version, or digest mismatch.
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        parsed.validate_integrity("ron")?;
        Ok(parsed)
    }

    /// Serializes this snapshot to deterministic LF-terminated JSON into `out` (reusing buffer capacity).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        out.clear();
        let raw = if pretty {
            serde_json::to_string_pretty(self)
        } else {
            serde_json::to_string(self)
        }
        .map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// Serializes this snapshot to a deterministic LF-terminated JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty)?;
        Ok(out)
    }

    /// Serializes this snapshot to pretty LF-terminated canonical JSON into `out`.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(out, true)
    }

    /// Serializes this snapshot to a pretty LF-terminated canonical JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json(true)
    }

    /// Deserializes a snapshot from JSON and validates `schema_version` and self-digest integrity.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] on syntax, schema-version, or digest mismatch.
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.validate_integrity("json")?;
        Ok(parsed)
    }

    /// Formats a deterministic LF-only diagnostic summary into `out` (reusing buffer capacity).
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "Narrative & Localization Hot-Reload Checkpoint Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_generation: {} commit_bps: {} digest_bps: {} reanchor_bps: {}",
            self.active_generation
                .map_or_else(|| String::from("none"), |g| g.to_string()),
            self.summary.commit_success_bps,
            self.summary.digest_integrity_bps,
            self.summary.reanchor_success_bps
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}->{}] locale={}->{} added={} removed={} modified={} unchanged={} tick_delta={}",
                diff.from_generation,
                diff.to_generation,
                diff.from_locale,
                diff.to_locale,
                diff.added_anchor_count,
                diff.removed_anchor_count,
                diff.modified_anchor_count,
                diff.unchanged_anchor_count,
                diff.sim_tick_delta
            );
        }
        if let Some(ref pf) = self.rollback_preflight {
            let _ = writeln!(
                out,
                "rollback_preflight[target={}] readiness={} affected={} warnings={} blockers={}",
                pf.target_generation,
                pf.readiness.as_str(),
                pf.affected_anchor_count,
                pf.warnings.len(),
                pf.blocking_reasons.len()
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert[{}][{}] subject={} msg={}",
                alert.severity.as_str(),
                alert.kind.as_str(),
                alert.subject,
                alert.message
            );
        }
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for logs or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(384);
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION
                ),
            });
        }
        let expected = encode_lower_hex(&self.compute_state_hash());
        if self.state_hash_blake3 != expected {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "state_hash_blake3 mismatch: found {}, expected {}",
                    self.state_hash_blake3, expected
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_digest(&mut self) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            NarrativeCheckpointPanelSeverity::Info,
            NarrativeCheckpointPanelSeverity::Warning,
            NarrativeCheckpointPanelSeverity::Error,
            NarrativeCheckpointPanelSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<NarrativeCheckpointPanelSeverity> = None;

        for alert in &self.alerts {
            *severity_counts
                .entry(String::from(alert.severity.as_str()))
                .or_insert(0) += 1;
            *alert_kind_counts
                .entry(String::from(alert.kind.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(current) if current >= alert.severity => current,
                _ => alert.severity,
            });
        }

        self.summary.displayed_checkpoint_count = self.checkpoints.len();
        self.summary.quarantined_record_count = self.quarantined_records.len();
        self.summary.total_alert_count = self.alerts.len();

        let critical_count = severity_counts
            .get(NarrativeCheckpointPanelSeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(NarrativeCheckpointPanelSeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(NarrativeCheckpointPanelSeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = (critical_count as u32)
            .saturating_mul(350)
            .saturating_add((error_count as u32).saturating_mul(200))
            .saturating_add((warning_count as u32).saturating_mul(75));
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.invalid_digest_count > 0
            || self.summary.quarantined_checkpoint_count > 0
            || !self.quarantined_records.is_empty()
        {
            NarrativeCheckpointHealthStatus::Unhealthy
        } else if warning_count > 0
            || self.summary.total_unresolved_orphan_count > 0
            || self.summary.index_restored
            || self.summary.restored_checkpoint_count > 0
        {
            NarrativeCheckpointHealthStatus::Degraded
        } else {
            NarrativeCheckpointHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille checkpoints={}/{} active={} commit_bps={} digest_bps={} reanchor_bps={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_checkpoint_count,
            self.summary.total_checkpoint_count,
            self.active_generation
                .map_or_else(|| String::from("none"), |g| g.to_string()),
            self.summary.commit_success_bps,
            self.summary.digest_integrity_bps,
            self.summary.reanchor_success_bps,
            self.quarantined_records.len(),
            self.alerts.len(),
        );

        self.summary.health_score_permille = health_score_permille;
        self.summary.health_status = health_status;
        self.summary.severity_counts = severity_counts;
        self.summary.alert_kind_counts = alert_kind_counts;
        self.summary.highest_severity = highest_severity;
        self.summary.one_line_summary = one_line_summary;

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Stateful narrative and localization hot-reload transaction checkpoint & rollback inspection panel.
#[derive(Debug, Clone)]
pub struct NarrativeCheckpointPanel {
    normalized_checkpoints: BTreeMap<u64, NarrativeCheckpointRecordInput>,
    active_generation: Option<u64>,
    filter: NarrativeCheckpointFilter,
    base_snapshot: NarrativeCheckpointPanelSnapshot,
    latest_snapshot: NarrativeCheckpointPanelSnapshot,
}

impl NarrativeCheckpointPanel {
    /// Performs a stateless deterministic projection from [`NarrativeCheckpointPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if explicit compare generations are requested but missing.
    pub fn project(
        input: &NarrativeCheckpointPanelInput,
    ) -> Result<NarrativeCheckpointPanelSnapshot, InspectorError> {
        let (snapshot, _) = project_checkpoints_impl(input)?;
        Ok(snapshot)
    }

    /// Creates a stateful inspection panel initialized from [`NarrativeCheckpointPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &NarrativeCheckpointPanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_checkpoints) = project_checkpoints_impl(input)?;
        let active_generation = base_snapshot.active_generation;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_checkpoints,
            active_generation,
            filter: NarrativeCheckpointFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &NarrativeCheckpointPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &NarrativeCheckpointPanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &NarrativeCheckpointFilter {
        &self.filter
    }

    /// Applies a new filter and sort order to the panel and returns the updated snapshot.
    pub fn apply_filter(
        &mut self,
        filter: NarrativeCheckpointFilter,
    ) -> &NarrativeCheckpointPanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// Resets the active filter back to default and returns the updated snapshot.
    pub fn reset_filter(&mut self) -> &NarrativeCheckpointPanelSnapshot {
        self.apply_filter(NarrativeCheckpointFilter::default())
    }

    /// Computes a deterministic structural diff between any two retained checkpoint generations.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either `from_generation` or `to_generation` is not present.
    pub fn compare_generations(
        &self,
        from_generation: u64,
        to_generation: u64,
    ) -> Result<NarrativeCheckpointVersionDiff, InspectorError> {
        let from = self
            .normalized_checkpoints
            .get(&from_generation)
            .ok_or_else(|| {
                InspectorError::Asset(format!("checkpoint generation {from_generation} not found"))
            })?;
        let to = self
            .normalized_checkpoints
            .get(&to_generation)
            .ok_or_else(|| {
                InspectorError::Asset(format!("checkpoint generation {to_generation} not found"))
            })?;
        Ok(compute_version_diff(from, to))
    }

    /// Evaluates rollback preflight readiness for a candidate target logical generation.
    #[must_use]
    pub fn preflight_rollback(
        &self,
        target_generation: u64,
    ) -> NarrativeCheckpointRollbackPreflight {
        evaluate_rollback_preflight(
            self.active_generation,
            target_generation,
            &self.normalized_checkpoints,
        )
    }

    /// Updates the panel's selected version diff pair and re-applies the active filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either generation does not exist.
    pub fn set_compare_pair(
        &mut self,
        from_generation: u64,
        to_generation: u64,
    ) -> Result<&NarrativeCheckpointPanelSnapshot, InspectorError> {
        let diff = self.compare_generations(from_generation, to_generation)?;
        self.base_snapshot.version_diff = Some(diff);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        Ok(&self.latest_snapshot)
    }

    /// Updates the panel's selected rollback preflight target and re-applies the active filter.
    pub fn set_rollback_target(
        &mut self,
        target_generation: u64,
    ) -> &NarrativeCheckpointPanelSnapshot {
        let preflight = self.preflight_rollback(target_generation);
        self.base_snapshot.rollback_preflight = Some(preflight);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// Serializes the active snapshot to canonical RON into `out` (reusing buffer capacity).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_ron_into(out)
    }

    /// Serializes the active snapshot to a canonical LF-terminated RON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_ron()
    }

    /// Serializes the active snapshot to deterministic JSON into `out` (reusing buffer capacity).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        self.latest_snapshot.to_deterministic_json_into(out, pretty)
    }

    /// Serializes the active snapshot to a deterministic LF-terminated JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        self.latest_snapshot.to_deterministic_json(pretty)
    }

    /// Serializes the active snapshot to pretty canonical JSON into `out` (reusing buffer capacity).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_json_into(out)
    }

    /// Serializes the active snapshot to a pretty canonical JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_json()
    }

    /// Formats a deterministic LF-only diagnostic summary into `out` (reusing buffer capacity).
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.latest_snapshot.one_click_diagnostic_summary_into(out);
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for logs or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.latest_snapshot.one_click_diagnostic_summary()
    }
}

fn project_checkpoints_impl(
    input: &NarrativeCheckpointPanelInput,
) -> Result<
    (
        NarrativeCheckpointPanelSnapshot,
        BTreeMap<u64, NarrativeCheckpointRecordInput>,
    ),
    InspectorError,
> {
    let mut normalized_checkpoints: BTreeMap<u64, NarrativeCheckpointRecordInput> = BTreeMap::new();
    let mut duplicate_generations: BTreeSet<u64> = BTreeSet::new();

    for raw in &input.checkpoints {
        let normalized = normalize_checkpoint_input(raw);
        if let Some(existing) = normalized_checkpoints.get(&normalized.generation) {
            duplicate_generations.insert(normalized.generation);
            if checkpoint_input_tie_key(&normalized) < checkpoint_input_tie_key(existing) {
                normalized_checkpoints.insert(normalized.generation, normalized);
            }
        } else {
            normalized_checkpoints.insert(normalized.generation, normalized);
        }
    }

    let active_generation = input.active_generation.or_else(|| {
        normalized_checkpoints
            .values()
            .rev()
            .find(|cp| cp.lifecycle_status == NarrativeCheckpointLifecycleStatus::Active)
            .map(|cp| cp.generation)
    });

    for cp in normalized_checkpoints.values_mut() {
        if active_generation == Some(cp.generation) && !cp.lifecycle_status.is_quarantined() {
            cp.lifecycle_status = NarrativeCheckpointLifecycleStatus::Active;
        } else if cp.lifecycle_status == NarrativeCheckpointLifecycleStatus::Active
            && active_generation != Some(cp.generation)
        {
            cp.lifecycle_status = if cp.restored_from_generation.is_some() {
                NarrativeCheckpointLifecycleStatus::RolledBack
            } else {
                NarrativeCheckpointLifecycleStatus::Committed
            };
        }
    }

    let mut alerts: Vec<NarrativeCheckpointAlert> = Vec::new();

    for &dup_gen in &duplicate_generations {
        push_alert(
            &mut alerts,
            NarrativeCheckpointAlertKind::DuplicateCheckpointGeneration,
            Some(dup_gen),
            format!("gen:{dup_gen}"),
            format!("duplicate checkpoint generation {dup_gen} detected in input stream"),
        );
    }

    let generations: Vec<u64> = normalized_checkpoints.keys().copied().collect();
    for pair in generations.windows(2) {
        if pair[1] > pair[0].saturating_add(1) {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::GenerationGapDetected,
                Some(pair[1]),
                format!("gen:{}..{}", pair[0], pair[1]),
                format!(
                    "non-contiguous checkpoint generation gap detected between {} and {}",
                    pair[0], pair[1]
                ),
            );
        }
    }

    if let Some(active) = active_generation {
        match normalized_checkpoints.get(&active) {
            None => {
                push_alert(
                    &mut alerts,
                    NarrativeCheckpointAlertKind::ActiveGenerationNotFound,
                    Some(active),
                    format!("gen:{active}"),
                    format!(
                        "configured active generation {active} is not present in retained checkpoints"
                    ),
                );
            }
            Some(cp) if cp.lifecycle_status.is_quarantined() => {
                push_alert(
                    &mut alerts,
                    NarrativeCheckpointAlertKind::ActiveCheckpointQuarantined,
                    Some(active),
                    format!("gen:{active}"),
                    format!("active checkpoint generation {active} is marked quarantined"),
                );
            }
            _ => {}
        }
    } else if !normalized_checkpoints.is_empty() {
        push_alert(
            &mut alerts,
            NarrativeCheckpointAlertKind::ActiveCheckpointMissing,
            None,
            String::from("active_generation"),
            String::from("no active checkpoint generation is set while retained checkpoints exist"),
        );
    }

    let mut rows: Vec<NarrativeCheckpointRow> = Vec::with_capacity(normalized_checkpoints.len());
    let mut active_count = 0_usize;
    let mut committed_count = 0_usize;
    let mut rolled_back_count = 0_usize;
    let mut quarantined_checkpoint_count = 0_usize;
    let mut valid_digest_count = 0_usize;
    let mut invalid_digest_count = 0_usize;
    let mut rollback_eligible_count = 0_usize;
    let mut total_orphan_audit_count = 0_usize;
    let mut total_unresolved_orphan_count = 0_usize;

    for cp in normalized_checkpoints.values() {
        let row = project_checkpoint_row(cp, active_generation);
        match row.lifecycle_status {
            NarrativeCheckpointLifecycleStatus::Active => active_count += 1,
            NarrativeCheckpointLifecycleStatus::Committed => committed_count += 1,
            NarrativeCheckpointLifecycleStatus::RolledBack => rolled_back_count += 1,
            NarrativeCheckpointLifecycleStatus::Quarantined => quarantined_checkpoint_count += 1,
        }
        if row.digest_verified {
            valid_digest_count += 1;
        } else {
            invalid_digest_count += 1;
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::CheckpointDigestMismatch,
                Some(row.generation),
                format!("gen:{}", row.generation),
                format!(
                    "checkpoint generation {} failed BLAKE3 integrity digest verification",
                    row.generation
                ),
            );
        }
        if row.rollback_eligible {
            rollback_eligible_count += 1;
        }
        total_orphan_audit_count = total_orphan_audit_count.saturating_add(row.orphan_audit_count);
        total_unresolved_orphan_count =
            total_unresolved_orphan_count.saturating_add(row.unresolved_orphan_count);

        if row.unresolved_orphan_count > 0 {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::UnresolvedOrphanAnchor,
                Some(row.generation),
                format!("gen:{}", row.generation),
                format!(
                    "checkpoint generation {} has {} unresolved orphan anchor(s)",
                    row.generation, row.unresolved_orphan_count
                ),
            );
        }
        if row.orphan_reanchor_policy == NarrativeOrphanAnchorPolicyView::FailHard
            && row.orphan_audit_count > 0
        {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::FailHardOrphanPolicyActive,
                Some(row.generation),
                format!("gen:{}", row.generation),
                format!(
                    "checkpoint generation {} recorded {} orphan audit(s) under FailHard policy",
                    row.generation, row.orphan_audit_count
                ),
            );
        }

        rows.push(row);
    }

    sort_checkpoint_rows(&mut rows, NarrativeCheckpointSortOrder::GenerationDesc);

    let mut quarantine_map: BTreeMap<
        (Option<u64>, String, String),
        NarrativeCheckpointQuarantineRow,
    > = BTreeMap::new();
    for q in &input.quarantined_records {
        insert_quarantine_row(&mut quarantine_map, q);
    }

    let mut removed_temp_file_count = 0_usize;
    let mut cleaned_backup_count = 0_usize;
    let mut restored_checkpoint_count = 0_usize;
    let mut index_restored = false;

    if let Some(ref recovery) = input.recovery {
        let mut temp_files = recovery.removed_temp_files.clone();
        temp_files.sort();
        temp_files.dedup();
        removed_temp_file_count = temp_files.len();

        let mut cleaned_baks = recovery.cleaned_backups.clone();
        cleaned_baks.sort();
        cleaned_baks.dedup();
        cleaned_backup_count = cleaned_baks.len();

        let mut restored = recovery.restored_checkpoints.clone();
        restored.sort_unstable();
        restored.dedup();
        restored_checkpoint_count = restored.len();
        index_restored = recovery.index_restored;

        if index_restored {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::RecoveryIndexRestored,
                None,
                String::from("checkpoint_index.ron"),
                String::from("checkpoint index was restored from .bak during crash recovery"),
            );
        }
        if restored_checkpoint_count > 0 {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::RecoveryCheckpointsRestored,
                restored.last().copied(),
                String::from("recovery.restored_checkpoints"),
                format!(
                    "restored {restored_checkpoint_count} checkpoint(s) from .bak backup during crash recovery"
                ),
            );
        }
        if removed_temp_file_count > 0 || cleaned_backup_count > 0 {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::RecoveryArtifactsCleaned,
                None,
                String::from("recovery.artifacts"),
                format!(
                    "cleaned {removed_temp_file_count} stale .tmp and {cleaned_backup_count} stale .bak file(s)"
                ),
            );
        }

        let mut corrupted_paths = recovery.removed_corrupted_or_orphaned_files.clone();
        corrupted_paths.sort();
        corrupted_paths.dedup();
        for path in corrupted_paths {
            let synthetic = NarrativeCheckpointQuarantineInput {
                generation: None,
                original_path: path.clone(),
                quarantined_path: path,
                raw_blake3_hex: String::new(),
                error_code: String::from("RECOVERY_CORRUPTED_OR_ORPHANED"),
                reason: String::from(
                    "corrupted half-write or uncommitted orphaned checkpoint file removed during recovery",
                ),
            };
            insert_quarantine_row(&mut quarantine_map, &synthetic);
        }
    }

    let quarantined_records: Vec<NarrativeCheckpointQuarantineRow> =
        quarantine_map.into_values().collect();
    for q in &quarantined_records {
        push_alert(
            &mut alerts,
            NarrativeCheckpointAlertKind::QuarantinedCheckpointRecord,
            q.generation,
            q.original_path.clone(),
            format!("quarantined artifact [{}]: {}", q.error_code, q.reason),
        );
    }

    let version_diff = match (input.compare_from_generation, input.compare_to_generation) {
        (Some(from_gen), Some(to_gen)) => {
            let from = normalized_checkpoints.get(&from_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_from_generation {from_gen} not found in checkpoints"
                ))
            })?;
            let to = normalized_checkpoints.get(&to_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_to_generation {to_gen} not found in checkpoints"
                ))
            })?;
            Some(compute_version_diff(from, to))
        }
        (Some(from_gen), None) => {
            let to_gen = active_generation
                .or_else(|| normalized_checkpoints.keys().next_back().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from(
                        "compare_from_generation set but no checkpoints exist",
                    ))
                })?;
            let from = normalized_checkpoints.get(&from_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_from_generation {from_gen} not found in checkpoints"
                ))
            })?;
            let to = normalized_checkpoints.get(&to_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "target generation {to_gen} not found in checkpoints"
                ))
            })?;
            Some(compute_version_diff(from, to))
        }
        (None, Some(to_gen)) => {
            let from_gen = active_generation
                .or_else(|| normalized_checkpoints.keys().next().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from(
                        "compare_to_generation set but no checkpoints exist",
                    ))
                })?;
            let from = normalized_checkpoints.get(&from_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "baseline generation {from_gen} not found in checkpoints"
                ))
            })?;
            let to = normalized_checkpoints.get(&to_gen).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_to_generation {to_gen} not found in checkpoints"
                ))
            })?;
            Some(compute_version_diff(from, to))
        }
        (None, None) => auto_select_compare_pair(active_generation, &normalized_checkpoints)
            .map(|(from, to)| compute_version_diff(from, to)),
    };

    if let Some(ref diff) = version_diff {
        if diff.locale_changed {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::LocaleChangedInDiff,
                Some(diff.to_generation),
                format!("{}->{}", diff.from_locale, diff.to_locale),
                format!(
                    "active_locale changed from {} to {} between gen {} and gen {}",
                    diff.from_locale, diff.to_locale, diff.from_generation, diff.to_generation
                ),
            );
        }
        if diff.locale_bundle_changed {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::LocaleBundleDigestChanged,
                Some(diff.to_generation),
                format!("gen:{}->{}", diff.from_generation, diff.to_generation),
                format!(
                    "localization bundle digest changed between gen {} and gen {}",
                    diff.from_generation, diff.to_generation
                ),
            );
        }
        if diff.removed_anchor_count > diff.added_anchor_count {
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::AnchorCountRegressed,
                Some(diff.to_generation),
                format!("gen:{}->{}", diff.from_generation, diff.to_generation),
                format!(
                    "active anchor count regressed ({} removed vs {} added) between gen {} and gen {}",
                    diff.removed_anchor_count,
                    diff.added_anchor_count,
                    diff.from_generation,
                    diff.to_generation
                ),
            );
        }
    }

    let rollback_target = input
        .rollback_target_generation
        .or_else(|| auto_select_rollback_target(active_generation, &normalized_checkpoints));

    let rollback_preflight = rollback_target.map(|target| {
        let pf = evaluate_rollback_preflight(active_generation, target, &normalized_checkpoints);
        if pf.readiness == NarrativeCheckpointRollbackReadiness::Blocked {
            let reason = pf
                .blocking_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| String::from("rollback target blocked"));
            push_alert(
                &mut alerts,
                NarrativeCheckpointAlertKind::RollbackBlocked,
                Some(target),
                format!("rollback:gen:{target}"),
                format!("rollback preflight to generation {target} blocked: {reason}"),
            );
        }
        pf
    });

    sort_alerts(&mut alerts);

    let total_checkpoint_count = normalized_checkpoints.len();
    let oldest_generation = normalized_checkpoints.keys().next().copied();
    let latest_generation = normalized_checkpoints.keys().next_back().copied();
    let ring_utilization_bps = input.max_checkpoints_limit.map(|limit| {
        if limit == 0 {
            NARRATIVE_CHECKPOINT_BPS_SCALE
        } else {
            compute_ratio_bps(total_checkpoint_count, limit)
        }
    });

    let non_quarantined_count = total_checkpoint_count.saturating_sub(quarantined_checkpoint_count);
    let commit_success_bps = compute_ratio_bps(non_quarantined_count, total_checkpoint_count);
    let digest_integrity_bps = compute_ratio_bps(valid_digest_count, total_checkpoint_count);
    let resolved_orphans = total_orphan_audit_count.saturating_sub(total_unresolved_orphan_count);
    let reanchor_success_bps = compute_ratio_bps(resolved_orphans, total_orphan_audit_count);

    let summary = NarrativeCheckpointSummary {
        total_checkpoint_count,
        displayed_checkpoint_count: rows.len(),
        active_count,
        committed_count,
        rolled_back_count,
        quarantined_checkpoint_count,
        valid_digest_count,
        invalid_digest_count,
        rollback_eligible_count,
        active_generation,
        latest_generation,
        oldest_generation,
        total_orphan_audit_count,
        total_unresolved_orphan_count,
        quarantined_record_count: quarantined_records.len(),
        removed_temp_file_count,
        cleaned_backup_count,
        restored_checkpoint_count,
        index_restored,
        max_checkpoints_limit: input.max_checkpoints_limit,
        ring_utilization_bps,
        commit_success_bps,
        digest_integrity_bps,
        reanchor_success_bps,
        health_score_permille: 1000,
        health_status: NarrativeCheckpointHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = NarrativeCheckpointPanelSnapshot {
        schema_version: NARRATIVE_CHECKPOINT_PANEL_SCHEMA_VERSION,
        active_generation,
        filter: NarrativeCheckpointFilter::default(),
        checkpoints: rows,
        version_diff,
        quarantined_records,
        rollback_preflight,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_checkpoints))
}

fn normalize_checkpoint_input(
    raw: &NarrativeCheckpointRecordInput,
) -> NarrativeCheckpointRecordInput {
    let mut anchors_by_key: BTreeMap<String, NarrativeCheckpointAnchorInput> = BTreeMap::new();
    for anchor in &raw.anchors {
        anchors_by_key
            .entry(anchor.anchor_key.clone())
            .and_modify(|existing| {
                if anchor < existing {
                    *existing = anchor.clone();
                }
            })
            .or_insert_with(|| anchor.clone());
    }
    let anchors: Vec<NarrativeCheckpointAnchorInput> = anchors_by_key.into_values().collect();

    let mut orphan_audit_entries = raw.orphan_audit_entries.clone();
    orphan_audit_entries.sort();
    orphan_audit_entries.dedup();

    NarrativeCheckpointRecordInput {
        generation: raw.generation,
        sim_tick: raw.sim_tick,
        lifecycle_status: raw.lifecycle_status,
        active_locale: raw.active_locale.clone(),
        locale_bundle_blake3_hex: raw.locale_bundle_blake3_hex.clone(),
        orphan_reanchor_policy: raw.orphan_reanchor_policy,
        anchors,
        orphan_audit_entries,
        tags: raw.tags.clone(),
        metadata: raw.metadata.clone(),
        content_blake3_hex: raw.content_blake3_hex.clone(),
        digest_verified: raw.digest_verified,
        restored_from_generation: raw.restored_from_generation,
    }
}

fn checkpoint_input_tie_key(cp: &NarrativeCheckpointRecordInput) -> (u8, u64, &str, &str) {
    (
        u8::from(!cp.digest_verified),
        cp.sim_tick,
        cp.content_blake3_hex.as_str(),
        cp.active_locale.as_str(),
    )
}

fn project_checkpoint_row(
    cp: &NarrativeCheckpointRecordInput,
    active_generation: Option<u64>,
) -> NarrativeCheckpointRow {
    let is_active =
        active_generation == Some(cp.generation) && !cp.lifecycle_status.is_quarantined();
    let mut graph_set: BTreeSet<String> = BTreeSet::new();
    let mut total_visit_count = 0_u64;

    for anchor in &cp.anchors {
        graph_set.insert(anchor.graph_id.clone());
        total_visit_count = total_visit_count.saturating_add(anchor.visit_count);
    }

    let orphan_audit_count = cp.orphan_audit_entries.len();
    let unresolved_orphan_count = cp
        .orphan_audit_entries
        .iter()
        .filter(|entry| entry.resolved_node_id.is_none())
        .count();
    let resolved_orphans = orphan_audit_count.saturating_sub(unresolved_orphan_count);
    let anchor_survival_bps = compute_ratio_bps(resolved_orphans, orphan_audit_count);

    let rollback_eligible =
        !is_active && cp.digest_verified && !cp.lifecycle_status.is_quarantined();

    NarrativeCheckpointRow {
        generation: cp.generation,
        sim_tick: cp.sim_tick,
        lifecycle_status: cp.lifecycle_status,
        is_active,
        active_locale: cp.active_locale.clone(),
        locale_bundle_blake3_hex: cp.locale_bundle_blake3_hex.clone(),
        orphan_reanchor_policy: cp.orphan_reanchor_policy,
        anchor_count: cp.anchors.len(),
        graph_count: graph_set.len(),
        graphs: graph_set.into_iter().collect(),
        total_visit_count,
        orphan_audit_count,
        unresolved_orphan_count,
        anchor_survival_bps,
        tags: cp.tags.iter().cloned().collect(),
        metadata: cp.metadata.clone(),
        content_blake3_hex: cp.content_blake3_hex.clone(),
        digest_verified: cp.digest_verified,
        rollback_eligible,
        restored_from_generation: cp.restored_from_generation,
        anchors: cp.anchors.clone(),
        orphan_audits: cp.orphan_audit_entries.clone(),
    }
}

fn compute_version_diff(
    from: &NarrativeCheckpointRecordInput,
    to: &NarrativeCheckpointRecordInput,
) -> NarrativeCheckpointVersionDiff {
    let from_map: BTreeMap<&str, &NarrativeCheckpointAnchorInput> = from
        .anchors
        .iter()
        .map(|a| (a.anchor_key.as_str(), a))
        .collect();
    let to_map: BTreeMap<&str, &NarrativeCheckpointAnchorInput> = to
        .anchors
        .iter()
        .map(|a| (a.anchor_key.as_str(), a))
        .collect();

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut anchor_diffs: Vec<NarrativeCheckpointAnchorDiffRow> = Vec::new();
    let mut added_anchor_count = 0_usize;
    let mut removed_anchor_count = 0_usize;
    let mut modified_anchor_count = 0_usize;
    let mut unchanged_anchor_count = 0_usize;

    for key in all_keys {
        match (from_map.get(key), to_map.get(key)) {
            (None, Some(after)) => {
                added_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiffRow {
                    anchor_key: String::from(key),
                    kind: NarrativeCheckpointDiffKind::Added,
                    before_graph_id: None,
                    after_graph_id: Some(after.graph_id.clone()),
                    before_node_id: None,
                    after_node_id: Some(after.node_id.clone()),
                    before_visit_count: None,
                    after_visit_count: Some(after.visit_count),
                    visit_count_delta: saturating_u64_diff_i64(after.visit_count, 0),
                });
            }
            (Some(before), None) => {
                removed_anchor_count += 1;
                anchor_diffs.push(NarrativeCheckpointAnchorDiffRow {
                    anchor_key: String::from(key),
                    kind: NarrativeCheckpointDiffKind::Removed,
                    before_graph_id: Some(before.graph_id.clone()),
                    after_graph_id: None,
                    before_node_id: Some(before.node_id.clone()),
                    after_node_id: None,
                    before_visit_count: Some(before.visit_count),
                    after_visit_count: None,
                    visit_count_delta: saturating_u64_diff_i64(0, before.visit_count),
                });
            }
            (Some(before), Some(after)) => {
                if before.graph_id == after.graph_id
                    && before.node_id == after.node_id
                    && before.visit_count == after.visit_count
                {
                    unchanged_anchor_count += 1;
                } else {
                    modified_anchor_count += 1;
                    anchor_diffs.push(NarrativeCheckpointAnchorDiffRow {
                        anchor_key: String::from(key),
                        kind: NarrativeCheckpointDiffKind::Modified,
                        before_graph_id: Some(before.graph_id.clone()),
                        after_graph_id: Some(after.graph_id.clone()),
                        before_node_id: Some(before.node_id.clone()),
                        after_node_id: Some(after.node_id.clone()),
                        before_visit_count: Some(before.visit_count),
                        after_visit_count: Some(after.visit_count),
                        visit_count_delta: saturating_u64_diff_i64(
                            after.visit_count,
                            before.visit_count,
                        ),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let added_tags: Vec<String> = to.tags.difference(&from.tags).cloned().collect();
    let removed_tags: Vec<String> = from.tags.difference(&to.tags).cloned().collect();

    let mut diff = NarrativeCheckpointVersionDiff {
        from_generation: from.generation,
        to_generation: to.generation,
        from_sim_tick: from.sim_tick,
        to_sim_tick: to.sim_tick,
        sim_tick_delta: saturating_u64_diff_i64(to.sim_tick, from.sim_tick),
        from_content_blake3_hex: from.content_blake3_hex.clone(),
        to_content_blake3_hex: to.content_blake3_hex.clone(),
        locale_changed: from.active_locale != to.active_locale,
        from_locale: from.active_locale.clone(),
        to_locale: to.active_locale.clone(),
        locale_bundle_changed: from.locale_bundle_blake3_hex != to.locale_bundle_blake3_hex,
        from_locale_bundle_blake3_hex: from.locale_bundle_blake3_hex.clone(),
        to_locale_bundle_blake3_hex: to.locale_bundle_blake3_hex.clone(),
        policy_changed: from.orphan_reanchor_policy != to.orphan_reanchor_policy,
        from_policy: from.orphan_reanchor_policy,
        to_policy: to.orphan_reanchor_policy,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        unchanged_anchor_count,
        orphan_audit_count_delta: saturating_u64_diff_i64(
            to.orphan_audit_entries.len() as u64,
            from.orphan_audit_entries.len() as u64,
        ),
        added_tags,
        removed_tags,
        anchor_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn evaluate_rollback_preflight(
    active_generation: Option<u64>,
    target_generation: u64,
    checkpoints: &BTreeMap<u64, NarrativeCheckpointRecordInput>,
) -> NarrativeCheckpointRollbackPreflight {
    let mut blocking_reasons: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if target_generation == 0 {
        blocking_reasons.push(String::from("target_generation must be >= 1"));
    }

    let Some(target) = checkpoints.get(&target_generation) else {
        blocking_reasons.push(format!(
            "target checkpoint generation {target_generation} does not exist in retained store"
        ));
        return NarrativeCheckpointRollbackPreflight {
            active_generation,
            target_generation,
            readiness: NarrativeCheckpointRollbackReadiness::Blocked,
            blocking_reasons,
            warnings,
            affected_anchor_count: 0,
            added_anchor_count: 0,
            removed_anchor_count: 0,
            modified_anchor_count: 0,
            locale_changes: false,
            locale_bundle_changes: false,
            sim_tick_regresses: false,
            target_unresolved_orphan_count: 0,
            target_content_blake3_hex: None,
            diff: None,
        };
    };

    if target.lifecycle_status.is_quarantined() {
        blocking_reasons.push(format!(
            "target checkpoint generation {target_generation} is quarantined and cannot be restored"
        ));
    }
    if !target.digest_verified {
        blocking_reasons.push(format!(
            "target checkpoint generation {target_generation} failed BLAKE3 content digest verification"
        ));
    }

    let target_unresolved_orphan_count = target
        .orphan_audit_entries
        .iter()
        .filter(|entry| entry.resolved_node_id.is_none())
        .count();

    if target_unresolved_orphan_count > 0 {
        warnings.push(format!(
            "target checkpoint generation {target_generation} carries {target_unresolved_orphan_count} unresolved orphan anchor(s)"
        ));
    }
    if target.orphan_reanchor_policy == NarrativeOrphanAnchorPolicyView::FailHard
        && !target.orphan_audit_entries.is_empty()
    {
        warnings.push(format!(
            "target checkpoint generation {target_generation} uses FailHard policy with recorded orphan audits"
        ));
    }

    let diff = active_generation
        .and_then(|active_gen| checkpoints.get(&active_gen))
        .map(|active| compute_version_diff(active, target));

    let (
        affected_anchor_count,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        locale_changes,
        locale_bundle_changes,
        sim_tick_regresses,
    ) = if let Some(ref d) = diff {
        if d.locale_changed {
            warnings.push(format!(
                "rolling back changes active_locale from {} to {}",
                d.from_locale, d.to_locale
            ));
        }
        if d.locale_bundle_changed {
            warnings.push(String::from(
                "rolling back changes the active localization bundle BLAKE3 digest",
            ));
        }
        if d.sim_tick_delta < 0 {
            warnings.push(format!(
                "rolling back regresses sim_tick from {} to {}",
                d.from_sim_tick, d.to_sim_tick
            ));
        }
        if d.removed_anchor_count > 0 {
            warnings.push(format!(
                "rolling back removes {} currently active narrative anchor(s)",
                d.removed_anchor_count
            ));
        }
        (
            d.added_anchor_count + d.removed_anchor_count + d.modified_anchor_count,
            d.added_anchor_count,
            d.removed_anchor_count,
            d.modified_anchor_count,
            d.locale_changed,
            d.locale_bundle_changed,
            d.sim_tick_delta < 0,
        )
    } else {
        (0, 0, 0, 0, false, false, false)
    };

    let readiness = if !blocking_reasons.is_empty() {
        NarrativeCheckpointRollbackReadiness::Blocked
    } else if active_generation == Some(target_generation) {
        NarrativeCheckpointRollbackReadiness::NoOpAlreadyActive
    } else if !warnings.is_empty() {
        NarrativeCheckpointRollbackReadiness::ReadyWithWarnings
    } else {
        NarrativeCheckpointRollbackReadiness::Ready
    };

    NarrativeCheckpointRollbackPreflight {
        active_generation,
        target_generation,
        readiness,
        blocking_reasons,
        warnings,
        affected_anchor_count,
        added_anchor_count,
        removed_anchor_count,
        modified_anchor_count,
        locale_changes,
        locale_bundle_changes,
        sim_tick_regresses,
        target_unresolved_orphan_count,
        target_content_blake3_hex: Some(target.content_blake3_hex.clone()),
        diff,
    }
}

fn auto_select_compare_pair(
    active_generation: Option<u64>,
    checkpoints: &BTreeMap<u64, NarrativeCheckpointRecordInput>,
) -> Option<(
    &NarrativeCheckpointRecordInput,
    &NarrativeCheckpointRecordInput,
)> {
    if checkpoints.len() < 2 {
        return None;
    }
    if let Some(active_gen) = active_generation
        && let Some(active) = checkpoints.get(&active_gen)
    {
        if let Some((_, prev)) = checkpoints.range(..active_gen).next_back() {
            return Some((prev, active));
        }
        if let Some((_, next)) = checkpoints.range((active_gen + 1)..).next() {
            return Some((active, next));
        }
    }
    let mut rev = checkpoints.values().rev();
    let newest = rev.next()?;
    let previous = rev.next()?;
    Some((previous, newest))
}

fn auto_select_rollback_target(
    active_generation: Option<u64>,
    checkpoints: &BTreeMap<u64, NarrativeCheckpointRecordInput>,
) -> Option<u64> {
    let active_gen = active_generation?;
    checkpoints
        .range(..active_gen)
        .rev()
        .find(|(_, cp)| cp.digest_verified && !cp.lifecycle_status.is_quarantined())
        .map(|(&generation, _)| generation)
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(Option<u64>, String, String), NarrativeCheckpointQuarantineRow>,
    input: &NarrativeCheckpointQuarantineInput,
) {
    let key = (
        input.generation,
        input.original_path.clone(),
        input.quarantined_path.clone(),
    );
    let severity = if input.error_code.to_ascii_uppercase().contains("DIGEST")
        || input.error_code.to_ascii_uppercase().contains("TAMPER")
        || input.error_code.to_ascii_uppercase().contains("INTEGRITY")
    {
        NarrativeCheckpointPanelSeverity::Critical
    } else {
        NarrativeCheckpointPanelSeverity::Error
    };
    map.entry(key)
        .or_insert_with(|| NarrativeCheckpointQuarantineRow {
            generation: input.generation,
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity,
        });
}

fn push_alert(
    alerts: &mut Vec<NarrativeCheckpointAlert>,
    kind: NarrativeCheckpointAlertKind,
    generation: Option<u64>,
    subject: String,
    message: String,
) {
    alerts.push(NarrativeCheckpointAlert {
        severity: classify_narrative_checkpoint_alert_severity(kind),
        kind,
        generation,
        subject,
        message,
    });
}

fn sort_alerts(alerts: &mut [NarrativeCheckpointAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.rank().cmp(&b.kind.rank()))
            .then_with(|| a.generation.cmp(&b.generation))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn sort_checkpoint_rows(
    rows: &mut [NarrativeCheckpointRow],
    sort_order: NarrativeCheckpointSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        NarrativeCheckpointSortOrder::GenerationDesc => b.generation.cmp(&a.generation),
        NarrativeCheckpointSortOrder::GenerationAsc => a.generation.cmp(&b.generation),
        NarrativeCheckpointSortOrder::SimTickDesc => b
            .sim_tick
            .cmp(&a.sim_tick)
            .then_with(|| b.generation.cmp(&a.generation)),
        NarrativeCheckpointSortOrder::AnchorCountDesc => b
            .anchor_count
            .cmp(&a.anchor_count)
            .then_with(|| b.generation.cmp(&a.generation)),
        NarrativeCheckpointSortOrder::OrphanAuditCountDesc => b
            .orphan_audit_count
            .cmp(&a.orphan_audit_count)
            .then_with(|| b.unresolved_orphan_count.cmp(&a.unresolved_orphan_count))
            .then_with(|| b.generation.cmp(&a.generation)),
        NarrativeCheckpointSortOrder::LifecycleStatusAsc => a
            .lifecycle_status
            .rank()
            .cmp(&b.lifecycle_status.rank())
            .then_with(|| b.generation.cmp(&a.generation)),
    });
}

fn compute_ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return NARRATIVE_CHECKPOINT_BPS_SCALE;
    }
    let scaled = (numerator as u128).saturating_mul(u128::from(NARRATIVE_CHECKPOINT_BPS_SCALE));
    let bps = scaled / (denominator as u128);
    u32::try_from(bps).unwrap_or(NARRATIVE_CHECKPOINT_BPS_SCALE)
}

fn compute_version_diff_digest_hex(diff: &NarrativeCheckpointVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(NARRATIVE_CHECKPOINT_DIFF_DIGEST_DOMAIN);
    write_u64(&mut buf, diff.from_generation);
    write_u64(&mut buf, diff.to_generation);
    write_u64(&mut buf, diff.from_sim_tick);
    write_u64(&mut buf, diff.to_sim_tick);
    write_i64(&mut buf, diff.sim_tick_delta);
    write_str(&mut buf, &diff.from_content_blake3_hex);
    write_str(&mut buf, &diff.to_content_blake3_hex);
    buf.push(u8::from(diff.locale_changed));
    write_str(&mut buf, &diff.from_locale);
    write_str(&mut buf, &diff.to_locale);
    buf.push(u8::from(diff.locale_bundle_changed));
    write_str(&mut buf, &diff.from_locale_bundle_blake3_hex);
    write_str(&mut buf, &diff.to_locale_bundle_blake3_hex);
    buf.push(u8::from(diff.policy_changed));
    buf.push(diff.from_policy.rank());
    buf.push(diff.to_policy.rank());
    write_usize(&mut buf, diff.added_anchor_count);
    write_usize(&mut buf, diff.removed_anchor_count);
    write_usize(&mut buf, diff.modified_anchor_count);
    write_usize(&mut buf, diff.unchanged_anchor_count);
    write_i64(&mut buf, diff.orphan_audit_count_delta);
    write_str_slice(&mut buf, &diff.added_tags);
    write_str_slice(&mut buf, &diff.removed_tags);
    write_usize(&mut buf, diff.anchor_diffs.len());
    for entry in &diff.anchor_diffs {
        write_str(&mut buf, &entry.anchor_key);
        buf.push(entry.kind.rank());
        write_opt_str(&mut buf, entry.before_graph_id.as_deref());
        write_opt_str(&mut buf, entry.after_graph_id.as_deref());
        write_opt_str(&mut buf, entry.before_node_id.as_deref());
        write_opt_str(&mut buf, entry.after_node_id.as_deref());
        write_opt_u64(&mut buf, entry.before_visit_count);
        write_opt_u64(&mut buf, entry.after_visit_count);
        write_i64(&mut buf, entry.visit_count_delta);
    }
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &NarrativeCheckpointVersionDiff) {
    write_u64(out, diff.from_generation);
    write_u64(out, diff.to_generation);
    write_u64(out, diff.from_sim_tick);
    write_u64(out, diff.to_sim_tick);
    write_i64(out, diff.sim_tick_delta);
    write_str(out, &diff.from_content_blake3_hex);
    write_str(out, &diff.to_content_blake3_hex);
    out.push(u8::from(diff.locale_changed));
    write_str(out, &diff.from_locale);
    write_str(out, &diff.to_locale);
    out.push(u8::from(diff.locale_bundle_changed));
    write_str(out, &diff.from_locale_bundle_blake3_hex);
    write_str(out, &diff.to_locale_bundle_blake3_hex);
    out.push(u8::from(diff.policy_changed));
    out.push(diff.from_policy.rank());
    out.push(diff.to_policy.rank());
    write_usize(out, diff.added_anchor_count);
    write_usize(out, diff.removed_anchor_count);
    write_usize(out, diff.modified_anchor_count);
    write_usize(out, diff.unchanged_anchor_count);
    write_i64(out, diff.orphan_audit_count_delta);
    write_str_slice(out, &diff.added_tags);
    write_str_slice(out, &diff.removed_tags);
    write_usize(out, diff.anchor_diffs.len());
    for entry in &diff.anchor_diffs {
        write_str(out, &entry.anchor_key);
        out.push(entry.kind.rank());
        write_opt_str(out, entry.before_graph_id.as_deref());
        write_opt_str(out, entry.after_graph_id.as_deref());
        write_opt_str(out, entry.before_node_id.as_deref());
        write_opt_str(out, entry.after_node_id.as_deref());
        write_opt_u64(out, entry.before_visit_count);
        write_opt_u64(out, entry.after_visit_count);
        write_i64(out, entry.visit_count_delta);
    }
    write_str(out, &diff.diff_blake3_hex);
}

fn write_checkpoint_row_bytes(out: &mut Vec<u8>, row: &NarrativeCheckpointRow) {
    write_u64(out, row.generation);
    write_u64(out, row.sim_tick);
    out.push(row.lifecycle_status.rank());
    out.push(u8::from(row.is_active));
    write_str(out, &row.active_locale);
    write_str(out, &row.locale_bundle_blake3_hex);
    out.push(row.orphan_reanchor_policy.rank());
    write_usize(out, row.anchor_count);
    write_usize(out, row.graph_count);
    write_str_slice(out, &row.graphs);
    write_u64(out, row.total_visit_count);
    write_usize(out, row.orphan_audit_count);
    write_usize(out, row.unresolved_orphan_count);
    write_u32(out, row.anchor_survival_bps);
    write_str_slice(out, &row.tags);
    write_usize(out, row.metadata.len());
    for (k, v) in &row.metadata {
        write_str(out, k);
        write_str(out, v);
    }
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.digest_verified));
    out.push(u8::from(row.rollback_eligible));
    write_opt_u64(out, row.restored_from_generation);
    write_usize(out, row.anchors.len());
    for anchor in &row.anchors {
        write_str(out, &anchor.anchor_key);
        write_str(out, &anchor.graph_id);
        write_str(out, &anchor.node_id);
        write_u64(out, anchor.visit_count);
    }
    write_usize(out, row.orphan_audits.len());
    for audit in &row.orphan_audits {
        write_str(out, &audit.anchor_key);
        write_str(out, &audit.previous_graph_id);
        write_str(out, &audit.previous_node_id);
        write_opt_str(out, audit.resolved_node_id.as_deref());
        out.push(audit.policy_applied.rank());
        write_str(out, &audit.reason);
    }
}

fn write_summary_bytes(out: &mut Vec<u8>, summary: &NarrativeCheckpointSummary) {
    write_usize(out, summary.total_checkpoint_count);
    write_usize(out, summary.displayed_checkpoint_count);
    write_usize(out, summary.active_count);
    write_usize(out, summary.committed_count);
    write_usize(out, summary.rolled_back_count);
    write_usize(out, summary.quarantined_checkpoint_count);
    write_usize(out, summary.valid_digest_count);
    write_usize(out, summary.invalid_digest_count);
    write_usize(out, summary.rollback_eligible_count);
    write_opt_u64(out, summary.active_generation);
    write_opt_u64(out, summary.latest_generation);
    write_opt_u64(out, summary.oldest_generation);
    write_usize(out, summary.total_orphan_audit_count);
    write_usize(out, summary.total_unresolved_orphan_count);
    write_usize(out, summary.quarantined_record_count);
    write_usize(out, summary.removed_temp_file_count);
    write_usize(out, summary.cleaned_backup_count);
    write_usize(out, summary.restored_checkpoint_count);
    out.push(u8::from(summary.index_restored));
    write_opt_usize(out, summary.max_checkpoints_limit);
    write_opt_u32(out, summary.ring_utilization_bps);
    write_u32(out, summary.commit_success_bps);
    write_u32(out, summary.digest_integrity_bps);
    write_u32(out, summary.reanchor_success_bps);
    write_u32(out, summary.health_score_permille);
    out.push(summary.health_status.rank());
    write_usize(out, summary.total_alert_count);
    write_usize(out, summary.severity_counts.len());
    for (k, v) in &summary.severity_counts {
        write_str(out, k);
        write_usize(out, *v);
    }
    write_usize(out, summary.alert_kind_counts.len());
    for (k, v) in &summary.alert_kind_counts {
        write_str(out, k);
        write_usize(out, *v);
    }
    match summary.highest_severity {
        Some(sev) => {
            out.push(1);
            out.push(sev.rank());
        }
        None => out.push(0),
    }
    write_str(out, &summary.one_line_summary);
}

fn write_filter_bytes(out: &mut Vec<u8>, filter: &NarrativeCheckpointFilter) {
    write_opt_u64(out, filter.min_generation);
    write_opt_u64(out, filter.max_generation);
    match filter.status_filter {
        Some(status) => {
            out.push(1);
            out.push(status.rank());
        }
        None => out.push(0),
    }
    write_opt_str(out, filter.locale_filter.as_deref());
    match filter.policy_filter {
        Some(policy) => {
            out.push(1);
            out.push(policy.rank());
        }
        None => out.push(0),
    }
    write_opt_str(out, filter.tag_filter.as_deref());
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_digest_invalid));
    out.push(u8::from(filter.only_rollback_eligible));
    out.push(u8::from(filter.only_with_orphans));
    match filter.min_alert_severity {
        Some(sev) => {
            out.push(1);
            out.push(sev.rank());
        }
        None => out.push(0),
    }
    match filter.alert_kind_filter {
        Some(kind) => {
            out.push(1);
            out.push(kind.rank());
        }
        None => out.push(0),
    }
    match filter.diff_kind_filter {
        Some(kind) => {
            out.push(1);
            out.push(kind.rank());
        }
        None => out.push(0),
    }
    write_opt_str(out, filter.search_query.as_deref());
    out.push(filter.sort_order.rank());
}

fn saturating_u64_diff_i64(after: u64, before: u64) -> i64 {
    match after.cmp(&before) {
        Ordering::Equal => 0,
        Ordering::Greater => i64::try_from(after - before).unwrap_or(i64::MAX),
        Ordering::Less => {
            let diff = before - after;
            i64::try_from(diff).map_or(i64::MIN, |v| -v)
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_i64(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_usize(out: &mut Vec<u8>, v: usize) {
    write_u64(out, v as u64);
}

fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u32(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u64(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_usize(out: &mut Vec<u8>, v: Option<usize>) {
    match v {
        Some(val) => {
            out.push(1);
            write_usize(out, val);
        }
        None => out.push(0),
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_usize(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(val) => {
            out.push(1);
            write_str(out, val);
        }
        None => out.push(0),
    }
}

fn write_str_slice(out: &mut Vec<u8>, items: &[String]) {
    write_usize(out, items.len());
    for item in items {
        write_str(out, item);
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::OrphanAnchorPolicy> for NarrativeOrphanAnchorPolicyView {
    fn from(value: unbound_engine_persist::OrphanAnchorPolicy) -> Self {
        match value {
            unbound_engine_persist::OrphanAnchorPolicy::FallbackToEntry => Self::FallbackToEntry,
            unbound_engine_persist::OrphanAnchorPolicy::FallbackToLastSafe => {
                Self::FallbackToLastSafe
            }
            unbound_engine_persist::OrphanAnchorPolicy::FailHard => Self::FailHard,
            unbound_engine_persist::OrphanAnchorPolicy::DeferUntilReload => Self::DeferUntilReload,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::OrphanAnchorAuditEntry> for NarrativeCheckpointOrphanAuditInput {
    fn from(value: &unbound_engine_persist::OrphanAnchorAuditEntry) -> Self {
        Self {
            anchor_key: value.anchor_key.clone(),
            previous_graph_id: value.previous_graph_id.clone(),
            previous_node_id: value.previous_node_id.clone(),
            resolved_node_id: value.resolved_node_id.clone(),
            policy_applied: value.policy_applied.into(),
            reason: value.reason.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::NarrativeCheckpointRecord> for NarrativeCheckpointRecordInput {
    fn from(value: &unbound_engine_persist::NarrativeCheckpointRecord) -> Self {
        let anchors = value
            .active_anchors
            .iter()
            .map(|(anchor_key, state)| NarrativeCheckpointAnchorInput {
                anchor_key: anchor_key.clone(),
                graph_id: state.graph_id.clone(),
                node_id: state.node_id.clone(),
                visit_count: state.visit_count,
            })
            .collect();
        let orphan_audit_entries = value
            .orphan_audit_entries
            .iter()
            .map(NarrativeCheckpointOrphanAuditInput::from)
            .collect();
        let digest_verified = value.validate().is_ok();
        let restored_from_generation = value
            .metadata
            .get("restored_from_generation")
            .and_then(|s| s.parse::<u64>().ok());
        let lifecycle_status = if !digest_verified {
            NarrativeCheckpointLifecycleStatus::Quarantined
        } else if restored_from_generation.is_some() {
            NarrativeCheckpointLifecycleStatus::RolledBack
        } else {
            NarrativeCheckpointLifecycleStatus::Committed
        };
        Self {
            generation: value.generation,
            sim_tick: value.sim_tick,
            lifecycle_status,
            active_locale: value.active_locale.clone(),
            locale_bundle_blake3_hex: value.locale_bundle_blake3_hex.clone(),
            orphan_reanchor_policy: value.orphan_reanchor_policy.into(),
            anchors,
            orphan_audit_entries,
            tags: value.tags.clone(),
            metadata: value.metadata.clone(),
            content_blake3_hex: value.content_blake3_hex.clone(),
            digest_verified,
            restored_from_generation,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::NarrativeCheckpointRecoveryReport>
    for NarrativeCheckpointRecoveryInput
{
    fn from(value: &unbound_engine_persist::NarrativeCheckpointRecoveryReport) -> Self {
        Self {
            removed_temp_files: value.removed_temp_files.clone(),
            restored_checkpoints: value.restored_checkpoints.clone(),
            index_restored: value.index_restored,
            cleaned_backups: value.cleaned_backups.clone(),
            removed_corrupted_or_orphaned_files: value.removed_corrupted_or_orphaned_files.clone(),
        }
    }
}
