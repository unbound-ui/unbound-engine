//! Deterministic narrative dialogue branch state and variable snapshot inspection panel.
//!
//! Projects narrative dialogue state snapshots (dialogue graph/chapter/node progression,
//! visited node paths, typed dialogue variables, active locale & fallback chain, monotonic
//! logical sequence numbers, and domain-separated BLAKE3 integrity verification), arbitrary
//! two-version snapshot diffs, quarantined/corrupted artifacts, and crash recovery metadata
//! into a strongly-typed [`NarrativeDialogueStatePanelSnapshot`].
//!
//! Completely decoupled from `debug-overlay` so it compiles cleanly under
//! `--no-default-features` without adding external dependencies.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Schema version for serialized [`NarrativeDialogueStatePanelSnapshot`] documents.
pub const NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`NarrativeDialogueStatePanelSnapshot`] BLAKE3 state digests.
pub const NARRATIVE_DIALOGUE_STATE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:narrative-dialogue-state-panel:v1\0";

/// Domain separation prefix for [`NarrativeDialogueVersionDiff`] BLAKE3 digests.
pub const NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:narrative-dialogue-state-diff:v1\0";

/// Pure-integer basis-point scale (`10_000` bps = 100.00%).
pub const NARRATIVE_DIALOGUE_STATE_BPS_SCALE: u32 = 10_000;

/// Diagnostic alert severity for narrative dialogue state inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialoguePanelSeverity {
    /// Informational observation (for example, sequence gap, locale switch, or cleaned temp files).
    Info,
    /// Non-fatal warning (for example, active snapshot unset, empty fallback chain, or backup restore).
    Warning,
    /// Structural error (for example, duplicate sequence, current node unvisited, or quarantined file).
    Error,
    /// Critical integrity hazard (for example, BLAKE3 state/content digest mismatch or tampered active snapshot).
    Critical,
}

impl NarrativeDialoguePanelSeverity {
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

/// Overall health status for the narrative dialogue state inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueHealthStatus {
    /// Active snapshot is intact, all digests verify, and no quarantine/error alerts exist.
    Healthy,
    /// Usable state with non-blocking warnings (for example, backup recovery or missing fallback chain).
    Degraded,
    /// Blocking structural, tamper, or quarantine issues detected.
    Unhealthy,
}

impl NarrativeDialogueHealthStatus {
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

/// Integrity verification verdict for an individual narrative dialogue state snapshot.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeDialogueIntegrityStatus {
    /// Both `state_blake3_hex` and `content_blake3_hex` verified cleanly and structure is valid.
    #[default]
    Valid,
    /// State payload digest (`state_blake3_hex`) failed verification.
    StateDigestMismatch,
    /// Snapshot envelope digest (`content_blake3_hex`) failed verification.
    ContentDigestMismatch,
    /// Both state and content digests failed verification (tampered snapshot).
    Tampered,
    /// Snapshot has structural anomaly (for example, `current_node_id` absent from `visited_nodes`).
    StructuralAnomaly,
    /// Snapshot is isolated in quarantine.
    Quarantined,
}

impl NarrativeDialogueIntegrityStatus {
    /// Returns the canonical snake_case label for this integrity status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::StateDigestMismatch => "state_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::Tampered => "tampered",
            Self::StructuralAnomaly => "structural_anomaly",
            Self::Quarantined => "quarantined",
        }
    }

    /// Returns a deterministic risk rank (`0` = Valid .. `5` = Quarantined).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Valid => 0,
            Self::StructuralAnomaly => 1,
            Self::ContentDigestMismatch => 2,
            Self::StateDigestMismatch => 3,
            Self::Tampered => 4,
            Self::Quarantined => 5,
        }
    }

    /// Returns `true` when the snapshot exhibits any integrity mismatch, anomaly, or quarantine status.
    #[must_use]
    pub const fn is_anomalous(self) -> bool {
        !matches!(self, Self::Valid)
    }

    /// Returns `true` when the snapshot failed one or both BLAKE3 digest verifications.
    #[must_use]
    pub const fn is_tampered(self) -> bool {
        matches!(
            self,
            Self::StateDigestMismatch | Self::ContentDigestMismatch | Self::Tampered
        )
    }
}

/// Pure-data variable type classification matching `NarrativeDialogueVarValue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueVarTypeView {
    /// 64-bit signed integer (`Int`).
    Int,
    /// Boolean flag (`Bool`).
    Bool,
    /// UTF-8 string value (`Str`).
    Str,
    /// Fixed-point permille integer (`FixedPermille`, 1000 = 1.000).
    FixedPermille,
    /// Canonical dialogue tag identifier (`Tag`).
    Tag,
}

impl NarrativeDialogueVarTypeView {
    /// Returns the canonical PascalCase type name matching persist storage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Int => "Int",
            Self::Bool => "Bool",
            Self::Str => "Str",
            Self::FixedPermille => "FixedPermille",
            Self::Tag => "Tag",
        }
    }

    /// Returns a deterministic numeric rank (`1` = Int .. `5` = Tag).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Int => 1,
            Self::Bool => 2,
            Self::Str => 3,
            Self::FixedPermille => 4,
            Self::Tag => 5,
        }
    }
}

/// Pure-data dialogue variable value representation decoupled from `unbound-engine-persist`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeDialogueVarValueView {
    /// Signed 64-bit integer value.
    Int(i64),
    /// Boolean flag value.
    Bool(bool),
    /// String value.
    Str(String),
    /// Deterministic fixed-point permille value (`1000` = `1.000`).
    FixedPermille(i64),
    /// Normalized gameplay/dialogue tag identifier.
    Tag(String),
}

impl NarrativeDialogueVarValueView {
    /// Returns the variable type classification.
    #[must_use]
    pub const fn var_type(&self) -> NarrativeDialogueVarTypeView {
        match self {
            Self::Int(_) => NarrativeDialogueVarTypeView::Int,
            Self::Bool(_) => NarrativeDialogueVarTypeView::Bool,
            Self::Str(_) => NarrativeDialogueVarTypeView::Str,
            Self::FixedPermille(_) => NarrativeDialogueVarTypeView::FixedPermille,
            Self::Tag(_) => NarrativeDialogueVarTypeView::Tag,
        }
    }

    /// Returns the canonical type name (`Int`, `Bool`, `Str`, `FixedPermille`, `Tag`).
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        self.var_type().as_str()
    }

    /// Formats a deterministic human-readable value string suitable for inspection tables and search.
    #[must_use]
    pub fn display_value(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::Bool(b) => String::from(if *b { "true" } else { "false" }),
            Self::Str(s) => s.clone(),
            Self::FixedPermille(v) => format!("{v}permille"),
            Self::Tag(t) => format!("#{t}"),
        }
    }
}

/// Change kind for an individual dialogue variable between two snapshot versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueDiffKind {
    /// Variable was added in the target snapshot.
    Added,
    /// Variable was removed in the target snapshot.
    Removed,
    /// Variable existed in both snapshots with a different value or type.
    Modified,
}

impl NarrativeDialogueDiffKind {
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

/// Pure-data view of the crash recovery source for narrative dialogue state persistence.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeDialogueRecoverySourceView {
    /// Store was empty.
    #[default]
    Empty,
    /// Primary active snapshot was intact.
    PrimaryIntact,
    /// Active snapshot was restored from `.bak` backup file.
    BackupFile,
    /// Active snapshot was restored from latest valid history sequence.
    LatestValidHistory,
    /// All active candidates were corrupted and store degraded to empty.
    DegradedToEmpty,
}

impl NarrativeDialogueRecoverySourceView {
    /// Returns the canonical snake_case label for this recovery source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::PrimaryIntact => "primary_intact",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Empty .. `4` = DegradedToEmpty).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::PrimaryIntact => 1,
            Self::BackupFile => 2,
            Self::LatestValidHistory => 3,
            Self::DegradedToEmpty => 4,
        }
    }
}

/// Classification of diagnostic alerts emitted by the narrative dialogue state panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeDialogueAlertKind {
    /// No active snapshot sequence is set while snapshots exist.
    ActiveSnapshotMissing,
    /// Configured `active_sequence` does not match any retained snapshot.
    ActiveSequenceNotFound,
    /// The active snapshot itself failed integrity verification or is quarantined.
    ActiveSnapshotCompromised,
    /// A snapshot failed its domain-separated `state_blake3_hex` verification.
    StateDigestMismatch,
    /// A snapshot failed its domain-separated `content_blake3_hex` verification.
    ContentDigestMismatch,
    /// A snapshot is marked quarantined.
    SnapshotQuarantined,
    /// A snapshot's `current_node_id` is missing from its `visited_nodes` set.
    CurrentNodeNotVisited,
    /// Duplicate logical `snapshot_seq` entries were detected in the input stream.
    DuplicateSnapshotSequence,
    /// Non-contiguous logical sequence gap was observed between adjacent retained snapshots.
    SequenceGapDetected,
    /// Duplicate locale tag detected inside `locale_fallback_chain`.
    DuplicateFallbackLocale,
    /// Snapshot has an empty `locale_fallback_chain`.
    EmptyFallbackChain,
    /// One or more corrupted or tampered snapshot artifacts were quarantined.
    QuarantinedArtifactRecord,
    /// Compared snapshots switched `active_locale`.
    LocaleChangedInDiff,
    /// Compared snapshots migrated across dialogue graphs or chapters.
    BranchMigrationInDiff,
    /// Crash recovery restored active or historical snapshots from backup/history.
    RecoveryRestoredFromFallback,
    /// Crash recovery degraded the active store to empty due to unrecoverable corruption.
    RecoveryDegradedToEmpty,
    /// Stale `.tmp` or `.bak` artifacts were cleaned during crash recovery.
    RecoveryArtifactsCleaned,
}

impl NarrativeDialogueAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::ActiveSequenceNotFound => "active_sequence_not_found",
            Self::ActiveSnapshotCompromised => "active_snapshot_compromised",
            Self::StateDigestMismatch => "state_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::SnapshotQuarantined => "snapshot_quarantined",
            Self::CurrentNodeNotVisited => "current_node_not_visited",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::SequenceGapDetected => "sequence_gap_detected",
            Self::DuplicateFallbackLocale => "duplicate_fallback_locale",
            Self::EmptyFallbackChain => "empty_fallback_chain",
            Self::QuarantinedArtifactRecord => "quarantined_artifact_record",
            Self::LocaleChangedInDiff => "locale_changed_in_diff",
            Self::BranchMigrationInDiff => "branch_migration_in_diff",
            Self::RecoveryRestoredFromFallback => "recovery_restored_from_fallback",
            Self::RecoveryDegradedToEmpty => "recovery_degraded_to_empty",
            Self::RecoveryArtifactsCleaned => "recovery_artifacts_cleaned",
        }
    }

    /// Returns a deterministic numeric rank for sorting and hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ActiveSnapshotMissing => 0,
            Self::ActiveSequenceNotFound => 1,
            Self::ActiveSnapshotCompromised => 2,
            Self::StateDigestMismatch => 3,
            Self::ContentDigestMismatch => 4,
            Self::SnapshotQuarantined => 5,
            Self::CurrentNodeNotVisited => 6,
            Self::DuplicateSnapshotSequence => 7,
            Self::SequenceGapDetected => 8,
            Self::DuplicateFallbackLocale => 9,
            Self::EmptyFallbackChain => 10,
            Self::QuarantinedArtifactRecord => 11,
            Self::LocaleChangedInDiff => 12,
            Self::BranchMigrationInDiff => 13,
            Self::RecoveryRestoredFromFallback => 14,
            Self::RecoveryDegradedToEmpty => 15,
            Self::RecoveryArtifactsCleaned => 16,
        }
    }
}

/// Maps a [`NarrativeDialogueAlertKind`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_narrative_dialogue_alert_severity(
    kind: NarrativeDialogueAlertKind,
) -> NarrativeDialoguePanelSeverity {
    match kind {
        NarrativeDialogueAlertKind::SequenceGapDetected
        | NarrativeDialogueAlertKind::LocaleChangedInDiff
        | NarrativeDialogueAlertKind::BranchMigrationInDiff
        | NarrativeDialogueAlertKind::RecoveryArtifactsCleaned => {
            NarrativeDialoguePanelSeverity::Info
        }
        NarrativeDialogueAlertKind::ActiveSnapshotMissing
        | NarrativeDialogueAlertKind::EmptyFallbackChain
        | NarrativeDialogueAlertKind::RecoveryRestoredFromFallback => {
            NarrativeDialoguePanelSeverity::Warning
        }
        NarrativeDialogueAlertKind::ActiveSequenceNotFound
        | NarrativeDialogueAlertKind::SnapshotQuarantined
        | NarrativeDialogueAlertKind::CurrentNodeNotVisited
        | NarrativeDialogueAlertKind::DuplicateSnapshotSequence
        | NarrativeDialogueAlertKind::DuplicateFallbackLocale
        | NarrativeDialogueAlertKind::QuarantinedArtifactRecord
        | NarrativeDialogueAlertKind::RecoveryDegradedToEmpty => {
            NarrativeDialoguePanelSeverity::Error
        }
        NarrativeDialogueAlertKind::ActiveSnapshotCompromised
        | NarrativeDialogueAlertKind::StateDigestMismatch
        | NarrativeDialogueAlertKind::ContentDigestMismatch => {
            NarrativeDialoguePanelSeverity::Critical
        }
    }
}

/// Maps a [`NarrativeDialogueIntegrityStatus`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_narrative_dialogue_integrity_severity(
    status: NarrativeDialogueIntegrityStatus,
) -> NarrativeDialoguePanelSeverity {
    match status {
        NarrativeDialogueIntegrityStatus::Valid => NarrativeDialoguePanelSeverity::Info,
        NarrativeDialogueIntegrityStatus::StructuralAnomaly => {
            NarrativeDialoguePanelSeverity::Error
        }
        NarrativeDialogueIntegrityStatus::StateDigestMismatch
        | NarrativeDialogueIntegrityStatus::ContentDigestMismatch
        | NarrativeDialogueIntegrityStatus::Tampered
        | NarrativeDialogueIntegrityStatus::Quarantined => NarrativeDialoguePanelSeverity::Critical,
    }
}

/// Deterministic sort order for snapshot rows in [`NarrativeDialogueStatePanelSnapshot`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeDialogueSortOrder {
    /// Newest monotonic logical sequence first (`snapshot_seq` descending).
    #[default]
    SequenceDesc,
    /// Oldest monotonic logical sequence first (`snapshot_seq` ascending).
    SequenceAsc,
    /// Highest simulation tick first, tie-broken by `snapshot_seq` descending.
    SimTickDesc,
    /// Sorted lexicographically by `(chapter_id, graph_id, current_node_id)`, tie-broken by `snapshot_seq` descending.
    ChapterNodeAsc,
    /// Highest variable count first, tie-broken by `snapshot_seq` descending.
    VariableCountDesc,
    /// Highest visited node count first, tie-broken by `snapshot_seq` descending.
    VisitedNodeCountDesc,
    /// Highest integrity risk first (`Quarantined` / `Tampered` first), tie-broken by `snapshot_seq` descending.
    IntegrityRiskDesc,
}

impl NarrativeDialogueSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::SimTickDesc => "sim_tick_desc",
            Self::ChapterNodeAsc => "chapter_node_asc",
            Self::VariableCountDesc => "variable_count_desc",
            Self::VisitedNodeCountDesc => "visited_node_count_desc",
            Self::IntegrityRiskDesc => "integrity_risk_desc",
        }
    }

    /// Returns a deterministic numeric rank for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SequenceDesc => 0,
            Self::SequenceAsc => 1,
            Self::SimTickDesc => 2,
            Self::ChapterNodeAsc => 3,
            Self::VariableCountDesc => 4,
            Self::VisitedNodeCountDesc => 5,
            Self::IntegrityRiskDesc => 6,
        }
    }
}

/// Deterministic sort order for variable table entries within each projected snapshot row.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeDialogueVariableSortOrder {
    /// Variable key ascending (`a..z`).
    #[default]
    KeyAsc,
    /// Variable key descending (`z..a`).
    KeyDesc,
    /// Grouped by variable type rank ascending (`Int`, `Bool`, `Str`, `FixedPermille`, `Tag`), tie-broken by key ascending.
    TypeThenKeyAsc,
}

impl NarrativeDialogueVariableSortOrder {
    /// Returns the canonical snake_case label for this variable sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyAsc => "key_asc",
            Self::KeyDesc => "key_desc",
            Self::TypeThenKeyAsc => "type_then_key_asc",
        }
    }

    /// Returns a deterministic numeric rank for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::KeyAsc => 0,
            Self::KeyDesc => 1,
            Self::TypeThenKeyAsc => 2,
        }
    }
}

/// Multi-dimensional filter and sort specification for [`NarrativeDialogueStatePanelSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NarrativeDialogueStateFilter {
    /// Retain only snapshots with `snapshot_seq >= min_sequence`.
    pub min_sequence: Option<u64>,
    /// Retain only snapshots with `snapshot_seq <= max_sequence`.
    pub max_sequence: Option<u64>,
    /// Retain only snapshots matching this dialogue `graph_id` (case-insensitive substring or exact match via lowercase equality).
    pub graph_id_filter: Option<String>,
    /// Retain only snapshots matching this `chapter_id` (case-insensitive exact match).
    pub chapter_id_filter: Option<String>,
    /// Retain only snapshots whose `current_node_id` or `visited_nodes` contains this node (case-insensitive exact match).
    pub node_id_filter: Option<String>,
    /// Retain only variables (and snapshots containing matching variables) whose key contains this substring (case-insensitive).
    pub variable_name_filter: Option<String>,
    /// Retain only variables (and snapshots containing matching variables) of this variable type.
    pub variable_type_filter: Option<NarrativeDialogueVarTypeView>,
    /// Retain only snapshots matching this `active_locale` (case-insensitive exact match).
    pub locale_filter: Option<String>,
    /// Retain only snapshots carrying the specified tag (exact match).
    pub tag_filter: Option<String>,
    /// Retain only snapshots matching this integrity status.
    pub integrity_status_filter: Option<NarrativeDialogueIntegrityStatus>,
    /// Retain only the currently active snapshot row.
    pub only_active: bool,
    /// Retain only snapshots with integrity mismatches, structural anomalies, or quarantine status.
    pub only_anomalous_or_tampered: bool,
    /// Retain only alerts whose severity is at least `min_alert_severity`.
    pub min_alert_severity: Option<NarrativeDialoguePanelSeverity>,
    /// Retain only alerts matching this alert kind.
    pub alert_kind_filter: Option<NarrativeDialogueAlertKind>,
    /// Retain only version-diff variable rows matching this diff kind.
    pub diff_kind_filter: Option<NarrativeDialogueDiffKind>,
    /// Case-insensitive substring query applied across snapshot rows, variables, diff rows, quarantine rows, and alerts.
    pub search_query: Option<String>,
    /// Deterministic ordering of snapshot rows.
    pub sort_order: NarrativeDialogueSortOrder,
    /// Deterministic ordering of variable table rows within each snapshot.
    pub variable_sort_order: NarrativeDialogueVariableSortOrder,
}

impl NarrativeDialogueStateFilter {
    /// Creates an empty default filter (`SequenceDesc`, `KeyAsc`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts snapshots to a logical sequence range (inclusive bounds).
    #[must_use]
    pub const fn with_sequence_range(
        mut self,
        min_sequence: Option<u64>,
        max_sequence: Option<u64>,
    ) -> Self {
        self.min_sequence = min_sequence;
        self.max_sequence = max_sequence;
        self
    }

    /// Restricts snapshots to a specific dialogue graph identifier (case-insensitive).
    #[must_use]
    pub fn with_graph_id_filter(mut self, graph_id: impl Into<String>) -> Self {
        self.graph_id_filter = Some(graph_id.into());
        self
    }

    /// Restricts snapshots to a specific chapter identifier (case-insensitive).
    #[must_use]
    pub fn with_chapter_id_filter(mut self, chapter_id: impl Into<String>) -> Self {
        self.chapter_id_filter = Some(chapter_id.into());
        self
    }

    /// Restricts snapshots to those referencing `node_id` as current or visited (case-insensitive).
    #[must_use]
    pub fn with_node_id_filter(mut self, node_id: impl Into<String>) -> Self {
        self.node_id_filter = Some(node_id.into());
        self
    }

    /// Restricts variable rows (and enclosing snapshots) to variable names matching `name` (case-insensitive substring).
    #[must_use]
    pub fn with_variable_name_filter(mut self, name: impl Into<String>) -> Self {
        self.variable_name_filter = Some(name.into());
        self
    }

    /// Restricts variable rows (and enclosing snapshots) to a specific [`NarrativeDialogueVarTypeView`].
    #[must_use]
    pub const fn with_variable_type_filter(
        mut self,
        var_type: NarrativeDialogueVarTypeView,
    ) -> Self {
        self.variable_type_filter = Some(var_type);
        self
    }

    /// Restricts snapshots to those matching `locale` (case-insensitive).
    #[must_use]
    pub fn with_locale_filter(mut self, locale: impl Into<String>) -> Self {
        self.locale_filter = Some(locale.into());
        self
    }

    /// Restricts snapshots to those carrying `tag`.
    #[must_use]
    pub fn with_tag_filter(mut self, tag: impl Into<String>) -> Self {
        self.tag_filter = Some(tag.into());
        self
    }

    /// Restricts snapshots to a specific [`NarrativeDialogueIntegrityStatus`].
    #[must_use]
    pub const fn with_integrity_status_filter(
        mut self,
        status: NarrativeDialogueIntegrityStatus,
    ) -> Self {
        self.integrity_status_filter = Some(status);
        self
    }

    /// Restricts output to the active snapshot row only.
    #[must_use]
    pub const fn with_only_active(mut self, only_active: bool) -> Self {
        self.only_active = only_active;
        self
    }

    /// Restricts output to snapshots with integrity/tamper/structural anomalies.
    #[must_use]
    pub const fn with_only_anomalous_or_tampered(mut self, only_anomalous: bool) -> Self {
        self.only_anomalous_or_tampered = only_anomalous;
        self
    }

    /// Restricts alerts to severity `>= min_severity`.
    #[must_use]
    pub const fn with_min_alert_severity(
        mut self,
        min_severity: NarrativeDialoguePanelSeverity,
    ) -> Self {
        self.min_alert_severity = Some(min_severity);
        self
    }

    /// Restricts alerts to a specific [`NarrativeDialogueAlertKind`].
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: NarrativeDialogueAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// Restricts diff variable rows to a specific [`NarrativeDialogueDiffKind`].
    #[must_use]
    pub const fn with_diff_kind_filter(mut self, kind: NarrativeDialogueDiffKind) -> Self {
        self.diff_kind_filter = Some(kind);
        self
    }

    /// Sets a case-insensitive substring query across snapshots, variables, diffs, quarantine rows, and alerts.
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// Sets the deterministic sort order for snapshot rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: NarrativeDialogueSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Sets the deterministic sort order for variable table rows inside each snapshot.
    #[must_use]
    pub const fn with_variable_sort_order(
        mut self,
        variable_sort_order: NarrativeDialogueVariableSortOrder,
    ) -> Self {
        self.variable_sort_order = variable_sort_order;
        self
    }

    /// Returns `true` when no filter predicates are active (ignoring sort orders).
    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        self.min_sequence.is_none()
            && self.max_sequence.is_none()
            && self.graph_id_filter.is_none()
            && self.chapter_id_filter.is_none()
            && self.node_id_filter.is_none()
            && self.variable_name_filter.is_none()
            && self.variable_type_filter.is_none()
            && self.locale_filter.is_none()
            && self.tag_filter.is_none()
            && self.integrity_status_filter.is_none()
            && !self.only_active
            && !self.only_anomalous_or_tampered
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && self.diff_kind_filter.is_none()
            && self.search_query.is_none()
    }
}

/// Pure-data input representation of a single narrative dialogue branch state & variable snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStateRecordInput {
    /// Monotonic logical snapshot sequence (`>= 1`).
    pub snapshot_seq: u64,
    /// Deterministic simulation tick captured with this snapshot.
    pub sim_tick: u64,
    /// Dialogue graph identifier (for example, `"dlg.act1.gate"`).
    pub graph_id: String,
    /// Chapter identifier (for example, `"chapter.01"`).
    pub chapter_id: String,
    /// Active dialogue node identifier.
    pub current_node_id: String,
    /// Set of visited dialogue node identifiers (normalized deterministically).
    pub visited_nodes: BTreeSet<String>,
    /// Typed dialogue variable map keyed by variable name.
    pub variables: BTreeMap<String, NarrativeDialogueVarValueView>,
    /// Active canonical BCP-47 locale tag.
    pub active_locale: String,
    /// Ordered locale fallback chain.
    pub locale_fallback_chain: Vec<String>,
    /// Deterministic snapshot tags.
    pub tags: BTreeSet<String>,
    /// Deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Domain-separated BLAKE3 digest hex covering dialogue state payload.
    pub state_blake3_hex: String,
    /// Domain-separated BLAKE3 digest hex covering the full snapshot envelope.
    pub content_blake3_hex: String,
    /// Whether `state_blake3_hex` verified cleanly.
    pub state_digest_verified: bool,
    /// Whether `content_blake3_hex` verified cleanly.
    pub content_digest_verified: bool,
    /// Whether this snapshot is marked quarantined.
    pub quarantined: bool,
}

/// Pure-data input representation of an isolated corrupted or tampered snapshot artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueQuarantineInput {
    /// Optional logical sequence associated with the quarantined artifact.
    pub sequence: Option<u64>,
    /// Original file path prior to isolation.
    pub original_path: String,
    /// Quarantined destination path or cleanup marker.
    pub quarantined_path: String,
    /// Raw file bytes BLAKE3 digest hex.
    pub raw_blake3_hex: String,
    /// Machine-readable error code that triggered quarantine.
    pub error_code: String,
    /// Human-readable diagnostic reason.
    pub reason: String,
}

/// Pure-data input representation of an idempotent crash recovery report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueRecoveryInput {
    /// Source used to recover the active snapshot.
    pub active_recovery_source: NarrativeDialogueRecoverySourceView,
    /// Recovered active sequence number (`None` when empty or degraded).
    pub active_seq: Option<u64>,
    /// Stale `.tmp` file paths cleaned during recovery.
    pub removed_temp_files: Vec<String>,
    /// Stale `.bak` backup file paths cleaned during recovery.
    pub cleaned_backups: Vec<String>,
    /// Historical sequences restored from `.bak` backups.
    pub restored_history_sequences: Vec<u64>,
    /// Quarantined corrupted files produced during recovery.
    pub quarantined_files: Vec<NarrativeDialogueQuarantineInput>,
    /// Old quarantine files pruned during recovery.
    pub pruned_quarantine_files: Vec<String>,
}

/// Aggregated projection input for [`NarrativeDialogueStatePanel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStatePanelInput {
    /// Currently active logical snapshot sequence (`None` if unset).
    pub active_sequence: Option<u64>,
    /// Retained or observed dialogue state snapshots (order-independent; normalized deterministically).
    pub snapshots: Vec<NarrativeDialogueStateRecordInput>,
    /// Corrupted or tampered snapshot quarantine records.
    pub quarantined_records: Vec<NarrativeDialogueQuarantineInput>,
    /// Optional crash recovery report from store initialization.
    pub recovery: Option<NarrativeDialogueRecoveryInput>,
    /// Optional explicit baseline sequence for version diffing.
    pub compare_from_sequence: Option<u64>,
    /// Optional explicit target sequence for version diffing.
    pub compare_to_sequence: Option<u64>,
    /// Optional configured bounded history capacity limit (`max_history`).
    pub max_history_limit: Option<usize>,
}

impl NarrativeDialogueStatePanelInput {
    /// Creates an empty projection input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the active logical snapshot sequence.
    #[must_use]
    pub const fn with_active_sequence(mut self, active_sequence: Option<u64>) -> Self {
        self.active_sequence = active_sequence;
        self
    }

    /// Sets the list of dialogue state snapshot records.
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Vec<NarrativeDialogueStateRecordInput>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// Sets standalone quarantine records.
    #[must_use]
    pub fn with_quarantined_records(
        mut self,
        quarantined_records: Vec<NarrativeDialogueQuarantineInput>,
    ) -> Self {
        self.quarantined_records = quarantined_records;
        self
    }

    /// Attaches a crash recovery report.
    #[must_use]
    pub fn with_recovery(mut self, recovery: NarrativeDialogueRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// Sets explicit `(from_sequence, to_sequence)` pair for inter-version diffing.
    #[must_use]
    pub const fn with_compare_pair(mut self, from_sequence: u64, to_sequence: u64) -> Self {
        self.compare_from_sequence = Some(from_sequence);
        self.compare_to_sequence = Some(to_sequence);
        self
    }

    /// Sets the configured bounded history capacity limit (`max_history`).
    #[must_use]
    pub const fn with_max_history_limit(mut self, max_history_limit: usize) -> Self {
        self.max_history_limit = Some(max_history_limit);
        self
    }
}

/// Projected variable table entry within a [`NarrativeDialogueStateRow`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueVariableRow {
    /// Canonical variable name.
    pub key: String,
    /// Variable value type classification.
    pub var_type: NarrativeDialogueVarTypeView,
    /// Typed variable value.
    pub value: NarrativeDialogueVarValueView,
    /// Deterministic display representation of `value`.
    pub display_value: String,
}

/// Projected row representing one narrative dialogue branch state & variable snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStateRow {
    /// Monotonic logical snapshot sequence number.
    pub snapshot_seq: u64,
    /// Deterministic simulation tick.
    pub sim_tick: u64,
    /// Whether this snapshot is currently active.
    pub is_active: bool,
    /// Dialogue graph identifier.
    pub graph_id: String,
    /// Chapter identifier.
    pub chapter_id: String,
    /// Active dialogue node identifier.
    pub current_node_id: String,
    /// Whether `current_node_id` is present inside `visited_nodes`.
    pub current_node_visited: bool,
    /// Total number of visited dialogue nodes.
    pub visited_node_count: usize,
    /// Deterministically sorted visited dialogue node path/set.
    pub visited_nodes: Vec<String>,
    /// Total number of variables in this snapshot before variable-level filtering.
    pub total_variable_count: usize,
    /// Number of variable rows visible after variable-level filtering.
    pub displayed_variable_count: usize,
    /// Variable counts keyed by type name (`"Int"`, `"Bool"`, `"Str"`, `"FixedPermille"`, `"Tag"`).
    pub variable_type_counts: BTreeMap<String, usize>,
    /// Filtered and deterministically sorted variable table rows.
    pub variables: Vec<NarrativeDialogueVariableRow>,
    /// Active canonical BCP-47 locale tag.
    pub active_locale: String,
    /// Ordered locale fallback chain.
    pub locale_fallback_chain: Vec<String>,
    /// Sorted snapshot tags.
    pub tags: Vec<String>,
    /// Deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Domain-separated BLAKE3 digest hex covering dialogue state payload.
    pub state_blake3_hex: String,
    /// Domain-separated BLAKE3 digest hex covering the full snapshot envelope.
    pub content_blake3_hex: String,
    /// Whether `state_blake3_hex` verified cleanly.
    pub state_digest_verified: bool,
    /// Whether `content_blake3_hex` verified cleanly.
    pub content_digest_verified: bool,
    /// Overall integrity verdict for this snapshot.
    pub integrity_status: NarrativeDialogueIntegrityStatus,
}

/// Single dialogue variable difference between two snapshot sequences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueVariableDiffRow {
    /// Variable key.
    pub key: String,
    /// Diff classification (`Added`, `Removed`, or `Modified`).
    pub kind: NarrativeDialogueDiffKind,
    /// Variable type in baseline snapshot (`None` for `Added`).
    pub before_type: Option<NarrativeDialogueVarTypeView>,
    /// Variable type in target snapshot (`None` for `Removed`).
    pub after_type: Option<NarrativeDialogueVarTypeView>,
    /// Whether the variable's type changed between baseline and target.
    pub type_changed: bool,
    /// Value in baseline snapshot (`None` for `Added`).
    pub before: Option<NarrativeDialogueVarValueView>,
    /// Value in target snapshot (`None` for `Removed`).
    pub after: Option<NarrativeDialogueVarValueView>,
}

/// Deterministic structural diff between any two narrative dialogue state snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueVersionDiff {
    /// Baseline logical sequence.
    pub from_seq: u64,
    /// Target logical sequence.
    pub to_seq: u64,
    /// Baseline simulation tick.
    pub from_sim_tick: u64,
    /// Target simulation tick.
    pub to_sim_tick: u64,
    /// Net simulation tick delta (`to_sim_tick - from_sim_tick`, saturating to `i64`).
    pub sim_tick_delta: i64,
    /// Baseline dialogue graph identifier.
    pub from_graph_id: String,
    /// Target dialogue graph identifier.
    pub to_graph_id: String,
    /// Whether `graph_id` changed.
    pub graph_changed: bool,
    /// Baseline chapter identifier.
    pub from_chapter_id: String,
    /// Target chapter identifier.
    pub to_chapter_id: String,
    /// Whether `chapter_id` changed.
    pub chapter_changed: bool,
    /// Baseline current dialogue node identifier.
    pub from_node_id: String,
    /// Target current dialogue node identifier.
    pub to_node_id: String,
    /// Whether `current_node_id` migrated.
    pub node_migrated: bool,
    /// Sorted list of nodes newly visited in target snapshot.
    pub newly_visited_nodes: Vec<String>,
    /// Sorted list of nodes present in baseline but absent in target snapshot.
    pub unvisited_nodes: Vec<String>,
    /// Baseline `active_locale`.
    pub from_locale: String,
    /// Target `active_locale`.
    pub to_locale: String,
    /// Whether `active_locale` changed.
    pub locale_changed: bool,
    /// Baseline `locale_fallback_chain`.
    pub from_fallback_chain: Vec<String>,
    /// Target `locale_fallback_chain`.
    pub to_fallback_chain: Vec<String>,
    /// Whether `locale_fallback_chain` changed.
    pub locale_fallback_chain_changed: bool,
    /// Count of added variables.
    pub added_variable_count: usize,
    /// Count of removed variables.
    pub removed_variable_count: usize,
    /// Count of modified variables.
    pub modified_variable_count: usize,
    /// Count of unchanged variables.
    pub unchanged_variable_count: usize,
    /// Deterministically sorted variable diff rows by `key`.
    pub variable_diffs: Vec<NarrativeDialogueVariableDiffRow>,
    /// Baseline state digest hex.
    pub from_state_blake3_hex: String,
    /// Target state digest hex.
    pub to_state_blake3_hex: String,
    /// Domain-separated BLAKE3 digest hex covering this version diff.
    pub diff_blake3_hex: String,
}

impl NarrativeDialogueVersionDiff {
    /// Returns `true` when there are no structural differences between the two snapshots.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.graph_changed
            && !self.chapter_changed
            && !self.node_migrated
            && self.newly_visited_nodes.is_empty()
            && self.unvisited_nodes.is_empty()
            && !self.locale_changed
            && !self.locale_fallback_chain_changed
            && self.added_variable_count == 0
            && self.removed_variable_count == 0
            && self.modified_variable_count == 0
    }
}

/// Projected row representing an isolated corrupted or tampered snapshot artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueQuarantineRow {
    /// Optional logical sequence associated with the isolated artifact.
    pub sequence: Option<u64>,
    /// Original file path before quarantine.
    pub original_path: String,
    /// Destination path inside quarantine.
    pub quarantined_path: String,
    /// Raw file content BLAKE3 digest hex.
    pub raw_blake3_hex: String,
    /// Machine-readable error code.
    pub error_code: String,
    /// Diagnostic reason string.
    pub reason: String,
    /// Assigned diagnostic severity.
    pub severity: NarrativeDialoguePanelSeverity,
}

/// Structured diagnostic alert entry emitted by the narrative dialogue state panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueAlert {
    /// Severity level.
    pub severity: NarrativeDialoguePanelSeverity,
    /// Alert classification kind.
    pub kind: NarrativeDialogueAlertKind,
    /// Optional associated logical snapshot sequence.
    pub sequence: Option<u64>,
    /// Canonical subject identifier (for example, `seq:4`, locale transition, or file path).
    pub subject: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Aggregated pure-integer summary metrics for [`NarrativeDialogueStatePanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStateSummary {
    /// Total retained snapshots before filtering.
    pub total_snapshot_count: usize,
    /// Number of snapshot rows visible after applying the active filter.
    pub displayed_snapshot_count: usize,
    /// Currently active logical snapshot sequence.
    pub active_sequence: Option<u64>,
    /// Lowest logical sequence among retained snapshots.
    pub oldest_sequence: Option<u64>,
    /// Highest logical sequence among retained snapshots.
    pub latest_sequence: Option<u64>,
    /// Number of retained snapshots whose state & content digests and structure are completely valid.
    pub valid_snapshot_count: usize,
    /// Number of retained snapshots with any integrity mismatch, structural anomaly, or quarantine flag.
    pub anomalous_snapshot_count: usize,
    /// Number of retained snapshots with failed BLAKE3 digest verification.
    pub tampered_snapshot_count: usize,
    /// Number of distinct dialogue graphs observed across retained snapshots.
    pub distinct_graph_count: usize,
    /// Number of distinct chapters observed across retained snapshots.
    pub distinct_chapter_count: usize,
    /// Number of distinct active locales observed across retained snapshots.
    pub distinct_locale_count: usize,
    /// Total variables in the active snapshot (`0` if active snapshot missing).
    pub active_variable_count: usize,
    /// Total visited nodes in the active snapshot (`0` if active snapshot missing).
    pub active_visited_node_count: usize,
    /// Total isolated quarantine artifact rows visible after filtering.
    pub quarantined_record_count: usize,
    /// Active recovery source from crash recovery report (`Empty` if no report attached).
    pub recovery_source: NarrativeDialogueRecoverySourceView,
    /// Count of stale `.tmp` files removed during recovery.
    pub removed_temp_file_count: usize,
    /// Count of stale `.bak` files cleaned during recovery.
    pub cleaned_backup_count: usize,
    /// Count of history sequences restored from `.bak` backups during recovery.
    pub restored_history_count: usize,
    /// Optional configured bounded history limit (`max_history`).
    pub max_history_limit: Option<usize>,
    /// Pure-integer history utilization in basis points (`0..=10_000`) when `max_history_limit` is set.
    pub history_utilization_bps: Option<u32>,
    /// Pure-integer BLAKE3 digest integrity pass rate in basis points (`0..=10_000`).
    pub digest_integrity_bps: u32,
    /// Pure-integer overall valid snapshot rate in basis points (`0..=10_000`).
    pub valid_snapshot_bps: u32,
    /// Overall health score in permille (`0..=1000`, pure integer).
    pub health_score_permille: u32,
    /// Overall health status classification.
    pub health_status: NarrativeDialogueHealthStatus,
    /// Total number of displayed alerts.
    pub total_alert_count: usize,
    /// Alert counts keyed by severity label (`"info"`, `"warning"`, `"error"`, `"critical"`).
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts keyed by alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Highest severity among displayed alerts (`None` when no alerts exist).
    pub highest_severity: Option<NarrativeDialoguePanelSeverity>,
    /// Single-line deterministic status summary suitable for logs or status bars.
    pub one_line_summary: String,
}

/// Complete deterministic projection snapshot of the narrative dialogue state & variable inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeDialogueStatePanelSnapshot {
    /// Serialized document schema version (`NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Currently active logical snapshot sequence.
    pub active_sequence: Option<u64>,
    /// Active filter and sort specification.
    pub filter: NarrativeDialogueStateFilter,
    /// Filtered and deterministically sorted dialogue state snapshot rows.
    pub snapshots: Vec<NarrativeDialogueStateRow>,
    /// Optional inter-version diff between two selected snapshots.
    pub version_diff: Option<NarrativeDialogueVersionDiff>,
    /// Filtered and deterministically sorted quarantine records.
    pub quarantined_records: Vec<NarrativeDialogueQuarantineRow>,
    /// Filtered and deterministically sorted diagnostic alerts.
    pub alerts: Vec<NarrativeDialogueAlert>,
    /// Aggregated pure-integer summary counters and health status.
    pub summary: NarrativeDialogueStateSummary,
    /// Domain-separated BLAKE3 state digest hex covering the entire snapshot.
    pub state_hash_blake3: String,
}

impl NarrativeDialogueStatePanelSnapshot {
    /// Computes the domain-separated BLAKE3 state hash into a caller-provided scratch buffer.
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(NARRATIVE_DIALOGUE_STATE_PANEL_DIGEST_DOMAIN);
        write_u32(scratch, self.schema_version);
        write_opt_u64(scratch, self.active_sequence);
        write_filter_bytes(scratch, &self.filter);

        write_usize(scratch, self.snapshots.len());
        for row in &self.snapshots {
            write_snapshot_row_bytes(scratch, row);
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
            write_opt_u64(scratch, q.sequence);
            write_str(scratch, &q.original_path);
            write_str(scratch, &q.quarantined_path);
            write_str(scratch, &q.raw_blake3_hex);
            write_str(scratch, &q.error_code);
            write_str(scratch, &q.reason);
            scratch.push(q.severity.rank());
        }

        write_usize(scratch, self.alerts.len());
        for alert in &self.alerts {
            scratch.push(alert.severity.rank());
            scratch.push(alert.kind.rank());
            write_opt_u64(scratch, alert.sequence);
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
    pub fn filtered(&self, filter: &NarrativeDialogueStateFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let graph_lower = filter
            .graph_id_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let chapter_lower = filter
            .chapter_id_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let node_lower = filter
            .node_id_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let var_name_lower = filter
            .variable_name_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let locale_lower = filter
            .locale_filter
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let query_lower = filter
            .search_query
            .as_deref()
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        let has_variable_predicate =
            var_name_lower.is_some() || filter.variable_type_filter.is_some();

        for row in &mut next.snapshots {
            if has_variable_predicate {
                row.variables.retain(|var_row| {
                    if let Some(ref name_q) = var_name_lower
                        && !var_row.key.to_ascii_lowercase().contains(name_q.as_str())
                    {
                        return false;
                    }
                    if let Some(var_type) = filter.variable_type_filter
                        && var_row.var_type != var_type
                    {
                        return false;
                    }
                    true
                });
            }
            sort_variable_rows(&mut row.variables, filter.variable_sort_order);
            row.displayed_variable_count = row.variables.len();
        }

        next.snapshots.retain(|row| {
            if let Some(min_seq) = filter.min_sequence
                && row.snapshot_seq < min_seq
            {
                return false;
            }
            if let Some(max_seq) = filter.max_sequence
                && row.snapshot_seq > max_seq
            {
                return false;
            }
            if let Some(ref g) = graph_lower
                && row.graph_id.to_ascii_lowercase() != *g
            {
                return false;
            }
            if let Some(ref ch) = chapter_lower
                && row.chapter_id.to_ascii_lowercase() != *ch
            {
                return false;
            }
            if let Some(ref node) = node_lower {
                let matched = row.current_node_id.to_ascii_lowercase() == *node
                    || row
                        .visited_nodes
                        .iter()
                        .any(|n| n.to_ascii_lowercase() == *node);
                if !matched {
                    return false;
                }
            }
            if has_variable_predicate && row.variables.is_empty() {
                return false;
            }
            if let Some(ref loc) = locale_lower
                && row.active_locale.to_ascii_lowercase() != *loc
            {
                return false;
            }
            if let Some(ref tag) = filter.tag_filter
                && !row.tags.iter().any(|candidate| candidate == tag)
            {
                return false;
            }
            if let Some(status) = filter.integrity_status_filter
                && row.integrity_status != status
            {
                return false;
            }
            if filter.only_active && !row.is_active {
                return false;
            }
            if filter.only_anomalous_or_tampered && !row.integrity_status.is_anomalous() {
                return false;
            }
            if let Some(ref q) = query_lower {
                let seq_str = row.snapshot_seq.to_string();
                let tick_str = row.sim_tick.to_string();
                let hit = seq_str.contains(q.as_str())
                    || tick_str.contains(q.as_str())
                    || row.graph_id.to_ascii_lowercase().contains(q.as_str())
                    || row.chapter_id.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .current_node_id
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .visited_nodes
                        .iter()
                        .any(|n| n.to_ascii_lowercase().contains(q.as_str()))
                    || row.active_locale.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .locale_fallback_chain
                        .iter()
                        .any(|l| l.to_ascii_lowercase().contains(q.as_str()))
                    || row
                        .state_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.integrity_status.as_str().contains(q.as_str())
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                    || row.variables.iter().any(|v| {
                        v.key.to_ascii_lowercase().contains(q.as_str())
                            || v.var_type
                                .as_str()
                                .to_ascii_lowercase()
                                .contains(q.as_str())
                            || v.display_value.to_ascii_lowercase().contains(q.as_str())
                    });
                if !hit {
                    return false;
                }
            }
            true
        });

        sort_snapshot_rows(&mut next.snapshots, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.variable_diffs.retain(|entry| {
                if let Some(kind) = filter.diff_kind_filter
                    && entry.kind != kind
                {
                    return false;
                }
                if let Some(ref name_q) = var_name_lower
                    && !entry.key.to_ascii_lowercase().contains(name_q.as_str())
                {
                    return false;
                }
                if let Some(var_type) = filter.variable_type_filter {
                    let matched_type =
                        entry.before_type == Some(var_type) || entry.after_type == Some(var_type);
                    if !matched_type {
                        return false;
                    }
                }
                if let Some(ref q) = query_lower {
                    let hit = entry.key.to_ascii_lowercase().contains(q.as_str())
                        || entry.kind.as_str().contains(q.as_str())
                        || entry.before.as_ref().is_some_and(|v| {
                            v.display_value().to_ascii_lowercase().contains(q.as_str())
                        })
                        || entry.after.as_ref().is_some_and(|v| {
                            v.display_value().to_ascii_lowercase().contains(q.as_str())
                        });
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
                row.sequence
                    .is_some_and(|s| s.to_string().contains(q.as_str()))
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
                let seq_hit = alert
                    .sequence
                    .is_some_and(|s| s.to_string().contains(q.as_str()));
                let hit = seq_hit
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
            "Narrative Dialogue State & Variable Snapshot Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_sequence: {} digest_bps: {} valid_bps: {} active_vars: {} active_visited: {}",
            self.active_sequence
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.summary.digest_integrity_bps,
            self.summary.valid_snapshot_bps,
            self.summary.active_variable_count,
            self.summary.active_visited_node_count
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        if let Some(active_row) = self.snapshots.iter().find(|r| r.is_active) {
            let _ = writeln!(
                out,
                "active_branch: graph={} chapter={} node={} locale={} fallback=[{}] integrity={}",
                active_row.graph_id,
                active_row.chapter_id,
                active_row.current_node_id,
                active_row.active_locale,
                active_row.locale_fallback_chain.join(","),
                active_row.integrity_status.as_str()
            );
        }
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}->{}] branch={}:{}->{}:{} locale={}->{} vars(+{}/-{}/~{}/={}) tick_delta={} diff_blake3={}",
                diff.from_seq,
                diff.to_seq,
                diff.from_chapter_id,
                diff.from_node_id,
                diff.to_chapter_id,
                diff.to_node_id,
                diff.from_locale,
                diff.to_locale,
                diff.added_variable_count,
                diff.removed_variable_count,
                diff.modified_variable_count,
                diff.unchanged_variable_count,
                diff.sim_tick_delta,
                diff.diff_blake3_hex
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
        if self.schema_version != NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION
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
            NarrativeDialoguePanelSeverity::Info,
            NarrativeDialoguePanelSeverity::Warning,
            NarrativeDialoguePanelSeverity::Error,
            NarrativeDialoguePanelSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<NarrativeDialoguePanelSeverity> = None;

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

        self.summary.displayed_snapshot_count = self.snapshots.len();
        self.summary.quarantined_record_count = self.quarantined_records.len();
        self.summary.total_alert_count = self.alerts.len();

        let critical_count = severity_counts
            .get(NarrativeDialoguePanelSeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(NarrativeDialoguePanelSeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(NarrativeDialoguePanelSeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = u32::try_from(critical_count)
            .unwrap_or(u32::MAX)
            .saturating_mul(350)
            .saturating_add(
                u32::try_from(error_count)
                    .unwrap_or(u32::MAX)
                    .saturating_mul(200),
            )
            .saturating_add(
                u32::try_from(warning_count)
                    .unwrap_or(u32::MAX)
                    .saturating_mul(75),
            );
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.tampered_snapshot_count > 0
            || self.summary.anomalous_snapshot_count > 0
            || !self.quarantined_records.is_empty()
        {
            NarrativeDialogueHealthStatus::Unhealthy
        } else if warning_count > 0
            || matches!(
                self.summary.recovery_source,
                NarrativeDialogueRecoverySourceView::BackupFile
                    | NarrativeDialogueRecoverySourceView::LatestValidHistory
                    | NarrativeDialogueRecoverySourceView::DegradedToEmpty
            )
            || self.summary.restored_history_count > 0
        {
            NarrativeDialogueHealthStatus::Degraded
        } else {
            NarrativeDialogueHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille snapshots={}/{} active={} digest_bps={} valid_bps={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_snapshot_count,
            self.summary.total_snapshot_count,
            self.active_sequence
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.summary.digest_integrity_bps,
            self.summary.valid_snapshot_bps,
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

/// Stateful narrative dialogue branch state & variable snapshot inspection panel.
#[derive(Debug, Clone)]
pub struct NarrativeDialogueStatePanel {
    normalized_snapshots: BTreeMap<u64, NarrativeDialogueStateRecordInput>,
    active_sequence: Option<u64>,
    filter: NarrativeDialogueStateFilter,
    base_snapshot: NarrativeDialogueStatePanelSnapshot,
    latest_snapshot: NarrativeDialogueStatePanelSnapshot,
}

impl NarrativeDialogueStatePanel {
    /// Performs a stateless deterministic projection from [`NarrativeDialogueStatePanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if explicit compare sequences are requested but missing.
    pub fn project(
        input: &NarrativeDialogueStatePanelInput,
    ) -> Result<NarrativeDialogueStatePanelSnapshot, InspectorError> {
        let (snapshot, _) = project_dialogue_states_impl(input)?;
        Ok(snapshot)
    }

    /// Creates a stateful inspection panel initialized from [`NarrativeDialogueStatePanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &NarrativeDialogueStatePanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_snapshots) = project_dialogue_states_impl(input)?;
        let active_sequence = base_snapshot.active_sequence;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_snapshots,
            active_sequence,
            filter: NarrativeDialogueStateFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) panel snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &NarrativeDialogueStatePanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base panel snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &NarrativeDialogueStatePanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active sequence number.
    #[must_use]
    pub const fn active_sequence(&self) -> Option<u64> {
        self.active_sequence
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &NarrativeDialogueStateFilter {
        &self.filter
    }

    /// Applies a new filter and sort order to the panel and returns the updated snapshot.
    pub fn apply_filter(
        &mut self,
        filter: NarrativeDialogueStateFilter,
    ) -> &NarrativeDialogueStatePanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// Resets the active filter back to default and returns the updated snapshot.
    pub fn reset_filter(&mut self) -> &NarrativeDialogueStatePanelSnapshot {
        self.apply_filter(NarrativeDialogueStateFilter::default())
    }

    /// Computes a deterministic structural diff between any two retained snapshot sequences.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either `from_sequence` or `to_sequence` is not present.
    pub fn compare_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<NarrativeDialogueVersionDiff, InspectorError> {
        let from = self
            .normalized_snapshots
            .get(&from_sequence)
            .ok_or_else(|| {
                InspectorError::Asset(format!(
                    "narrative dialogue snapshot sequence {from_sequence} not found"
                ))
            })?;
        let to = self.normalized_snapshots.get(&to_sequence).ok_or_else(|| {
            InspectorError::Asset(format!(
                "narrative dialogue snapshot sequence {to_sequence} not found"
            ))
        })?;
        Ok(compute_version_diff(from, to))
    }

    /// Updates the panel's selected version diff pair and re-applies the active filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either sequence does not exist.
    pub fn set_compare_pair(
        &mut self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<&NarrativeDialogueStatePanelSnapshot, InspectorError> {
        let diff = self.compare_sequences(from_sequence, to_sequence)?;
        self.base_snapshot.version_diff = Some(diff);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        Ok(&self.latest_snapshot)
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

fn project_dialogue_states_impl(
    input: &NarrativeDialogueStatePanelInput,
) -> Result<
    (
        NarrativeDialogueStatePanelSnapshot,
        BTreeMap<u64, NarrativeDialogueStateRecordInput>,
    ),
    InspectorError,
> {
    let mut normalized_snapshots: BTreeMap<u64, NarrativeDialogueStateRecordInput> =
        BTreeMap::new();
    let mut duplicate_sequences: BTreeSet<u64> = BTreeSet::new();

    for raw in &input.snapshots {
        if let Some(existing) = normalized_snapshots.get(&raw.snapshot_seq) {
            duplicate_sequences.insert(raw.snapshot_seq);
            if snapshot_input_tie_key(raw) < snapshot_input_tie_key(existing) {
                normalized_snapshots.insert(raw.snapshot_seq, raw.clone());
            }
        } else {
            normalized_snapshots.insert(raw.snapshot_seq, raw.clone());
        }
    }

    let active_sequence = input
        .active_sequence
        .or_else(|| input.recovery.as_ref().and_then(|rec| rec.active_seq));

    let mut alerts: Vec<NarrativeDialogueAlert> = Vec::new();

    for &dup_seq in &duplicate_sequences {
        push_alert(
            &mut alerts,
            NarrativeDialogueAlertKind::DuplicateSnapshotSequence,
            Some(dup_seq),
            format!("seq:{dup_seq}"),
            format!("duplicate dialogue state snapshot sequence {dup_seq} detected in input"),
        );
    }

    let sequences: Vec<u64> = normalized_snapshots.keys().copied().collect();
    for pair in sequences.windows(2) {
        if pair[1] > pair[0].saturating_add(1) {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::SequenceGapDetected,
                Some(pair[1]),
                format!("seq:{}..{}", pair[0], pair[1]),
                format!(
                    "non-contiguous logical snapshot sequence gap detected between {} and {}",
                    pair[0], pair[1]
                ),
            );
        }
    }

    if let Some(active) = active_sequence {
        match normalized_snapshots.get(&active) {
            None => {
                push_alert(
                    &mut alerts,
                    NarrativeDialogueAlertKind::ActiveSequenceNotFound,
                    Some(active),
                    format!("seq:{active}"),
                    format!(
                        "configured active sequence {active} is not present in retained snapshots"
                    ),
                );
            }
            Some(rec) => {
                let status = derive_integrity_status(rec);
                if status.is_anomalous() {
                    push_alert(
                        &mut alerts,
                        NarrativeDialogueAlertKind::ActiveSnapshotCompromised,
                        Some(active),
                        format!("seq:{active}"),
                        format!(
                            "active dialogue state snapshot sequence {active} has integrity status `{}`",
                            status.as_str()
                        ),
                    );
                }
            }
        }
    } else if !normalized_snapshots.is_empty() {
        push_alert(
            &mut alerts,
            NarrativeDialogueAlertKind::ActiveSnapshotMissing,
            None,
            String::from("active_sequence"),
            String::from("no active dialogue snapshot sequence is set while snapshots exist"),
        );
    }

    let mut rows: Vec<NarrativeDialogueStateRow> = Vec::with_capacity(normalized_snapshots.len());
    let mut valid_snapshot_count = 0_usize;
    let mut anomalous_snapshot_count = 0_usize;
    let mut tampered_snapshot_count = 0_usize;
    let mut digest_valid_count = 0_usize;
    let mut distinct_graphs: BTreeSet<String> = BTreeSet::new();
    let mut distinct_chapters: BTreeSet<String> = BTreeSet::new();
    let mut distinct_locales: BTreeSet<String> = BTreeSet::new();
    let mut active_variable_count = 0_usize;
    let mut active_visited_node_count = 0_usize;

    for rec in normalized_snapshots.values() {
        let row = project_snapshot_row(rec, active_sequence);
        distinct_graphs.insert(row.graph_id.clone());
        distinct_chapters.insert(row.chapter_id.clone());
        distinct_locales.insert(row.active_locale.clone());

        if row.is_active {
            active_variable_count = row.total_variable_count;
            active_visited_node_count = row.visited_node_count;
        }

        if row.state_digest_verified && row.content_digest_verified {
            digest_valid_count += 1;
        }
        if row.integrity_status == NarrativeDialogueIntegrityStatus::Valid {
            valid_snapshot_count += 1;
        } else {
            anomalous_snapshot_count += 1;
        }
        if row.integrity_status.is_tampered() {
            tampered_snapshot_count += 1;
        }

        if !row.state_digest_verified {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::StateDigestMismatch,
                Some(row.snapshot_seq),
                format!("seq:{}", row.snapshot_seq),
                format!(
                    "snapshot sequence {} failed state_blake3_hex verification",
                    row.snapshot_seq
                ),
            );
        }
        if !row.content_digest_verified {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::ContentDigestMismatch,
                Some(row.snapshot_seq),
                format!("seq:{}", row.snapshot_seq),
                format!(
                    "snapshot sequence {} failed content_blake3_hex verification",
                    row.snapshot_seq
                ),
            );
        }
        if rec.quarantined {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::SnapshotQuarantined,
                Some(row.snapshot_seq),
                format!("seq:{}", row.snapshot_seq),
                format!(
                    "snapshot sequence {} is marked quarantined",
                    row.snapshot_seq
                ),
            );
        }
        if !row.current_node_visited {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::CurrentNodeNotVisited,
                Some(row.snapshot_seq),
                format!("seq:{}:{}", row.snapshot_seq, row.current_node_id),
                format!(
                    "snapshot sequence {} current_node_id `{}` is absent from visited_nodes",
                    row.snapshot_seq, row.current_node_id
                ),
            );
        }
        if row.locale_fallback_chain.is_empty() {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::EmptyFallbackChain,
                Some(row.snapshot_seq),
                format!("seq:{}", row.snapshot_seq),
                format!(
                    "snapshot sequence {} has an empty locale_fallback_chain",
                    row.snapshot_seq
                ),
            );
        } else {
            let mut seen_loc = BTreeSet::new();
            for loc in &row.locale_fallback_chain {
                if !seen_loc.insert(loc.as_str()) {
                    push_alert(
                        &mut alerts,
                        NarrativeDialogueAlertKind::DuplicateFallbackLocale,
                        Some(row.snapshot_seq),
                        format!("seq:{}:{loc}", row.snapshot_seq),
                        format!(
                            "snapshot sequence {} contains duplicate locale `{loc}` in fallback chain",
                            row.snapshot_seq
                        ),
                    );
                }
            }
        }

        rows.push(row);
    }

    sort_snapshot_rows(&mut rows, NarrativeDialogueSortOrder::SequenceDesc);

    let mut quarantine_map: BTreeMap<
        (Option<u64>, String, String),
        NarrativeDialogueQuarantineRow,
    > = BTreeMap::new();
    for q in &input.quarantined_records {
        insert_quarantine_row(&mut quarantine_map, q);
    }

    let mut recovery_source = NarrativeDialogueRecoverySourceView::Empty;
    let mut removed_temp_file_count = 0_usize;
    let mut cleaned_backup_count = 0_usize;
    let mut restored_history_count = 0_usize;

    if let Some(ref recovery) = input.recovery {
        recovery_source = recovery.active_recovery_source;

        let mut temp_files = recovery.removed_temp_files.clone();
        temp_files.sort();
        temp_files.dedup();
        removed_temp_file_count = temp_files.len();

        let mut cleaned_baks = recovery.cleaned_backups.clone();
        cleaned_baks.sort();
        cleaned_baks.dedup();
        cleaned_backup_count = cleaned_baks.len();

        let mut restored_hist = recovery.restored_history_sequences.clone();
        restored_hist.sort_unstable();
        restored_hist.dedup();
        restored_history_count = restored_hist.len();

        for q in &recovery.quarantined_files {
            insert_quarantine_row(&mut quarantine_map, q);
        }

        match recovery.active_recovery_source {
            NarrativeDialogueRecoverySourceView::BackupFile
            | NarrativeDialogueRecoverySourceView::LatestValidHistory => {
                push_alert(
                    &mut alerts,
                    NarrativeDialogueAlertKind::RecoveryRestoredFromFallback,
                    recovery.active_seq,
                    String::from("recovery.active"),
                    format!(
                        "active dialogue snapshot was restored via `{}`",
                        recovery.active_recovery_source.as_str()
                    ),
                );
            }
            NarrativeDialogueRecoverySourceView::DegradedToEmpty => {
                push_alert(
                    &mut alerts,
                    NarrativeDialogueAlertKind::RecoveryDegradedToEmpty,
                    None,
                    String::from("recovery.active"),
                    String::from(
                        "crash recovery degraded dialogue state store to empty due to unrecoverable corruption",
                    ),
                );
            }
            NarrativeDialogueRecoverySourceView::Empty
            | NarrativeDialogueRecoverySourceView::PrimaryIntact => {}
        }

        if restored_history_count > 0 {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::RecoveryRestoredFromFallback,
                restored_hist.last().copied(),
                String::from("recovery.history"),
                format!(
                    "restored {restored_history_count} historical dialogue snapshot(s) from .bak backup"
                ),
            );
        }

        if removed_temp_file_count > 0 || cleaned_backup_count > 0 {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::RecoveryArtifactsCleaned,
                None,
                String::from("recovery.artifacts"),
                format!(
                    "cleaned {removed_temp_file_count} stale .tmp and {cleaned_backup_count} stale .bak file(s)"
                ),
            );
        }
    }

    let quarantined_records: Vec<NarrativeDialogueQuarantineRow> =
        quarantine_map.into_values().collect();
    for q in &quarantined_records {
        push_alert(
            &mut alerts,
            NarrativeDialogueAlertKind::QuarantinedArtifactRecord,
            q.sequence,
            q.original_path.clone(),
            format!("quarantined artifact [{}]: {}", q.error_code, q.reason),
        );
    }

    let version_diff = match (input.compare_from_sequence, input.compare_to_sequence) {
        (Some(from_seq), Some(to_seq)) => {
            let from = normalized_snapshots.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_from_sequence {from_seq} not found in snapshots"
                ))
            })?;
            let to = normalized_snapshots.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_to_sequence {to_seq} not found in snapshots"
                ))
            })?;
            Some(compute_version_diff(from, to))
        }
        (Some(from_seq), None) => {
            let to_seq = active_sequence
                .or_else(|| normalized_snapshots.keys().next_back().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from(
                        "compare_from_sequence set but no snapshots exist",
                    ))
                })?;
            let from = normalized_snapshots.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_from_sequence {from_seq} not found in snapshots"
                ))
            })?;
            let to = normalized_snapshots.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("target sequence {to_seq} not found in snapshots"))
            })?;
            Some(compute_version_diff(from, to))
        }
        (None, Some(to_seq)) => {
            let from_seq = active_sequence
                .or_else(|| normalized_snapshots.keys().next().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from(
                        "compare_to_sequence set but no snapshots exist",
                    ))
                })?;
            let from = normalized_snapshots.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "baseline sequence {from_seq} not found in snapshots"
                ))
            })?;
            let to = normalized_snapshots.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!(
                    "compare_to_sequence {to_seq} not found in snapshots"
                ))
            })?;
            Some(compute_version_diff(from, to))
        }
        (None, None) => auto_select_compare_pair(active_sequence, &normalized_snapshots)
            .map(|(from, to)| compute_version_diff(from, to)),
    };

    if let Some(ref diff) = version_diff {
        if diff.locale_changed {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::LocaleChangedInDiff,
                Some(diff.to_seq),
                format!("{}->{}", diff.from_locale, diff.to_locale),
                format!(
                    "active_locale switched from {} to {} between seq {} and seq {}",
                    diff.from_locale, diff.to_locale, diff.from_seq, diff.to_seq
                ),
            );
        }
        if diff.graph_changed || diff.chapter_changed {
            push_alert(
                &mut alerts,
                NarrativeDialogueAlertKind::BranchMigrationInDiff,
                Some(diff.to_seq),
                format!(
                    "{}:{}->{}:{}",
                    diff.from_graph_id, diff.from_chapter_id, diff.to_graph_id, diff.to_chapter_id
                ),
                format!(
                    "dialogue branch migrated from {}:{} to {}:{} between seq {} and seq {}",
                    diff.from_graph_id,
                    diff.from_chapter_id,
                    diff.to_graph_id,
                    diff.to_chapter_id,
                    diff.from_seq,
                    diff.to_seq
                ),
            );
        }
    }

    sort_alerts(&mut alerts);

    let total_snapshot_count = normalized_snapshots.len();
    let oldest_sequence = normalized_snapshots.keys().next().copied();
    let latest_sequence = normalized_snapshots.keys().next_back().copied();
    let history_utilization_bps = input.max_history_limit.map(|limit| {
        if limit == 0 {
            NARRATIVE_DIALOGUE_STATE_BPS_SCALE
        } else {
            compute_ratio_bps(total_snapshot_count, limit)
        }
    });
    let digest_integrity_bps = compute_ratio_bps(digest_valid_count, total_snapshot_count);
    let valid_snapshot_bps = compute_ratio_bps(valid_snapshot_count, total_snapshot_count);

    let summary = NarrativeDialogueStateSummary {
        total_snapshot_count,
        displayed_snapshot_count: rows.len(),
        active_sequence,
        oldest_sequence,
        latest_sequence,
        valid_snapshot_count,
        anomalous_snapshot_count,
        tampered_snapshot_count,
        distinct_graph_count: distinct_graphs.len(),
        distinct_chapter_count: distinct_chapters.len(),
        distinct_locale_count: distinct_locales.len(),
        active_variable_count,
        active_visited_node_count,
        quarantined_record_count: quarantined_records.len(),
        recovery_source,
        removed_temp_file_count,
        cleaned_backup_count,
        restored_history_count,
        max_history_limit: input.max_history_limit,
        history_utilization_bps,
        digest_integrity_bps,
        valid_snapshot_bps,
        health_score_permille: 1000,
        health_status: NarrativeDialogueHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = NarrativeDialogueStatePanelSnapshot {
        schema_version: NARRATIVE_DIALOGUE_STATE_PANEL_SCHEMA_VERSION,
        active_sequence,
        filter: NarrativeDialogueStateFilter::default(),
        snapshots: rows,
        version_diff,
        quarantined_records,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_snapshots))
}

fn derive_integrity_status(
    rec: &NarrativeDialogueStateRecordInput,
) -> NarrativeDialogueIntegrityStatus {
    if rec.quarantined {
        NarrativeDialogueIntegrityStatus::Quarantined
    } else if !rec.state_digest_verified && !rec.content_digest_verified {
        NarrativeDialogueIntegrityStatus::Tampered
    } else if !rec.state_digest_verified {
        NarrativeDialogueIntegrityStatus::StateDigestMismatch
    } else if !rec.content_digest_verified {
        NarrativeDialogueIntegrityStatus::ContentDigestMismatch
    } else if !rec.visited_nodes.contains(&rec.current_node_id) {
        NarrativeDialogueIntegrityStatus::StructuralAnomaly
    } else {
        NarrativeDialogueIntegrityStatus::Valid
    }
}

fn snapshot_input_tie_key(rec: &NarrativeDialogueStateRecordInput) -> (u8, u64, &str, &str, &str) {
    (
        derive_integrity_status(rec).rank(),
        rec.sim_tick,
        rec.content_blake3_hex.as_str(),
        rec.state_blake3_hex.as_str(),
        rec.active_locale.as_str(),
    )
}

fn project_snapshot_row(
    rec: &NarrativeDialogueStateRecordInput,
    active_sequence: Option<u64>,
) -> NarrativeDialogueStateRow {
    let integrity_status = derive_integrity_status(rec);
    let is_active = active_sequence == Some(rec.snapshot_seq);
    let current_node_visited = rec.visited_nodes.contains(&rec.current_node_id);

    let mut variable_type_counts: BTreeMap<String, usize> = BTreeMap::new();
    for vt in [
        NarrativeDialogueVarTypeView::Int,
        NarrativeDialogueVarTypeView::Bool,
        NarrativeDialogueVarTypeView::Str,
        NarrativeDialogueVarTypeView::FixedPermille,
        NarrativeDialogueVarTypeView::Tag,
    ] {
        variable_type_counts.insert(String::from(vt.as_str()), 0);
    }

    let mut variables: Vec<NarrativeDialogueVariableRow> = Vec::with_capacity(rec.variables.len());
    for (key, value) in &rec.variables {
        let var_type = value.var_type();
        *variable_type_counts
            .entry(String::from(var_type.as_str()))
            .or_insert(0) += 1;
        variables.push(NarrativeDialogueVariableRow {
            key: key.clone(),
            var_type,
            display_value: value.display_value(),
            value: value.clone(),
        });
    }
    sort_variable_rows(&mut variables, NarrativeDialogueVariableSortOrder::KeyAsc);

    NarrativeDialogueStateRow {
        snapshot_seq: rec.snapshot_seq,
        sim_tick: rec.sim_tick,
        is_active,
        graph_id: rec.graph_id.clone(),
        chapter_id: rec.chapter_id.clone(),
        current_node_id: rec.current_node_id.clone(),
        current_node_visited,
        visited_node_count: rec.visited_nodes.len(),
        visited_nodes: rec.visited_nodes.iter().cloned().collect(),
        total_variable_count: variables.len(),
        displayed_variable_count: variables.len(),
        variable_type_counts,
        variables,
        active_locale: rec.active_locale.clone(),
        locale_fallback_chain: rec.locale_fallback_chain.clone(),
        tags: rec.tags.iter().cloned().collect(),
        metadata: rec.metadata.clone(),
        state_blake3_hex: rec.state_blake3_hex.clone(),
        content_blake3_hex: rec.content_blake3_hex.clone(),
        state_digest_verified: rec.state_digest_verified,
        content_digest_verified: rec.content_digest_verified,
        integrity_status,
    }
}

fn compute_version_diff(
    from: &NarrativeDialogueStateRecordInput,
    to: &NarrativeDialogueStateRecordInput,
) -> NarrativeDialogueVersionDiff {
    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(from.variables.keys().map(String::as_str));
    all_keys.extend(to.variables.keys().map(String::as_str));

    let mut variable_diffs: Vec<NarrativeDialogueVariableDiffRow> = Vec::new();
    let mut added_variable_count = 0_usize;
    let mut removed_variable_count = 0_usize;
    let mut modified_variable_count = 0_usize;
    let mut unchanged_variable_count = 0_usize;

    for key in all_keys {
        match (from.variables.get(key), to.variables.get(key)) {
            (None, Some(after)) => {
                added_variable_count += 1;
                variable_diffs.push(NarrativeDialogueVariableDiffRow {
                    key: String::from(key),
                    kind: NarrativeDialogueDiffKind::Added,
                    before_type: None,
                    after_type: Some(after.var_type()),
                    type_changed: false,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                removed_variable_count += 1;
                variable_diffs.push(NarrativeDialogueVariableDiffRow {
                    key: String::from(key),
                    kind: NarrativeDialogueDiffKind::Removed,
                    before_type: Some(before.var_type()),
                    after_type: None,
                    type_changed: false,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            (Some(before), Some(after)) => {
                if before == after {
                    unchanged_variable_count += 1;
                } else {
                    modified_variable_count += 1;
                    let before_type = before.var_type();
                    let after_type = after.var_type();
                    variable_diffs.push(NarrativeDialogueVariableDiffRow {
                        key: String::from(key),
                        kind: NarrativeDialogueDiffKind::Modified,
                        before_type: Some(before_type),
                        after_type: Some(after_type),
                        type_changed: before_type != after_type,
                        before: Some(before.clone()),
                        after: Some(after.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let newly_visited_nodes: Vec<String> = to
        .visited_nodes
        .difference(&from.visited_nodes)
        .cloned()
        .collect();
    let unvisited_nodes: Vec<String> = from
        .visited_nodes
        .difference(&to.visited_nodes)
        .cloned()
        .collect();

    let mut diff = NarrativeDialogueVersionDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_sim_tick: from.sim_tick,
        to_sim_tick: to.sim_tick,
        sim_tick_delta: saturating_u64_diff_i64(to.sim_tick, from.sim_tick),
        from_graph_id: from.graph_id.clone(),
        to_graph_id: to.graph_id.clone(),
        graph_changed: from.graph_id != to.graph_id,
        from_chapter_id: from.chapter_id.clone(),
        to_chapter_id: to.chapter_id.clone(),
        chapter_changed: from.chapter_id != to.chapter_id,
        from_node_id: from.current_node_id.clone(),
        to_node_id: to.current_node_id.clone(),
        node_migrated: from.current_node_id != to.current_node_id,
        newly_visited_nodes,
        unvisited_nodes,
        from_locale: from.active_locale.clone(),
        to_locale: to.active_locale.clone(),
        locale_changed: from.active_locale != to.active_locale,
        from_fallback_chain: from.locale_fallback_chain.clone(),
        to_fallback_chain: to.locale_fallback_chain.clone(),
        locale_fallback_chain_changed: from.locale_fallback_chain != to.locale_fallback_chain,
        added_variable_count,
        removed_variable_count,
        modified_variable_count,
        unchanged_variable_count,
        variable_diffs,
        from_state_blake3_hex: from.state_blake3_hex.clone(),
        to_state_blake3_hex: to.state_blake3_hex.clone(),
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn auto_select_compare_pair(
    active_sequence: Option<u64>,
    snapshots: &BTreeMap<u64, NarrativeDialogueStateRecordInput>,
) -> Option<(
    &NarrativeDialogueStateRecordInput,
    &NarrativeDialogueStateRecordInput,
)> {
    if snapshots.len() < 2 {
        return None;
    }
    if let Some(active_seq) = active_sequence
        && let Some(active) = snapshots.get(&active_seq)
    {
        if let Some((_, prev)) = snapshots.range(..active_seq).next_back() {
            return Some((prev, active));
        }
        if let Some((_, next)) = snapshots.range((active_seq + 1)..).next() {
            return Some((active, next));
        }
    }
    let mut rev = snapshots.values().rev();
    let newest = rev.next()?;
    let previous = rev.next()?;
    Some((previous, newest))
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(Option<u64>, String, String), NarrativeDialogueQuarantineRow>,
    input: &NarrativeDialogueQuarantineInput,
) {
    let key = (
        input.sequence,
        input.original_path.clone(),
        input.quarantined_path.clone(),
    );
    let code_upper = input.error_code.to_ascii_uppercase();
    let severity = if code_upper.contains("DIGEST")
        || code_upper.contains("TAMPER")
        || code_upper.contains("INTEGRITY")
    {
        NarrativeDialoguePanelSeverity::Critical
    } else {
        NarrativeDialoguePanelSeverity::Error
    };
    map.entry(key)
        .or_insert_with(|| NarrativeDialogueQuarantineRow {
            sequence: input.sequence,
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity,
        });
}

fn push_alert(
    alerts: &mut Vec<NarrativeDialogueAlert>,
    kind: NarrativeDialogueAlertKind,
    sequence: Option<u64>,
    subject: String,
    message: String,
) {
    alerts.push(NarrativeDialogueAlert {
        severity: classify_narrative_dialogue_alert_severity(kind),
        kind,
        sequence,
        subject,
        message,
    });
}

fn sort_alerts(alerts: &mut [NarrativeDialogueAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.rank().cmp(&b.kind.rank()))
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn sort_snapshot_rows(
    rows: &mut [NarrativeDialogueStateRow],
    sort_order: NarrativeDialogueSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        NarrativeDialogueSortOrder::SequenceDesc => b.snapshot_seq.cmp(&a.snapshot_seq),
        NarrativeDialogueSortOrder::SequenceAsc => a.snapshot_seq.cmp(&b.snapshot_seq),
        NarrativeDialogueSortOrder::SimTickDesc => b
            .sim_tick
            .cmp(&a.sim_tick)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        NarrativeDialogueSortOrder::ChapterNodeAsc => a
            .chapter_id
            .cmp(&b.chapter_id)
            .then_with(|| a.graph_id.cmp(&b.graph_id))
            .then_with(|| a.current_node_id.cmp(&b.current_node_id))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        NarrativeDialogueSortOrder::VariableCountDesc => b
            .total_variable_count
            .cmp(&a.total_variable_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        NarrativeDialogueSortOrder::VisitedNodeCountDesc => b
            .visited_node_count
            .cmp(&a.visited_node_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        NarrativeDialogueSortOrder::IntegrityRiskDesc => b
            .integrity_status
            .rank()
            .cmp(&a.integrity_status.rank())
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
    });
}

fn sort_variable_rows(
    rows: &mut [NarrativeDialogueVariableRow],
    sort_order: NarrativeDialogueVariableSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        NarrativeDialogueVariableSortOrder::KeyAsc => a.key.cmp(&b.key),
        NarrativeDialogueVariableSortOrder::KeyDesc => b.key.cmp(&a.key),
        NarrativeDialogueVariableSortOrder::TypeThenKeyAsc => a
            .var_type
            .rank()
            .cmp(&b.var_type.rank())
            .then_with(|| a.key.cmp(&b.key)),
    });
}

fn compute_ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return NARRATIVE_DIALOGUE_STATE_BPS_SCALE;
    }
    let scaled = (numerator as u128).saturating_mul(u128::from(NARRATIVE_DIALOGUE_STATE_BPS_SCALE));
    let bps = scaled / (denominator as u128);
    u32::try_from(bps).unwrap_or(NARRATIVE_DIALOGUE_STATE_BPS_SCALE)
}

fn compute_version_diff_digest_hex(diff: &NarrativeDialogueVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(NARRATIVE_DIALOGUE_STATE_DIFF_DIGEST_DOMAIN);
    write_version_diff_core_bytes(&mut buf, diff);
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_core_bytes(out: &mut Vec<u8>, diff: &NarrativeDialogueVersionDiff) {
    write_u64(out, diff.from_seq);
    write_u64(out, diff.to_seq);
    write_u64(out, diff.from_sim_tick);
    write_u64(out, diff.to_sim_tick);
    write_i64(out, diff.sim_tick_delta);
    write_str(out, &diff.from_graph_id);
    write_str(out, &diff.to_graph_id);
    out.push(u8::from(diff.graph_changed));
    write_str(out, &diff.from_chapter_id);
    write_str(out, &diff.to_chapter_id);
    out.push(u8::from(diff.chapter_changed));
    write_str(out, &diff.from_node_id);
    write_str(out, &diff.to_node_id);
    out.push(u8::from(diff.node_migrated));
    write_str_slice(out, &diff.newly_visited_nodes);
    write_str_slice(out, &diff.unvisited_nodes);
    write_str(out, &diff.from_locale);
    write_str(out, &diff.to_locale);
    out.push(u8::from(diff.locale_changed));
    write_str_slice(out, &diff.from_fallback_chain);
    write_str_slice(out, &diff.to_fallback_chain);
    out.push(u8::from(diff.locale_fallback_chain_changed));
    write_usize(out, diff.added_variable_count);
    write_usize(out, diff.removed_variable_count);
    write_usize(out, diff.modified_variable_count);
    write_usize(out, diff.unchanged_variable_count);
    write_usize(out, diff.variable_diffs.len());
    for entry in &diff.variable_diffs {
        write_str(out, &entry.key);
        out.push(entry.kind.rank());
        write_opt_var_type(out, entry.before_type);
        write_opt_var_type(out, entry.after_type);
        out.push(u8::from(entry.type_changed));
        write_opt_var_value(out, entry.before.as_ref());
        write_opt_var_value(out, entry.after.as_ref());
    }
    write_str(out, &diff.from_state_blake3_hex);
    write_str(out, &diff.to_state_blake3_hex);
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &NarrativeDialogueVersionDiff) {
    write_version_diff_core_bytes(out, diff);
    write_str(out, &diff.diff_blake3_hex);
}

fn write_snapshot_row_bytes(out: &mut Vec<u8>, row: &NarrativeDialogueStateRow) {
    write_u64(out, row.snapshot_seq);
    write_u64(out, row.sim_tick);
    out.push(u8::from(row.is_active));
    write_str(out, &row.graph_id);
    write_str(out, &row.chapter_id);
    write_str(out, &row.current_node_id);
    out.push(u8::from(row.current_node_visited));
    write_usize(out, row.visited_node_count);
    write_str_slice(out, &row.visited_nodes);
    write_usize(out, row.total_variable_count);
    write_usize(out, row.displayed_variable_count);
    write_usize(out, row.variable_type_counts.len());
    for (k, v) in &row.variable_type_counts {
        write_str(out, k);
        write_usize(out, *v);
    }
    write_usize(out, row.variables.len());
    for var_row in &row.variables {
        write_str(out, &var_row.key);
        out.push(var_row.var_type.rank());
        write_var_value(out, &var_row.value);
        write_str(out, &var_row.display_value);
    }
    write_str(out, &row.active_locale);
    write_str_slice(out, &row.locale_fallback_chain);
    write_str_slice(out, &row.tags);
    write_usize(out, row.metadata.len());
    for (k, v) in &row.metadata {
        write_str(out, k);
        write_str(out, v);
    }
    write_str(out, &row.state_blake3_hex);
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.state_digest_verified));
    out.push(u8::from(row.content_digest_verified));
    out.push(row.integrity_status.rank());
}

fn write_summary_bytes(out: &mut Vec<u8>, summary: &NarrativeDialogueStateSummary) {
    write_usize(out, summary.total_snapshot_count);
    write_usize(out, summary.displayed_snapshot_count);
    write_opt_u64(out, summary.active_sequence);
    write_opt_u64(out, summary.oldest_sequence);
    write_opt_u64(out, summary.latest_sequence);
    write_usize(out, summary.valid_snapshot_count);
    write_usize(out, summary.anomalous_snapshot_count);
    write_usize(out, summary.tampered_snapshot_count);
    write_usize(out, summary.distinct_graph_count);
    write_usize(out, summary.distinct_chapter_count);
    write_usize(out, summary.distinct_locale_count);
    write_usize(out, summary.active_variable_count);
    write_usize(out, summary.active_visited_node_count);
    write_usize(out, summary.quarantined_record_count);
    out.push(summary.recovery_source.rank());
    write_usize(out, summary.removed_temp_file_count);
    write_usize(out, summary.cleaned_backup_count);
    write_usize(out, summary.restored_history_count);
    write_opt_usize(out, summary.max_history_limit);
    write_opt_u32(out, summary.history_utilization_bps);
    write_u32(out, summary.digest_integrity_bps);
    write_u32(out, summary.valid_snapshot_bps);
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

fn write_filter_bytes(out: &mut Vec<u8>, filter: &NarrativeDialogueStateFilter) {
    write_opt_u64(out, filter.min_sequence);
    write_opt_u64(out, filter.max_sequence);
    write_opt_str(out, filter.graph_id_filter.as_deref());
    write_opt_str(out, filter.chapter_id_filter.as_deref());
    write_opt_str(out, filter.node_id_filter.as_deref());
    write_opt_str(out, filter.variable_name_filter.as_deref());
    write_opt_var_type(out, filter.variable_type_filter);
    write_opt_str(out, filter.locale_filter.as_deref());
    write_opt_str(out, filter.tag_filter.as_deref());
    match filter.integrity_status_filter {
        Some(status) => {
            out.push(1);
            out.push(status.rank());
        }
        None => out.push(0),
    }
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_anomalous_or_tampered));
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
    out.push(filter.variable_sort_order.rank());
}

fn write_var_value(out: &mut Vec<u8>, value: &NarrativeDialogueVarValueView) {
    out.push(value.var_type().rank());
    match value {
        NarrativeDialogueVarValueView::Int(v) | NarrativeDialogueVarValueView::FixedPermille(v) => {
            write_i64(out, *v)
        }
        NarrativeDialogueVarValueView::Bool(b) => out.push(u8::from(*b)),
        NarrativeDialogueVarValueView::Str(s) | NarrativeDialogueVarValueView::Tag(s) => {
            write_str(out, s);
        }
    }
}

fn write_opt_var_type(out: &mut Vec<u8>, value: Option<NarrativeDialogueVarTypeView>) {
    match value {
        Some(v) => {
            out.push(1);
            out.push(v.rank());
        }
        None => out.push(0),
    }
}

fn write_opt_var_value(out: &mut Vec<u8>, value: Option<&NarrativeDialogueVarValueView>) {
    match value {
        Some(v) => {
            out.push(1);
            write_var_value(out, v);
        }
        None => out.push(0),
    }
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
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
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
    write_u64(out, u64::try_from(v).unwrap_or(u64::MAX));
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
impl From<&unbound_engine_persist::NarrativeDialogueVarValue> for NarrativeDialogueVarValueView {
    fn from(value: &unbound_engine_persist::NarrativeDialogueVarValue) -> Self {
        match value {
            unbound_engine_persist::NarrativeDialogueVarValue::Int(v) => Self::Int(*v),
            unbound_engine_persist::NarrativeDialogueVarValue::Bool(b) => Self::Bool(*b),
            unbound_engine_persist::NarrativeDialogueVarValue::Str(s) => Self::Str(s.clone()),
            unbound_engine_persist::NarrativeDialogueVarValue::FixedPermille(v) => {
                Self::FixedPermille(*v)
            }
            unbound_engine_persist::NarrativeDialogueVarValue::Tag(t) => Self::Tag(t.clone()),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::NarrativeDialogueStateSnapshot>
    for NarrativeDialogueStateRecordInput
{
    fn from(snapshot: &unbound_engine_persist::NarrativeDialogueStateSnapshot) -> Self {
        let state_digest_verified =
            snapshot.state_blake3_hex == snapshot.compute_state_blake3_hex();
        let content_digest_verified =
            snapshot.content_blake3_hex == snapshot.compute_content_blake3_hex();
        let variables = snapshot
            .variables
            .iter()
            .map(|(k, v)| (k.clone(), NarrativeDialogueVarValueView::from(v)))
            .collect();
        Self {
            snapshot_seq: snapshot.snapshot_seq,
            sim_tick: snapshot.sim_tick,
            graph_id: snapshot.graph_id.clone(),
            chapter_id: snapshot.chapter_id.clone(),
            current_node_id: snapshot.current_node_id.clone(),
            visited_nodes: snapshot.visited_nodes.clone(),
            variables,
            active_locale: snapshot.active_locale.clone(),
            locale_fallback_chain: snapshot.locale_fallback_chain.clone(),
            tags: snapshot.tags.clone(),
            metadata: snapshot.metadata.clone(),
            state_blake3_hex: snapshot.state_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            state_digest_verified,
            content_digest_verified,
            quarantined: false,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::NarrativeDialogueStateQuarantineRecord>
    for NarrativeDialogueQuarantineInput
{
    fn from(record: &unbound_engine_persist::NarrativeDialogueStateQuarantineRecord) -> Self {
        Self {
            sequence: None,
            original_path: record.original_path.clone(),
            quarantined_path: record.quarantined_path.clone(),
            raw_blake3_hex: record.raw_blake3_hex.clone(),
            error_code: String::from(record.error_code),
            reason: record.reason.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::NarrativeDialogueStateRecoverySource>
    for NarrativeDialogueRecoverySourceView
{
    fn from(source: unbound_engine_persist::NarrativeDialogueStateRecoverySource) -> Self {
        match source {
            unbound_engine_persist::NarrativeDialogueStateRecoverySource::Empty => Self::Empty,
            unbound_engine_persist::NarrativeDialogueStateRecoverySource::PrimaryIntact => {
                Self::PrimaryIntact
            }
            unbound_engine_persist::NarrativeDialogueStateRecoverySource::BackupFile => {
                Self::BackupFile
            }
            unbound_engine_persist::NarrativeDialogueStateRecoverySource::LatestValidHistory => {
                Self::LatestValidHistory
            }
            unbound_engine_persist::NarrativeDialogueStateRecoverySource::DegradedToEmpty => {
                Self::DegradedToEmpty
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::NarrativeDialogueStateRecoveryReport>
    for NarrativeDialogueRecoveryInput
{
    fn from(report: &unbound_engine_persist::NarrativeDialogueStateRecoveryReport) -> Self {
        Self {
            active_recovery_source: NarrativeDialogueRecoverySourceView::from(
                report.active_recovery_source,
            ),
            active_seq: report.active_seq,
            removed_temp_files: report.removed_temp_files.clone(),
            cleaned_backups: report.cleaned_backups.clone(),
            restored_history_sequences: report.restored_history_sequences.clone(),
            quarantined_files: report
                .quarantined_files
                .iter()
                .map(NarrativeDialogueQuarantineInput::from)
                .collect(),
            pruned_quarantine_files: report.pruned_quarantine_files.clone(),
        }
    }
}
