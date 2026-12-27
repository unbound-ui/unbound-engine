//! Deterministic multi-language asset variant manifest version history and rollback inspection panel.
//!
//! Projects versioned multi-language asset variant manifest snapshots, active version pointers,
//! inter-version diffs, corrupted/tampered quarantine records, and rollback preflight checks into a
//! strongly-typed [`I18nVariantHistoryPanelSnapshot`]. Supports multi-dimensional filtering and
//! sorting, pure-integer coverage/health summaries, domain-separated BLAKE3 digests, and canonical
//! LF-only RON/JSON round-trip serialization (including reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Schema version for serialized [`I18nVariantHistoryPanelSnapshot`] documents.
pub const I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`I18nVariantHistoryPanelSnapshot`] BLAKE3 state digests.
pub const I18N_VARIANT_HISTORY_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-variant-history-panel:v1\0";

/// Domain separation prefix for [`I18nVariantHistoryVersionDiff`] BLAKE3 digests.
pub const I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-variant-history-diff:v1\0";

/// Pure-integer basis-point scale for locale coverage (`10_000` bps = 100.00%).
pub const I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE: u32 = 10_000;

/// Diagnostic alert severity for multi-language variant history inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantHistorySeverity {
    /// Informational observation (for example, cleaned temp files or sequence gaps).
    Info,
    /// Non-fatal warning (for example, backup recovery, coverage regression, or default locale change).
    Warning,
    /// Structural error (for example, quarantined corrupted file or blocked rollback).
    Error,
    /// Critical integrity hazard (for example, digest mismatch or degraded-to-empty recovery).
    Critical,
}

impl I18nVariantHistorySeverity {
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

/// Overall health status for the version history panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantHistoryHealthStatus {
    /// Active snapshot is intact, all digests verify, and no quarantine/error alerts exist.
    Healthy,
    /// Usable state with non-blocking warnings (for example, backup recovery or coverage regression).
    Degraded,
    /// Blocking integrity/recovery issues detected (quarantined files, digest failure, or missing active).
    Unhealthy,
}

impl I18nVariantHistoryHealthStatus {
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

/// Source used to recover or load the active variant manifest snapshot.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nVariantHistoryRecoverySource {
    /// Primary active snapshot file was intact and verified without fallback.
    #[default]
    PrimaryIntact,
    /// Store had neither an active snapshot nor valid history (fresh empty store).
    Empty,
    /// Restored losslessly from the `.bak` atomic-replace backup file.
    BackupFile,
    /// Active file was quarantined and recovered by falling back to the latest valid history snapshot.
    LatestValidHistory,
    /// Active file was quarantined and no valid backup or history existed; degraded safely to empty.
    DegradedToEmpty,
}

impl I18nVariantHistoryRecoverySource {
    /// Returns the canonical snake_case label for this recovery source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryIntact => "primary_intact",
            Self::Empty => "empty",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// Returns a deterministic numeric rank (`0` = PrimaryIntact .. `4` = DegradedToEmpty).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::PrimaryIntact => 0,
            Self::Empty => 1,
            Self::BackupFile => 2,
            Self::LatestValidHistory => 3,
            Self::DegradedToEmpty => 4,
        }
    }

    /// Returns `true` when recovery had to fall back due to a fault or corruption.
    #[must_use]
    pub const fn is_fault_recovery(self) -> bool {
        matches!(
            self,
            Self::BackupFile | Self::LatestValidHistory | Self::DegradedToEmpty
        )
    }
}

/// Change kind for an individual `(logical_path, locale_tag)` variant entry between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantHistoryDiffKind {
    /// Entry was added in the target snapshot.
    Added,
    /// Entry was removed in the target snapshot.
    Removed,
    /// Entry existed in both snapshots with changed variant path, digest, size, kind, or layer origin.
    Modified,
}

impl I18nVariantHistoryDiffKind {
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

/// Preflight readiness verdict for rolling back to a candidate historical snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantHistoryRollbackReadiness {
    /// Target snapshot is verified and rollback has no blocking issues or warnings.
    Ready,
    /// Target snapshot is verified and rollback can proceed, but carries non-blocking warnings.
    ReadyWithWarnings,
    /// Target sequence is already the active snapshot; rollback would be a no-op.
    NoOpAlreadyActive,
    /// Rollback is blocked (target missing, invalid sequence, or failed integrity digest check).
    Blocked,
}

impl I18nVariantHistoryRollbackReadiness {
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

/// Classification of diagnostic alerts emitted by the version history panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nVariantHistoryAlertKind {
    /// No active snapshot is currently set while history exists.
    ActiveSnapshotMissing,
    /// Configured `active_seq` does not match any snapshot present in the history list.
    ActiveSequenceNotInHistory,
    /// Active snapshot had to be recovered from a `.bak` backup file.
    ActiveRecoveredFromBackup,
    /// Active snapshot had to be recovered from the latest valid history snapshot.
    ActiveRecoveredFromHistory,
    /// Active snapshot was corrupted and degraded safely to an empty state.
    ActiveDegradedToEmpty,
    /// One or more corrupted or tampered files were isolated into `quarantine/`.
    QuarantinedCorruptedFile,
    /// A snapshot failed its BLAKE3 integrity digest verification.
    SnapshotDigestMismatch,
    /// Duplicate `snapshot_seq` entries were detected in the input stream.
    DuplicateSnapshotSequence,
    /// Non-contiguous logical sequence gap was observed between adjacent retained snapshots.
    SequenceGapDetected,
    /// Compared versions show a locale coverage regression (`coverage_bps_delta < 0`).
    CoverageRegression,
    /// Compared versions changed the catalog's `default_locale`.
    DefaultLocaleChanged,
    /// Requested rollback target failed preflight validation and is blocked.
    RollbackBlocked,
    /// Stale `.tmp` or `.bak` artifacts were cleaned during recovery.
    TempFilesCleaned,
}

impl I18nVariantHistoryAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::ActiveSequenceNotInHistory => "active_sequence_not_in_history",
            Self::ActiveRecoveredFromBackup => "active_recovered_from_backup",
            Self::ActiveRecoveredFromHistory => "active_recovered_from_history",
            Self::ActiveDegradedToEmpty => "active_degraded_to_empty",
            Self::QuarantinedCorruptedFile => "quarantined_corrupted_file",
            Self::SnapshotDigestMismatch => "snapshot_digest_mismatch",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::SequenceGapDetected => "sequence_gap_detected",
            Self::CoverageRegression => "coverage_regression",
            Self::DefaultLocaleChanged => "default_locale_changed",
            Self::RollbackBlocked => "rollback_blocked",
            Self::TempFilesCleaned => "temp_files_cleaned",
        }
    }

    /// Returns a deterministic numeric rank for sorting and hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ActiveSnapshotMissing => 0,
            Self::ActiveSequenceNotInHistory => 1,
            Self::ActiveRecoveredFromBackup => 2,
            Self::ActiveRecoveredFromHistory => 3,
            Self::ActiveDegradedToEmpty => 4,
            Self::QuarantinedCorruptedFile => 5,
            Self::SnapshotDigestMismatch => 6,
            Self::DuplicateSnapshotSequence => 7,
            Self::SequenceGapDetected => 8,
            Self::CoverageRegression => 9,
            Self::DefaultLocaleChanged => 10,
            Self::RollbackBlocked => 11,
            Self::TempFilesCleaned => 12,
        }
    }
}

/// Maps an [`I18nVariantHistoryAlertKind`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_history_alert_severity(
    kind: I18nVariantHistoryAlertKind,
) -> I18nVariantHistorySeverity {
    match kind {
        I18nVariantHistoryAlertKind::SequenceGapDetected
        | I18nVariantHistoryAlertKind::TempFilesCleaned => I18nVariantHistorySeverity::Info,
        I18nVariantHistoryAlertKind::ActiveSnapshotMissing
        | I18nVariantHistoryAlertKind::ActiveRecoveredFromBackup
        | I18nVariantHistoryAlertKind::ActiveRecoveredFromHistory
        | I18nVariantHistoryAlertKind::CoverageRegression
        | I18nVariantHistoryAlertKind::DefaultLocaleChanged => I18nVariantHistorySeverity::Warning,
        I18nVariantHistoryAlertKind::ActiveSequenceNotInHistory
        | I18nVariantHistoryAlertKind::QuarantinedCorruptedFile
        | I18nVariantHistoryAlertKind::DuplicateSnapshotSequence
        | I18nVariantHistoryAlertKind::RollbackBlocked => I18nVariantHistorySeverity::Error,
        I18nVariantHistoryAlertKind::ActiveDegradedToEmpty
        | I18nVariantHistoryAlertKind::SnapshotDigestMismatch => {
            I18nVariantHistorySeverity::Critical
        }
    }
}

/// Maps an [`I18nVariantHistoryRecoverySource`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_recovery_source_severity(
    source: I18nVariantHistoryRecoverySource,
) -> I18nVariantHistorySeverity {
    match source {
        I18nVariantHistoryRecoverySource::PrimaryIntact
        | I18nVariantHistoryRecoverySource::Empty => I18nVariantHistorySeverity::Info,
        I18nVariantHistoryRecoverySource::BackupFile
        | I18nVariantHistoryRecoverySource::LatestValidHistory => {
            I18nVariantHistorySeverity::Warning
        }
        I18nVariantHistoryRecoverySource::DegradedToEmpty => I18nVariantHistorySeverity::Critical,
    }
}

/// Deterministic sort order for snapshot rows in [`I18nVariantHistoryPanelSnapshot`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nVariantHistorySortOrder {
    /// Newest logical sequence first (`snapshot_seq` descending).
    #[default]
    SequenceDesc,
    /// Oldest logical sequence first (`snapshot_seq` ascending).
    SequenceAsc,
    /// Highest variant entry count first, tie-broken by `snapshot_seq` descending.
    VariantCountDesc,
    /// Lowest minimum locale coverage first for QA triage, tie-broken by `snapshot_seq` descending.
    CoverageBpsAsc,
    /// Largest total payload byte size first, tie-broken by `snapshot_seq` descending.
    TotalBytesDesc,
}

impl I18nVariantHistorySortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::VariantCountDesc => "variant_count_desc",
            Self::CoverageBpsAsc => "coverage_bps_asc",
            Self::TotalBytesDesc => "total_bytes_desc",
        }
    }

    /// Returns a deterministic numeric rank for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SequenceDesc => 0,
            Self::SequenceAsc => 1,
            Self::VariantCountDesc => 2,
            Self::CoverageBpsAsc => 3,
            Self::TotalBytesDesc => 4,
        }
    }
}

/// Multi-dimensional filter and sort specification for [`I18nVariantHistoryPanelSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct I18nVariantHistoryFilter {
    /// Retain only snapshots with `snapshot_seq >= min_seq`.
    pub min_seq: Option<u64>,
    /// Retain only snapshots with `snapshot_seq <= max_seq`.
    pub max_seq: Option<u64>,
    /// Retain only snapshots that contain the specified locale (case-insensitive).
    pub locale_filter: Option<String>,
    /// Retain only snapshots carrying the specified tag (exact match).
    pub tag_filter: Option<String>,
    /// Retain only the currently active snapshot row.
    pub only_active: bool,
    /// Retain only snapshots with `digest_verified == false`.
    pub only_digest_invalid: bool,
    /// Retain only snapshots eligible as rollback targets (`!is_active && digest_verified`).
    pub only_rollback_eligible: bool,
    /// Retain only alerts whose severity is at least `min_alert_severity`.
    pub min_alert_severity: Option<I18nVariantHistorySeverity>,
    /// Retain only alerts matching this alert kind.
    pub alert_kind_filter: Option<I18nVariantHistoryAlertKind>,
    /// Retain only version-diff entry rows matching this diff kind.
    pub diff_kind_filter: Option<I18nVariantHistoryDiffKind>,
    /// Retain only version-diff entry rows matching this locale (case-insensitive).
    pub diff_locale_filter: Option<String>,
    /// Case-insensitive substring query applied across snapshot rows, diff rows, quarantine rows, and alerts.
    pub search_query: Option<String>,
    /// Deterministic ordering of snapshot rows.
    pub sort_order: I18nVariantHistorySortOrder,
}

impl I18nVariantHistoryFilter {
    /// Creates an empty default filter (`SequenceDesc`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts snapshots to a logical sequence range (inclusive bounds).
    #[must_use]
    pub fn with_seq_range(mut self, min_seq: Option<u64>, max_seq: Option<u64>) -> Self {
        self.min_seq = min_seq;
        self.max_seq = max_seq;
        self
    }

    /// Restricts snapshots to those containing `locale` (case-insensitive).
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

    /// Restricts snapshot rows to only the active snapshot.
    #[must_use]
    pub const fn with_only_active(mut self, enabled: bool) -> Self {
        self.only_active = enabled;
        self
    }

    /// Restricts snapshot rows to those with invalid integrity digests.
    #[must_use]
    pub const fn with_only_digest_invalid(mut self, enabled: bool) -> Self {
        self.only_digest_invalid = enabled;
        self
    }

    /// Restricts snapshot rows to rollback-eligible candidates.
    #[must_use]
    pub const fn with_only_rollback_eligible(mut self, enabled: bool) -> Self {
        self.only_rollback_eligible = enabled;
        self
    }

    /// Restricts alerts to at least `severity`.
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: I18nVariantHistorySeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// Restricts alerts to a single [`I18nVariantHistoryAlertKind`].
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: I18nVariantHistoryAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// Restricts version-diff entries to a single [`I18nVariantHistoryDiffKind`].
    #[must_use]
    pub const fn with_diff_kind_filter(mut self, kind: I18nVariantHistoryDiffKind) -> Self {
        self.diff_kind_filter = Some(kind);
        self
    }

    /// Restricts version-diff entries to a single locale (case-insensitive).
    #[must_use]
    pub fn with_diff_locale_filter(mut self, locale: impl Into<String>) -> Self {
        self.diff_locale_filter = Some(locale.into());
        self
    }

    /// Sets a case-insensitive substring search query.
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// Sets the deterministic sort order for snapshot rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nVariantHistorySortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filter predicate is active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_seq.is_none()
            && self.max_seq.is_none()
            && self.locale_filter.is_none()
            && self.tag_filter.is_none()
            && !self.only_active
            && !self.only_digest_invalid
            && !self.only_rollback_eligible
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && self.diff_kind_filter.is_none()
            && self.diff_locale_filter.is_none()
            && self.search_query.is_none()
    }
}

/// Pure-data input representation of a single multi-language asset variant entry inside a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryEntryInput {
    /// Canonical logical virtual asset path (for example, `"textures/ui/title.png"`).
    pub logical_path: String,
    /// BCP-47 locale tag (for example, `"zh-CN"`, `"en-US"`).
    pub locale_tag: String,
    /// Resolved localized variant virtual path.
    pub variant_path: String,
    /// Asset kind label (for example, `"texture"`, `"audio"`, `"font"`).
    pub asset_kind: String,
    /// Mount layer tier label (for example, `"base"`, `"dlc"`, `"patch"`, `"mod"`).
    pub layer_tier: String,
    /// Originating mount or mod identifier.
    pub mount_id: String,
    /// BLAKE3 digest hex of the variant asset payload.
    pub content_blake3_hex: String,
    /// Variant asset payload size in bytes.
    pub byte_len: u64,
}

/// Pure-data input representation of a versioned multi-language asset variant manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistorySnapshotInput {
    /// Monotonic logical snapshot sequence (`>= 1`).
    pub snapshot_seq: u64,
    /// Default fallback locale tag.
    pub default_locale: String,
    /// Registered logical asset paths mapped to their expected asset kind label.
    pub registered_assets: BTreeMap<String, String>,
    /// Active multi-language asset variant entries in this snapshot.
    pub entries: Vec<I18nVariantHistoryEntryInput>,
    /// Optional deterministic snapshot tags.
    pub tags: BTreeSet<String>,
    /// Optional deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Domain-separated BLAKE3 digest hex of the catalog content.
    pub catalog_blake3_hex: String,
    /// Domain-separated BLAKE3 digest hex of the entire snapshot document.
    pub content_blake3_hex: String,
    /// Whether the snapshot's stored BLAKE3 digests verified cleanly.
    pub digest_verified: bool,
}

/// Pure-data input representation of a quarantined corrupted or tampered file record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryQuarantineInput {
    /// Original file path prior to quarantine.
    pub original_path: String,
    /// Isolated destination path inside `quarantine/`.
    pub quarantined_path: String,
    /// Raw file bytes BLAKE3 digest hex.
    pub raw_blake3_hex: String,
    /// Machine-readable error code that triggered quarantine.
    pub error_code: String,
    /// Human-readable diagnostic reason for quarantine.
    pub reason: String,
}

/// Pure-data input representation of a startup or corruption recovery report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryRecoveryInput {
    /// Recovery source used to establish the active snapshot.
    pub active_recovery_source: I18nVariantHistoryRecoverySource,
    /// Active logical snapshot sequence after recovery (`None` if empty or degraded).
    pub active_seq: Option<u64>,
    /// Stale `.tmp` file paths removed during recovery.
    pub removed_temp_files: Vec<String>,
    /// Stale `.bak` file paths cleaned during recovery.
    pub cleaned_backups: Vec<String>,
    /// Historical snapshot sequences restored from `.bak` backups.
    pub restored_history_sequences: Vec<u64>,
    /// Corrupted/tampered files isolated during recovery.
    pub quarantined_files: Vec<I18nVariantHistoryQuarantineInput>,
    /// Old quarantine files pruned due to capacity limits.
    pub pruned_quarantine_files: Vec<String>,
}

/// Aggregated projection input for [`I18nVariantHistoryPanel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryPanelInput {
    /// Currently active logical snapshot sequence (`None` if empty or unset).
    pub active_seq: Option<u64>,
    /// Retained manifest snapshots (order-independent; normalized deterministically).
    pub snapshots: Vec<I18nVariantHistorySnapshotInput>,
    /// Additional quarantined file records (merged & deduplicated with `recovery.quarantined_files`).
    pub quarantined_files: Vec<I18nVariantHistoryQuarantineInput>,
    /// Optional recovery report from store initialization or fault scan.
    pub recovery: Option<I18nVariantHistoryRecoveryInput>,
    /// Optional explicit baseline sequence for version diffing.
    pub compare_from_seq: Option<u64>,
    /// Optional explicit target sequence for version diffing.
    pub compare_to_seq: Option<u64>,
    /// Optional explicit candidate sequence for rollback preflight evaluation.
    pub rollback_target_seq: Option<u64>,
    /// Optional configured bounded history capacity limit (`max_history`).
    pub max_history_limit: Option<usize>,
}

impl I18nVariantHistoryPanelInput {
    /// Creates an empty projection input.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the active logical snapshot sequence.
    #[must_use]
    pub const fn with_active_seq(mut self, active_seq: Option<u64>) -> Self {
        self.active_seq = active_seq;
        self
    }

    /// Sets the list of manifest snapshots.
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Vec<I18nVariantHistorySnapshotInput>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// Sets standalone quarantine records.
    #[must_use]
    pub fn with_quarantined_files(
        mut self,
        quarantined_files: Vec<I18nVariantHistoryQuarantineInput>,
    ) -> Self {
        self.quarantined_files = quarantined_files;
        self
    }

    /// Attaches a recovery report.
    #[must_use]
    pub fn with_recovery(mut self, recovery: I18nVariantHistoryRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// Sets explicit `(from_seq, to_seq)` pair for inter-version diffing.
    #[must_use]
    pub const fn with_compare_pair(mut self, from_seq: u64, to_seq: u64) -> Self {
        self.compare_from_seq = Some(from_seq);
        self.compare_to_seq = Some(to_seq);
        self
    }

    /// Sets an explicit target sequence for rollback preflight evaluation.
    #[must_use]
    pub const fn with_rollback_target(mut self, target_seq: u64) -> Self {
        self.rollback_target_seq = Some(target_seq);
        self
    }

    /// Sets the configured bounded history capacity limit (`max_history`).
    #[must_use]
    pub const fn with_max_history_limit(mut self, max_history_limit: usize) -> Self {
        self.max_history_limit = Some(max_history_limit);
        self
    }
}

/// Pure-integer per-locale coverage metrics within a single manifest snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryLocaleCoverage {
    /// Normalized locale tag.
    pub locale_tag: String,
    /// Total registered logical assets in the snapshot.
    pub total_assets: usize,
    /// Number of registered assets covered by an explicit variant for this locale.
    pub covered_assets: usize,
    /// Number of registered assets missing an explicit variant for this locale.
    pub missing_assets: usize,
    /// Pure-integer coverage in basis points (`0..=10_000`, where `10_000` = 100.00%).
    pub coverage_bps: u32,
    /// Total payload size in bytes across variants for this locale.
    pub total_bytes: u64,
}

/// Projected row representing one versioned manifest snapshot in the history table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistorySnapshotRow {
    /// Logical snapshot sequence number.
    pub snapshot_seq: u64,
    /// Whether this snapshot is currently active.
    pub is_active: bool,
    /// Default fallback locale tag.
    pub default_locale: String,
    /// Number of registered logical assets in this snapshot.
    pub registered_asset_count: usize,
    /// Number of variant entries in this snapshot.
    pub variant_entry_count: usize,
    /// Number of distinct locales present in this snapshot.
    pub locale_count: usize,
    /// Sorted list of all locales present in this snapshot.
    pub locales: Vec<String>,
    /// Minimum locale coverage in basis points (`0..=10_000`).
    pub min_coverage_bps: u32,
    /// Mean locale coverage in basis points (`0..=10_000`, pure integer division).
    pub avg_coverage_bps: u32,
    /// Sum of payload bytes across all variant entries in this snapshot.
    pub total_bytes: u64,
    /// Sorted snapshot tags.
    pub tags: Vec<String>,
    /// Deterministic snapshot metadata map.
    pub metadata: BTreeMap<String, String>,
    /// Catalog content BLAKE3 digest hex.
    pub catalog_blake3_hex: String,
    /// Full snapshot document BLAKE3 digest hex.
    pub content_blake3_hex: String,
    /// Whether integrity digest verification passed.
    pub digest_verified: bool,
    /// Whether this snapshot is an eligible rollback target (`!is_active && digest_verified`).
    pub rollback_eligible: bool,
    /// Sorted per-locale coverage breakdown.
    pub locale_coverages: Vec<I18nVariantHistoryLocaleCoverage>,
}

/// Single entry difference between two manifest snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryEntryDiffRow {
    /// Logical asset path.
    pub logical_path: String,
    /// Locale tag.
    pub locale_tag: String,
    /// Diff classification (`Added`, `Removed`, or `Modified`).
    pub kind: I18nVariantHistoryDiffKind,
    /// Variant path in baseline snapshot (`None` for `Added`).
    pub before_variant_path: Option<String>,
    /// Variant path in target snapshot (`None` for `Removed`).
    pub after_variant_path: Option<String>,
    /// Payload BLAKE3 digest hex in baseline snapshot (`None` for `Added`).
    pub before_content_blake3_hex: Option<String>,
    /// Payload BLAKE3 digest hex in target snapshot (`None` for `Removed`).
    pub after_content_blake3_hex: Option<String>,
    /// Payload byte length in baseline snapshot (`None` for `Added`).
    pub before_byte_len: Option<u64>,
    /// Payload byte length in target snapshot (`None` for `Removed`).
    pub after_byte_len: Option<u64>,
    /// Net byte-length change (`after - before`, saturating to `i64`).
    pub byte_len_delta: i64,
}

/// Pure-integer per-locale coverage delta between two manifest snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryLocaleCoverageDiffRow {
    /// Locale tag.
    pub locale_tag: String,
    /// Coverage in basis points in baseline snapshot.
    pub before_coverage_bps: u32,
    /// Coverage in basis points in target snapshot.
    pub after_coverage_bps: u32,
    /// Net coverage delta in basis points (`after - before`).
    pub coverage_bps_delta: i32,
    /// Covered asset count in baseline snapshot.
    pub before_covered_assets: usize,
    /// Covered asset count in target snapshot.
    pub after_covered_assets: usize,
    /// Net covered asset count delta (`after - before`).
    pub covered_assets_delta: i64,
    /// Net payload byte delta (`after - before`, saturating to `i64`).
    pub total_bytes_delta: i64,
}

/// Deterministic structural diff between two manifest snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryVersionDiff {
    /// Baseline snapshot logical sequence.
    pub from_seq: u64,
    /// Target snapshot logical sequence.
    pub to_seq: u64,
    /// Baseline catalog BLAKE3 digest hex.
    pub from_catalog_blake3_hex: String,
    /// Target catalog BLAKE3 digest hex.
    pub to_catalog_blake3_hex: String,
    /// Whether `default_locale` changed between baseline and target.
    pub default_locale_changed: bool,
    /// Baseline `default_locale`.
    pub from_default_locale: String,
    /// Target `default_locale`.
    pub to_default_locale: String,
    /// Count of added variant entries.
    pub added_count: usize,
    /// Count of removed variant entries.
    pub removed_count: usize,
    /// Count of modified variant entries.
    pub modified_count: usize,
    /// Count of unchanged variant entries.
    pub unchanged_count: usize,
    /// Net payload byte delta across all entry changes.
    pub net_byte_delta: i64,
    /// Deterministically sorted entry diffs by `(logical_path, locale_tag)`.
    pub entry_diffs: Vec<I18nVariantHistoryEntryDiffRow>,
    /// Deterministically sorted per-locale coverage diffs by `locale_tag`.
    pub locale_coverage_diffs: Vec<I18nVariantHistoryLocaleCoverageDiffRow>,
    /// Domain-separated BLAKE3 digest hex covering this version diff.
    pub diff_blake3_hex: String,
}

impl I18nVariantHistoryVersionDiff {
    /// Returns `true` when there are no entry differences and `default_locale` did not change.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entry_diffs.is_empty() && !self.default_locale_changed
    }
}

/// Projected row representing an isolated corrupted or tampered file in `quarantine/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryQuarantineRow {
    /// Original file path before quarantine.
    pub original_path: String,
    /// Destination path inside `quarantine/`.
    pub quarantined_path: String,
    /// Raw file content BLAKE3 digest hex.
    pub raw_blake3_hex: String,
    /// Machine-readable error code.
    pub error_code: String,
    /// Diagnostic reason string.
    pub reason: String,
    /// Assigned diagnostic severity.
    pub severity: I18nVariantHistorySeverity,
}

/// Pre-rollback impact assessment and readiness report for a target historical sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryRollbackPreflight {
    /// Currently active logical sequence before rollback (`None` if empty).
    pub active_seq: Option<u64>,
    /// Requested target logical sequence to roll back to.
    pub target_seq: u64,
    /// Rollback readiness verdict.
    pub readiness: I18nVariantHistoryRollbackReadiness,
    /// Blocking error explanations preventing rollback (empty unless `Blocked`).
    pub blocking_reasons: Vec<String>,
    /// Non-blocking warnings surfaced prior to rollback (for example, coverage regressions).
    pub warnings: Vec<String>,
    /// Total number of variant entries that would be added, removed, or modified by rolling back.
    pub affected_entry_count: usize,
    /// Count of variant entries added by rolling back to `target_seq`.
    pub added_entry_count: usize,
    /// Count of variant entries removed by rolling back to `target_seq`.
    pub removed_entry_count: usize,
    /// Count of variant entries modified by rolling back to `target_seq`.
    pub modified_entry_count: usize,
    /// Sorted list of locales whose coverage would decrease after rolling back.
    pub regressed_locales: Vec<String>,
    /// Whether rolling back would change `default_locale`.
    pub default_locale_changes: bool,
    /// Target snapshot catalog BLAKE3 digest hex (`None` when target snapshot is missing).
    pub target_catalog_blake3_hex: Option<String>,
    /// Target snapshot document BLAKE3 digest hex (`None` when target snapshot is missing).
    pub target_content_blake3_hex: Option<String>,
    /// Full structural diff from active snapshot to target snapshot when both exist.
    pub diff: Option<I18nVariantHistoryVersionDiff>,
}

/// Structured diagnostic alert entry emitted by the history panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryAlert {
    /// Severity level.
    pub severity: I18nVariantHistorySeverity,
    /// Alert classification kind.
    pub kind: I18nVariantHistoryAlertKind,
    /// Optional associated logical snapshot sequence.
    pub snapshot_seq: Option<u64>,
    /// Canonical subject identifier (for example, locale tag, file path, or sequence label).
    pub subject: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Aggregated summary metrics for [`I18nVariantHistoryPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistorySummary {
    /// Total retained snapshots before filtering.
    pub total_snapshot_count: usize,
    /// Number of snapshot rows visible after applying the active filter.
    pub displayed_snapshot_count: usize,
    /// Number of retained snapshots whose digests verified cleanly.
    pub valid_snapshot_count: usize,
    /// Number of retained snapshots whose digests failed verification.
    pub invalid_digest_snapshot_count: usize,
    /// Number of retained snapshots eligible as rollback targets.
    pub rollback_eligible_count: usize,
    /// Currently active logical sequence.
    pub active_seq: Option<u64>,
    /// Highest logical sequence among retained snapshots.
    pub latest_seq: Option<u64>,
    /// Lowest logical sequence among retained snapshots.
    pub oldest_seq: Option<u64>,
    /// Recovery source reported for the active snapshot.
    pub active_recovery_source: I18nVariantHistoryRecoverySource,
    /// Total quarantined corrupted/tampered files.
    pub quarantined_file_count: usize,
    /// Count of stale `.tmp` files removed during recovery.
    pub removed_temp_file_count: usize,
    /// Count of stale `.bak` files cleaned during recovery.
    pub cleaned_backup_count: usize,
    /// Count of history snapshots restored from `.bak` backups.
    pub restored_history_count: usize,
    /// Optional configured bounded history retention limit.
    pub max_history_limit: Option<usize>,
    /// Pure-integer history ring utilization in basis points (`0..=10_000`) when `max_history_limit` is set.
    pub history_utilization_bps: Option<u32>,
    /// Overall health score in permille (`0..=1000`, pure integer).
    pub health_score_permille: u32,
    /// Overall health status classification.
    pub health_status: I18nVariantHistoryHealthStatus,
    /// Total number of displayed alerts.
    pub total_alert_count: usize,
    /// Alert counts keyed by severity label (`"info"`, `"warning"`, `"error"`, `"critical"`).
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts keyed by alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Highest severity among displayed alerts (`None` when no alerts exist).
    pub highest_severity: Option<I18nVariantHistorySeverity>,
    /// Single-line deterministic status summary suitable for logs or status bars.
    pub one_line_summary: String,
}

/// Complete deterministic projection snapshot of the version history & rollback inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nVariantHistoryPanelSnapshot {
    /// Serialized document schema version (`I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Currently active logical snapshot sequence.
    pub active_seq: Option<u64>,
    /// Recovery source for the active snapshot.
    pub active_recovery_source: I18nVariantHistoryRecoverySource,
    /// Active filter and sort specification.
    pub filter: I18nVariantHistoryFilter,
    /// Filtered and deterministically sorted snapshot rows.
    pub snapshots: Vec<I18nVariantHistorySnapshotRow>,
    /// Optional inter-version diff between two selected snapshots.
    pub version_diff: Option<I18nVariantHistoryVersionDiff>,
    /// Filtered and deterministically sorted quarantine records.
    pub quarantined_files: Vec<I18nVariantHistoryQuarantineRow>,
    /// Optional rollback preflight report for the target sequence.
    pub rollback_preflight: Option<I18nVariantHistoryRollbackPreflight>,
    /// Filtered and deterministically sorted diagnostic alerts.
    pub alerts: Vec<I18nVariantHistoryAlert>,
    /// Aggregated summary counters and health status.
    pub summary: I18nVariantHistorySummary,
    /// Domain-separated BLAKE3 state digest hex covering the entire snapshot.
    pub state_hash_blake3: String,
}

impl I18nVariantHistoryPanelSnapshot {
    /// Computes the domain-separated BLAKE3 state hash into a caller-provided scratch buffer.
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_VARIANT_HISTORY_PANEL_DIGEST_DOMAIN);
        write_u32(scratch, self.schema_version);
        write_opt_u64(scratch, self.active_seq);
        scratch.push(self.active_recovery_source.rank());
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

        write_usize(scratch, self.quarantined_files.len());
        for q in &self.quarantined_files {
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
                write_opt_u64(scratch, pf.active_seq);
                write_u64(scratch, pf.target_seq);
                scratch.push(pf.readiness.rank());
                write_str_slice(scratch, &pf.blocking_reasons);
                write_str_slice(scratch, &pf.warnings);
                write_usize(scratch, pf.affected_entry_count);
                write_usize(scratch, pf.added_entry_count);
                write_usize(scratch, pf.removed_entry_count);
                write_usize(scratch, pf.modified_entry_count);
                write_str_slice(scratch, &pf.regressed_locales);
                scratch.push(u8::from(pf.default_locale_changes));
                write_opt_str(scratch, pf.target_catalog_blake3_hex.as_deref());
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
            write_opt_u64(scratch, alert.snapshot_seq);
            write_str(scratch, &alert.subject);
            write_str(scratch, &alert.message);
        }

        write_usize(scratch, self.summary.total_snapshot_count);
        write_usize(scratch, self.summary.displayed_snapshot_count);
        write_usize(scratch, self.summary.valid_snapshot_count);
        write_usize(scratch, self.summary.invalid_digest_snapshot_count);
        write_usize(scratch, self.summary.rollback_eligible_count);
        write_opt_u64(scratch, self.summary.active_seq);
        write_opt_u64(scratch, self.summary.latest_seq);
        write_opt_u64(scratch, self.summary.oldest_seq);
        scratch.push(self.summary.active_recovery_source.rank());
        write_usize(scratch, self.summary.quarantined_file_count);
        write_usize(scratch, self.summary.removed_temp_file_count);
        write_usize(scratch, self.summary.cleaned_backup_count);
        write_usize(scratch, self.summary.restored_history_count);
        write_opt_usize(scratch, self.summary.max_history_limit);
        write_opt_u32(scratch, self.summary.history_utilization_bps);
        write_u32(scratch, self.summary.health_score_permille);
        scratch.push(self.summary.health_status.rank());
        write_usize(scratch, self.summary.total_alert_count);
        write_usize(scratch, self.summary.severity_counts.len());
        for (k, v) in &self.summary.severity_counts {
            write_str(scratch, k);
            write_usize(scratch, *v);
        }
        write_usize(scratch, self.summary.alert_kind_counts.len());
        for (k, v) in &self.summary.alert_kind_counts {
            write_str(scratch, k);
            write_usize(scratch, *v);
        }
        match self.summary.highest_severity {
            Some(sev) => {
                scratch.push(1);
                scratch.push(sev.rank());
            }
            None => scratch.push(0),
        }
        write_str(scratch, &self.summary.one_line_summary);

        *blake3::hash(scratch).as_bytes()
    }

    /// Computes the domain-separated BLAKE3 state hash of this snapshot.
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// Verifies that `state_hash_blake3` matches the recomputed state hash.
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        encode_lower_hex(&self.compute_state_hash()) == self.state_hash_blake3
    }

    /// Produces a filtered and sorted copy of this snapshot with updated summary and state hash.
    #[must_use]
    pub fn filtered(&self, filter: &I18nVariantHistoryFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let query_lower = filter
            .search_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let locale_lower = filter
            .locale_filter
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let diff_locale_lower = filter
            .diff_locale_filter
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        next.snapshots.retain(|row| {
            if let Some(min_seq) = filter.min_seq
                && row.snapshot_seq < min_seq
            {
                return false;
            }
            if let Some(max_seq) = filter.max_seq
                && row.snapshot_seq > max_seq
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
            if let Some(ref loc) = locale_lower {
                let matches_locale = row.default_locale.to_ascii_lowercase() == *loc
                    || row
                        .locales
                        .iter()
                        .any(|candidate| candidate.to_ascii_lowercase() == *loc);
                if !matches_locale {
                    return false;
                }
            }
            if let Some(ref tag) = filter.tag_filter
                && !row.tags.iter().any(|candidate| candidate == tag)
            {
                return false;
            }
            if let Some(ref q) = query_lower {
                let seq_str = row.snapshot_seq.to_string();
                let hit = seq_str.contains(q.as_str())
                    || row.default_locale.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .catalog_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .locales
                        .iter()
                        .any(|l| l.to_ascii_lowercase().contains(q.as_str()))
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()));
                if !hit {
                    return false;
                }
            }
            true
        });

        sort_snapshot_rows(&mut next.snapshots, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.entry_diffs.retain(|entry| {
                if let Some(kind) = filter.diff_kind_filter
                    && entry.kind != kind
                {
                    return false;
                }
                if let Some(ref loc) = diff_locale_lower
                    && entry.locale_tag.to_ascii_lowercase() != *loc
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let hit = entry.logical_path.to_ascii_lowercase().contains(q.as_str())
                        || entry.locale_tag.to_ascii_lowercase().contains(q.as_str())
                        || entry
                            .before_variant_path
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(q.as_str()))
                        || entry
                            .after_variant_path
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(q.as_str()));
                    if !hit {
                        return false;
                    }
                }
                true
            });
            diff.diff_blake3_hex = compute_version_diff_digest_hex(diff);
        }

        if let Some(ref q) = query_lower {
            next.quarantined_files.retain(|row| {
                row.original_path.to_ascii_lowercase().contains(q.as_str())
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
                    .snapshot_seq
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
            "I18n Variant Manifest History & Rollback Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_seq: {} recovery_source: {}",
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.active_recovery_source.as_str()
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}->{}] added={} removed={} modified={} unchanged={} net_bytes={}",
                diff.from_seq,
                diff.to_seq,
                diff.added_count,
                diff.removed_count,
                diff.modified_count,
                diff.unchanged_count,
                diff.net_byte_delta
            );
        }
        if let Some(ref pf) = self.rollback_preflight {
            let _ = writeln!(
                out,
                "rollback_preflight[target={}] readiness={} affected={} warnings={} blockers={}",
                pf.target_seq,
                pf.readiness.as_str(),
                pf.affected_entry_count,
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
        if self.schema_version != I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION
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
            I18nVariantHistorySeverity::Info,
            I18nVariantHistorySeverity::Warning,
            I18nVariantHistorySeverity::Error,
            I18nVariantHistorySeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<I18nVariantHistorySeverity> = None;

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
        self.summary.quarantined_file_count = self.quarantined_files.len();
        self.summary.total_alert_count = self.alerts.len();

        let critical_count = severity_counts
            .get(I18nVariantHistorySeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(I18nVariantHistorySeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(I18nVariantHistorySeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = (critical_count as u32)
            .saturating_mul(350)
            .saturating_add((error_count as u32).saturating_mul(200))
            .saturating_add((warning_count as u32).saturating_mul(75));
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.invalid_digest_snapshot_count > 0
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nVariantHistoryRecoverySource::DegradedToEmpty
            ) {
            I18nVariantHistoryHealthStatus::Unhealthy
        } else if warning_count > 0 || self.active_recovery_source.is_fault_recovery() {
            I18nVariantHistoryHealthStatus::Degraded
        } else {
            I18nVariantHistoryHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille snapshots={}/{} active={} recovery={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_snapshot_count,
            self.summary.total_snapshot_count,
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.active_recovery_source.as_str(),
            self.quarantined_files.len(),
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

/// Stateful multi-language asset variant manifest version history and rollback inspection panel.
#[derive(Debug, Clone)]
pub struct I18nVariantHistoryPanel {
    normalized_snapshots: BTreeMap<u64, I18nVariantHistorySnapshotInput>,
    active_seq: Option<u64>,
    filter: I18nVariantHistoryFilter,
    base_snapshot: I18nVariantHistoryPanelSnapshot,
    latest_snapshot: I18nVariantHistoryPanelSnapshot,
}

impl I18nVariantHistoryPanel {
    /// Performs a stateless deterministic projection from [`I18nVariantHistoryPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if explicit compare sequences are requested but missing.
    pub fn project(
        input: &I18nVariantHistoryPanelInput,
    ) -> Result<I18nVariantHistoryPanelSnapshot, InspectorError> {
        let (snapshot, _) = project_history_impl(input)?;
        Ok(snapshot)
    }

    /// Creates a stateful inspection panel initialized from [`I18nVariantHistoryPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &I18nVariantHistoryPanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_snapshots) = project_history_impl(input)?;
        let active_seq = base_snapshot.active_seq;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_snapshots,
            active_seq,
            filter: I18nVariantHistoryFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &I18nVariantHistoryPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nVariantHistoryPanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &I18nVariantHistoryFilter {
        &self.filter
    }

    /// Applies a new filter and sort order to the panel and returns the updated snapshot.
    pub fn apply_filter(
        &mut self,
        filter: I18nVariantHistoryFilter,
    ) -> &I18nVariantHistoryPanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// Resets the active filter back to default and returns the updated snapshot.
    pub fn reset_filter(&mut self) -> &I18nVariantHistoryPanelSnapshot {
        self.apply_filter(I18nVariantHistoryFilter::default())
    }

    /// Computes a deterministic structural diff between any two retained snapshot sequences.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either `from_seq` or `to_seq` is not present.
    pub fn compare_versions(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nVariantHistoryVersionDiff, InspectorError> {
        let from = self
            .normalized_snapshots
            .get(&from_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {from_seq} not found")))?;
        let to = self
            .normalized_snapshots
            .get(&to_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {to_seq} not found")))?;
        Ok(compute_version_diff(from, to))
    }

    /// Evaluates rollback preflight readiness for a candidate target logical sequence.
    #[must_use]
    pub fn preflight_rollback(&self, target_seq: u64) -> I18nVariantHistoryRollbackPreflight {
        evaluate_rollback_preflight(self.active_seq, target_seq, &self.normalized_snapshots)
    }

    /// Updates the panel's selected version diff pair and re-applies the active filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either sequence does not exist.
    pub fn set_compare_pair(
        &mut self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<&I18nVariantHistoryPanelSnapshot, InspectorError> {
        let diff = self.compare_versions(from_seq, to_seq)?;
        self.base_snapshot.version_diff = Some(diff);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        Ok(&self.latest_snapshot)
    }

    /// Updates the panel's selected rollback preflight target and re-applies the active filter.
    pub fn set_rollback_target(&mut self, target_seq: u64) -> &I18nVariantHistoryPanelSnapshot {
        let preflight = self.preflight_rollback(target_seq);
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

    /// Serializes the active snapshot to a canonical RON string.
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

    /// Serializes the active snapshot to a deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        self.latest_snapshot.to_deterministic_json(pretty)
    }

    /// Serializes the active snapshot to pretty canonical JSON into `out`.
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
}

fn project_history_impl(
    input: &I18nVariantHistoryPanelInput,
) -> Result<
    (
        I18nVariantHistoryPanelSnapshot,
        BTreeMap<u64, I18nVariantHistorySnapshotInput>,
    ),
    InspectorError,
> {
    let active_recovery_source = input
        .recovery
        .as_ref()
        .map_or(I18nVariantHistoryRecoverySource::PrimaryIntact, |r| {
            r.active_recovery_source
        });
    let active_seq = input
        .active_seq
        .or_else(|| input.recovery.as_ref().and_then(|r| r.active_seq));

    let mut alerts: Vec<I18nVariantHistoryAlert> = Vec::new();
    let mut normalized_map: BTreeMap<u64, I18nVariantHistorySnapshotInput> = BTreeMap::new();
    let mut duplicate_seqs: BTreeSet<u64> = BTreeSet::new();

    let mut raw_snapshots = input.snapshots.clone();
    raw_snapshots.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
            .then_with(|| a.catalog_blake3_hex.cmp(&b.catalog_blake3_hex))
    });

    for mut snap in raw_snapshots {
        snap.entries.sort_by(|a, b| {
            a.logical_path
                .cmp(&b.logical_path)
                .then_with(|| a.locale_tag.cmp(&b.locale_tag))
                .then_with(|| a.variant_path.cmp(&b.variant_path))
                .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
        });
        if normalized_map.contains_key(&snap.snapshot_seq) {
            duplicate_seqs.insert(snap.snapshot_seq);
        }
        normalized_map.insert(snap.snapshot_seq, snap);
    }

    for dup_seq in duplicate_seqs {
        alerts.push(make_alert(
            I18nVariantHistoryAlertKind::DuplicateSnapshotSequence,
            Some(dup_seq),
            format!("seq:{dup_seq}"),
            format!("duplicate snapshot sequence {dup_seq} detected in input"),
        ));
    }

    match active_recovery_source {
        I18nVariantHistoryRecoverySource::BackupFile => {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::ActiveRecoveredFromBackup,
                active_seq,
                String::from("active_snapshot"),
                String::from("active variant manifest was recovered from .bak backup"),
            ));
        }
        I18nVariantHistoryRecoverySource::LatestValidHistory => {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::ActiveRecoveredFromHistory,
                active_seq,
                String::from("active_snapshot"),
                String::from("active variant manifest fell back to latest valid history snapshot"),
            ));
        }
        I18nVariantHistoryRecoverySource::DegradedToEmpty => {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::ActiveDegradedToEmpty,
                None,
                String::from("active_snapshot"),
                String::from(
                    "active variant manifest was corrupted with no valid backup or history; degraded to empty",
                ),
            ));
        }
        I18nVariantHistoryRecoverySource::PrimaryIntact
        | I18nVariantHistoryRecoverySource::Empty => {}
    }

    if let Some(seq) = active_seq {
        if !normalized_map.contains_key(&seq) {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::ActiveSequenceNotInHistory,
                Some(seq),
                format!("seq:{seq}"),
                format!("active snapshot sequence {seq} is missing from retained history"),
            ));
        }
    } else if !normalized_map.is_empty()
        && !matches!(
            active_recovery_source,
            I18nVariantHistoryRecoverySource::DegradedToEmpty
        )
    {
        alerts.push(make_alert(
            I18nVariantHistoryAlertKind::ActiveSnapshotMissing,
            None,
            String::from("active_snapshot"),
            String::from("history contains snapshots but no active sequence is set"),
        ));
    }

    let mut rows: Vec<I18nVariantHistorySnapshotRow> = Vec::with_capacity(normalized_map.len());
    let mut valid_snapshot_count = 0_usize;
    let mut invalid_digest_snapshot_count = 0_usize;
    let mut rollback_eligible_count = 0_usize;
    let mut prev_seq: Option<u64> = None;

    for (seq, snap) in &normalized_map {
        if let Some(prev) = prev_seq
            && *seq > prev.saturating_add(1)
        {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::SequenceGapDetected,
                Some(*seq),
                format!("seq:{prev}->{seq}"),
                format!("logical sequence gap detected between {prev} and {seq}"),
            ));
        }
        prev_seq = Some(*seq);

        if snap.digest_verified {
            valid_snapshot_count += 1;
        } else {
            invalid_digest_snapshot_count += 1;
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::SnapshotDigestMismatch,
                Some(*seq),
                format!("seq:{seq}"),
                format!("snapshot sequence {seq} failed BLAKE3 integrity digest verification"),
            ));
        }

        let is_active = active_seq == Some(*seq);
        let rollback_eligible = !is_active && snap.digest_verified;
        if rollback_eligible {
            rollback_eligible_count += 1;
        }

        let row = build_snapshot_row(snap, is_active);
        rows.push(row);
    }

    sort_snapshot_rows(&mut rows, I18nVariantHistorySortOrder::SequenceDesc);

    let mut quarantine_dedup: BTreeMap<(String, String, String), I18nVariantHistoryQuarantineRow> =
        BTreeMap::new();
    for q in &input.quarantined_files {
        insert_quarantine_row(&mut quarantine_dedup, q);
    }
    let mut removed_temp_file_count = 0_usize;
    let mut cleaned_backup_count = 0_usize;
    let mut restored_history_count = 0_usize;
    if let Some(ref recovery) = input.recovery {
        for q in &recovery.quarantined_files {
            insert_quarantine_row(&mut quarantine_dedup, q);
        }
        removed_temp_file_count = recovery.removed_temp_files.len();
        cleaned_backup_count = recovery.cleaned_backups.len();
        restored_history_count = recovery.restored_history_sequences.len();
        if removed_temp_file_count > 0 || cleaned_backup_count > 0 {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::TempFilesCleaned,
                active_seq,
                String::from("recovery_cleanup"),
                format!(
                    "cleaned {removed_temp_file_count} stale temp file(s) and {cleaned_backup_count} backup file(s)"
                ),
            ));
        }
    }
    let quarantined_files: Vec<I18nVariantHistoryQuarantineRow> =
        quarantine_dedup.into_values().collect();
    for q in &quarantined_files {
        alerts.push(make_alert(
            I18nVariantHistoryAlertKind::QuarantinedCorruptedFile,
            None,
            q.original_path.clone(),
            format!("quarantined [{}]: {}", q.error_code, q.reason),
        ));
    }

    let version_diff = match (input.compare_from_seq, input.compare_to_seq) {
        (Some(from_seq), Some(to_seq)) => {
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            Some(compute_version_diff(from, to))
        }
        (Some(from_seq), None) => {
            let to_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from("no target snapshot available for diff"))
                })?;
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = &normalized_map[&to_seq];
            Some(compute_version_diff(from, to))
        }
        (None, Some(to_seq)) => {
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            let from = normalized_map
                .range(..to_seq)
                .next_back()
                .map(|(_, s)| s)
                .ok_or_else(|| {
                    InspectorError::Asset(format!(
                        "no preceding snapshot before compare_to_seq {to_seq}"
                    ))
                })?;
            Some(compute_version_diff(from, to))
        }
        (None, None) => {
            let target_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied());
            target_seq.and_then(|to_seq| {
                normalized_map
                    .range(..to_seq)
                    .next_back()
                    .map(|(_, from)| compute_version_diff(from, &normalized_map[&to_seq]))
            })
        }
    };

    if let Some(ref diff) = version_diff {
        if diff.default_locale_changed {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::DefaultLocaleChanged,
                Some(diff.to_seq),
                format!("{}->{}", diff.from_default_locale, diff.to_default_locale),
                format!(
                    "default locale changed from {} to {} between seq {} and seq {}",
                    diff.from_default_locale, diff.to_default_locale, diff.from_seq, diff.to_seq
                ),
            ));
        }
        for cov_diff in &diff.locale_coverage_diffs {
            if cov_diff.coverage_bps_delta < 0 {
                alerts.push(make_alert(
                    I18nVariantHistoryAlertKind::CoverageRegression,
                    Some(diff.to_seq),
                    cov_diff.locale_tag.clone(),
                    format!(
                        "locale {} coverage regressed by {} bps ({} -> {})",
                        cov_diff.locale_tag,
                        cov_diff.coverage_bps_delta,
                        cov_diff.before_coverage_bps,
                        cov_diff.after_coverage_bps
                    ),
                ));
            }
        }
    }

    let resolved_rollback_target = input.rollback_target_seq.or_else(|| {
        normalized_map
            .values()
            .rev()
            .find(|snap| active_seq != Some(snap.snapshot_seq) && snap.digest_verified)
            .map(|snap| snap.snapshot_seq)
    });

    let rollback_preflight = resolved_rollback_target.map(|target_seq| {
        let pf = evaluate_rollback_preflight(active_seq, target_seq, &normalized_map);
        if pf.readiness == I18nVariantHistoryRollbackReadiness::Blocked {
            alerts.push(make_alert(
                I18nVariantHistoryAlertKind::RollbackBlocked,
                Some(target_seq),
                format!("rollback:seq:{target_seq}"),
                pf.blocking_reasons.join("; "),
            ));
        }
        pf
    });

    sort_alerts(&mut alerts);

    let total_snapshot_count = normalized_map.len();
    let oldest_seq = normalized_map.keys().next().copied();
    let latest_seq = normalized_map.keys().next_back().copied();
    let history_utilization_bps = input.max_history_limit.and_then(|limit| {
        if limit == 0 {
            None
        } else {
            let scaled = (total_snapshot_count as u64)
                .saturating_mul(u64::from(I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE));
            Some(
                (scaled / (limit as u64)).min(u64::from(I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE))
                    as u32,
            )
        }
    });

    let summary = I18nVariantHistorySummary {
        total_snapshot_count,
        displayed_snapshot_count: rows.len(),
        valid_snapshot_count,
        invalid_digest_snapshot_count,
        rollback_eligible_count,
        active_seq,
        latest_seq,
        oldest_seq,
        active_recovery_source,
        quarantined_file_count: quarantined_files.len(),
        removed_temp_file_count,
        cleaned_backup_count,
        restored_history_count,
        max_history_limit: input.max_history_limit,
        history_utilization_bps,
        health_score_permille: 1000,
        health_status: I18nVariantHistoryHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = I18nVariantHistoryPanelSnapshot {
        schema_version: I18N_VARIANT_HISTORY_PANEL_SCHEMA_VERSION,
        active_seq,
        active_recovery_source,
        filter: I18nVariantHistoryFilter::default(),
        snapshots: rows,
        version_diff,
        quarantined_files,
        rollback_preflight,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_map))
}

fn build_snapshot_row(
    snap: &I18nVariantHistorySnapshotInput,
    is_active: bool,
) -> I18nVariantHistorySnapshotRow {
    let locale_coverages = compute_snapshot_locale_coverages(snap);
    let locales: Vec<String> = locale_coverages
        .iter()
        .map(|c| c.locale_tag.clone())
        .collect();
    let total_bytes: u64 = snap
        .entries
        .iter()
        .fold(0_u64, |acc, e| acc.saturating_add(e.byte_len));

    let (min_coverage_bps, avg_coverage_bps) = if locale_coverages.is_empty() {
        (
            I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE,
            I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE,
        )
    } else {
        let mut min_bps = I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE;
        let mut sum_bps = 0_u64;
        for cov in &locale_coverages {
            if cov.coverage_bps < min_bps {
                min_bps = cov.coverage_bps;
            }
            sum_bps = sum_bps.saturating_add(u64::from(cov.coverage_bps));
        }
        let avg_bps = (sum_bps / (locale_coverages.len() as u64)) as u32;
        (min_bps, avg_bps)
    };

    I18nVariantHistorySnapshotRow {
        snapshot_seq: snap.snapshot_seq,
        is_active,
        default_locale: snap.default_locale.clone(),
        registered_asset_count: snap.registered_assets.len(),
        variant_entry_count: snap.entries.len(),
        locale_count: locales.len(),
        locales,
        min_coverage_bps,
        avg_coverage_bps,
        total_bytes,
        tags: snap.tags.iter().cloned().collect(),
        metadata: snap.metadata.clone(),
        catalog_blake3_hex: snap.catalog_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        digest_verified: snap.digest_verified,
        rollback_eligible: !is_active && snap.digest_verified,
        locale_coverages,
    }
}

fn compute_snapshot_locale_coverages(
    snap: &I18nVariantHistorySnapshotInput,
) -> Vec<I18nVariantHistoryLocaleCoverage> {
    let mut locales: BTreeSet<String> = BTreeSet::new();
    if !snap.default_locale.is_empty() {
        locales.insert(snap.default_locale.clone());
    }
    for entry in &snap.entries {
        locales.insert(entry.locale_tag.clone());
    }

    let total_assets = snap.registered_assets.len();
    let mut result = Vec::with_capacity(locales.len());
    for locale in locales {
        let mut covered_paths: BTreeSet<&str> = BTreeSet::new();
        let mut total_bytes = 0_u64;
        for entry in &snap.entries {
            if entry.locale_tag == locale {
                total_bytes = total_bytes.saturating_add(entry.byte_len);
                if snap.registered_assets.contains_key(&entry.logical_path) {
                    covered_paths.insert(entry.logical_path.as_str());
                }
            }
        }
        let covered_assets = covered_paths.len();
        let missing_assets = total_assets.saturating_sub(covered_assets);
        let coverage_bps = if total_assets == 0 {
            I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE
        } else {
            let scaled = (covered_assets as u64)
                .saturating_mul(u64::from(I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE));
            (scaled / (total_assets as u64)).min(u64::from(I18N_VARIANT_HISTORY_COVERAGE_BPS_SCALE))
                as u32
        };
        result.push(I18nVariantHistoryLocaleCoverage {
            locale_tag: locale,
            total_assets,
            covered_assets,
            missing_assets,
            coverage_bps,
            total_bytes,
        });
    }
    result
}

fn compute_version_diff(
    from: &I18nVariantHistorySnapshotInput,
    to: &I18nVariantHistorySnapshotInput,
) -> I18nVariantHistoryVersionDiff {
    let mut from_map: BTreeMap<(&str, &str), &I18nVariantHistoryEntryInput> = BTreeMap::new();
    for entry in &from.entries {
        from_map.insert(
            (entry.logical_path.as_str(), entry.locale_tag.as_str()),
            entry,
        );
    }
    let mut to_map: BTreeMap<(&str, &str), &I18nVariantHistoryEntryInput> = BTreeMap::new();
    for entry in &to.entries {
        to_map.insert(
            (entry.logical_path.as_str(), entry.locale_tag.as_str()),
            entry,
        );
    }

    let mut all_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
    all_keys.extend(from_map.keys().copied());
    all_keys.extend(to_map.keys().copied());

    let mut added_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut modified_count = 0_usize;
    let mut unchanged_count = 0_usize;
    let mut net_byte_delta = 0_i64;
    let mut entry_diffs = Vec::new();

    for key in all_keys {
        match (from_map.get(&key), to_map.get(&key)) {
            (None, Some(after)) => {
                added_count += 1;
                let delta = saturating_u64_diff_i64(after.byte_len, 0);
                net_byte_delta = net_byte_delta.saturating_add(delta);
                entry_diffs.push(I18nVariantHistoryEntryDiffRow {
                    logical_path: after.logical_path.clone(),
                    locale_tag: after.locale_tag.clone(),
                    kind: I18nVariantHistoryDiffKind::Added,
                    before_variant_path: None,
                    after_variant_path: Some(after.variant_path.clone()),
                    before_content_blake3_hex: None,
                    after_content_blake3_hex: Some(after.content_blake3_hex.clone()),
                    before_byte_len: None,
                    after_byte_len: Some(after.byte_len),
                    byte_len_delta: delta,
                });
            }
            (Some(before), None) => {
                removed_count += 1;
                let delta = saturating_u64_diff_i64(0, before.byte_len);
                net_byte_delta = net_byte_delta.saturating_add(delta);
                entry_diffs.push(I18nVariantHistoryEntryDiffRow {
                    logical_path: before.logical_path.clone(),
                    locale_tag: before.locale_tag.clone(),
                    kind: I18nVariantHistoryDiffKind::Removed,
                    before_variant_path: Some(before.variant_path.clone()),
                    after_variant_path: None,
                    before_content_blake3_hex: Some(before.content_blake3_hex.clone()),
                    after_content_blake3_hex: None,
                    before_byte_len: Some(before.byte_len),
                    after_byte_len: None,
                    byte_len_delta: delta,
                });
            }
            (Some(before), Some(after)) => {
                if *before == *after {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    let delta = saturating_u64_diff_i64(after.byte_len, before.byte_len);
                    net_byte_delta = net_byte_delta.saturating_add(delta);
                    entry_diffs.push(I18nVariantHistoryEntryDiffRow {
                        logical_path: after.logical_path.clone(),
                        locale_tag: after.locale_tag.clone(),
                        kind: I18nVariantHistoryDiffKind::Modified,
                        before_variant_path: Some(before.variant_path.clone()),
                        after_variant_path: Some(after.variant_path.clone()),
                        before_content_blake3_hex: Some(before.content_blake3_hex.clone()),
                        after_content_blake3_hex: Some(after.content_blake3_hex.clone()),
                        before_byte_len: Some(before.byte_len),
                        after_byte_len: Some(after.byte_len),
                        byte_len_delta: delta,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_covs: BTreeMap<String, I18nVariantHistoryLocaleCoverage> =
        compute_snapshot_locale_coverages(from)
            .into_iter()
            .map(|c| (c.locale_tag.clone(), c))
            .collect();
    let to_covs: BTreeMap<String, I18nVariantHistoryLocaleCoverage> =
        compute_snapshot_locale_coverages(to)
            .into_iter()
            .map(|c| (c.locale_tag.clone(), c))
            .collect();

    let mut all_locales: BTreeSet<String> = BTreeSet::new();
    all_locales.extend(from_covs.keys().cloned());
    all_locales.extend(to_covs.keys().cloned());

    let mut locale_coverage_diffs = Vec::with_capacity(all_locales.len());
    for locale in all_locales {
        let before_cov = from_covs.get(&locale);
        let after_cov = to_covs.get(&locale);
        let before_bps = before_cov.map_or(0, |c| c.coverage_bps);
        let after_bps = after_cov.map_or(0, |c| c.coverage_bps);
        let before_covered = before_cov.map_or(0, |c| c.covered_assets);
        let after_covered = after_cov.map_or(0, |c| c.covered_assets);
        let before_bytes = before_cov.map_or(0, |c| c.total_bytes);
        let after_bytes = after_cov.map_or(0, |c| c.total_bytes);

        locale_coverage_diffs.push(I18nVariantHistoryLocaleCoverageDiffRow {
            locale_tag: locale,
            before_coverage_bps: before_bps,
            after_coverage_bps: after_bps,
            coverage_bps_delta: (after_bps as i32).saturating_sub(before_bps as i32),
            before_covered_assets: before_covered,
            after_covered_assets: after_covered,
            covered_assets_delta: saturating_u64_diff_i64(
                after_covered as u64,
                before_covered as u64,
            ),
            total_bytes_delta: saturating_u64_diff_i64(after_bytes, before_bytes),
        });
    }

    let mut diff = I18nVariantHistoryVersionDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_catalog_blake3_hex: from.catalog_blake3_hex.clone(),
        to_catalog_blake3_hex: to.catalog_blake3_hex.clone(),
        default_locale_changed: from.default_locale != to.default_locale,
        from_default_locale: from.default_locale.clone(),
        to_default_locale: to.default_locale.clone(),
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        net_byte_delta,
        entry_diffs,
        locale_coverage_diffs,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn evaluate_rollback_preflight(
    active_seq: Option<u64>,
    target_seq: u64,
    snapshots: &BTreeMap<u64, I18nVariantHistorySnapshotInput>,
) -> I18nVariantHistoryRollbackPreflight {
    let mut blocking_reasons = Vec::new();
    let mut warnings = Vec::new();

    if target_seq == 0 {
        blocking_reasons.push(String::from("target_seq must be >= 1"));
    }

    let Some(target) = snapshots.get(&target_seq) else {
        blocking_reasons.push(format!("target snapshot sequence {target_seq} not found"));
        return I18nVariantHistoryRollbackPreflight {
            active_seq,
            target_seq,
            readiness: I18nVariantHistoryRollbackReadiness::Blocked,
            blocking_reasons,
            warnings,
            affected_entry_count: 0,
            added_entry_count: 0,
            removed_entry_count: 0,
            modified_entry_count: 0,
            regressed_locales: Vec::new(),
            default_locale_changes: false,
            target_catalog_blake3_hex: None,
            target_content_blake3_hex: None,
            diff: None,
        };
    };

    if !target.digest_verified {
        blocking_reasons.push(format!(
            "target snapshot sequence {target_seq} failed BLAKE3 integrity digest verification"
        ));
    }

    if active_seq == Some(target_seq) && blocking_reasons.is_empty() {
        return I18nVariantHistoryRollbackPreflight {
            active_seq,
            target_seq,
            readiness: I18nVariantHistoryRollbackReadiness::NoOpAlreadyActive,
            blocking_reasons,
            warnings,
            affected_entry_count: 0,
            added_entry_count: 0,
            removed_entry_count: 0,
            modified_entry_count: 0,
            regressed_locales: Vec::new(),
            default_locale_changes: false,
            target_catalog_blake3_hex: Some(target.catalog_blake3_hex.clone()),
            target_content_blake3_hex: Some(target.content_blake3_hex.clone()),
            diff: None,
        };
    }

    let active_snap = active_seq.and_then(|seq| snapshots.get(&seq));
    let diff = active_snap.map(|active| compute_version_diff(active, target));

    let mut regressed_locales = Vec::new();
    let mut default_locale_changes = false;
    let (added_entry_count, removed_entry_count, modified_entry_count) = if let Some(ref d) = diff {
        default_locale_changes = d.default_locale_changed;
        if default_locale_changes {
            warnings.push(format!(
                "rolling back changes default_locale from {} to {}",
                d.from_default_locale, d.to_default_locale
            ));
        }
        for cov in &d.locale_coverage_diffs {
            if cov.coverage_bps_delta < 0 {
                regressed_locales.push(cov.locale_tag.clone());
                warnings.push(format!(
                    "rolling back reduces locale {} coverage by {} bps ({} -> {})",
                    cov.locale_tag,
                    cov.coverage_bps_delta.saturating_neg(),
                    cov.before_coverage_bps,
                    cov.after_coverage_bps
                ));
            }
        }
        (d.added_count, d.removed_count, d.modified_count)
    } else {
        if active_seq.is_none() {
            warnings.push(String::from(
                "no active snapshot currently set; rollback will activate target snapshot directly",
            ));
        }
        (target.entries.len(), 0, 0)
    };

    let affected_entry_count = added_entry_count
        .saturating_add(removed_entry_count)
        .saturating_add(modified_entry_count);

    let readiness = if !blocking_reasons.is_empty() {
        I18nVariantHistoryRollbackReadiness::Blocked
    } else if !warnings.is_empty() {
        I18nVariantHistoryRollbackReadiness::ReadyWithWarnings
    } else {
        I18nVariantHistoryRollbackReadiness::Ready
    };

    I18nVariantHistoryRollbackPreflight {
        active_seq,
        target_seq,
        readiness,
        blocking_reasons,
        warnings,
        affected_entry_count,
        added_entry_count,
        removed_entry_count,
        modified_entry_count,
        regressed_locales,
        default_locale_changes,
        target_catalog_blake3_hex: Some(target.catalog_blake3_hex.clone()),
        target_content_blake3_hex: Some(target.content_blake3_hex.clone()),
        diff,
    }
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(String, String, String), I18nVariantHistoryQuarantineRow>,
    input: &I18nVariantHistoryQuarantineInput,
) {
    let key = (
        input.original_path.clone(),
        input.quarantined_path.clone(),
        input.raw_blake3_hex.clone(),
    );
    map.entry(key)
        .or_insert_with(|| I18nVariantHistoryQuarantineRow {
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity: classify_history_alert_severity(
                I18nVariantHistoryAlertKind::QuarantinedCorruptedFile,
            ),
        });
}

fn make_alert(
    kind: I18nVariantHistoryAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    message: String,
) -> I18nVariantHistoryAlert {
    I18nVariantHistoryAlert {
        severity: classify_history_alert_severity(kind),
        kind,
        snapshot_seq,
        subject,
        message,
    }
}

fn sort_alerts(alerts: &mut [I18nVariantHistoryAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn sort_snapshot_rows(
    rows: &mut [I18nVariantHistorySnapshotRow],
    sort_order: I18nVariantHistorySortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        I18nVariantHistorySortOrder::SequenceDesc => b.snapshot_seq.cmp(&a.snapshot_seq),
        I18nVariantHistorySortOrder::SequenceAsc => a.snapshot_seq.cmp(&b.snapshot_seq),
        I18nVariantHistorySortOrder::VariantCountDesc => b
            .variant_entry_count
            .cmp(&a.variant_entry_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nVariantHistorySortOrder::CoverageBpsAsc => a
            .min_coverage_bps
            .cmp(&b.min_coverage_bps)
            .then_with(|| a.avg_coverage_bps.cmp(&b.avg_coverage_bps))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nVariantHistorySortOrder::TotalBytesDesc => b
            .total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
    });
}

fn compute_version_diff_digest_hex(diff: &I18nVariantHistoryVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(I18N_VARIANT_HISTORY_DIFF_DIGEST_DOMAIN);
    write_version_diff_body_bytes(&mut buf, diff);
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &I18nVariantHistoryVersionDiff) {
    write_version_diff_body_bytes(out, diff);
    write_str(out, &diff.diff_blake3_hex);
}

fn write_version_diff_body_bytes(out: &mut Vec<u8>, diff: &I18nVariantHistoryVersionDiff) {
    write_u64(out, diff.from_seq);
    write_u64(out, diff.to_seq);
    write_str(out, &diff.from_catalog_blake3_hex);
    write_str(out, &diff.to_catalog_blake3_hex);
    out.push(u8::from(diff.default_locale_changed));
    write_str(out, &diff.from_default_locale);
    write_str(out, &diff.to_default_locale);
    write_usize(out, diff.added_count);
    write_usize(out, diff.removed_count);
    write_usize(out, diff.modified_count);
    write_usize(out, diff.unchanged_count);
    write_i64(out, diff.net_byte_delta);
    write_usize(out, diff.entry_diffs.len());
    for entry in &diff.entry_diffs {
        write_str(out, &entry.logical_path);
        write_str(out, &entry.locale_tag);
        out.push(entry.kind.rank());
        write_opt_str(out, entry.before_variant_path.as_deref());
        write_opt_str(out, entry.after_variant_path.as_deref());
        write_opt_str(out, entry.before_content_blake3_hex.as_deref());
        write_opt_str(out, entry.after_content_blake3_hex.as_deref());
        write_opt_u64(out, entry.before_byte_len);
        write_opt_u64(out, entry.after_byte_len);
        write_i64(out, entry.byte_len_delta);
    }
    write_usize(out, diff.locale_coverage_diffs.len());
    for cov in &diff.locale_coverage_diffs {
        write_str(out, &cov.locale_tag);
        write_u32(out, cov.before_coverage_bps);
        write_u32(out, cov.after_coverage_bps);
        write_i32(out, cov.coverage_bps_delta);
        write_usize(out, cov.before_covered_assets);
        write_usize(out, cov.after_covered_assets);
        write_i64(out, cov.covered_assets_delta);
        write_i64(out, cov.total_bytes_delta);
    }
}

fn write_snapshot_row_bytes(out: &mut Vec<u8>, row: &I18nVariantHistorySnapshotRow) {
    write_u64(out, row.snapshot_seq);
    out.push(u8::from(row.is_active));
    write_str(out, &row.default_locale);
    write_usize(out, row.registered_asset_count);
    write_usize(out, row.variant_entry_count);
    write_usize(out, row.locale_count);
    write_str_slice(out, &row.locales);
    write_u32(out, row.min_coverage_bps);
    write_u32(out, row.avg_coverage_bps);
    write_u64(out, row.total_bytes);
    write_str_slice(out, &row.tags);
    write_usize(out, row.metadata.len());
    for (k, v) in &row.metadata {
        write_str(out, k);
        write_str(out, v);
    }
    write_str(out, &row.catalog_blake3_hex);
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.digest_verified));
    out.push(u8::from(row.rollback_eligible));
    write_usize(out, row.locale_coverages.len());
    for cov in &row.locale_coverages {
        write_str(out, &cov.locale_tag);
        write_usize(out, cov.total_assets);
        write_usize(out, cov.covered_assets);
        write_usize(out, cov.missing_assets);
        write_u32(out, cov.coverage_bps);
        write_u64(out, cov.total_bytes);
    }
}

fn write_filter_bytes(out: &mut Vec<u8>, filter: &I18nVariantHistoryFilter) {
    write_opt_u64(out, filter.min_seq);
    write_opt_u64(out, filter.max_seq);
    write_opt_str(out, filter.locale_filter.as_deref());
    write_opt_str(out, filter.tag_filter.as_deref());
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_digest_invalid));
    out.push(u8::from(filter.only_rollback_eligible));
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
    write_opt_str(out, filter.diff_locale_filter.as_deref());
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

fn write_i32(out: &mut Vec<u8>, v: i32) {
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
impl From<unbound_engine_persist::I18nVariantActiveRecoverySource>
    for I18nVariantHistoryRecoverySource
{
    fn from(value: unbound_engine_persist::I18nVariantActiveRecoverySource) -> Self {
        match value {
            unbound_engine_persist::I18nVariantActiveRecoverySource::PrimaryIntact => {
                Self::PrimaryIntact
            }
            unbound_engine_persist::I18nVariantActiveRecoverySource::Empty => Self::Empty,
            unbound_engine_persist::I18nVariantActiveRecoverySource::BackupFile => Self::BackupFile,
            unbound_engine_persist::I18nVariantActiveRecoverySource::LatestValidHistory => {
                Self::LatestValidHistory
            }
            unbound_engine_persist::I18nVariantActiveRecoverySource::DegradedToEmpty => {
                Self::DegradedToEmpty
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nVariantDiffKind> for I18nVariantHistoryDiffKind {
    fn from(value: unbound_engine_persist::I18nVariantDiffKind) -> Self {
        match value {
            unbound_engine_persist::I18nVariantDiffKind::Added => Self::Added,
            unbound_engine_persist::I18nVariantDiffKind::Removed => Self::Removed,
            unbound_engine_persist::I18nVariantDiffKind::Modified => Self::Modified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nVariantQuarantineRecord>
    for I18nVariantHistoryQuarantineInput
{
    fn from(value: &unbound_engine_persist::I18nVariantQuarantineRecord) -> Self {
        Self {
            original_path: value.original_path.clone(),
            quarantined_path: value.quarantined_path.clone(),
            raw_blake3_hex: value.raw_blake3_hex.clone(),
            error_code: String::from(value.error_code),
            reason: value.reason.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nVariantRecoveryReport> for I18nVariantHistoryRecoveryInput {
    fn from(value: &unbound_engine_persist::I18nVariantRecoveryReport) -> Self {
        Self {
            active_recovery_source: value.active_recovery_source.into(),
            active_seq: value.active_seq,
            removed_temp_files: value.removed_temp_files.clone(),
            cleaned_backups: value.cleaned_backups.clone(),
            restored_history_sequences: value.restored_history_sequences.clone(),
            quarantined_files: value
                .quarantined_files
                .iter()
                .map(I18nVariantHistoryQuarantineInput::from)
                .collect(),
            pruned_quarantine_files: value.pruned_quarantine_files.clone(),
        }
    }
}
