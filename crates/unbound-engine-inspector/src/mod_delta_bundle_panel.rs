//! Deterministic Mod incremental delta bundle diff preview and rollback inspection panel.
//!
//! Projects a [`ModDeltaPlan`], optional current/target [`ModDeltaManifest`] baselines, optional
//! precomputed [`ModDeltaVerificationReport`], and rollback backup coverage into a strongly-typed
//! [`ModDeltaBundlePanelSnapshot`] with file-level Add/Modify/Delete diffs, pure-integer byte and
//! health/risk statistics, integrity and security alerts (base drift, digest tampering, reserved
//! or escaping paths, missing delete targets, and irreversible rollback risks), deterministic
//! multi-dimensional filtering and sorting, rollback feasibility preview, domain-separated BLAKE3
//! fingerprints, and canonical LF-only RON/JSON serialization (including reusable-buffer
//! `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    MOD_DELTA_SCHEMA_VERSION, ModDeltaEntry, ModDeltaError, ModDeltaManifest, ModDeltaOpKind,
    ModDeltaPlan, ModDeltaVerificationReport, ModId, ModSemVer, apply_mod_delta_cloned,
    plan_mod_delta, validate_mod_delta_path,
};

use crate::error::InspectorError;

/// Schema version for serialized [`ModDeltaBundlePanelSnapshot`] documents.
pub const MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModDeltaBundlePanelSnapshot`] BLAKE3 state digests.
pub const MOD_DELTA_BUNDLE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-delta-bundle-panel:v1\0";

/// File-level delta operation category displayed in the delta bundle inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaChangeKind {
    /// New file introduced by the delta bundle.
    Add,
    /// Existing file replaced with new content by the delta bundle.
    Modify,
    /// Existing file removed by the delta bundle.
    Delete,
}

impl ModDeltaChangeKind {
    /// Returns the canonical lowercase label for this change kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Delete => "delete",
        }
    }

    /// Maps an asset-layer [`ModDeltaOpKind`] into a panel [`ModDeltaChangeKind`].
    #[must_use]
    pub const fn from_op_kind(op: ModDeltaOpKind) -> Self {
        match op {
            ModDeltaOpKind::Add => Self::Add,
            ModDeltaOpKind::Modify => Self::Modify,
            ModDeltaOpKind::Remove => Self::Delete,
        }
    }

    /// Returns a deterministic numeric rank (`0` = Add, `1` = Modify, `2` = Delete).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Delete => 2,
        }
    }

    /// Returns `true` when reverting this operation requires preserving the pre-patch file bytes.
    #[must_use]
    pub const fn requires_backup_for_rollback(self) -> bool {
        matches!(self, Self::Modify | Self::Delete)
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Severity level for Mod delta bundle integrity, security, and rollback diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaAlertSeverity {
    /// Informational note (for example, no-op delta or version downgrade).
    Info,
    /// Non-blocking warning (for example, rollback backup missing when rollback is optional).
    Warning,
    /// Blocking precondition or structural error (for example, base drift or missing delete target).
    Error,
    /// Critical cryptographic or security failure (tampered digest, reserved/escaping path).
    Critical,
}

impl ModDeltaAlertSeverity {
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

    /// Returns `true` when this severity blocks safe patch application (`Error` or `Critical`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Classification of integrity, security, and rollback alerts surfaced by [`ModDeltaBundlePanel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaAlertKind {
    /// Installed baseline manifest does not match the delta plan's expected mod ID, version, or digest.
    BaseManifestDrift,
    /// Delta plan self-digest or stats integrity check failed (tampered or corrupted plan).
    PlanDigestTampered,
    /// Provided baseline or target manifest failed its internal BLAKE3 self-digest check.
    ManifestDigestTampered,
    /// Entry virtual path violates normalization, escapes the root (`..`/absolute), or targets a reserved namespace.
    ReservedOrInvalidPath,
    /// Installed file state violates Add/Modify preconditions (already exists, missing, or digest mismatch).
    PreconditionFileMismatch,
    /// Delete entry targets a file that is missing from the installed baseline or whose digest drifted.
    MissingDeleteTarget,
    /// Simulated post-apply manifest digest does not match the plan's expected target manifest digest.
    TargetDigestMismatch,
    /// Delta plan schema version, entry metadata fields, or canonical entry ordering is invalid.
    InvalidEntryMetadata,
    /// Applying a Modify/Delete entry without a verified pre-patch backup risks irreversible rollback.
    RollbackIrreversibleRisk,
    /// Delta plan is a no-op or moves to a lower semantic version than its base.
    VersionDowngradeOrNoOp,
}

impl ModDeltaAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseManifestDrift => "base_manifest_drift",
            Self::PlanDigestTampered => "plan_digest_tampered",
            Self::ManifestDigestTampered => "manifest_digest_tampered",
            Self::ReservedOrInvalidPath => "reserved_or_invalid_path",
            Self::PreconditionFileMismatch => "precondition_file_mismatch",
            Self::MissingDeleteTarget => "missing_delete_target",
            Self::TargetDigestMismatch => "target_digest_mismatch",
            Self::InvalidEntryMetadata => "invalid_entry_metadata",
            Self::RollbackIrreversibleRisk => "rollback_irreversible_risk",
            Self::VersionDowngradeOrNoOp => "version_downgrade_or_no_op",
        }
    }

    /// Returns the default severity associated with this alert kind.
    #[must_use]
    pub const fn default_severity(self) -> ModDeltaAlertSeverity {
        classify_delta_alert_severity(self)
    }

    /// Returns `true` when this alert kind indicates cryptographic tampering or path security failure.
    #[must_use]
    pub const fn is_tamper_or_security(self) -> bool {
        matches!(
            self,
            Self::PlanDigestTampered
                | Self::ManifestDigestTampered
                | Self::ReservedOrInvalidPath
                | Self::TargetDigestMismatch
        )
    }

    /// Returns `true` when this alert kind relates directly to rollback irreversibility risk.
    #[must_use]
    pub const fn is_rollback_risk(self) -> bool {
        matches!(self, Self::RollbackIrreversibleRisk)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::BaseManifestDrift => 0,
            Self::PlanDigestTampered => 1,
            Self::ManifestDigestTampered => 2,
            Self::ReservedOrInvalidPath => 3,
            Self::PreconditionFileMismatch => 4,
            Self::MissingDeleteTarget => 5,
            Self::TargetDigestMismatch => 6,
            Self::InvalidEntryMetadata => 7,
            Self::RollbackIrreversibleRisk => 8,
            Self::VersionDowngradeOrNoOp => 9,
        }
    }
}

/// Classifies a [`ModDeltaAlertKind`] into its default [`ModDeltaAlertSeverity`].
#[must_use]
pub const fn classify_delta_alert_severity(kind: ModDeltaAlertKind) -> ModDeltaAlertSeverity {
    match kind {
        ModDeltaAlertKind::PlanDigestTampered
        | ModDeltaAlertKind::ManifestDigestTampered
        | ModDeltaAlertKind::ReservedOrInvalidPath
        | ModDeltaAlertKind::TargetDigestMismatch => ModDeltaAlertSeverity::Critical,
        ModDeltaAlertKind::BaseManifestDrift
        | ModDeltaAlertKind::PreconditionFileMismatch
        | ModDeltaAlertKind::MissingDeleteTarget
        | ModDeltaAlertKind::InvalidEntryMetadata => ModDeltaAlertSeverity::Error,
        ModDeltaAlertKind::RollbackIrreversibleRisk => ModDeltaAlertSeverity::Warning,
        ModDeltaAlertKind::VersionDowngradeOrNoOp => ModDeltaAlertSeverity::Info,
    }
}

/// Patch application gate conclusion derived from delta verification and rollback analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaApplyVerdict {
    /// Plan verified cleanly with zero blocking alerts and clean rollback coverage.
    ReadyToApply,
    /// Plan verified cleanly with zero blocking alerts, but rollback has non-blocking risks.
    ReadyWithRollbackRisk,
    /// Patch application is blocked by baseline drift, missing delete targets, or precondition errors.
    BlockedDrift,
    /// Patch application is strictly blocked by digest tampering, path traversal/reserved paths, or corruption.
    BlockedTamperedOrUnsafe,
}

impl ModDeltaApplyVerdict {
    /// Returns the canonical snake_case label for this apply verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadyToApply => "ready_to_apply",
            Self::ReadyWithRollbackRisk => "ready_with_rollback_risk",
            Self::BlockedDrift => "blocked_drift",
            Self::BlockedTamperedOrUnsafe => "blocked_tampered_or_unsafe",
        }
    }

    /// Returns `true` when the delta bundle is safe to apply (with or without rollback warnings).
    #[must_use]
    pub const fn can_apply(self) -> bool {
        matches!(self, Self::ReadyToApply | Self::ReadyWithRollbackRisk)
    }

    /// Returns `true` when patch application is blocked.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        !self.can_apply()
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ReadyToApply => 0,
            Self::ReadyWithRollbackRisk => 1,
            Self::BlockedDrift => 2,
            Self::BlockedTamperedOrUnsafe => 3,
        }
    }
}

/// Overall rollback feasibility classification for a delta bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaRollbackStatus {
    /// Plan has no file entries; rollback is trivially a no-op.
    NoOp,
    /// Every file operation in the delta plan can be cleanly reverted.
    Reversible,
    /// Some entries can be reverted, while one or more Modify/Delete entries lack rollback backups.
    PartiallyReversible,
    /// Rollback cannot be guaranteed because destructive operations lack backups or integrity failed.
    Irreversible,
}

impl ModDeltaRollbackStatus {
    /// Returns the canonical snake_case label for this rollback status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoOp => "no_op",
            Self::Reversible => "reversible",
            Self::PartiallyReversible => "partially_reversible",
            Self::Irreversible => "irreversible",
        }
    }

    /// Returns `true` when rollback is cleanly reversible (or trivially a no-op).
    #[must_use]
    pub const fn is_cleanly_reversible(self) -> bool {
        matches!(self, Self::NoOp | Self::Reversible)
    }

    /// Returns `true` when rollback carries partial or full irreversibility risk.
    #[must_use]
    pub const fn has_risk(self) -> bool {
        !self.is_cleanly_reversible()
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NoOp => 0,
            Self::Reversible => 1,
            Self::PartiallyReversible => 2,
            Self::Irreversible => 3,
        }
    }
}

/// Per-entry rollback feasibility state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaEntryRollbackFeasibility {
    /// Added file can be rolled back simply by removing it.
    ReversibleByRemove,
    /// Modified or deleted file can be restored from a verified pre-patch backup.
    ReversibleFromBackup,
    /// Modified or deleted file has no verified pre-patch backup and risks irreversible loss.
    BackupMissing,
    /// Entry has blocking integrity, path, or precondition errors preventing safe apply/rollback.
    BlockedByIntegrity,
}

impl ModDeltaEntryRollbackFeasibility {
    /// Returns the canonical snake_case label for this entry rollback feasibility.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReversibleByRemove => "reversible_by_remove",
            Self::ReversibleFromBackup => "reversible_from_backup",
            Self::BackupMissing => "backup_missing",
            Self::BlockedByIntegrity => "blocked_by_integrity",
        }
    }

    /// Returns `true` when this entry can be cleanly rolled back.
    #[must_use]
    pub const fn is_reversible(self) -> bool {
        matches!(self, Self::ReversibleByRemove | Self::ReversibleFromBackup)
    }

    /// Returns `true` when this entry carries rollback risk or is blocked.
    #[must_use]
    pub const fn has_risk(self) -> bool {
        !self.is_reversible()
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ReversibleByRemove => 0,
            Self::ReversibleFromBackup => 1,
            Self::BackupMissing => 2,
            Self::BlockedByIntegrity => 3,
        }
    }
}

/// Deterministic sort order for diff entries in [`ModDeltaBundlePanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModDeltaSortOrder {
    /// Sort lexicographically by `virtual_path` ascending.
    #[default]
    VirtualPathAscending,
    /// Sort by [`ModDeltaChangeKind`] (`Add`, `Modify`, `Delete`), then `virtual_path` ascending.
    ChangeKindThenPath,
    /// Sort by highest alert severity descending, then blocking, rollback risk, and `virtual_path` ascending.
    SeverityDescending,
    /// Sort by absolute net byte delta descending, then signed delta descending, then `virtual_path` ascending.
    ByteDeltaDescending,
    /// Sort by patch payload transfer bytes descending, then `virtual_path` ascending.
    PayloadBytesDescending,
}

impl ModDeltaSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VirtualPathAscending => "virtual_path_ascending",
            Self::ChangeKindThenPath => "change_kind_then_path",
            Self::SeverityDescending => "severity_descending",
            Self::ByteDeltaDescending => "byte_delta_descending",
            Self::PayloadBytesDescending => "payload_bytes_descending",
        }
    }
}

/// Deterministic multi-dimensional filter and sort specification for [`ModDeltaBundlePanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaBundleFilter {
    /// Allowed file-level change kinds (empty means all change kinds).
    pub change_kinds: BTreeSet<ModDeltaChangeKind>,
    /// Minimum alert severity threshold (inclusive).
    pub min_alert_severity: Option<ModDeltaAlertSeverity>,
    /// Explicit set of allowed alert severities (empty means all severities).
    pub alert_severities: BTreeSet<ModDeltaAlertSeverity>,
    /// Explicit set of allowed alert kinds (empty means all alert kinds).
    pub alert_kinds: BTreeSet<ModDeltaAlertKind>,
    /// Case-insensitive keyword matched against `virtual_path` or `domain`.
    pub path_keyword: Option<String>,
    /// Case-insensitive keyword matched against top-level `domain` or `virtual_path` prefix.
    pub domain_keyword: Option<String>,
    /// When `true`, retains only blocking entries and blocking alerts.
    pub only_blocking: bool,
    /// When `true`, retains only entries with rollback risks and rollback-risk alerts.
    pub only_rollback_risk: bool,
    /// Deterministic sort order applied to `entries`.
    pub sort_order: ModDeltaSortOrder,
}

impl ModDeltaBundleFilter {
    /// Creates an empty default filter (`VirtualPathAscending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a file-level [`ModDeltaChangeKind`] predicate.
    #[must_use]
    pub fn with_change_kind(mut self, kind: ModDeltaChangeKind) -> Self {
        self.change_kinds.insert(kind);
        self
    }

    /// Sets the minimum alert severity threshold.
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: ModDeltaAlertSeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// Adds an exact alert severity predicate.
    #[must_use]
    pub fn with_alert_severity(mut self, severity: ModDeltaAlertSeverity) -> Self {
        self.alert_severities.insert(severity);
        self
    }

    /// Adds an alert kind predicate.
    #[must_use]
    pub fn with_alert_kind(mut self, kind: ModDeltaAlertKind) -> Self {
        self.alert_kinds.insert(kind);
        self
    }

    /// Sets a case-insensitive path or domain substring keyword filter.
    #[must_use]
    pub fn with_path_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.path_keyword = Some(keyword.into());
        self
    }

    /// Sets a case-insensitive domain keyword filter.
    #[must_use]
    pub fn with_domain_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.domain_keyword = Some(keyword.into());
        self
    }

    /// Restricts results to blocking entries and blocking alerts.
    #[must_use]
    pub const fn with_only_blocking(mut self, enabled: bool) -> Self {
        self.only_blocking = enabled;
        self
    }

    /// Restricts results to entries and alerts involving rollback irreversibility risk.
    #[must_use]
    pub const fn with_only_rollback_risk(mut self, enabled: bool) -> Self {
        self.only_rollback_risk = enabled;
        self
    }

    /// Sets the deterministic sort order.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModDeltaSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.change_kinds.is_empty()
            && self.min_alert_severity.is_none()
            && self.alert_severities.is_empty()
            && self.alert_kinds.is_empty()
            && self.normalized_path_keyword().is_none()
            && self.normalized_domain_keyword().is_none()
            && !self.only_blocking
            && !self.only_rollback_risk
    }

    fn has_alert_predicates(&self) -> bool {
        self.min_alert_severity.is_some()
            || !self.alert_severities.is_empty()
            || !self.alert_kinds.is_empty()
    }

    fn normalized_path_keyword(&self) -> Option<String> {
        self.path_keyword
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn normalized_domain_keyword(&self) -> Option<String> {
        self.domain_keyword
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn matches_alert_severity(&self, severity: ModDeltaAlertSeverity) -> bool {
        if let Some(min) = self.min_alert_severity
            && severity < min
        {
            return false;
        }
        if !self.alert_severities.is_empty() && !self.alert_severities.contains(&severity) {
            return false;
        }
        true
    }

    fn matches_alert_kind(&self, kind: ModDeltaAlertKind) -> bool {
        self.alert_kinds.is_empty() || self.alert_kinds.contains(&kind)
    }

    fn matches_keywords(
        path_kw: Option<&str>,
        domain_kw: Option<&str>,
        virtual_path: Option<&str>,
        domain: Option<&str>,
    ) -> bool {
        if let Some(kw) = path_kw {
            let path_hit = virtual_path.is_some_and(|p| p.to_ascii_lowercase().contains(kw));
            let domain_hit = domain.is_some_and(|d| d.to_ascii_lowercase().contains(kw));
            if !(path_hit || domain_hit) {
                return false;
            }
        }
        if let Some(dkw) = domain_kw {
            let domain_hit = domain.is_some_and(|d| {
                let dlc = d.to_ascii_lowercase();
                dlc == dkw || dlc.contains(dkw)
            });
            let path_hit = virtual_path.is_some_and(|p| p.to_ascii_lowercase().starts_with(dkw));
            if !(domain_hit || path_hit) {
                return false;
            }
        }
        true
    }
}

/// File-level Add/Modify/Delete diff row projected from a [`ModDeltaEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaDiffEntry {
    /// Virtual asset path targeted by this delta entry.
    pub virtual_path: String,
    /// Top-level virtual path domain (for example `"data"`, `"textures"`, `"audio"`), or empty if root.
    pub domain: String,
    /// File-level operation kind (`Add`, `Modify`, `Delete`).
    pub change_kind: ModDeltaChangeKind,
    /// Expected pre-patch byte length recorded in the plan, when applicable.
    pub base_byte_len: Option<u64>,
    /// Expected post-patch byte length recorded in the plan, when applicable.
    pub target_byte_len: Option<u64>,
    /// Actual byte length observed in the installed current manifest, when available.
    pub current_byte_len: Option<u64>,
    /// Payload bytes transferred by the patch for this entry (`0` for `Delete`).
    pub patch_transfer_bytes: u64,
    /// Signed net byte delta (`target_byte_len - base_byte_len`, clamped to `i64`).
    pub net_byte_delta: i64,
    /// Lowercase hex BLAKE3 digest of the expected base file, when applicable.
    pub base_blake3_hex: Option<String>,
    /// Lowercase hex BLAKE3 digest of the target file, when applicable.
    pub target_blake3_hex: Option<String>,
    /// Lowercase hex BLAKE3 digest of the installed current file, when available.
    pub current_blake3_hex: Option<String>,
    /// Whether the installed current file matched the plan's precondition (`None` if no current manifest).
    pub base_digest_matches_current: Option<bool>,
    /// Whether `virtual_path` passed normalization and reserved-path security validation.
    pub is_path_valid: bool,
    /// Whether this entry has at least one blocking alert.
    pub is_blocking: bool,
    /// Whether this entry carries a rollback irreversibility risk or integrity block.
    pub has_rollback_risk: bool,
    /// Classified rollback feasibility for this entry.
    pub rollback_feasibility: ModDeltaEntryRollbackFeasibility,
    /// Highest alert severity associated with this entry, if any.
    pub highest_alert_severity: Option<ModDeltaAlertSeverity>,
    /// Total number of alerts targeting this entry.
    pub alert_count: usize,
}

/// Structured integrity, security, or rollback diagnostic alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaBundleAlert {
    /// Deterministic identifier (`<kind>:<virtual_path_or_bundle>`).
    pub alert_id: String,
    /// Diagnostic severity level.
    pub severity: ModDeltaAlertSeverity,
    /// Alert classification.
    pub kind: ModDeltaAlertKind,
    /// Associated virtual asset path (`None` for bundle-wide alerts).
    pub virtual_path: Option<String>,
    /// Top-level domain of `virtual_path`, when applicable.
    pub domain: Option<String>,
    /// Whether this alert blocks safe patch application.
    pub is_blocking: bool,
    /// Whether this alert represents a rollback irreversibility risk.
    pub is_rollback_risk: bool,
    /// Expected value (digest, version, path, or stat), when applicable.
    pub expected: Option<String>,
    /// Actual observed value, when applicable.
    pub actual: Option<String>,
    /// Human-readable deterministic diagnostic message.
    pub message: String,
}

/// Deterministic rollback feasibility preview computed for the delta bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaRollbackPreview {
    /// Overall rollback status (`NoOp`, `Reversible`, `PartiallyReversible`, `Irreversible`).
    pub status: ModDeltaRollbackStatus,
    /// `true` iff every displayed operation can be cleanly rolled back.
    pub can_rollback_cleanly: bool,
    /// `true` iff a deterministic reverse delta plan was synthesized from simulated target back to base.
    pub reverse_plan_available: bool,
    /// Lowercase hex BLAKE3 digest of the synthesized reverse [`ModDeltaPlan`], when available.
    pub reverse_plan_digest_blake3: Option<String>,
    /// Total number of diff entries evaluated for rollback.
    pub total_entries: usize,
    /// Number of entries cleanly reversible (by removal or verified backup).
    pub reversible_entry_count: usize,
    /// Number of entries that cannot be cleanly rolled back (missing backup or integrity block).
    pub irreversible_entry_count: usize,
    /// Number of newly added files that rollback would delete.
    pub files_to_remove_on_rollback: usize,
    /// Number of modified or deleted files that rollback would restore from backup.
    pub files_to_restore_on_rollback: usize,
    /// Number of modified/deleted entries covered by a verified rollback backup.
    pub backup_covered_count: usize,
    /// Number of modified/deleted entries missing a rollback backup.
    pub backup_missing_count: usize,
    /// Total pre-patch bytes that must be restored during rollback.
    pub rollback_restore_bytes: u64,
    /// Canonically sorted list of virtual paths missing rollback backups.
    pub missing_backup_paths: Vec<String>,
}

/// Pure-integer statistics, health/risk scoring, and verdicts for [`ModDeltaBundlePanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaBundleSummary {
    /// Total number of entries in the underlying delta plan (pre-filter).
    pub plan_entry_count: usize,
    /// Number of diff entries displayed in this snapshot (post-filter).
    pub total_displayed_entries: usize,
    /// Number of displayed `Add` entries.
    pub added_count: usize,
    /// Number of displayed `Modify` entries.
    pub modified_count: usize,
    /// Number of displayed `Delete` entries.
    pub deleted_count: usize,
    /// Number of unchanged files reported by the underlying plan stats.
    pub unchanged_count: usize,
    /// Total baseline bytes reported by the underlying plan stats.
    pub base_total_bytes: u64,
    /// Total target bytes reported by the underlying plan stats.
    pub target_total_bytes: u64,
    /// Total patch payload bytes transferred across displayed entries.
    pub patch_payload_bytes: u64,
    /// Signed net byte delta across displayed entries (clamped to `i64`).
    pub net_byte_delta: i64,
    /// Number of displayed entries with blocking alerts.
    pub blocking_entry_count: usize,
    /// Number of displayed entries with rollback risks.
    pub rollback_risk_entry_count: usize,
    /// Total number of alerts currently in the snapshot (post-filter).
    pub total_alert_count: usize,
    /// Number of blocking alerts currently in the snapshot.
    pub blocking_alert_count: usize,
    /// Number of rollback-risk alerts currently in the snapshot.
    pub rollback_risk_alert_count: usize,
    /// Alert counts grouped by lowercase severity label.
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts grouped by snake_case alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Displayed entry counts grouped by lowercase change kind label.
    pub change_kind_counts: BTreeMap<String, usize>,
    /// Displayed entry counts grouped by top-level virtual path domain.
    pub domain_counts: BTreeMap<String, usize>,
    /// Highest alert severity present in the snapshot, if any.
    pub highest_severity: Option<ModDeltaAlertSeverity>,
    /// Deterministic pure-integer health score (`0..=1000`, higher is healthier).
    pub health_score_permille: u32,
    /// Deterministic pure-integer risk score (`0..=1000`, `1000 - health_score_permille`).
    pub risk_score_permille: u32,
    /// Patch application gate verdict.
    pub apply_verdict: ModDeltaApplyVerdict,
    /// `true` iff the delta bundle is permitted to apply.
    pub can_apply: bool,
    /// Overall rollback feasibility status.
    pub rollback_status: ModDeltaRollbackStatus,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting a [`ModDeltaBundlePanelSnapshot`].
#[derive(Debug, Clone)]
pub struct ModDeltaBundlePanelInput<'a> {
    /// Optional human-readable bundle label (for example `"weapons-1.0-to-1.1"`).
    pub bundle_label: Option<String>,
    /// Delta patch plan to inspect.
    pub plan: &'a ModDeltaPlan,
    /// Optional currently installed base manifest to verify preconditions and drift against.
    pub current_manifest: Option<&'a ModDeltaManifest>,
    /// Optional expected target manifest for explicit digest cross-checking.
    pub target_manifest: Option<&'a ModDeltaManifest>,
    /// Optional precomputed verification report.
    pub verification_report: Option<&'a ModDeltaVerificationReport>,
    /// Whether a complete pre-patch rollback snapshot covers all modified/deleted files.
    pub rollback_snapshot_available: bool,
    /// Specific virtual paths with verified pre-patch rollback backups.
    pub rollback_backed_up_paths: BTreeSet<String>,
    /// When `true`, missing rollback backups are escalated to blocking `Error` alerts.
    pub require_reversible_rollback: bool,
}

impl<'a> ModDeltaBundlePanelInput<'a> {
    /// Creates a minimal projection input for a [`ModDeltaPlan`].
    #[must_use]
    pub fn new(plan: &'a ModDeltaPlan) -> Self {
        Self {
            bundle_label: None,
            plan,
            current_manifest: None,
            target_manifest: None,
            verification_report: None,
            rollback_snapshot_available: false,
            rollback_backed_up_paths: BTreeSet::new(),
            require_reversible_rollback: false,
        }
    }

    /// Attaches an optional human-readable bundle label.
    #[must_use]
    pub fn with_bundle_label(mut self, label: impl Into<String>) -> Self {
        self.bundle_label = Some(label.into());
        self
    }

    /// Supplies the currently installed base [`ModDeltaManifest`] for live drift/precondition checks.
    #[must_use]
    pub const fn with_current_manifest(mut self, manifest: &'a ModDeltaManifest) -> Self {
        self.current_manifest = Some(manifest);
        self
    }

    /// Supplies an optional expected target [`ModDeltaManifest`] for digest cross-checking.
    #[must_use]
    pub const fn with_target_manifest(mut self, manifest: &'a ModDeltaManifest) -> Self {
        self.target_manifest = Some(manifest);
        self
    }

    /// Supplies a precomputed [`ModDeltaVerificationReport`].
    #[must_use]
    pub const fn with_verification_report(
        mut self,
        report: &'a ModDeltaVerificationReport,
    ) -> Self {
        self.verification_report = Some(report);
        self
    }

    /// Configures whether a full pre-patch rollback snapshot is available.
    #[must_use]
    pub const fn with_rollback_snapshot_available(mut self, available: bool) -> Self {
        self.rollback_snapshot_available = available;
        self
    }

    /// Registers specific virtual paths that have verified pre-patch rollback backups.
    #[must_use]
    pub fn with_rollback_backed_up_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rollback_backed_up_paths
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Configures whether missing rollback backups escalate to blocking `Error` alerts.
    #[must_use]
    pub const fn with_require_reversible_rollback(mut self, required: bool) -> Self {
        self.require_reversible_rollback = required;
        self
    }
}

/// Serializable, deterministic snapshot of the Mod delta bundle diff and rollback panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaBundlePanelSnapshot {
    /// Explicit schema version (`MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Optional human-readable bundle label.
    pub bundle_label: Option<String>,
    /// Canonical Mod identifier targeted by the delta bundle.
    pub mod_id: ModId,
    /// Expected base semantic version declared by the delta plan.
    pub base_version: ModSemVer,
    /// Target semantic version declared by the delta plan.
    pub target_version: ModSemVer,
    /// Actual semantic version observed in `current_manifest`, when provided.
    pub current_version: Option<ModSemVer>,
    /// Schema version of the underlying [`ModDeltaPlan`].
    pub plan_schema_version: u32,
    /// Lowercase hex BLAKE3 digest of the inspected [`ModDeltaPlan`].
    pub plan_digest_blake3: String,
    /// Whether the delta plan's own internal BLAKE3 self-digest verified cleanly.
    pub plan_self_digest_valid: bool,
    /// Lowercase hex BLAKE3 digest of the plan's expected base manifest.
    pub expected_base_digest_blake3: String,
    /// Lowercase hex BLAKE3 digest of the observed current manifest, when available.
    pub actual_base_digest_blake3: Option<String>,
    /// Whether the observed base manifest digest matched the plan's expected base digest.
    pub base_digest_matched: Option<bool>,
    /// Lowercase hex BLAKE3 digest of the plan's expected target manifest.
    pub expected_target_digest_blake3: String,
    /// Lowercase hex BLAKE3 digest of the simulated post-apply target manifest, when available.
    pub simulated_target_digest_blake3: Option<String>,
    /// Whether the simulated (or provided) target manifest digest matched the plan's target digest.
    pub target_digest_matched: Option<bool>,
    /// Lowercase hex BLAKE3 digest of the underlying [`ModDeltaVerificationReport`], when available.
    pub verification_report_digest_blake3: Option<String>,
    /// File-level Add/Modify/Delete diff rows.
    pub entries: Vec<ModDeltaDiffEntry>,
    /// Structured integrity, security, and rollback alerts.
    pub alerts: Vec<ModDeltaBundleAlert>,
    /// Rollback feasibility preview computed over the displayed entries.
    pub rollback_preview: ModDeltaRollbackPreview,
    /// Aggregated pure-integer statistics, scores, and verdicts.
    pub summary: ModDeltaBundleSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl ModDeltaBundlePanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModDeltaBundleFilter) -> Self {
        let path_kw = filter.normalized_path_keyword();
        let domain_kw = filter.normalized_domain_keyword();

        let mut alerts: Vec<ModDeltaBundleAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if !filter.matches_alert_severity(alert.severity) {
                    return false;
                }
                if !filter.matches_alert_kind(alert.kind) {
                    return false;
                }
                if !ModDeltaBundleFilter::matches_keywords(
                    path_kw.as_deref(),
                    domain_kw.as_deref(),
                    alert.virtual_path.as_deref(),
                    alert.domain.as_deref(),
                ) {
                    return false;
                }
                if filter.only_blocking && !alert.is_blocking {
                    return false;
                }
                if filter.only_rollback_risk && !alert.is_rollback_risk {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_alerts(&mut alerts);

        let matching_alert_paths: BTreeSet<&str> = alerts
            .iter()
            .filter_map(|a| a.virtual_path.as_deref())
            .collect();

        let mut entries: Vec<ModDeltaDiffEntry> = self
            .entries
            .iter()
            .filter(|entry| {
                if !filter.change_kinds.is_empty()
                    && !filter.change_kinds.contains(&entry.change_kind)
                {
                    return false;
                }
                if !ModDeltaBundleFilter::matches_keywords(
                    path_kw.as_deref(),
                    domain_kw.as_deref(),
                    Some(entry.virtual_path.as_str()),
                    Some(entry.domain.as_str()),
                ) {
                    return false;
                }
                if filter.only_blocking && !entry.is_blocking {
                    return false;
                }
                if filter.only_rollback_risk && !entry.has_rollback_risk {
                    return false;
                }
                if filter.has_alert_predicates()
                    && !matching_alert_paths.contains(entry.virtual_path.as_str())
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_entries(&mut entries, filter.sort_order);

        if !filter.change_kinds.is_empty() {
            let visible_paths: BTreeSet<&str> =
                entries.iter().map(|e| e.virtual_path.as_str()).collect();
            alerts.retain(|alert| {
                alert
                    .virtual_path
                    .as_deref()
                    .is_none_or(|p| visible_paths.contains(p))
            });
        }

        let mut out = Self {
            schema_version: self.schema_version,
            bundle_label: self.bundle_label.clone(),
            mod_id: self.mod_id.clone(),
            base_version: self.base_version.clone(),
            target_version: self.target_version.clone(),
            current_version: self.current_version.clone(),
            plan_schema_version: self.plan_schema_version,
            plan_digest_blake3: self.plan_digest_blake3.clone(),
            plan_self_digest_valid: self.plan_self_digest_valid,
            expected_base_digest_blake3: self.expected_base_digest_blake3.clone(),
            actual_base_digest_blake3: self.actual_base_digest_blake3.clone(),
            base_digest_matched: self.base_digest_matched,
            expected_target_digest_blake3: self.expected_target_digest_blake3.clone(),
            simulated_target_digest_blake3: self.simulated_target_digest_blake3.clone(),
            target_digest_matched: self.target_digest_matched,
            verification_report_digest_blake3: self.verification_report_digest_blake3.clone(),
            entries,
            alerts,
            rollback_preview: self.rollback_preview.clone(),
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_derived_and_hash(
            self.summary.plan_entry_count,
            self.summary.unchanged_count,
            self.summary.base_total_bytes,
            self.summary.target_total_bytes,
            self.rollback_preview.reverse_plan_digest_blake3.clone(),
        );
        out
    }

    /// Computes the domain-separated BLAKE3 state digest using a caller-provided scratch buffer.
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        encode_snapshot_canonical_bytes_into(self, scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// Computes the domain-separated BLAKE3 state digest of this snapshot.
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// Verifies that `state_hash_blake3` matches the freshly computed canonical digest.
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let computed = encode_lower_hex(&self.compute_state_hash());
        self.state_hash_blake3 == computed
    }

    /// Serializes this snapshot to canonical LF-terminated RON into `out` (reusing the buffer).
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let config = PrettyConfig::new()
            .depth_limit(16)
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false)
            .new_line("\n");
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

    /// Serializes this snapshot to deterministic LF-terminated JSON into `out` (reusing the buffer).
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

    /// Formats a deterministic LF-only diagnostic summary suitable for logs or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(384);
        let _ = writeln!(
            out,
            "Mod Delta Bundle Diff & Rollback Summary ({})",
            self.summary.apply_verdict.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "mod: {} ({} -> {}) plan_digest={} (self_valid={})",
            self.mod_id,
            self.base_version,
            self.target_version,
            self.plan_digest_blake3,
            self.plan_self_digest_valid
        );
        let _ = writeln!(
            out,
            "rollback: {} (clean={}, reversible={}/{}, restore_bytes={})",
            self.rollback_preview.status.as_str(),
            self.rollback_preview.can_rollback_cleanly,
            self.rollback_preview.reversible_entry_count,
            self.rollback_preview.total_entries,
            self.rollback_preview.rollback_restore_bytes
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for entry in &self.entries {
            let _ = writeln!(
                out,
                "entry [{}] {} delta={}B transfer={}B rollback={} blocking={}",
                entry.change_kind.as_str(),
                entry.virtual_path,
                entry.net_byte_delta,
                entry.patch_transfer_bytes,
                entry.rollback_feasibility.as_str(),
                entry.is_blocking
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert [{}] {} ({}): {}",
                alert.severity.as_str(),
                alert.alert_id,
                alert.kind.as_str(),
                alert.message
            );
        }
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported mod delta bundle panel schema_version {} (expected {})",
                    self.schema_version, MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "mod delta bundle panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_derived_and_hash(
        &mut self,
        plan_entry_count: usize,
        unchanged_count: usize,
        base_total_bytes: u64,
        target_total_bytes: u64,
        reverse_plan_digest_blake3: Option<String>,
    ) {
        let mut added_count = 0_usize;
        let mut modified_count = 0_usize;
        let mut deleted_count = 0_usize;
        let mut patch_payload_bytes = 0_u64;
        let mut net_byte_delta_acc = 0_i128;
        let mut blocking_entry_count = 0_usize;
        let mut rollback_risk_entry_count = 0_usize;

        let mut reversible_entry_count = 0_usize;
        let mut irreversible_entry_count = 0_usize;
        let mut files_to_remove_on_rollback = 0_usize;
        let mut files_to_restore_on_rollback = 0_usize;
        let mut backup_covered_count = 0_usize;
        let mut backup_missing_count = 0_usize;
        let mut rollback_restore_bytes = 0_u64;
        let mut missing_backup_paths = Vec::new();

        let mut change_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        for kind in [
            ModDeltaChangeKind::Add,
            ModDeltaChangeKind::Modify,
            ModDeltaChangeKind::Delete,
        ] {
            change_kind_counts.insert(String::from(kind.as_str()), 0);
        }
        let mut domain_counts: BTreeMap<String, usize> = BTreeMap::new();

        for entry in &self.entries {
            *change_kind_counts
                .entry(String::from(entry.change_kind.as_str()))
                .or_insert(0) += 1;
            let domain_key = if entry.domain.is_empty() {
                String::from("<root>")
            } else {
                entry.domain.clone()
            };
            *domain_counts.entry(domain_key).or_insert(0) += 1;

            match entry.change_kind {
                ModDeltaChangeKind::Add => {
                    added_count += 1;
                    files_to_remove_on_rollback += 1;
                }
                ModDeltaChangeKind::Modify => {
                    modified_count += 1;
                    files_to_restore_on_rollback += 1;
                    rollback_restore_bytes =
                        rollback_restore_bytes.saturating_add(entry.base_byte_len.unwrap_or(0));
                }
                ModDeltaChangeKind::Delete => {
                    deleted_count += 1;
                    files_to_restore_on_rollback += 1;
                    rollback_restore_bytes =
                        rollback_restore_bytes.saturating_add(entry.base_byte_len.unwrap_or(0));
                }
            }

            patch_payload_bytes = patch_payload_bytes.saturating_add(entry.patch_transfer_bytes);
            net_byte_delta_acc += i128::from(entry.net_byte_delta);

            if entry.is_blocking {
                blocking_entry_count += 1;
            }
            if entry.has_rollback_risk {
                rollback_risk_entry_count += 1;
            }

            match entry.rollback_feasibility {
                ModDeltaEntryRollbackFeasibility::ReversibleByRemove => {
                    reversible_entry_count += 1;
                }
                ModDeltaEntryRollbackFeasibility::ReversibleFromBackup => {
                    reversible_entry_count += 1;
                    backup_covered_count += 1;
                }
                ModDeltaEntryRollbackFeasibility::BackupMissing => {
                    irreversible_entry_count += 1;
                    backup_missing_count += 1;
                    missing_backup_paths.push(entry.virtual_path.clone());
                }
                ModDeltaEntryRollbackFeasibility::BlockedByIntegrity => {
                    irreversible_entry_count += 1;
                }
            }
        }

        missing_backup_paths.sort();
        missing_backup_paths.dedup();

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            ModDeltaAlertSeverity::Info,
            ModDeltaAlertSeverity::Warning,
            ModDeltaAlertSeverity::Error,
            ModDeltaAlertSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<ModDeltaAlertSeverity> = None;
        let mut blocking_alert_count = 0_usize;
        let mut rollback_risk_alert_count = 0_usize;
        let mut has_tamper_or_security = !self.plan_self_digest_valid;
        let mut penalty = 0_u32;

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
            if alert.is_blocking {
                blocking_alert_count += 1;
            }
            if alert.is_rollback_risk {
                rollback_risk_alert_count += 1;
            }
            if alert.kind.is_tamper_or_security() {
                has_tamper_or_security = true;
            }
            let alert_penalty = match alert.severity {
                ModDeltaAlertSeverity::Critical => 350_u32,
                ModDeltaAlertSeverity::Error => 200_u32,
                ModDeltaAlertSeverity::Warning => 75_u32,
                ModDeltaAlertSeverity::Info => 0_u32,
            };
            penalty = penalty.saturating_add(alert_penalty);
        }

        let rollback_status = if self.entries.is_empty() {
            if has_tamper_or_security || blocking_alert_count > 0 {
                ModDeltaRollbackStatus::Irreversible
            } else {
                ModDeltaRollbackStatus::NoOp
            }
        } else if has_tamper_or_security || blocking_entry_count > 0 || blocking_alert_count > 0 {
            ModDeltaRollbackStatus::Irreversible
        } else if irreversible_entry_count == 0 {
            ModDeltaRollbackStatus::Reversible
        } else if reversible_entry_count > 0 {
            ModDeltaRollbackStatus::PartiallyReversible
        } else {
            ModDeltaRollbackStatus::Irreversible
        };

        let can_rollback_cleanly = rollback_status.is_cleanly_reversible();
        let reverse_plan_available = reverse_plan_digest_blake3.is_some();

        self.rollback_preview = ModDeltaRollbackPreview {
            status: rollback_status,
            can_rollback_cleanly,
            reverse_plan_available,
            reverse_plan_digest_blake3,
            total_entries: self.entries.len(),
            reversible_entry_count,
            irreversible_entry_count,
            files_to_remove_on_rollback,
            files_to_restore_on_rollback,
            backup_covered_count,
            backup_missing_count,
            rollback_restore_bytes,
            missing_backup_paths,
        };

        let apply_verdict = if has_tamper_or_security {
            ModDeltaApplyVerdict::BlockedTamperedOrUnsafe
        } else if blocking_alert_count > 0 || blocking_entry_count > 0 {
            ModDeltaApplyVerdict::BlockedDrift
        } else if rollback_risk_alert_count > 0
            || rollback_risk_entry_count > 0
            || rollback_status.has_risk()
        {
            ModDeltaApplyVerdict::ReadyWithRollbackRisk
        } else {
            ModDeltaApplyVerdict::ReadyToApply
        };

        let health_score_permille = 1000_u32.saturating_sub(penalty.min(1000));
        let risk_score_permille = 1000_u32.saturating_sub(health_score_permille);
        let net_byte_delta = clamp_i128_to_i64(net_byte_delta_acc);
        let can_apply = apply_verdict.can_apply();

        let one_line_summary = format!(
            "verdict={} rollback={} health={}permille entries={} (+{}, ~{}, -{}) delta={}B payload={}B alerts={} (blocking={})",
            apply_verdict.as_str(),
            rollback_status.as_str(),
            health_score_permille,
            self.entries.len(),
            added_count,
            modified_count,
            deleted_count,
            net_byte_delta,
            patch_payload_bytes,
            self.alerts.len(),
            blocking_alert_count,
        );

        self.summary = ModDeltaBundleSummary {
            plan_entry_count,
            total_displayed_entries: self.entries.len(),
            added_count,
            modified_count,
            deleted_count,
            unchanged_count,
            base_total_bytes,
            target_total_bytes,
            patch_payload_bytes,
            net_byte_delta,
            blocking_entry_count,
            rollback_risk_entry_count,
            total_alert_count: self.alerts.len(),
            blocking_alert_count,
            rollback_risk_alert_count,
            severity_counts,
            alert_kind_counts,
            change_kind_counts,
            domain_counts,
            highest_severity,
            health_score_permille,
            risk_score_permille,
            apply_verdict,
            can_apply,
            rollback_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic Mod incremental delta bundle diff preview and rollback inspection panel.
///
/// Supports both stateless one-shot projection ([`Self::project`]) and stateful inspection
/// with retained filter/rollback options and canonical RON/JSON export.
#[derive(Debug, Clone)]
pub struct ModDeltaBundlePanel {
    bundle_label: Option<String>,
    plan: ModDeltaPlan,
    current_manifest: Option<ModDeltaManifest>,
    target_manifest: Option<ModDeltaManifest>,
    rollback_snapshot_available: bool,
    rollback_backed_up_paths: BTreeSet<String>,
    require_reversible_rollback: bool,
    filter: ModDeltaBundleFilter,
    latest_snapshot: ModDeltaBundlePanelSnapshot,
}

impl ModDeltaBundlePanel {
    /// Performs a stateless deterministic projection from [`ModDeltaBundlePanelInput`].
    #[must_use]
    pub fn project(input: &ModDeltaBundlePanelInput<'_>) -> ModDeltaBundlePanelSnapshot {
        project_snapshot_impl(input)
    }

    /// Creates a new stateful panel from a [`ModDeltaPlan`].
    #[must_use]
    pub fn new(plan: ModDeltaPlan) -> Self {
        let input = ModDeltaBundlePanelInput::new(&plan);
        let latest_snapshot = Self::project(&input);
        Self {
            bundle_label: None,
            plan,
            current_manifest: None,
            target_manifest: None,
            rollback_snapshot_available: false,
            rollback_backed_up_paths: BTreeSet::new(),
            require_reversible_rollback: false,
            filter: ModDeltaBundleFilter::default(),
            latest_snapshot,
        }
    }

    /// Creates a stateful panel initialized from a [`ModDeltaBundlePanelInput`].
    #[must_use]
    pub fn from_input(input: &ModDeltaBundlePanelInput<'_>) -> Self {
        let latest_snapshot = Self::project(input);
        Self {
            bundle_label: input.bundle_label.clone(),
            plan: input.plan.clone(),
            current_manifest: input.current_manifest.cloned(),
            target_manifest: input.target_manifest.cloned(),
            rollback_snapshot_available: input.rollback_snapshot_available,
            rollback_backed_up_paths: input.rollback_backed_up_paths.clone(),
            require_reversible_rollback: input.require_reversible_rollback,
            filter: ModDeltaBundleFilter::default(),
            latest_snapshot,
        }
    }

    /// Sets the bundle label and recomputes the snapshot.
    pub fn set_bundle_label(&mut self, label: Option<String>) {
        self.bundle_label = label;
        self.refresh();
    }

    /// Replaces the inspected [`ModDeltaPlan`] and recomputes the snapshot.
    pub fn update_plan(&mut self, plan: ModDeltaPlan) {
        self.plan = plan;
        self.refresh();
    }

    /// Replaces the installed current [`ModDeltaManifest`] and recomputes the snapshot.
    pub fn update_current_manifest(&mut self, manifest: Option<ModDeltaManifest>) {
        self.current_manifest = manifest;
        self.refresh();
    }

    /// Replaces the expected target [`ModDeltaManifest`] and recomputes the snapshot.
    pub fn update_target_manifest(&mut self, manifest: Option<ModDeltaManifest>) {
        self.target_manifest = manifest;
        self.refresh();
    }

    /// Updates whether a full pre-patch rollback snapshot is available and recomputes the snapshot.
    pub fn set_rollback_snapshot_available(&mut self, available: bool) {
        self.rollback_snapshot_available = available;
        self.refresh();
    }

    /// Replaces the set of virtual paths with verified rollback backups and recomputes the snapshot.
    pub fn set_rollback_backed_up_paths<I, S>(&mut self, paths: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.rollback_backed_up_paths = paths.into_iter().map(Into::into).collect();
        self.refresh();
    }

    /// Configures whether missing rollback backups escalate to blocking errors and recomputes.
    pub fn set_require_reversible_rollback(&mut self, required: bool) {
        self.require_reversible_rollback = required;
        self.refresh();
    }

    /// Recomputes the internal unfiltered snapshot deterministically.
    pub fn refresh(&mut self) {
        let input = ModDeltaBundlePanelInput {
            bundle_label: self.bundle_label.clone(),
            plan: &self.plan,
            current_manifest: self.current_manifest.as_ref(),
            target_manifest: self.target_manifest.as_ref(),
            verification_report: None,
            rollback_snapshot_available: self.rollback_snapshot_available,
            rollback_backed_up_paths: self.rollback_backed_up_paths.clone(),
            require_reversible_rollback: self.require_reversible_rollback,
        };
        self.latest_snapshot = Self::project(&input);
    }

    /// Returns the latest unfiltered panel snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &ModDeltaBundlePanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the currently configured filter.
    #[must_use]
    pub const fn filter(&self) -> &ModDeltaBundleFilter {
        &self.filter
    }

    /// Sets the active filter used by [`Self::active_snapshot`].
    pub fn set_filter(&mut self, filter: ModDeltaBundleFilter) {
        self.filter = filter;
    }

    /// Resets the active filter to its empty default.
    pub fn clear_filter(&mut self) {
        self.filter = ModDeltaBundleFilter::default();
    }

    /// Returns a filtered and sorted snapshot using the provided `filter`.
    #[must_use]
    pub fn filtered_snapshot(&self, filter: &ModDeltaBundleFilter) -> ModDeltaBundlePanelSnapshot {
        self.latest_snapshot.filtered(filter)
    }

    /// Returns a snapshot with the panel's active [`ModDeltaBundleFilter`] applied.
    #[must_use]
    pub fn active_snapshot(&self) -> ModDeltaBundlePanelSnapshot {
        self.latest_snapshot.filtered(&self.filter)
    }

    /// Returns the apply verdict of the unfiltered snapshot.
    #[must_use]
    pub const fn apply_verdict(&self) -> ModDeltaApplyVerdict {
        self.latest_snapshot.summary.apply_verdict
    }

    /// Returns `true` when the delta bundle can be applied safely.
    #[must_use]
    pub const fn can_apply(&self) -> bool {
        self.latest_snapshot.summary.can_apply
    }

    /// Returns the rollback feasibility status of the unfiltered snapshot.
    #[must_use]
    pub const fn rollback_status(&self) -> ModDeltaRollbackStatus {
        self.latest_snapshot.summary.rollback_status
    }

    /// Serializes the latest unfiltered snapshot to canonical RON into `out`.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_ron_into(out)
    }

    /// Serializes the latest unfiltered snapshot to a canonical RON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if RON serialization fails.
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_ron()
    }

    /// Serializes the latest unfiltered snapshot to deterministic JSON into `out`.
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

    /// Serializes the latest unfiltered snapshot to a deterministic JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        self.latest_snapshot.to_deterministic_json(pretty)
    }

    /// Serializes the latest unfiltered snapshot to pretty canonical JSON into `out`.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_json_into(out)
    }

    /// Serializes the latest unfiltered snapshot to a pretty canonical JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_json()
    }
}

fn project_snapshot_impl(input: &ModDeltaBundlePanelInput<'_>) -> ModDeltaBundlePanelSnapshot {
    let plan = input.plan;
    let plan_self_digest_valid = plan.verify_self_digest();

    let mut alert_map: BTreeMap<String, ModDeltaBundleAlert> = BTreeMap::new();

    if plan.schema_version != MOD_DELTA_SCHEMA_VERSION {
        insert_alert(
            &mut alert_map,
            ModDeltaBundleAlert {
                alert_id: build_alert_id(ModDeltaAlertKind::InvalidEntryMetadata, Some("<schema>")),
                severity: ModDeltaAlertSeverity::Error,
                kind: ModDeltaAlertKind::InvalidEntryMetadata,
                virtual_path: None,
                domain: None,
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(MOD_DELTA_SCHEMA_VERSION.to_string()),
                actual: Some(plan.schema_version.to_string()),
                message: format!(
                    "unsupported mod delta plan schema_version {} (expected {})",
                    plan.schema_version, MOD_DELTA_SCHEMA_VERSION
                ),
            },
        );
    }

    if !plan_self_digest_valid {
        let mut scratch = Vec::with_capacity(256);
        let computed = encode_lower_hex(&plan.compute_digest_blake3_into(&mut scratch));
        insert_alert(
            &mut alert_map,
            ModDeltaBundleAlert {
                alert_id: build_alert_id(ModDeltaAlertKind::PlanDigestTampered, None),
                severity: ModDeltaAlertSeverity::Critical,
                kind: ModDeltaAlertKind::PlanDigestTampered,
                virtual_path: None,
                domain: None,
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(plan.plan_digest_hex()),
                actual: Some(computed.clone()),
                message: format!(
                    "delta plan BLAKE3 self-digest mismatch: recorded {}, computed {}",
                    plan.plan_digest_hex(),
                    computed
                ),
            },
        );
    }

    // Validate plan stats consistency and canonical ordering across entries.
    let mut stat_added = 0_usize;
    let mut stat_modified = 0_usize;
    let mut stat_removed = 0_usize;
    let mut stat_payload_bytes = 0_u64;
    let mut prev_path: Option<&str> = None;
    let mut non_canonical_order_detected = false;

    for entry in &plan.entries {
        if let Some(prev) = prev_path
            && entry.virtual_path.as_str() <= prev
        {
            non_canonical_order_detected = true;
        }
        prev_path = Some(entry.virtual_path.as_str());
        match entry.op {
            ModDeltaOpKind::Add => stat_added += 1,
            ModDeltaOpKind::Modify => stat_modified += 1,
            ModDeltaOpKind::Remove => stat_removed += 1,
        }
        stat_payload_bytes = stat_payload_bytes.saturating_add(entry.patch_transfer_bytes());
    }

    if non_canonical_order_detected {
        insert_alert(
            &mut alert_map,
            ModDeltaBundleAlert {
                alert_id: build_alert_id(ModDeltaAlertKind::InvalidEntryMetadata, Some("<order>")),
                severity: ModDeltaAlertSeverity::Error,
                kind: ModDeltaAlertKind::InvalidEntryMetadata,
                virtual_path: None,
                domain: None,
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(String::from("strictly ascending unique virtual_path order")),
                actual: Some(String::from("non-canonical or duplicate entry order")),
                message: String::from(
                    "delta plan entries are not in strictly ascending canonical path order",
                ),
            },
        );
    }

    let expected_net_delta = clamp_i128_to_i64(
        i128::from(plan.stats.target_total_bytes) - i128::from(plan.stats.base_total_bytes),
    );
    if plan.stats.added_count != stat_added
        || plan.stats.modified_count != stat_modified
        || plan.stats.removed_count != stat_removed
        || plan.stats.patch_payload_bytes != stat_payload_bytes
        || plan.stats.net_byte_delta != expected_net_delta
    {
        insert_alert(
            &mut alert_map,
            ModDeltaBundleAlert {
                alert_id: build_alert_id(ModDeltaAlertKind::PlanDigestTampered, Some("<stats>")),
                severity: ModDeltaAlertSeverity::Critical,
                kind: ModDeltaAlertKind::PlanDigestTampered,
                virtual_path: None,
                domain: None,
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(format!(
                    "add={stat_added},modify={stat_modified},remove={stat_removed},payload={stat_payload_bytes},net={expected_net_delta}"
                )),
                actual: Some(format!(
                    "add={},modify={},remove={},payload={},net={}",
                    plan.stats.added_count,
                    plan.stats.modified_count,
                    plan.stats.removed_count,
                    plan.stats.patch_payload_bytes,
                    plan.stats.net_byte_delta
                )),
                message: String::from(
                    "delta plan embedded stats disagree with its file entries (possible tampering)",
                ),
            },
        );
    }

    if plan.is_no_op() || plan.target_version < plan.base_version {
        let reason = if plan.is_no_op() {
            format!(
                "delta plan for `{}` is a no-op at version {}",
                plan.mod_id, plan.base_version
            )
        } else {
            format!(
                "delta plan for `{}` downgrades version {} -> {}",
                plan.mod_id, plan.base_version, plan.target_version
            )
        };
        insert_alert(
            &mut alert_map,
            ModDeltaBundleAlert {
                alert_id: build_alert_id(ModDeltaAlertKind::VersionDowngradeOrNoOp, None),
                severity: ModDeltaAlertSeverity::Info,
                kind: ModDeltaAlertKind::VersionDowngradeOrNoOp,
                virtual_path: None,
                domain: None,
                is_blocking: false,
                is_rollback_risk: false,
                expected: Some(plan.base_version.to_string()),
                actual: Some(plan.target_version.to_string()),
                message: reason,
            },
        );
    }

    let mut actual_base_digest_blake3: Option<String> = None;
    let mut base_digest_matched: Option<bool> = None;
    let mut current_version: Option<ModSemVer> = None;
    let mut simulated_target_digest_blake3: Option<String> = None;
    let mut target_digest_matched: Option<bool> = None;
    let mut verification_report_digest_blake3 = input
        .verification_report
        .map(ModDeltaVerificationReport::report_digest_hex);
    let mut reverse_plan_digest_blake3: Option<String> = None;
    let mut current_manifest_tampered = false;

    if let Some(current) = input.current_manifest {
        current_version = Some(current.version.clone());
        let actual_hex = current.manifest_digest_hex();
        actual_base_digest_blake3 = Some(actual_hex.clone());
        let digest_ok = current.manifest_digest_blake3 == plan.base_manifest_digest_blake3;
        base_digest_matched = Some(digest_ok);

        if !current.verify_self_digest() {
            current_manifest_tampered = true;
            let mut scratch = Vec::with_capacity(256);
            let computed = encode_lower_hex(&current.compute_digest_blake3_into(&mut scratch));
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::ManifestDigestTampered,
                        Some("<base_manifest>"),
                    ),
                    severity: ModDeltaAlertSeverity::Critical,
                    kind: ModDeltaAlertKind::ManifestDigestTampered,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(actual_hex.clone()),
                    actual: Some(computed.clone()),
                    message: format!(
                        "installed base manifest BLAKE3 self-digest mismatch: recorded {actual_hex}, computed {computed}"
                    ),
                },
            );
        }

        if current.mod_id != plan.mod_id {
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::BaseManifestDrift,
                        Some("<mod_id>"),
                    ),
                    severity: ModDeltaAlertSeverity::Error,
                    kind: ModDeltaAlertKind::BaseManifestDrift,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(plan.mod_id.to_string()),
                    actual: Some(current.mod_id.to_string()),
                    message: format!(
                        "installed mod ID `{}` does not match delta plan mod ID `{}`",
                        current.mod_id, plan.mod_id
                    ),
                },
            );
        }

        if current.version != plan.base_version {
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::BaseManifestDrift,
                        Some("<base_version>"),
                    ),
                    severity: ModDeltaAlertSeverity::Error,
                    kind: ModDeltaAlertKind::BaseManifestDrift,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(plan.base_version.to_string()),
                    actual: Some(current.version.to_string()),
                    message: format!(
                        "installed base version {} does not match delta plan base version {}",
                        current.version, plan.base_version
                    ),
                },
            );
        }

        if !digest_ok {
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::BaseManifestDrift,
                        Some("<base_digest>"),
                    ),
                    severity: ModDeltaAlertSeverity::Error,
                    kind: ModDeltaAlertKind::BaseManifestDrift,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(plan.base_manifest_digest_hex()),
                    actual: Some(actual_hex.clone()),
                    message: format!(
                        "installed base manifest digest {} drifted from plan expected {}",
                        actual_hex,
                        plan.base_manifest_digest_hex()
                    ),
                },
            );
        }

        match apply_mod_delta_cloned(current, plan) {
            Ok((simulated_target, report)) => {
                let sim_hex = simulated_target.manifest_digest_hex();
                let target_ok =
                    simulated_target.manifest_digest_blake3 == plan.target_manifest_digest_blake3;
                simulated_target_digest_blake3 = Some(sim_hex);
                target_digest_matched = Some(target_ok);
                if verification_report_digest_blake3.is_none() {
                    verification_report_digest_blake3 = Some(report.report_digest_hex());
                }
                if let Ok(reverse_plan) = plan_mod_delta(&simulated_target, current) {
                    reverse_plan_digest_blake3 = Some(reverse_plan.plan_digest_hex());
                }
            }
            Err(ModDeltaError::TargetDigestMismatch {
                expected_hex,
                actual_hex: sim_hex,
            }) => {
                simulated_target_digest_blake3 = Some(sim_hex.clone());
                target_digest_matched = Some(false);
                insert_alert(
                    &mut alert_map,
                    ModDeltaBundleAlert {
                        alert_id: build_alert_id(
                            ModDeltaAlertKind::TargetDigestMismatch,
                            Some("<simulated_target>"),
                        ),
                        severity: ModDeltaAlertSeverity::Critical,
                        kind: ModDeltaAlertKind::TargetDigestMismatch,
                        virtual_path: None,
                        domain: None,
                        is_blocking: true,
                        is_rollback_risk: false,
                        expected: Some(expected_hex.clone()),
                        actual: Some(sim_hex.clone()),
                        message: format!(
                            "simulated post-apply manifest digest {sim_hex} does not match expected target digest {expected_hex}"
                        ),
                    },
                );
            }
            Err(_) => {
                // Specific manifest/entry precondition, path, or tamper errors are projected below.
            }
        }
    } else if let Some(report) = input.verification_report {
        let actual_hex = encode_lower_hex(&report.actual_base_digest_blake3);
        let sim_hex = encode_lower_hex(&report.simulated_target_digest_blake3);
        actual_base_digest_blake3 = Some(actual_hex);
        base_digest_matched =
            Some(report.actual_base_digest_blake3 == plan.base_manifest_digest_blake3);
        simulated_target_digest_blake3 = Some(sim_hex);
        target_digest_matched =
            Some(report.simulated_target_digest_blake3 == plan.target_manifest_digest_blake3);
    }

    if let Some(target) = input.target_manifest {
        let target_hex = target.manifest_digest_hex();
        if !target.verify_self_digest() {
            let mut scratch = Vec::with_capacity(256);
            let computed = encode_lower_hex(&target.compute_digest_blake3_into(&mut scratch));
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::ManifestDigestTampered,
                        Some("<target_manifest>"),
                    ),
                    severity: ModDeltaAlertSeverity::Critical,
                    kind: ModDeltaAlertKind::ManifestDigestTampered,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(target_hex.clone()),
                    actual: Some(computed.clone()),
                    message: format!(
                        "expected target manifest BLAKE3 self-digest mismatch: recorded {target_hex}, computed {computed}"
                    ),
                },
            );
        }
        if target.manifest_digest_blake3 != plan.target_manifest_digest_blake3 {
            target_digest_matched = Some(false);
            insert_alert(
                &mut alert_map,
                ModDeltaBundleAlert {
                    alert_id: build_alert_id(
                        ModDeltaAlertKind::TargetDigestMismatch,
                        Some("<target_manifest>"),
                    ),
                    severity: ModDeltaAlertSeverity::Critical,
                    kind: ModDeltaAlertKind::TargetDigestMismatch,
                    virtual_path: None,
                    domain: None,
                    is_blocking: true,
                    is_rollback_risk: false,
                    expected: Some(plan.target_manifest_digest_hex()),
                    actual: Some(target_hex.clone()),
                    message: format!(
                        "provided target manifest digest {target_hex} does not match plan target digest {}",
                        plan.target_manifest_digest_hex()
                    ),
                },
            );
        } else if target_digest_matched.is_none() {
            target_digest_matched = Some(true);
        }
    }

    let normalized_backed_up_paths: BTreeSet<String> = input
        .rollback_backed_up_paths
        .iter()
        .map(|raw| validate_mod_delta_path(raw).unwrap_or_else(|_| raw.trim().to_owned()))
        .filter(|s| !s.is_empty())
        .collect();

    let bundle_integrity_broken = !plan_self_digest_valid || current_manifest_tampered;

    let mut entries = Vec::with_capacity(plan.entries.len());
    for raw_entry in &plan.entries {
        let diff_entry = project_entry(
            raw_entry,
            input.current_manifest,
            input.rollback_snapshot_available,
            &normalized_backed_up_paths,
            input.require_reversible_rollback,
            bundle_integrity_broken,
            &mut alert_map,
        );
        entries.push(diff_entry);
    }

    sort_entries(&mut entries, ModDeltaSortOrder::VirtualPathAscending);
    let mut alerts: Vec<ModDeltaBundleAlert> = alert_map.into_values().collect();
    sort_alerts(&mut alerts);

    let mut snapshot = ModDeltaBundlePanelSnapshot {
        schema_version: MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION,
        bundle_label: input
            .bundle_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        mod_id: plan.mod_id.clone(),
        base_version: plan.base_version.clone(),
        target_version: plan.target_version.clone(),
        current_version,
        plan_schema_version: plan.schema_version,
        plan_digest_blake3: plan.plan_digest_hex(),
        plan_self_digest_valid,
        expected_base_digest_blake3: plan.base_manifest_digest_hex(),
        actual_base_digest_blake3,
        base_digest_matched,
        expected_target_digest_blake3: plan.target_manifest_digest_hex(),
        simulated_target_digest_blake3,
        target_digest_matched,
        verification_report_digest_blake3,
        entries,
        alerts,
        rollback_preview: ModDeltaRollbackPreview {
            status: ModDeltaRollbackStatus::NoOp,
            can_rollback_cleanly: true,
            reverse_plan_available: false,
            reverse_plan_digest_blake3: None,
            total_entries: 0,
            reversible_entry_count: 0,
            irreversible_entry_count: 0,
            files_to_remove_on_rollback: 0,
            files_to_restore_on_rollback: 0,
            backup_covered_count: 0,
            backup_missing_count: 0,
            rollback_restore_bytes: 0,
            missing_backup_paths: Vec::new(),
        },
        summary: ModDeltaBundleSummary {
            plan_entry_count: plan.entries.len(),
            total_displayed_entries: 0,
            added_count: 0,
            modified_count: 0,
            deleted_count: 0,
            unchanged_count: plan.stats.unchanged_count,
            base_total_bytes: plan.stats.base_total_bytes,
            target_total_bytes: plan.stats.target_total_bytes,
            patch_payload_bytes: 0,
            net_byte_delta: 0,
            blocking_entry_count: 0,
            rollback_risk_entry_count: 0,
            total_alert_count: 0,
            blocking_alert_count: 0,
            rollback_risk_alert_count: 0,
            severity_counts: BTreeMap::new(),
            alert_kind_counts: BTreeMap::new(),
            change_kind_counts: BTreeMap::new(),
            domain_counts: BTreeMap::new(),
            highest_severity: None,
            health_score_permille: 1000,
            risk_score_permille: 0,
            apply_verdict: ModDeltaApplyVerdict::ReadyToApply,
            can_apply: true,
            rollback_status: ModDeltaRollbackStatus::NoOp,
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_derived_and_hash(
        plan.entries.len(),
        plan.stats.unchanged_count,
        plan.stats.base_total_bytes,
        plan.stats.target_total_bytes,
        reverse_plan_digest_blake3,
    );
    snapshot
}

fn project_entry(
    entry: &ModDeltaEntry,
    current_manifest: Option<&ModDeltaManifest>,
    rollback_snapshot_available: bool,
    backed_up_paths: &BTreeSet<String>,
    require_reversible_rollback: bool,
    bundle_integrity_broken: bool,
    alert_map: &mut BTreeMap<String, ModDeltaBundleAlert>,
) -> ModDeltaDiffEntry {
    let change_kind = ModDeltaChangeKind::from_op_kind(entry.op);
    let domain = extract_domain(&entry.virtual_path);
    let mut entry_alerts: Vec<ModDeltaBundleAlert> = Vec::new();

    // 1. Validate virtual path against traversal, absolute paths, and reserved engine namespaces.
    let is_path_valid = match validate_mod_delta_path(&entry.virtual_path) {
        Ok(normalized) if normalized == entry.virtual_path => true,
        Ok(normalized) => {
            entry_alerts.push(ModDeltaBundleAlert {
                alert_id: build_alert_id(
                    ModDeltaAlertKind::ReservedOrInvalidPath,
                    Some(&entry.virtual_path),
                ),
                severity: ModDeltaAlertSeverity::Critical,
                kind: ModDeltaAlertKind::ReservedOrInvalidPath,
                virtual_path: Some(entry.virtual_path.clone()),
                domain: Some(domain.clone()),
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(normalized),
                actual: Some(entry.virtual_path.clone()),
                message: format!(
                    "delta entry path `{}` is not in canonical normalized form",
                    entry.virtual_path
                ),
            });
            false
        }
        Err(err) => {
            entry_alerts.push(ModDeltaBundleAlert {
                alert_id: build_alert_id(
                    ModDeltaAlertKind::ReservedOrInvalidPath,
                    Some(&entry.virtual_path),
                ),
                severity: ModDeltaAlertSeverity::Critical,
                kind: ModDeltaAlertKind::ReservedOrInvalidPath,
                virtual_path: Some(entry.virtual_path.clone()),
                domain: Some(domain.clone()),
                is_blocking: true,
                is_rollback_risk: false,
                expected: Some(String::from("valid non-reserved relative virtual path")),
                actual: Some(entry.virtual_path.clone()),
                message: err.to_string(),
            });
            false
        }
    };

    // 2. Validate structural metadata consistency for Add / Modify / Delete.
    let metadata_err: Option<&'static str> = match change_kind {
        ModDeltaChangeKind::Add => {
            if entry.base_byte_len.is_some()
                || entry.base_blake3.is_some()
                || entry.target_byte_len.is_none()
                || entry.target_blake3.is_none()
            {
                Some("Add entry must omit base metadata and provide full target metadata")
            } else {
                None
            }
        }
        ModDeltaChangeKind::Modify => {
            if entry.base_byte_len.is_none()
                || entry.base_blake3.is_none()
                || entry.target_byte_len.is_none()
                || entry.target_blake3.is_none()
            {
                Some("Modify entry must provide both base and target metadata")
            } else if entry.base_byte_len == entry.target_byte_len
                && entry.base_blake3 == entry.target_blake3
            {
                Some("Modify entry base and target metadata must not be identical")
            } else {
                None
            }
        }
        ModDeltaChangeKind::Delete => {
            if entry.base_byte_len.is_none()
                || entry.base_blake3.is_none()
                || entry.target_byte_len.is_some()
                || entry.target_blake3.is_some()
            {
                Some("Delete entry must provide full base metadata and omit target metadata")
            } else {
                None
            }
        }
    };

    if let Some(reason) = metadata_err {
        entry_alerts.push(ModDeltaBundleAlert {
            alert_id: build_alert_id(
                ModDeltaAlertKind::InvalidEntryMetadata,
                Some(&entry.virtual_path),
            ),
            severity: ModDeltaAlertSeverity::Error,
            kind: ModDeltaAlertKind::InvalidEntryMetadata,
            virtual_path: Some(entry.virtual_path.clone()),
            domain: Some(domain.clone()),
            is_blocking: true,
            is_rollback_risk: false,
            expected: None,
            actual: None,
            message: format!("invalid delta entry `{}`: {reason}", entry.virtual_path),
        });
    }

    let base_blake3_hex = entry.base_blake3.as_ref().map(encode_lower_hex);
    let target_blake3_hex = entry.target_blake3.as_ref().map(encode_lower_hex);
    let mut current_byte_len: Option<u64> = None;
    let mut current_blake3_hex: Option<String> = None;
    let mut base_digest_matches_current: Option<bool> = None;

    // 3. Check entry preconditions against the installed current manifest, when provided.
    if let Some(current) = current_manifest {
        let existing = current.files.get(&entry.virtual_path);
        if let Some(cur) = existing {
            current_byte_len = Some(cur.byte_len);
            current_blake3_hex = Some(cur.content_blake3_hex());
        }
        match change_kind {
            ModDeltaChangeKind::Add => {
                if let Some(cur) = existing {
                    base_digest_matches_current = Some(false);
                    entry_alerts.push(ModDeltaBundleAlert {
                        alert_id: build_alert_id(
                            ModDeltaAlertKind::PreconditionFileMismatch,
                            Some(&entry.virtual_path),
                        ),
                        severity: ModDeltaAlertSeverity::Error,
                        kind: ModDeltaAlertKind::PreconditionFileMismatch,
                        virtual_path: Some(entry.virtual_path.clone()),
                        domain: Some(domain.clone()),
                        is_blocking: true,
                        is_rollback_risk: false,
                        expected: Some(String::from("<absent>")),
                        actual: Some(format!("{}:{}B", cur.content_blake3_hex(), cur.byte_len)),
                        message: format!(
                            "Add target `{}` already exists in installed baseline",
                            entry.virtual_path
                        ),
                    });
                } else {
                    base_digest_matches_current = Some(true);
                }
            }
            ModDeltaChangeKind::Modify => match existing {
                None => {
                    base_digest_matches_current = Some(false);
                    entry_alerts.push(ModDeltaBundleAlert {
                        alert_id: build_alert_id(
                            ModDeltaAlertKind::PreconditionFileMismatch,
                            Some(&entry.virtual_path),
                        ),
                        severity: ModDeltaAlertSeverity::Error,
                        kind: ModDeltaAlertKind::PreconditionFileMismatch,
                        virtual_path: Some(entry.virtual_path.clone()),
                        domain: Some(domain.clone()),
                        is_blocking: true,
                        is_rollback_risk: false,
                        expected: base_blake3_hex.clone(),
                        actual: Some(String::from("<missing>")),
                        message: format!(
                            "Modify target `{}` is missing from installed baseline",
                            entry.virtual_path
                        ),
                    });
                }
                Some(cur) => {
                    let matched = entry.base_byte_len == Some(cur.byte_len)
                        && entry.base_blake3 == Some(cur.content_blake3);
                    base_digest_matches_current = Some(matched);
                    if !matched {
                        entry_alerts.push(ModDeltaBundleAlert {
                            alert_id: build_alert_id(
                                ModDeltaAlertKind::PreconditionFileMismatch,
                                Some(&entry.virtual_path),
                            ),
                            severity: ModDeltaAlertSeverity::Error,
                            kind: ModDeltaAlertKind::PreconditionFileMismatch,
                            virtual_path: Some(entry.virtual_path.clone()),
                            domain: Some(domain.clone()),
                            is_blocking: true,
                            is_rollback_risk: false,
                            expected: base_blake3_hex.as_ref().map(|h| {
                                format!("{h}:{}B", entry.base_byte_len.unwrap_or(0))
                            }),
                            actual: Some(format!("{}:{}B", cur.content_blake3_hex(), cur.byte_len)),
                            message: format!(
                                "Modify target `{}` baseline digest or size drifted from plan precondition",
                                entry.virtual_path
                            ),
                        });
                    }
                }
            },
            ModDeltaChangeKind::Delete => match existing {
                None => {
                    base_digest_matches_current = Some(false);
                    entry_alerts.push(ModDeltaBundleAlert {
                        alert_id: build_alert_id(
                            ModDeltaAlertKind::MissingDeleteTarget,
                            Some(&entry.virtual_path),
                        ),
                        severity: ModDeltaAlertSeverity::Error,
                        kind: ModDeltaAlertKind::MissingDeleteTarget,
                        virtual_path: Some(entry.virtual_path.clone()),
                        domain: Some(domain.clone()),
                        is_blocking: true,
                        is_rollback_risk: false,
                        expected: base_blake3_hex.clone(),
                        actual: Some(String::from("<missing>")),
                        message: format!(
                            "Delete target `{}` does not exist in installed baseline",
                            entry.virtual_path
                        ),
                    });
                }
                Some(cur) => {
                    let matched = entry.base_byte_len == Some(cur.byte_len)
                        && entry.base_blake3 == Some(cur.content_blake3);
                    base_digest_matches_current = Some(matched);
                    if !matched {
                        entry_alerts.push(ModDeltaBundleAlert {
                            alert_id: build_alert_id(
                                ModDeltaAlertKind::MissingDeleteTarget,
                                Some(&entry.virtual_path),
                            ),
                            severity: ModDeltaAlertSeverity::Error,
                            kind: ModDeltaAlertKind::MissingDeleteTarget,
                            virtual_path: Some(entry.virtual_path.clone()),
                            domain: Some(domain.clone()),
                            is_blocking: true,
                            is_rollback_risk: false,
                            expected: base_blake3_hex.as_ref().map(|h| {
                                format!("{h}:{}B", entry.base_byte_len.unwrap_or(0))
                            }),
                            actual: Some(format!("{}:{}B", cur.content_blake3_hex(), cur.byte_len)),
                            message: format!(
                                "Delete target `{}` baseline digest or size drifted before deletion",
                                entry.virtual_path
                            ),
                        });
                    }
                }
            },
        }
    }

    // 4. Evaluate per-entry rollback feasibility and irreversible rollback risk.
    let has_pre_rollback_block =
        bundle_integrity_broken || entry_alerts.iter().any(|alert| alert.is_blocking);

    let rollback_feasibility = if has_pre_rollback_block {
        ModDeltaEntryRollbackFeasibility::BlockedByIntegrity
    } else if !change_kind.requires_backup_for_rollback() {
        ModDeltaEntryRollbackFeasibility::ReversibleByRemove
    } else if rollback_snapshot_available || backed_up_paths.contains(&entry.virtual_path) {
        ModDeltaEntryRollbackFeasibility::ReversibleFromBackup
    } else {
        let severity = if require_reversible_rollback {
            ModDeltaAlertSeverity::Error
        } else {
            ModDeltaAlertSeverity::Warning
        };
        entry_alerts.push(ModDeltaBundleAlert {
            alert_id: build_alert_id(
                ModDeltaAlertKind::RollbackIrreversibleRisk,
                Some(&entry.virtual_path),
            ),
            severity,
            kind: ModDeltaAlertKind::RollbackIrreversibleRisk,
            virtual_path: Some(entry.virtual_path.clone()),
            domain: Some(domain.clone()),
            is_blocking: require_reversible_rollback,
            is_rollback_risk: true,
            expected: Some(String::from("verified pre-patch rollback backup")),
            actual: Some(String::from("missing_backup")),
            message: format!(
                "{} operation on `{}` has no verified pre-patch backup; rollback may be irreversible",
                change_kind.as_str(),
                entry.virtual_path
            ),
        });
        ModDeltaEntryRollbackFeasibility::BackupMissing
    };

    let mut highest_alert_severity: Option<ModDeltaAlertSeverity> = None;
    let mut is_blocking = false;
    for alert in &entry_alerts {
        highest_alert_severity = Some(match highest_alert_severity {
            Some(current) if current >= alert.severity => current,
            _ => alert.severity,
        });
        if alert.is_blocking {
            is_blocking = true;
        }
    }
    let alert_count = entry_alerts.len();
    for alert in entry_alerts {
        insert_alert(alert_map, alert);
    }

    ModDeltaDiffEntry {
        virtual_path: entry.virtual_path.clone(),
        domain,
        change_kind,
        base_byte_len: entry.base_byte_len,
        target_byte_len: entry.target_byte_len,
        current_byte_len,
        patch_transfer_bytes: entry.patch_transfer_bytes(),
        net_byte_delta: clamp_i128_to_i64(entry.net_byte_delta()),
        base_blake3_hex,
        target_blake3_hex,
        current_blake3_hex,
        base_digest_matches_current,
        is_path_valid,
        is_blocking,
        has_rollback_risk: rollback_feasibility.has_risk(),
        rollback_feasibility,
        highest_alert_severity,
        alert_count,
    }
}

fn insert_alert(alert_map: &mut BTreeMap<String, ModDeltaBundleAlert>, alert: ModDeltaBundleAlert) {
    alert_map.insert(alert.alert_id.clone(), alert);
}

fn build_alert_id(kind: ModDeltaAlertKind, subject: Option<&str>) -> String {
    match subject {
        Some(path) => format!("{}:{path}", kind.as_str()),
        None => format!("{}:<bundle>", kind.as_str()),
    }
}

fn extract_domain(virtual_path: &str) -> String {
    virtual_path
        .split_once('/')
        .map_or_else(String::new, |(prefix, _)| prefix.to_owned())
}

fn sort_entries(entries: &mut [ModDeltaDiffEntry], order: ModDeltaSortOrder) {
    entries.sort_by(|left, right| {
        let primary = match order {
            ModDeltaSortOrder::VirtualPathAscending => left.virtual_path.cmp(&right.virtual_path),
            ModDeltaSortOrder::ChangeKindThenPath => left
                .change_kind
                .rank()
                .cmp(&right.change_kind.rank())
                .then_with(|| left.virtual_path.cmp(&right.virtual_path)),
            ModDeltaSortOrder::SeverityDescending => right
                .highest_alert_severity
                .map(ModDeltaAlertSeverity::rank)
                .cmp(&left.highest_alert_severity.map(ModDeltaAlertSeverity::rank))
                .then_with(|| right.is_blocking.cmp(&left.is_blocking))
                .then_with(|| right.has_rollback_risk.cmp(&left.has_rollback_risk))
                .then_with(|| left.virtual_path.cmp(&right.virtual_path)),
            ModDeltaSortOrder::ByteDeltaDescending => right
                .net_byte_delta
                .unsigned_abs()
                .cmp(&left.net_byte_delta.unsigned_abs())
                .then_with(|| right.net_byte_delta.cmp(&left.net_byte_delta))
                .then_with(|| left.virtual_path.cmp(&right.virtual_path)),
            ModDeltaSortOrder::PayloadBytesDescending => right
                .patch_transfer_bytes
                .cmp(&left.patch_transfer_bytes)
                .then_with(|| left.virtual_path.cmp(&right.virtual_path)),
        };
        if primary != Ordering::Equal {
            return primary;
        }
        left.change_kind
            .rank()
            .cmp(&right.change_kind.rank())
            .then_with(|| left.base_blake3_hex.cmp(&right.base_blake3_hex))
            .then_with(|| left.target_blake3_hex.cmp(&right.target_blake3_hex))
    });
}

fn sort_alerts(alerts: &mut [ModDeltaBundleAlert]) {
    alerts.sort_by(|left, right| {
        right
            .severity
            .rank()
            .cmp(&left.severity.rank())
            .then_with(|| left.kind.tag().cmp(&right.kind.tag()))
            .then_with(|| left.virtual_path.cmp(&right.virtual_path))
            .then_with(|| left.alert_id.cmp(&right.alert_id))
            .then_with(|| left.message.cmp(&right.message))
    });
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn encode_snapshot_canonical_bytes_into(snapshot: &ModDeltaBundlePanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_DELTA_BUNDLE_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_opt_str(out, snapshot.bundle_label.as_deref());
    encode_str(out, snapshot.mod_id.as_str());
    encode_semver(out, &snapshot.base_version);
    encode_semver(out, &snapshot.target_version);
    encode_opt_semver(out, snapshot.current_version.as_ref());
    encode_u32(out, snapshot.plan_schema_version);
    encode_str(out, &snapshot.plan_digest_blake3);
    encode_bool(out, snapshot.plan_self_digest_valid);
    encode_str(out, &snapshot.expected_base_digest_blake3);
    encode_opt_str(out, snapshot.actual_base_digest_blake3.as_deref());
    encode_opt_bool(out, snapshot.base_digest_matched);
    encode_str(out, &snapshot.expected_target_digest_blake3);
    encode_opt_str(out, snapshot.simulated_target_digest_blake3.as_deref());
    encode_opt_bool(out, snapshot.target_digest_matched);
    encode_opt_str(out, snapshot.verification_report_digest_blake3.as_deref());

    encode_len(out, snapshot.entries.len());
    for entry in &snapshot.entries {
        encode_str(out, &entry.virtual_path);
        encode_str(out, &entry.domain);
        out.push(entry.change_kind.tag());
        encode_opt_u64(out, entry.base_byte_len);
        encode_opt_u64(out, entry.target_byte_len);
        encode_opt_u64(out, entry.current_byte_len);
        encode_u64(out, entry.patch_transfer_bytes);
        encode_i64(out, entry.net_byte_delta);
        encode_opt_str(out, entry.base_blake3_hex.as_deref());
        encode_opt_str(out, entry.target_blake3_hex.as_deref());
        encode_opt_str(out, entry.current_blake3_hex.as_deref());
        encode_opt_bool(out, entry.base_digest_matches_current);
        encode_bool(out, entry.is_path_valid);
        encode_bool(out, entry.is_blocking);
        encode_bool(out, entry.has_rollback_risk);
        out.push(entry.rollback_feasibility.tag());
        encode_opt_u8(
            out,
            entry.highest_alert_severity.map(ModDeltaAlertSeverity::tag),
        );
        encode_len(out, entry.alert_count);
    }

    encode_len(out, snapshot.alerts.len());
    for alert in &snapshot.alerts {
        encode_str(out, &alert.alert_id);
        out.push(alert.severity.tag());
        out.push(alert.kind.tag());
        encode_opt_str(out, alert.virtual_path.as_deref());
        encode_opt_str(out, alert.domain.as_deref());
        encode_bool(out, alert.is_blocking);
        encode_bool(out, alert.is_rollback_risk);
        encode_opt_str(out, alert.expected.as_deref());
        encode_opt_str(out, alert.actual.as_deref());
        encode_str(out, &alert.message);
    }

    let rb = &snapshot.rollback_preview;
    out.push(rb.status.tag());
    encode_bool(out, rb.can_rollback_cleanly);
    encode_bool(out, rb.reverse_plan_available);
    encode_opt_str(out, rb.reverse_plan_digest_blake3.as_deref());
    encode_len(out, rb.total_entries);
    encode_len(out, rb.reversible_entry_count);
    encode_len(out, rb.irreversible_entry_count);
    encode_len(out, rb.files_to_remove_on_rollback);
    encode_len(out, rb.files_to_restore_on_rollback);
    encode_len(out, rb.backup_covered_count);
    encode_len(out, rb.backup_missing_count);
    encode_u64(out, rb.rollback_restore_bytes);
    encode_len(out, rb.missing_backup_paths.len());
    for path in &rb.missing_backup_paths {
        encode_str(out, path);
    }

    let s = &snapshot.summary;
    encode_len(out, s.plan_entry_count);
    encode_len(out, s.total_displayed_entries);
    encode_len(out, s.added_count);
    encode_len(out, s.modified_count);
    encode_len(out, s.deleted_count);
    encode_len(out, s.unchanged_count);
    encode_u64(out, s.base_total_bytes);
    encode_u64(out, s.target_total_bytes);
    encode_u64(out, s.patch_payload_bytes);
    encode_i64(out, s.net_byte_delta);
    encode_len(out, s.blocking_entry_count);
    encode_len(out, s.rollback_risk_entry_count);
    encode_len(out, s.total_alert_count);
    encode_len(out, s.blocking_alert_count);
    encode_len(out, s.rollback_risk_alert_count);
    encode_str_usize_map(out, &s.severity_counts);
    encode_str_usize_map(out, &s.alert_kind_counts);
    encode_str_usize_map(out, &s.change_kind_counts);
    encode_str_usize_map(out, &s.domain_counts);
    encode_opt_u8(out, s.highest_severity.map(ModDeltaAlertSeverity::tag));
    encode_u32(out, s.health_score_permille);
    encode_u32(out, s.risk_score_permille);
    out.push(s.apply_verdict.tag());
    encode_bool(out, s.can_apply);
    out.push(s.rollback_status.tag());
    encode_str(out, &s.one_line_summary);
}

fn encode_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
}

fn encode_opt_bool(out: &mut Vec<u8>, value: Option<bool>) {
    match value {
        Some(v) => {
            out.push(1);
            out.push(u8::from(v));
        }
        None => out.push(0),
    }
}

fn encode_opt_u8(out: &mut Vec<u8>, value: Option<u8>) {
    match value {
        Some(v) => {
            out.push(1);
            out.push(v);
        }
        None => out.push(0),
    }
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_u64(out, v);
        }
        None => out.push(0),
    }
}

fn encode_len(out: &mut Vec<u8>, value: usize) {
    encode_u64(out, value as u64);
}

fn encode_str(out: &mut Vec<u8>, value: &str) {
    encode_len(out, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_semver(out: &mut Vec<u8>, value: &ModSemVer) {
    encode_u32(out, value.major);
    encode_u32(out, value.minor);
    encode_u32(out, value.patch);
    encode_opt_str(out, value.pre.as_deref());
}

fn encode_opt_semver(out: &mut Vec<u8>, value: Option<&ModSemVer>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_semver(out, v);
        }
        None => out.push(0),
    }
}

fn encode_str_usize_map(out: &mut Vec<u8>, map: &BTreeMap<String, usize>) {
    encode_len(out, map.len());
    for (k, v) in map {
        encode_str(out, k);
        encode_len(out, *v);
    }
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
    use unbound_engine_assets::{ModDeltaFileDigest, plan_mod_delta};

    use super::*;

    fn id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn manifest(version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
        ModDeltaManifest::build(
            id("community.armory"),
            version,
            files
                .iter()
                .map(|(path, data)| ModDeltaFileDigest::from_bytes(*path, data)),
        )
        .expect("build delta manifest")
    }

    #[test]
    fn clean_delta_bundle_with_full_rollback_snapshot_is_ready_and_reversible() {
        let base = manifest(
            ModSemVer::new(1, 0, 0),
            &[
                ("data/keep.ron", b"keep-v1"),
                ("data/weapons.ron", b"weapons-v1"),
                ("textures/legacy.png", b"legacy-bytes"),
            ],
        );
        let target = manifest(
            ModSemVer::new(1, 1, 0),
            &[
                ("data/keep.ron", b"keep-v1"),
                ("data/weapons.ron", b"weapons-v2-expanded"),
                ("audio/reload.ogg", b"reload-sfx"),
            ],
        );
        let plan = plan_mod_delta(&base, &target).expect("plan delta");

        let input = ModDeltaBundlePanelInput::new(&plan)
            .with_bundle_label("armory-1.0-to-1.1")
            .with_current_manifest(&base)
            .with_target_manifest(&target)
            .with_rollback_snapshot_available(true);
        let snapshot = ModDeltaBundlePanel::project(&input);

        assert_eq!(
            snapshot.schema_version,
            MOD_DELTA_BUNDLE_PANEL_SCHEMA_VERSION
        );
        assert!(snapshot.plan_self_digest_valid);
        assert_eq!(snapshot.base_digest_matched, Some(true));
        assert_eq!(snapshot.target_digest_matched, Some(true));
        assert_eq!(snapshot.summary.added_count, 1);
        assert_eq!(snapshot.summary.modified_count, 1);
        assert_eq!(snapshot.summary.deleted_count, 1);
        assert_eq!(snapshot.summary.unchanged_count, 1);
        assert_eq!(snapshot.summary.health_score_permille, 1000);
        assert_eq!(snapshot.summary.risk_score_permille, 0);
        assert_eq!(
            snapshot.summary.apply_verdict,
            ModDeltaApplyVerdict::ReadyToApply
        );
        assert!(snapshot.summary.can_apply);
        assert_eq!(
            snapshot.rollback_preview.status,
            ModDeltaRollbackStatus::Reversible
        );
        assert!(snapshot.rollback_preview.can_rollback_cleanly);
        assert!(snapshot.rollback_preview.reverse_plan_available);
        assert!(snapshot.verify_self_digest());
    }

    #[test]
    fn missing_rollback_backup_surfaces_warning_and_escalates_when_required() {
        let base = manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/weapons.ron", b"weapons-v1")],
        );
        let target = manifest(
            ModSemVer::new(1, 1, 0),
            &[
                ("data/weapons.ron", b"weapons-v2"),
                ("audio/new.ogg", b"new-audio"),
            ],
        );
        let plan = plan_mod_delta(&base, &target).expect("plan delta");

        let warn_snap = ModDeltaBundlePanel::project(
            &ModDeltaBundlePanelInput::new(&plan).with_current_manifest(&base),
        );
        assert_eq!(
            warn_snap.summary.apply_verdict,
            ModDeltaApplyVerdict::ReadyWithRollbackRisk
        );
        assert!(warn_snap.summary.can_apply);
        assert_eq!(
            warn_snap.rollback_preview.status,
            ModDeltaRollbackStatus::PartiallyReversible
        );
        assert_eq!(
            warn_snap.rollback_preview.missing_backup_paths,
            vec![String::from("data/weapons.ron")]
        );

        let strict_snap = ModDeltaBundlePanel::project(
            &ModDeltaBundlePanelInput::new(&plan)
                .with_current_manifest(&base)
                .with_require_reversible_rollback(true),
        );
        assert_eq!(
            strict_snap.summary.apply_verdict,
            ModDeltaApplyVerdict::BlockedDrift
        );
        assert!(!strict_snap.summary.can_apply);
        assert_eq!(strict_snap.summary.blocking_alert_count, 1);
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_reuse_are_byte_identical() {
        let base = manifest(ModSemVer::new(1, 0, 0), &[("data/a.ron", b"a-v1")]);
        let target = manifest(ModSemVer::new(1, 1, 0), &[("data/a.ron", b"a-v2")]);
        let plan = plan_mod_delta(&base, &target).expect("plan delta");

        let snapshot = ModDeltaBundlePanel::project(
            &ModDeltaBundlePanelInput::new(&plan)
                .with_current_manifest(&base)
                .with_rollback_snapshot_available(true),
        );

        let ron_fresh = snapshot.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("stale-ron-content");
        snapshot
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_fresh, ron_buf);
        assert!(!ron_fresh.contains('\r'));
        assert!(ron_fresh.ends_with('\n'));
        assert_eq!(
            ModDeltaBundlePanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron"),
            snapshot
        );

        let json_fresh = snapshot.to_canonical_json().expect("json");
        let mut json_buf = String::from("stale-json-content");
        snapshot
            .to_canonical_json_into(&mut json_buf)
            .expect("json_into");
        assert_eq!(json_fresh, json_buf);
        assert!(!json_fresh.contains('\r'));
        assert!(json_fresh.ends_with('\n'));
        assert_eq!(
            ModDeltaBundlePanelSnapshot::from_json_str(&json_fresh).expect("from_json"),
            snapshot
        );
    }
}
