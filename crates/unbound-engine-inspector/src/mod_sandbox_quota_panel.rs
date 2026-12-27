//! Deterministic Mod asset package resource quota and sandbox security boundary inspection panel.
//!
//! Projects a [`ModSandboxAuditReport`] and optional [`ModSandboxQuotaPolicy`] (or runs an inline
//! audit over [`ModAuditPackageInput`]) into a strongly-typed [`ModSandboxQuotaPanelSnapshot`]
//! supporting both full bundles and incremental delta patches, quota preset inspection,
//! warning/blocking severity grading, violation categorization and domain/extension breakdowns,
//! report/policy tamper verification, deterministic multi-dimensional filtering and sorting,
//! domain-separated BLAKE3 fingerprints, and canonical LF-only RON/JSON serialization (including
//! reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    MOD_SANDBOX_QUOTA_SCHEMA_VERSION, ModAuditPackageInput, ModId, ModPackageKind,
    ModSandboxAuditReport, ModSandboxAuditSeverity, ModSandboxAuditVerdict, ModSandboxQuotaError,
    ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSandboxUtilization, ModSandboxViolation,
    ModSandboxViolationKind, audit_mod_sandbox_quota,
};

use crate::error::InspectorError;

/// Schema version for serialized [`ModSandboxQuotaPanelSnapshot`] documents.
pub const MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModSandboxQuotaPanelSnapshot`] BLAKE3 state digests.
pub const MOD_SANDBOX_QUOTA_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-sandbox-quota-panel:v1\0";

/// Panel-level severity grading for sandbox quota violations and integrity alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaSeverity {
    /// Informational diagnostic note.
    Info,
    /// Non-blocking quota threshold warning.
    Warning,
    /// Blocking quota limit or policy rule violation.
    Error,
    /// Critical security boundary breach or cryptographic tamper failure.
    Critical,
}

impl ModSandboxQuotaSeverity {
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

    /// Returns `true` when this severity blocks Mod admission (`Error` or `Critical`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Logical rule category grouping [`ModSandboxViolationKind`] entries in the inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxViolationCategory {
    /// Resource budget hard limits (file count, total bytes, single file size, override ratio).
    QuotaLimit,
    /// Non-blocking quota warning thresholds approaching hard limits.
    QuotaWarning,
    /// Path traversal, reserved namespace, forbidden mount prefix/domain, depth, or duplicate path.
    PathSecurity,
    /// File extension allowlist/denylist violations.
    ExtensionPolicy,
    /// Content digest integrity validation failures.
    ContentIntegrity,
}

impl ModSandboxViolationCategory {
    /// Returns the canonical snake_case label for this violation category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QuotaLimit => "quota_limit",
            Self::QuotaWarning => "quota_warning",
            Self::PathSecurity => "path_security",
            Self::ExtensionPolicy => "extension_policy",
            Self::ContentIntegrity => "content_integrity",
        }
    }

    /// Returns `true` when this category represents a security or integrity boundary violation.
    #[must_use]
    pub const fn is_security_boundary(self) -> bool {
        matches!(
            self,
            Self::PathSecurity | Self::ExtensionPolicy | Self::ContentIntegrity
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::QuotaLimit => 0,
            Self::QuotaWarning => 1,
            Self::PathSecurity => 2,
            Self::ExtensionPolicy => 3,
            Self::ContentIntegrity => 4,
        }
    }
}

/// Classifies a [`ModSandboxViolationKind`] into its [`ModSandboxViolationCategory`].
#[must_use]
pub const fn classify_violation_category(
    kind: ModSandboxViolationKind,
) -> ModSandboxViolationCategory {
    match kind {
        ModSandboxViolationKind::FileCountQuotaExceeded
        | ModSandboxViolationKind::TotalBytesQuotaExceeded
        | ModSandboxViolationKind::OverrideRatioQuotaExceeded
        | ModSandboxViolationKind::SingleFileSizeExceeded => {
            ModSandboxViolationCategory::QuotaLimit
        }
        ModSandboxViolationKind::QuotaWarningThresholdReached => {
            ModSandboxViolationCategory::QuotaWarning
        }
        ModSandboxViolationKind::PathDepthExceeded
        | ModSandboxViolationKind::ForbiddenMountPrefix
        | ModSandboxViolationKind::PathTraversalOrReserved
        | ModSandboxViolationKind::DuplicateCanonicalPath => {
            ModSandboxViolationCategory::PathSecurity
        }
        ModSandboxViolationKind::DisallowedExtension => {
            ModSandboxViolationCategory::ExtensionPolicy
        }
        ModSandboxViolationKind::InvalidContentDigest => {
            ModSandboxViolationCategory::ContentIntegrity
        }
    }
}

/// Classifies a [`ModSandboxViolationKind`] and asset-layer [`ModSandboxAuditSeverity`] into a
/// panel-level [`ModSandboxQuotaSeverity`].
#[must_use]
pub const fn classify_violation_severity(
    kind: ModSandboxViolationKind,
    asset_severity: ModSandboxAuditSeverity,
) -> ModSandboxQuotaSeverity {
    match asset_severity {
        ModSandboxAuditSeverity::Warning => ModSandboxQuotaSeverity::Warning,
        ModSandboxAuditSeverity::Block => match kind {
            ModSandboxViolationKind::PathTraversalOrReserved
            | ModSandboxViolationKind::ForbiddenMountPrefix
            | ModSandboxViolationKind::DisallowedExtension
            | ModSandboxViolationKind::InvalidContentDigest => ModSandboxQuotaSeverity::Critical,
            ModSandboxViolationKind::FileCountQuotaExceeded
            | ModSandboxViolationKind::TotalBytesQuotaExceeded
            | ModSandboxViolationKind::OverrideRatioQuotaExceeded
            | ModSandboxViolationKind::SingleFileSizeExceeded
            | ModSandboxViolationKind::PathDepthExceeded
            | ModSandboxViolationKind::DuplicateCanonicalPath
            | ModSandboxViolationKind::QuotaWarningThresholdReached => {
                ModSandboxQuotaSeverity::Error
            }
        },
    }
}

/// Panel-level integrity and tamper diagnostic alert kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxIntegrityAlertKind {
    /// Audit report BLAKE3 self-digest verification failed (tampered or corrupted report).
    ReportDigestTampered,
    /// Audit report schema version is unsupported.
    UnsupportedSchemaVersion,
    /// Attached policy failed validation checks.
    InvalidPolicy,
    /// Attached policy BLAKE3 digest does not match `report.policy_digest_blake3`.
    PolicyDigestMismatch,
    /// Report embedded summary counters or verdict disagree with its `violations` list.
    ReportStatsMismatch,
}

impl ModSandboxIntegrityAlertKind {
    /// Returns the canonical snake_case label for this integrity alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReportDigestTampered => "report_digest_tampered",
            Self::UnsupportedSchemaVersion => "unsupported_schema_version",
            Self::InvalidPolicy => "invalid_policy",
            Self::PolicyDigestMismatch => "policy_digest_mismatch",
            Self::ReportStatsMismatch => "report_stats_mismatch",
        }
    }

    /// Returns the default severity for this integrity alert kind.
    #[must_use]
    pub const fn default_severity(self) -> ModSandboxQuotaSeverity {
        match self {
            Self::ReportDigestTampered | Self::PolicyDigestMismatch | Self::ReportStatsMismatch => {
                ModSandboxQuotaSeverity::Critical
            }
            Self::UnsupportedSchemaVersion | Self::InvalidPolicy => ModSandboxQuotaSeverity::Error,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ReportDigestTampered => 0,
            Self::UnsupportedSchemaVersion => 1,
            Self::InvalidPolicy => 2,
            Self::PolicyDigestMismatch => 3,
            Self::ReportStatsMismatch => 4,
        }
    }
}

/// Per-metric resource quota status classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxMetricStatus {
    /// Utilization is safely below the warning threshold.
    Healthy,
    /// Utilization reached or exceeded the warning threshold without exceeding the hard limit.
    Warning,
    /// Utilization exceeded the configured hard limit.
    Exceeded,
}

impl ModSandboxMetricStatus {
    /// Returns the canonical lowercase label for this metric status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Exceeded => "exceeded",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Warning => 1,
            Self::Exceeded => 2,
        }
    }
}

/// Admission gate verdict derived by [`ModSandboxQuotaPanel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaVerdict {
    /// Package passed all quota and sandbox security checks cleanly.
    Pass,
    /// Package is admitted with non-blocking quota threshold warnings.
    Warn,
    /// Package is blocked due to resource quota limit violations.
    BlockedQuota,
    /// Package is blocked due to sandbox security boundary violations.
    BlockedSecurity,
    /// Package is strictly blocked due to report/policy tampering or integrity mismatch.
    BlockedTampered,
}

impl ModSandboxQuotaVerdict {
    /// Returns the canonical snake_case label for this verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::BlockedQuota => "blocked_quota",
            Self::BlockedSecurity => "blocked_security",
            Self::BlockedTampered => "blocked_tampered",
        }
    }

    /// Returns `true` when the Mod package is allowed to load (`Pass` or `Warn`).
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Pass | Self::Warn)
    }

    /// Returns `true` when the Mod package is blocked from loading.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        !self.is_allowed()
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Warn => 1,
            Self::BlockedQuota => 2,
            Self::BlockedSecurity => 3,
            Self::BlockedTampered => 4,
        }
    }
}

/// Deterministic sort order for violation rows in [`ModSandboxQuotaPanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModSandboxQuotaSortOrder {
    /// Sort by panel severity descending, then category, kind, path, and entry ID.
    #[default]
    SeverityDescending,
    /// Sort lexicographically by path ascending (package-level violations first), then severity descending.
    PathAscending,
    /// Sort by violation category ascending, then violation kind, severity descending, and path.
    CategoryThenKind,
    /// Sort by violation kind ascending, then path and entry ID.
    KindAscending,
}

impl ModSandboxQuotaSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SeverityDescending => "severity_descending",
            Self::PathAscending => "path_ascending",
            Self::CategoryThenKind => "category_then_kind",
            Self::KindAscending => "kind_ascending",
        }
    }
}

/// Deterministic multi-dimensional filter and sort specification for [`ModSandboxQuotaPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaFilter {
    /// Minimum panel severity threshold (inclusive).
    pub min_severity: Option<ModSandboxQuotaSeverity>,
    /// Explicit set of allowed panel severities (empty means all severities).
    pub severities: BTreeSet<ModSandboxQuotaSeverity>,
    /// Explicit set of allowed asset-layer severities (empty means all).
    pub asset_severities: BTreeSet<ModSandboxAuditSeverity>,
    /// Explicit set of allowed violation categories (empty means all categories).
    pub categories: BTreeSet<ModSandboxViolationCategory>,
    /// Explicit set of allowed violation kinds (empty means all kinds).
    pub violation_kinds: BTreeSet<ModSandboxViolationKind>,
    /// Case-insensitive keyword matched against `path`, `domain`, `extension`, or `detail`.
    pub path_keyword: Option<String>,
    /// Case-insensitive keyword matched against top-level `domain` or `path` prefix.
    pub domain_keyword: Option<String>,
    /// When `true`, retains only blocking violations and blocking integrity alerts.
    pub only_blocking: bool,
    /// When `true`, retains only non-blocking warnings.
    pub only_warnings: bool,
    /// Deterministic sort order applied to `violations`.
    pub sort_order: ModSandboxQuotaSortOrder,
}

impl ModSandboxQuotaFilter {
    /// Creates an empty default filter (`SeverityDescending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum panel severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModSandboxQuotaSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Adds an exact panel severity predicate.
    #[must_use]
    pub fn with_severity(mut self, severity: ModSandboxQuotaSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Adds an asset-layer severity predicate (`Warning` or `Block`).
    #[must_use]
    pub fn with_asset_severity(mut self, severity: ModSandboxAuditSeverity) -> Self {
        self.asset_severities.insert(severity);
        self
    }

    /// Adds a violation category predicate.
    #[must_use]
    pub fn with_category(mut self, category: ModSandboxViolationCategory) -> Self {
        self.categories.insert(category);
        self
    }

    /// Adds a specific violation kind predicate.
    #[must_use]
    pub fn with_violation_kind(mut self, kind: ModSandboxViolationKind) -> Self {
        self.violation_kinds.insert(kind);
        self
    }

    /// Sets a case-insensitive path/keyword substring filter.
    #[must_use]
    pub fn with_path_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.path_keyword = Some(keyword.into());
        self
    }

    /// Sets a case-insensitive mount/path domain keyword filter.
    #[must_use]
    pub fn with_domain_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.domain_keyword = Some(keyword.into());
        self
    }

    /// Restricts results to blocking violations and blocking integrity alerts.
    #[must_use]
    pub const fn with_only_blocking(mut self, enabled: bool) -> Self {
        self.only_blocking = enabled;
        self
    }

    /// Restricts results to warning-level violations.
    #[must_use]
    pub const fn with_only_warnings(mut self, enabled: bool) -> Self {
        self.only_warnings = enabled;
        self
    }

    /// Sets the deterministic sort order.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModSandboxQuotaSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_severity.is_none()
            && self.severities.is_empty()
            && self.asset_severities.is_empty()
            && self.categories.is_empty()
            && self.violation_kinds.is_empty()
            && self.normalized_path_keyword().is_none()
            && self.normalized_domain_keyword().is_none()
            && !self.only_blocking
            && !self.only_warnings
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

    fn matches_panel_severity(&self, severity: ModSandboxQuotaSeverity) -> bool {
        if let Some(min) = self.min_severity
            && severity < min
        {
            return false;
        }
        if !self.severities.is_empty() && !self.severities.contains(&severity) {
            return false;
        }
        true
    }
}

/// Projected quota policy metadata and rule set counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxPolicyOverview {
    /// Policy schema version.
    pub schema_version: u32,
    /// Quota preset tier (`Strict`, `Standard`, `Permissive`, `Custom`).
    pub preset: ModSandboxQuotaPreset,
    /// Lowercase hex BLAKE3 digest of the canonicalized policy.
    pub policy_digest_blake3: String,
    /// Whether this policy's digest matched the audit report's `policy_digest_blake3`.
    pub matches_report_policy_digest: bool,
    /// Maximum allowed file count.
    pub max_file_count: u64,
    /// Maximum allowed total package bytes.
    pub max_total_bytes: u64,
    /// Maximum allowed single file size in bytes.
    pub max_single_file_bytes: u64,
    /// Maximum allowed virtual path depth.
    pub max_path_depth: u32,
    /// Maximum allowed baseline override ratio in basis points (`0..=10_000`).
    pub max_override_ratio_bps: u32,
    /// Quota warning threshold in basis points (`0..=10_000`).
    pub warning_threshold_bps: u32,
    /// Whether content BLAKE3 digests are mandatory for non-remove entries.
    pub require_content_digest: bool,
    /// Number of allowed extensions (`0` means allowlist disabled).
    pub allowed_extension_count: usize,
    /// Number of explicitly denied extensions.
    pub denied_extension_count: usize,
    /// Number of allowed mount prefixes (`0` means prefix allowlist disabled).
    pub allowed_mount_prefix_count: usize,
    /// Number of explicitly denied mount prefixes.
    pub denied_mount_prefix_count: usize,
    /// Number of allowed mount domains (`0` means domain allowlist disabled).
    pub allowed_mount_domain_count: usize,
    /// Number of explicitly denied mount domains.
    pub denied_mount_domain_count: usize,
}

/// Projected utilization metrics with per-dimension status grading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaUtilizationView {
    /// Observed file count.
    pub file_count: u64,
    /// Maximum allowed file count.
    pub max_file_count: u64,
    /// File count utilization in basis points.
    pub file_count_bps: u32,
    /// Graded status of file count utilization.
    pub file_count_status: ModSandboxMetricStatus,
    /// Observed total effective bytes.
    pub total_bytes: u64,
    /// Maximum allowed total bytes.
    pub max_total_bytes: u64,
    /// Total bytes utilization in basis points.
    pub total_bytes_bps: u32,
    /// Graded status of total bytes utilization.
    pub total_bytes_status: ModSandboxMetricStatus,
    /// Observed largest single file size in bytes.
    pub largest_file_bytes: u64,
    /// Maximum allowed single file size in bytes.
    pub max_single_file_bytes: u64,
    /// Largest single file utilization in basis points.
    pub largest_file_bps: u32,
    /// Graded status of single file size utilization.
    pub largest_file_status: ModSandboxMetricStatus,
    /// Maximum observed virtual path segment depth.
    pub max_observed_path_depth: u32,
    /// Maximum allowed virtual path segment depth.
    pub max_allowed_path_depth: u32,
    /// Graded status of path depth.
    pub path_depth_status: ModSandboxMetricStatus,
    /// Number of entries overriding baseline assets.
    pub override_entry_count: u64,
    /// Observed override ratio in basis points.
    pub override_ratio_bps: u32,
    /// Maximum allowed override ratio in basis points.
    pub max_override_ratio_bps: u32,
    /// Graded status of baseline override ratio.
    pub override_ratio_status: ModSandboxMetricStatus,
    /// Highest utilization ratio across file count, total bytes, and largest file (in basis points).
    pub peak_utilization_bps: u32,
}

/// Per-mount-domain file count and byte budget breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxDomainStatEntry {
    /// Normalized mount domain name (or `"<empty>"`).
    pub domain: String,
    /// Number of entries assigned to this mount domain.
    pub file_count: u64,
    /// Total effective bytes assigned to this mount domain.
    pub total_bytes: u64,
}

/// Per-extension file count breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxExtensionStatEntry {
    /// Normalized lowercase extension without leading dot (or `"<none>"`).
    pub extension: String,
    /// Number of audited files with this extension.
    pub file_count: u64,
}

/// Structured sandbox quota or security boundary violation row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaViolationEntry {
    /// Deterministic identifier (`<kind>:<path_or_package>#<ordinal>`).
    pub entry_id: String,
    /// Asset-layer violation kind.
    pub kind: ModSandboxViolationKind,
    /// Logical rule category.
    pub category: ModSandboxViolationCategory,
    /// Original asset-layer severity (`Warning` or `Block`).
    pub asset_severity: ModSandboxAuditSeverity,
    /// Graded panel-level severity (`Warning`, `Error`, or `Critical`).
    pub panel_severity: ModSandboxQuotaSeverity,
    /// Associated virtual asset path (`None` for package-wide quota violations).
    pub path: Option<String>,
    /// Top-level path segment/domain extracted from `path`, when applicable.
    pub domain: Option<String>,
    /// Lowercase file extension extracted from `path`, when applicable.
    pub extension: Option<String>,
    /// Whether this violation blocks Mod admission.
    pub is_blocking: bool,
    /// Human-readable deterministic diagnostic detail.
    pub detail: String,
}

/// Structured panel-level tamper, schema, or policy consistency alert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaAlert {
    /// Deterministic identifier (`<kind>:<subject>`).
    pub alert_id: String,
    /// Graded panel severity (`Error` or `Critical`).
    pub severity: ModSandboxQuotaSeverity,
    /// Integrity alert classification.
    pub kind: ModSandboxIntegrityAlertKind,
    /// Whether this alert blocks safe Mod admission.
    pub is_blocking: bool,
    /// Expected value (digest, schema version, or count), when applicable.
    pub expected: Option<String>,
    /// Actual observed value, when applicable.
    pub actual: Option<String>,
    /// Human-readable deterministic diagnostic message.
    pub message: String,
}

/// Aggregated pure-integer statistics, health/risk scoring, and verdicts for
/// [`ModSandboxQuotaPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaSummary {
    /// Number of unique canonical audited paths recorded in the report.
    pub total_audited_paths: usize,
    /// Total violation count in the underlying report (pre-filter).
    pub total_report_violations: usize,
    /// Number of violations displayed in this snapshot (post-filter).
    pub displayed_violation_count: usize,
    /// Number of displayed warning-level violations.
    pub warning_violation_count: usize,
    /// Number of displayed blocking violations.
    pub blocking_violation_count: usize,
    /// Number of integrity/tamper alerts currently in the snapshot (post-filter).
    pub integrity_alert_count: usize,
    /// Number of blocking integrity/tamper alerts currently in the snapshot.
    pub blocking_integrity_alert_count: usize,
    /// Combined violation + integrity alert counts grouped by lowercase panel severity.
    pub severity_counts: BTreeMap<String, usize>,
    /// Displayed violation counts grouped by snake_case category label.
    pub category_counts: BTreeMap<String, usize>,
    /// Displayed violation counts grouped by [`ModSandboxViolationKind::as_str`].
    pub violation_kind_counts: BTreeMap<String, usize>,
    /// Highest severity across displayed violations and integrity alerts, if any.
    pub highest_severity: Option<ModSandboxQuotaSeverity>,
    /// Deterministic pure-integer health score (`0..=1000`, higher is healthier).
    pub health_score_permille: u32,
    /// Deterministic pure-integer risk score (`0..=1000`, `1000 - health_score_permille`).
    pub risk_score_permille: u32,
    /// Underlying asset-layer audit verdict (`Pass`, `Warn`, `Block`).
    pub report_verdict: ModSandboxAuditVerdict,
    /// Panel-level admission gate verdict.
    pub panel_verdict: ModSandboxQuotaVerdict,
    /// `true` iff the Mod package is allowed to load.
    pub can_admit: bool,
    /// Whether the underlying report's BLAKE3 self-digest verified cleanly.
    pub report_self_digest_valid: bool,
    /// Whether an attached policy matched `report.policy_digest_blake3` (`None` if no policy given).
    pub policy_digest_matched: Option<bool>,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting a [`ModSandboxQuotaPanelSnapshot`].
#[derive(Debug, Clone)]
pub struct ModSandboxQuotaPanelInput<'a> {
    /// Optional human-readable bundle label (for example `"armory-v1.2-full"`).
    pub bundle_label: Option<String>,
    /// Sandbox quota audit report to inspect.
    pub report: &'a ModSandboxAuditReport,
    /// Optional quota policy for preset details, threshold grading, and digest cross-check.
    pub policy: Option<&'a ModSandboxQuotaPolicy>,
}

impl<'a> ModSandboxQuotaPanelInput<'a> {
    /// Creates a minimal projection input from a [`ModSandboxAuditReport`].
    #[must_use]
    pub const fn new(report: &'a ModSandboxAuditReport) -> Self {
        Self {
            bundle_label: None,
            report,
            policy: None,
        }
    }

    /// Attaches an optional human-readable bundle label.
    #[must_use]
    pub fn with_bundle_label(mut self, label: impl Into<String>) -> Self {
        self.bundle_label = Some(label.into());
        self
    }

    /// Attaches the [`ModSandboxQuotaPolicy`] used for auditing to verify digest alignment and
    /// expose rule limits.
    #[must_use]
    pub const fn with_policy(mut self, policy: &'a ModSandboxQuotaPolicy) -> Self {
        self.policy = Some(policy);
        self
    }
}

/// Serializable, deterministic snapshot of the Mod sandbox quota & security audit inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaPanelSnapshot {
    /// Explicit schema version (`MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Optional human-readable bundle label.
    pub bundle_label: Option<String>,
    /// Canonical Mod identifier audited by the report.
    pub mod_id: ModId,
    /// Audited package kind (`FullBundle` or `DeltaPatch`).
    pub package_kind: ModPackageKind,
    /// Quota preset tier recorded in the audit report.
    pub policy_preset: ModSandboxQuotaPreset,
    /// Schema version of the underlying [`ModSandboxAuditReport`].
    pub report_schema_version: u32,
    /// Lowercase hex BLAKE3 digest of the policy recorded in the audit report.
    pub report_policy_digest_blake3: String,
    /// Lowercase hex BLAKE3 self-digest recorded in the audit report.
    pub report_digest_blake3: String,
    /// Whether the audit report's own BLAKE3 self-digest verified cleanly.
    pub report_self_digest_valid: bool,
    /// Optional projected policy overview when a [`ModSandboxQuotaPolicy`] was supplied.
    pub policy_overview: Option<ModSandboxPolicyOverview>,
    /// Projected resource utilization metrics with status grading.
    pub utilization: ModSandboxQuotaUtilizationView,
    /// Canonically sorted mount-domain file count and byte breakdowns.
    pub domain_stats: Vec<ModSandboxDomainStatEntry>,
    /// Canonically sorted extension file count breakdowns.
    pub extension_stats: Vec<ModSandboxExtensionStatEntry>,
    /// Canonically sorted unique audited virtual paths.
    pub audited_paths: Vec<String>,
    /// Structured violation entries (filtered and deterministically sorted).
    pub violations: Vec<ModSandboxQuotaViolationEntry>,
    /// Panel-level tamper, schema, and policy consistency alerts.
    pub integrity_alerts: Vec<ModSandboxQuotaAlert>,
    /// Aggregated pure-integer statistics, health/risk scores, and verdicts.
    pub summary: ModSandboxQuotaSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl ModSandboxQuotaPanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModSandboxQuotaFilter) -> Self {
        let path_kw = filter.normalized_path_keyword();
        let domain_kw = filter.normalized_domain_keyword();

        let mut violations: Vec<ModSandboxQuotaViolationEntry> = self
            .violations
            .iter()
            .filter(|entry| {
                if !filter.matches_panel_severity(entry.panel_severity) {
                    return false;
                }
                if !filter.asset_severities.is_empty()
                    && !filter.asset_severities.contains(&entry.asset_severity)
                {
                    return false;
                }
                if !filter.categories.is_empty() && !filter.categories.contains(&entry.category) {
                    return false;
                }
                if !filter.violation_kinds.is_empty()
                    && !filter.violation_kinds.contains(&entry.kind)
                {
                    return false;
                }
                if filter.only_blocking && !entry.is_blocking {
                    return false;
                }
                if filter.only_warnings && entry.asset_severity != ModSandboxAuditSeverity::Warning
                {
                    return false;
                }
                if let Some(kw) = path_kw.as_deref() {
                    let path_hit = entry
                        .path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().contains(kw));
                    let domain_hit = entry
                        .domain
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(kw));
                    let ext_hit = entry
                        .extension
                        .as_deref()
                        .is_some_and(|e| e.to_ascii_lowercase().contains(kw));
                    let detail_hit = entry.detail.to_ascii_lowercase().contains(kw);
                    if !(path_hit || domain_hit || ext_hit || detail_hit) {
                        return false;
                    }
                }
                if let Some(dkw) = domain_kw.as_deref() {
                    let domain_hit = entry.domain.as_deref().is_some_and(|d| {
                        let dlc = d.to_ascii_lowercase();
                        dlc == dkw || dlc.contains(dkw)
                    });
                    let path_hit = entry
                        .path
                        .as_deref()
                        .is_some_and(|p| p.to_ascii_lowercase().starts_with(dkw));
                    if !(domain_hit || path_hit) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        sort_violations(&mut violations, filter.sort_order);

        let mut integrity_alerts: Vec<ModSandboxQuotaAlert> = self
            .integrity_alerts
            .iter()
            .filter(|alert| {
                if !filter.matches_panel_severity(alert.severity) {
                    return false;
                }
                if filter.only_blocking && !alert.is_blocking {
                    return false;
                }
                if filter.only_warnings {
                    return false;
                }
                if let Some(kw) = path_kw.as_deref() {
                    let id_hit = alert.alert_id.to_ascii_lowercase().contains(kw);
                    let msg_hit = alert.message.to_ascii_lowercase().contains(kw);
                    if !(id_hit || msg_hit) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        sort_integrity_alerts(&mut integrity_alerts);

        let mut out = Self {
            schema_version: self.schema_version,
            bundle_label: self.bundle_label.clone(),
            mod_id: self.mod_id.clone(),
            package_kind: self.package_kind,
            policy_preset: self.policy_preset,
            report_schema_version: self.report_schema_version,
            report_policy_digest_blake3: self.report_policy_digest_blake3.clone(),
            report_digest_blake3: self.report_digest_blake3.clone(),
            report_self_digest_valid: self.report_self_digest_valid,
            policy_overview: self.policy_overview.clone(),
            utilization: self.utilization,
            domain_stats: self.domain_stats.clone(),
            extension_stats: self.extension_stats.clone(),
            audited_paths: self.audited_paths.clone(),
            violations,
            integrity_alerts,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash(
            self.summary.total_report_violations,
            self.summary.report_verdict,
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
            "Mod Sandbox Quota & Security Audit Summary ({})",
            self.summary.panel_verdict.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "mod: {} kind={} preset={} report_digest={} (self_valid={})",
            self.mod_id,
            self.package_kind.as_str(),
            self.policy_preset.as_str(),
            self.report_digest_blake3,
            self.report_self_digest_valid
        );
        let _ = writeln!(
            out,
            "utilization: files={}/{} ({}bps) bytes={}/{} ({}bps) largest={}/{} ({}bps) depth={}/{} overrides={} ({}/{}bps)",
            self.utilization.file_count,
            self.utilization.max_file_count,
            self.utilization.file_count_bps,
            self.utilization.total_bytes,
            self.utilization.max_total_bytes,
            self.utilization.total_bytes_bps,
            self.utilization.largest_file_bytes,
            self.utilization.max_single_file_bytes,
            self.utilization.largest_file_bps,
            self.utilization.max_observed_path_depth,
            self.utilization.max_allowed_path_depth,
            self.utilization.override_entry_count,
            self.utilization.override_ratio_bps,
            self.utilization.max_override_ratio_bps
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for alert in &self.integrity_alerts {
            let _ = writeln!(
                out,
                "integrity_alert [{}] {} ({}): {}",
                alert.severity.as_str(),
                alert.alert_id,
                alert.kind.as_str(),
                alert.message
            );
        }
        for violation in &self.violations {
            let _ = writeln!(
                out,
                "violation [{}] {} ({}/{}) path={}: {}",
                violation.panel_severity.as_str(),
                violation.entry_id,
                violation.category.as_str(),
                violation.kind.as_str(),
                violation.path.as_deref().unwrap_or("<package>"),
                violation.detail
            );
        }
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported mod sandbox quota panel schema_version {} (expected {})",
                    self.schema_version, MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "mod sandbox quota panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_hash(
        &mut self,
        total_report_violations: usize,
        report_verdict: ModSandboxAuditVerdict,
    ) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            ModSandboxQuotaSeverity::Info,
            ModSandboxQuotaSeverity::Warning,
            ModSandboxQuotaSeverity::Error,
            ModSandboxQuotaSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut violation_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<ModSandboxQuotaSeverity> = None;

        let mut warning_violation_count = 0_usize;
        let mut blocking_violation_count = 0_usize;
        let mut has_security_block = false;
        let mut has_quota_block = false;
        let mut penalty = 0_u32;

        for v in &self.violations {
            *severity_counts
                .entry(String::from(v.panel_severity.as_str()))
                .or_insert(0) += 1;
            *category_counts
                .entry(String::from(v.category.as_str()))
                .or_insert(0) += 1;
            *violation_kind_counts
                .entry(String::from(v.kind.as_str()))
                .or_insert(0) += 1;

            highest_severity = Some(match highest_severity {
                Some(cur) if cur >= v.panel_severity => cur,
                _ => v.panel_severity,
            });

            if v.is_blocking {
                blocking_violation_count += 1;
                if v.category.is_security_boundary() {
                    has_security_block = true;
                } else {
                    has_quota_block = true;
                }
            } else {
                warning_violation_count += 1;
            }

            let delta_penalty = match v.panel_severity {
                ModSandboxQuotaSeverity::Critical => 350_u32,
                ModSandboxQuotaSeverity::Error => 200_u32,
                ModSandboxQuotaSeverity::Warning => 75_u32,
                ModSandboxQuotaSeverity::Info => 0_u32,
            };
            penalty = penalty.saturating_add(delta_penalty);
        }

        let mut blocking_integrity_alert_count = 0_usize;
        let mut has_tamper_block = !self.report_self_digest_valid;

        for alert in &self.integrity_alerts {
            *severity_counts
                .entry(String::from(alert.severity.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(cur) if cur >= alert.severity => cur,
                _ => alert.severity,
            });
            if alert.is_blocking {
                blocking_integrity_alert_count += 1;
            }
            if matches!(
                alert.kind,
                ModSandboxIntegrityAlertKind::ReportDigestTampered
                    | ModSandboxIntegrityAlertKind::PolicyDigestMismatch
                    | ModSandboxIntegrityAlertKind::ReportStatsMismatch
            ) {
                has_tamper_block = true;
            }
            let alert_penalty = match alert.severity {
                ModSandboxQuotaSeverity::Critical => 400_u32,
                ModSandboxQuotaSeverity::Error => 250_u32,
                ModSandboxQuotaSeverity::Warning => 75_u32,
                ModSandboxQuotaSeverity::Info => 0_u32,
            };
            penalty = penalty.saturating_add(alert_penalty);
        }

        let policy_digest_matched = self
            .policy_overview
            .as_ref()
            .map(|p| p.matches_report_policy_digest);
        if policy_digest_matched == Some(false) {
            has_tamper_block = true;
        }

        let panel_verdict = if has_tamper_block || blocking_integrity_alert_count > 0 {
            ModSandboxQuotaVerdict::BlockedTampered
        } else if has_security_block {
            ModSandboxQuotaVerdict::BlockedSecurity
        } else if has_quota_block {
            ModSandboxQuotaVerdict::BlockedQuota
        } else if warning_violation_count > 0 {
            ModSandboxQuotaVerdict::Warn
        } else {
            ModSandboxQuotaVerdict::Pass
        };

        let health_score_permille = 1000_u32.saturating_sub(penalty.min(1000));
        let risk_score_permille = 1000_u32.saturating_sub(health_score_permille);
        let can_admit = panel_verdict.is_allowed();

        let one_line_summary = format!(
            "verdict={} report_verdict={} kind={} preset={} health={}permille files={}/{} bytes={}/{} violations={} (blocking={}, warn={}) integrity_alerts={}",
            panel_verdict.as_str(),
            report_verdict.as_str(),
            self.package_kind.as_str(),
            self.policy_preset.as_str(),
            health_score_permille,
            self.utilization.file_count,
            self.utilization.max_file_count,
            self.utilization.total_bytes,
            self.utilization.max_total_bytes,
            self.violations.len(),
            blocking_violation_count,
            warning_violation_count,
            self.integrity_alerts.len(),
        );

        self.summary = ModSandboxQuotaSummary {
            total_audited_paths: self.audited_paths.len(),
            total_report_violations,
            displayed_violation_count: self.violations.len(),
            warning_violation_count,
            blocking_violation_count,
            integrity_alert_count: self.integrity_alerts.len(),
            blocking_integrity_alert_count,
            severity_counts,
            category_counts,
            violation_kind_counts,
            highest_severity,
            health_score_permille,
            risk_score_permille,
            report_verdict,
            panel_verdict,
            can_admit,
            report_self_digest_valid: self.report_self_digest_valid,
            policy_digest_matched,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic Mod asset package resource quota and sandbox security inspection panel.
///
/// Supports both stateless one-shot projection ([`Self::project`], [`Self::audit_and_project`])
/// and stateful inspection with retained policy/filter configuration and canonical RON/JSON export.
#[derive(Debug, Clone)]
pub struct ModSandboxQuotaPanel {
    bundle_label: Option<String>,
    report: ModSandboxAuditReport,
    policy: Option<ModSandboxQuotaPolicy>,
    filter: ModSandboxQuotaFilter,
    latest_snapshot: ModSandboxQuotaPanelSnapshot,
}

impl ModSandboxQuotaPanel {
    /// Performs a stateless deterministic projection from [`ModSandboxQuotaPanelInput`].
    #[must_use]
    pub fn project(input: &ModSandboxQuotaPanelInput<'_>) -> ModSandboxQuotaPanelSnapshot {
        project_snapshot_impl(input)
    }

    /// Evaluates `input` against `policy` using [`audit_mod_sandbox_quota`] and projects the
    /// resulting [`ModSandboxQuotaPanelSnapshot`] in one step.
    ///
    /// # Errors
    /// Returns [`ModSandboxQuotaError`] if `policy` fails validation.
    pub fn audit_and_project(
        input: &ModAuditPackageInput,
        policy: &ModSandboxQuotaPolicy,
        bundle_label: Option<String>,
    ) -> Result<ModSandboxQuotaPanelSnapshot, ModSandboxQuotaError> {
        let report = audit_mod_sandbox_quota(input, policy)?;
        let mut panel_input = ModSandboxQuotaPanelInput::new(&report).with_policy(policy);
        if let Some(label) = bundle_label {
            panel_input = panel_input.with_bundle_label(label);
        }
        Ok(Self::project(&panel_input))
    }

    /// Creates a new stateful panel from a [`ModSandboxAuditReport`].
    #[must_use]
    pub fn new(report: ModSandboxAuditReport) -> Self {
        let input = ModSandboxQuotaPanelInput::new(&report);
        let latest_snapshot = Self::project(&input);
        Self {
            bundle_label: None,
            report,
            policy: None,
            filter: ModSandboxQuotaFilter::default(),
            latest_snapshot,
        }
    }

    /// Creates a stateful panel initialized from a [`ModSandboxQuotaPanelInput`].
    #[must_use]
    pub fn from_input(input: &ModSandboxQuotaPanelInput<'_>) -> Self {
        let latest_snapshot = Self::project(input);
        Self {
            bundle_label: input.bundle_label.clone(),
            report: input.report.clone(),
            policy: input.policy.cloned(),
            filter: ModSandboxQuotaFilter::default(),
            latest_snapshot,
        }
    }

    /// Runs an audit on `input` with `policy` and initializes a stateful panel.
    ///
    /// # Errors
    /// Returns [`ModSandboxQuotaError`] if `policy` fails validation.
    pub fn from_audit(
        input: &ModAuditPackageInput,
        policy: ModSandboxQuotaPolicy,
        bundle_label: Option<String>,
    ) -> Result<Self, ModSandboxQuotaError> {
        let report = audit_mod_sandbox_quota(input, &policy)?;
        let mut panel_input = ModSandboxQuotaPanelInput::new(&report).with_policy(&policy);
        if let Some(label) = bundle_label.clone() {
            panel_input = panel_input.with_bundle_label(label);
        }
        let latest_snapshot = Self::project(&panel_input);
        Ok(Self {
            bundle_label,
            report,
            policy: Some(policy),
            filter: ModSandboxQuotaFilter::default(),
            latest_snapshot,
        })
    }

    /// Sets the bundle label and recomputes the snapshot.
    pub fn set_bundle_label(&mut self, label: Option<String>) {
        self.bundle_label = label;
        self.refresh();
    }

    /// Replaces the inspected [`ModSandboxAuditReport`] and recomputes the snapshot.
    pub fn update_report(&mut self, report: ModSandboxAuditReport) {
        self.report = report;
        self.refresh();
    }

    /// Replaces the attached [`ModSandboxQuotaPolicy`] and recomputes the snapshot.
    pub fn update_policy(&mut self, policy: Option<ModSandboxQuotaPolicy>) {
        self.policy = policy;
        self.refresh();
    }

    /// Recomputes the internal unfiltered snapshot deterministically.
    pub fn refresh(&mut self) {
        let input = ModSandboxQuotaPanelInput {
            bundle_label: self.bundle_label.clone(),
            report: &self.report,
            policy: self.policy.as_ref(),
        };
        self.latest_snapshot = Self::project(&input);
    }

    /// Returns the latest unfiltered panel snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &ModSandboxQuotaPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the currently configured filter.
    #[must_use]
    pub const fn filter(&self) -> &ModSandboxQuotaFilter {
        &self.filter
    }

    /// Sets the active filter used by [`Self::active_snapshot`].
    pub fn set_filter(&mut self, filter: ModSandboxQuotaFilter) {
        self.filter = filter;
    }

    /// Resets the active filter to its empty default.
    pub fn clear_filter(&mut self) {
        self.filter = ModSandboxQuotaFilter::default();
    }

    /// Returns a filtered and sorted snapshot using the provided `filter`.
    #[must_use]
    pub fn filtered_snapshot(
        &self,
        filter: &ModSandboxQuotaFilter,
    ) -> ModSandboxQuotaPanelSnapshot {
        self.latest_snapshot.filtered(filter)
    }

    /// Returns a snapshot with the panel's active [`ModSandboxQuotaFilter`] applied.
    #[must_use]
    pub fn active_snapshot(&self) -> ModSandboxQuotaPanelSnapshot {
        self.latest_snapshot.filtered(&self.filter)
    }

    /// Returns the admission gate verdict of the unfiltered snapshot.
    #[must_use]
    pub const fn panel_verdict(&self) -> ModSandboxQuotaVerdict {
        self.latest_snapshot.summary.panel_verdict
    }

    /// Returns `true` when the Mod package is allowed to load.
    #[must_use]
    pub const fn can_admit(&self) -> bool {
        self.latest_snapshot.summary.can_admit
    }

    /// Returns `true` when the underlying audit report's self-digest verified cleanly.
    #[must_use]
    pub const fn report_self_digest_valid(&self) -> bool {
        self.latest_snapshot.report_self_digest_valid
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

fn project_snapshot_impl(input: &ModSandboxQuotaPanelInput<'_>) -> ModSandboxQuotaPanelSnapshot {
    let report = input.report;
    let report_self_digest_valid = report.verify_self_digest();
    let mut alert_map: BTreeMap<String, ModSandboxQuotaAlert> = BTreeMap::new();

    if report.schema_version != MOD_SANDBOX_QUOTA_SCHEMA_VERSION {
        insert_alert(
            &mut alert_map,
            ModSandboxQuotaAlert {
                alert_id: build_alert_id(
                    ModSandboxIntegrityAlertKind::UnsupportedSchemaVersion,
                    "<report>",
                ),
                severity: ModSandboxIntegrityAlertKind::UnsupportedSchemaVersion.default_severity(),
                kind: ModSandboxIntegrityAlertKind::UnsupportedSchemaVersion,
                is_blocking: true,
                expected: Some(MOD_SANDBOX_QUOTA_SCHEMA_VERSION.to_string()),
                actual: Some(report.schema_version.to_string()),
                message: format!(
                    "unsupported mod sandbox audit report schema_version {} (expected {})",
                    report.schema_version, MOD_SANDBOX_QUOTA_SCHEMA_VERSION
                ),
            },
        );
    }

    if !report_self_digest_valid {
        let mut scratch = Vec::with_capacity(512);
        let computed = encode_lower_hex(&report.compute_digest_blake3_into(&mut scratch));
        insert_alert(
            &mut alert_map,
            ModSandboxQuotaAlert {
                alert_id: build_alert_id(
                    ModSandboxIntegrityAlertKind::ReportDigestTampered,
                    "<report>",
                ),
                severity: ModSandboxIntegrityAlertKind::ReportDigestTampered.default_severity(),
                kind: ModSandboxIntegrityAlertKind::ReportDigestTampered,
                is_blocking: true,
                expected: Some(report.report_digest_hex()),
                actual: Some(computed.clone()),
                message: format!(
                    "sandbox audit report BLAKE3 self-digest mismatch: recorded {}, computed {}",
                    report.report_digest_hex(),
                    computed
                ),
            },
        );
    }

    // Verify internal report counters & verdict consistency against `report.violations`.
    let mut expected_violation_counts: BTreeMap<ModSandboxViolationKind, u64> = BTreeMap::new();
    let mut expected_warnings = 0_u64;
    let mut expected_blocks = 0_u64;
    for violation in &report.violations {
        *expected_violation_counts.entry(violation.kind).or_insert(0) += 1;
        match violation.severity {
            ModSandboxAuditSeverity::Warning => expected_warnings += 1,
            ModSandboxAuditSeverity::Block => expected_blocks += 1,
        }
    }
    let expected_verdict = if expected_blocks > 0 {
        ModSandboxAuditVerdict::Block
    } else if expected_warnings > 0 {
        ModSandboxAuditVerdict::Warn
    } else {
        ModSandboxAuditVerdict::Pass
    };
    if report.warning_count != expected_warnings
        || report.block_count != expected_blocks
        || report.verdict != expected_verdict
        || report.violation_counts != expected_violation_counts
    {
        insert_alert(
            &mut alert_map,
            ModSandboxQuotaAlert {
                alert_id: build_alert_id(
                    ModSandboxIntegrityAlertKind::ReportStatsMismatch,
                    "<stats>",
                ),
                severity: ModSandboxIntegrityAlertKind::ReportStatsMismatch.default_severity(),
                kind: ModSandboxIntegrityAlertKind::ReportStatsMismatch,
                is_blocking: true,
                expected: Some(format!(
                    "verdict={},warn={expected_warnings},block={expected_blocks}",
                    expected_verdict.as_str()
                )),
                actual: Some(format!(
                    "verdict={},warn={},block={}",
                    report.verdict.as_str(),
                    report.warning_count,
                    report.block_count
                )),
                message: String::from(
                    "sandbox audit report embedded counters or verdict disagree with its violations list",
                ),
            },
        );
    }

    let policy_overview = input.policy.map(|raw_policy| {
        let canonical = raw_policy.canonicalized();
        if let Err(err) = canonical.validate() {
            insert_alert(
                &mut alert_map,
                ModSandboxQuotaAlert {
                    alert_id: build_alert_id(
                        ModSandboxIntegrityAlertKind::InvalidPolicy,
                        "<policy>",
                    ),
                    severity: ModSandboxIntegrityAlertKind::InvalidPolicy.default_severity(),
                    kind: ModSandboxIntegrityAlertKind::InvalidPolicy,
                    is_blocking: true,
                    expected: Some(String::from("valid ModSandboxQuotaPolicy")),
                    actual: Some(err.to_string()),
                    message: format!("attached sandbox quota policy failed validation: {err}"),
                },
            );
        }
        let policy_digest = canonical.compute_digest_blake3();
        let policy_digest_hex = encode_lower_hex(&policy_digest);
        let matches_report_policy_digest = policy_digest == report.policy_digest_blake3;
        if !matches_report_policy_digest {
            insert_alert(
                &mut alert_map,
                ModSandboxQuotaAlert {
                    alert_id: build_alert_id(
                        ModSandboxIntegrityAlertKind::PolicyDigestMismatch,
                        "<policy>",
                    ),
                    severity: ModSandboxIntegrityAlertKind::PolicyDigestMismatch.default_severity(),
                    kind: ModSandboxIntegrityAlertKind::PolicyDigestMismatch,
                    is_blocking: true,
                    expected: Some(report.policy_digest_hex()),
                    actual: Some(policy_digest_hex.clone()),
                    message: format!(
                        "attached policy digest {policy_digest_hex} does not match report policy_digest_blake3 {}",
                        report.policy_digest_hex()
                    ),
                },
            );
        }

        ModSandboxPolicyOverview {
            schema_version: canonical.schema_version,
            preset: canonical.preset,
            policy_digest_blake3: policy_digest_hex,
            matches_report_policy_digest,
            max_file_count: canonical.max_file_count,
            max_total_bytes: canonical.max_total_bytes,
            max_single_file_bytes: canonical.max_single_file_bytes,
            max_path_depth: canonical.max_path_depth,
            max_override_ratio_bps: canonical.max_override_ratio_bps,
            warning_threshold_bps: canonical.warning_threshold_bps,
            require_content_digest: canonical.require_content_digest,
            allowed_extension_count: canonical.allowed_extensions.len(),
            denied_extension_count: canonical.denied_extensions.len(),
            allowed_mount_prefix_count: canonical.allowed_mount_prefixes.len(),
            denied_mount_prefix_count: canonical.denied_mount_prefixes.len(),
            allowed_mount_domain_count: canonical.allowed_mount_domains.len(),
            denied_mount_domain_count: canonical.denied_mount_domains.len(),
        }
    });

    let warning_threshold_bps = policy_overview
        .as_ref()
        .map(|p| p.warning_threshold_bps)
        .unwrap_or_else(|| default_warning_threshold_for_preset(report.policy_preset));

    let utilization = project_utilization(&report.utilization, warning_threshold_bps);

    // Build deterministic domain stats (union of keys from domain_file_counts and domain_total_bytes).
    let mut all_domains: BTreeSet<&str> = BTreeSet::new();
    for key in report.domain_file_counts.keys() {
        all_domains.insert(key.as_str());
    }
    for key in report.domain_total_bytes.keys() {
        all_domains.insert(key.as_str());
    }
    let domain_stats: Vec<ModSandboxDomainStatEntry> = all_domains
        .into_iter()
        .map(|domain| ModSandboxDomainStatEntry {
            domain: domain.to_owned(),
            file_count: report.domain_file_counts.get(domain).copied().unwrap_or(0),
            total_bytes: report.domain_total_bytes.get(domain).copied().unwrap_or(0),
        })
        .collect();

    let extension_stats: Vec<ModSandboxExtensionStatEntry> = report
        .extension_file_counts
        .iter()
        .map(|(ext, count)| ModSandboxExtensionStatEntry {
            extension: ext.clone(),
            file_count: *count,
        })
        .collect();

    let audited_paths: Vec<String> = report.audited_paths.iter().cloned().collect();

    // Canonicalize violation ordering before assigning ordinals so cross-order inputs are identical.
    let mut canonical_violations: Vec<&ModSandboxViolation> = report.violations.iter().collect();
    canonical_violations.sort();

    let mut key_ordinals: BTreeMap<(ModSandboxViolationKind, Option<String>), usize> =
        BTreeMap::new();
    let mut violations = Vec::with_capacity(canonical_violations.len());
    for violation in canonical_violations {
        let ordinal_key = (violation.kind, violation.path.clone());
        let ordinal = key_ordinals.entry(ordinal_key).or_insert(0);
        let current_ord = *ordinal;
        *ordinal += 1;

        let category = classify_violation_category(violation.kind);
        let panel_severity = classify_violation_severity(violation.kind, violation.severity);
        let domain = violation
            .path
            .as_deref()
            .map(extract_domain)
            .filter(|d| !d.is_empty());
        let extension = violation
            .path
            .as_deref()
            .map(extract_lowercase_extension)
            .filter(|e| !e.is_empty());
        let subject = violation.path.as_deref().unwrap_or("<package>");
        let entry_id = format!("{}:{subject}#{current_ord}", violation.kind.as_str());

        violations.push(ModSandboxQuotaViolationEntry {
            entry_id,
            kind: violation.kind,
            category,
            asset_severity: violation.severity,
            panel_severity,
            path: violation.path.clone(),
            domain,
            extension,
            is_blocking: panel_severity.is_blocking(),
            detail: violation.detail.clone(),
        });
    }

    sort_violations(
        &mut violations,
        ModSandboxQuotaSortOrder::SeverityDescending,
    );
    let mut integrity_alerts: Vec<ModSandboxQuotaAlert> = alert_map.into_values().collect();
    sort_integrity_alerts(&mut integrity_alerts);

    let mut snapshot = ModSandboxQuotaPanelSnapshot {
        schema_version: MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION,
        bundle_label: input
            .bundle_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        mod_id: report.mod_id.clone(),
        package_kind: report.package_kind,
        policy_preset: report.policy_preset,
        report_schema_version: report.schema_version,
        report_policy_digest_blake3: report.policy_digest_hex(),
        report_digest_blake3: report.report_digest_hex(),
        report_self_digest_valid,
        policy_overview,
        utilization,
        domain_stats,
        extension_stats,
        audited_paths,
        violations,
        integrity_alerts,
        summary: ModSandboxQuotaSummary {
            total_audited_paths: 0,
            total_report_violations: report.violations.len(),
            displayed_violation_count: 0,
            warning_violation_count: 0,
            blocking_violation_count: 0,
            integrity_alert_count: 0,
            blocking_integrity_alert_count: 0,
            severity_counts: BTreeMap::new(),
            category_counts: BTreeMap::new(),
            violation_kind_counts: BTreeMap::new(),
            highest_severity: None,
            health_score_permille: 1000,
            risk_score_permille: 0,
            report_verdict: report.verdict,
            panel_verdict: ModSandboxQuotaVerdict::Pass,
            can_admit: true,
            report_self_digest_valid,
            policy_digest_matched: None,
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summary_and_hash(report.violations.len(), report.verdict);
    snapshot
}

fn default_warning_threshold_for_preset(preset: ModSandboxQuotaPreset) -> u32 {
    match preset {
        ModSandboxQuotaPreset::Strict => 8_000,
        ModSandboxQuotaPreset::Standard | ModSandboxQuotaPreset::Custom => 8_500,
        ModSandboxQuotaPreset::Permissive => 9_000,
    }
}

fn grade_metric_status(
    used: u64,
    limit: u64,
    ratio_bps: u32,
    warning_threshold_bps: u32,
) -> ModSandboxMetricStatus {
    if used > limit {
        ModSandboxMetricStatus::Exceeded
    } else if warning_threshold_bps > 0 && ratio_bps >= warning_threshold_bps {
        ModSandboxMetricStatus::Warning
    } else {
        ModSandboxMetricStatus::Healthy
    }
}

fn project_utilization(
    u: &ModSandboxUtilization,
    warning_threshold_bps: u32,
) -> ModSandboxQuotaUtilizationView {
    let file_count_status = grade_metric_status(
        u.file_count,
        u.max_file_count,
        u.file_count_bps,
        warning_threshold_bps,
    );
    let total_bytes_status = grade_metric_status(
        u.total_bytes,
        u.max_total_bytes,
        u.total_bytes_bps,
        warning_threshold_bps,
    );
    let largest_file_status = grade_metric_status(
        u.largest_file_bytes,
        u.max_single_file_bytes,
        u.largest_file_bps,
        warning_threshold_bps,
    );
    let path_depth_status = if u.max_observed_path_depth > u.max_allowed_path_depth {
        ModSandboxMetricStatus::Exceeded
    } else {
        ModSandboxMetricStatus::Healthy
    };
    let override_ratio_status = if u.override_ratio_bps > u.max_override_ratio_bps {
        ModSandboxMetricStatus::Exceeded
    } else if u.max_override_ratio_bps > 0
        && warning_threshold_bps > 0
        && u.override_entry_count > 0
    {
        let budget_bps = u128::from(u.override_ratio_bps).saturating_mul(10_000)
            / u128::from(u.max_override_ratio_bps);
        if budget_bps >= u128::from(warning_threshold_bps) {
            ModSandboxMetricStatus::Warning
        } else {
            ModSandboxMetricStatus::Healthy
        }
    } else {
        ModSandboxMetricStatus::Healthy
    };

    let peak_utilization_bps = u
        .file_count_bps
        .max(u.total_bytes_bps)
        .max(u.largest_file_bps);

    ModSandboxQuotaUtilizationView {
        file_count: u.file_count,
        max_file_count: u.max_file_count,
        file_count_bps: u.file_count_bps,
        file_count_status,
        total_bytes: u.total_bytes,
        max_total_bytes: u.max_total_bytes,
        total_bytes_bps: u.total_bytes_bps,
        total_bytes_status,
        largest_file_bytes: u.largest_file_bytes,
        max_single_file_bytes: u.max_single_file_bytes,
        largest_file_bps: u.largest_file_bps,
        largest_file_status,
        max_observed_path_depth: u.max_observed_path_depth,
        max_allowed_path_depth: u.max_allowed_path_depth,
        path_depth_status,
        override_entry_count: u.override_entry_count,
        override_ratio_bps: u.override_ratio_bps,
        max_override_ratio_bps: u.max_override_ratio_bps,
        override_ratio_status,
        peak_utilization_bps,
    }
}

fn insert_alert(
    alert_map: &mut BTreeMap<String, ModSandboxQuotaAlert>,
    alert: ModSandboxQuotaAlert,
) {
    alert_map.insert(alert.alert_id.clone(), alert);
}

fn build_alert_id(kind: ModSandboxIntegrityAlertKind, subject: &str) -> String {
    format!("{}:{subject}", kind.as_str())
}

fn extract_domain(virtual_path: &str) -> String {
    virtual_path
        .split_once('/')
        .map_or_else(String::new, |(prefix, _)| prefix.to_owned())
}

fn extract_lowercase_extension(virtual_path: &str) -> String {
    let file_name = virtual_path.rsplit('/').next().unwrap_or(virtual_path);
    match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn sort_violations(
    violations: &mut [ModSandboxQuotaViolationEntry],
    order: ModSandboxQuotaSortOrder,
) {
    violations.sort_by(|left, right| {
        let primary = match order {
            ModSandboxQuotaSortOrder::SeverityDescending => right
                .panel_severity
                .rank()
                .cmp(&left.panel_severity.rank())
                .then_with(|| left.category.tag().cmp(&right.category.tag()))
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.path.cmp(&right.path)),
            ModSandboxQuotaSortOrder::PathAscending => left
                .path
                .cmp(&right.path)
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.kind.cmp(&right.kind)),
            ModSandboxQuotaSortOrder::CategoryThenKind => left
                .category
                .tag()
                .cmp(&right.category.tag())
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.path.cmp(&right.path)),
            ModSandboxQuotaSortOrder::KindAscending => left
                .kind
                .cmp(&right.kind)
                .then_with(|| left.path.cmp(&right.path)),
        };
        if primary != Ordering::Equal {
            return primary;
        }
        left.entry_id
            .cmp(&right.entry_id)
            .then_with(|| left.detail.cmp(&right.detail))
    });
}

fn sort_integrity_alerts(alerts: &mut [ModSandboxQuotaAlert]) {
    alerts.sort_by(|left, right| {
        right
            .severity
            .rank()
            .cmp(&left.severity.rank())
            .then_with(|| left.kind.tag().cmp(&right.kind.tag()))
            .then_with(|| left.alert_id.cmp(&right.alert_id))
            .then_with(|| left.message.cmp(&right.message))
    });
}

fn encode_snapshot_canonical_bytes_into(
    snapshot: &ModSandboxQuotaPanelSnapshot,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(MOD_SANDBOX_QUOTA_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_opt_str(out, snapshot.bundle_label.as_deref());
    encode_str(out, snapshot.mod_id.as_str());
    encode_str(out, snapshot.package_kind.as_str());
    encode_str(out, snapshot.policy_preset.as_str());
    encode_u32(out, snapshot.report_schema_version);
    encode_str(out, &snapshot.report_policy_digest_blake3);
    encode_str(out, &snapshot.report_digest_blake3);
    encode_bool(out, snapshot.report_self_digest_valid);

    match &snapshot.policy_overview {
        Some(policy) => {
            out.push(1);
            encode_u32(out, policy.schema_version);
            encode_str(out, policy.preset.as_str());
            encode_str(out, &policy.policy_digest_blake3);
            encode_bool(out, policy.matches_report_policy_digest);
            encode_u64(out, policy.max_file_count);
            encode_u64(out, policy.max_total_bytes);
            encode_u64(out, policy.max_single_file_bytes);
            encode_u32(out, policy.max_path_depth);
            encode_u32(out, policy.max_override_ratio_bps);
            encode_u32(out, policy.warning_threshold_bps);
            encode_bool(out, policy.require_content_digest);
            encode_len(out, policy.allowed_extension_count);
            encode_len(out, policy.denied_extension_count);
            encode_len(out, policy.allowed_mount_prefix_count);
            encode_len(out, policy.denied_mount_prefix_count);
            encode_len(out, policy.allowed_mount_domain_count);
            encode_len(out, policy.denied_mount_domain_count);
        }
        None => out.push(0),
    }

    let u = &snapshot.utilization;
    encode_u64(out, u.file_count);
    encode_u64(out, u.max_file_count);
    encode_u32(out, u.file_count_bps);
    out.push(u.file_count_status.tag());
    encode_u64(out, u.total_bytes);
    encode_u64(out, u.max_total_bytes);
    encode_u32(out, u.total_bytes_bps);
    out.push(u.total_bytes_status.tag());
    encode_u64(out, u.largest_file_bytes);
    encode_u64(out, u.max_single_file_bytes);
    encode_u32(out, u.largest_file_bps);
    out.push(u.largest_file_status.tag());
    encode_u32(out, u.max_observed_path_depth);
    encode_u32(out, u.max_allowed_path_depth);
    out.push(u.path_depth_status.tag());
    encode_u64(out, u.override_entry_count);
    encode_u32(out, u.override_ratio_bps);
    encode_u32(out, u.max_override_ratio_bps);
    out.push(u.override_ratio_status.tag());
    encode_u32(out, u.peak_utilization_bps);

    encode_len(out, snapshot.domain_stats.len());
    for entry in &snapshot.domain_stats {
        encode_str(out, &entry.domain);
        encode_u64(out, entry.file_count);
        encode_u64(out, entry.total_bytes);
    }

    encode_len(out, snapshot.extension_stats.len());
    for entry in &snapshot.extension_stats {
        encode_str(out, &entry.extension);
        encode_u64(out, entry.file_count);
    }

    encode_len(out, snapshot.audited_paths.len());
    for path in &snapshot.audited_paths {
        encode_str(out, path);
    }

    encode_len(out, snapshot.violations.len());
    for v in &snapshot.violations {
        encode_str(out, &v.entry_id);
        encode_str(out, v.kind.as_str());
        out.push(v.category.tag());
        encode_str(out, v.asset_severity.as_str());
        out.push(v.panel_severity.tag());
        encode_opt_str(out, v.path.as_deref());
        encode_opt_str(out, v.domain.as_deref());
        encode_opt_str(out, v.extension.as_deref());
        encode_bool(out, v.is_blocking);
        encode_str(out, &v.detail);
    }

    encode_len(out, snapshot.integrity_alerts.len());
    for alert in &snapshot.integrity_alerts {
        encode_str(out, &alert.alert_id);
        out.push(alert.severity.tag());
        out.push(alert.kind.tag());
        encode_bool(out, alert.is_blocking);
        encode_opt_str(out, alert.expected.as_deref());
        encode_opt_str(out, alert.actual.as_deref());
        encode_str(out, &alert.message);
    }

    let s = &snapshot.summary;
    encode_len(out, s.total_audited_paths);
    encode_len(out, s.total_report_violations);
    encode_len(out, s.displayed_violation_count);
    encode_len(out, s.warning_violation_count);
    encode_len(out, s.blocking_violation_count);
    encode_len(out, s.integrity_alert_count);
    encode_len(out, s.blocking_integrity_alert_count);
    encode_str_usize_map(out, &s.severity_counts);
    encode_str_usize_map(out, &s.category_counts);
    encode_str_usize_map(out, &s.violation_kind_counts);
    encode_opt_u8(out, s.highest_severity.map(ModSandboxQuotaSeverity::tag));
    encode_u32(out, s.health_score_permille);
    encode_u32(out, s.risk_score_permille);
    encode_str(out, s.report_verdict.as_str());
    out.push(s.panel_verdict.tag());
    encode_bool(out, s.can_admit);
    encode_bool(out, s.report_self_digest_valid);
    encode_opt_bool(out, s.policy_digest_matched);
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
    use unbound_engine_assets::{ModAuditAssetEntry, ModDeltaEntryAction};

    use super::*;

    fn id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn valid_digest() -> String {
        "a".repeat(64)
    }

    #[test]
    fn clean_strict_full_bundle_projects_pass_and_verifies_digest() {
        let policy = ModSandboxQuotaPolicy::strict();
        let pkg = ModAuditPackageInput::full_bundle(
            id("community.armory"),
            vec![
                ModAuditAssetEntry::new("data/weapons.ron", 4096)
                    .with_content_blake3_hex(valid_digest()),
                ModAuditAssetEntry::new("textures/sword.png", 16_384)
                    .with_content_blake3_hex(valid_digest()),
            ],
        );

        let snapshot = ModSandboxQuotaPanel::audit_and_project(
            &pkg,
            &policy,
            Some(String::from("armory-strict")),
        )
        .expect("audit and project");

        assert_eq!(
            snapshot.schema_version,
            MOD_SANDBOX_QUOTA_PANEL_SCHEMA_VERSION
        );
        assert_eq!(snapshot.package_kind, ModPackageKind::FullBundle);
        assert_eq!(snapshot.policy_preset, ModSandboxQuotaPreset::Strict);
        assert!(snapshot.report_self_digest_valid);
        assert_eq!(snapshot.summary.policy_digest_matched, Some(true));
        assert_eq!(snapshot.summary.panel_verdict, ModSandboxQuotaVerdict::Pass);
        assert!(snapshot.summary.can_admit);
        assert_eq!(snapshot.summary.health_score_permille, 1000);
        assert_eq!(snapshot.summary.risk_score_permille, 0);
        assert!(snapshot.violations.is_empty());
        assert!(snapshot.integrity_alerts.is_empty());
        assert!(snapshot.verify_self_digest());
    }

    #[test]
    fn delta_patch_remove_entry_does_not_require_digest_or_count_bytes() {
        let policy = ModSandboxQuotaPolicy::strict();
        let pkg = ModAuditPackageInput::delta_patch(
            id("community.armory"),
            vec![
                ModAuditAssetEntry::new("data/removed.ron", 99_999_999)
                    .with_mount_domain("mod_patch")
                    .with_delta_action(ModDeltaEntryAction::Remove),
                ModAuditAssetEntry::new("data/patched.ron", 2048)
                    .with_mount_domain("mod_patch")
                    .with_delta_action(ModDeltaEntryAction::Modify)
                    .with_content_blake3_hex(valid_digest()),
            ],
        );

        let snapshot =
            ModSandboxQuotaPanel::audit_and_project(&pkg, &policy, None).expect("delta audit");
        assert_eq!(snapshot.package_kind, ModPackageKind::DeltaPatch);
        assert_eq!(snapshot.utilization.total_bytes, 2048);
        assert_eq!(snapshot.summary.panel_verdict, ModSandboxQuotaVerdict::Pass);
        assert!(snapshot.summary.can_admit);
        assert!(snapshot.verify_self_digest());
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_reuse_are_byte_identical() {
        let policy = ModSandboxQuotaPolicy::standard();
        let pkg = ModAuditPackageInput::full_bundle(
            id("community.armory"),
            vec![ModAuditAssetEntry::new("data/weapons.ron", 1024)],
        );
        let snapshot =
            ModSandboxQuotaPanel::audit_and_project(&pkg, &policy, Some(String::from("rt")))
                .expect("audit");

        let ron_fresh = snapshot.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty-ron");
        snapshot
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_fresh, ron_buf);
        assert!(!ron_fresh.contains('\r'));
        assert!(ron_fresh.ends_with('\n'));
        assert_eq!(
            ModSandboxQuotaPanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron"),
            snapshot
        );

        let json_fresh = snapshot.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty-json");
        snapshot
            .to_canonical_json_into(&mut json_buf)
            .expect("json_into");
        assert_eq!(json_fresh, json_buf);
        assert!(!json_fresh.contains('\r'));
        assert!(json_fresh.ends_with('\n'));
        assert_eq!(
            ModSandboxQuotaPanelSnapshot::from_json_str(&json_fresh).expect("from_json"),
            snapshot
        );
    }
}
