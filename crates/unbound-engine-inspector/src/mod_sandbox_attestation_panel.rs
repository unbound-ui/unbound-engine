//! Deterministic Mod sandbox compliance attestation bundle and offline audit verification panel.
//!
//! Projects a [`ModSandboxAttestationBundle`] and its offline
//! [`ModSandboxAttestationVerificationReport`] (or evaluates [`verify_mod_sandbox_attestation`]
//! inline with [`ModSandboxAttestationVerifyOptions`]) into a strongly-typed
//! [`ModSandboxAttestationPanelSnapshot`]. Supports integrity/digest/epoch/compliance grading,
//! revocation list inspection, violation and diagnostic filtering, deterministic sorting,
//! baseline comparison diffs ([`ModSandboxAttestationPanelDiff`]), domain-separated BLAKE3
//! fingerprints, and read-only LF-only RON/JSON/text summary exports.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION, ModId, ModPackageKind, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnostic,
    ModSandboxAttestationDiagnosticKind, ModSandboxAttestationDiagnosticSeverity,
    ModSandboxAttestationVerificationReport, ModSandboxAttestationVerifyOptions,
    ModSandboxAuditSeverity, ModSandboxAuditVerdict, ModSandboxQuotaPreset,
    ModSandboxRevocationList, ModSandboxUtilization, ModSandboxViolation, ModSandboxViolationKind,
    verify_mod_sandbox_attestation,
};

use crate::error::InspectorError;

/// Schema version for serialized [`ModSandboxAttestationPanelSnapshot`] documents.
pub const MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModSandboxAttestationPanelSnapshot`] BLAKE3 state digests.
pub const MOD_SANDBOX_ATTESTATION_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-sandbox-attestation-panel:v1\0";

/// Domain separation prefix for [`ModSandboxAttestationPanelDiff`] BLAKE3 digests.
pub const MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-sandbox-attestation-diff:v1\0";

/// Panel-level severity grading for attestation diagnostics and sandbox violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationPanelSeverity {
    /// Informational note.
    Info,
    /// Non-blocking warning.
    Warning,
    /// Blocking compliance, schema, or epoch window failure.
    Error,
    /// Critical integrity tamper, digest mismatch, omitted blocker, or revocation hit.
    Critical,
}

impl ModSandboxAttestationPanelSeverity {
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

/// Logical category grouping [`ModSandboxAttestationDiagnosticKind`] entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationDiagnosticCategory {
    /// Schema version and canonical ordering checks.
    SchemaAndFormat,
    /// Self-digest, package digest, and audit report digest integrity checks.
    CryptographicIntegrity,
    /// Policy preset and policy digest compliance checks.
    PolicyCompliance,
    /// Attestation epoch validity window checks.
    ValidityWindow,
    /// Revocation list match hits.
    Revocation,
    /// Bundle verdict and blocker consistency checks.
    VerdictConsistency,
}

impl ModSandboxAttestationDiagnosticCategory {
    /// Returns the canonical snake_case label for this diagnostic category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaAndFormat => "schema_and_format",
            Self::CryptographicIntegrity => "cryptographic_integrity",
            Self::PolicyCompliance => "policy_compliance",
            Self::ValidityWindow => "validity_window",
            Self::Revocation => "revocation",
            Self::VerdictConsistency => "verdict_consistency",
        }
    }

    /// Returns `true` when this category indicates a security-critical trust boundary failure.
    #[must_use]
    pub const fn is_security_critical(self) -> bool {
        matches!(self, Self::CryptographicIntegrity | Self::Revocation)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::SchemaAndFormat => 0,
            Self::CryptographicIntegrity => 1,
            Self::PolicyCompliance => 2,
            Self::ValidityWindow => 3,
            Self::Revocation => 4,
            Self::VerdictConsistency => 5,
        }
    }
}

/// Classifies a [`ModSandboxAttestationDiagnosticKind`] into its
/// [`ModSandboxAttestationDiagnosticCategory`].
#[must_use]
pub const fn classify_attestation_diagnostic_category(
    kind: ModSandboxAttestationDiagnosticKind,
) -> ModSandboxAttestationDiagnosticCategory {
    match kind {
        ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion
        | ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering => {
            ModSandboxAttestationDiagnosticCategory::SchemaAndFormat
        }
        ModSandboxAttestationDiagnosticKind::SelfDigestTampered
        | ModSandboxAttestationDiagnosticKind::PackageDigestMismatch
        | ModSandboxAttestationDiagnosticKind::AuditReportMismatch => {
            ModSandboxAttestationDiagnosticCategory::CryptographicIntegrity
        }
        ModSandboxAttestationDiagnosticKind::PolicyDrift => {
            ModSandboxAttestationDiagnosticCategory::PolicyCompliance
        }
        ModSandboxAttestationDiagnosticKind::EpochWindowInverted
        | ModSandboxAttestationDiagnosticKind::NotYetValidEpoch
        | ModSandboxAttestationDiagnosticKind::ExpiredEpoch => {
            ModSandboxAttestationDiagnosticCategory::ValidityWindow
        }
        ModSandboxAttestationDiagnosticKind::RevocationHit => {
            ModSandboxAttestationDiagnosticCategory::Revocation
        }
        ModSandboxAttestationDiagnosticKind::BlockerOmitted
        | ModSandboxAttestationDiagnosticKind::VerdictBlocked
        | ModSandboxAttestationDiagnosticKind::VerdictHasWarnings => {
            ModSandboxAttestationDiagnosticCategory::VerdictConsistency
        }
    }
}

/// Classifies an attestation diagnostic kind and raw severity into a panel-level
/// [`ModSandboxAttestationPanelSeverity`].
#[must_use]
pub const fn classify_attestation_diagnostic_severity(
    kind: ModSandboxAttestationDiagnosticKind,
    raw_severity: ModSandboxAttestationDiagnosticSeverity,
) -> ModSandboxAttestationPanelSeverity {
    match raw_severity {
        ModSandboxAttestationDiagnosticSeverity::Info => ModSandboxAttestationPanelSeverity::Info,
        ModSandboxAttestationDiagnosticSeverity::Warning => {
            ModSandboxAttestationPanelSeverity::Warning
        }
        ModSandboxAttestationDiagnosticSeverity::Error => match kind {
            ModSandboxAttestationDiagnosticKind::SelfDigestTampered
            | ModSandboxAttestationDiagnosticKind::PackageDigestMismatch
            | ModSandboxAttestationDiagnosticKind::AuditReportMismatch
            | ModSandboxAttestationDiagnosticKind::BlockerOmitted
            | ModSandboxAttestationDiagnosticKind::RevocationHit => {
                ModSandboxAttestationPanelSeverity::Critical
            }
            ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion
            | ModSandboxAttestationDiagnosticKind::PolicyDrift
            | ModSandboxAttestationDiagnosticKind::EpochWindowInverted
            | ModSandboxAttestationDiagnosticKind::NotYetValidEpoch
            | ModSandboxAttestationDiagnosticKind::ExpiredEpoch
            | ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering
            | ModSandboxAttestationDiagnosticKind::VerdictBlocked
            | ModSandboxAttestationDiagnosticKind::VerdictHasWarnings => {
                ModSandboxAttestationPanelSeverity::Error
            }
        },
    }
}

/// Classifies a sandbox violation into a panel-level [`ModSandboxAttestationPanelSeverity`].
#[must_use]
pub const fn classify_attestation_violation_severity(
    kind: ModSandboxViolationKind,
    asset_severity: ModSandboxAuditSeverity,
) -> ModSandboxAttestationPanelSeverity {
    match asset_severity {
        ModSandboxAuditSeverity::Warning => ModSandboxAttestationPanelSeverity::Warning,
        ModSandboxAuditSeverity::Block => match kind {
            ModSandboxViolationKind::PathTraversalOrReserved
            | ModSandboxViolationKind::ForbiddenMountPrefix
            | ModSandboxViolationKind::DisallowedExtension
            | ModSandboxViolationKind::InvalidContentDigest => {
                ModSandboxAttestationPanelSeverity::Critical
            }
            ModSandboxViolationKind::FileCountQuotaExceeded
            | ModSandboxViolationKind::TotalBytesQuotaExceeded
            | ModSandboxViolationKind::OverrideRatioQuotaExceeded
            | ModSandboxViolationKind::SingleFileSizeExceeded
            | ModSandboxViolationKind::PathDepthExceeded
            | ModSandboxViolationKind::DuplicateCanonicalPath
            | ModSandboxViolationKind::QuotaWarningThresholdReached => {
                ModSandboxAttestationPanelSeverity::Error
            }
        },
    }
}

/// Attestation epoch validity window status relative to `current_epoch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationEpochStatus {
    /// `issued_epoch <= current_epoch <= valid_until_epoch`.
    Active,
    /// `current_epoch < issued_epoch`.
    NotYetValid,
    /// `current_epoch > valid_until_epoch`.
    Expired,
    /// `issued_epoch > valid_until_epoch`.
    InvertedWindow,
}

impl ModSandboxAttestationEpochStatus {
    /// Returns the canonical snake_case label for this epoch status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::NotYetValid => "not_yet_valid",
            Self::Expired => "expired",
            Self::InvertedWindow => "inverted_window",
        }
    }

    /// Returns `true` when the attestation is currently within its valid epoch window.
    #[must_use]
    pub const fn is_valid_at_epoch(self) -> bool {
        matches!(self, Self::Active)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::NotYetValid => 1,
            Self::Expired => 2,
            Self::InvertedWindow => 3,
        }
    }
}

/// Scope of a revocation list match hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationRevocationScope {
    /// Matched against `revoked_attestation_digests`.
    AttestationDigest,
    /// Matched against `revoked_package_digests`.
    PackageDigest,
    /// Matched against `revoked_mod_ids`.
    ModId,
    /// Matched against `revoked_issuers`.
    Issuer,
}

impl ModSandboxAttestationRevocationScope {
    /// Returns the canonical snake_case label for this revocation scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "attestation_digest",
            Self::PackageDigest => "package_digest",
            Self::ModId => "mod_id",
            Self::Issuer => "issuer",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AttestationDigest => 0,
            Self::PackageDigest => 1,
            Self::ModId => 2,
            Self::Issuer => 3,
        }
    }
}

/// Panel-level admission verdict derived from attestation integrity, revocation, epoch, and audit
/// compliance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationPanelVerdict {
    /// Attestation passed all integrity, revocation, epoch, and compliance checks cleanly.
    Allow,
    /// Attestation is admitted with non-blocking warnings.
    AllowWithWarnings,
    /// Attestation is denied because a revocation rule matched.
    DenyRevoked,
    /// Attestation is denied due to digest tampering, report mismatch, omitted blocker, or ordering
    /// corruption.
    DenyTampered,
    /// Attestation is denied because its epoch validity window is expired, not yet valid, or
    /// inverted.
    DenyExpiredOrInvalidWindow,
    /// Attestation is denied due to policy drift, schema mismatch, or blocking compliance verdict.
    DenyPolicyOrCompliance,
}

impl ModSandboxAttestationPanelVerdict {
    /// Returns the canonical snake_case label for this panel verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AllowWithWarnings => "allow_with_warnings",
            Self::DenyRevoked => "deny_revoked",
            Self::DenyTampered => "deny_tampered",
            Self::DenyExpiredOrInvalidWindow => "deny_expired_or_invalid_window",
            Self::DenyPolicyOrCompliance => "deny_policy_or_compliance",
        }
    }

    /// Returns `true` when the attestation is admitted (`Allow` or `AllowWithWarnings`).
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow | Self::AllowWithWarnings)
    }

    /// Returns `true` when the attestation is denied.
    #[must_use]
    pub const fn is_denied(self) -> bool {
        !self.is_allowed()
    }

    /// Returns a monotonic risk rank (`0` = Allow .. `5` = DenyTampered).
    #[must_use]
    pub const fn risk_rank(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::AllowWithWarnings => 1,
            Self::DenyPolicyOrCompliance => 2,
            Self::DenyExpiredOrInvalidWindow => 3,
            Self::DenyRevoked => 4,
            Self::DenyTampered => 5,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::AllowWithWarnings => 1,
            Self::DenyRevoked => 2,
            Self::DenyTampered => 3,
            Self::DenyExpiredOrInvalidWindow => 4,
            Self::DenyPolicyOrCompliance => 5,
        }
    }
}

/// Deterministic sort order for diagnostic and violation entries in
/// [`ModSandboxAttestationPanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModSandboxAttestationSortOrder {
    /// Sort by panel severity descending, then category/kind and entry ID.
    #[default]
    SeverityDescending,
    /// Sort by diagnostic category ascending, then kind, severity descending, and entry ID.
    CategoryThenKind,
    /// Sort by kind ascending, then field/path and entry ID.
    KindAscending,
    /// Sort lexicographically by field/path ascending, then severity descending and entry ID.
    FieldAscending,
}

impl ModSandboxAttestationSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SeverityDescending => "severity_descending",
            Self::CategoryThenKind => "category_then_kind",
            Self::KindAscending => "kind_ascending",
            Self::FieldAscending => "field_ascending",
        }
    }
}

/// Deterministic multi-dimensional filter and sort specification for
/// [`ModSandboxAttestationPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationFilter {
    /// Minimum panel severity threshold (inclusive).
    pub min_severity: Option<ModSandboxAttestationPanelSeverity>,
    /// Explicit set of allowed panel severities (empty means all severities).
    pub severities: BTreeSet<ModSandboxAttestationPanelSeverity>,
    /// Explicit set of allowed diagnostic categories (empty means all categories).
    pub categories: BTreeSet<ModSandboxAttestationDiagnosticCategory>,
    /// Explicit set of allowed diagnostic kinds (empty means all diagnostic kinds).
    pub diagnostic_kinds: BTreeSet<ModSandboxAttestationDiagnosticKind>,
    /// Explicit set of allowed sandbox violation kinds (empty means all violation kinds).
    pub violation_kinds: BTreeSet<ModSandboxViolationKind>,
    /// Case-insensitive substring matched against `field`, `path`, `detail`, `entry_id`, or
    /// revocation hit values.
    pub keyword: Option<String>,
    /// When `true`, retains only blocking diagnostics and blocking violations.
    pub only_blocking: bool,
    /// When `true`, retains only warning-level diagnostics and warning-level violations.
    pub only_warnings: bool,
    /// When `true`, retains only revocation diagnostics and hides unrelated violations.
    pub only_revocation_hits: bool,
    /// Deterministic sort order applied to `diagnostics` and `violations`.
    pub sort_order: ModSandboxAttestationSortOrder,
}

impl ModSandboxAttestationFilter {
    /// Creates an empty default filter (`SeverityDescending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum panel severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModSandboxAttestationPanelSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Adds an exact panel severity predicate.
    #[must_use]
    pub fn with_severity(mut self, severity: ModSandboxAttestationPanelSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Adds a diagnostic category predicate.
    #[must_use]
    pub fn with_category(mut self, category: ModSandboxAttestationDiagnosticCategory) -> Self {
        self.categories.insert(category);
        self
    }

    /// Adds a specific diagnostic kind predicate.
    #[must_use]
    pub fn with_diagnostic_kind(mut self, kind: ModSandboxAttestationDiagnosticKind) -> Self {
        self.diagnostic_kinds.insert(kind);
        self
    }

    /// Adds a specific sandbox violation kind predicate.
    #[must_use]
    pub fn with_violation_kind(mut self, kind: ModSandboxViolationKind) -> Self {
        self.violation_kinds.insert(kind);
        self
    }

    /// Sets a case-insensitive keyword substring filter.
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.keyword = Some(keyword.into());
        self
    }

    /// Restricts results to blocking entries only.
    #[must_use]
    pub const fn with_only_blocking(mut self, enabled: bool) -> Self {
        self.only_blocking = enabled;
        self
    }

    /// Restricts results to warning-level entries only.
    #[must_use]
    pub const fn with_only_warnings(mut self, enabled: bool) -> Self {
        self.only_warnings = enabled;
        self
    }

    /// Restricts results to revocation hits and revocation diagnostics.
    #[must_use]
    pub const fn with_only_revocation_hits(mut self, enabled: bool) -> Self {
        self.only_revocation_hits = enabled;
        self
    }

    /// Sets the deterministic sort order.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModSandboxAttestationSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_severity.is_none()
            && self.severities.is_empty()
            && self.categories.is_empty()
            && self.diagnostic_kinds.is_empty()
            && self.violation_kinds.is_empty()
            && self.normalized_keyword().is_none()
            && !self.only_blocking
            && !self.only_warnings
            && !self.only_revocation_hits
    }

    fn normalized_keyword(&self) -> Option<String> {
        self.keyword
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn matches_panel_severity(&self, severity: ModSandboxAttestationPanelSeverity) -> bool {
        if let Some(min) = self.min_severity
            && severity < min
        {
            return false;
        }
        self.severities.is_empty() || self.severities.contains(&severity)
    }
}

/// Projected integrity, signature/digest binding, epoch window, and verdict metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationIntegrityView {
    /// Schema version recorded in [`ModSandboxAttestationBundle`].
    pub bundle_schema_version: u32,
    /// Schema version recorded in [`ModSandboxAttestationVerificationReport`].
    pub report_schema_version: u32,
    /// Whether the bundle's own BLAKE3 self-digest verified cleanly.
    pub bundle_self_digest_valid: bool,
    /// Whether the verification report's own BLAKE3 self-digest verified cleanly.
    pub report_self_digest_valid: bool,
    /// Whether the verification report's `mod_id`, `package_kind`, and `attestation_digest_blake3`
    /// match the bundle.
    pub report_matches_bundle_digest: bool,
    /// Whether `bundle.warnings` is strictly sorted without duplicates.
    pub bundle_warnings_canonical: bool,
    /// Whether `bundle.blockers` is strictly sorted without duplicates.
    pub bundle_blockers_canonical: bool,
    /// Issuer identifier recorded in the attestation bundle.
    pub issuer_id: String,
    /// Epoch when the attestation was issued.
    pub issued_epoch: u64,
    /// Inclusive expiration epoch of the attestation.
    pub valid_until_epoch: u64,
    /// Evaluation epoch used during offline verification.
    pub current_epoch: u64,
    /// Epoch window classification relative to `current_epoch`.
    pub epoch_status: ModSandboxAttestationEpochStatus,
    /// Remaining valid epochs (`valid_until_epoch - current_epoch`) when active, else `0`.
    pub remaining_valid_epochs: u64,
    /// Quota policy preset recorded in the attestation bundle.
    pub policy_preset: ModSandboxQuotaPreset,
    /// Lowercase hex BLAKE3 digest of the bound quota policy.
    pub policy_digest_blake3: String,
    /// Lowercase hex BLAKE3 digest of the bound Mod package.
    pub package_digest_blake3: String,
    /// Lowercase hex BLAKE3 digest of the bound sandbox quota audit report.
    pub audit_report_digest_blake3: String,
    /// Lowercase hex BLAKE3 self-digest of the attestation bundle.
    pub attestation_digest_blake3: String,
    /// Lowercase hex BLAKE3 self-digest of the offline verification report.
    pub verification_report_digest_blake3: String,
    /// Compliance audit verdict recorded inside the bundle.
    pub bundle_verdict: ModSandboxAuditVerdict,
    /// Offline verification decision recorded in the verification report.
    pub verification_decision: ModSandboxAttestationDecision,
}

/// Structured revocation list match record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationRevocationHit {
    /// Deterministic identifier (`<scope>:<matched_value>`).
    pub hit_id: String,
    /// Revocation rule scope that matched.
    pub scope: ModSandboxAttestationRevocationScope,
    /// Normalized matched digest, Mod ID, or issuer ID.
    pub matched_value: String,
    /// Human-readable deterministic diagnostic detail.
    pub detail: String,
}

/// Projected revocation list inventory and active match hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationRevocationView {
    /// Number of revoked attestation digest entries in the supplied revocation list.
    pub revoked_attestation_digest_count: usize,
    /// Number of revoked package digest entries in the supplied revocation list.
    pub revoked_package_digest_count: usize,
    /// Number of revoked Mod IDs in the supplied revocation list.
    pub revoked_mod_id_count: usize,
    /// Number of revoked issuers in the supplied revocation list.
    pub revoked_issuer_count: usize,
    /// Total number of revocation rules inspected.
    pub total_revocation_rules: usize,
    /// `true` when at least one revocation hit applies to this attestation.
    pub is_revoked: bool,
    /// Deterministically sorted revocation match hits.
    pub hits: Vec<ModSandboxAttestationRevocationHit>,
}

/// Projected resource utilization snapshot from the attestation bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationUtilizationOverview {
    /// Observed file count.
    pub file_count: u64,
    /// Maximum allowed file count.
    pub max_file_count: u64,
    /// File count utilization in basis points.
    pub file_count_bps: u32,
    /// Observed total effective bytes.
    pub total_bytes: u64,
    /// Maximum allowed total bytes.
    pub max_total_bytes: u64,
    /// Total bytes utilization in basis points.
    pub total_bytes_bps: u32,
    /// Observed largest single file size in bytes.
    pub largest_file_bytes: u64,
    /// Maximum allowed single file size in bytes.
    pub max_single_file_bytes: u64,
    /// Largest single file utilization in basis points.
    pub largest_file_bps: u32,
    /// Maximum observed virtual path depth.
    pub max_observed_path_depth: u32,
    /// Maximum allowed virtual path depth.
    pub max_allowed_path_depth: u32,
    /// Number of entries overriding baseline assets.
    pub override_entry_count: u64,
    /// Observed override ratio in basis points.
    pub override_ratio_bps: u32,
    /// Maximum allowed override ratio in basis points.
    pub max_override_ratio_bps: u32,
    /// Peak utilization across file count, total bytes, and largest file (in basis points).
    pub peak_utilization_bps: u32,
}

/// Structured offline verification diagnostic row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDiagnosticEntry {
    /// Deterministic identifier (`<kind>:<field_or_bundle>#<ordinal>`).
    pub entry_id: String,
    /// Asset-layer attestation diagnostic kind.
    pub kind: ModSandboxAttestationDiagnosticKind,
    /// Logical diagnostic category.
    pub category: ModSandboxAttestationDiagnosticCategory,
    /// Original asset-layer diagnostic severity.
    pub raw_severity: ModSandboxAttestationDiagnosticSeverity,
    /// Graded panel-level severity.
    pub panel_severity: ModSandboxAttestationPanelSeverity,
    /// Associated attestation field name, when applicable.
    pub field: Option<String>,
    /// Whether this diagnostic blocks admission.
    pub is_blocking: bool,
    /// Human-readable deterministic diagnostic detail.
    pub detail: String,
}

/// Structured sandbox compliance violation row carried inside the attestation bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationViolationEntry {
    /// Deterministic identifier (`<kind>:<path_or_package>#<ordinal>`).
    pub entry_id: String,
    /// Asset-layer violation kind.
    pub kind: ModSandboxViolationKind,
    /// Original asset-layer audit severity (`Warning` or `Block`).
    pub asset_severity: ModSandboxAuditSeverity,
    /// Graded panel-level severity.
    pub panel_severity: ModSandboxAttestationPanelSeverity,
    /// Associated virtual asset path (`None` for package-wide violations).
    pub path: Option<String>,
    /// Whether this violation blocks admission.
    pub is_blocking: bool,
    /// Human-readable deterministic violation detail.
    pub detail: String,
}

/// Aggregated pure-integer statistics, health/risk scores, and admission verdict for
/// [`ModSandboxAttestationPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationSummary {
    /// Number of unique canonical audited paths recorded in the bundle.
    pub total_audited_paths: usize,
    /// Total diagnostic count prior to filtering.
    pub total_diagnostics: usize,
    /// Number of displayed diagnostics after filtering.
    pub displayed_diagnostic_count: usize,
    /// Number of displayed info-level diagnostics.
    pub info_diagnostic_count: usize,
    /// Number of displayed warning-level diagnostics.
    pub warning_diagnostic_count: usize,
    /// Number of displayed blocking diagnostics.
    pub blocking_diagnostic_count: usize,
    /// Total violation count recorded in the bundle (warnings + blockers, pre-filter).
    pub total_bundle_violations: usize,
    /// Number of displayed violations after filtering.
    pub displayed_violation_count: usize,
    /// Number of displayed warning violations.
    pub displayed_warning_violation_count: usize,
    /// Number of displayed blocking violations.
    pub displayed_blocker_violation_count: usize,
    /// Number of active revocation hits.
    pub revocation_hit_count: usize,
    /// Combined diagnostic + violation counts grouped by lowercase panel severity.
    pub severity_counts: BTreeMap<String, usize>,
    /// Displayed diagnostic counts grouped by snake_case category label.
    pub category_counts: BTreeMap<String, usize>,
    /// Displayed diagnostic counts grouped by [`ModSandboxAttestationDiagnosticKind::as_str`].
    pub diagnostic_kind_counts: BTreeMap<String, usize>,
    /// Highest panel severity across displayed diagnostics and violations, if any.
    pub highest_severity: Option<ModSandboxAttestationPanelSeverity>,
    /// Deterministic pure-integer health score (`0..=1000`, higher is healthier).
    pub health_score_permille: u32,
    /// Deterministic pure-integer risk score (`0..=1000`, `1000 - health_score_permille`).
    pub risk_score_permille: u32,
    /// Panel-level admission verdict.
    pub panel_verdict: ModSandboxAttestationPanelVerdict,
    /// `true` iff the attestation is admitted (`Allow` or `AllowWithWarnings`).
    pub can_admit: bool,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting a [`ModSandboxAttestationPanelSnapshot`].
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationPanelInput<'a> {
    /// Optional human-readable label for this inspection snapshot.
    pub bundle_label: Option<String>,
    /// Attestation bundle to inspect.
    pub bundle: &'a ModSandboxAttestationBundle,
    /// Optional pre-computed offline verification report. When omitted, verification is run using
    /// `verify_options` (or `ModSandboxAttestationVerifyOptions::at_epoch(bundle.issued_epoch)`).
    pub verification_report: Option<&'a ModSandboxAttestationVerificationReport>,
    /// Optional offline verification options used when `verification_report` is omitted or to
    /// expose revocation list inventory.
    pub verify_options: Option<&'a ModSandboxAttestationVerifyOptions>,
    /// Optional explicit revocation list reference (overrides `verify_options.revocations` for
    /// revocation inventory projection when provided).
    pub revocations: Option<&'a ModSandboxRevocationList>,
}

impl<'a> ModSandboxAttestationPanelInput<'a> {
    /// Creates a minimal projection input from a [`ModSandboxAttestationBundle`].
    #[must_use]
    pub const fn new(bundle: &'a ModSandboxAttestationBundle) -> Self {
        Self {
            bundle_label: None,
            bundle,
            verification_report: None,
            verify_options: None,
            revocations: None,
        }
    }

    /// Attaches an optional human-readable label.
    #[must_use]
    pub fn with_bundle_label(mut self, label: impl Into<String>) -> Self {
        self.bundle_label = Some(label.into());
        self
    }

    /// Attaches a pre-computed [`ModSandboxAttestationVerificationReport`].
    #[must_use]
    pub const fn with_verification_report(
        mut self,
        report: &'a ModSandboxAttestationVerificationReport,
    ) -> Self {
        self.verification_report = Some(report);
        self
    }

    /// Attaches [`ModSandboxAttestationVerifyOptions`].
    #[must_use]
    pub const fn with_verify_options(
        mut self,
        options: &'a ModSandboxAttestationVerifyOptions,
    ) -> Self {
        self.verify_options = Some(options);
        self
    }

    /// Attaches an explicit [`ModSandboxRevocationList`] reference for revocation inspection.
    #[must_use]
    pub const fn with_revocations(mut self, revocations: &'a ModSandboxRevocationList) -> Self {
        self.revocations = Some(revocations);
        self
    }
}

/// Serializable, deterministic snapshot of the Mod sandbox compliance attestation and offline
/// verification inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationPanelSnapshot {
    /// Explicit schema version (`MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Optional human-readable label.
    pub bundle_label: Option<String>,
    /// Canonical Mod identifier bound by the attestation bundle.
    pub mod_id: ModId,
    /// Audited package kind (`FullBundle` or `DeltaPatch`).
    pub package_kind: ModPackageKind,
    /// Projected cryptographic integrity, epoch window, and verdict metadata.
    pub integrity: ModSandboxAttestationIntegrityView,
    /// Projected revocation list inventory and active hits.
    pub revocation_view: ModSandboxAttestationRevocationView,
    /// Projected sandbox resource utilization metrics.
    pub utilization: ModSandboxAttestationUtilizationOverview,
    /// Canonically sorted unique audited virtual paths.
    pub audited_paths: Vec<String>,
    /// Canonical metadata tags carried by the attestation bundle.
    pub tags: BTreeMap<String, String>,
    /// Structured offline verification diagnostics (filtered and deterministically sorted).
    pub diagnostics: Vec<ModSandboxAttestationDiagnosticEntry>,
    /// Structured sandbox compliance violations from the bundle (filtered and deterministically
    /// sorted).
    pub violations: Vec<ModSandboxAttestationViolationEntry>,
    /// Aggregated pure-integer statistics, health/risk scores, and admission verdict.
    pub summary: ModSandboxAttestationSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl ModSandboxAttestationPanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModSandboxAttestationFilter) -> Self {
        let keyword = filter.normalized_keyword();

        let mut diagnostics: Vec<ModSandboxAttestationDiagnosticEntry> = self
            .diagnostics
            .iter()
            .filter(|entry| {
                if !filter.matches_panel_severity(entry.panel_severity) {
                    return false;
                }
                if !filter.categories.is_empty() && !filter.categories.contains(&entry.category) {
                    return false;
                }
                if !filter.diagnostic_kinds.is_empty()
                    && !filter.diagnostic_kinds.contains(&entry.kind)
                {
                    return false;
                }
                if filter.only_blocking && !entry.is_blocking {
                    return false;
                }
                if filter.only_warnings
                    && entry.raw_severity != ModSandboxAttestationDiagnosticSeverity::Warning
                {
                    return false;
                }
                if filter.only_revocation_hits
                    && entry.kind != ModSandboxAttestationDiagnosticKind::RevocationHit
                {
                    return false;
                }
                if let Some(kw) = keyword.as_deref() {
                    let id_hit = entry.entry_id.to_ascii_lowercase().contains(kw);
                    let field_hit = entry
                        .field
                        .as_deref()
                        .is_some_and(|f| f.to_ascii_lowercase().contains(kw));
                    let detail_hit = entry.detail.to_ascii_lowercase().contains(kw);
                    if !(id_hit || field_hit || detail_hit) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        sort_diagnostics(&mut diagnostics, filter.sort_order);

        let mut violations: Vec<ModSandboxAttestationViolationEntry> =
            if filter.only_revocation_hits {
                Vec::new()
            } else {
                self.violations
                    .iter()
                    .filter(|entry| {
                        if !filter.matches_panel_severity(entry.panel_severity) {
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
                        if filter.only_warnings
                            && entry.asset_severity != ModSandboxAuditSeverity::Warning
                        {
                            return false;
                        }
                        if let Some(kw) = keyword.as_deref() {
                            let id_hit = entry.entry_id.to_ascii_lowercase().contains(kw);
                            let path_hit = entry
                                .path
                                .as_deref()
                                .is_some_and(|p| p.to_ascii_lowercase().contains(kw));
                            let detail_hit = entry.detail.to_ascii_lowercase().contains(kw);
                            if !(id_hit || path_hit || detail_hit) {
                                return false;
                            }
                        }
                        true
                    })
                    .cloned()
                    .collect()
            };
        sort_violations(&mut violations, filter.sort_order);

        let mut filtered_hits: Vec<ModSandboxAttestationRevocationHit> = self
            .revocation_view
            .hits
            .iter()
            .filter(|hit| {
                if filter.only_warnings {
                    return false;
                }
                if let Some(kw) = keyword.as_deref() {
                    let id_hit = hit.hit_id.to_ascii_lowercase().contains(kw);
                    let value_hit = hit.matched_value.to_ascii_lowercase().contains(kw);
                    let detail_hit = hit.detail.to_ascii_lowercase().contains(kw);
                    if !(id_hit || value_hit || detail_hit) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        filtered_hits.sort();

        let mut revocation_view = self.revocation_view.clone();
        revocation_view.hits = filtered_hits;
        revocation_view.is_revoked = !revocation_view.hits.is_empty();

        let mut out = Self {
            schema_version: self.schema_version,
            bundle_label: self.bundle_label.clone(),
            mod_id: self.mod_id.clone(),
            package_kind: self.package_kind,
            integrity: self.integrity.clone(),
            revocation_view,
            utilization: self.utilization,
            audited_paths: self.audited_paths.clone(),
            tags: self.tags.clone(),
            diagnostics,
            violations,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash(
            self.summary.total_diagnostics,
            self.summary.total_bundle_violations,
            filter.is_empty(),
        );
        out
    }

    /// Computes a deterministic baseline comparison diff from `baseline` to `self`.
    #[must_use]
    pub fn diff_against(&self, baseline: &Self) -> ModSandboxAttestationPanelDiff {
        diff_mod_sandbox_attestation_panels(baseline, self)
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

    /// Serializes this snapshot to deterministic LF-terminated JSON into `out` (reusing the
    /// buffer).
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

    /// Formats a deterministic LF-only read-only text summary suitable for audit logs or bug
    /// reports.
    #[must_use]
    pub fn export_text_summary(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "Mod Sandbox Attestation & Offline Audit Summary ({})",
            self.summary.panel_verdict.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "mod: {} kind={} issuer={} preset={} bundle_verdict={} decision={}",
            self.mod_id,
            self.package_kind.as_str(),
            self.integrity.issuer_id,
            self.integrity.policy_preset.as_str(),
            self.integrity.bundle_verdict.as_str(),
            self.integrity.verification_decision.as_str()
        );
        let _ = writeln!(
            out,
            "epoch: current={} window=[{}..={}] status={} remaining={}",
            self.integrity.current_epoch,
            self.integrity.issued_epoch,
            self.integrity.valid_until_epoch,
            self.integrity.epoch_status.as_str(),
            self.integrity.remaining_valid_epochs
        );
        let _ = writeln!(
            out,
            "integrity: bundle_digest={} (valid={}) report_digest={} (valid={}, matches_bundle={})",
            self.integrity.attestation_digest_blake3,
            self.integrity.bundle_self_digest_valid,
            self.integrity.verification_report_digest_blake3,
            self.integrity.report_self_digest_valid,
            self.integrity.report_matches_bundle_digest
        );
        let _ = writeln!(
            out,
            "revocations: revoked={} hits={} rules={}",
            self.revocation_view.is_revoked,
            self.revocation_view.hits.len(),
            self.revocation_view.total_revocation_rules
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
        for hit in &self.revocation_view.hits {
            let _ = writeln!(
                out,
                "revocation_hit [{}] {}: {}",
                hit.scope.as_str(),
                hit.matched_value,
                hit.detail
            );
        }
        for diag in &self.diagnostics {
            let _ = writeln!(
                out,
                "diagnostic [{}] {} ({}/{}) field={}: {}",
                diag.panel_severity.as_str(),
                diag.entry_id,
                diag.category.as_str(),
                diag.kind.as_str(),
                diag.field.as_deref().unwrap_or("<bundle>"),
                diag.detail
            );
        }
        for violation in &self.violations {
            let _ = writeln!(
                out,
                "violation [{}] {} ({}) path={}: {}",
                violation.panel_severity.as_str(),
                violation.entry_id,
                violation.kind.as_str(),
                violation.path.as_deref().unwrap_or("<package>"),
                violation.detail
            );
        }
        out
    }

    /// Alias of [`Self::export_text_summary`] matching other inspector panel diagnostic helpers.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.export_text_summary()
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported mod sandbox attestation panel schema_version {} (expected {})",
                    self.schema_version, MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "mod sandbox attestation panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_hash(
        &mut self,
        total_diagnostics: usize,
        total_bundle_violations: usize,
        unfiltered: bool,
    ) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            ModSandboxAttestationPanelSeverity::Info,
            ModSandboxAttestationPanelSeverity::Warning,
            ModSandboxAttestationPanelSeverity::Error,
            ModSandboxAttestationPanelSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut category_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut diagnostic_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<ModSandboxAttestationPanelSeverity> = None;

        let mut info_diagnostic_count = 0_usize;
        let mut warning_diagnostic_count = 0_usize;
        let mut blocking_diagnostic_count = 0_usize;

        let mut has_revocation_block = !self.revocation_view.hits.is_empty();
        let mut has_tamper_block = unfiltered
            && (!self.integrity.bundle_self_digest_valid
                || !self.integrity.report_self_digest_valid
                || !self.integrity.report_matches_bundle_digest
                || !self.integrity.bundle_warnings_canonical
                || !self.integrity.bundle_blockers_canonical);
        let mut has_epoch_block = unfiltered && !self.integrity.epoch_status.is_valid_at_epoch();
        let mut has_policy_or_compliance_block = false;
        let mut penalty = 0_u32;

        for diag in &self.diagnostics {
            *severity_counts
                .entry(String::from(diag.panel_severity.as_str()))
                .or_insert(0) += 1;
            *category_counts
                .entry(String::from(diag.category.as_str()))
                .or_insert(0) += 1;
            *diagnostic_kind_counts
                .entry(String::from(diag.kind.as_str()))
                .or_insert(0) += 1;

            highest_severity = Some(match highest_severity {
                Some(cur) if cur >= diag.panel_severity => cur,
                _ => diag.panel_severity,
            });

            match diag.raw_severity {
                ModSandboxAttestationDiagnosticSeverity::Info => info_diagnostic_count += 1,
                ModSandboxAttestationDiagnosticSeverity::Warning => warning_diagnostic_count += 1,
                ModSandboxAttestationDiagnosticSeverity::Error => blocking_diagnostic_count += 1,
            }

            if diag.is_blocking {
                match diag.kind {
                    ModSandboxAttestationDiagnosticKind::RevocationHit => {
                        has_revocation_block = true;
                    }
                    ModSandboxAttestationDiagnosticKind::SelfDigestTampered
                    | ModSandboxAttestationDiagnosticKind::PackageDigestMismatch
                    | ModSandboxAttestationDiagnosticKind::AuditReportMismatch
                    | ModSandboxAttestationDiagnosticKind::BlockerOmitted
                    | ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering => {
                        has_tamper_block = true;
                    }
                    ModSandboxAttestationDiagnosticKind::EpochWindowInverted
                    | ModSandboxAttestationDiagnosticKind::NotYetValidEpoch
                    | ModSandboxAttestationDiagnosticKind::ExpiredEpoch => {
                        has_epoch_block = true;
                    }
                    ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion
                    | ModSandboxAttestationDiagnosticKind::PolicyDrift
                    | ModSandboxAttestationDiagnosticKind::VerdictBlocked
                    | ModSandboxAttestationDiagnosticKind::VerdictHasWarnings => {
                        has_policy_or_compliance_block = true;
                    }
                }
            }

            let diag_penalty = match diag.panel_severity {
                ModSandboxAttestationPanelSeverity::Critical => 400_u32,
                ModSandboxAttestationPanelSeverity::Error => 220_u32,
                ModSandboxAttestationPanelSeverity::Warning => 75_u32,
                ModSandboxAttestationPanelSeverity::Info => 0_u32,
            };
            penalty = penalty.saturating_add(diag_penalty);
        }

        let mut displayed_warning_violation_count = 0_usize;
        let mut displayed_blocker_violation_count = 0_usize;
        for violation in &self.violations {
            *severity_counts
                .entry(String::from(violation.panel_severity.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(cur) if cur >= violation.panel_severity => cur,
                _ => violation.panel_severity,
            });
            if violation.is_blocking {
                displayed_blocker_violation_count += 1;
                has_policy_or_compliance_block = true;
            } else {
                displayed_warning_violation_count += 1;
            }
            let violation_penalty = match violation.panel_severity {
                ModSandboxAttestationPanelSeverity::Critical => 300_u32,
                ModSandboxAttestationPanelSeverity::Error => 180_u32,
                ModSandboxAttestationPanelSeverity::Warning => 60_u32,
                ModSandboxAttestationPanelSeverity::Info => 0_u32,
            };
            penalty = penalty.saturating_add(violation_penalty);
        }

        if has_tamper_block {
            penalty = penalty.saturating_add(500);
        }
        if has_revocation_block {
            penalty = penalty.saturating_add(450);
        }

        let panel_verdict = if has_tamper_block {
            ModSandboxAttestationPanelVerdict::DenyTampered
        } else if has_revocation_block {
            ModSandboxAttestationPanelVerdict::DenyRevoked
        } else if has_epoch_block {
            ModSandboxAttestationPanelVerdict::DenyExpiredOrInvalidWindow
        } else if has_policy_or_compliance_block
            || (unfiltered
                && self.integrity.verification_decision == ModSandboxAttestationDecision::Deny)
        {
            ModSandboxAttestationPanelVerdict::DenyPolicyOrCompliance
        } else if warning_diagnostic_count > 0
            || displayed_warning_violation_count > 0
            || (unfiltered
                && self.integrity.verification_decision
                    == ModSandboxAttestationDecision::AllowWithWarnings)
        {
            ModSandboxAttestationPanelVerdict::AllowWithWarnings
        } else {
            ModSandboxAttestationPanelVerdict::Allow
        };

        let health_score_permille = 1000_u32.saturating_sub(penalty.min(1000));
        let risk_score_permille = 1000_u32.saturating_sub(health_score_permille);
        let can_admit = panel_verdict.is_allowed();

        let one_line_summary = format!(
            "verdict={} decision={} epoch={} health={}permille diagnostics={} (blocking={}, warn={}) violations={} (block={}, warn={}) revocations={}",
            panel_verdict.as_str(),
            self.integrity.verification_decision.as_str(),
            self.integrity.epoch_status.as_str(),
            health_score_permille,
            self.diagnostics.len(),
            blocking_diagnostic_count,
            warning_diagnostic_count,
            self.violations.len(),
            displayed_blocker_violation_count,
            displayed_warning_violation_count,
            self.revocation_view.hits.len(),
        );

        self.summary = ModSandboxAttestationSummary {
            total_audited_paths: self.audited_paths.len(),
            total_diagnostics,
            displayed_diagnostic_count: self.diagnostics.len(),
            info_diagnostic_count,
            warning_diagnostic_count,
            blocking_diagnostic_count,
            total_bundle_violations,
            displayed_violation_count: self.violations.len(),
            displayed_warning_violation_count,
            displayed_blocker_violation_count,
            revocation_hit_count: self.revocation_view.hits.len(),
            severity_counts,
            category_counts,
            diagnostic_kind_counts,
            highest_severity,
            health_score_permille,
            risk_score_permille,
            panel_verdict,
            can_admit,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic baseline comparison diff between two [`ModSandboxAttestationPanelSnapshot`]
/// states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationPanelDiff {
    /// Explicit schema version (`MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Baseline snapshot BLAKE3 state hash.
    pub before_state_hash: String,
    /// Current snapshot BLAKE3 state hash.
    pub after_state_hash: String,
    /// Whether the snapshot state hash changed.
    pub state_hash_changed: bool,
    /// Baseline panel verdict.
    pub before_verdict: ModSandboxAttestationPanelVerdict,
    /// Current panel verdict.
    pub after_verdict: ModSandboxAttestationPanelVerdict,
    /// Whether the panel verdict changed.
    pub verdict_changed: bool,
    /// Baseline offline verification decision.
    pub before_decision: ModSandboxAttestationDecision,
    /// Current offline verification decision.
    pub after_decision: ModSandboxAttestationDecision,
    /// Whether the offline verification decision changed.
    pub decision_changed: bool,
    /// Baseline epoch window status.
    pub before_epoch_status: ModSandboxAttestationEpochStatus,
    /// Current epoch window status.
    pub after_epoch_status: ModSandboxAttestationEpochStatus,
    /// Whether the epoch window status changed.
    pub epoch_status_changed: bool,
    /// Whether the bound policy digest changed.
    pub policy_digest_changed: bool,
    /// Whether the bound package digest changed.
    pub package_digest_changed: bool,
    /// Whether the bound audit report digest changed.
    pub audit_report_digest_changed: bool,
    /// Whether the attestation bundle self-digest changed.
    pub attestation_digest_changed: bool,
    /// Signed health score delta (`after - before` in permille).
    pub health_score_delta_permille: i32,
    /// Diagnostics introduced relative to the baseline snapshot.
    pub added_diagnostics: Vec<ModSandboxAttestationDiagnosticEntry>,
    /// Diagnostics resolved relative to the baseline snapshot.
    pub resolved_diagnostics: Vec<ModSandboxAttestationDiagnosticEntry>,
    /// Violations introduced relative to the baseline snapshot.
    pub added_violations: Vec<ModSandboxAttestationViolationEntry>,
    /// Violations resolved relative to the baseline snapshot.
    pub resolved_violations: Vec<ModSandboxAttestationViolationEntry>,
    /// Revocation hits introduced relative to the baseline snapshot.
    pub added_revocation_hits: Vec<ModSandboxAttestationRevocationHit>,
    /// Revocation hits resolved relative to the baseline snapshot.
    pub resolved_revocation_hits: Vec<ModSandboxAttestationRevocationHit>,
    /// Audited paths added relative to the baseline snapshot.
    pub added_audited_paths: Vec<String>,
    /// Audited paths removed relative to the baseline snapshot.
    pub removed_audited_paths: Vec<String>,
    /// Changed bundle metadata tags (`key -> (before_value, after_value)`).
    pub changed_tags: BTreeMap<String, (Option<String>, Option<String>)>,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this diff.
    pub diff_digest_blake3: String,
}

impl ModSandboxAttestationPanelDiff {
    /// Returns `true` when any tracked field, digest, diagnostic, violation, revocation, path, or
    /// tag differs from the baseline.
    #[must_use]
    pub fn has_changes(&self) -> bool {
        self.state_hash_changed
            || self.verdict_changed
            || self.decision_changed
            || self.epoch_status_changed
            || self.policy_digest_changed
            || self.package_digest_changed
            || self.audit_report_digest_changed
            || self.attestation_digest_changed
            || !self.added_diagnostics.is_empty()
            || !self.resolved_diagnostics.is_empty()
            || !self.added_violations.is_empty()
            || !self.resolved_violations.is_empty()
            || !self.added_revocation_hits.is_empty()
            || !self.resolved_revocation_hits.is_empty()
            || !self.added_audited_paths.is_empty()
            || !self.removed_audited_paths.is_empty()
            || !self.changed_tags.is_empty()
    }

    /// Returns `true` when the transition increases risk (worse verdict, lower health score, or
    /// newly introduced blocking diagnostics/violations/revocations).
    #[must_use]
    pub fn is_regression(&self) -> bool {
        self.after_verdict.risk_rank() > self.before_verdict.risk_rank()
            || self.health_score_delta_permille < 0
            || !self.added_revocation_hits.is_empty()
            || self.added_diagnostics.iter().any(|d| d.is_blocking)
            || self.added_violations.iter().any(|v| v.is_blocking)
    }

    /// Computes the domain-separated BLAKE3 digest of this diff into `scratch`.
    pub fn compute_digest_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        encode_diff_canonical_bytes_into(self, scratch);
        *blake3::hash(scratch).as_bytes()
    }

    /// Verifies that `diff_digest_blake3` matches the freshly computed canonical digest.
    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(512);
        let computed = encode_lower_hex(&self.compute_digest_into(&mut scratch));
        self.diff_digest_blake3 == computed
    }

    /// Serializes this diff to deterministic LF-terminated JSON into `out`.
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

    /// Serializes this diff to a deterministic LF-terminated JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty)?;
        Ok(out)
    }

    /// Formats a deterministic LF-only text summary of this baseline comparison diff.
    #[must_use]
    pub fn export_text_summary(&self) -> String {
        let mut out = String::with_capacity(384);
        let _ = writeln!(
            out,
            "Mod Sandbox Attestation Baseline Diff (changed={} regression={})",
            self.has_changes(),
            self.is_regression()
        );
        let _ = writeln!(
            out,
            "verdict: {} -> {} | decision: {} -> {} | epoch: {} -> {} | health_delta: {:+}permille",
            self.before_verdict.as_str(),
            self.after_verdict.as_str(),
            self.before_decision.as_str(),
            self.after_decision.as_str(),
            self.before_epoch_status.as_str(),
            self.after_epoch_status.as_str(),
            self.health_score_delta_permille
        );
        let _ = writeln!(
            out,
            "digests_changed: policy={} package={} audit_report={} attestation={}",
            self.policy_digest_changed,
            self.package_digest_changed,
            self.audit_report_digest_changed,
            self.attestation_digest_changed
        );
        let _ = writeln!(
            out,
            "deltas: diagnostics(+{}/-{}) violations(+{}/-{}) revocations(+{}/-{}) paths(+{}/-{}) tags({})",
            self.added_diagnostics.len(),
            self.resolved_diagnostics.len(),
            self.added_violations.len(),
            self.resolved_violations.len(),
            self.added_revocation_hits.len(),
            self.resolved_revocation_hits.len(),
            self.added_audited_paths.len(),
            self.removed_audited_paths.len(),
            self.changed_tags.len()
        );
        let _ = writeln!(out, "diff_digest_blake3: {}", self.diff_digest_blake3);
        out
    }
}

/// Computes a deterministic baseline comparison diff between `before` and `after` attestation
/// panel snapshots.
#[must_use]
pub fn diff_mod_sandbox_attestation_panels(
    before: &ModSandboxAttestationPanelSnapshot,
    after: &ModSandboxAttestationPanelSnapshot,
) -> ModSandboxAttestationPanelDiff {
    let before_diag_keys: BTreeMap<(&str, &str), &ModSandboxAttestationDiagnosticEntry> = before
        .diagnostics
        .iter()
        .map(|d| ((d.entry_id.as_str(), d.detail.as_str()), d))
        .collect();
    let after_diag_keys: BTreeMap<(&str, &str), &ModSandboxAttestationDiagnosticEntry> = after
        .diagnostics
        .iter()
        .map(|d| ((d.entry_id.as_str(), d.detail.as_str()), d))
        .collect();

    let mut added_diagnostics: Vec<ModSandboxAttestationDiagnosticEntry> = after_diag_keys
        .iter()
        .filter(|(k, _)| !before_diag_keys.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();
    sort_diagnostics(
        &mut added_diagnostics,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let mut resolved_diagnostics: Vec<ModSandboxAttestationDiagnosticEntry> = before_diag_keys
        .iter()
        .filter(|(k, _)| !after_diag_keys.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();
    sort_diagnostics(
        &mut resolved_diagnostics,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let before_viol_keys: BTreeMap<(&str, &str), &ModSandboxAttestationViolationEntry> = before
        .violations
        .iter()
        .map(|v| ((v.entry_id.as_str(), v.detail.as_str()), v))
        .collect();
    let after_viol_keys: BTreeMap<(&str, &str), &ModSandboxAttestationViolationEntry> = after
        .violations
        .iter()
        .map(|v| ((v.entry_id.as_str(), v.detail.as_str()), v))
        .collect();

    let mut added_violations: Vec<ModSandboxAttestationViolationEntry> = after_viol_keys
        .iter()
        .filter(|(k, _)| !before_viol_keys.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();
    sort_violations(
        &mut added_violations,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let mut resolved_violations: Vec<ModSandboxAttestationViolationEntry> = before_viol_keys
        .iter()
        .filter(|(k, _)| !after_viol_keys.contains_key(*k))
        .map(|(_, v)| (*v).clone())
        .collect();
    sort_violations(
        &mut resolved_violations,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let before_hits: BTreeSet<&ModSandboxAttestationRevocationHit> =
        before.revocation_view.hits.iter().collect();
    let after_hits: BTreeSet<&ModSandboxAttestationRevocationHit> =
        after.revocation_view.hits.iter().collect();

    let added_revocation_hits: Vec<ModSandboxAttestationRevocationHit> = after_hits
        .difference(&before_hits)
        .map(|h| (*h).clone())
        .collect();
    let resolved_revocation_hits: Vec<ModSandboxAttestationRevocationHit> = before_hits
        .difference(&after_hits)
        .map(|h| (*h).clone())
        .collect();

    let before_paths: BTreeSet<&str> = before.audited_paths.iter().map(String::as_str).collect();
    let after_paths: BTreeSet<&str> = after.audited_paths.iter().map(String::as_str).collect();

    let added_audited_paths: Vec<String> = after_paths
        .difference(&before_paths)
        .map(|p| (*p).to_owned())
        .collect();
    let removed_audited_paths: Vec<String> = before_paths
        .difference(&after_paths)
        .map(|p| (*p).to_owned())
        .collect();

    let mut all_tag_keys: BTreeSet<&str> = BTreeSet::new();
    for key in before.tags.keys() {
        all_tag_keys.insert(key.as_str());
    }
    for key in after.tags.keys() {
        all_tag_keys.insert(key.as_str());
    }
    let mut changed_tags = BTreeMap::new();
    for key in all_tag_keys {
        let bv = before.tags.get(key).cloned();
        let av = after.tags.get(key).cloned();
        if bv != av {
            changed_tags.insert(key.to_owned(), (bv, av));
        }
    }

    let health_score_delta_permille =
        after.summary.health_score_permille as i32 - before.summary.health_score_permille as i32;

    let mut diff = ModSandboxAttestationPanelDiff {
        schema_version: MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION,
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        before_verdict: before.summary.panel_verdict,
        after_verdict: after.summary.panel_verdict,
        verdict_changed: before.summary.panel_verdict != after.summary.panel_verdict,
        before_decision: before.integrity.verification_decision,
        after_decision: after.integrity.verification_decision,
        decision_changed: before.integrity.verification_decision
            != after.integrity.verification_decision,
        before_epoch_status: before.integrity.epoch_status,
        after_epoch_status: after.integrity.epoch_status,
        epoch_status_changed: before.integrity.epoch_status != after.integrity.epoch_status,
        policy_digest_changed: before.integrity.policy_digest_blake3
            != after.integrity.policy_digest_blake3,
        package_digest_changed: before.integrity.package_digest_blake3
            != after.integrity.package_digest_blake3,
        audit_report_digest_changed: before.integrity.audit_report_digest_blake3
            != after.integrity.audit_report_digest_blake3,
        attestation_digest_changed: before.integrity.attestation_digest_blake3
            != after.integrity.attestation_digest_blake3,
        health_score_delta_permille,
        added_diagnostics,
        resolved_diagnostics,
        added_violations,
        resolved_violations,
        added_revocation_hits,
        resolved_revocation_hits,
        added_audited_paths,
        removed_audited_paths,
        changed_tags,
        diff_digest_blake3: String::new(),
    };
    let mut scratch = Vec::with_capacity(512);
    let digest = diff.compute_digest_into(&mut scratch);
    diff.diff_digest_blake3 = encode_lower_hex(&digest);
    diff
}

/// Deterministic Mod sandbox compliance attestation and offline audit verification panel.
///
/// Supports both stateless one-shot projection ([`Self::project`], [`Self::verify_and_project`])
/// and stateful inspection with retained verify options, baseline snapshot comparison, active
/// filter state, and canonical RON/JSON/text summary exports.
#[derive(Debug, Clone)]
pub struct ModSandboxAttestationPanel {
    bundle_label: Option<String>,
    bundle: ModSandboxAttestationBundle,
    verify_options: ModSandboxAttestationVerifyOptions,
    precomputed_report: Option<ModSandboxAttestationVerificationReport>,
    baseline: Option<ModSandboxAttestationPanelSnapshot>,
    filter: ModSandboxAttestationFilter,
    latest_snapshot: ModSandboxAttestationPanelSnapshot,
}

impl ModSandboxAttestationPanel {
    /// Performs a stateless deterministic projection from [`ModSandboxAttestationPanelInput`].
    #[must_use]
    pub fn project(
        input: &ModSandboxAttestationPanelInput<'_>,
    ) -> ModSandboxAttestationPanelSnapshot {
        project_snapshot_impl(input)
    }

    /// Verifies `bundle` offline using `options` and projects a
    /// [`ModSandboxAttestationPanelSnapshot`] in one step.
    #[must_use]
    pub fn verify_and_project(
        bundle: &ModSandboxAttestationBundle,
        options: &ModSandboxAttestationVerifyOptions,
        bundle_label: Option<String>,
    ) -> ModSandboxAttestationPanelSnapshot {
        let mut input = ModSandboxAttestationPanelInput::new(bundle).with_verify_options(options);
        if let Some(label) = bundle_label {
            input = input.with_bundle_label(label);
        }
        Self::project(&input)
    }

    /// Creates a new stateful panel from a [`ModSandboxAttestationBundle`] and
    /// [`ModSandboxAttestationVerifyOptions`].
    #[must_use]
    pub fn new(
        bundle: ModSandboxAttestationBundle,
        verify_options: ModSandboxAttestationVerifyOptions,
    ) -> Self {
        let latest_snapshot = Self::verify_and_project(&bundle, &verify_options, None);
        Self {
            bundle_label: None,
            bundle,
            verify_options,
            precomputed_report: None,
            baseline: None,
            filter: ModSandboxAttestationFilter::default(),
            latest_snapshot,
        }
    }

    /// Creates a stateful panel initialized from a [`ModSandboxAttestationPanelInput`].
    #[must_use]
    pub fn from_input(input: &ModSandboxAttestationPanelInput<'_>) -> Self {
        let latest_snapshot = Self::project(input);
        let verify_options = input.verify_options.cloned().unwrap_or_else(|| {
            let mut opts = ModSandboxAttestationVerifyOptions::at_epoch(
                input
                    .verification_report
                    .map_or(input.bundle.issued_epoch, |r| r.current_epoch),
            );
            if let Some(rev) = input.revocations {
                opts = opts.with_revocations(rev.clone());
            }
            opts
        });
        Self {
            bundle_label: input.bundle_label.clone(),
            bundle: input.bundle.clone(),
            verify_options,
            precomputed_report: input.verification_report.cloned(),
            baseline: None,
            filter: ModSandboxAttestationFilter::default(),
            latest_snapshot,
        }
    }

    /// Updates the bundle label and recomputes the snapshot.
    pub fn set_bundle_label(&mut self, label: Option<String>) {
        self.bundle_label = label;
        self.refresh();
    }

    /// Replaces the inspected [`ModSandboxAttestationBundle`], clears any pre-computed report,
    /// and recomputes the snapshot.
    pub fn update_bundle(&mut self, bundle: ModSandboxAttestationBundle) {
        self.bundle = bundle;
        self.precomputed_report = None;
        self.refresh();
    }

    /// Replaces the [`ModSandboxAttestationVerifyOptions`], clears any pre-computed report, and
    /// recomputes the snapshot.
    pub fn update_verify_options(&mut self, options: ModSandboxAttestationVerifyOptions) {
        self.verify_options = options;
        self.precomputed_report = None;
        self.refresh();
    }

    /// Replaces the optional pre-computed [`ModSandboxAttestationVerificationReport`] and
    /// recomputes the snapshot.
    pub fn update_verification_report(
        &mut self,
        report: Option<ModSandboxAttestationVerificationReport>,
    ) {
        self.precomputed_report = report;
        self.refresh();
    }

    /// Sets or clears the baseline snapshot used for baseline comparison diffs.
    pub fn set_baseline(&mut self, baseline: Option<ModSandboxAttestationPanelSnapshot>) {
        self.baseline = baseline;
    }

    /// Captures the current unfiltered snapshot as the baseline for future diffs.
    pub fn capture_current_as_baseline(&mut self) {
        self.baseline = Some(self.latest_snapshot.clone());
    }

    /// Returns the currently stored baseline snapshot, if any.
    #[must_use]
    pub const fn baseline(&self) -> Option<&ModSandboxAttestationPanelSnapshot> {
        self.baseline.as_ref()
    }

    /// Computes a deterministic diff from the stored baseline snapshot to the current unfiltered
    /// snapshot, returning `None` if no baseline has been configured.
    #[must_use]
    pub fn diff_from_baseline(&self) -> Option<ModSandboxAttestationPanelDiff> {
        self.baseline
            .as_ref()
            .map(|base| diff_mod_sandbox_attestation_panels(base, &self.latest_snapshot))
    }

    /// Recomputes the internal unfiltered snapshot deterministically.
    pub fn refresh(&mut self) {
        let input = ModSandboxAttestationPanelInput {
            bundle_label: self.bundle_label.clone(),
            bundle: &self.bundle,
            verification_report: self.precomputed_report.as_ref(),
            verify_options: Some(&self.verify_options),
            revocations: None,
        };
        self.latest_snapshot = Self::project(&input);
    }

    /// Returns the latest unfiltered panel snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &ModSandboxAttestationPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the currently configured filter.
    #[must_use]
    pub const fn filter(&self) -> &ModSandboxAttestationFilter {
        &self.filter
    }

    /// Sets the active filter used by [`Self::active_snapshot`].
    pub fn set_filter(&mut self, filter: ModSandboxAttestationFilter) {
        self.filter = filter;
    }

    /// Resets the active filter to its empty default.
    pub fn clear_filter(&mut self) {
        self.filter = ModSandboxAttestationFilter::default();
    }

    /// Returns a filtered and sorted snapshot using the provided `filter`.
    #[must_use]
    pub fn filtered_snapshot(
        &self,
        filter: &ModSandboxAttestationFilter,
    ) -> ModSandboxAttestationPanelSnapshot {
        self.latest_snapshot.filtered(filter)
    }

    /// Returns a snapshot with the panel's active [`ModSandboxAttestationFilter`] applied.
    #[must_use]
    pub fn active_snapshot(&self) -> ModSandboxAttestationPanelSnapshot {
        self.latest_snapshot.filtered(&self.filter)
    }

    /// Returns the panel admission verdict of the latest unfiltered snapshot.
    #[must_use]
    pub const fn panel_verdict(&self) -> ModSandboxAttestationPanelVerdict {
        self.latest_snapshot.summary.panel_verdict
    }

    /// Returns `true` when the attestation is admitted (`Allow` or `AllowWithWarnings`).
    #[must_use]
    pub const fn can_admit(&self) -> bool {
        self.latest_snapshot.summary.can_admit
    }

    /// Returns `true` when any revocation hit applies to the current attestation.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.latest_snapshot.revocation_view.is_revoked
    }

    /// Returns `true` when both bundle and report self-digests are valid and bound to each other.
    #[must_use]
    pub const fn integrity_valid(&self) -> bool {
        self.latest_snapshot.integrity.bundle_self_digest_valid
            && self.latest_snapshot.integrity.report_self_digest_valid
            && self.latest_snapshot.integrity.report_matches_bundle_digest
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

    /// Formats a deterministic LF-only read-only text summary of the latest unfiltered snapshot.
    #[must_use]
    pub fn export_text_summary(&self) -> String {
        self.latest_snapshot.export_text_summary()
    }

    /// Alias of [`Self::export_text_summary`].
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.latest_snapshot.one_click_diagnostic_summary()
    }
}

fn project_snapshot_impl(
    input: &ModSandboxAttestationPanelInput<'_>,
) -> ModSandboxAttestationPanelSnapshot {
    let bundle = input.bundle;
    let computed_report: Option<ModSandboxAttestationVerificationReport> =
        if input.verification_report.is_none() {
            let default_options = ModSandboxAttestationVerifyOptions::at_epoch(bundle.issued_epoch);
            let options = input.verify_options.unwrap_or(&default_options);
            Some(verify_mod_sandbox_attestation(bundle, options))
        } else {
            None
        };
    let report = input
        .verification_report
        .or(computed_report.as_ref())
        .expect("verification report must be present");

    let bundle_self_digest_valid = bundle.verify_self_digest();
    let report_self_digest_valid = report.verify_self_digest();
    let report_matches_bundle_digest = report.attestation_digest_blake3
        == bundle.attestation_digest_blake3
        && report.mod_id == bundle.mod_id
        && report.package_kind == bundle.package_kind;

    let bundle_warnings_canonical = is_strictly_sorted(&bundle.warnings);
    let bundle_blockers_canonical = is_strictly_sorted(&bundle.blockers);

    let current_epoch = report.current_epoch;
    let epoch_status = if bundle.issued_epoch > bundle.valid_until_epoch {
        ModSandboxAttestationEpochStatus::InvertedWindow
    } else if current_epoch < bundle.issued_epoch {
        ModSandboxAttestationEpochStatus::NotYetValid
    } else if current_epoch > bundle.valid_until_epoch {
        ModSandboxAttestationEpochStatus::Expired
    } else {
        ModSandboxAttestationEpochStatus::Active
    };
    let remaining_valid_epochs = if epoch_status == ModSandboxAttestationEpochStatus::Active {
        bundle.valid_until_epoch.saturating_sub(current_epoch)
    } else {
        0
    };

    let mut raw_diagnostics: Vec<ModSandboxAttestationDiagnostic> = report.diagnostics.clone();
    if !report_self_digest_valid {
        raw_diagnostics.push(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::SelfDigestTampered,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("report_digest_blake3")),
            detail: format!(
                "verification report BLAKE3 self-digest mismatch: recorded `{}`",
                report.report_digest_hex()
            ),
        });
    }
    if !report_matches_bundle_digest {
        raw_diagnostics.push(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::AuditReportMismatch,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("attestation_digest_blake3")),
            detail: format!(
                "verification report target (`{}`, {}, `{}`) does not match bundle (`{}`, {}, `{}`)",
                report.mod_id.as_str(),
                report.package_kind.as_str(),
                report.attestation_digest_hex(),
                bundle.mod_id.as_str(),
                bundle.package_kind.as_str(),
                bundle.attestation_digest_hex()
            ),
        });
    }
    if report.schema_version != MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION {
        raw_diagnostics.push(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("report.schema_version")),
            detail: format!(
                "unsupported verification report schema_version {} (expected {MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION})",
                report.schema_version
            ),
        });
    }

    let mut canonical_diagnostics: BTreeSet<ModSandboxAttestationDiagnostic> =
        raw_diagnostics.into_iter().collect();
    let effective_revocations = input
        .revocations
        .or_else(|| input.verify_options.map(|o| &o.revocations));
    let revocation_view =
        build_revocation_view(bundle, effective_revocations, &canonical_diagnostics);

    if revocation_view.is_revoked
        && !canonical_diagnostics
            .iter()
            .any(|d| d.kind == ModSandboxAttestationDiagnosticKind::RevocationHit)
    {
        for hit in &revocation_view.hits {
            canonical_diagnostics.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::RevocationHit,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from(hit.scope.as_str())),
                detail: hit.detail.clone(),
            });
        }
    }

    let mut diag_ordinals: BTreeMap<(ModSandboxAttestationDiagnosticKind, Option<String>), usize> =
        BTreeMap::new();
    let mut diagnostics = Vec::with_capacity(canonical_diagnostics.len());
    for diag in canonical_diagnostics {
        let key = (diag.kind, diag.field.clone());
        let ord = diag_ordinals.entry(key).or_insert(0);
        let current_ord = *ord;
        *ord += 1;

        let category = classify_attestation_diagnostic_category(diag.kind);
        let panel_severity = classify_attestation_diagnostic_severity(diag.kind, diag.severity);
        let subject = diag.field.as_deref().unwrap_or("<bundle>");
        let entry_id = format!("{}:{subject}#{current_ord}", diag.kind.as_str());

        diagnostics.push(ModSandboxAttestationDiagnosticEntry {
            entry_id,
            kind: diag.kind,
            category,
            raw_severity: diag.severity,
            panel_severity,
            field: diag.field,
            is_blocking: panel_severity.is_blocking(),
            detail: diag.detail,
        });
    }
    sort_diagnostics(
        &mut diagnostics,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let mut canonical_violations: Vec<&ModSandboxViolation> =
        Vec::with_capacity(bundle.warnings.len() + bundle.blockers.len());
    canonical_violations.extend(bundle.warnings.iter());
    canonical_violations.extend(bundle.blockers.iter());
    canonical_violations.sort();

    let mut viol_ordinals: BTreeMap<(ModSandboxViolationKind, Option<String>), usize> =
        BTreeMap::new();
    let mut violations = Vec::with_capacity(canonical_violations.len());
    for violation in canonical_violations {
        let key = (violation.kind, violation.path.clone());
        let ord = viol_ordinals.entry(key).or_insert(0);
        let current_ord = *ord;
        *ord += 1;

        let panel_severity =
            classify_attestation_violation_severity(violation.kind, violation.severity);
        let subject = violation.path.as_deref().unwrap_or("<package>");
        let entry_id = format!("{}:{subject}#{current_ord}", violation.kind.as_str());

        violations.push(ModSandboxAttestationViolationEntry {
            entry_id,
            kind: violation.kind,
            asset_severity: violation.severity,
            panel_severity,
            path: violation.path.clone(),
            is_blocking: panel_severity.is_blocking(),
            detail: violation.detail.clone(),
        });
    }
    sort_violations(
        &mut violations,
        ModSandboxAttestationSortOrder::SeverityDescending,
    );

    let total_diagnostics = diagnostics.len();
    let total_bundle_violations = violations.len();

    let integrity = ModSandboxAttestationIntegrityView {
        bundle_schema_version: bundle.schema_version,
        report_schema_version: report.schema_version,
        bundle_self_digest_valid,
        report_self_digest_valid,
        report_matches_bundle_digest,
        bundle_warnings_canonical,
        bundle_blockers_canonical,
        issuer_id: bundle.issuer_id.clone(),
        issued_epoch: bundle.issued_epoch,
        valid_until_epoch: bundle.valid_until_epoch,
        current_epoch,
        epoch_status,
        remaining_valid_epochs,
        policy_preset: bundle.policy_preset,
        policy_digest_blake3: bundle.policy_digest_hex(),
        package_digest_blake3: bundle.package_digest_hex(),
        audit_report_digest_blake3: bundle.audit_report_digest_hex(),
        attestation_digest_blake3: bundle.attestation_digest_hex(),
        verification_report_digest_blake3: report.report_digest_hex(),
        bundle_verdict: bundle.verdict,
        verification_decision: report.decision,
    };

    let utilization = project_utilization(&bundle.utilization);
    let audited_paths: Vec<String> = bundle.audited_paths.iter().cloned().collect();

    let mut snapshot = ModSandboxAttestationPanelSnapshot {
        schema_version: MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION,
        bundle_label: input
            .bundle_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        mod_id: bundle.mod_id.clone(),
        package_kind: bundle.package_kind,
        integrity,
        revocation_view,
        utilization,
        audited_paths,
        tags: bundle.tags.clone(),
        diagnostics,
        violations,
        summary: ModSandboxAttestationSummary {
            total_audited_paths: 0,
            total_diagnostics,
            displayed_diagnostic_count: 0,
            info_diagnostic_count: 0,
            warning_diagnostic_count: 0,
            blocking_diagnostic_count: 0,
            total_bundle_violations,
            displayed_violation_count: 0,
            displayed_warning_violation_count: 0,
            displayed_blocker_violation_count: 0,
            revocation_hit_count: 0,
            severity_counts: BTreeMap::new(),
            category_counts: BTreeMap::new(),
            diagnostic_kind_counts: BTreeMap::new(),
            highest_severity: None,
            health_score_permille: 1000,
            risk_score_permille: 0,
            panel_verdict: ModSandboxAttestationPanelVerdict::Allow,
            can_admit: true,
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summary_and_hash(total_diagnostics, total_bundle_violations, true);
    snapshot
}

fn build_revocation_view(
    bundle: &ModSandboxAttestationBundle,
    revocations: Option<&ModSandboxRevocationList>,
    diagnostics: &BTreeSet<ModSandboxAttestationDiagnostic>,
) -> ModSandboxAttestationRevocationView {
    let mut hit_set: BTreeSet<ModSandboxAttestationRevocationHit> = BTreeSet::new();
    let att_hex = bundle.attestation_digest_hex();
    let pkg_hex = bundle.package_digest_hex();

    let (
        revoked_attestation_digest_count,
        revoked_package_digest_count,
        revoked_mod_id_count,
        revoked_issuer_count,
    ) = if let Some(list) = revocations {
        if list
            .revoked_attestation_digests
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&att_hex))
        {
            hit_set.insert(ModSandboxAttestationRevocationHit {
                hit_id: format!(
                    "{}:{att_hex}",
                    ModSandboxAttestationRevocationScope::AttestationDigest.as_str()
                ),
                scope: ModSandboxAttestationRevocationScope::AttestationDigest,
                matched_value: att_hex.clone(),
                detail: format!("attestation digest `{att_hex}` is revoked"),
            });
        }
        if list
            .revoked_package_digests
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&pkg_hex))
        {
            hit_set.insert(ModSandboxAttestationRevocationHit {
                hit_id: format!(
                    "{}:{pkg_hex}",
                    ModSandboxAttestationRevocationScope::PackageDigest.as_str()
                ),
                scope: ModSandboxAttestationRevocationScope::PackageDigest,
                matched_value: pkg_hex.clone(),
                detail: format!("package digest `{pkg_hex}` is revoked"),
            });
        }
        if list.revoked_mod_ids.contains(&bundle.mod_id) {
            let mod_str = bundle.mod_id.as_str().to_owned();
            hit_set.insert(ModSandboxAttestationRevocationHit {
                hit_id: format!(
                    "{}:{mod_str}",
                    ModSandboxAttestationRevocationScope::ModId.as_str()
                ),
                scope: ModSandboxAttestationRevocationScope::ModId,
                matched_value: mod_str.clone(),
                detail: format!("mod `{mod_str}` is revoked"),
            });
        }
        if list
            .revoked_issuers
            .iter()
            .any(|issuer| issuer.trim() == bundle.issuer_id.trim())
        {
            let issuer_trimmed = bundle.issuer_id.trim().to_owned();
            hit_set.insert(ModSandboxAttestationRevocationHit {
                hit_id: format!(
                    "{}:{issuer_trimmed}",
                    ModSandboxAttestationRevocationScope::Issuer.as_str()
                ),
                scope: ModSandboxAttestationRevocationScope::Issuer,
                matched_value: issuer_trimmed.clone(),
                detail: format!("issuer `{issuer_trimmed}` is revoked"),
            });
        }
        (
            list.revoked_attestation_digests.len(),
            list.revoked_package_digests.len(),
            list.revoked_mod_ids.len(),
            list.revoked_issuers.len(),
        )
    } else {
        (0, 0, 0, 0)
    };

    for diag in diagnostics {
        if diag.kind != ModSandboxAttestationDiagnosticKind::RevocationHit {
            continue;
        }
        let (scope, matched_value) = match diag.field.as_deref() {
            Some("attestation_digest_blake3" | "attestation_digest") => (
                ModSandboxAttestationRevocationScope::AttestationDigest,
                att_hex.clone(),
            ),
            Some("package_digest_blake3" | "package_digest") => (
                ModSandboxAttestationRevocationScope::PackageDigest,
                pkg_hex.clone(),
            ),
            Some("mod_id") => (
                ModSandboxAttestationRevocationScope::ModId,
                bundle.mod_id.as_str().to_owned(),
            ),
            Some("issuer_id" | "issuer") => (
                ModSandboxAttestationRevocationScope::Issuer,
                bundle.issuer_id.trim().to_owned(),
            ),
            _ => (
                ModSandboxAttestationRevocationScope::AttestationDigest,
                att_hex.clone(),
            ),
        };
        let hit_id = format!("{}:{matched_value}", scope.as_str());
        if !hit_set.iter().any(|h| h.hit_id == hit_id) {
            hit_set.insert(ModSandboxAttestationRevocationHit {
                hit_id,
                scope,
                matched_value,
                detail: diag.detail.clone(),
            });
        }
    }

    let hits: Vec<ModSandboxAttestationRevocationHit> = hit_set.into_iter().collect();
    let total_revocation_rules = revoked_attestation_digest_count
        + revoked_package_digest_count
        + revoked_mod_id_count
        + revoked_issuer_count;

    ModSandboxAttestationRevocationView {
        revoked_attestation_digest_count,
        revoked_package_digest_count,
        revoked_mod_id_count,
        revoked_issuer_count,
        total_revocation_rules,
        is_revoked: !hits.is_empty(),
        hits,
    }
}

fn project_utilization(u: &ModSandboxUtilization) -> ModSandboxAttestationUtilizationOverview {
    let peak_utilization_bps = u
        .file_count_bps
        .max(u.total_bytes_bps)
        .max(u.largest_file_bps);
    ModSandboxAttestationUtilizationOverview {
        file_count: u.file_count,
        max_file_count: u.max_file_count,
        file_count_bps: u.file_count_bps,
        total_bytes: u.total_bytes,
        max_total_bytes: u.max_total_bytes,
        total_bytes_bps: u.total_bytes_bps,
        largest_file_bytes: u.largest_file_bytes,
        max_single_file_bytes: u.max_single_file_bytes,
        largest_file_bps: u.largest_file_bps,
        max_observed_path_depth: u.max_observed_path_depth,
        max_allowed_path_depth: u.max_allowed_path_depth,
        override_entry_count: u.override_entry_count,
        override_ratio_bps: u.override_ratio_bps,
        max_override_ratio_bps: u.max_override_ratio_bps,
        peak_utilization_bps,
    }
}

fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn sort_diagnostics(
    diagnostics: &mut [ModSandboxAttestationDiagnosticEntry],
    order: ModSandboxAttestationSortOrder,
) {
    diagnostics.sort_by(|left, right| {
        let primary = match order {
            ModSandboxAttestationSortOrder::SeverityDescending => right
                .panel_severity
                .rank()
                .cmp(&left.panel_severity.rank())
                .then_with(|| left.category.tag().cmp(&right.category.tag()))
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.field.cmp(&right.field)),
            ModSandboxAttestationSortOrder::CategoryThenKind => left
                .category
                .tag()
                .cmp(&right.category.tag())
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.field.cmp(&right.field)),
            ModSandboxAttestationSortOrder::KindAscending => left
                .kind
                .cmp(&right.kind)
                .then_with(|| left.field.cmp(&right.field)),
            ModSandboxAttestationSortOrder::FieldAscending => left
                .field
                .cmp(&right.field)
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.kind.cmp(&right.kind)),
        };
        if primary != Ordering::Equal {
            return primary;
        }
        left.entry_id
            .cmp(&right.entry_id)
            .then_with(|| left.detail.cmp(&right.detail))
    });
}

fn sort_violations(
    violations: &mut [ModSandboxAttestationViolationEntry],
    order: ModSandboxAttestationSortOrder,
) {
    violations.sort_by(|left, right| {
        let primary = match order {
            ModSandboxAttestationSortOrder::SeverityDescending => right
                .panel_severity
                .rank()
                .cmp(&left.panel_severity.rank())
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.path.cmp(&right.path)),
            ModSandboxAttestationSortOrder::CategoryThenKind
            | ModSandboxAttestationSortOrder::KindAscending => left
                .kind
                .cmp(&right.kind)
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.path.cmp(&right.path)),
            ModSandboxAttestationSortOrder::FieldAscending => left
                .path
                .cmp(&right.path)
                .then_with(|| right.panel_severity.rank().cmp(&left.panel_severity.rank()))
                .then_with(|| left.kind.cmp(&right.kind)),
        };
        if primary != Ordering::Equal {
            return primary;
        }
        left.entry_id
            .cmp(&right.entry_id)
            .then_with(|| left.detail.cmp(&right.detail))
    });
}

fn encode_snapshot_canonical_bytes_into(
    snapshot: &ModSandboxAttestationPanelSnapshot,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(MOD_SANDBOX_ATTESTATION_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_opt_str(out, snapshot.bundle_label.as_deref());
    encode_str(out, snapshot.mod_id.as_str());
    encode_str(out, snapshot.package_kind.as_str());

    let i = &snapshot.integrity;
    encode_u32(out, i.bundle_schema_version);
    encode_u32(out, i.report_schema_version);
    encode_bool(out, i.bundle_self_digest_valid);
    encode_bool(out, i.report_self_digest_valid);
    encode_bool(out, i.report_matches_bundle_digest);
    encode_bool(out, i.bundle_warnings_canonical);
    encode_bool(out, i.bundle_blockers_canonical);
    encode_str(out, &i.issuer_id);
    encode_u64(out, i.issued_epoch);
    encode_u64(out, i.valid_until_epoch);
    encode_u64(out, i.current_epoch);
    out.push(i.epoch_status.tag());
    encode_u64(out, i.remaining_valid_epochs);
    encode_str(out, i.policy_preset.as_str());
    encode_str(out, &i.policy_digest_blake3);
    encode_str(out, &i.package_digest_blake3);
    encode_str(out, &i.audit_report_digest_blake3);
    encode_str(out, &i.attestation_digest_blake3);
    encode_str(out, &i.verification_report_digest_blake3);
    encode_str(out, i.bundle_verdict.as_str());
    encode_str(out, i.verification_decision.as_str());

    let r = &snapshot.revocation_view;
    encode_len(out, r.revoked_attestation_digest_count);
    encode_len(out, r.revoked_package_digest_count);
    encode_len(out, r.revoked_mod_id_count);
    encode_len(out, r.revoked_issuer_count);
    encode_len(out, r.total_revocation_rules);
    encode_bool(out, r.is_revoked);
    encode_len(out, r.hits.len());
    for hit in &r.hits {
        encode_revocation_hit(out, hit);
    }

    let u = &snapshot.utilization;
    encode_u64(out, u.file_count);
    encode_u64(out, u.max_file_count);
    encode_u32(out, u.file_count_bps);
    encode_u64(out, u.total_bytes);
    encode_u64(out, u.max_total_bytes);
    encode_u32(out, u.total_bytes_bps);
    encode_u64(out, u.largest_file_bytes);
    encode_u64(out, u.max_single_file_bytes);
    encode_u32(out, u.largest_file_bps);
    encode_u32(out, u.max_observed_path_depth);
    encode_u32(out, u.max_allowed_path_depth);
    encode_u64(out, u.override_entry_count);
    encode_u32(out, u.override_ratio_bps);
    encode_u32(out, u.max_override_ratio_bps);
    encode_u32(out, u.peak_utilization_bps);

    encode_len(out, snapshot.audited_paths.len());
    for path in &snapshot.audited_paths {
        encode_str(out, path);
    }

    encode_len(out, snapshot.tags.len());
    for (k, v) in &snapshot.tags {
        encode_str(out, k);
        encode_str(out, v);
    }

    encode_len(out, snapshot.diagnostics.len());
    for diag in &snapshot.diagnostics {
        encode_diagnostic_entry(out, diag);
    }

    encode_len(out, snapshot.violations.len());
    for violation in &snapshot.violations {
        encode_violation_entry(out, violation);
    }

    let s = &snapshot.summary;
    encode_len(out, s.total_audited_paths);
    encode_len(out, s.total_diagnostics);
    encode_len(out, s.displayed_diagnostic_count);
    encode_len(out, s.info_diagnostic_count);
    encode_len(out, s.warning_diagnostic_count);
    encode_len(out, s.blocking_diagnostic_count);
    encode_len(out, s.total_bundle_violations);
    encode_len(out, s.displayed_violation_count);
    encode_len(out, s.displayed_warning_violation_count);
    encode_len(out, s.displayed_blocker_violation_count);
    encode_len(out, s.revocation_hit_count);
    encode_str_usize_map(out, &s.severity_counts);
    encode_str_usize_map(out, &s.category_counts);
    encode_str_usize_map(out, &s.diagnostic_kind_counts);
    encode_opt_u8(
        out,
        s.highest_severity
            .map(ModSandboxAttestationPanelSeverity::tag),
    );
    encode_u32(out, s.health_score_permille);
    encode_u32(out, s.risk_score_permille);
    out.push(s.panel_verdict.tag());
    encode_bool(out, s.can_admit);
    encode_str(out, &s.one_line_summary);
}

fn encode_diff_canonical_bytes_into(diff: &ModSandboxAttestationPanelDiff, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_SANDBOX_ATTESTATION_DIFF_DIGEST_DOMAIN);
    encode_u32(out, diff.schema_version);
    encode_str(out, &diff.before_state_hash);
    encode_str(out, &diff.after_state_hash);
    encode_bool(out, diff.state_hash_changed);
    out.push(diff.before_verdict.tag());
    out.push(diff.after_verdict.tag());
    encode_bool(out, diff.verdict_changed);
    encode_str(out, diff.before_decision.as_str());
    encode_str(out, diff.after_decision.as_str());
    encode_bool(out, diff.decision_changed);
    out.push(diff.before_epoch_status.tag());
    out.push(diff.after_epoch_status.tag());
    encode_bool(out, diff.epoch_status_changed);
    encode_bool(out, diff.policy_digest_changed);
    encode_bool(out, diff.package_digest_changed);
    encode_bool(out, diff.audit_report_digest_changed);
    encode_bool(out, diff.attestation_digest_changed);
    out.extend_from_slice(&diff.health_score_delta_permille.to_le_bytes());

    encode_len(out, diff.added_diagnostics.len());
    for diag in &diff.added_diagnostics {
        encode_diagnostic_entry(out, diag);
    }
    encode_len(out, diff.resolved_diagnostics.len());
    for diag in &diff.resolved_diagnostics {
        encode_diagnostic_entry(out, diag);
    }

    encode_len(out, diff.added_violations.len());
    for violation in &diff.added_violations {
        encode_violation_entry(out, violation);
    }
    encode_len(out, diff.resolved_violations.len());
    for violation in &diff.resolved_violations {
        encode_violation_entry(out, violation);
    }

    encode_len(out, diff.added_revocation_hits.len());
    for hit in &diff.added_revocation_hits {
        encode_revocation_hit(out, hit);
    }
    encode_len(out, diff.resolved_revocation_hits.len());
    for hit in &diff.resolved_revocation_hits {
        encode_revocation_hit(out, hit);
    }

    encode_len(out, diff.added_audited_paths.len());
    for path in &diff.added_audited_paths {
        encode_str(out, path);
    }
    encode_len(out, diff.removed_audited_paths.len());
    for path in &diff.removed_audited_paths {
        encode_str(out, path);
    }

    encode_len(out, diff.changed_tags.len());
    for (k, (before_val, after_val)) in &diff.changed_tags {
        encode_str(out, k);
        encode_opt_str(out, before_val.as_deref());
        encode_opt_str(out, after_val.as_deref());
    }
}

fn encode_revocation_hit(out: &mut Vec<u8>, hit: &ModSandboxAttestationRevocationHit) {
    encode_str(out, &hit.hit_id);
    out.push(hit.scope.tag());
    encode_str(out, &hit.matched_value);
    encode_str(out, &hit.detail);
}

fn encode_diagnostic_entry(out: &mut Vec<u8>, diag: &ModSandboxAttestationDiagnosticEntry) {
    encode_str(out, &diag.entry_id);
    encode_str(out, diag.kind.as_str());
    out.push(diag.category.tag());
    encode_str(out, diag.raw_severity.as_str());
    out.push(diag.panel_severity.tag());
    encode_opt_str(out, diag.field.as_deref());
    encode_bool(out, diag.is_blocking);
    encode_str(out, &diag.detail);
}

fn encode_violation_entry(out: &mut Vec<u8>, violation: &ModSandboxAttestationViolationEntry) {
    encode_str(out, &violation.entry_id);
    encode_str(out, violation.kind.as_str());
    encode_str(out, violation.asset_severity.as_str());
    out.push(violation.panel_severity.tag());
    encode_opt_str(out, violation.path.as_deref());
    encode_bool(out, violation.is_blocking);
    encode_str(out, &violation.detail);
}

fn encode_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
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
    use unbound_engine_assets::{
        ModAuditAssetEntry, ModAuditPackageInput, ModSandboxAttestationIssueOptions,
        ModSandboxQuotaPolicy, issue_mod_sandbox_attestation,
    };

    use super::*;

    fn id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn valid_hex(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    #[test]
    fn clean_attestation_projects_allow_and_roundtrips() {
        let policy = ModSandboxQuotaPolicy::strict();
        let pkg = ModAuditPackageInput::full_bundle(
            id("community.armory"),
            vec![
                ModAuditAssetEntry::new("data/weapons.ron", 2048)
                    .with_content_blake3_hex(valid_hex('a')),
                ModAuditAssetEntry::new("textures/sword.png", 8192)
                    .with_content_blake3_hex(valid_hex('b')),
            ],
        );
        let issue_opts = ModSandboxAttestationIssueOptions::new("ci-release-signer", 100, 500)
            .with_tag("channel", "stable");
        let bundle =
            issue_mod_sandbox_attestation(&pkg, &policy, &issue_opts).expect("issue bundle");

        let verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(200)
            .with_expected_policy(policy)
            .with_expected_package_input(pkg);
        let panel = ModSandboxAttestationPanel::new(bundle, verify_opts);
        let snap = panel.snapshot();

        assert_eq!(
            snap.schema_version,
            MOD_SANDBOX_ATTESTATION_PANEL_SCHEMA_VERSION
        );
        assert!(panel.integrity_valid());
        assert!(panel.can_admit());
        assert!(!panel.is_revoked());
        assert_eq!(
            panel.panel_verdict(),
            ModSandboxAttestationPanelVerdict::Allow
        );
        assert_eq!(
            snap.integrity.epoch_status,
            ModSandboxAttestationEpochStatus::Active
        );
        assert_eq!(snap.integrity.remaining_valid_epochs, 300);
        assert_eq!(snap.summary.health_score_permille, 1000);
        assert_eq!(snap.summary.risk_score_permille, 0);
        assert!(snap.verify_self_digest());

        let json = panel.to_canonical_json().expect("json");
        let parsed = ModSandboxAttestationPanelSnapshot::from_json_str(&json).expect("from json");
        assert_eq!(parsed, *snap);

        let ron = panel.to_canonical_ron().expect("ron");
        let parsed_ron = ModSandboxAttestationPanelSnapshot::from_ron_str(&ron).expect("from ron");
        assert_eq!(parsed_ron, *snap);
    }
}
