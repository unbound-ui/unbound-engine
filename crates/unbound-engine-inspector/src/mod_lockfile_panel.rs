//! Deterministic Mod lockfile integrity and profile drift inspection panel.
//!
//! Projects a [`ModManifestLockfile`], the currently observed active profile
//! ([`ModLockfileObservedMod`]), optional precomputed [`ModLockfileVerificationReport`] or
//! [`ModLockfileDiffReport`], and [`ModManifest`] capability declarations into a strongly-typed
//! [`ModLockfilePanelSnapshot`] with deterministic filtering, sorting, launch/relock verdicts,
//! domain-separated BLAKE3 digests, and canonical RON/JSON serialization (including reusable-buffer
//! `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    ModCapability, ModId, ModLockedAssetEntry, ModLockedModEntry, ModLockfileAssetChangeKind,
    ModLockfileDiagnostic, ModLockfileDiffReport, ModLockfileModChangeKind, ModLockfileObservedMod,
    ModLockfileVerificationReport, ModLockfileVerificationStatus, ModLockfileVerifyOptions,
    ModLockfileViolationKind, ModManifest, ModManifestLockfile, ModSemVer, normalize_asset_path,
    verify_mod_lockfile_with_options,
};

use crate::error::InspectorError;

/// Schema version for serialized [`ModLockfilePanelSnapshot`] documents.
pub const MOD_LOCKFILE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModLockfilePanelSnapshot`] BLAKE3 state digests.
pub const MOD_LOCKFILE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-lockfile-panel:v1\0";

/// Severity level for Mod lockfile integrity and profile drift diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileSeverity {
    /// Informational observation.
    Info,
    /// Non-tamper profile drift (for example, load-order shift or extra unregistered file/mod).
    Warning,
    /// Structural profile mismatch (for example, missing mod/file or version drift).
    Error,
    /// Cryptographic integrity failure (tampered asset, manifest hash mismatch, or lockfile digest failure).
    Critical,
}

impl ModLockfileSeverity {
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

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Per-Mod integrity verification state in the lockfile panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileIntegrityState {
    /// All locked metadata and file digests matched the active profile.
    Verified,
    /// One or more unregistered files or an extra unregistered Mod were found.
    UnregisteredFiles,
    /// One or more locked files or the Mod itself are missing from the active profile.
    MissingFiles,
    /// Files are intact, but Mod version or load order drifted from the lockfile.
    MetadataDrifted,
    /// Content digest, manifest digest, or lockfile self-digest failed verification (tampered/drifted).
    DigestTampered,
}

impl ModLockfileIntegrityState {
    /// Returns the canonical snake_case label for this integrity state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::UnregisteredFiles => "unregistered_files",
            Self::MissingFiles => "missing_files",
            Self::MetadataDrifted => "metadata_drifted",
            Self::DigestTampered => "digest_tampered",
        }
    }

    /// Returns a deterministic severity precedence rank (`0` = Verified .. `4` = DigestTampered).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Verified => 0,
            Self::UnregisteredFiles => 1,
            Self::MissingFiles => 2,
            Self::MetadataDrifted => 3,
            Self::DigestTampered => 4,
        }
    }

    /// Returns `true` when this Mod passed lockfile verification with zero drift.
    #[must_use]
    pub const fn is_clean(self) -> bool {
        matches!(self, Self::Verified)
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Kind of profile-vs-lockfile drift or integrity violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileDriftKind {
    /// Active profile contains a Mod not recorded in the lockfile.
    ModAdded,
    /// Lockfile expects a Mod that is missing from the active profile.
    ModRemoved,
    /// Active Mod semantic version differs from the locked version.
    VersionChanged,
    /// Active Mod load order index differs from the locked load order.
    LoadOrderChanged,
    /// Active Mod manifest BLAKE3 digest differs from the locked digest.
    ManifestHashChanged,
    /// A locked virtual asset file is missing from the active Mod.
    AssetMissing,
    /// An active Mod contains an extra asset file not recorded in the lockfile.
    AssetUnregistered,
    /// An active asset file's BLAKE3 digest or byte length differs from the lockfile.
    AssetTampered,
    /// Lockfile entry or overall self-digest does not match its canonical body.
    LockfileDigestMismatch,
}

impl ModLockfileDriftKind {
    /// Returns the canonical snake_case label for this drift kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModAdded => "mod_added",
            Self::ModRemoved => "mod_removed",
            Self::VersionChanged => "version_changed",
            Self::LoadOrderChanged => "load_order_changed",
            Self::ManifestHashChanged => "manifest_hash_changed",
            Self::AssetMissing => "asset_missing",
            Self::AssetUnregistered => "asset_unregistered",
            Self::AssetTampered => "asset_tampered",
            Self::LockfileDigestMismatch => "lockfile_digest_mismatch",
        }
    }

    /// Maps an asset-layer [`ModLockfileViolationKind`] to a panel [`ModLockfileDriftKind`].
    #[must_use]
    pub const fn from_violation_kind(kind: ModLockfileViolationKind) -> Self {
        match kind {
            ModLockfileViolationKind::LockfileDigestMismatch => Self::LockfileDigestMismatch,
            ModLockfileViolationKind::MissingMod => Self::ModRemoved,
            ModLockfileViolationKind::ExtraMod => Self::ModAdded,
            ModLockfileViolationKind::VersionDrift => Self::VersionChanged,
            ModLockfileViolationKind::LoadOrderDrift => Self::LoadOrderChanged,
            ModLockfileViolationKind::ManifestHashMismatch => Self::ManifestHashChanged,
            ModLockfileViolationKind::MissingAsset => Self::AssetMissing,
            ModLockfileViolationKind::ExtraUnregisteredAsset => Self::AssetUnregistered,
            ModLockfileViolationKind::AssetHashTampered => Self::AssetTampered,
        }
    }

    /// Returns the default diagnostic severity for this drift kind.
    #[must_use]
    pub const fn default_severity(self) -> ModLockfileSeverity {
        classify_drift_kind_severity(self)
    }

    /// Returns `true` when this drift kind indicates cryptographic tampering or digest corruption.
    #[must_use]
    pub const fn is_tamper(self) -> bool {
        matches!(
            self,
            Self::LockfileDigestMismatch | Self::AssetTampered | Self::ManifestHashChanged
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ModAdded => 0,
            Self::ModRemoved => 1,
            Self::VersionChanged => 2,
            Self::LoadOrderChanged => 3,
            Self::ManifestHashChanged => 4,
            Self::AssetMissing => 5,
            Self::AssetUnregistered => 6,
            Self::AssetTampered => 7,
            Self::LockfileDigestMismatch => 8,
        }
    }
}

/// Classifies a [`ModLockfileDriftKind`] into a deterministic [`ModLockfileSeverity`].
#[must_use]
pub const fn classify_drift_kind_severity(kind: ModLockfileDriftKind) -> ModLockfileSeverity {
    match kind {
        ModLockfileDriftKind::LockfileDigestMismatch
        | ModLockfileDriftKind::AssetTampered
        | ModLockfileDriftKind::ManifestHashChanged => ModLockfileSeverity::Critical,
        ModLockfileDriftKind::ModRemoved
        | ModLockfileDriftKind::AssetMissing
        | ModLockfileDriftKind::VersionChanged => ModLockfileSeverity::Error,
        ModLockfileDriftKind::LoadOrderChanged
        | ModLockfileDriftKind::ModAdded
        | ModLockfileDriftKind::AssetUnregistered => ModLockfileSeverity::Warning,
    }
}

/// Classifies an asset-layer [`ModLockfileViolationKind`] into a deterministic [`ModLockfileSeverity`].
#[must_use]
pub const fn classify_lockfile_violation_severity(
    kind: ModLockfileViolationKind,
) -> ModLockfileSeverity {
    classify_drift_kind_severity(ModLockfileDriftKind::from_violation_kind(kind))
}

/// Launch gate and relock conclusion derived from lockfile verification and drift analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileLaunchVerdict {
    /// Lockfile and active profile match with zero drift; launch is permitted.
    AllowLaunch,
    /// Active profile drifted from lockfile without cryptographic tampering; relocking is required before launch.
    RelockRequired,
    /// Cryptographic digest tampering or lockfile corruption detected; launch is strictly blocked.
    BlockedTampered,
}

impl ModLockfileLaunchVerdict {
    /// Returns the canonical snake_case label for this verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowLaunch => "allow_launch",
            Self::RelockRequired => "relock_required",
            Self::BlockedTampered => "blocked_tampered",
        }
    }

    /// Returns `true` if launching with the current profile is allowed.
    #[must_use]
    pub const fn allows_launch(self) -> bool {
        matches!(self, Self::AllowLaunch)
    }

    /// Returns `true` if the lockfile must be regenerated/relocked to reconcile the profile.
    #[must_use]
    pub const fn requires_relock(self) -> bool {
        !matches!(self, Self::AllowLaunch)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AllowLaunch => 0,
            Self::RelockRequired => 1,
            Self::BlockedTampered => 2,
        }
    }
}

/// Deterministic sort order for Mod rows and drift items in [`ModLockfilePanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModLockfileSortOrder {
    /// Sort by effective load order ascending, then Mod ID ascending.
    #[default]
    LoadOrderAscending,
    /// Sort by highest severity descending, then effective load order ascending, then Mod ID ascending.
    SeverityDescending,
    /// Sort lexicographically by Mod ID ascending.
    ModIdAscending,
    /// Sort by drift item count descending, then highest severity descending, then Mod ID ascending.
    DriftCountDescending,
}

impl ModLockfileSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LoadOrderAscending => "load_order_ascending",
            Self::SeverityDescending => "severity_descending",
            Self::ModIdAscending => "mod_id_ascending",
            Self::DriftCountDescending => "drift_count_descending",
        }
    }
}

/// Deterministic filter and sort specification for [`ModLockfilePanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileFilter {
    /// Minimum severity threshold (inclusive).
    pub min_severity: Option<ModLockfileSeverity>,
    /// Explicit set of allowed severities (empty means all severities).
    pub severities: BTreeSet<ModLockfileSeverity>,
    /// Explicit set of allowed drift kinds (empty means all drift kinds).
    pub drift_kinds: BTreeSet<ModLockfileDriftKind>,
    /// Explicit set of allowed per-Mod integrity states (empty means all states).
    pub integrity_states: BTreeSet<ModLockfileIntegrityState>,
    /// Explicit set of allowed Mod IDs (empty means all Mods).
    pub mod_ids: BTreeSet<ModId>,
    /// Case-insensitive Mod ID prefix filter.
    pub mod_id_prefix: Option<String>,
    /// Explicit set of required/matched [`ModCapability`] permissions (empty means all).
    pub capabilities: BTreeSet<ModCapability>,
    /// When `true`, a Mod must declare ALL capabilities in `capabilities`; otherwise ANY suffices.
    pub require_all_capabilities: bool,
    /// When `true`, hides clean verified Mods that have zero drift items.
    pub only_drifted_mods: bool,
    /// Deterministic ordering applied to both `mods` and `drift_items`.
    pub sort_order: ModLockfileSortOrder,
}

impl ModLockfileFilter {
    /// Creates an empty default filter (`LoadOrderAscending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModLockfileSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Adds an exact severity filter.
    #[must_use]
    pub fn with_severity(mut self, severity: ModLockfileSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Adds a drift kind filter.
    #[must_use]
    pub fn with_drift_kind(mut self, kind: ModLockfileDriftKind) -> Self {
        self.drift_kinds.insert(kind);
        self
    }

    /// Adds a per-Mod integrity state filter.
    #[must_use]
    pub fn with_integrity_state(mut self, state: ModLockfileIntegrityState) -> Self {
        self.integrity_states.insert(state);
        self
    }

    /// Adds an exact Mod ID filter.
    #[must_use]
    pub fn with_mod_id(mut self, mod_id: ModId) -> Self {
        self.mod_ids.insert(mod_id);
        self
    }

    /// Sets a case-insensitive Mod ID prefix filter.
    #[must_use]
    pub fn with_mod_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mod_id_prefix = Some(prefix.into());
        self
    }

    /// Adds a [`ModCapability`] permission category filter.
    #[must_use]
    pub fn with_capability(mut self, capability: ModCapability) -> Self {
        self.capabilities.insert(capability);
        self
    }

    /// Sets whether all specified capabilities are required (`true`) or any single one (`false`).
    #[must_use]
    pub const fn with_require_all_capabilities(mut self, require_all: bool) -> Self {
        self.require_all_capabilities = require_all;
        self
    }

    /// Sets whether to include only Mods with at least one drift item.
    #[must_use]
    pub const fn with_only_drifted_mods(mut self, only_drifted: bool) -> Self {
        self.only_drifted_mods = only_drifted;
        self
    }

    /// Sets the deterministic sort order.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModLockfileSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_severity.is_none()
            && self.severities.is_empty()
            && self.drift_kinds.is_empty()
            && self.integrity_states.is_empty()
            && self.mod_ids.is_empty()
            && self.normalized_mod_id_prefix().is_none()
            && self.capabilities.is_empty()
            && !self.only_drifted_mods
    }

    fn normalized_mod_id_prefix(&self) -> Option<String> {
        self.mod_id_prefix
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn has_drift_predicates(&self) -> bool {
        self.min_severity.is_some() || !self.severities.is_empty() || !self.drift_kinds.is_empty()
    }

    fn matches_severity(&self, severity: ModLockfileSeverity) -> bool {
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

    fn matches_drift_kind(&self, kind: ModLockfileDriftKind) -> bool {
        self.drift_kinds.is_empty() || self.drift_kinds.contains(&kind)
    }

    fn matches_integrity_state(&self, state: ModLockfileIntegrityState) -> bool {
        self.integrity_states.is_empty() || self.integrity_states.contains(&state)
    }

    fn matches_mod_id(&self, mod_id: Option<&ModId>) -> bool {
        if !self.mod_ids.is_empty() {
            let Some(id) = mod_id else {
                return false;
            };
            if !self.mod_ids.contains(id) {
                return false;
            }
        }
        if let Some(prefix) = self.normalized_mod_id_prefix() {
            let Some(id) = mod_id else {
                return false;
            };
            if !id.as_str().to_ascii_lowercase().starts_with(&prefix) {
                return false;
            }
        }
        true
    }

    fn matches_capabilities(&self, caps: &BTreeSet<ModCapability>) -> bool {
        if self.capabilities.is_empty() {
            return true;
        }
        if self.require_all_capabilities {
            self.capabilities.iter().all(|cap| caps.contains(cap))
        } else {
            self.capabilities.iter().any(|cap| caps.contains(cap))
        }
    }
}

/// Per-Mod lockfile integrity and profile comparison row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileModEntry {
    /// Canonical Mod identifier.
    pub mod_id: ModId,
    /// Optional human-readable display name from [`ModManifest`].
    pub display_name: Option<String>,
    /// Load order recorded in the lockfile (if present in lockfile).
    pub locked_load_order: Option<usize>,
    /// Load order observed in the active profile (if present in profile).
    pub observed_load_order: Option<usize>,
    /// Semantic version recorded in the lockfile.
    pub locked_version: Option<ModSemVer>,
    /// Semantic version observed in the active profile.
    pub observed_version: Option<ModSemVer>,
    /// Declared capability permissions for this Mod.
    pub capabilities: BTreeSet<ModCapability>,
    /// Number of assets recorded for this Mod in the lockfile.
    pub locked_asset_count: usize,
    /// Number of assets observed for this Mod in the active profile.
    pub observed_asset_count: usize,
    /// Total locked asset bytes for this Mod.
    pub locked_total_bytes: u64,
    /// Total observed asset bytes for this Mod.
    pub observed_total_bytes: u64,
    /// Hex-encoded locked `mod_content_blake3` digest (if present in lockfile).
    pub locked_content_blake3: Option<String>,
    /// Hex-encoded manifest BLAKE3 digest (locked or observed).
    pub manifest_blake3: Option<String>,
    /// Aggregated integrity verification state for this Mod.
    pub integrity_state: ModLockfileIntegrityState,
    /// Highest diagnostic severity affecting this Mod, if any.
    pub highest_severity: Option<ModLockfileSeverity>,
    /// Number of locked assets missing from the active profile.
    pub missing_asset_count: usize,
    /// Number of extra unregistered assets found in the active profile.
    pub unregistered_asset_count: usize,
    /// Number of assets failing BLAKE3/size integrity verification.
    pub tampered_asset_count: usize,
    /// Total number of drift items associated with this Mod.
    pub drift_count: usize,
    /// Whether this Mod's load order drifted from the lockfile.
    pub has_load_order_drift: bool,
    /// Whether this Mod's version drifted from the lockfile.
    pub has_version_drift: bool,
    /// Whether this Mod's manifest BLAKE3 digest mismatched.
    pub has_manifest_mismatch: bool,
    /// Whether this Mod's locked entry digest mismatched its canonical body.
    pub has_lockfile_digest_mismatch: bool,
    /// Whether this Mod is present in the lockfile but missing from the active profile.
    pub is_missing_from_profile: bool,
    /// Whether this Mod is present in the active profile but absent from the lockfile.
    pub is_extra_in_profile: bool,
}

impl ModLockfileModEntry {
    /// Returns the effective load order used for deterministic load-order sorting.
    #[must_use]
    pub const fn effective_load_order(&self) -> usize {
        if let Some(order) = self.observed_load_order {
            order
        } else if let Some(order) = self.locked_load_order {
            order
        } else {
            usize::MAX
        }
    }
}

/// Structured profile-vs-lockfile drift or integrity violation item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileDriftItem {
    /// Deterministic identifier (`<kind>:<mod_id>:<virtual_path>`).
    pub drift_id: String,
    /// Classification of this drift or integrity violation.
    pub kind: ModLockfileDriftKind,
    /// Deterministic severity level.
    pub severity: ModLockfileSeverity,
    /// Associated Mod ID (`None` for lockfile-wide self-digest failure).
    pub mod_id: Option<ModId>,
    /// Associated normalized virtual asset path, when applicable.
    pub virtual_path: Option<String>,
    /// Capability permissions declared by the associated Mod.
    pub capabilities: BTreeSet<ModCapability>,
    /// Expected value from the lockfile (version, load order, or digest).
    pub expected: Option<String>,
    /// Actual value observed in the active profile.
    pub actual: Option<String>,
    /// Human-readable diagnostic description.
    pub message: String,
}

/// Aggregated statistics, verdict, and health summary for [`ModLockfilePanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileSummary {
    /// Total number of Mods recorded in the lockfile.
    pub lockfile_mod_count: usize,
    /// Total number of assets recorded across all Mods in the lockfile.
    pub lockfile_asset_count: usize,
    /// Total number of Mods observed in the active profile.
    pub observed_mod_count: usize,
    /// Total number of assets observed across all Mods in the active profile.
    pub observed_asset_count: usize,
    /// Number of Mod entries currently displayed in the snapshot (post-filter).
    pub total_displayed_mods: usize,
    /// Number of displayed Mods in [`ModLockfileIntegrityState::Verified`].
    pub verified_mod_count: usize,
    /// Number of displayed Mods in [`ModLockfileIntegrityState::UnregisteredFiles`].
    pub unregistered_files_mod_count: usize,
    /// Number of displayed Mods in [`ModLockfileIntegrityState::MissingFiles`].
    pub missing_files_mod_count: usize,
    /// Number of displayed Mods in [`ModLockfileIntegrityState::MetadataDrifted`].
    pub metadata_drifted_mod_count: usize,
    /// Number of displayed Mods in [`ModLockfileIntegrityState::DigestTampered`].
    pub tampered_mod_count: usize,
    /// Total number of drift items currently in the snapshot (post-filter).
    pub total_drift_count: usize,
    /// Drift item counts grouped by lowercase severity label.
    pub severity_counts: BTreeMap<String, usize>,
    /// Drift item counts grouped by snake_case drift kind label.
    pub drift_kind_counts: BTreeMap<String, usize>,
    /// Displayed Mod counts grouped by [`ModCapability`] label.
    pub capability_counts: BTreeMap<String, usize>,
    /// Highest severity among displayed drift items, if any.
    pub highest_severity: Option<ModLockfileSeverity>,
    /// Launch gate and relock conclusion.
    pub launch_verdict: ModLockfileLaunchVerdict,
    /// `true` iff launch is allowed without relocking.
    pub allow_launch: bool,
    /// `true` iff the lockfile must be regenerated/reconciled.
    pub requires_relock: bool,
    /// Machine-readable health status (`"clean"`, `"relock_required"`, `"blocked_tampered"`).
    pub health_status: String,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting a [`ModLockfilePanelSnapshot`].
#[derive(Debug, Clone)]
pub struct ModLockfilePanelInput<'a> {
    /// Optional profile label (for example `"default"` or `"coop-raid"`).
    pub profile_name: Option<String>,
    /// Reference [`ModManifestLockfile`] to inspect.
    pub lockfile: &'a ModManifestLockfile,
    /// Observed active Mods in the current profile.
    pub observed_profile: &'a [ModLockfileObservedMod],
    /// Optional precomputed verification report; when `None`, computed via `verify_mod_lockfile_with_options`.
    pub verification_report: Option<&'a ModLockfileVerificationReport>,
    /// Optional lockfile-to-profile diff report for surfacing diff digest metadata or diff-only projection.
    pub profile_diff: Option<&'a ModLockfileDiffReport>,
    /// Optional Mod manifests supplying display names and declared [`ModCapability`] permissions.
    pub manifests: &'a [ModManifest],
    /// Optional explicit capability declarations merged with `manifests`.
    pub declared_capabilities: BTreeMap<ModId, BTreeSet<ModCapability>>,
    /// Verification options used when `verification_report` is `None`.
    pub verify_options: ModLockfileVerifyOptions,
}

impl<'a> ModLockfilePanelInput<'a> {
    /// Creates a minimal projection input for a lockfile and observed profile.
    #[must_use]
    pub fn new(
        lockfile: &'a ModManifestLockfile,
        observed_profile: &'a [ModLockfileObservedMod],
    ) -> Self {
        Self {
            profile_name: None,
            lockfile,
            observed_profile,
            verification_report: None,
            profile_diff: None,
            manifests: &[],
            declared_capabilities: BTreeMap::new(),
            verify_options: ModLockfileVerifyOptions::default(),
        }
    }

    /// Attaches an optional profile name.
    #[must_use]
    pub fn with_profile_name(mut self, name: impl Into<String>) -> Self {
        self.profile_name = Some(name.into());
        self
    }

    /// Supplies a precomputed [`ModLockfileVerificationReport`].
    #[must_use]
    pub const fn with_verification_report(
        mut self,
        report: &'a ModLockfileVerificationReport,
    ) -> Self {
        self.verification_report = Some(report);
        self
    }

    /// Supplies an optional [`ModLockfileDiffReport`].
    #[must_use]
    pub const fn with_profile_diff(mut self, diff: &'a ModLockfileDiffReport) -> Self {
        self.profile_diff = Some(diff);
        self
    }

    /// Supplies Mod manifests for display names and permission declarations.
    #[must_use]
    pub const fn with_manifests(mut self, manifests: &'a [ModManifest]) -> Self {
        self.manifests = manifests;
        self
    }

    /// Declares capabilities directly for a Mod ID (merged with any manifest capabilities).
    #[must_use]
    pub fn with_declared_capabilities<I>(mut self, mod_id: ModId, capabilities: I) -> Self
    where
        I: IntoIterator<Item = ModCapability>,
    {
        self.declared_capabilities
            .entry(mod_id)
            .or_default()
            .extend(capabilities);
        self
    }

    /// Overrides the [`ModLockfileVerifyOptions`] used when running verification.
    #[must_use]
    pub const fn with_verify_options(mut self, options: ModLockfileVerifyOptions) -> Self {
        self.verify_options = options;
        self
    }
}

/// Serializable, deterministic snapshot of the Mod lockfile integrity and profile drift panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfilePanelSnapshot {
    /// Explicit schema version (`MOD_LOCKFILE_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Optional active profile name.
    pub profile_name: Option<String>,
    /// Lockfile schema version reported by [`ModManifestLockfile`].
    pub lockfile_schema_version: u32,
    /// Hex-encoded BLAKE3 digest of the inspected [`ModManifestLockfile`].
    pub lockfile_digest_blake3: String,
    /// Whether the lockfile's own internal BLAKE3 self-digest is valid.
    pub lockfile_self_digest_valid: bool,
    /// Overall asset-layer verification status (`Passed` or `Failed`).
    pub verification_status: ModLockfileVerificationStatus,
    /// Hex-encoded BLAKE3 digest of the underlying [`ModLockfileVerificationReport`], if computed.
    pub verification_report_digest_blake3: Option<String>,
    /// Hex-encoded BLAKE3 digest of the optional [`ModLockfileDiffReport`], if provided.
    pub profile_diff_digest_blake3: Option<String>,
    /// Per-Mod lockfile integrity and profile comparison rows.
    pub mods: Vec<ModLockfileModEntry>,
    /// Structured profile-vs-lockfile drift and integrity violation items.
    pub drift_items: Vec<ModLockfileDriftItem>,
    /// Aggregated statistics and launch/relock verdict.
    pub summary: ModLockfileSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl ModLockfilePanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModLockfileFilter) -> Self {
        let mod_state_map: BTreeMap<&ModId, ModLockfileIntegrityState> = self
            .mods
            .iter()
            .map(|entry| (&entry.mod_id, entry.integrity_state))
            .collect();
        let mod_order_map: BTreeMap<&ModId, usize> = self
            .mods
            .iter()
            .map(|entry| (&entry.mod_id, entry.effective_load_order()))
            .collect();

        let mut drift_items: Vec<ModLockfileDriftItem> = self
            .drift_items
            .iter()
            .filter(|item| {
                let state =
                    item.mod_id
                        .as_ref()
                        .map_or(ModLockfileIntegrityState::DigestTampered, |id| {
                            mod_state_map
                                .get(id)
                                .copied()
                                .unwrap_or(ModLockfileIntegrityState::DigestTampered)
                        });
                filter.matches_severity(item.severity)
                    && filter.matches_drift_kind(item.kind)
                    && filter.matches_integrity_state(state)
                    && filter.matches_mod_id(item.mod_id.as_ref())
                    && filter.matches_capabilities(&item.capabilities)
            })
            .cloned()
            .collect();

        sort_drift_items(&mut drift_items, filter.sort_order, &mod_order_map);

        let matching_drift_mod_ids: BTreeSet<&ModId> = drift_items
            .iter()
            .filter_map(|item| item.mod_id.as_ref())
            .collect();

        let mut mods: Vec<ModLockfileModEntry> = self
            .mods
            .iter()
            .filter(|entry| {
                if !filter.matches_mod_id(Some(&entry.mod_id)) {
                    return false;
                }
                if !filter.matches_capabilities(&entry.capabilities) {
                    return false;
                }
                if !filter.matches_integrity_state(entry.integrity_state) {
                    return false;
                }
                if filter.only_drifted_mods && entry.drift_count == 0 {
                    return false;
                }
                if filter.has_drift_predicates() && !matching_drift_mod_ids.contains(&entry.mod_id)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_mod_entries(&mut mods, filter.sort_order);

        let mut out = Self {
            schema_version: self.schema_version,
            profile_name: self.profile_name.clone(),
            lockfile_schema_version: self.lockfile_schema_version,
            lockfile_digest_blake3: self.lockfile_digest_blake3.clone(),
            lockfile_self_digest_valid: self.lockfile_self_digest_valid,
            verification_status: self.verification_status,
            verification_report_digest_blake3: self.verification_report_digest_blake3.clone(),
            profile_diff_digest_blake3: self.profile_diff_digest_blake3.clone(),
            mods,
            drift_items,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash(
            self.summary.lockfile_mod_count,
            self.summary.lockfile_asset_count,
            self.summary.observed_mod_count,
            self.summary.observed_asset_count,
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
            "Mod Lockfile Integrity & Profile Drift Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "verdict: {} (allow_launch={}, requires_relock={})",
            self.summary.launch_verdict.as_str(),
            self.summary.allow_launch,
            self.summary.requires_relock
        );
        let _ = writeln!(
            out,
            "lockfile_digest_blake3: {} (self_valid={})",
            self.lockfile_digest_blake3, self.lockfile_self_digest_valid
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for entry in &self.mods {
            let order_str = entry
                .observed_load_order
                .or(entry.locked_load_order)
                .map_or_else(|| String::from("-"), |idx| idx.to_string());
            let ver_str = entry
                .observed_version
                .as_ref()
                .or(entry.locked_version.as_ref())
                .map_or_else(|| String::from("-"), ToString::to_string);
            let _ = writeln!(
                out,
                "mod[{}] {} v{} state={} drifts={}",
                order_str,
                entry.mod_id,
                ver_str,
                entry.integrity_state.as_str(),
                entry.drift_count
            );
        }
        for item in &self.drift_items {
            let _ = writeln!(
                out,
                "drift [{}] {} ({}): {}",
                item.severity.as_str(),
                item.drift_id,
                item.kind.as_str(),
                item.message
            );
        }
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_LOCKFILE_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported mod lockfile panel schema_version {} (expected {})",
                    self.schema_version, MOD_LOCKFILE_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "mod lockfile panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_hash(
        &mut self,
        lockfile_mod_count: usize,
        lockfile_asset_count: usize,
        observed_mod_count: usize,
        observed_asset_count: usize,
    ) {
        let mut verified_mod_count = 0_usize;
        let mut unregistered_files_mod_count = 0_usize;
        let mut missing_files_mod_count = 0_usize;
        let mut metadata_drifted_mod_count = 0_usize;
        let mut tampered_mod_count = 0_usize;

        let mut capability_counts: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &self.mods {
            match entry.integrity_state {
                ModLockfileIntegrityState::Verified => verified_mod_count += 1,
                ModLockfileIntegrityState::UnregisteredFiles => unregistered_files_mod_count += 1,
                ModLockfileIntegrityState::MissingFiles => missing_files_mod_count += 1,
                ModLockfileIntegrityState::MetadataDrifted => metadata_drifted_mod_count += 1,
                ModLockfileIntegrityState::DigestTampered => tampered_mod_count += 1,
            }
            for cap in &entry.capabilities {
                *capability_counts
                    .entry(String::from(cap.as_str()))
                    .or_insert(0) += 1;
            }
        }

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            ModLockfileSeverity::Info,
            ModLockfileSeverity::Warning,
            ModLockfileSeverity::Error,
            ModLockfileSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut drift_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<ModLockfileSeverity> = None;
        let mut has_tamper = !self.lockfile_self_digest_valid;

        for item in &self.drift_items {
            *severity_counts
                .entry(String::from(item.severity.as_str()))
                .or_insert(0) += 1;
            *drift_kind_counts
                .entry(String::from(item.kind.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(current) if current >= item.severity => current,
                _ => item.severity,
            });
            if item.kind.is_tamper() {
                has_tamper = true;
            }
        }

        let launch_verdict = if has_tamper || tampered_mod_count > 0 {
            ModLockfileLaunchVerdict::BlockedTampered
        } else if !self.drift_items.is_empty()
            || missing_files_mod_count > 0
            || unregistered_files_mod_count > 0
            || metadata_drifted_mod_count > 0
        {
            ModLockfileLaunchVerdict::RelockRequired
        } else {
            ModLockfileLaunchVerdict::AllowLaunch
        };

        let allow_launch = launch_verdict.allows_launch();
        let requires_relock = launch_verdict.requires_relock();
        let health_status = match launch_verdict {
            ModLockfileLaunchVerdict::AllowLaunch => String::from("clean"),
            ModLockfileLaunchVerdict::RelockRequired => String::from("relock_required"),
            ModLockfileLaunchVerdict::BlockedTampered => String::from("blocked_tampered"),
        };

        let one_line_summary = format!(
            "verdict={} mods={} (verified={}, missing={}, unregistered={}, metadata_drifted={}, tampered={}) drifts={}",
            launch_verdict.as_str(),
            self.mods.len(),
            verified_mod_count,
            missing_files_mod_count,
            unregistered_files_mod_count,
            metadata_drifted_mod_count,
            tampered_mod_count,
            self.drift_items.len(),
        );

        self.summary = ModLockfileSummary {
            lockfile_mod_count,
            lockfile_asset_count,
            observed_mod_count,
            observed_asset_count,
            total_displayed_mods: self.mods.len(),
            verified_mod_count,
            unregistered_files_mod_count,
            missing_files_mod_count,
            metadata_drifted_mod_count,
            tampered_mod_count,
            total_drift_count: self.drift_items.len(),
            severity_counts,
            drift_kind_counts,
            capability_counts,
            highest_severity,
            launch_verdict,
            allow_launch,
            requires_relock,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic Mod lockfile integrity and profile drift inspection panel.
///
/// Supports both stateless one-shot projection ([`Self::project`]) and stateful inspection
/// with retained filter/options and canonical RON/JSON export.
#[derive(Debug, Clone)]
pub struct ModLockfilePanel {
    profile_name: Option<String>,
    lockfile: ModManifestLockfile,
    observed_profile: Vec<ModLockfileObservedMod>,
    manifests: BTreeMap<ModId, ModManifest>,
    declared_capabilities: BTreeMap<ModId, BTreeSet<ModCapability>>,
    verify_options: ModLockfileVerifyOptions,
    filter: ModLockfileFilter,
    latest_snapshot: ModLockfilePanelSnapshot,
}

impl ModLockfilePanel {
    /// Performs a stateless deterministic projection from [`ModLockfilePanelInput`].
    #[must_use]
    pub fn project(input: &ModLockfilePanelInput<'_>) -> ModLockfilePanelSnapshot {
        project_snapshot_impl(input)
    }

    /// Creates a new stateful panel from a lockfile and observed active profile.
    #[must_use]
    pub fn new(
        lockfile: ModManifestLockfile,
        observed_profile: impl IntoIterator<Item = ModLockfileObservedMod>,
    ) -> Self {
        let observed_vec: Vec<ModLockfileObservedMod> = observed_profile.into_iter().collect();
        let input = ModLockfilePanelInput::new(&lockfile, &observed_vec);
        let latest_snapshot = Self::project(&input);
        Self {
            profile_name: None,
            lockfile,
            observed_profile: observed_vec,
            manifests: BTreeMap::new(),
            declared_capabilities: BTreeMap::new(),
            verify_options: ModLockfileVerifyOptions::default(),
            filter: ModLockfileFilter::default(),
            latest_snapshot,
        }
    }

    /// Creates a stateful panel initialized from a [`ModLockfilePanelInput`].
    #[must_use]
    pub fn from_input(input: &ModLockfilePanelInput<'_>) -> Self {
        let mut manifests = BTreeMap::new();
        for manifest in input.manifests {
            manifests.insert(manifest.id.clone(), manifest.clone());
        }
        let latest_snapshot = Self::project(input);
        Self {
            profile_name: input.profile_name.clone(),
            lockfile: input.lockfile.clone(),
            observed_profile: input.observed_profile.to_vec(),
            manifests,
            declared_capabilities: input.declared_capabilities.clone(),
            verify_options: input.verify_options,
            filter: ModLockfileFilter::default(),
            latest_snapshot,
        }
    }

    /// Sets the profile name and recomputes the snapshot.
    pub fn set_profile_name(&mut self, name: Option<String>) {
        self.profile_name = name;
        self.refresh();
    }

    /// Replaces the manifests used for display names and permissions and recomputes the snapshot.
    pub fn set_manifests(&mut self, manifests: impl IntoIterator<Item = ModManifest>) {
        self.manifests.clear();
        for manifest in manifests {
            self.manifests.insert(manifest.id.clone(), manifest);
        }
        self.refresh();
    }

    /// Sets explicit declared capabilities for a Mod ID and recomputes the snapshot.
    pub fn set_declared_capabilities(
        &mut self,
        mod_id: ModId,
        capabilities: impl IntoIterator<Item = ModCapability>,
    ) {
        self.declared_capabilities
            .insert(mod_id, capabilities.into_iter().collect());
        self.refresh();
    }

    /// Updates verification options and recomputes the snapshot.
    pub fn set_verify_options(&mut self, options: ModLockfileVerifyOptions) {
        self.verify_options = options;
        self.refresh();
    }

    /// Replaces the observed active profile and recomputes the snapshot.
    pub fn update_observed_profile(
        &mut self,
        observed_profile: impl IntoIterator<Item = ModLockfileObservedMod>,
    ) {
        self.observed_profile = observed_profile.into_iter().collect();
        self.refresh();
    }

    /// Replaces the lockfile and recomputes the snapshot.
    pub fn update_lockfile(&mut self, lockfile: ModManifestLockfile) {
        self.lockfile = lockfile;
        self.refresh();
    }

    /// Recomputes the internal unfiltered snapshot deterministically.
    pub fn refresh(&mut self) {
        let manifest_vec: Vec<ModManifest> = self.manifests.values().cloned().collect();
        let input = ModLockfilePanelInput {
            profile_name: self.profile_name.clone(),
            lockfile: &self.lockfile,
            observed_profile: &self.observed_profile,
            verification_report: None,
            profile_diff: None,
            manifests: &manifest_vec,
            declared_capabilities: self.declared_capabilities.clone(),
            verify_options: self.verify_options,
        };
        self.latest_snapshot = Self::project(&input);
    }

    /// Returns the latest unfiltered panel snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &ModLockfilePanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the currently configured filter.
    #[must_use]
    pub const fn filter(&self) -> &ModLockfileFilter {
        &self.filter
    }

    /// Sets the active filter used by [`Self::active_snapshot`].
    pub fn set_filter(&mut self, filter: ModLockfileFilter) {
        self.filter = filter;
    }

    /// Returns a filtered and sorted snapshot using the provided `filter`.
    #[must_use]
    pub fn filtered_snapshot(&self, filter: &ModLockfileFilter) -> ModLockfilePanelSnapshot {
        self.latest_snapshot.filtered(filter)
    }

    /// Returns a snapshot with the panel's active [`ModLockfileFilter`] applied.
    #[must_use]
    pub fn active_snapshot(&self) -> ModLockfilePanelSnapshot {
        self.latest_snapshot.filtered(&self.filter)
    }

    /// Returns the launch gate verdict of the unfiltered lockfile snapshot.
    #[must_use]
    pub const fn launch_verdict(&self) -> ModLockfileLaunchVerdict {
        self.latest_snapshot.summary.launch_verdict
    }

    /// Returns `true` if the active profile is allowed to launch without relocking.
    #[must_use]
    pub const fn allow_launch(&self) -> bool {
        self.latest_snapshot.summary.allow_launch
    }

    /// Returns `true` if the lockfile must be regenerated/relocked.
    #[must_use]
    pub const fn requires_relock(&self) -> bool {
        self.latest_snapshot.summary.requires_relock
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

struct NormalizedObservedInfo {
    version: ModSemVer,
    load_order: Option<usize>,
    manifest_blake3: Option<[u8; 32]>,
    assets: BTreeMap<String, ModLockedAssetEntry>,
    invalid_asset_count: usize,
}

impl NormalizedObservedInfo {
    fn total_asset_count(&self) -> usize {
        self.assets.len().saturating_add(self.invalid_asset_count)
    }

    fn total_bytes(&self) -> u64 {
        self.assets
            .values()
            .fold(0_u64, |acc, asset| acc.saturating_add(asset.byte_len))
    }
}

fn project_snapshot_impl(input: &ModLockfilePanelInput<'_>) -> ModLockfilePanelSnapshot {
    let lockfile = input.lockfile;
    let lockfile_self_digest_valid = lockfile.verify_self_digest();

    let mut manifest_map: BTreeMap<ModId, &ModManifest> = BTreeMap::new();
    for manifest in input.manifests {
        manifest_map.insert(manifest.id.clone(), manifest);
    }

    let mut capabilities_map: BTreeMap<ModId, BTreeSet<ModCapability>> = BTreeMap::new();
    for (mod_id, manifest) in &manifest_map {
        capabilities_map
            .entry(mod_id.clone())
            .or_default()
            .extend(manifest.capabilities.iter().copied());
    }
    for (mod_id, caps) in &input.declared_capabilities {
        capabilities_map
            .entry(mod_id.clone())
            .or_default()
            .extend(caps.iter().copied());
    }

    let mut locked_map: BTreeMap<ModId, &ModLockedModEntry> = BTreeMap::new();
    for entry in &lockfile.mods {
        locked_map.insert(entry.id.clone(), entry);
    }

    let mut observed_map: BTreeMap<ModId, NormalizedObservedInfo> = BTreeMap::new();
    for obs in input.observed_profile {
        let mut assets = BTreeMap::new();
        let mut invalid_asset_count = 0_usize;
        for asset in &obs.assets {
            match normalize_asset_path(&asset.virtual_path) {
                Ok(normalized) => {
                    assets.insert(
                        normalized.clone(),
                        ModLockedAssetEntry {
                            virtual_path: normalized,
                            byte_len: asset.byte_len,
                            content_blake3: asset.content_blake3,
                        },
                    );
                }
                Err(_) => {
                    invalid_asset_count = invalid_asset_count.saturating_add(1);
                }
            }
        }
        observed_map.insert(
            obs.id.clone(),
            NormalizedObservedInfo {
                version: obs.version.clone(),
                load_order: obs.load_order,
                manifest_blake3: obs.manifest_blake3,
                assets,
                invalid_asset_count,
            },
        );
    }

    let owned_report: Option<ModLockfileVerificationReport> = if input.verification_report.is_some()
    {
        None
    } else if input.profile_diff.is_some() && input.observed_profile.is_empty() {
        None
    } else {
        Some(verify_mod_lockfile_with_options(
            lockfile,
            input.observed_profile.iter().cloned(),
            &input.verify_options,
        ))
    };

    let verification_report = input.verification_report.or(owned_report.as_ref());

    let mut drift_items: Vec<ModLockfileDriftItem> = Vec::new();
    let verification_status = if let Some(report) = verification_report {
        for diag in &report.diagnostics {
            drift_items.push(drift_item_from_diagnostic(diag, &capabilities_map));
        }
        report.status
    } else if let Some(diff) = input.profile_diff {
        collect_drift_items_from_diff(diff, &capabilities_map, &mut drift_items);
        if drift_items.is_empty() && lockfile_self_digest_valid {
            ModLockfileVerificationStatus::Passed
        } else {
            ModLockfileVerificationStatus::Failed
        }
    } else if lockfile_self_digest_valid {
        ModLockfileVerificationStatus::Passed
    } else {
        ModLockfileVerificationStatus::Failed
    };

    let mut all_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    for id in locked_map.keys() {
        all_mod_ids.insert(id.clone());
    }
    for id in observed_map.keys() {
        all_mod_ids.insert(id.clone());
    }
    for item in &drift_items {
        if let Some(id) = &item.mod_id {
            all_mod_ids.insert(id.clone());
        }
    }

    let mut per_mod_drifts: BTreeMap<ModId, Vec<&ModLockfileDriftItem>> = BTreeMap::new();
    for item in &drift_items {
        if let Some(id) = &item.mod_id {
            per_mod_drifts.entry(id.clone()).or_default().push(item);
        }
    }

    let mut mods: Vec<ModLockfileModEntry> = Vec::with_capacity(all_mod_ids.len());
    for mod_id in all_mod_ids {
        let locked = locked_map.get(&mod_id).copied();
        let observed = observed_map.get(&mod_id);
        let manifest = manifest_map.get(&mod_id).copied();
        let capabilities = capabilities_map.get(&mod_id).cloned().unwrap_or_default();

        let mod_drifts = per_mod_drifts.get(&mod_id).map_or(&[][..], Vec::as_slice);

        let mut missing_asset_count = 0_usize;
        let mut unregistered_asset_count = 0_usize;
        let mut tampered_asset_count = 0_usize;
        let mut has_load_order_drift = false;
        let mut has_version_drift = false;
        let mut has_manifest_mismatch = false;
        let mut has_lockfile_digest_mismatch = false;
        let mut is_missing_from_profile = false;
        let mut is_extra_in_profile = false;
        let mut highest_severity: Option<ModLockfileSeverity> = None;

        for item in mod_drifts {
            highest_severity = Some(match highest_severity {
                Some(current) if current >= item.severity => current,
                _ => item.severity,
            });
            match item.kind {
                ModLockfileDriftKind::ModAdded => is_extra_in_profile = true,
                ModLockfileDriftKind::ModRemoved => is_missing_from_profile = true,
                ModLockfileDriftKind::VersionChanged => has_version_drift = true,
                ModLockfileDriftKind::LoadOrderChanged => has_load_order_drift = true,
                ModLockfileDriftKind::ManifestHashChanged => has_manifest_mismatch = true,
                ModLockfileDriftKind::AssetMissing => {
                    missing_asset_count = missing_asset_count.saturating_add(1);
                }
                ModLockfileDriftKind::AssetUnregistered => {
                    unregistered_asset_count = unregistered_asset_count.saturating_add(1);
                }
                ModLockfileDriftKind::AssetTampered => {
                    tampered_asset_count = tampered_asset_count.saturating_add(1);
                }
                ModLockfileDriftKind::LockfileDigestMismatch => {
                    has_lockfile_digest_mismatch = true;
                }
            }
        }

        let integrity_state =
            if tampered_asset_count > 0 || has_manifest_mismatch || has_lockfile_digest_mismatch {
                ModLockfileIntegrityState::DigestTampered
            } else if is_missing_from_profile || missing_asset_count > 0 {
                ModLockfileIntegrityState::MissingFiles
            } else if is_extra_in_profile || unregistered_asset_count > 0 {
                ModLockfileIntegrityState::UnregisteredFiles
            } else if has_version_drift || has_load_order_drift {
                ModLockfileIntegrityState::MetadataDrifted
            } else {
                ModLockfileIntegrityState::Verified
            };

        let manifest_blake3 = locked
            .and_then(|l| l.manifest_blake3)
            .or_else(|| observed.and_then(|o| o.manifest_blake3))
            .map(|digest| encode_lower_hex(&digest));

        mods.push(ModLockfileModEntry {
            mod_id: mod_id.clone(),
            display_name: manifest.map(|m| m.name.clone()),
            locked_load_order: locked.map(|l| l.load_order),
            observed_load_order: observed.and_then(|o| o.load_order),
            locked_version: locked.map(|l| l.version.clone()),
            observed_version: observed.map(|o| o.version.clone()),
            capabilities,
            locked_asset_count: locked.map_or(0, ModLockedModEntry::asset_count),
            observed_asset_count: observed.map_or(0, NormalizedObservedInfo::total_asset_count),
            locked_total_bytes: locked.map_or(0, ModLockedModEntry::total_bytes),
            observed_total_bytes: observed.map_or(0, NormalizedObservedInfo::total_bytes),
            locked_content_blake3: locked.map(ModLockedModEntry::mod_content_blake3_hex),
            manifest_blake3,
            integrity_state,
            highest_severity,
            missing_asset_count,
            unregistered_asset_count,
            tampered_asset_count,
            drift_count: mod_drifts.len(),
            has_load_order_drift,
            has_version_drift,
            has_manifest_mismatch,
            has_lockfile_digest_mismatch,
            is_missing_from_profile,
            is_extra_in_profile,
        });
    }

    sort_mod_entries(&mut mods, ModLockfileSortOrder::LoadOrderAscending);
    let mod_order_map: BTreeMap<&ModId, usize> = mods
        .iter()
        .map(|entry| (&entry.mod_id, entry.effective_load_order()))
        .collect();
    sort_drift_items(
        &mut drift_items,
        ModLockfileSortOrder::LoadOrderAscending,
        &mod_order_map,
    );

    let observed_asset_count: usize = observed_map
        .values()
        .map(NormalizedObservedInfo::total_asset_count)
        .sum();

    let mut snapshot = ModLockfilePanelSnapshot {
        schema_version: MOD_LOCKFILE_PANEL_SCHEMA_VERSION,
        profile_name: input
            .profile_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        lockfile_schema_version: lockfile.schema_version,
        lockfile_digest_blake3: lockfile.lockfile_digest_hex(),
        lockfile_self_digest_valid,
        verification_status,
        verification_report_digest_blake3: verification_report
            .map(ModLockfileVerificationReport::report_digest_hex),
        profile_diff_digest_blake3: input
            .profile_diff
            .map(ModLockfileDiffReport::diff_digest_hex),
        mods,
        drift_items,
        summary: ModLockfileSummary {
            lockfile_mod_count: 0,
            lockfile_asset_count: 0,
            observed_mod_count: 0,
            observed_asset_count: 0,
            total_displayed_mods: 0,
            verified_mod_count: 0,
            unregistered_files_mod_count: 0,
            missing_files_mod_count: 0,
            metadata_drifted_mod_count: 0,
            tampered_mod_count: 0,
            total_drift_count: 0,
            severity_counts: BTreeMap::new(),
            drift_kind_counts: BTreeMap::new(),
            capability_counts: BTreeMap::new(),
            highest_severity: None,
            launch_verdict: ModLockfileLaunchVerdict::AllowLaunch,
            allow_launch: true,
            requires_relock: false,
            health_status: String::new(),
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summary_and_hash(
        lockfile.mod_count(),
        lockfile.total_asset_count(),
        observed_map.len(),
        observed_asset_count,
    );
    snapshot
}

fn drift_item_from_diagnostic(
    diag: &ModLockfileDiagnostic,
    capabilities_map: &BTreeMap<ModId, BTreeSet<ModCapability>>,
) -> ModLockfileDriftItem {
    let kind = ModLockfileDriftKind::from_violation_kind(diag.kind);
    let severity = classify_drift_kind_severity(kind);
    let capabilities = diag
        .mod_id
        .as_ref()
        .and_then(|id| capabilities_map.get(id))
        .cloned()
        .unwrap_or_default();
    let drift_id = build_drift_id(kind, diag.mod_id.as_ref(), diag.virtual_path.as_deref());
    ModLockfileDriftItem {
        drift_id,
        kind,
        severity,
        mod_id: diag.mod_id.clone(),
        virtual_path: diag.virtual_path.clone(),
        capabilities,
        expected: diag.expected.clone(),
        actual: diag.actual.clone(),
        message: diag.message.clone(),
    }
}

fn collect_drift_items_from_diff(
    diff: &ModLockfileDiffReport,
    capabilities_map: &BTreeMap<ModId, BTreeSet<ModCapability>>,
    out: &mut Vec<ModLockfileDriftItem>,
) {
    for mod_change in &diff.mod_changes {
        let caps = capabilities_map
            .get(&mod_change.id)
            .cloned()
            .unwrap_or_default();
        match mod_change.kind {
            ModLockfileModChangeKind::Added => {
                let kind = ModLockfileDriftKind::ModAdded;
                out.push(ModLockfileDriftItem {
                    drift_id: build_drift_id(kind, Some(&mod_change.id), None),
                    kind,
                    severity: kind.default_severity(),
                    mod_id: Some(mod_change.id.clone()),
                    virtual_path: None,
                    capabilities: caps,
                    expected: None,
                    actual: mod_change.after_version.as_ref().map(ToString::to_string),
                    message: format!("mod `{}` added in active profile", mod_change.id),
                });
            }
            ModLockfileModChangeKind::Removed => {
                let kind = ModLockfileDriftKind::ModRemoved;
                out.push(ModLockfileDriftItem {
                    drift_id: build_drift_id(kind, Some(&mod_change.id), None),
                    kind,
                    severity: kind.default_severity(),
                    mod_id: Some(mod_change.id.clone()),
                    virtual_path: None,
                    capabilities: caps,
                    expected: mod_change.before_version.as_ref().map(ToString::to_string),
                    actual: None,
                    message: format!("mod `{}` removed from active profile", mod_change.id),
                });
            }
            ModLockfileModChangeKind::Modified => {
                if mod_change.before_version != mod_change.after_version {
                    let kind = ModLockfileDriftKind::VersionChanged;
                    out.push(ModLockfileDriftItem {
                        drift_id: build_drift_id(kind, Some(&mod_change.id), None),
                        kind,
                        severity: kind.default_severity(),
                        mod_id: Some(mod_change.id.clone()),
                        virtual_path: None,
                        capabilities: caps.clone(),
                        expected: mod_change.before_version.as_ref().map(ToString::to_string),
                        actual: mod_change.after_version.as_ref().map(ToString::to_string),
                        message: format!(
                            "mod `{}` version changed in active profile",
                            mod_change.id
                        ),
                    });
                }
                if mod_change.before_load_order != mod_change.after_load_order {
                    let kind = ModLockfileDriftKind::LoadOrderChanged;
                    out.push(ModLockfileDriftItem {
                        drift_id: build_drift_id(kind, Some(&mod_change.id), None),
                        kind,
                        severity: kind.default_severity(),
                        mod_id: Some(mod_change.id.clone()),
                        virtual_path: None,
                        capabilities: caps.clone(),
                        expected: mod_change.before_load_order.map(|v| v.to_string()),
                        actual: mod_change.after_load_order.map(|v| v.to_string()),
                        message: format!(
                            "mod `{}` load order changed in active profile",
                            mod_change.id
                        ),
                    });
                }
                if mod_change.before_manifest_blake3 != mod_change.after_manifest_blake3 {
                    let kind = ModLockfileDriftKind::ManifestHashChanged;
                    out.push(ModLockfileDriftItem {
                        drift_id: build_drift_id(kind, Some(&mod_change.id), None),
                        kind,
                        severity: kind.default_severity(),
                        mod_id: Some(mod_change.id.clone()),
                        virtual_path: None,
                        capabilities: caps.clone(),
                        expected: mod_change
                            .before_manifest_blake3
                            .as_ref()
                            .map(encode_lower_hex_32),
                        actual: mod_change
                            .after_manifest_blake3
                            .as_ref()
                            .map(encode_lower_hex_32),
                        message: format!(
                            "mod `{}` manifest BLAKE3 digest changed in active profile",
                            mod_change.id
                        ),
                    });
                }
                for asset_change in &mod_change.asset_changes {
                    let kind = match asset_change.kind {
                        ModLockfileAssetChangeKind::Added => {
                            ModLockfileDriftKind::AssetUnregistered
                        }
                        ModLockfileAssetChangeKind::Removed => ModLockfileDriftKind::AssetMissing,
                        ModLockfileAssetChangeKind::Modified => ModLockfileDriftKind::AssetTampered,
                    };
                    let expected = asset_change.before_blake3.as_ref().map(|h| {
                        format!(
                            "{}:{}B",
                            encode_lower_hex_32(h),
                            asset_change.before_bytes.unwrap_or(0)
                        )
                    });
                    let actual = asset_change.after_blake3.as_ref().map(|h| {
                        format!(
                            "{}:{}B",
                            encode_lower_hex_32(h),
                            asset_change.after_bytes.unwrap_or(0)
                        )
                    });
                    out.push(ModLockfileDriftItem {
                        drift_id: build_drift_id(
                            kind,
                            Some(&mod_change.id),
                            Some(&asset_change.virtual_path),
                        ),
                        kind,
                        severity: kind.default_severity(),
                        mod_id: Some(mod_change.id.clone()),
                        virtual_path: Some(asset_change.virtual_path.clone()),
                        capabilities: caps.clone(),
                        expected,
                        actual,
                        message: format!(
                            "asset `{}` in mod `{}` {}",
                            asset_change.virtual_path,
                            mod_change.id,
                            asset_change.kind.as_str()
                        ),
                    });
                }
            }
        }
    }
}

fn build_drift_id(
    kind: ModLockfileDriftKind,
    mod_id: Option<&ModId>,
    virtual_path: Option<&str>,
) -> String {
    let mod_part = mod_id.map_or("<lockfile>", ModId::as_str);
    match virtual_path {
        Some(path) => format!("{}:{mod_part}:{path}", kind.as_str()),
        None => format!("{}:{mod_part}", kind.as_str()),
    }
}

fn sort_mod_entries(mods: &mut [ModLockfileModEntry], order: ModLockfileSortOrder) {
    mods.sort_by(|left, right| match order {
        ModLockfileSortOrder::LoadOrderAscending => left
            .effective_load_order()
            .cmp(&right.effective_load_order())
            .then_with(|| left.mod_id.cmp(&right.mod_id)),
        ModLockfileSortOrder::SeverityDescending => right
            .highest_severity
            .map(ModLockfileSeverity::rank)
            .cmp(&left.highest_severity.map(ModLockfileSeverity::rank))
            .then_with(|| {
                right
                    .integrity_state
                    .rank()
                    .cmp(&left.integrity_state.rank())
            })
            .then_with(|| {
                left.effective_load_order()
                    .cmp(&right.effective_load_order())
            })
            .then_with(|| left.mod_id.cmp(&right.mod_id)),
        ModLockfileSortOrder::ModIdAscending => left.mod_id.cmp(&right.mod_id),
        ModLockfileSortOrder::DriftCountDescending => right
            .drift_count
            .cmp(&left.drift_count)
            .then_with(|| {
                right
                    .highest_severity
                    .map(ModLockfileSeverity::rank)
                    .cmp(&left.highest_severity.map(ModLockfileSeverity::rank))
            })
            .then_with(|| left.mod_id.cmp(&right.mod_id)),
    });
}

fn sort_drift_items(
    items: &mut [ModLockfileDriftItem],
    order: ModLockfileSortOrder,
    mod_order_map: &BTreeMap<&ModId, usize>,
) {
    items.sort_by(|left, right| {
        let primary = match order {
            ModLockfileSortOrder::LoadOrderAscending => {
                let left_ord = left
                    .mod_id
                    .as_ref()
                    .and_then(|id| mod_order_map.get(id).copied())
                    .unwrap_or(usize::MAX);
                let right_ord = right
                    .mod_id
                    .as_ref()
                    .and_then(|id| mod_order_map.get(id).copied())
                    .unwrap_or(usize::MAX);
                left_ord
                    .cmp(&right_ord)
                    .then_with(|| left.mod_id.cmp(&right.mod_id))
                    .then_with(|| right.severity.rank().cmp(&left.severity.rank()))
            }
            ModLockfileSortOrder::SeverityDescending
            | ModLockfileSortOrder::DriftCountDescending => right
                .severity
                .rank()
                .cmp(&left.severity.rank())
                .then_with(|| left.mod_id.cmp(&right.mod_id)),
            ModLockfileSortOrder::ModIdAscending => left
                .mod_id
                .cmp(&right.mod_id)
                .then_with(|| right.severity.rank().cmp(&left.severity.rank())),
        };
        if primary != Ordering::Equal {
            return primary;
        }
        left.virtual_path
            .cmp(&right.virtual_path)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.drift_id.cmp(&right.drift_id))
            .then_with(|| left.expected.cmp(&right.expected))
            .then_with(|| left.actual.cmp(&right.actual))
            .then_with(|| left.message.cmp(&right.message))
    });
}

fn encode_snapshot_canonical_bytes_into(snapshot: &ModLockfilePanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_LOCKFILE_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_opt_str(out, snapshot.profile_name.as_deref());
    encode_u32(out, snapshot.lockfile_schema_version);
    encode_str(out, &snapshot.lockfile_digest_blake3);
    encode_bool(out, snapshot.lockfile_self_digest_valid);
    out.push(match snapshot.verification_status {
        ModLockfileVerificationStatus::Passed => 0,
        ModLockfileVerificationStatus::Failed => 1,
    });
    encode_opt_str(out, snapshot.verification_report_digest_blake3.as_deref());
    encode_opt_str(out, snapshot.profile_diff_digest_blake3.as_deref());

    encode_len(out, snapshot.mods.len());
    for entry in &snapshot.mods {
        encode_str(out, entry.mod_id.as_str());
        encode_opt_str(out, entry.display_name.as_deref());
        encode_opt_usize(out, entry.locked_load_order);
        encode_opt_usize(out, entry.observed_load_order);
        encode_opt_semver(out, entry.locked_version.as_ref());
        encode_opt_semver(out, entry.observed_version.as_ref());
        encode_len(out, entry.capabilities.len());
        for cap in &entry.capabilities {
            encode_str(out, cap.as_str());
        }
        encode_len(out, entry.locked_asset_count);
        encode_len(out, entry.observed_asset_count);
        encode_u64(out, entry.locked_total_bytes);
        encode_u64(out, entry.observed_total_bytes);
        encode_opt_str(out, entry.locked_content_blake3.as_deref());
        encode_opt_str(out, entry.manifest_blake3.as_deref());
        out.push(entry.integrity_state.tag());
        encode_opt_u8(out, entry.highest_severity.map(ModLockfileSeverity::tag));
        encode_len(out, entry.missing_asset_count);
        encode_len(out, entry.unregistered_asset_count);
        encode_len(out, entry.tampered_asset_count);
        encode_len(out, entry.drift_count);
        encode_bool(out, entry.has_load_order_drift);
        encode_bool(out, entry.has_version_drift);
        encode_bool(out, entry.has_manifest_mismatch);
        encode_bool(out, entry.has_lockfile_digest_mismatch);
        encode_bool(out, entry.is_missing_from_profile);
        encode_bool(out, entry.is_extra_in_profile);
    }

    encode_len(out, snapshot.drift_items.len());
    for item in &snapshot.drift_items {
        encode_str(out, &item.drift_id);
        out.push(item.kind.tag());
        out.push(item.severity.tag());
        encode_opt_str(out, item.mod_id.as_ref().map(ModId::as_str));
        encode_opt_str(out, item.virtual_path.as_deref());
        encode_len(out, item.capabilities.len());
        for cap in &item.capabilities {
            encode_str(out, cap.as_str());
        }
        encode_opt_str(out, item.expected.as_deref());
        encode_opt_str(out, item.actual.as_deref());
        encode_str(out, &item.message);
    }

    let s = &snapshot.summary;
    encode_len(out, s.lockfile_mod_count);
    encode_len(out, s.lockfile_asset_count);
    encode_len(out, s.observed_mod_count);
    encode_len(out, s.observed_asset_count);
    encode_len(out, s.total_displayed_mods);
    encode_len(out, s.verified_mod_count);
    encode_len(out, s.unregistered_files_mod_count);
    encode_len(out, s.missing_files_mod_count);
    encode_len(out, s.metadata_drifted_mod_count);
    encode_len(out, s.tampered_mod_count);
    encode_len(out, s.total_drift_count);
    encode_str_usize_map(out, &s.severity_counts);
    encode_str_usize_map(out, &s.drift_kind_counts);
    encode_str_usize_map(out, &s.capability_counts);
    encode_opt_u8(out, s.highest_severity.map(ModLockfileSeverity::tag));
    out.push(s.launch_verdict.tag());
    encode_bool(out, s.allow_launch);
    encode_bool(out, s.requires_relock);
    encode_str(out, &s.health_status);
    encode_str(out, &s.one_line_summary);
}

fn encode_bool(out: &mut Vec<u8>, value: bool) {
    out.push(u8::from(value));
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

fn encode_opt_u8(out: &mut Vec<u8>, value: Option<u8>) {
    match value {
        Some(v) => {
            out.push(1);
            out.push(v);
        }
        None => out.push(0),
    }
}

fn encode_opt_usize(out: &mut Vec<u8>, value: Option<usize>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_len(out, v);
        }
        None => out.push(0),
    }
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

fn encode_opt_semver(out: &mut Vec<u8>, value: Option<&ModSemVer>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_u32(out, v.major);
            encode_u32(out, v.minor);
            encode_u32(out, v.patch);
            encode_opt_str(out, v.pre.as_deref());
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

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn encode_lower_hex_32(bytes: &[u8; 32]) -> String {
    encode_lower_hex(bytes)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_assets::{
        MOD_MANIFEST_SCHEMA_VERSION, ModCapability, ModId, ModIntegrityAlgorithm,
        ModIntegrityManifest, ModLockfileModInput, ModLockfileObservedMod, ModManifest, ModSemVer,
        build_mod_lockfile, diff_mod_lockfiles,
    };

    use super::*;

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn make_manifest(
        id: &str,
        name: &str,
        version: ModSemVer,
        capabilities: &[ModCapability],
    ) -> ModManifest {
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: mod_id(id),
            name: name.to_owned(),
            version,
            engine_compat: String::from("^0.1.0"),
            game_compat: None,
            dependencies: BTreeMap::new(),
            conflicts: BTreeSet::new(),
            capabilities: capabilities.iter().copied().collect(),
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: BTreeMap::new(),
                bundle_sha256: None,
            },
        }
    }

    fn sample_clean_lockfile_and_profile() -> (
        ModManifestLockfile,
        Vec<ModLockfileObservedMod>,
        Vec<ModManifest>,
    ) {
        let lockfile = build_mod_lockfile([
            ModLockfileModInput::new(mod_id("core.hud"), ModSemVer::new(1, 0, 0), 0)
                .with_manifest_bytes(b"hud-manifest-v1")
                .with_asset_bytes("ui/hud.ron", b"hud-layout-v1")
                .with_asset_bytes("textures/crosshair.png", b"crosshair-bytes"),
            ModLockfileModInput::new(mod_id("gameplay.balance"), ModSemVer::new(2, 1, 0), 1)
                .with_manifest_bytes(b"balance-manifest-v2")
                .with_asset_bytes("config/weapons.ron", b"weapons-v2"),
        ])
        .expect("build lockfile");

        let observed = vec![
            ModLockfileObservedMod::new(mod_id("core.hud"), ModSemVer::new(1, 0, 0))
                .with_load_order(0)
                .with_manifest_bytes(b"hud-manifest-v1")
                .with_asset_bytes("ui/hud.ron", b"hud-layout-v1")
                .with_asset_bytes("textures/crosshair.png", b"crosshair-bytes"),
            ModLockfileObservedMod::new(mod_id("gameplay.balance"), ModSemVer::new(2, 1, 0))
                .with_load_order(1)
                .with_manifest_bytes(b"balance-manifest-v2")
                .with_asset_bytes("config/weapons.ron", b"weapons-v2"),
        ];

        let manifests = vec![
            make_manifest(
                "core.hud",
                "Core HUD Overhaul",
                ModSemVer::new(1, 0, 0),
                &[ModCapability::AssetsOverlay],
            ),
            make_manifest(
                "gameplay.balance",
                "Gameplay Balance",
                ModSemVer::new(2, 1, 0),
                &[ModCapability::ConfigPatch, ModCapability::ScriptCha],
            ),
        ];

        (lockfile, observed, manifests)
    }

    #[test]
    fn clean_lockfile_projection_allows_launch_with_zero_drift() {
        let (lockfile, observed, manifests) = sample_clean_lockfile_and_profile();
        let input = ModLockfilePanelInput::new(&lockfile, &observed)
            .with_profile_name("default")
            .with_manifests(&manifests);
        let snapshot = ModLockfilePanel::project(&input);

        assert_eq!(snapshot.schema_version, MOD_LOCKFILE_PANEL_SCHEMA_VERSION);
        assert_eq!(snapshot.profile_name.as_deref(), Some("default"));
        assert!(snapshot.lockfile_self_digest_valid);
        assert_eq!(
            snapshot.verification_status,
            ModLockfileVerificationStatus::Passed
        );
        assert!(snapshot.drift_items.is_empty());
        assert_eq!(snapshot.mods.len(), 2);
        assert!(
            snapshot
                .mods
                .iter()
                .all(|m| m.integrity_state == ModLockfileIntegrityState::Verified)
        );
        assert_eq!(
            snapshot.summary.launch_verdict,
            ModLockfileLaunchVerdict::AllowLaunch
        );
        assert!(snapshot.summary.allow_launch);
        assert!(!snapshot.summary.requires_relock);
        assert_eq!(snapshot.summary.health_status, "clean");
        assert!(snapshot.verify_self_digest());
    }

    #[test]
    fn detects_missing_unregistered_order_drift_and_tampering() {
        let (lockfile, _, manifests) = sample_clean_lockfile_and_profile();
        let observed = vec![
            ModLockfileObservedMod::new(mod_id("core.hud"), ModSemVer::new(1, 0, 0))
                .with_load_order(1)
                .with_manifest_bytes(b"hud-manifest-v1")
                .with_asset_bytes("ui/hud.ron", b"tampered-hud-layout")
                .with_asset_bytes("ui/extra_debug.ron", b"unregistered"),
            ModLockfileObservedMod::new(mod_id("extra.shader"), ModSemVer::new(0, 5, 0))
                .with_load_order(2)
                .with_asset_bytes("shaders/bloom.slang", b"bloom"),
        ];

        let input = ModLockfilePanelInput::new(&lockfile, &observed)
            .with_manifests(&manifests)
            .with_declared_capabilities(mod_id("extra.shader"), [ModCapability::AssetsOverlay]);
        let snapshot = ModLockfilePanel::project(&input);

        assert_eq!(
            snapshot.verification_status,
            ModLockfileVerificationStatus::Failed
        );
        assert_eq!(
            snapshot.summary.launch_verdict,
            ModLockfileLaunchVerdict::BlockedTampered
        );
        assert!(!snapshot.summary.allow_launch);
        assert!(snapshot.summary.requires_relock);
        assert_eq!(snapshot.summary.tampered_mod_count, 1);
        assert_eq!(snapshot.summary.missing_files_mod_count, 1);
        assert_eq!(snapshot.summary.unregistered_files_mod_count, 1);

        let kinds: BTreeSet<ModLockfileDriftKind> =
            snapshot.drift_items.iter().map(|d| d.kind).collect();
        assert!(kinds.contains(&ModLockfileDriftKind::LoadOrderChanged));
        assert!(kinds.contains(&ModLockfileDriftKind::AssetTampered));
        assert!(kinds.contains(&ModLockfileDriftKind::AssetMissing));
        assert!(kinds.contains(&ModLockfileDriftKind::AssetUnregistered));
        assert!(kinds.contains(&ModLockfileDriftKind::ModRemoved));
        assert!(kinds.contains(&ModLockfileDriftKind::ModAdded));
    }

    #[test]
    fn non_tamper_drift_requires_relock_not_tamper_block() {
        let (lockfile, mut observed, manifests) = sample_clean_lockfile_and_profile();
        observed[0].load_order = Some(1);
        observed[1].load_order = Some(0);

        let input = ModLockfilePanelInput::new(&lockfile, &observed).with_manifests(&manifests);
        let snapshot = ModLockfilePanel::project(&input);

        assert_eq!(
            snapshot.summary.launch_verdict,
            ModLockfileLaunchVerdict::RelockRequired
        );
        assert!(!snapshot.summary.allow_launch);
        assert!(snapshot.summary.requires_relock);
        assert_eq!(snapshot.summary.health_status, "relock_required");
        assert_eq!(snapshot.summary.metadata_drifted_mod_count, 2);
        assert_eq!(snapshot.summary.tampered_mod_count, 0);
    }

    #[test]
    fn filter_and_sort_are_deterministic() {
        let (lockfile, _, manifests) = sample_clean_lockfile_and_profile();
        let observed = vec![
            ModLockfileObservedMod::new(mod_id("core.hud"), ModSemVer::new(1, 0, 0))
                .with_load_order(1)
                .with_manifest_bytes(b"hud-manifest-v1")
                .with_asset_bytes("ui/hud.ron", b"tampered")
                .with_asset_bytes("textures/crosshair.png", b"crosshair-bytes"),
            ModLockfileObservedMod::new(mod_id("gameplay.balance"), ModSemVer::new(2, 2, 0))
                .with_load_order(0)
                .with_manifest_bytes(b"balance-manifest-v2")
                .with_asset_bytes("config/weapons.ron", b"weapons-v2"),
        ];

        let input = ModLockfilePanelInput::new(&lockfile, &observed).with_manifests(&manifests);
        let snapshot = ModLockfilePanel::project(&input);

        let critical_only = snapshot.filtered(
            &ModLockfileFilter::new()
                .with_min_severity(ModLockfileSeverity::Critical)
                .with_sort_order(ModLockfileSortOrder::SeverityDescending),
        );
        assert_eq!(critical_only.mods.len(), 1);
        assert_eq!(critical_only.mods[0].mod_id, mod_id("core.hud"));
        assert_eq!(critical_only.drift_items.len(), 1);
        assert_eq!(
            critical_only.drift_items[0].kind,
            ModLockfileDriftKind::AssetTampered
        );
        assert!(critical_only.verify_self_digest());

        let script_cap_only = snapshot.filtered(
            &ModLockfileFilter::new()
                .with_capability(ModCapability::ScriptCha)
                .with_sort_order(ModLockfileSortOrder::ModIdAscending),
        );
        assert_eq!(script_cap_only.mods.len(), 1);
        assert_eq!(script_cap_only.mods[0].mod_id, mod_id("gameplay.balance"));
        assert!(
            script_cap_only
                .drift_items
                .iter()
                .all(|d| d.mod_id.as_ref() == Some(&mod_id("gameplay.balance")))
        );
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_buffer_reuse_are_byte_identical() {
        let (lockfile, observed, manifests) = sample_clean_lockfile_and_profile();
        let input = ModLockfilePanelInput::new(&lockfile, &observed)
            .with_profile_name("qa")
            .with_manifests(&manifests);
        let snapshot = ModLockfilePanel::project(&input);

        let ron_fresh = snapshot.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty-prefix-that-must-be-cleared");
        snapshot
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron_into");
        assert_eq!(ron_fresh, ron_buf);
        assert!(!ron_fresh.contains('\r'));
        assert!(ron_fresh.ends_with('\n'));
        let ron_roundtrip = ModLockfilePanelSnapshot::from_ron_str(&ron_fresh).expect("from_ron");
        assert_eq!(snapshot, ron_roundtrip);

        let json_fresh = snapshot.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty-json-buffer");
        snapshot
            .to_canonical_json_into(&mut json_buf)
            .expect("json_into");
        assert_eq!(json_fresh, json_buf);
        assert!(!json_fresh.contains('\r'));
        assert!(json_fresh.ends_with('\n'));
        let json_roundtrip =
            ModLockfilePanelSnapshot::from_json_str(&json_fresh).expect("from_json");
        assert_eq!(snapshot, json_roundtrip);

        let tampered_json = json_fresh.replace("\"clean\"", "\"tampered\"");
        assert!(ModLockfilePanelSnapshot::from_json_str(&tampered_json).is_err());

        let tampered_ron = ron_fresh.replace("schema_version: 1", "schema_version: 99");
        assert!(ModLockfilePanelSnapshot::from_ron_str(&tampered_ron).is_err());
    }

    #[test]
    fn cross_input_order_produces_byte_identical_snapshots() {
        let (lockfile, observed_a, manifests_a) = sample_clean_lockfile_and_profile();
        let mut observed_b = observed_a.clone();
        observed_b.reverse();
        for item in &mut observed_b {
            item.assets.reverse();
        }
        let mut manifests_b = manifests_a.clone();
        manifests_b.reverse();

        let snap_a = ModLockfilePanel::project(
            &ModLockfilePanelInput::new(&lockfile, &observed_a).with_manifests(&manifests_a),
        );
        let snap_b = ModLockfilePanel::project(
            &ModLockfilePanelInput::new(&lockfile, &observed_b).with_manifests(&manifests_b),
        );

        assert_eq!(snap_a, snap_b);
        assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
        assert_eq!(
            snap_a.to_canonical_ron().expect("ron a"),
            snap_b.to_canonical_ron().expect("ron b")
        );
        assert_eq!(
            snap_a.to_canonical_json().expect("json a"),
            snap_b.to_canonical_json().expect("json b")
        );
    }

    #[test]
    fn diff_only_projection_surfaces_profile_changes() {
        let (before, _, manifests) = sample_clean_lockfile_and_profile();
        let after = build_mod_lockfile([
            ModLockfileModInput::new(mod_id("core.hud"), ModSemVer::new(1, 1, 0), 0)
                .with_manifest_bytes(b"hud-manifest-v1")
                .with_asset_bytes("ui/hud.ron", b"hud-layout-v1")
                .with_asset_bytes("textures/crosshair.png", b"crosshair-bytes"),
            ModLockfileModInput::new(mod_id("audio.pack"), ModSemVer::new(1, 0, 0), 1)
                .with_asset_bytes("audio/click.ogg", b"ogg-data"),
        ])
        .expect("after lockfile");
        let diff = diff_mod_lockfiles(&before, &after);

        let input = ModLockfilePanelInput::new(&before, &[])
            .with_profile_diff(&diff)
            .with_manifests(&manifests);
        let snapshot = ModLockfilePanel::project(&input);

        assert_eq!(
            snapshot.profile_diff_digest_blake3.as_deref(),
            Some(diff.diff_digest_hex().as_str())
        );
        assert_eq!(
            snapshot.summary.launch_verdict,
            ModLockfileLaunchVerdict::RelockRequired
        );
        let kinds: BTreeSet<ModLockfileDriftKind> =
            snapshot.drift_items.iter().map(|d| d.kind).collect();
        assert!(kinds.contains(&ModLockfileDriftKind::VersionChanged));
        assert!(kinds.contains(&ModLockfileDriftKind::ModRemoved));
        assert!(kinds.contains(&ModLockfileDriftKind::ModAdded));
    }
}
