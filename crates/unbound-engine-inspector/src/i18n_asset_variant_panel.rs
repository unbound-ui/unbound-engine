//! Deterministic multi-language asset variant override and fallback inspection panel.
//!
//! Projects an [`I18nAssetVariantCatalog`] and its resolution/audit outcomes into a strongly-typed
//! [`I18nAssetVariantPanelSnapshot`] covering exact locale hits, fallback-chain degradations,
//! default-baseline fallbacks, Mod/Patch layer overrides and same-priority conflicts, and missing
//! variant alerts. Supports deterministic filtering, sorting, per-locale coverage and health
//! metrics, domain-separated BLAKE3 digests, and canonical LF-only RON/JSON round-trip
//! serialization (including reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    AssetVariantAuditFindingKind, AssetVariantAuditOptions, AssetVariantAuditSeverity,
    AssetVariantKind, AssetVariantPolicy, AssetVariantSlot, I18nAssetVariantAuditReport,
    I18nAssetVariantCatalog, I18nAssetVariantResolver, MountLayerOrigin, MountLayerTier,
    build_locale_fallback_chain, normalize_locale_tag,
};

use crate::error::InspectorError;
use crate::i18n_qa_panel::compute_coverage_permille;

/// Schema version for serialized [`I18nAssetVariantPanelSnapshot`] documents.
pub const I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`I18nAssetVariantPanelSnapshot`] BLAKE3 state digests.
pub const I18N_ASSET_VARIANT_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-asset-variant-panel:v1\0";

/// Resolution outcome classification for a `(logical_path, requested_locale)` asset variant pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nAssetVariantResolutionStatus {
    /// Requested locale matched a variant directly without fallback (`fallback_depth == 0`).
    ExactHit,
    /// Resolved via an intermediate language/regional fallback in the locale chain.
    FallbackChainDegraded,
    /// Fell back all the way to the catalog's default baseline locale for a non-default request.
    DefaultBaselineFallback,
    /// No variant could be resolved under the active [`AssetVariantPolicy`].
    MissingVariant,
}

impl I18nAssetVariantResolutionStatus {
    /// Returns the canonical snake_case label for this resolution status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactHit => "exact_hit",
            Self::FallbackChainDegraded => "fallback_chain_degraded",
            Self::DefaultBaselineFallback => "default_baseline_fallback",
            Self::MissingVariant => "missing_variant",
        }
    }

    /// Returns a deterministic severity rank (`0` = ExactHit .. `3` = MissingVariant).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ExactHit => 0,
            Self::FallbackChainDegraded => 1,
            Self::DefaultBaselineFallback => 2,
            Self::MissingVariant => 3,
        }
    }

    /// Returns `true` when a variant was resolved (exact, degraded, or default baseline).
    #[must_use]
    pub const fn is_resolved(self) -> bool {
        !matches!(self, Self::MissingVariant)
    }

    /// Returns `true` when resolution did not achieve an exact hit.
    #[must_use]
    pub const fn is_degraded_or_missing(self) -> bool {
        !matches!(self, Self::ExactHit)
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Diagnostic alert severity for multi-language asset variant inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nAssetVariantSeverity {
    /// Informational observation (for example, a clean Mod/Patch layer override).
    Info,
    /// Non-fatal warning (for example, default-locale fallback or unregistered orphan variant).
    Warning,
    /// Structural error (for example, missing variant under active policy).
    Error,
    /// Critical conflict (for example, same-priority layer contention requiring load-order tie-break).
    Critical,
}

impl I18nAssetVariantSeverity {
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

    /// Maps an asset-layer [`AssetVariantAuditSeverity`] into a panel severity.
    #[must_use]
    pub const fn from_audit_severity(severity: AssetVariantAuditSeverity) -> Self {
        match severity {
            AssetVariantAuditSeverity::Info => Self::Info,
            AssetVariantAuditSeverity::Warning => Self::Warning,
            AssetVariantAuditSeverity::Error => Self::Error,
        }
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Classification of diagnostic alerts surfaced by [`I18nAssetVariantPanel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nAssetVariantAlertKind {
    /// Required asset variant is missing for the target locale under the active policy.
    MissingVariant,
    /// Non-default target locale fell back to the catalog's default baseline locale.
    DefaultBaselineFallback,
    /// Multiple mount layers of identical precedence contend for the same `(logical_path, locale)`.
    SamePriorityLayerConflict,
    /// Variant entries exist for an unregistered orphan logical asset path.
    UnregisteredOrphanVariant,
    /// A higher-priority layer (such as a Mod or Patch) shadows one or more lower-priority variants.
    ModLayerOverride,
}

impl I18nAssetVariantAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingVariant => "missing_variant",
            Self::DefaultBaselineFallback => "default_baseline_fallback",
            Self::SamePriorityLayerConflict => "same_priority_layer_conflict",
            Self::UnregisteredOrphanVariant => "unregistered_orphan_variant",
            Self::ModLayerOverride => "mod_layer_override",
        }
    }

    /// Returns the default severity associated with this alert kind.
    #[must_use]
    pub const fn default_severity(self) -> I18nAssetVariantSeverity {
        classify_variant_alert_severity(self)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MissingVariant => 0,
            Self::DefaultBaselineFallback => 1,
            Self::SamePriorityLayerConflict => 2,
            Self::UnregisteredOrphanVariant => 3,
            Self::ModLayerOverride => 4,
        }
    }
}

/// Classifies an [`I18nAssetVariantAlertKind`] into its default [`I18nAssetVariantSeverity`].
#[must_use]
pub const fn classify_variant_alert_severity(
    kind: I18nAssetVariantAlertKind,
) -> I18nAssetVariantSeverity {
    match kind {
        I18nAssetVariantAlertKind::SamePriorityLayerConflict => I18nAssetVariantSeverity::Critical,
        I18nAssetVariantAlertKind::MissingVariant => I18nAssetVariantSeverity::Error,
        I18nAssetVariantAlertKind::DefaultBaselineFallback
        | I18nAssetVariantAlertKind::UnregisteredOrphanVariant => I18nAssetVariantSeverity::Warning,
        I18nAssetVariantAlertKind::ModLayerOverride => I18nAssetVariantSeverity::Info,
    }
}

/// Classifies an asset-layer [`AssetVariantAuditFindingKind`] into an [`I18nAssetVariantSeverity`].
#[must_use]
pub const fn classify_audit_finding_severity(
    kind: AssetVariantAuditFindingKind,
) -> I18nAssetVariantSeverity {
    match kind {
        AssetVariantAuditFindingKind::SamePriorityLayerConflict => {
            I18nAssetVariantSeverity::Critical
        }
        AssetVariantAuditFindingKind::MissingVariant => I18nAssetVariantSeverity::Error,
        AssetVariantAuditFindingKind::DefaultLocaleFallbackOnly
        | AssetVariantAuditFindingKind::UnregisteredOrphanVariant => {
            I18nAssetVariantSeverity::Warning
        }
    }
}

/// Overall health verdict for [`I18nAssetVariantPanelSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nAssetVariantHealthStatus {
    /// Every inspected variant resolved cleanly with zero conflicts, missing assets, or warnings.
    Healthy,
    /// All variants resolved, but fallback degradations, default fallbacks, or orphan warnings exist.
    Degraded,
    /// Missing variants, same-priority layer conflicts, or error/critical alerts were detected.
    Unhealthy,
}

impl I18nAssetVariantHealthStatus {
    /// Returns the canonical lowercase label for this health status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// Returns `true` when the panel health status is [`Self::Healthy`].
    #[must_use]
    pub const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        }
    }
}

/// Deterministic sort order for rows in [`I18nAssetVariantPanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nAssetVariantSortOrder {
    /// Sort lexicographically by `logical_path` ascending, then `requested_locale` ascending.
    #[default]
    LogicalPathAscending,
    /// Sort lexicographically by `requested_locale` ascending, then `logical_path` ascending.
    LocaleAscending,
    /// Sort by status severity descending (`MissingVariant` first), then conflict desc, then path/locale asc.
    StatusSeverityDescending,
    /// Sort by shadowed layer `override_count` descending, then conflict desc, then path/locale asc.
    OverrideCountDescending,
    /// Sort by `fallback_depth` descending (missing variants first), then path/locale asc.
    FallbackDepthDescending,
}

impl I18nAssetVariantSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LogicalPathAscending => "logical_path_ascending",
            Self::LocaleAscending => "locale_ascending",
            Self::StatusSeverityDescending => "status_severity_descending",
            Self::OverrideCountDescending => "override_count_descending",
            Self::FallbackDepthDescending => "fallback_depth_descending",
        }
    }
}

/// Deterministic filter and sort specification for [`I18nAssetVariantPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantFilter {
    /// Allowed resolution statuses (empty means all statuses).
    pub statuses: BTreeSet<I18nAssetVariantResolutionStatus>,
    /// Allowed requested locales (empty means all locales; matched case-insensitively / canonicalized).
    pub locales: BTreeSet<String>,
    /// Allowed [`AssetVariantKind`] categories (empty means all kinds).
    pub kinds: BTreeSet<AssetVariantKind>,
    /// Case-insensitive keyword matched against `logical_path`, `domain`, or `variant_path`.
    pub asset_keyword: Option<String>,
    /// Case-insensitive keyword matched against asset `domain` (top-level virtual path segment) or `logical_path` prefix.
    pub domain_keyword: Option<String>,
    /// Case-insensitive mount ID filter matched against active origin or shadowed override chain.
    pub mount_id: Option<String>,
    /// Minimum alert severity threshold (inclusive).
    pub min_alert_severity: Option<I18nAssetVariantSeverity>,
    /// Explicit set of allowed alert kinds (empty means all alert kinds).
    pub alert_kinds: BTreeSet<I18nAssetVariantAlertKind>,
    /// When `true`, keeps only rows provided or overridden by Mod/Patch layers (or having shadowed overrides).
    pub only_mod_overridden: bool,
    /// When `true`, keeps only rows/alerts involved in same-priority layer conflicts.
    pub only_conflicts: bool,
    /// When `true`, hides [`I18nAssetVariantResolutionStatus::ExactHit`] rows.
    pub only_fallback_or_missing: bool,
    /// Deterministic ordering applied to rows.
    pub sort_order: I18nAssetVariantSortOrder,
}

impl I18nAssetVariantFilter {
    /// Creates an empty default filter (`LogicalPathAscending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a resolution status predicate.
    #[must_use]
    pub fn with_status(mut self, status: I18nAssetVariantResolutionStatus) -> Self {
        self.statuses.insert(status);
        self
    }

    /// Adds a locale predicate (normalized via BCP-47 when valid, otherwise trimmed).
    #[must_use]
    pub fn with_locale(mut self, locale: impl AsRef<str>) -> Self {
        let trimmed = locale.as_ref().trim();
        let canonical = normalize_locale_tag(trimmed).unwrap_or_else(|_| trimmed.to_owned());
        if !canonical.is_empty() {
            self.locales.insert(canonical);
        }
        self
    }

    /// Adds an [`AssetVariantKind`] predicate.
    #[must_use]
    pub fn with_kind(mut self, kind: AssetVariantKind) -> Self {
        self.kinds.insert(kind);
        self
    }

    /// Sets a case-insensitive asset key / variant path keyword filter.
    #[must_use]
    pub fn with_asset_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.asset_keyword = Some(keyword.into());
        self
    }

    /// Sets a case-insensitive domain keyword filter.
    #[must_use]
    pub fn with_domain_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.domain_keyword = Some(keyword.into());
        self
    }

    /// Sets a case-insensitive mount ID filter.
    #[must_use]
    pub fn with_mount_id(mut self, mount_id: impl Into<String>) -> Self {
        self.mount_id = Some(mount_id.into());
        self
    }

    /// Sets the minimum alert severity threshold.
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: I18nAssetVariantSeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// Adds an alert kind predicate.
    #[must_use]
    pub fn with_alert_kind(mut self, kind: I18nAssetVariantAlertKind) -> Self {
        self.alert_kinds.insert(kind);
        self
    }

    /// Restricts results to rows involving Mod/Patch layers or shadowed overrides.
    #[must_use]
    pub const fn with_only_mod_overridden(mut self, enabled: bool) -> Self {
        self.only_mod_overridden = enabled;
        self
    }

    /// Restricts results to rows/alerts with same-priority layer conflicts.
    #[must_use]
    pub const fn with_only_conflicts(mut self, enabled: bool) -> Self {
        self.only_conflicts = enabled;
        self
    }

    /// Restricts results to degraded, default-fallback, or missing rows.
    #[must_use]
    pub const fn with_only_fallback_or_missing(mut self, enabled: bool) -> Self {
        self.only_fallback_or_missing = enabled;
        self
    }

    /// Sets the deterministic sort order.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nAssetVariantSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.statuses.is_empty()
            && self.locales.is_empty()
            && self.kinds.is_empty()
            && self.normalized_asset_keyword().is_none()
            && self.normalized_domain_keyword().is_none()
            && self.normalized_mount_id().is_none()
            && self.min_alert_severity.is_none()
            && self.alert_kinds.is_empty()
            && !self.only_mod_overridden
            && !self.only_conflicts
            && !self.only_fallback_or_missing
    }

    fn normalized_locales(&self) -> BTreeSet<String> {
        self.locales
            .iter()
            .filter_map(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return None;
                }
                let canonical =
                    normalize_locale_tag(trimmed).unwrap_or_else(|_| trimmed.to_owned());
                Some(canonical.to_ascii_lowercase())
            })
            .collect()
    }

    fn normalized_asset_keyword(&self) -> Option<String> {
        self.asset_keyword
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

    fn normalized_mount_id(&self) -> Option<String> {
        self.mount_id
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn matches_locale(normalized_locales: &BTreeSet<String>, locale: Option<&str>) -> bool {
        if normalized_locales.is_empty() {
            return true;
        }
        let Some(loc) = locale else {
            return false;
        };
        let canonical = normalize_locale_tag(loc).unwrap_or_else(|_| loc.to_owned());
        normalized_locales.contains(&canonical.to_ascii_lowercase())
    }

    fn matches_keywords(
        asset_kw: Option<&str>,
        domain_kw: Option<&str>,
        logical_path: &str,
        domain: &str,
        variant_path: Option<&str>,
    ) -> bool {
        if let Some(kw) = asset_kw {
            let path_hit = logical_path.to_ascii_lowercase().contains(kw);
            let domain_hit = domain.to_ascii_lowercase().contains(kw);
            let variant_hit = variant_path
                .map(|vp| vp.to_ascii_lowercase().contains(kw))
                .unwrap_or(false);
            if !(path_hit || domain_hit || variant_hit) {
                return false;
            }
        }
        if let Some(dkw) = domain_kw {
            let domain_lc = domain.to_ascii_lowercase();
            let path_lc = logical_path.to_ascii_lowercase();
            if !(domain_lc == dkw || domain_lc.contains(dkw) || path_lc.starts_with(dkw)) {
                return false;
            }
        }
        true
    }

    fn matches_alert_severity(&self, severity: I18nAssetVariantSeverity) -> bool {
        if let Some(min) = self.min_alert_severity
            && severity < min
        {
            return false;
        }
        true
    }

    fn matches_alert_kind(&self, kind: I18nAssetVariantAlertKind) -> bool {
        self.alert_kinds.is_empty() || self.alert_kinds.contains(&kind)
    }
}

/// Shadowed mount-layer entry captured in a resolved variant's override chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantOverrideLayerEntry {
    /// Physical virtual asset path supplied by the shadowed layer.
    pub variant_path: String,
    /// Mount identifier of the shadowed layer.
    pub mount_id: String,
    /// Canonical tier label (`"base"`, `"dlc"`, `"mod"`, `"patch"`).
    pub tier_label: String,
    /// Numeric priority within the tier (0 for Base).
    pub tier_priority: i32,
    /// Mount origin priority.
    pub priority: i32,
    /// Lowercase BLAKE3 digest of the shadowed variant payload.
    pub blake3_hex: String,
    /// Byte length of the shadowed variant payload.
    pub byte_size: u64,
}

/// Projected resolution row for a single `(logical_path, requested_locale)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantRow {
    /// Normalized logical virtual asset path.
    pub logical_path: String,
    /// Top-level virtual path domain (for example `"ui"`, `"audio"`, `"textures"`), or empty if root.
    pub domain: String,
    /// Asset variant category.
    pub kind: AssetVariantKind,
    /// Canonical requested BCP-47 locale tag.
    pub requested_locale: String,
    /// Ordered locale fallback chain attempted for this request.
    pub requested_chain: Vec<String>,
    /// Classified resolution outcome.
    pub status: I18nAssetVariantResolutionStatus,
    /// Matched locale tag, when resolved.
    pub matched_locale: Option<String>,
    /// Resolved physical virtual variant path, when resolved.
    pub variant_path: Option<String>,
    /// Zero-based index in `requested_chain` where resolution succeeded (`None` if missing).
    pub fallback_depth: Option<usize>,
    /// Whether resolution fell back past `requested_locale`.
    pub used_fallback: bool,
    /// Whether resolution fell back to the catalog's default baseline locale.
    pub hit_default_locale: bool,
    /// Winning mount-layer origin, when resolved.
    pub active_origin: Option<MountLayerOrigin>,
    /// Whether a Mod or Patch layer won or participated in overriding this variant slot.
    pub is_mod_overridden: bool,
    /// Number of lower-priority layers shadowed by the winning slot.
    pub override_count: usize,
    /// Shadowed layers in descending priority order.
    pub override_chain: Vec<I18nAssetVariantOverrideLayerEntry>,
    /// Whether the winning slot has a same-priority layer conflict.
    pub has_same_priority_conflict: bool,
    /// Sorted list of mount IDs contending at the winning priority rank.
    pub conflict_contenders: Vec<String>,
    /// Whether `logical_path` was not registered in `catalog.registered_assets`.
    pub is_orphan_asset: bool,
    /// Lowercase BLAKE3 content digest of the winning variant, when resolved.
    pub blake3_hex: Option<String>,
    /// Byte length of the winning variant, when resolved.
    pub byte_size: Option<u64>,
    /// Lowercase BLAKE3 self-digest of the underlying [`unbound_engine_assets::AssetVariantResolution`], when resolved.
    pub resolution_digest_blake3: Option<String>,
}

/// Per-locale coverage and health summary computed over displayed rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantLocaleSummary {
    /// Canonical BCP-47 locale tag.
    pub locale_tag: String,
    /// Total inspected assets for this locale.
    pub total_assets: usize,
    /// Number of assets achieving [`I18nAssetVariantResolutionStatus::ExactHit`].
    pub exact_hit_count: usize,
    /// Number of assets achieving [`I18nAssetVariantResolutionStatus::FallbackChainDegraded`].
    pub fallback_degraded_count: usize,
    /// Number of assets falling back to [`I18nAssetVariantResolutionStatus::DefaultBaselineFallback`].
    pub default_baseline_fallback_count: usize,
    /// Number of assets in [`I18nAssetVariantResolutionStatus::MissingVariant`].
    pub missing_variant_count: usize,
    /// Number of resolved rows involving Mod/Patch layer overrides.
    pub mod_overridden_count: usize,
    /// Number of rows affected by same-priority layer conflicts.
    pub conflict_count: usize,
    /// Integer permille (`0..=1000`) of exact hits over `total_assets`.
    pub exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved (non-missing) assets over `total_assets`.
    pub resolved_coverage_permille: u32,
}

/// Structured diagnostic alert produced by [`I18nAssetVariantPanel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantAlert {
    /// Deterministic identifier (`<kind>:<logical_path>:<locale_or_dash>`).
    pub alert_id: String,
    /// Diagnostic severity.
    pub severity: I18nAssetVariantSeverity,
    /// Alert classification.
    pub kind: I18nAssetVariantAlertKind,
    /// Normalized logical virtual asset path.
    pub logical_path: String,
    /// Top-level virtual path domain.
    pub domain: String,
    /// Associated locale tag, when locale-specific.
    pub locale_tag: Option<String>,
    /// Winning or primary mount ID associated with this alert, when applicable.
    pub mount_id: Option<String>,
    /// Sorted contending mount IDs (for same-priority conflicts or shadowed layers).
    pub contenders: Vec<String>,
    /// Human-readable deterministic diagnostic message.
    pub message: String,
}

/// Aggregated coverage, override, conflict, and health metrics for [`I18nAssetVariantPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantSummary {
    /// Total registered logical assets in the underlying catalog.
    pub catalog_registered_asset_count: usize,
    /// Total unregistered orphan logical assets in the underlying catalog.
    pub catalog_orphan_asset_count: usize,
    /// Total same-priority layer conflicts recorded in the underlying catalog.
    pub catalog_conflict_count: usize,
    /// Number of audited locales in the snapshot.
    pub audited_locale_count: usize,
    /// Total number of displayed `(logical_path, locale)` rows (post-filter).
    pub total_displayed_rows: usize,
    /// Displayed rows with [`I18nAssetVariantResolutionStatus::ExactHit`].
    pub exact_hit_count: usize,
    /// Displayed rows with [`I18nAssetVariantResolutionStatus::FallbackChainDegraded`].
    pub fallback_degraded_count: usize,
    /// Displayed rows with [`I18nAssetVariantResolutionStatus::DefaultBaselineFallback`].
    pub default_baseline_fallback_count: usize,
    /// Displayed rows with [`I18nAssetVariantResolutionStatus::MissingVariant`].
    pub missing_variant_count: usize,
    /// Displayed rows involving Mod/Patch layers or shadowed overrides.
    pub mod_overridden_row_count: usize,
    /// Displayed rows affected by same-priority layer conflicts.
    pub conflict_row_count: usize,
    /// Integer permille (`0..=1000`) of exact hits over `total_displayed_rows`.
    pub exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved (non-missing) rows over `total_displayed_rows`.
    pub resolved_coverage_permille: u32,
    /// Deterministic integer health score (`0..=1000`).
    pub health_score_permille: u32,
    /// Overall health classification.
    pub health_status: I18nAssetVariantHealthStatus,
    /// Total number of alerts currently in the snapshot (post-filter).
    pub total_alert_count: usize,
    /// Alert counts grouped by lowercase severity label.
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts grouped by snake_case alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Row counts grouped by snake_case resolution status label.
    pub status_counts: BTreeMap<String, usize>,
    /// Row counts grouped by top-level virtual path domain.
    pub domain_counts: BTreeMap<String, usize>,
    /// Highest alert severity present in the snapshot, if any.
    pub highest_severity: Option<I18nAssetVariantSeverity>,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting an [`I18nAssetVariantPanelSnapshot`].
#[derive(Debug, Clone)]
pub struct I18nAssetVariantPanelInput<'a> {
    /// Reference [`I18nAssetVariantCatalog`] to inspect.
    pub catalog: &'a I18nAssetVariantCatalog,
    /// Audit and resolution options (target locales, fallback policy, required kinds).
    pub audit_options: AssetVariantAuditOptions,
    /// Optional precomputed [`I18nAssetVariantAuditReport`]; when `None`, computed from `catalog`.
    pub precomputed_audit: Option<&'a I18nAssetVariantAuditReport>,
    /// Whether to include unregistered orphan assets as inspectable rows in addition to registered assets.
    pub include_orphan_assets: bool,
    /// Whether to emit [`I18nAssetVariantAlertKind::ModLayerOverride`] info alerts for shadowed slots.
    pub emit_mod_override_info_alerts: bool,
}

impl<'a> I18nAssetVariantPanelInput<'a> {
    /// Creates a default projection input for `catalog`.
    #[must_use]
    pub fn new(catalog: &'a I18nAssetVariantCatalog) -> Self {
        Self {
            catalog,
            audit_options: AssetVariantAuditOptions::default(),
            precomputed_audit: None,
            include_orphan_assets: true,
            emit_mod_override_info_alerts: true,
        }
    }

    /// Sets explicit target locales to inspect (order-independent; canonicalized on projection).
    #[must_use]
    pub fn with_target_locales<I, S>(mut self, locales: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audit_options.target_locales = locales.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the [`AssetVariantPolicy`] used for resolution and auditing.
    #[must_use]
    pub const fn with_policy(mut self, policy: AssetVariantPolicy) -> Self {
        self.audit_options.policy = policy;
        self
    }

    /// Restricts audited assets to specific [`AssetVariantKind`] categories.
    #[must_use]
    pub fn with_required_kinds<I>(mut self, kinds: I) -> Self
    where
        I: IntoIterator<Item = AssetVariantKind>,
    {
        self.audit_options.required_kinds = kinds.into_iter().collect();
        self
    }

    /// Configures whether falling back to `default_locale` is escalated to an `Error` severity alert.
    #[must_use]
    pub const fn with_treat_default_fallback_as_error(mut self, treat_as_error: bool) -> Self {
        self.audit_options.treat_default_fallback_as_error = treat_as_error;
        self
    }

    /// Replaces the full [`AssetVariantAuditOptions`].
    #[must_use]
    pub fn with_audit_options(mut self, options: AssetVariantAuditOptions) -> Self {
        self.audit_options = options;
        self
    }

    /// Supplies a precomputed [`I18nAssetVariantAuditReport`] to avoid redundant auditing.
    #[must_use]
    pub const fn with_precomputed_audit(mut self, report: &'a I18nAssetVariantAuditReport) -> Self {
        self.precomputed_audit = Some(report);
        self
    }

    /// Controls whether unregistered orphan assets are projected as rows alongside registered assets.
    #[must_use]
    pub const fn with_include_orphan_assets(mut self, include: bool) -> Self {
        self.include_orphan_assets = include;
        self
    }

    /// Controls whether shadowed Mod/Patch layer overrides emit `Info`-level alerts.
    #[must_use]
    pub const fn with_emit_mod_override_info_alerts(mut self, emit: bool) -> Self {
        self.emit_mod_override_info_alerts = emit;
        self
    }
}

/// Serializable, deterministic snapshot of the multi-language asset variant inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nAssetVariantPanelSnapshot {
    /// Explicit schema version (`I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Schema version of the inspected [`I18nAssetVariantCatalog`].
    pub catalog_schema_version: u32,
    /// Lowercase hex BLAKE3 digest of the inspected catalog.
    pub catalog_digest_blake3: String,
    /// Whether the inspected catalog's internal BLAKE3 self-digest verified cleanly.
    pub catalog_self_digest_valid: bool,
    /// Lowercase hex BLAKE3 digest of the underlying audit report, when available.
    pub audit_report_digest_blake3: Option<String>,
    /// Canonical default baseline locale of the catalog.
    pub default_locale: String,
    /// Active resolution policy.
    pub policy: AssetVariantPolicy,
    /// Canonically sorted list of audited locales.
    pub audited_locales: Vec<String>,
    /// Per-locale coverage and health summaries.
    pub locale_summaries: Vec<I18nAssetVariantLocaleSummary>,
    /// Projected `(logical_path, requested_locale)` resolution rows.
    pub rows: Vec<I18nAssetVariantRow>,
    /// Structured diagnostic alerts.
    pub alerts: Vec<I18nAssetVariantAlert>,
    /// Aggregated coverage and health summary.
    pub summary: I18nAssetVariantSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl I18nAssetVariantPanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &I18nAssetVariantFilter) -> Self {
        let normalized_locales = filter.normalized_locales();
        let asset_kw = filter.normalized_asset_keyword();
        let domain_kw = filter.normalized_domain_keyword();
        let mount_id_kw = filter.normalized_mount_id();

        let mut rows: Vec<I18nAssetVariantRow> = self
            .rows
            .iter()
            .filter(|row| {
                if !filter.statuses.is_empty() && !filter.statuses.contains(&row.status) {
                    return false;
                }
                if !I18nAssetVariantFilter::matches_locale(
                    &normalized_locales,
                    Some(row.requested_locale.as_str()),
                ) {
                    return false;
                }
                if !filter.kinds.is_empty() && !filter.kinds.contains(&row.kind) {
                    return false;
                }
                if !I18nAssetVariantFilter::matches_keywords(
                    asset_kw.as_deref(),
                    domain_kw.as_deref(),
                    &row.logical_path,
                    &row.domain,
                    row.variant_path.as_deref(),
                ) {
                    return false;
                }
                if let Some(mid) = mount_id_kw.as_deref() {
                    let active_hit = row
                        .active_origin
                        .as_ref()
                        .map(|o| o.mount_id.to_ascii_lowercase().contains(mid))
                        .unwrap_or(false);
                    let shadow_hit = row
                        .override_chain
                        .iter()
                        .any(|layer| layer.mount_id.to_ascii_lowercase().contains(mid));
                    let contender_hit = row
                        .conflict_contenders
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(mid));
                    if !(active_hit || shadow_hit || contender_hit) {
                        return false;
                    }
                }
                if filter.only_mod_overridden && !row.is_mod_overridden && row.override_count == 0 {
                    return false;
                }
                if filter.only_conflicts && !row.has_same_priority_conflict {
                    return false;
                }
                if filter.only_fallback_or_missing && !row.status.is_degraded_or_missing() {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_rows(&mut rows, filter.sort_order);

        let visible_paths: BTreeSet<&str> = rows.iter().map(|r| r.logical_path.as_str()).collect();
        let has_row_specific_filter = !filter.statuses.is_empty()
            || !filter.kinds.is_empty()
            || filter.only_mod_overridden
            || filter.only_fallback_or_missing;

        let mut alerts: Vec<I18nAssetVariantAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if !filter.matches_alert_severity(alert.severity) {
                    return false;
                }
                if !filter.matches_alert_kind(alert.kind) {
                    return false;
                }
                if !normalized_locales.is_empty()
                    && !I18nAssetVariantFilter::matches_locale(
                        &normalized_locales,
                        alert.locale_tag.as_deref(),
                    )
                {
                    return false;
                }
                if !I18nAssetVariantFilter::matches_keywords(
                    asset_kw.as_deref(),
                    domain_kw.as_deref(),
                    &alert.logical_path,
                    &alert.domain,
                    None,
                ) {
                    return false;
                }
                if let Some(mid) = mount_id_kw.as_deref() {
                    let mount_hit = alert
                        .mount_id
                        .as_deref()
                        .map(|m| m.to_ascii_lowercase().contains(mid))
                        .unwrap_or(false);
                    let contender_hit = alert
                        .contenders
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(mid));
                    if !(mount_hit || contender_hit) {
                        return false;
                    }
                }
                if filter.only_conflicts
                    && alert.kind != I18nAssetVariantAlertKind::SamePriorityLayerConflict
                {
                    return false;
                }
                if has_row_specific_filter && !visible_paths.contains(alert.logical_path.as_str()) {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_alerts(&mut alerts);

        let mut out = Self {
            schema_version: self.schema_version,
            catalog_schema_version: self.catalog_schema_version,
            catalog_digest_blake3: self.catalog_digest_blake3.clone(),
            catalog_self_digest_valid: self.catalog_self_digest_valid,
            audit_report_digest_blake3: self.audit_report_digest_blake3.clone(),
            default_locale: self.default_locale.clone(),
            policy: self.policy,
            audited_locales: self.audited_locales.clone(),
            locale_summaries: Vec::new(),
            rows,
            alerts,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summaries_and_hash(
            self.summary.catalog_registered_asset_count,
            self.summary.catalog_orphan_asset_count,
            self.summary.catalog_conflict_count,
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
            "I18n Asset Variant Override & Fallback Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "default_locale: {} policy: {} locales: [{}]",
            self.default_locale,
            self.policy.as_str(),
            self.audited_locales.join(", ")
        );
        let _ = writeln!(
            out,
            "catalog_digest_blake3: {} (self_valid={})",
            self.catalog_digest_blake3, self.catalog_self_digest_valid
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for loc in &self.locale_summaries {
            let _ = writeln!(
                out,
                "locale[{}] total={} exact={} degraded={} default_fb={} missing={} exact_permille={} resolved_permille={}",
                loc.locale_tag,
                loc.total_assets,
                loc.exact_hit_count,
                loc.fallback_degraded_count,
                loc.default_baseline_fallback_count,
                loc.missing_variant_count,
                loc.exact_coverage_permille,
                loc.resolved_coverage_permille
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
        if self.schema_version != I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported i18n asset variant panel schema_version {} (expected {})",
                    self.schema_version, I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "i18n asset variant panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_summaries_and_hash(
        &mut self,
        catalog_registered_asset_count: usize,
        catalog_orphan_asset_count: usize,
        catalog_conflict_count: usize,
    ) {
        let mut per_locale: BTreeMap<String, I18nAssetVariantLocaleSummary> = BTreeMap::new();
        for loc in &self.audited_locales {
            per_locale.insert(
                loc.clone(),
                I18nAssetVariantLocaleSummary {
                    locale_tag: loc.clone(),
                    total_assets: 0,
                    exact_hit_count: 0,
                    fallback_degraded_count: 0,
                    default_baseline_fallback_count: 0,
                    missing_variant_count: 0,
                    mod_overridden_count: 0,
                    conflict_count: 0,
                    exact_coverage_permille: 1000,
                    resolved_coverage_permille: 1000,
                },
            );
        }

        let mut exact_hit_count = 0_usize;
        let mut fallback_degraded_count = 0_usize;
        let mut default_baseline_fallback_count = 0_usize;
        let mut missing_variant_count = 0_usize;
        let mut mod_overridden_row_count = 0_usize;
        let mut conflict_row_count = 0_usize;

        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
        for st in [
            I18nAssetVariantResolutionStatus::ExactHit,
            I18nAssetVariantResolutionStatus::FallbackChainDegraded,
            I18nAssetVariantResolutionStatus::DefaultBaselineFallback,
            I18nAssetVariantResolutionStatus::MissingVariant,
        ] {
            status_counts.insert(String::from(st.as_str()), 0);
        }

        let mut domain_counts: BTreeMap<String, usize> = BTreeMap::new();

        for row in &self.rows {
            *status_counts
                .entry(String::from(row.status.as_str()))
                .or_insert(0) += 1;
            let domain_key = if row.domain.is_empty() {
                String::from("<root>")
            } else {
                row.domain.clone()
            };
            *domain_counts.entry(domain_key).or_insert(0) += 1;

            let loc_entry = per_locale
                .entry(row.requested_locale.clone())
                .or_insert_with(|| I18nAssetVariantLocaleSummary {
                    locale_tag: row.requested_locale.clone(),
                    total_assets: 0,
                    exact_hit_count: 0,
                    fallback_degraded_count: 0,
                    default_baseline_fallback_count: 0,
                    missing_variant_count: 0,
                    mod_overridden_count: 0,
                    conflict_count: 0,
                    exact_coverage_permille: 1000,
                    resolved_coverage_permille: 1000,
                });

            loc_entry.total_assets += 1;
            match row.status {
                I18nAssetVariantResolutionStatus::ExactHit => {
                    exact_hit_count += 1;
                    loc_entry.exact_hit_count += 1;
                }
                I18nAssetVariantResolutionStatus::FallbackChainDegraded => {
                    fallback_degraded_count += 1;
                    loc_entry.fallback_degraded_count += 1;
                }
                I18nAssetVariantResolutionStatus::DefaultBaselineFallback => {
                    default_baseline_fallback_count += 1;
                    loc_entry.default_baseline_fallback_count += 1;
                }
                I18nAssetVariantResolutionStatus::MissingVariant => {
                    missing_variant_count += 1;
                    loc_entry.missing_variant_count += 1;
                }
            }
            if row.is_mod_overridden || row.override_count > 0 {
                mod_overridden_row_count += 1;
                loc_entry.mod_overridden_count += 1;
            }
            if row.has_same_priority_conflict {
                conflict_row_count += 1;
                loc_entry.conflict_count += 1;
            }
        }

        let mut locale_summaries = Vec::with_capacity(per_locale.len());
        for (_, mut item) in per_locale {
            if item.total_assets > 0 {
                let resolved = item.total_assets.saturating_sub(item.missing_variant_count);
                item.exact_coverage_permille = u32::from(compute_coverage_permille(
                    item.exact_hit_count as u64,
                    item.total_assets as u64,
                ));
                item.resolved_coverage_permille = u32::from(compute_coverage_permille(
                    resolved as u64,
                    item.total_assets as u64,
                ));
            }
            locale_summaries.push(item);
        }
        self.locale_summaries = locale_summaries;

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            I18nAssetVariantSeverity::Info,
            I18nAssetVariantSeverity::Warning,
            I18nAssetVariantSeverity::Error,
            I18nAssetVariantSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<I18nAssetVariantSeverity> = None;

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

        let total_displayed_rows = self.rows.len();
        let (exact_coverage_permille, resolved_coverage_permille, health_score_permille) =
            if total_displayed_rows == 0 {
                let penalty = (conflict_row_count as u32).saturating_mul(150).min(1000);
                (1000, 1000, 1000_u32.saturating_sub(penalty))
            } else {
                let resolved = total_displayed_rows.saturating_sub(missing_variant_count);
                let exact_pm = u32::from(compute_coverage_permille(
                    exact_hit_count as u64,
                    total_displayed_rows as u64,
                ));
                let resolved_pm = u32::from(compute_coverage_permille(
                    resolved as u64,
                    total_displayed_rows as u64,
                ));
                let weighted_points = (exact_hit_count as u64)
                    .saturating_mul(1000)
                    .saturating_add((fallback_degraded_count as u64).saturating_mul(750))
                    .saturating_add((default_baseline_fallback_count as u64).saturating_mul(400));
                let base_score = (weighted_points / (total_displayed_rows as u64)) as u32;
                let conflict_penalty = (conflict_row_count as u32).saturating_mul(150);
                let score = base_score.saturating_sub(conflict_penalty).min(1000);
                (exact_pm, resolved_pm, score)
            };

        let has_error_or_critical = matches!(
            highest_severity,
            Some(I18nAssetVariantSeverity::Error | I18nAssetVariantSeverity::Critical)
        );
        let has_warning = matches!(highest_severity, Some(I18nAssetVariantSeverity::Warning));

        let health_status = if missing_variant_count > 0
            || conflict_row_count > 0
            || has_error_or_critical
            || !self.catalog_self_digest_valid
        {
            I18nAssetVariantHealthStatus::Unhealthy
        } else if fallback_degraded_count > 0 || default_baseline_fallback_count > 0 || has_warning
        {
            I18nAssetVariantHealthStatus::Degraded
        } else {
            I18nAssetVariantHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille rows={} (exact={}, degraded={}, default_fb={}, missing={}) mod_overrides={} conflicts={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            total_displayed_rows,
            exact_hit_count,
            fallback_degraded_count,
            default_baseline_fallback_count,
            missing_variant_count,
            mod_overridden_row_count,
            conflict_row_count,
            self.alerts.len(),
        );

        self.summary = I18nAssetVariantSummary {
            catalog_registered_asset_count,
            catalog_orphan_asset_count,
            catalog_conflict_count,
            audited_locale_count: self.audited_locales.len(),
            total_displayed_rows,
            exact_hit_count,
            fallback_degraded_count,
            default_baseline_fallback_count,
            missing_variant_count,
            mod_overridden_row_count,
            conflict_row_count,
            exact_coverage_permille,
            resolved_coverage_permille,
            health_score_permille,
            health_status,
            total_alert_count: self.alerts.len(),
            severity_counts,
            alert_kind_counts,
            status_counts,
            domain_counts,
            highest_severity,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic multi-language asset variant override and fallback inspection panel.
///
/// Supports both stateless one-shot projection ([`Self::project`]) and stateful inspection
/// with retained filter/options and canonical RON/JSON export.
#[derive(Debug, Clone)]
pub struct I18nAssetVariantPanel {
    catalog: I18nAssetVariantCatalog,
    audit_options: AssetVariantAuditOptions,
    include_orphan_assets: bool,
    emit_mod_override_info_alerts: bool,
    filter: I18nAssetVariantFilter,
    base_snapshot: I18nAssetVariantPanelSnapshot,
    latest_snapshot: I18nAssetVariantPanelSnapshot,
}

impl I18nAssetVariantPanel {
    /// Performs a stateless deterministic projection from [`I18nAssetVariantPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if any requested target locale is invalid or auditing fails.
    pub fn project(
        input: &I18nAssetVariantPanelInput<'_>,
    ) -> Result<I18nAssetVariantPanelSnapshot, InspectorError> {
        project_snapshot_impl(input)
    }

    /// Creates a stateful inspection panel initialized from [`I18nAssetVariantPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &I18nAssetVariantPanelInput<'_>) -> Result<Self, InspectorError> {
        let base_snapshot = project_snapshot_impl(input)?;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            catalog: input.catalog.clone(),
            audit_options: input.audit_options.clone(),
            include_orphan_assets: input.include_orphan_assets,
            emit_mod_override_info_alerts: input.emit_mod_override_info_alerts,
            filter: I18nAssetVariantFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &I18nAssetVariantPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nAssetVariantPanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &I18nAssetVariantFilter {
        &self.filter
    }

    /// Returns the current health status of the active snapshot.
    #[must_use]
    pub const fn health_status(&self) -> I18nAssetVariantHealthStatus {
        self.latest_snapshot.summary.health_status
    }

    /// Updates the panel filter and recomputes the active snapshot deterministically.
    pub fn set_filter(&mut self, filter: I18nAssetVariantFilter) -> &I18nAssetVariantPanelSnapshot {
        self.latest_snapshot = self.base_snapshot.filtered(&filter);
        self.filter = filter;
        &self.latest_snapshot
    }

    /// Clears the active filter (restoring default ordering) and returns the snapshot.
    pub fn clear_filter(&mut self) -> &I18nAssetVariantPanelSnapshot {
        self.set_filter(I18nAssetVariantFilter::default())
    }

    /// Updates the active [`AssetVariantPolicy`] and recomputes the panel snapshot.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-projection fails.
    pub fn set_policy(
        &mut self,
        policy: AssetVariantPolicy,
    ) -> Result<&I18nAssetVariantPanelSnapshot, InspectorError> {
        self.audit_options.policy = policy;
        self.rebuild_snapshots()?;
        Ok(&self.latest_snapshot)
    }

    /// Updates the target locales and recomputes the panel snapshot.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if any target locale is invalid.
    pub fn set_target_locales<I, S>(
        &mut self,
        locales: I,
    ) -> Result<&I18nAssetVariantPanelSnapshot, InspectorError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audit_options.target_locales = locales.into_iter().map(Into::into).collect();
        self.rebuild_snapshots()?;
        Ok(&self.latest_snapshot)
    }

    /// Replaces the inspected catalog and recomputes the panel snapshot while preserving the filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-projection fails.
    pub fn update_catalog(
        &mut self,
        catalog: I18nAssetVariantCatalog,
    ) -> Result<&I18nAssetVariantPanelSnapshot, InspectorError> {
        self.catalog = catalog;
        self.rebuild_snapshots()?;
        Ok(&self.latest_snapshot)
    }

    /// Returns a one-shot filtered snapshot without mutating the panel's stored filter.
    #[must_use]
    pub fn filtered_snapshot(
        &self,
        filter: &I18nAssetVariantFilter,
    ) -> I18nAssetVariantPanelSnapshot {
        self.base_snapshot.filtered(filter)
    }

    /// Serializes the active snapshot to canonical LF-terminated RON into `out`.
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

    /// Serializes the active snapshot to deterministic LF-terminated JSON into `out`.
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

    /// Serializes the active snapshot to pretty LF-terminated canonical JSON into `out`.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_json_into(out)
    }

    /// Serializes the active snapshot to a pretty LF-terminated canonical JSON string.
    ///
    /// # Errors
    /// Returns [`InspectorError::Serialization`] if JSON serialization fails.
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_json()
    }

    fn rebuild_snapshots(&mut self) -> Result<(), InspectorError> {
        let input = I18nAssetVariantPanelInput {
            catalog: &self.catalog,
            audit_options: self.audit_options.clone(),
            precomputed_audit: None,
            include_orphan_assets: self.include_orphan_assets,
            emit_mod_override_info_alerts: self.emit_mod_override_info_alerts,
        };
        self.base_snapshot = project_snapshot_impl(&input)?;
        self.latest_snapshot = if self.filter.is_empty()
            && self.filter.sort_order == I18nAssetVariantSortOrder::LogicalPathAscending
        {
            self.base_snapshot.clone()
        } else {
            self.base_snapshot.filtered(&self.filter)
        };
        Ok(())
    }
}

fn project_snapshot_impl(
    input: &I18nAssetVariantPanelInput<'_>,
) -> Result<I18nAssetVariantPanelSnapshot, InspectorError> {
    let catalog = input.catalog;
    let resolver = I18nAssetVariantResolver::new(catalog);

    let owned_audit: Option<I18nAssetVariantAuditReport> = if input.precomputed_audit.is_some() {
        None
    } else {
        Some(
            resolver
                .audit(&input.audit_options)
                .map_err(|err| InspectorError::Asset(err.to_string()))?,
        )
    };
    let audit_report = input.precomputed_audit.or(owned_audit.as_ref());

    let audited_locales = resolve_audited_locales(catalog, &input.audit_options, audit_report)?;
    let inspected_assets = collect_inspected_assets(
        catalog,
        &input.audit_options.required_kinds,
        input.include_orphan_assets,
    );

    let mut rows = Vec::with_capacity(inspected_assets.len().saturating_mul(audited_locales.len()));
    let mut alert_map: BTreeMap<String, I18nAssetVariantAlert> = BTreeMap::new();

    // 1. Emit catalog-wide orphan asset alerts and same-priority conflict alerts.
    for (logical_path, locales) in &catalog.variants {
        if !catalog.registered_assets.contains_key(logical_path) {
            let locale_list: Vec<&str> = locales.keys().map(String::as_str).collect();
            let alert = I18nAssetVariantAlert {
                alert_id: format!(
                    "{}:{}:-",
                    I18nAssetVariantAlertKind::UnregisteredOrphanVariant.as_str(),
                    logical_path
                ),
                severity: I18nAssetVariantSeverity::Warning,
                kind: I18nAssetVariantAlertKind::UnregisteredOrphanVariant,
                logical_path: logical_path.clone(),
                domain: extract_domain(logical_path),
                locale_tag: None,
                mount_id: None,
                contenders: Vec::new(),
                message: format!(
                    "unregistered orphan asset `{logical_path}` has variants for locales [{}]",
                    locale_list.join(", ")
                ),
            };
            alert_map.insert(alert.alert_id.clone(), alert);
        }
    }

    for conflict in catalog.same_priority_conflicts() {
        let mut contenders = conflict.same_priority_contenders.clone();
        contenders.sort();
        contenders.dedup();
        let alert = I18nAssetVariantAlert {
            alert_id: format!(
                "{}:{}:{}",
                I18nAssetVariantAlertKind::SamePriorityLayerConflict.as_str(),
                conflict.logical_path,
                conflict.locale_tag
            ),
            severity: I18nAssetVariantSeverity::Critical,
            kind: I18nAssetVariantAlertKind::SamePriorityLayerConflict,
            logical_path: conflict.logical_path.clone(),
            domain: extract_domain(&conflict.logical_path),
            locale_tag: Some(conflict.locale_tag.clone()),
            mount_id: Some(conflict.winner.mount_id.clone()),
            contenders: contenders.clone(),
            message: format!(
                "same-priority layer conflict for `{}` [{}]: contenders [{}], winner `{}`",
                conflict.logical_path,
                conflict.locale_tag,
                contenders.join(", "),
                conflict.winner.mount_id
            ),
        };
        alert_map.insert(alert.alert_id.clone(), alert);
    }

    // 2. Project each (logical_path, requested_locale) resolution row.
    for (logical_path, kind) in &inspected_assets {
        let domain = extract_domain(logical_path);
        let is_orphan_asset = !catalog.registered_assets.contains_key(logical_path);

        for requested_locale in &audited_locales {
            match resolver.resolve_for_locale(
                logical_path,
                requested_locale,
                input.audit_options.policy,
            ) {
                Ok(res) => {
                    let status = if !res.used_fallback {
                        I18nAssetVariantResolutionStatus::ExactHit
                    } else if res.hit_default_locale && *requested_locale != catalog.default_locale
                    {
                        I18nAssetVariantResolutionStatus::DefaultBaselineFallback
                    } else {
                        I18nAssetVariantResolutionStatus::FallbackChainDegraded
                    };

                    let slot: Option<&AssetVariantSlot> = catalog
                        .variants
                        .get(logical_path)
                        .and_then(|locales| locales.get(&res.matched_locale));

                    let (
                        override_chain,
                        has_same_priority_conflict,
                        conflict_contenders,
                        is_mod_overridden,
                    ) = match slot {
                        Some(s) => {
                            let chain: Vec<I18nAssetVariantOverrideLayerEntry> = s
                                .override_chain
                                .iter()
                                .map(|rec| I18nAssetVariantOverrideLayerEntry {
                                    variant_path: rec.variant_path.clone(),
                                    mount_id: rec.origin.mount_id.clone(),
                                    tier_label: String::from(tier_label(rec.origin.tier)),
                                    tier_priority: tier_priority(rec.origin.tier),
                                    priority: rec.origin.priority,
                                    blake3_hex: rec.blake3_hex.clone(),
                                    byte_size: rec.byte_size,
                                })
                                .collect();
                            let mut contenders = s
                                .same_priority_conflict
                                .as_ref()
                                .map(|c| c.same_priority_contenders.clone())
                                .unwrap_or_default();
                            contenders.sort();
                            contenders.dedup();
                            let mod_involved = is_mod_or_patch_tier(s.active.origin.tier)
                                || s.override_chain
                                    .iter()
                                    .any(|rec| is_mod_or_patch_tier(rec.origin.tier));
                            (
                                chain,
                                s.has_same_priority_conflict(),
                                contenders,
                                mod_involved,
                            )
                        }
                        None => (
                            Vec::new(),
                            false,
                            Vec::new(),
                            is_mod_or_patch_tier(res.origin.tier),
                        ),
                    };

                    if status == I18nAssetVariantResolutionStatus::DefaultBaselineFallback {
                        let severity = if input.audit_options.treat_default_fallback_as_error {
                            I18nAssetVariantSeverity::Error
                        } else {
                            I18nAssetVariantSeverity::Warning
                        };
                        let alert = I18nAssetVariantAlert {
                            alert_id: format!(
                                "{}:{}:{}",
                                I18nAssetVariantAlertKind::DefaultBaselineFallback.as_str(),
                                logical_path,
                                requested_locale
                            ),
                            severity,
                            kind: I18nAssetVariantAlertKind::DefaultBaselineFallback,
                            logical_path: logical_path.clone(),
                            domain: domain.clone(),
                            locale_tag: Some(requested_locale.clone()),
                            mount_id: Some(res.origin.mount_id.clone()),
                            contenders: Vec::new(),
                            message: format!(
                                "asset `{logical_path}` [{requested_locale}] fell back to default locale `{}` via `{}`",
                                res.matched_locale, res.variant_path
                            ),
                        };
                        alert_map.insert(alert.alert_id.clone(), alert);
                    }

                    if input.emit_mod_override_info_alerts
                        && res.override_count > 0
                        && !has_same_priority_conflict
                    {
                        let mut shadowed_ids: Vec<String> = override_chain
                            .iter()
                            .map(|layer| layer.mount_id.clone())
                            .collect();
                        shadowed_ids.sort();
                        shadowed_ids.dedup();
                        let alert = I18nAssetVariantAlert {
                            alert_id: format!(
                                "{}:{}:{}",
                                I18nAssetVariantAlertKind::ModLayerOverride.as_str(),
                                logical_path,
                                res.matched_locale
                            ),
                            severity: I18nAssetVariantSeverity::Info,
                            kind: I18nAssetVariantAlertKind::ModLayerOverride,
                            logical_path: logical_path.clone(),
                            domain: domain.clone(),
                            locale_tag: Some(res.matched_locale.clone()),
                            mount_id: Some(res.origin.mount_id.clone()),
                            contenders: shadowed_ids.clone(),
                            message: format!(
                                "layer `{}` ({}) overrides {} lower layer(s) [{}] for `{}` [{}]",
                                res.origin.mount_id,
                                tier_label(res.origin.tier),
                                res.override_count,
                                shadowed_ids.join(", "),
                                logical_path,
                                res.matched_locale
                            ),
                        };
                        alert_map.entry(alert.alert_id.clone()).or_insert(alert);
                    }

                    rows.push(I18nAssetVariantRow {
                        logical_path: logical_path.clone(),
                        domain: domain.clone(),
                        kind: res.kind,
                        requested_locale: requested_locale.clone(),
                        requested_chain: res.requested_chain.clone(),
                        status,
                        matched_locale: Some(res.matched_locale.clone()),
                        variant_path: Some(res.variant_path.clone()),
                        fallback_depth: Some(res.fallback_depth),
                        used_fallback: res.used_fallback,
                        hit_default_locale: res.hit_default_locale,
                        active_origin: Some(res.origin.clone()),
                        is_mod_overridden,
                        override_count: res.override_count,
                        override_chain,
                        has_same_priority_conflict,
                        conflict_contenders,
                        is_orphan_asset,
                        blake3_hex: Some(res.blake3_hex.clone()),
                        byte_size: Some(res.byte_size),
                        resolution_digest_blake3: Some(res.resolution_digest_hex()),
                    });
                }
                Err(_) => {
                    let requested_chain =
                        build_locale_fallback_chain(requested_locale, &catalog.default_locale)
                            .unwrap_or_else(|_| vec![requested_locale.clone()]);

                    let alert = I18nAssetVariantAlert {
                        alert_id: format!(
                            "{}:{}:{}",
                            I18nAssetVariantAlertKind::MissingVariant.as_str(),
                            logical_path,
                            requested_locale
                        ),
                        severity: I18nAssetVariantSeverity::Error,
                        kind: I18nAssetVariantAlertKind::MissingVariant,
                        logical_path: logical_path.clone(),
                        domain: domain.clone(),
                        locale_tag: Some(requested_locale.clone()),
                        mount_id: None,
                        contenders: Vec::new(),
                        message: format!(
                            "missing {} variant for `{logical_path}` [{requested_locale}] under policy {} (tried [{}])",
                            kind.as_str(),
                            input.audit_options.policy.as_str(),
                            requested_chain.join(", ")
                        ),
                    };
                    alert_map.insert(alert.alert_id.clone(), alert);

                    rows.push(I18nAssetVariantRow {
                        logical_path: logical_path.clone(),
                        domain: domain.clone(),
                        kind: *kind,
                        requested_locale: requested_locale.clone(),
                        requested_chain,
                        status: I18nAssetVariantResolutionStatus::MissingVariant,
                        matched_locale: None,
                        variant_path: None,
                        fallback_depth: None,
                        used_fallback: false,
                        hit_default_locale: false,
                        active_origin: None,
                        is_mod_overridden: false,
                        override_count: 0,
                        override_chain: Vec::new(),
                        has_same_priority_conflict: false,
                        conflict_contenders: Vec::new(),
                        is_orphan_asset,
                        blake3_hex: None,
                        byte_size: None,
                        resolution_digest_blake3: None,
                    });
                }
            }
        }
    }

    sort_rows(&mut rows, I18nAssetVariantSortOrder::LogicalPathAscending);
    let mut alerts: Vec<I18nAssetVariantAlert> = alert_map.into_values().collect();
    sort_alerts(&mut alerts);

    let catalog_orphan_asset_count = catalog
        .variants
        .keys()
        .filter(|path| !catalog.registered_assets.contains_key(*path))
        .count();
    let catalog_conflict_count = catalog.same_priority_conflicts().len();

    let mut snapshot = I18nAssetVariantPanelSnapshot {
        schema_version: I18N_ASSET_VARIANT_PANEL_SCHEMA_VERSION,
        catalog_schema_version: catalog.schema_version,
        catalog_digest_blake3: catalog.catalog_digest_hex(),
        catalog_self_digest_valid: catalog.verify_self_digest(),
        audit_report_digest_blake3: audit_report
            .map(I18nAssetVariantAuditReport::report_digest_hex),
        default_locale: catalog.default_locale.clone(),
        policy: input.audit_options.policy,
        audited_locales,
        locale_summaries: Vec::new(),
        rows,
        alerts,
        summary: I18nAssetVariantSummary {
            catalog_registered_asset_count: catalog.registered_assets.len(),
            catalog_orphan_asset_count,
            catalog_conflict_count,
            audited_locale_count: 0,
            total_displayed_rows: 0,
            exact_hit_count: 0,
            fallback_degraded_count: 0,
            default_baseline_fallback_count: 0,
            missing_variant_count: 0,
            mod_overridden_row_count: 0,
            conflict_row_count: 0,
            exact_coverage_permille: 1000,
            resolved_coverage_permille: 1000,
            health_score_permille: 1000,
            health_status: I18nAssetVariantHealthStatus::Healthy,
            total_alert_count: 0,
            severity_counts: BTreeMap::new(),
            alert_kind_counts: BTreeMap::new(),
            status_counts: BTreeMap::new(),
            domain_counts: BTreeMap::new(),
            highest_severity: None,
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summaries_and_hash(
        catalog.registered_assets.len(),
        catalog_orphan_asset_count,
        catalog_conflict_count,
    );

    Ok(snapshot)
}

fn resolve_audited_locales(
    catalog: &I18nAssetVariantCatalog,
    options: &AssetVariantAuditOptions,
    audit_report: Option<&I18nAssetVariantAuditReport>,
) -> Result<Vec<String>, InspectorError> {
    let mut locales = BTreeSet::new();
    if !options.target_locales.is_empty() {
        for raw in &options.target_locales {
            let norm =
                normalize_locale_tag(raw).map_err(|err| InspectorError::Asset(err.to_string()))?;
            locales.insert(norm);
        }
    } else if let Some(report) = audit_report {
        for loc in &report.audited_locales {
            locales.insert(loc.clone());
        }
    } else {
        locales.insert(catalog.default_locale.clone());
        for loc_map in catalog.variants.values() {
            for loc in loc_map.keys() {
                locales.insert(loc.clone());
            }
        }
    }
    Ok(locales.into_iter().collect())
}

fn collect_inspected_assets(
    catalog: &I18nAssetVariantCatalog,
    required_kinds: &BTreeSet<AssetVariantKind>,
    include_orphan_assets: bool,
) -> BTreeMap<String, AssetVariantKind> {
    let mut assets: BTreeMap<String, AssetVariantKind> = BTreeMap::new();
    for (path, &kind) in &catalog.registered_assets {
        if required_kinds.is_empty() || required_kinds.contains(&kind) {
            assets.insert(path.clone(), kind);
        }
    }
    if include_orphan_assets || catalog.registered_assets.is_empty() {
        for (path, locales) in &catalog.variants {
            if assets.contains_key(path) {
                continue;
            }
            if let Some(first_slot) = locales.values().next() {
                let kind = first_slot.active.kind;
                if required_kinds.is_empty() || required_kinds.contains(&kind) {
                    assets.insert(path.clone(), kind);
                }
            }
        }
    }
    assets
}

fn extract_domain(logical_path: &str) -> String {
    logical_path
        .split_once('/')
        .map_or_else(String::new, |(prefix, _)| prefix.to_owned())
}

const fn tier_label(tier: MountLayerTier) -> &'static str {
    match tier {
        MountLayerTier::Base => "base",
        MountLayerTier::Dlc(_) => "dlc",
        MountLayerTier::Mod(_) => "mod",
        MountLayerTier::Patch(_) => "patch",
    }
}

const fn tier_priority(tier: MountLayerTier) -> i32 {
    match tier {
        MountLayerTier::Base => 0,
        MountLayerTier::Dlc(p) | MountLayerTier::Mod(p) | MountLayerTier::Patch(p) => p,
    }
}

const fn is_mod_or_patch_tier(tier: MountLayerTier) -> bool {
    matches!(tier, MountLayerTier::Mod(_) | MountLayerTier::Patch(_))
}

fn sort_rows(rows: &mut [I18nAssetVariantRow], order: I18nAssetVariantSortOrder) {
    rows.sort_by(|a, b| match order {
        I18nAssetVariantSortOrder::LogicalPathAscending => a
            .logical_path
            .cmp(&b.logical_path)
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        I18nAssetVariantSortOrder::LocaleAscending => a
            .requested_locale
            .cmp(&b.requested_locale)
            .then_with(|| a.logical_path.cmp(&b.logical_path)),
        I18nAssetVariantSortOrder::StatusSeverityDescending => b
            .status
            .rank()
            .cmp(&a.status.rank())
            .then_with(|| {
                b.has_same_priority_conflict
                    .cmp(&a.has_same_priority_conflict)
            })
            .then_with(|| a.logical_path.cmp(&b.logical_path))
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        I18nAssetVariantSortOrder::OverrideCountDescending => b
            .override_count
            .cmp(&a.override_count)
            .then_with(|| {
                b.has_same_priority_conflict
                    .cmp(&a.has_same_priority_conflict)
            })
            .then_with(|| a.logical_path.cmp(&b.logical_path))
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        I18nAssetVariantSortOrder::FallbackDepthDescending => {
            let depth_a = a.fallback_depth.unwrap_or(usize::MAX);
            let depth_b = b.fallback_depth.unwrap_or(usize::MAX);
            depth_b
                .cmp(&depth_a)
                .then_with(|| a.logical_path.cmp(&b.logical_path))
                .then_with(|| a.requested_locale.cmp(&b.requested_locale))
        }
    });
}

fn sort_alerts(alerts: &mut [I18nAssetVariantAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.tag().cmp(&b.kind.tag()))
            .then_with(|| a.logical_path.cmp(&b.logical_path))
            .then_with(|| a.locale_tag.cmp(&b.locale_tag))
            .then_with(|| a.alert_id.cmp(&b.alert_id))
            .then_with(|| Ordering::Equal)
    });
}

fn encode_snapshot_canonical_bytes_into(
    snapshot: &I18nAssetVariantPanelSnapshot,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(I18N_ASSET_VARIANT_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_u32(out, snapshot.catalog_schema_version);
    encode_str(out, &snapshot.catalog_digest_blake3);
    out.push(u8::from(snapshot.catalog_self_digest_valid));
    encode_opt_str(out, snapshot.audit_report_digest_blake3.as_deref());
    encode_str(out, &snapshot.default_locale);
    encode_str(out, snapshot.policy.as_str());

    encode_len(out, snapshot.audited_locales.len());
    for loc in &snapshot.audited_locales {
        encode_str(out, loc);
    }

    encode_len(out, snapshot.locale_summaries.len());
    for ls in &snapshot.locale_summaries {
        encode_str(out, &ls.locale_tag);
        encode_len(out, ls.total_assets);
        encode_len(out, ls.exact_hit_count);
        encode_len(out, ls.fallback_degraded_count);
        encode_len(out, ls.default_baseline_fallback_count);
        encode_len(out, ls.missing_variant_count);
        encode_len(out, ls.mod_overridden_count);
        encode_len(out, ls.conflict_count);
        encode_u32(out, ls.exact_coverage_permille);
        encode_u32(out, ls.resolved_coverage_permille);
    }

    encode_len(out, snapshot.rows.len());
    for row in &snapshot.rows {
        encode_str(out, &row.logical_path);
        encode_str(out, &row.domain);
        encode_str(out, row.kind.as_str());
        encode_str(out, &row.requested_locale);
        encode_len(out, row.requested_chain.len());
        for hop in &row.requested_chain {
            encode_str(out, hop);
        }
        out.push(row.status.tag());
        encode_opt_str(out, row.matched_locale.as_deref());
        encode_opt_str(out, row.variant_path.as_deref());
        encode_opt_usize(out, row.fallback_depth);
        out.push(u8::from(row.used_fallback));
        out.push(u8::from(row.hit_default_locale));
        encode_opt_origin(out, row.active_origin.as_ref());
        out.push(u8::from(row.is_mod_overridden));
        encode_len(out, row.override_count);
        encode_len(out, row.override_chain.len());
        for layer in &row.override_chain {
            encode_str(out, &layer.variant_path);
            encode_str(out, &layer.mount_id);
            encode_str(out, &layer.tier_label);
            encode_i32(out, layer.tier_priority);
            encode_i32(out, layer.priority);
            encode_str(out, &layer.blake3_hex);
            encode_u64(out, layer.byte_size);
        }
        out.push(u8::from(row.has_same_priority_conflict));
        encode_len(out, row.conflict_contenders.len());
        for contender in &row.conflict_contenders {
            encode_str(out, contender);
        }
        out.push(u8::from(row.is_orphan_asset));
        encode_opt_str(out, row.blake3_hex.as_deref());
        encode_opt_u64(out, row.byte_size);
        encode_opt_str(out, row.resolution_digest_blake3.as_deref());
    }

    encode_len(out, snapshot.alerts.len());
    for alert in &snapshot.alerts {
        encode_str(out, &alert.alert_id);
        out.push(alert.severity.tag());
        out.push(alert.kind.tag());
        encode_str(out, &alert.logical_path);
        encode_str(out, &alert.domain);
        encode_opt_str(out, alert.locale_tag.as_deref());
        encode_opt_str(out, alert.mount_id.as_deref());
        encode_len(out, alert.contenders.len());
        for contender in &alert.contenders {
            encode_str(out, contender);
        }
        encode_str(out, &alert.message);
    }

    let s = &snapshot.summary;
    encode_len(out, s.catalog_registered_asset_count);
    encode_len(out, s.catalog_orphan_asset_count);
    encode_len(out, s.catalog_conflict_count);
    encode_len(out, s.audited_locale_count);
    encode_len(out, s.total_displayed_rows);
    encode_len(out, s.exact_hit_count);
    encode_len(out, s.fallback_degraded_count);
    encode_len(out, s.default_baseline_fallback_count);
    encode_len(out, s.missing_variant_count);
    encode_len(out, s.mod_overridden_row_count);
    encode_len(out, s.conflict_row_count);
    encode_u32(out, s.exact_coverage_permille);
    encode_u32(out, s.resolved_coverage_permille);
    encode_u32(out, s.health_score_permille);
    out.push(s.health_status.tag());
    encode_len(out, s.total_alert_count);

    encode_len(out, s.severity_counts.len());
    for (k, &v) in &s.severity_counts {
        encode_str(out, k);
        encode_len(out, v);
    }
    encode_len(out, s.alert_kind_counts.len());
    for (k, &v) in &s.alert_kind_counts {
        encode_str(out, k);
        encode_len(out, v);
    }
    encode_len(out, s.status_counts.len());
    for (k, &v) in &s.status_counts {
        encode_str(out, k);
        encode_len(out, v);
    }
    encode_len(out, s.domain_counts.len());
    for (k, &v) in &s.domain_counts {
        encode_str(out, k);
        encode_len(out, v);
    }
    match s.highest_severity {
        Some(sev) => {
            out.push(1);
            out.push(sev.tag());
        }
        None => out.push(0),
    }
    encode_str(out, &s.one_line_summary);
}

fn encode_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn encode_i32(out: &mut Vec<u8>, v: i32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        Some(value) => {
            out.push(1);
            encode_str(out, value);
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

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_u64(out, v);
        }
        None => out.push(0),
    }
}

fn encode_opt_origin(out: &mut Vec<u8>, origin: Option<&MountLayerOrigin>) {
    match origin {
        Some(o) => {
            out.push(1);
            encode_str(out, &o.mount_id);
            encode_str(out, tier_label(o.tier));
            encode_i32(out, tier_priority(o.tier));
            encode_i32(out, o.priority);
        }
        None => out.push(0),
    }
}

fn encode_lower_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
