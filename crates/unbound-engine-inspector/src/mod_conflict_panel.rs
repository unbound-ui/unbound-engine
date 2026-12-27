//! Deterministic Mod dependency topology and asset override conflict inspection panel.
//!
//! Aggregates resolved Mod load order, dependency diagnostics (missing dependencies,
//! version incompatibilities, mutual conflicts, dependency cycles), multi-layer asset
//! override contentions, and cross-snapshot owner flips into a strongly-typed, read-only
//! snapshot with deterministic filtering, domain-separated `blake3` state digests,
//! canonical LF JSON serialization (including reusable-buffer interfaces), and snapshot diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    AssetOverlayOwnership, AssetShadowConflict, AssetShadowKind, ModId, ModOverlayDiffReport,
    ModOverlaySnapshot, ModResolveDiagnostic, ModResolveDiagnosticCode, ModResolveReport,
    ModResolveSeverity, ModSemVer, OverlayAssetChange, OverlayAssetChangeKind, OverlayLayerKind,
    OverlayLayerRef, normalize_virtual_path,
};

use crate::error::InspectorError;
use crate::mod_stack_panel::ModConflictSeverity;
use crate::protocol::deserialize_json;

/// Schema version for serialized [`ModConflictPanelSnapshot`] documents.
pub const MOD_CONFLICT_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`ModConflictPanelSnapshot`] `blake3` state digests.
pub const MOD_CONFLICT_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-conflict-panel:v1\0";

/// High-level category for a Mod dependency or topology diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModTopologyDiagnosticCategory {
    /// Required dependency or hard ordering target is missing.
    MissingDependency,
    /// Engine, game, or dependency semantic version requirement is incompatible or malformed.
    VersionIncompatible,
    /// Hard dependency or ordering constraints form a cycle.
    DependencyCycle,
    /// Two active mods declare mutual incompatibility.
    MutualConflict,
    /// Self-referential or dropped soft ordering constraint.
    OrderingConstraint,
    /// Manifest validity, duplicate mod ID, or active mod limit violation.
    ManifestOrLimit,
}

impl ModTopologyDiagnosticCategory {
    /// Returns the canonical snake_case label for this diagnostic category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingDependency => "missing_dependency",
            Self::VersionIncompatible => "version_incompatible",
            Self::DependencyCycle => "dependency_cycle",
            Self::MutualConflict => "mutual_conflict",
            Self::OrderingConstraint => "ordering_constraint",
            Self::ManifestOrLimit => "manifest_or_limit",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MissingDependency => 0,
            Self::VersionIncompatible => 1,
            Self::DependencyCycle => 2,
            Self::MutualConflict => 3,
            Self::OrderingConstraint => 4,
            Self::ManifestOrLimit => 5,
        }
    }
}

/// Maps a [`ModResolveDiagnosticCode`] to its canonical [`ModTopologyDiagnosticCategory`].
#[must_use]
pub const fn classify_resolve_diagnostic_category(
    code: ModResolveDiagnosticCode,
) -> ModTopologyDiagnosticCategory {
    match code {
        ModResolveDiagnosticCode::MissingDependency
        | ModResolveDiagnosticCode::MissingHardOrderTarget => {
            ModTopologyDiagnosticCategory::MissingDependency
        }
        ModResolveDiagnosticCode::InvalidEngineCompat
        | ModResolveDiagnosticCode::EngineVersionIncompatible
        | ModResolveDiagnosticCode::InvalidGameCompat
        | ModResolveDiagnosticCode::GameIncompatible
        | ModResolveDiagnosticCode::InvalidDependencyVersionReq
        | ModResolveDiagnosticCode::DependencyVersionMismatch => {
            ModTopologyDiagnosticCategory::VersionIncompatible
        }
        ModResolveDiagnosticCode::DependencyCycle => ModTopologyDiagnosticCategory::DependencyCycle,
        ModResolveDiagnosticCode::MutualConflict => ModTopologyDiagnosticCategory::MutualConflict,
        ModResolveDiagnosticCode::SelfConstraint
        | ModResolveDiagnosticCode::SoftOrderConstraintDropped => {
            ModTopologyDiagnosticCategory::OrderingConstraint
        }
        ModResolveDiagnosticCode::MaxActiveModsExceeded
        | ModResolveDiagnosticCode::DuplicateModId
        | ModResolveDiagnosticCode::InvalidManifest => {
            ModTopologyDiagnosticCategory::ManifestOrLimit
        }
    }
}

/// Maps a [`ModResolveSeverity`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_resolve_severity(severity: ModResolveSeverity) -> ModConflictSeverity {
    match severity {
        ModResolveSeverity::Error => ModConflictSeverity::Error,
        ModResolveSeverity::Warning => ModConflictSeverity::Warning,
    }
}

/// Maps an [`AssetShadowKind`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_shadow_kind_severity(kind: AssetShadowKind) -> ModConflictSeverity {
    match kind {
        AssetShadowKind::SamePriorityModConflict => ModConflictSeverity::Error,
        AssetShadowKind::ModVsModConflict
        | AssetShadowKind::PatchOverridesMod
        | AssetShadowKind::LayerOverride => ModConflictSeverity::Warning,
        AssetShadowKind::ModOverridesBase
        | AssetShadowKind::DlcOverridesBase
        | AssetShadowKind::PatchOverridesBase
        | AssetShadowKind::Uncontested => ModConflictSeverity::Info,
    }
}

/// Maps an [`OverlayAssetChangeKind`] to a unified [`ModConflictSeverity`].
#[must_use]
pub const fn classify_owner_flip_severity(kind: OverlayAssetChangeKind) -> ModConflictSeverity {
    match kind {
        OverlayAssetChangeKind::OwnerFlippedAndContentChanged => ModConflictSeverity::Error,
        OverlayAssetChangeKind::OwnerFlipped => ModConflictSeverity::Warning,
        OverlayAssetChangeKind::Added
        | OverlayAssetChangeKind::Removed
        | OverlayAssetChangeKind::ContentChanged => ModConflictSeverity::Info,
    }
}

/// Deterministic ordering mode for [`ModTopologyNode`] rows.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModTopologySortOrder {
    /// Sort by resolved topological load index ascending.
    #[default]
    LoadOrderAscending,
    /// Sort lexicographically by Mod ID ascending.
    ModIdAscending,
    /// Sort by mount priority descending, then Mod ID ascending.
    PriorityDescending,
    /// Sort by total conflict and diagnostic involvement descending, then load index ascending.
    ConflictCountDescending,
}

/// A single Mod entry in the resolved dependency load topology.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModTopologyNode {
    /// Zero-based topological load index from the dependency planner.
    pub load_index: usize,
    /// Canonical Mod identifier.
    pub mod_id: ModId,
    /// Resolved semantic version of the Mod.
    pub version: ModSemVer,
    /// Effective priority of the Mod.
    pub priority: i32,
    /// Active dependencies declared by this Mod, sorted ascending.
    pub depends_on: Vec<ModId>,
    /// Mods that must load strictly before this Mod, sorted ascending.
    pub ordered_after: Vec<ModId>,
    /// Number of winning assets contributed by this Mod in the overlay snapshot.
    pub effective_asset_count: usize,
    /// Number of assets in this Mod shadowed by higher layers.
    pub fully_shadowed_asset_count: usize,
    /// Number of multi-layer asset contentions involving this Mod.
    pub conflict_hotspot_count: usize,
    /// Number of cross-snapshot owner flips involving this Mod.
    pub owner_flip_count: usize,
    /// Number of dependency diagnostics involving this Mod.
    pub diagnostic_count: usize,
    /// Highest severity observed across diagnostics, contentions, and owner flips for this Mod.
    pub max_severity: Option<ModConflictSeverity>,
}

impl ModTopologyNode {
    /// Returns the total conflict and diagnostic involvement count for this Mod.
    #[must_use]
    pub const fn total_issue_count(&self) -> usize {
        self.conflict_hotspot_count
            .saturating_add(self.owner_flip_count)
            .saturating_add(self.diagnostic_count)
    }
}

/// Structured Mod dependency or topology diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModDependencyDiagnosticEntry {
    /// Underlying resolver diagnostic code.
    pub code: ModResolveDiagnosticCode,
    /// High-level diagnostic category.
    pub category: ModTopologyDiagnosticCategory,
    /// Unified severity level.
    pub severity: ModConflictSeverity,
    /// Primary Mod ID referenced by the diagnostic, if any.
    pub mod_id: Option<ModId>,
    /// Related or target Mod ID referenced by the diagnostic, if any.
    pub related_mod_id: Option<ModId>,
    /// Canonical cycle path when `code == ModResolveDiagnosticCode::DependencyCycle`.
    pub cycle_path: Vec<ModId>,
    /// All Mod IDs involved in this diagnostic, sorted ascending.
    pub involved_mod_ids: BTreeSet<ModId>,
    /// Deterministic human-readable diagnostic message.
    pub message: String,
}

impl ModDependencyDiagnosticEntry {
    /// Returns a canonical stable identifier for diffing and log reporting.
    #[must_use]
    pub fn diagnostic_id(&self) -> String {
        let primary = self.mod_id.as_ref().map_or("-", ModId::as_str);
        let related = self.related_mod_id.as_ref().map_or("-", ModId::as_str);
        if self.cycle_path.is_empty() {
            format!("{}::{}::{}", self.code.as_str(), primary, related)
        } else {
            let cycle: Vec<&str> = self.cycle_path.iter().map(ModId::as_str).collect();
            format!("{}::cycle({})", self.code.as_str(), cycle.join("->"))
        }
    }
}

/// Multi-layer asset override / shadowing contention entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetOverrideContentionEntry {
    /// Normalized virtual asset path.
    pub path: String,
    /// Shadowing / conflict classification from the overlay auditor.
    pub kind: AssetShadowKind,
    /// Unified severity level.
    pub severity: ModConflictSeverity,
    /// Winning layer mount identifier.
    pub winner_mount_id: String,
    /// Winning Mod ID, if the winning layer is a Mod.
    pub winner_mod_id: Option<ModId>,
    /// Winning layer kind (`Base`, `Dlc`, `Mod`, `Patch`).
    pub winner_kind: OverlayLayerKind,
    /// Winning layer priority.
    pub winner_priority: i32,
    /// Shadowed lower-priority layers in winning-to-lowest order.
    pub shadowed_layers: Vec<OverlayLayerRef>,
    /// All Mod IDs participating in this asset's override chain.
    pub contending_mod_ids: BTreeSet<ModId>,
    /// Mount IDs contending at the exact same priority as the winner, sorted ascending.
    pub same_priority_contenders: Vec<String>,
    /// Whether a Patch layer overrides one or more Mod layers on this path.
    pub shadowed_by_patch: bool,
    /// Total number of layers providing this asset (`1 + shadowed_layers.len()`).
    pub layer_depth: usize,
}

/// Cross-snapshot asset ownership flip entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetOwnerFlipEntry {
    /// Normalized virtual asset path.
    pub path: String,
    /// Owner flip classification (`OwnerFlipped` or `OwnerFlippedAndContentChanged`).
    pub kind: OverlayAssetChangeKind,
    /// Unified severity level.
    pub severity: ModConflictSeverity,
    /// Previous winning mount identifier.
    pub before_mount_id: Option<String>,
    /// Previous winning Mod ID, if any.
    pub before_mod_id: Option<ModId>,
    /// New winning mount identifier.
    pub after_mount_id: Option<String>,
    /// New winning Mod ID, if any.
    pub after_mod_id: Option<ModId>,
    /// Previous winning asset content `blake3` hex digest, if known.
    pub before_content_blake3: Option<String>,
    /// New winning asset content `blake3` hex digest, if known.
    pub after_content_blake3: Option<String>,
    /// All Mod IDs involved in this ownership flip.
    pub involved_mod_ids: BTreeSet<ModId>,
}

/// Filter criteria for querying a deterministic sub-view of [`ModConflictPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModConflictPanelFilter {
    /// Minimum severity threshold (inclusive).
    pub min_severity: Option<ModConflictSeverity>,
    /// Exact severity allow-list (empty means all severities).
    pub severities: BTreeSet<ModConflictSeverity>,
    /// Exact Mod ID allow-list (empty means all Mods).
    pub mod_ids: BTreeSet<ModId>,
    /// Case-insensitive Mod ID or mount ID prefix filter.
    pub mod_id_prefix: Option<String>,
    /// Normalized virtual asset path prefix filter (for asset contentions and owner flips).
    pub asset_path_prefix: Option<String>,
    /// Diagnostic category allow-list (empty means all categories).
    pub diagnostic_categories: BTreeSet<ModTopologyDiagnosticCategory>,
    /// Keep only blocking (`Error`-level) diagnostics, contentions, and owner flips.
    pub only_blocking_issues: bool,
    /// Deterministic sort order for `topology_nodes`.
    pub sort_order: ModTopologySortOrder,
}

impl ModConflictPanelFilter {
    /// Creates an empty filter that retains all records in default order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the minimum severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModConflictSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Adds an exact severity level to the allow-list.
    #[must_use]
    pub fn with_severity(mut self, severity: ModConflictSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Adds a Mod ID to the allow-list.
    #[must_use]
    pub fn with_mod_id(mut self, mod_id: ModId) -> Self {
        self.mod_ids.insert(mod_id);
        self
    }

    /// Sets a Mod ID / mount ID prefix filter.
    #[must_use]
    pub fn with_mod_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mod_id_prefix = Some(prefix.into());
        self
    }

    /// Sets a virtual asset path prefix filter.
    #[must_use]
    pub fn with_asset_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.asset_path_prefix = Some(prefix.into());
        self
    }

    /// Adds a diagnostic category to the allow-list.
    #[must_use]
    pub fn with_diagnostic_category(mut self, category: ModTopologyDiagnosticCategory) -> Self {
        self.diagnostic_categories.insert(category);
        self
    }

    /// Toggles filtering to blocking (`Error`-level) issues only.
    #[must_use]
    pub const fn with_only_blocking_issues(mut self, only_blocking: bool) -> Self {
        self.only_blocking_issues = only_blocking;
        self
    }

    /// Sets the deterministic sort order for topology nodes.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModTopologySortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` if no filtering predicates are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.min_severity.is_none()
            && self.severities.is_empty()
            && self.mod_ids.is_empty()
            && self.normalized_mod_id_prefix().is_none()
            && self.normalized_asset_path_prefix().is_none()
            && self.diagnostic_categories.is_empty()
            && !self.only_blocking_issues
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

    fn matches_severity(&self, severity: ModConflictSeverity) -> bool {
        if self.only_blocking_issues && severity != ModConflictSeverity::Error {
            return false;
        }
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

    fn matches_category(&self, category: ModTopologyDiagnosticCategory) -> bool {
        self.diagnostic_categories.is_empty() || self.diagnostic_categories.contains(&category)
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

    fn matches_any_mod_id(&self, mod_ids: &BTreeSet<ModId>, mount_ids: &[&str]) -> bool {
        if !self.mod_ids.is_empty() && !mod_ids.iter().any(|id| self.mod_ids.contains(id)) {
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
}

/// Borrowed inputs used to construct a canonical [`ModConflictPanelSnapshot`].
#[derive(Default)]
pub struct ModConflictPanelInput<'a> {
    /// Dependency resolution and topological load plan report, if available.
    pub resolve_report: Option<&'a ModResolveReport>,
    /// Overlay shadowing audit snapshot, if available.
    pub overlay_snapshot: Option<&'a ModOverlaySnapshot>,
    /// Cross-snapshot overlay diff report containing owner flips, if available.
    pub overlay_diff: Option<&'a ModOverlayDiffReport>,
}

/// Aggregate summary metrics computed deterministically for a [`ModConflictPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModConflictPanelSummary {
    /// Whether a valid topological load plan is present with zero dependency errors.
    pub topology_resolved: bool,
    /// Number of Mods represented in `topology_nodes`.
    pub total_mod_count: usize,
    /// Number of hard dependency/ordering edges applied by the planner.
    pub applied_hard_edges: usize,
    /// Number of soft ordering edges applied by the planner.
    pub applied_soft_edges: usize,
    /// Number of soft ordering edges dropped to avoid cycles.
    pub dropped_soft_edges: usize,
    /// Total number of dependency/topology diagnostics.
    pub dependency_diagnostic_count: usize,
    /// Number of missing dependency or missing hard-order target diagnostics.
    pub missing_dependency_count: usize,
    /// Number of version incompatibility diagnostics.
    pub version_incompatible_count: usize,
    /// Number of dependency cycles detected.
    pub dependency_cycle_count: usize,
    /// Number of mutual conflict diagnostics.
    pub mutual_conflict_count: usize,
    /// Total number of shadowed asset entries in `asset_contentions`.
    pub total_shadowed_asset_count: usize,
    /// Number of non-trivial asset override contentions (`severity >= Warning`).
    pub asset_contention_count: usize,
    /// Number of same-priority Mod asset contentions (`Error`).
    pub same_priority_contention_count: usize,
    /// Number of assets where a Patch layer overrides a Mod layer.
    pub patch_overrides_mod_count: usize,
    /// Number of cross-snapshot asset owner flips.
    pub owner_flip_count: usize,
    /// Issue counts grouped by canonical severity label (`"error"`, `"info"`, `"warning"`).
    pub severity_counts: BTreeMap<String, usize>,
    /// Highest severity observed across all diagnostics, contentions, and owner flips.
    pub highest_severity: Option<ModConflictSeverity>,
    /// Canonical health status (`"clean"`, `"advisory"`, `"warning"`, or `"error"`).
    pub health_status: String,
    /// Compact deterministic one-line status summary.
    pub one_line_summary: String,
}

/// Strongly-typed, read-only Mod dependency topology and override conflict inspection snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModConflictPanelSnapshot {
    /// Schema version (always [`MOD_CONFLICT_PANEL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Lowercase hex `blake3` digest of the input [`ModResolveReport`], if provided.
    pub resolve_report_digest_blake3: Option<String>,
    /// Lowercase hex `blake3` digest of the resolved [`unbound_engine_assets::ModLoadPlan`], if any.
    pub resolve_plan_digest_blake3: Option<String>,
    /// Lowercase hex `blake3` digest of the input [`ModOverlaySnapshot`], if provided.
    pub overlay_audit_digest_blake3: Option<String>,
    /// Lowercase hex `blake3` digest of the input [`ModOverlayDiffReport`], if provided.
    pub overlay_diff_digest_blake3: Option<String>,
    /// Deterministically sorted Mod load topology nodes.
    pub topology_nodes: Vec<ModTopologyNode>,
    /// Canonical dependency cycles detected during resolution.
    pub dependency_cycles: Vec<Vec<ModId>>,
    /// Deterministically sorted and deduplicated dependency/topology diagnostics.
    pub dependency_diagnostics: Vec<ModDependencyDiagnosticEntry>,
    /// Deterministically sorted multi-layer asset override contentions.
    pub asset_contentions: Vec<AssetOverrideContentionEntry>,
    /// Deterministically sorted cross-snapshot asset owner flips.
    pub owner_flips: Vec<AssetOwnerFlipEntry>,
    /// Aggregate summary metrics.
    pub summary: ModConflictPanelSummary,
    /// Domain-separated lowercase hex `blake3` state digest.
    pub state_hash_blake3: String,
}

/// Deterministic difference report between two [`ModConflictPanelSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModConflictPanelDiff {
    /// State hash of the `before` snapshot.
    pub before_state_hash: String,
    /// State hash of the `after` snapshot.
    pub after_state_hash: String,
    /// Whether the canonical state hash changed.
    pub state_hash_changed: bool,
    /// Mod IDs newly added to the topology in `after`, sorted ascending.
    pub added_mods: Vec<ModId>,
    /// Mod IDs removed from the topology since `before`, sorted ascending.
    pub removed_mods: Vec<ModId>,
    /// Whether the ordered sequence of Mod IDs in `topology_nodes` changed.
    pub load_order_changed: bool,
    /// Canonical diagnostic IDs newly introduced in `after`, sorted ascending.
    pub added_diagnostics: Vec<String>,
    /// Canonical diagnostic IDs resolved since `before`, sorted ascending.
    pub resolved_diagnostics: Vec<String>,
    /// Asset contention paths newly introduced in `after`, sorted ascending.
    pub added_asset_contentions: Vec<String>,
    /// Asset contention paths resolved since `before`, sorted ascending.
    pub resolved_asset_contentions: Vec<String>,
    /// Owner flip paths newly introduced in `after`, sorted ascending.
    pub added_owner_flips: Vec<String>,
    /// Owner flip paths resolved since `before`, sorted ascending.
    pub resolved_owner_flips: Vec<String>,
}

impl ModConflictPanelDiff {
    /// Returns `true` if no tracked state or hash differences were observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.state_hash_changed
            && self.added_mods.is_empty()
            && self.removed_mods.is_empty()
            && !self.load_order_changed
            && self.added_diagnostics.is_empty()
            && self.resolved_diagnostics.is_empty()
            && self.added_asset_contentions.is_empty()
            && self.resolved_asset_contentions.is_empty()
            && self.added_owner_flips.is_empty()
            && self.resolved_owner_flips.is_empty()
    }

    /// Serializes this diff to pretty LF-terminated deterministic JSON into `out`.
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
        let mut buf = Vec::with_capacity(256);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }
}

/// Computes a deterministic structural diff between `before` and `after` conflict panel snapshots.
#[must_use]
pub fn diff_mod_conflict_panels(
    before: &ModConflictPanelSnapshot,
    after: &ModConflictPanelSnapshot,
) -> ModConflictPanelDiff {
    let before_mods: BTreeSet<ModId> = before
        .topology_nodes
        .iter()
        .map(|node| node.mod_id.clone())
        .collect();
    let after_mods: BTreeSet<ModId> = after
        .topology_nodes
        .iter()
        .map(|node| node.mod_id.clone())
        .collect();
    let added_mods: Vec<ModId> = after_mods.difference(&before_mods).cloned().collect();
    let removed_mods: Vec<ModId> = before_mods.difference(&after_mods).cloned().collect();

    let before_order: Vec<&ModId> = before.topology_nodes.iter().map(|n| &n.mod_id).collect();
    let after_order: Vec<&ModId> = after.topology_nodes.iter().map(|n| &n.mod_id).collect();
    let load_order_changed = before_order != after_order;

    let before_diags: BTreeSet<String> = before
        .dependency_diagnostics
        .iter()
        .map(ModDependencyDiagnosticEntry::diagnostic_id)
        .collect();
    let after_diags: BTreeSet<String> = after
        .dependency_diagnostics
        .iter()
        .map(ModDependencyDiagnosticEntry::diagnostic_id)
        .collect();
    let added_diagnostics: Vec<String> = after_diags.difference(&before_diags).cloned().collect();
    let resolved_diagnostics: Vec<String> =
        before_diags.difference(&after_diags).cloned().collect();

    let before_contentions: BTreeSet<&str> = before
        .asset_contentions
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    let after_contentions: BTreeSet<&str> = after
        .asset_contentions
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    let added_asset_contentions: Vec<String> = after_contentions
        .difference(&before_contentions)
        .map(|s| (*s).to_owned())
        .collect();
    let resolved_asset_contentions: Vec<String> = before_contentions
        .difference(&after_contentions)
        .map(|s| (*s).to_owned())
        .collect();

    let before_flips: BTreeSet<&str> = before.owner_flips.iter().map(|f| f.path.as_str()).collect();
    let after_flips: BTreeSet<&str> = after.owner_flips.iter().map(|f| f.path.as_str()).collect();
    let added_owner_flips: Vec<String> = after_flips
        .difference(&before_flips)
        .map(|s| (*s).to_owned())
        .collect();
    let resolved_owner_flips: Vec<String> = before_flips
        .difference(&after_flips)
        .map(|s| (*s).to_owned())
        .collect();

    ModConflictPanelDiff {
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        added_mods,
        removed_mods,
        load_order_changed,
        added_diagnostics,
        resolved_diagnostics,
        added_asset_contentions,
        resolved_asset_contentions,
        added_owner_flips,
        resolved_owner_flips,
    }
}

impl ModConflictPanelSnapshot {
    /// Builds a clean, empty Mod conflict panel snapshot.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_input(&ModConflictPanelInput::default())
    }

    /// Builds a canonical, deterministically ordered and hashed snapshot from raw inputs.
    #[must_use]
    pub fn from_input(input: &ModConflictPanelInput<'_>) -> Self {
        let resolve_report_digest_blake3 = input
            .resolve_report
            .map(ModResolveReport::report_digest_hex);
        let resolve_plan_digest_blake3 = input
            .resolve_report
            .and_then(|report| report.plan.as_ref())
            .map(unbound_engine_assets::ModLoadPlan::plan_digest_hex);
        let overlay_audit_digest_blake3 = input
            .overlay_snapshot
            .map(ModOverlaySnapshot::audit_digest_hex);
        let overlay_diff_digest_blake3 = input
            .overlay_diff
            .map(ModOverlayDiffReport::diff_digest_hex);

        let mut applied_hard_edges = 0usize;
        let mut applied_soft_edges = 0usize;
        let mut dropped_soft_edges = 0usize;
        let mut topology_nodes: Vec<ModTopologyNode> = Vec::new();
        let mut dependency_cycles: Vec<Vec<ModId>> = Vec::new();
        let mut dependency_diagnostics: Vec<ModDependencyDiagnosticEntry> = Vec::new();

        let mut stats_by_mod_id: BTreeMap<ModId, (usize, usize)> = BTreeMap::new();
        if let Some(overlay) = input.overlay_snapshot {
            for stats in overlay.mod_stats.values() {
                if let Some(mod_id) = &stats.mod_id {
                    let entry = stats_by_mod_id.entry(mod_id.clone()).or_insert((0, 0));
                    entry.0 = entry.0.saturating_add(stats.effective_asset_count);
                    entry.1 = entry.1.saturating_add(stats.fully_shadowed_asset_count);
                }
            }
        }

        if let Some(report) = input.resolve_report {
            if let Some(plan) = &report.plan {
                applied_hard_edges = plan.applied_hard_edges;
                applied_soft_edges = plan.applied_soft_edges;
                dropped_soft_edges = plan.dropped_soft_edges;

                for entry in &plan.entries {
                    let mut depends_on = entry.depends_on.clone();
                    depends_on.sort();
                    depends_on.dedup();
                    let mut ordered_after = entry.ordered_after.clone();
                    ordered_after.sort();
                    ordered_after.dedup();
                    let (effective_asset_count, fully_shadowed_asset_count) =
                        stats_by_mod_id.get(&entry.id).copied().unwrap_or((0, 0));

                    topology_nodes.push(ModTopologyNode {
                        load_index: entry.index,
                        mod_id: entry.id.clone(),
                        version: entry.version.clone(),
                        priority: entry.priority,
                        depends_on,
                        ordered_after,
                        effective_asset_count,
                        fully_shadowed_asset_count,
                        conflict_hotspot_count: 0,
                        owner_flip_count: 0,
                        diagnostic_count: 0,
                        max_severity: None,
                    });
                }
            }

            dependency_cycles = report.cycles.clone();
            dependency_cycles.sort();
            dependency_cycles.dedup();

            dependency_diagnostics = report
                .diagnostics
                .iter()
                .map(build_dependency_diagnostic_entry)
                .collect();
            dependency_diagnostics.sort_by(compare_dependency_diagnostics);
            dependency_diagnostics.dedup();
        }

        let mut asset_contentions = input
            .overlay_snapshot
            .map(build_asset_contentions)
            .unwrap_or_default();
        asset_contentions.sort_by(compare_asset_contentions);
        asset_contentions.dedup();

        let mut owner_flips = input
            .overlay_diff
            .map(build_owner_flips)
            .unwrap_or_default();
        owner_flips.sort_by(compare_owner_flips);
        owner_flips.dedup();

        let has_plan = input
            .resolve_report
            .is_some_and(|report| report.plan.is_some());

        let mut snapshot = Self {
            schema_version: MOD_CONFLICT_PANEL_SCHEMA_VERSION,
            resolve_report_digest_blake3,
            resolve_plan_digest_blake3,
            overlay_audit_digest_blake3,
            overlay_diff_digest_blake3,
            topology_nodes,
            dependency_cycles,
            dependency_diagnostics,
            asset_contentions,
            owner_flips,
            summary: ModConflictPanelSummary {
                topology_resolved: has_plan,
                total_mod_count: 0,
                applied_hard_edges,
                applied_soft_edges,
                dropped_soft_edges,
                dependency_diagnostic_count: 0,
                missing_dependency_count: 0,
                version_incompatible_count: 0,
                dependency_cycle_count: 0,
                mutual_conflict_count: 0,
                total_shadowed_asset_count: 0,
                asset_contention_count: 0,
                same_priority_contention_count: 0,
                patch_overrides_mod_count: 0,
                owner_flip_count: 0,
                severity_counts: BTreeMap::new(),
                highest_severity: None,
                health_status: String::from("clean"),
                one_line_summary: String::new(),
            },
            state_hash_blake3: String::new(),
        };
        snapshot.recompute_node_metrics(ModTopologySortOrder::LoadOrderAscending);
        snapshot.recompute_summary_and_hash(
            has_plan,
            applied_hard_edges,
            applied_soft_edges,
            dropped_soft_edges,
        );
        snapshot
    }

    /// Produces a deterministically filtered and re-hashed sub-snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &ModConflictPanelFilter) -> Self {
        let asset_prefix = filter.normalized_asset_path_prefix();

        let mut dependency_diagnostics: Vec<ModDependencyDiagnosticEntry> = self
            .dependency_diagnostics
            .iter()
            .filter(|diag| {
                if !filter.matches_severity(diag.severity) {
                    return false;
                }
                if !filter.matches_category(diag.category) {
                    return false;
                }
                if !filter.matches_any_mod_id(&diag.involved_mod_ids, &[]) {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        dependency_diagnostics.sort_by(compare_dependency_diagnostics);

        let mut dependency_cycles: Vec<Vec<ModId>> = self
            .dependency_cycles
            .iter()
            .filter(|cycle| {
                if !filter.matches_severity(ModConflictSeverity::Error) {
                    return false;
                }
                if !filter.matches_category(ModTopologyDiagnosticCategory::DependencyCycle) {
                    return false;
                }
                let involved: BTreeSet<ModId> = cycle.iter().cloned().collect();
                filter.matches_any_mod_id(&involved, &[])
            })
            .cloned()
            .collect();
        dependency_cycles.sort();
        dependency_cycles.dedup();

        let mut asset_contentions: Vec<AssetOverrideContentionEntry> = self
            .asset_contentions
            .iter()
            .filter(|entry| {
                if !filter.matches_severity(entry.severity) {
                    return false;
                }
                let mut mounts: Vec<&str> = Vec::with_capacity(1 + entry.shadowed_layers.len());
                mounts.push(entry.winner_mount_id.as_str());
                for layer in &entry.shadowed_layers {
                    mounts.push(layer.mount_id.as_str());
                }
                if !filter.matches_any_mod_id(&entry.contending_mod_ids, &mounts) {
                    return false;
                }
                if let Some(prefix) = &asset_prefix
                    && !matches_virtual_path_prefix(&entry.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        asset_contentions.sort_by(compare_asset_contentions);

        let mut owner_flips: Vec<AssetOwnerFlipEntry> = self
            .owner_flips
            .iter()
            .filter(|entry| {
                if !filter.matches_severity(entry.severity) {
                    return false;
                }
                let mut mounts: Vec<&str> = Vec::with_capacity(2);
                if let Some(before) = &entry.before_mount_id {
                    mounts.push(before.as_str());
                }
                if let Some(after) = &entry.after_mount_id {
                    mounts.push(after.as_str());
                }
                if !filter.matches_any_mod_id(&entry.involved_mod_ids, &mounts) {
                    return false;
                }
                if let Some(prefix) = &asset_prefix
                    && !matches_virtual_path_prefix(&entry.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        owner_flips.sort_by(compare_owner_flips);

        let topology_nodes: Vec<ModTopologyNode> = self
            .topology_nodes
            .iter()
            .filter(|node| filter.matches_single_mod_id(&node.mod_id))
            .cloned()
            .collect();

        let has_plan = self.resolve_plan_digest_blake3.is_some();
        let applied_hard_edges = self.summary.applied_hard_edges;
        let applied_soft_edges = self.summary.applied_soft_edges;
        let dropped_soft_edges = self.summary.dropped_soft_edges;

        let mut out = Self {
            schema_version: self.schema_version,
            resolve_report_digest_blake3: self.resolve_report_digest_blake3.clone(),
            resolve_plan_digest_blake3: self.resolve_plan_digest_blake3.clone(),
            overlay_audit_digest_blake3: self.overlay_audit_digest_blake3.clone(),
            overlay_diff_digest_blake3: self.overlay_diff_digest_blake3.clone(),
            topology_nodes,
            dependency_cycles,
            dependency_diagnostics,
            asset_contentions,
            owner_flips,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_node_metrics(filter.sort_order);
        out.recompute_summary_and_hash(
            has_plan,
            applied_hard_edges,
            applied_soft_edges,
            dropped_soft_edges,
        );
        out
    }

    /// Looks up a topology node by exact Mod ID.
    #[must_use]
    pub fn node_by_mod_id(&self, mod_id: &ModId) -> Option<&ModTopologyNode> {
        self.topology_nodes
            .iter()
            .find(|node| &node.mod_id == mod_id)
    }

    /// Returns all asset contentions under the given virtual asset path prefix.
    #[must_use]
    pub fn contentions_under_prefix(&self, raw_prefix: &str) -> Vec<&AssetOverrideContentionEntry> {
        let prefix = normalize_filter_prefix(raw_prefix);
        self.asset_contentions
            .iter()
            .filter(|entry| prefix.is_empty() || matches_virtual_path_prefix(&entry.path, &prefix))
            .collect()
    }

    /// Returns all owner flips under the given virtual asset path prefix.
    #[must_use]
    pub fn owner_flips_under_prefix(&self, raw_prefix: &str) -> Vec<&AssetOwnerFlipEntry> {
        let prefix = normalize_filter_prefix(raw_prefix);
        self.owner_flips
            .iter()
            .filter(|entry| prefix.is_empty() || matches_virtual_path_prefix(&entry.path, &prefix))
            .collect()
    }

    /// Returns all dependency diagnostics involving `mod_id` in canonical order.
    #[must_use]
    pub fn diagnostics_for_mod(&self, mod_id: &ModId) -> Vec<&ModDependencyDiagnosticEntry> {
        self.dependency_diagnostics
            .iter()
            .filter(|diag| diag.involved_mod_ids.contains(mod_id))
            .collect()
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for clipboard or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "Mod Topology & Conflict Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "resolve_report_digest_blake3: {}",
            self.resolve_report_digest_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "overlay_audit_digest_blake3: {}",
            self.overlay_audit_digest_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "overlay_diff_digest_blake3: {}",
            self.overlay_diff_digest_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for node in &self.topology_nodes {
            let _ = writeln!(
                out,
                "load[{}] {} v{} prio={} assets={} shadowed={} contentions={} flips={} diags={}",
                node.load_index,
                node.mod_id,
                node.version,
                node.priority,
                node.effective_asset_count,
                node.fully_shadowed_asset_count,
                node.conflict_hotspot_count,
                node.owner_flip_count,
                node.diagnostic_count
            );
        }
        for cycle in &self.dependency_cycles {
            let chain: Vec<&str> = cycle.iter().map(ModId::as_str).collect();
            let _ = writeln!(out, "cycle: {}", chain.join(" -> "));
        }
        for diag in &self.dependency_diagnostics {
            let _ = writeln!(
                out,
                "diag [{}] {}: {}",
                diag.severity.as_str(),
                diag.diagnostic_id(),
                diag.message
            );
        }
        for contention in &self.asset_contentions {
            let _ = writeln!(
                out,
                "contention [{}] {} kind={} winner={} depth={}",
                contention.severity.as_str(),
                contention.path,
                contention.kind.as_str(),
                contention.winner_mount_id,
                contention.layer_depth
            );
        }
        for flip in &self.owner_flips {
            let _ = writeln!(
                out,
                "owner_flip [{}] {} kind={} {} -> {}",
                flip.severity.as_str(),
                flip.path,
                flip.kind.as_str(),
                flip.before_mount_id.as_deref().unwrap_or("-"),
                flip.after_mount_id.as_deref().unwrap_or("-")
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
        out.clear();
        if let Err(err) = serde_json::to_writer(&mut *out, self) {
            out.clear();
            return Err(InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            });
        }
        Ok(())
    }

    /// Deserializes a snapshot from JSON.
    ///
    /// # Errors
    /// Returns [`InspectorError::Deserialization`] if the JSON input is malformed.
    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    fn recompute_node_metrics(&mut self, sort_order: ModTopologySortOrder) {
        let mut per_mod: BTreeMap<ModId, (usize, usize, usize, Option<ModConflictSeverity>)> =
            BTreeMap::new();

        for diag in &self.dependency_diagnostics {
            for mod_id in &diag.involved_mod_ids {
                let entry = per_mod.entry(mod_id.clone()).or_insert((0, 0, 0, None));
                entry.2 = entry.2.saturating_add(1);
                bump_max_severity(&mut entry.3, diag.severity);
            }
        }
        for contention in &self.asset_contentions {
            if contention.severity >= ModConflictSeverity::Warning {
                for mod_id in &contention.contending_mod_ids {
                    let entry = per_mod.entry(mod_id.clone()).or_insert((0, 0, 0, None));
                    entry.0 = entry.0.saturating_add(1);
                    bump_max_severity(&mut entry.3, contention.severity);
                }
            }
        }
        for flip in &self.owner_flips {
            for mod_id in &flip.involved_mod_ids {
                let entry = per_mod.entry(mod_id.clone()).or_insert((0, 0, 0, None));
                entry.1 = entry.1.saturating_add(1);
                bump_max_severity(&mut entry.3, flip.severity);
            }
        }

        for node in &mut self.topology_nodes {
            if let Some(&(hotspots, flips, diags, max_sev)) = per_mod.get(&node.mod_id) {
                node.conflict_hotspot_count = hotspots;
                node.owner_flip_count = flips;
                node.diagnostic_count = diags;
                node.max_severity = max_sev;
            } else {
                node.conflict_hotspot_count = 0;
                node.owner_flip_count = 0;
                node.diagnostic_count = 0;
                node.max_severity = None;
            }
        }

        sort_topology_nodes(&mut self.topology_nodes, sort_order);
    }

    fn recompute_summary_and_hash(
        &mut self,
        has_plan: bool,
        applied_hard_edges: usize,
        applied_soft_edges: usize,
        dropped_soft_edges: usize,
    ) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        severity_counts.insert(String::from(ModConflictSeverity::Error.as_str()), 0);
        severity_counts.insert(String::from(ModConflictSeverity::Info.as_str()), 0);
        severity_counts.insert(String::from(ModConflictSeverity::Warning.as_str()), 0);

        let mut highest_severity: Option<ModConflictSeverity> = None;
        let mut missing_dependency_count = 0usize;
        let mut version_incompatible_count = 0usize;
        let mut mutual_conflict_count = 0usize;
        let mut has_dep_error = false;

        for diag in &self.dependency_diagnostics {
            *severity_counts
                .entry(diag.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, diag.severity);
            if diag.severity == ModConflictSeverity::Error {
                has_dep_error = true;
            }
            match diag.category {
                ModTopologyDiagnosticCategory::MissingDependency => missing_dependency_count += 1,
                ModTopologyDiagnosticCategory::VersionIncompatible => {
                    version_incompatible_count += 1;
                }
                ModTopologyDiagnosticCategory::MutualConflict => mutual_conflict_count += 1,
                ModTopologyDiagnosticCategory::DependencyCycle
                | ModTopologyDiagnosticCategory::OrderingConstraint
                | ModTopologyDiagnosticCategory::ManifestOrLimit => {}
            }
        }

        if !self.dependency_cycles.is_empty() {
            has_dep_error = true;
            bump_max_severity(&mut highest_severity, ModConflictSeverity::Error);
        }

        let mut asset_contention_count = 0usize;
        let mut same_priority_contention_count = 0usize;
        let mut patch_overrides_mod_count = 0usize;
        for contention in &self.asset_contentions {
            *severity_counts
                .entry(contention.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, contention.severity);
            if contention.severity >= ModConflictSeverity::Warning {
                asset_contention_count += 1;
            }
            if contention.kind == AssetShadowKind::SamePriorityModConflict {
                same_priority_contention_count += 1;
            }
            if contention.shadowed_by_patch || contention.kind == AssetShadowKind::PatchOverridesMod
            {
                patch_overrides_mod_count += 1;
            }
        }

        for flip in &self.owner_flips {
            *severity_counts
                .entry(flip.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, flip.severity);
        }

        let health_status = match highest_severity {
            None => String::from("clean"),
            Some(ModConflictSeverity::Info) => String::from("advisory"),
            Some(ModConflictSeverity::Warning) => String::from("warning"),
            Some(ModConflictSeverity::Error) => String::from("error"),
        };

        let topology_resolved = has_plan && !has_dep_error;
        let total_mod_count = self.topology_nodes.len();
        let dependency_diagnostic_count = self.dependency_diagnostics.len();
        let dependency_cycle_count = self.dependency_cycles.len();
        let total_shadowed_asset_count = self.asset_contentions.len();
        let owner_flip_count = self.owner_flips.len();

        let one_line_summary = format!(
            "status={health_status}; resolved={topology_resolved}; mods={total_mod_count}; diags={dependency_diagnostic_count}; cycles={dependency_cycle_count}; contentions={asset_contention_count}; owner_flips={owner_flip_count}"
        );

        self.summary = ModConflictPanelSummary {
            topology_resolved,
            total_mod_count,
            applied_hard_edges,
            applied_soft_edges,
            dropped_soft_edges,
            dependency_diagnostic_count,
            missing_dependency_count,
            version_incompatible_count,
            dependency_cycle_count,
            mutual_conflict_count,
            total_shadowed_asset_count,
            asset_contention_count,
            same_priority_contention_count,
            patch_overrides_mod_count,
            owner_flip_count,
            severity_counts,
            highest_severity,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

fn build_dependency_diagnostic_entry(diag: &ModResolveDiagnostic) -> ModDependencyDiagnosticEntry {
    let mut involved_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    if let Some(mod_id) = &diag.mod_id {
        involved_mod_ids.insert(mod_id.clone());
    }
    if let Some(related) = &diag.related_mod_id {
        involved_mod_ids.insert(related.clone());
    }
    for node in &diag.cycle_path {
        involved_mod_ids.insert(node.clone());
    }

    ModDependencyDiagnosticEntry {
        code: diag.code,
        category: classify_resolve_diagnostic_category(diag.code),
        severity: classify_resolve_severity(diag.severity),
        mod_id: diag.mod_id.clone(),
        related_mod_id: diag.related_mod_id.clone(),
        cycle_path: diag.cycle_path.clone(),
        involved_mod_ids,
        message: diag.message.clone(),
    }
}

fn build_asset_contentions(overlay: &ModOverlaySnapshot) -> Vec<AssetOverrideContentionEntry> {
    let mut conflicts_by_path: BTreeMap<String, &AssetShadowConflict> = BTreeMap::new();
    for conflict in &overlay.conflicts {
        let path = normalize_asset_key(&conflict.path);
        conflicts_by_path.insert(path, conflict);
    }

    let mut entries_by_path: BTreeMap<String, AssetOverrideContentionEntry> = BTreeMap::new();
    for ownership in overlay.assets.values() {
        let path = normalize_asset_key(&ownership.path);
        let matching_conflict = conflicts_by_path.get(&path).copied();
        if !ownership.kind.is_shadowed()
            && ownership.shadowed.is_empty()
            && matching_conflict.is_none()
        {
            continue;
        }
        entries_by_path.insert(
            path.clone(),
            contention_from_ownership(path, ownership, matching_conflict),
        );
    }

    for (path, conflict) in conflicts_by_path {
        entries_by_path
            .entry(path.clone())
            .or_insert_with(|| contention_from_conflict(path, conflict));
    }

    entries_by_path.into_values().collect()
}

fn contention_from_ownership(
    path: String,
    ownership: &AssetOverlayOwnership,
    conflict: Option<&AssetShadowConflict>,
) -> AssetOverrideContentionEntry {
    let kind = conflict.map_or(ownership.kind, |c| c.kind);
    let mut contending_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    if let Some(mod_id) = &ownership.winner.mod_id {
        contending_mod_ids.insert(mod_id.clone());
    }
    for layer in &ownership.shadowed {
        if let Some(mod_id) = &layer.mod_id {
            contending_mod_ids.insert(mod_id.clone());
        }
    }
    let mut same_priority_contenders: Vec<String> = Vec::new();
    let mut shadowed_by_patch = kind == AssetShadowKind::PatchOverridesMod;
    if let Some(conflict) = conflict {
        for layer in &conflict.contending_mods {
            if let Some(mod_id) = &layer.mod_id {
                contending_mod_ids.insert(mod_id.clone());
            }
        }
        same_priority_contenders = conflict.same_priority_contenders.clone();
        same_priority_contenders.sort();
        same_priority_contenders.dedup();
        shadowed_by_patch = shadowed_by_patch || conflict.shadowed_by_patch;
    }

    AssetOverrideContentionEntry {
        path,
        kind,
        severity: classify_shadow_kind_severity(kind),
        winner_mount_id: ownership.winner.mount_id.clone(),
        winner_mod_id: ownership.winner.mod_id.clone(),
        winner_kind: ownership.winner.kind,
        winner_priority: ownership.winner.priority,
        shadowed_layers: ownership.shadowed.clone(),
        contending_mod_ids,
        same_priority_contenders,
        shadowed_by_patch,
        layer_depth: 1usize.saturating_add(ownership.shadowed.len()),
    }
}

fn contention_from_conflict(
    path: String,
    conflict: &AssetShadowConflict,
) -> AssetOverrideContentionEntry {
    let mut contending_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    if let Some(mod_id) = &conflict.winner.mod_id {
        contending_mod_ids.insert(mod_id.clone());
    }
    let mut shadowed_layers: Vec<OverlayLayerRef> = Vec::new();
    for layer in &conflict.contending_mods {
        if let Some(mod_id) = &layer.mod_id {
            contending_mod_ids.insert(mod_id.clone());
        }
        if layer.mount_id != conflict.winner.mount_id {
            shadowed_layers.push(layer.clone());
        }
    }
    let mut same_priority_contenders = conflict.same_priority_contenders.clone();
    same_priority_contenders.sort();
    same_priority_contenders.dedup();
    let layer_depth = 1usize.saturating_add(shadowed_layers.len());

    AssetOverrideContentionEntry {
        path,
        kind: conflict.kind,
        severity: classify_shadow_kind_severity(conflict.kind),
        winner_mount_id: conflict.winner.mount_id.clone(),
        winner_mod_id: conflict.winner.mod_id.clone(),
        winner_kind: conflict.winner.kind,
        winner_priority: conflict.winner.priority,
        shadowed_layers,
        contending_mod_ids,
        same_priority_contenders,
        shadowed_by_patch: conflict.shadowed_by_patch
            || conflict.kind == AssetShadowKind::PatchOverridesMod,
        layer_depth,
    }
}

fn build_owner_flips(diff: &ModOverlayDiffReport) -> Vec<AssetOwnerFlipEntry> {
    diff.owner_flips
        .iter()
        .map(owner_flip_from_change)
        .collect()
}

fn owner_flip_from_change(change: &OverlayAssetChange) -> AssetOwnerFlipEntry {
    let mut involved_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    let (before_mount_id, before_mod_id) = match &change.before_winner {
        Some(layer) => {
            if let Some(mod_id) = &layer.mod_id {
                involved_mod_ids.insert(mod_id.clone());
            }
            (Some(layer.mount_id.clone()), layer.mod_id.clone())
        }
        None => (None, None),
    };
    let (after_mount_id, after_mod_id) = match &change.after_winner {
        Some(layer) => {
            if let Some(mod_id) = &layer.mod_id {
                involved_mod_ids.insert(mod_id.clone());
            }
            (Some(layer.mount_id.clone()), layer.mod_id.clone())
        }
        None => (None, None),
    };

    AssetOwnerFlipEntry {
        path: normalize_asset_key(&change.path),
        kind: change.kind,
        severity: classify_owner_flip_severity(change.kind),
        before_mount_id,
        before_mod_id,
        after_mount_id,
        after_mod_id,
        before_content_blake3: change.before_content_blake3.clone(),
        after_content_blake3: change.after_content_blake3.clone(),
        involved_mod_ids,
    }
}

fn bump_max_severity(slot: &mut Option<ModConflictSeverity>, candidate: ModConflictSeverity) {
    match slot {
        Some(existing) if *existing >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

fn sort_topology_nodes(nodes: &mut [ModTopologyNode], order: ModTopologySortOrder) {
    nodes.sort_by(|lhs, rhs| match order {
        ModTopologySortOrder::LoadOrderAscending => lhs
            .load_index
            .cmp(&rhs.load_index)
            .then_with(|| lhs.mod_id.cmp(&rhs.mod_id)),
        ModTopologySortOrder::ModIdAscending => lhs
            .mod_id
            .cmp(&rhs.mod_id)
            .then_with(|| lhs.load_index.cmp(&rhs.load_index)),
        ModTopologySortOrder::PriorityDescending => rhs
            .priority
            .cmp(&lhs.priority)
            .then_with(|| lhs.mod_id.cmp(&rhs.mod_id)),
        ModTopologySortOrder::ConflictCountDescending => rhs
            .total_issue_count()
            .cmp(&lhs.total_issue_count())
            .then_with(|| lhs.load_index.cmp(&rhs.load_index))
            .then_with(|| lhs.mod_id.cmp(&rhs.mod_id)),
    });
}

fn compare_dependency_diagnostics(
    lhs: &ModDependencyDiagnosticEntry,
    rhs: &ModDependencyDiagnosticEntry,
) -> Ordering {
    rhs.severity
        .cmp(&lhs.severity)
        .then_with(|| lhs.category.cmp(&rhs.category))
        .then_with(|| lhs.code.cmp(&rhs.code))
        .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        .then_with(|| lhs.related_mod_id.cmp(&rhs.related_mod_id))
        .then_with(|| lhs.cycle_path.cmp(&rhs.cycle_path))
        .then_with(|| lhs.message.cmp(&rhs.message))
}

fn compare_asset_contentions(
    lhs: &AssetOverrideContentionEntry,
    rhs: &AssetOverrideContentionEntry,
) -> Ordering {
    rhs.severity
        .cmp(&lhs.severity)
        .then_with(|| lhs.path.cmp(&rhs.path))
        .then_with(|| lhs.kind.cmp(&rhs.kind))
        .then_with(|| lhs.winner_mount_id.cmp(&rhs.winner_mount_id))
}

fn compare_owner_flips(lhs: &AssetOwnerFlipEntry, rhs: &AssetOwnerFlipEntry) -> Ordering {
    rhs.severity
        .cmp(&lhs.severity)
        .then_with(|| lhs.path.cmp(&rhs.path))
        .then_with(|| lhs.kind.cmp(&rhs.kind))
        .then_with(|| lhs.before_mount_id.cmp(&rhs.before_mount_id))
        .then_with(|| lhs.after_mount_id.cmp(&rhs.after_mount_id))
}

fn normalize_asset_key(raw: &str) -> String {
    normalize_virtual_path(raw).unwrap_or_else(|_| raw.trim().replace('\\', "/"))
}

fn normalize_filter_prefix(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let trimmed = replaced.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    normalize_virtual_path(trimmed).unwrap_or_else(|_| trimmed.to_owned())
}

fn matches_virtual_path_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.starts_with('/') || prefix.ends_with('/'),
        None => false,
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

fn encode_panel_canonical_bytes_into(snapshot: &ModConflictPanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_CONFLICT_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    write_opt_str(out, snapshot.resolve_report_digest_blake3.as_deref());
    write_opt_str(out, snapshot.resolve_plan_digest_blake3.as_deref());
    write_opt_str(out, snapshot.overlay_audit_digest_blake3.as_deref());
    write_opt_str(out, snapshot.overlay_diff_digest_blake3.as_deref());

    out.extend_from_slice(&(snapshot.topology_nodes.len() as u64).to_le_bytes());
    for node in &snapshot.topology_nodes {
        out.extend_from_slice(&(node.load_index as u64).to_le_bytes());
        write_len_str(out, node.mod_id.as_str());
        write_semver(out, &node.version);
        out.extend_from_slice(&node.priority.to_le_bytes());
        out.extend_from_slice(&(node.depends_on.len() as u64).to_le_bytes());
        for dep in &node.depends_on {
            write_len_str(out, dep.as_str());
        }
        out.extend_from_slice(&(node.ordered_after.len() as u64).to_le_bytes());
        for after in &node.ordered_after {
            write_len_str(out, after.as_str());
        }
        out.extend_from_slice(&(node.effective_asset_count as u64).to_le_bytes());
        out.extend_from_slice(&(node.fully_shadowed_asset_count as u64).to_le_bytes());
        out.extend_from_slice(&(node.conflict_hotspot_count as u64).to_le_bytes());
        out.extend_from_slice(&(node.owner_flip_count as u64).to_le_bytes());
        out.extend_from_slice(&(node.diagnostic_count as u64).to_le_bytes());
        write_opt_severity(out, node.max_severity);
    }

    out.extend_from_slice(&(snapshot.dependency_cycles.len() as u64).to_le_bytes());
    for cycle in &snapshot.dependency_cycles {
        out.extend_from_slice(&(cycle.len() as u64).to_le_bytes());
        for mod_id in cycle {
            write_len_str(out, mod_id.as_str());
        }
    }

    out.extend_from_slice(&(snapshot.dependency_diagnostics.len() as u64).to_le_bytes());
    for diag in &snapshot.dependency_diagnostics {
        write_len_str(out, diag.code.as_str());
        out.push(diag.category.tag());
        out.push(diag.severity.rank());
        write_opt_str(out, diag.mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, diag.related_mod_id.as_ref().map(ModId::as_str));
        out.extend_from_slice(&(diag.cycle_path.len() as u64).to_le_bytes());
        for node in &diag.cycle_path {
            write_len_str(out, node.as_str());
        }
        write_len_str(out, &diag.message);
    }

    out.extend_from_slice(&(snapshot.asset_contentions.len() as u64).to_le_bytes());
    for entry in &snapshot.asset_contentions {
        write_len_str(out, &entry.path);
        write_len_str(out, entry.kind.as_str());
        out.push(entry.severity.rank());
        write_len_str(out, &entry.winner_mount_id);
        write_opt_str(out, entry.winner_mod_id.as_ref().map(ModId::as_str));
        write_len_str(out, entry.winner_kind.as_str());
        out.extend_from_slice(&entry.winner_priority.to_le_bytes());
        out.extend_from_slice(&(entry.shadowed_layers.len() as u64).to_le_bytes());
        for layer in &entry.shadowed_layers {
            write_layer_ref(out, layer);
        }
        out.extend_from_slice(&(entry.contending_mod_ids.len() as u64).to_le_bytes());
        for mod_id in &entry.contending_mod_ids {
            write_len_str(out, mod_id.as_str());
        }
        out.extend_from_slice(&(entry.same_priority_contenders.len() as u64).to_le_bytes());
        for contender in &entry.same_priority_contenders {
            write_len_str(out, contender);
        }
        out.push(u8::from(entry.shadowed_by_patch));
        out.extend_from_slice(&(entry.layer_depth as u64).to_le_bytes());
    }

    out.extend_from_slice(&(snapshot.owner_flips.len() as u64).to_le_bytes());
    for flip in &snapshot.owner_flips {
        write_len_str(out, &flip.path);
        write_len_str(out, flip.kind.as_str());
        out.push(flip.severity.rank());
        write_opt_str(out, flip.before_mount_id.as_deref());
        write_opt_str(out, flip.before_mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, flip.after_mount_id.as_deref());
        write_opt_str(out, flip.after_mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, flip.before_content_blake3.as_deref());
        write_opt_str(out, flip.after_content_blake3.as_deref());
    }
}

fn write_layer_ref(out: &mut Vec<u8>, layer: &OverlayLayerRef) {
    write_len_str(out, &layer.mount_id);
    write_len_str(out, layer.kind.as_str());
    out.extend_from_slice(&layer.priority.to_le_bytes());
    write_opt_str(out, layer.mod_id.as_ref().map(ModId::as_str));
    match &layer.version {
        Some(ver) => {
            out.push(1);
            write_semver(out, ver);
        }
        None => out.push(0),
    }
}

fn write_semver(out: &mut Vec<u8>, ver: &ModSemVer) {
    out.extend_from_slice(&ver.major.to_le_bytes());
    out.extend_from_slice(&ver.minor.to_le_bytes());
    out.extend_from_slice(&ver.patch.to_le_bytes());
    write_opt_str(out, ver.pre.as_deref());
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

fn write_opt_severity(out: &mut Vec<u8>, value: Option<ModConflictSeverity>) {
    match value {
        Some(sev) => {
            out.push(1);
            out.push(sev.rank());
        }
        None => out.push(0),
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

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_assets::{
        AssetShadowKind, MOD_MANIFEST_SCHEMA_VERSION, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD,
        MemoryMount, ModCapability, ModDependency, ModId, ModIntegrityAlgorithm,
        ModIntegrityManifest, ModLoadOrder, ModManifest, ModResolveDiagnosticCode, ModResolveInput,
        ModResolveOptions, ModSemVer, OverlayAssetChangeKind, VirtualMountStack,
        audit_virtual_mount_stack, diff_mod_stacks, resolve_mod_plan,
    };

    use super::{
        MOD_CONFLICT_PANEL_SCHEMA_VERSION, ModConflictPanelFilter, ModConflictPanelInput,
        ModConflictPanelSnapshot, ModConflictSeverity, ModTopologyDiagnosticCategory,
        ModTopologySortOrder, classify_owner_flip_severity, classify_resolve_diagnostic_category,
        classify_shadow_kind_severity, diff_mod_conflict_panels,
    };

    fn make_manifest(
        id: &str,
        version: ModSemVer,
        deps: &[(&str, &str, ModLoadOrder)],
    ) -> ModManifest {
        let mut dependencies = BTreeMap::new();
        for &(dep_id, req, order) in deps {
            dependencies.insert(
                ModId::parse(dep_id).expect("valid dep id"),
                ModDependency {
                    version_req: req.to_owned(),
                    optional: false,
                    order,
                },
            );
        }
        ModManifest {
            schema_version: MOD_MANIFEST_SCHEMA_VERSION,
            id: ModId::parse(id).expect("valid mod id"),
            name: id.to_owned(),
            version,
            engine_compat: String::from(">=0.1.0"),
            game_compat: None,
            dependencies,
            conflicts: BTreeSet::new(),
            capabilities: [ModCapability::AssetsOverlay].into_iter().collect(),
            entry_scripts: Vec::new(),
            integrity: ModIntegrityManifest {
                algorithm: ModIntegrityAlgorithm::Sha256,
                files: BTreeMap::new(),
                bundle_sha256: None,
            },
        }
    }

    #[test]
    fn empty_snapshot_is_clean_and_roundtrips_json() {
        let empty = ModConflictPanelSnapshot::empty();
        assert_eq!(empty.schema_version, MOD_CONFLICT_PANEL_SCHEMA_VERSION);
        assert_eq!(empty.summary.health_status, "clean");
        assert!(empty.topology_nodes.is_empty());
        assert!(empty.dependency_diagnostics.is_empty());
        assert!(empty.asset_contentions.is_empty());
        assert!(empty.owner_flips.is_empty());
        assert_eq!(empty.state_hash_blake3.len(), 64);

        let json = empty.to_deterministic_json().expect("serialize empty");
        assert!(json.ends_with('\n'));
        assert!(!json.contains("\r\n"));
        let parsed = ModConflictPanelSnapshot::from_json(&json).expect("roundtrip");
        assert_eq!(parsed, empty);
    }

    #[test]
    fn classification_helpers_map_expected_categories_and_severities() {
        assert_eq!(
            classify_resolve_diagnostic_category(ModResolveDiagnosticCode::MissingDependency),
            ModTopologyDiagnosticCategory::MissingDependency
        );
        assert_eq!(
            classify_resolve_diagnostic_category(
                ModResolveDiagnosticCode::DependencyVersionMismatch
            ),
            ModTopologyDiagnosticCategory::VersionIncompatible
        );
        assert_eq!(
            classify_resolve_diagnostic_category(ModResolveDiagnosticCode::DependencyCycle),
            ModTopologyDiagnosticCategory::DependencyCycle
        );
        assert_eq!(
            classify_shadow_kind_severity(AssetShadowKind::SamePriorityModConflict),
            ModConflictSeverity::Error
        );
        assert_eq!(
            classify_shadow_kind_severity(AssetShadowKind::ModVsModConflict),
            ModConflictSeverity::Warning
        );
        assert_eq!(
            classify_shadow_kind_severity(AssetShadowKind::ModOverridesBase),
            ModConflictSeverity::Info
        );
        assert_eq!(
            classify_owner_flip_severity(OverlayAssetChangeKind::OwnerFlippedAndContentChanged),
            ModConflictSeverity::Error
        );
        assert_eq!(
            classify_owner_flip_severity(OverlayAssetChangeKind::OwnerFlipped),
            ModConflictSeverity::Warning
        );
    }

    #[test]
    fn healthy_topology_with_zero_conflicts_is_clean_and_order_independent() {
        let core = make_manifest("core_lib", ModSemVer::new(1, 0, 0), &[]);
        let ui = make_manifest(
            "ui_skin",
            ModSemVer::new(1, 1, 0),
            &[("core_lib", "^1.0.0", ModLoadOrder::LoadAfter)],
        );

        let options = ModResolveOptions::default();
        let report_a = resolve_mod_plan(
            &[
                ModResolveInput::from_manifest(core.clone()).with_priority(10),
                ModResolveInput::from_manifest(ui.clone()).with_priority(20),
            ],
            &options,
        );
        let report_b = resolve_mod_plan(
            &[
                ModResolveInput::from_manifest(ui).with_priority(20),
                ModResolveInput::from_manifest(core).with_priority(10),
            ],
            &options,
        );

        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("base/world.ron", b"world".to_vec())
            .expect("base");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        let mut core_mount = MemoryMount::new();
        core_mount
            .insert("mods/core/init.ron", b"core".to_vec())
            .expect("core");
        stack
            .mount_memory("mod:core_lib", MOUNT_PRIORITY_MOD + 10, core_mount)
            .expect("mount core");
        let mut ui_mount = MemoryMount::new();
        ui_mount
            .insert("mods/ui/theme.ron", b"ui".to_vec())
            .expect("ui");
        stack
            .mount_memory("mod:ui_skin", MOUNT_PRIORITY_MOD + 20, ui_mount)
            .expect("mount ui");

        let overlay = audit_virtual_mount_stack(&stack).expect("audit");

        let snap_a = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
            resolve_report: Some(&report_a),
            overlay_snapshot: Some(&overlay),
            overlay_diff: None,
        });
        let snap_b = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
            resolve_report: Some(&report_b),
            overlay_snapshot: Some(&overlay),
            overlay_diff: None,
        });

        assert!(snap_a.summary.topology_resolved);
        assert_eq!(snap_a.summary.health_status, "clean");
        assert_eq!(snap_a.summary.total_mod_count, 2);
        assert_eq!(snap_a.topology_nodes[0].mod_id.as_str(), "core_lib");
        assert_eq!(snap_a.topology_nodes[1].mod_id.as_str(), "ui_skin");
        assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
        assert_eq!(
            snap_a.to_deterministic_json().expect("json a"),
            snap_b.to_deterministic_json().expect("json b")
        );
    }

    #[test]
    fn reusable_buffer_json_export_and_diff_are_byte_identical() {
        let mut stack_before = VirtualMountStack::new();
        let mut m1 = MemoryMount::new();
        m1.insert("textures/hud.png", b"v1".to_vec()).expect("m1");
        stack_before
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD + 10, m1)
            .expect("mount alpha");

        let mut stack_after = VirtualMountStack::new();
        let mut m1_b = MemoryMount::new();
        m1_b.insert("textures/hud.png", b"v1".to_vec())
            .expect("m1_b");
        stack_after
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD + 10, m1_b)
            .expect("mount alpha");
        let mut m2 = MemoryMount::new();
        m2.insert("textures/hud.png", b"v2".to_vec()).expect("m2");
        stack_after
            .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 20, m2)
            .expect("mount beta");

        let before_overlay = audit_virtual_mount_stack(&stack_before).expect("before");
        let after_overlay = audit_virtual_mount_stack(&stack_after).expect("after");
        let overlay_diff = diff_mod_stacks(&before_overlay, &after_overlay);

        let panel_before = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
            resolve_report: None,
            overlay_snapshot: Some(&before_overlay),
            overlay_diff: None,
        });
        let panel_after = ModConflictPanelSnapshot::from_input(&ModConflictPanelInput {
            resolve_report: None,
            overlay_snapshot: Some(&after_overlay),
            overlay_diff: Some(&overlay_diff),
        });

        assert_eq!(panel_after.summary.owner_flip_count, 1);
        assert_eq!(panel_after.summary.asset_contention_count, 1);
        assert_eq!(panel_after.summary.health_status, "error");

        let mut buf = b"stale-prefix-bytes".to_vec();
        panel_after
            .to_deterministic_json_into(&mut buf)
            .expect("into 1");
        let first = buf.clone();
        panel_after
            .to_deterministic_json_into(&mut buf)
            .expect("into 2");
        assert_eq!(first, buf);
        assert_eq!(
            String::from_utf8(first).expect("utf8"),
            panel_after.to_deterministic_json().expect("string")
        );

        let filtered = panel_after.filtered(
            &ModConflictPanelFilter::new()
                .with_min_severity(ModConflictSeverity::Error)
                .with_asset_path_prefix("textures")
                .with_sort_order(ModTopologySortOrder::ModIdAscending),
        );
        assert_eq!(filtered.owner_flips.len(), 1);
        assert!(filtered.asset_contentions.is_empty());

        let panel_diff = diff_mod_conflict_panels(&panel_before, &panel_after);
        assert!(!panel_diff.is_empty());
        assert_eq!(panel_diff.added_asset_contentions, vec!["textures/hud.png"]);
        assert_eq!(panel_diff.added_owner_flips, vec!["textures/hud.png"]);
    }
}
