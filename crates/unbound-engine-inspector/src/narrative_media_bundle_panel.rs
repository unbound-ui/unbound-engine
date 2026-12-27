//! Deterministic multi-language narrative voiceover and subtitle media bundle inspection panel.
//!
//! Projects a [`NarrativeMediaBundleManifest`], its [`NarrativeMediaAuditReport`], and per-locale
//! fallback-chain resolution outcomes into a strongly-typed [`NarrativeMediaBundlePanelSnapshot`]
//! with pure-integer (permille `0..=1000`, zero-float) coverage and health statistics stratified by
//! locale, scene, voiceover track, and subtitle track. Supports structured diagnostic alerts
//! (missing voiceover/subtitle bindings, timecode out-of-bounds/overlap, default-locale fallback
//! degradation, tampered digests, invalid/reserved virtual paths, duplicate/unregistered/orphan
//! tracks, and blocking error counts), deterministic multi-dimensional filtering and sorting,
//! domain-separated BLAKE3 fingerprints, and canonical LF-only RON/JSON round-trip serialization
//! (including reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    MountLayerOrigin, MountLayerTier, NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION, NarrativeAuditFinding,
    NarrativeAuditFindingKind, NarrativeAuditOptions, NarrativeAuditSeverity,
    NarrativeFallbackPolicy, NarrativeMediaAuditReport, NarrativeMediaBindingEntry,
    NarrativeMediaBundleManifest, NarrativeMediaResolver, NarrativeMediaSlot,
    build_locale_fallback_chain, is_valid_hex_digest, normalize_locale_tag,
    validate_narrative_virtual_path,
};

use crate::error::InspectorError;
use crate::i18n_qa_panel::compute_coverage_permille;

/// Schema version for serialized [`NarrativeMediaBundlePanelSnapshot`] documents.
pub const NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`NarrativeMediaBundlePanelSnapshot`] BLAKE3 state digests.
pub const NARRATIVE_MEDIA_BUNDLE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:narrative-media-bundle-panel:v1\0";

const UNREGISTERED_SCENE_ID: &str = "<unregistered>";

/// Resolution outcome classification for a single voiceover or subtitle track.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaTrackResolutionStatus {
    /// Track resolved directly in the requested locale without fallback (`depth == 0`).
    ExactHit,
    /// Track resolved via an intermediate language/region fallback or line-spec default subtitle key.
    FallbackChainDegraded,
    /// Track fell back to the manifest's `default_locale` for a non-default requested locale.
    DefaultBaselineFallback,
    /// Required track could not be resolved under the active [`NarrativeFallbackPolicy`].
    Missing,
    /// Optional track is absent and not required by the line specification.
    NotRequired,
}

impl NarrativeMediaTrackResolutionStatus {
    /// Returns the canonical snake_case label for this track resolution status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactHit => "exact_hit",
            Self::FallbackChainDegraded => "fallback_chain_degraded",
            Self::DefaultBaselineFallback => "default_baseline_fallback",
            Self::Missing => "missing",
            Self::NotRequired => "not_required",
        }
    }

    /// Returns a deterministic severity rank (`0` = NotRequired/ExactHit .. `3` = Missing).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::NotRequired | Self::ExactHit => 0,
            Self::FallbackChainDegraded => 1,
            Self::DefaultBaselineFallback => 2,
            Self::Missing => 3,
        }
    }

    /// Returns `true` when the track resolved (exact, fallback, or default baseline).
    #[must_use]
    pub const fn is_resolved(self) -> bool {
        matches!(
            self,
            Self::ExactHit | Self::FallbackChainDegraded | Self::DefaultBaselineFallback
        )
    }

    /// Returns `true` when the track used any fallback path.
    #[must_use]
    pub const fn is_fallback(self) -> bool {
        matches!(
            self,
            Self::FallbackChainDegraded | Self::DefaultBaselineFallback
        )
    }

    /// Returns `true` when the track is missing.
    #[must_use]
    pub const fn is_missing(self) -> bool {
        matches!(self, Self::Missing)
    }

    /// Returns `true` when the track is degraded via fallback or missing.
    #[must_use]
    pub const fn is_degraded_or_missing(self) -> bool {
        matches!(
            self,
            Self::FallbackChainDegraded | Self::DefaultBaselineFallback | Self::Missing
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ExactHit => 0,
            Self::FallbackChainDegraded => 1,
            Self::DefaultBaselineFallback => 2,
            Self::Missing => 3,
            Self::NotRequired => 4,
        }
    }
}

/// Diagnostic alert severity for narrative media bundle inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaPanelSeverity {
    /// Informational observation (for example, a clean Mod/Patch layer override).
    Info,
    /// Non-blocking warning (for example, default-locale fallback, orphan asset, or unregistered line).
    Warning,
    /// Blocking structural or content error (missing track, timecode violation, duplicate track).
    Error,
    /// Critical integrity or security failure (tampered BLAKE3 digest, reserved or escaping path).
    Critical,
}

impl NarrativeMediaPanelSeverity {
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

    /// Returns `true` when this severity blocks release/validation (`Error` or `Critical`).
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }

    /// Maps an asset-layer [`NarrativeAuditSeverity`] into a panel severity.
    #[must_use]
    pub const fn from_audit_severity(severity: NarrativeAuditSeverity) -> Self {
        match severity {
            NarrativeAuditSeverity::Info => Self::Info,
            NarrativeAuditSeverity::Warning => Self::Warning,
            NarrativeAuditSeverity::Error => Self::Error,
        }
    }

    const fn tag(self) -> u8 {
        self.rank()
    }
}

/// Classification of diagnostic alerts surfaced by [`NarrativeMediaBundlePanel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaAlertKind {
    /// Manifest or audit report BLAKE3 self-digest, schema version, or cross-digest check failed.
    ManifestDigestTampered,
    /// Virtual audio path violates normalization/reserved-namespace rules, or audio digest is invalid.
    InvalidPathOrDigest,
    /// Referenced voiceover audio asset is missing from `known_audio_assets`.
    MissingAudioAsset,
    /// Required voiceover track could not be resolved for the target locale.
    MissingVoiceoverBinding,
    /// Required subtitle track could not be resolved for the target locale.
    MissingSubtitleBinding,
    /// Subtitle or lip-sync cue extends beyond voiceover duration (or voiceover duration is zero).
    TimecodeOutOfBounds,
    /// Subtitle or lip-sync cues overlap or are non-monotonic in time.
    TimecodeOverlapOrNonMonotonic,
    /// Cue has an invalid range (`start_ms >= end_ms`, zero lip-sync duration, or weight > 1000).
    InvalidCueRange,
    /// Binding slot contains duplicate mount IDs, mismatched keys, or non-canonical layer order.
    DuplicateOrNonCanonicalTrack,
    /// Multiple mount layers of equal precedence contend for the same `(line_key, locale_tag)`.
    SamePriorityLayerConflict,
    /// Non-default target locale fell back all the way to the manifest's `default_locale`.
    DefaultLocaleFallback,
    /// Binding exists for a `line_key` not registered in `manifest.lines`.
    UnregisteredLineTrack,
    /// Registered `known_audio_assets` path is never referenced by any binding.
    OrphanAudioAsset,
    /// A higher-priority Mod or Patch layer cleanly shadows one or more lower layers.
    ModLayerOverride,
}

impl NarrativeMediaAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManifestDigestTampered => "manifest_digest_tampered",
            Self::InvalidPathOrDigest => "invalid_path_or_digest",
            Self::MissingAudioAsset => "missing_audio_asset",
            Self::MissingVoiceoverBinding => "missing_voiceover_binding",
            Self::MissingSubtitleBinding => "missing_subtitle_binding",
            Self::TimecodeOutOfBounds => "timecode_out_of_bounds",
            Self::TimecodeOverlapOrNonMonotonic => "timecode_overlap_or_non_monotonic",
            Self::InvalidCueRange => "invalid_cue_range",
            Self::DuplicateOrNonCanonicalTrack => "duplicate_or_non_canonical_track",
            Self::SamePriorityLayerConflict => "same_priority_layer_conflict",
            Self::DefaultLocaleFallback => "default_locale_fallback",
            Self::UnregisteredLineTrack => "unregistered_line_track",
            Self::OrphanAudioAsset => "orphan_audio_asset",
            Self::ModLayerOverride => "mod_layer_override",
        }
    }

    /// Returns the default severity associated with this alert kind.
    #[must_use]
    pub const fn default_severity(self) -> NarrativeMediaPanelSeverity {
        classify_narrative_alert_severity(self)
    }

    /// Returns `true` when this alert kind represents a timecode or cue-range violation.
    #[must_use]
    pub const fn is_timecode_issue(self) -> bool {
        matches!(
            self,
            Self::TimecodeOutOfBounds | Self::TimecodeOverlapOrNonMonotonic | Self::InvalidCueRange
        )
    }

    /// Returns `true` when this alert kind represents fallback degradation.
    #[must_use]
    pub const fn is_fallback_issue(self) -> bool {
        matches!(self, Self::DefaultLocaleFallback)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ManifestDigestTampered => 0,
            Self::InvalidPathOrDigest => 1,
            Self::MissingAudioAsset => 2,
            Self::MissingVoiceoverBinding => 3,
            Self::MissingSubtitleBinding => 4,
            Self::TimecodeOutOfBounds => 5,
            Self::TimecodeOverlapOrNonMonotonic => 6,
            Self::InvalidCueRange => 7,
            Self::DuplicateOrNonCanonicalTrack => 8,
            Self::SamePriorityLayerConflict => 9,
            Self::DefaultLocaleFallback => 10,
            Self::UnregisteredLineTrack => 11,
            Self::OrphanAudioAsset => 12,
            Self::ModLayerOverride => 13,
        }
    }
}

/// Classifies a [`NarrativeMediaAlertKind`] into its default [`NarrativeMediaPanelSeverity`].
#[must_use]
pub const fn classify_narrative_alert_severity(
    kind: NarrativeMediaAlertKind,
) -> NarrativeMediaPanelSeverity {
    match kind {
        NarrativeMediaAlertKind::ManifestDigestTampered
        | NarrativeMediaAlertKind::InvalidPathOrDigest => NarrativeMediaPanelSeverity::Critical,
        NarrativeMediaAlertKind::MissingAudioAsset
        | NarrativeMediaAlertKind::MissingVoiceoverBinding
        | NarrativeMediaAlertKind::MissingSubtitleBinding
        | NarrativeMediaAlertKind::TimecodeOutOfBounds
        | NarrativeMediaAlertKind::TimecodeOverlapOrNonMonotonic
        | NarrativeMediaAlertKind::InvalidCueRange
        | NarrativeMediaAlertKind::DuplicateOrNonCanonicalTrack => {
            NarrativeMediaPanelSeverity::Error
        }
        NarrativeMediaAlertKind::SamePriorityLayerConflict
        | NarrativeMediaAlertKind::DefaultLocaleFallback
        | NarrativeMediaAlertKind::UnregisteredLineTrack
        | NarrativeMediaAlertKind::OrphanAudioAsset => NarrativeMediaPanelSeverity::Warning,
        NarrativeMediaAlertKind::ModLayerOverride => NarrativeMediaPanelSeverity::Info,
    }
}

/// Classifies an asset-layer [`NarrativeAuditFindingKind`] into its default [`NarrativeMediaPanelSeverity`].
#[must_use]
pub const fn classify_narrative_audit_finding_severity(
    kind: NarrativeAuditFindingKind,
) -> NarrativeMediaPanelSeverity {
    match kind {
        NarrativeAuditFindingKind::MissingVoiceoverBinding
        | NarrativeAuditFindingKind::MissingSubtitleBinding
        | NarrativeAuditFindingKind::MissingAudioAsset
        | NarrativeAuditFindingKind::TimecodeNonMonotonic
        | NarrativeAuditFindingKind::TimecodeOutOfBounds
        | NarrativeAuditFindingKind::InvalidCueRange => NarrativeMediaPanelSeverity::Error,
        NarrativeAuditFindingKind::DefaultLocaleFallbackOnly
        | NarrativeAuditFindingKind::SamePriorityModConflict
        | NarrativeAuditFindingKind::UnregisteredLineBinding
        | NarrativeAuditFindingKind::OrphanAudioAsset => NarrativeMediaPanelSeverity::Warning,
    }
}

/// Overall health verdict for [`NarrativeMediaBundlePanelSnapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NarrativeMediaHealthStatus {
    /// Every inspected track resolved cleanly with zero blocking errors, fallbacks, or warnings.
    Healthy,
    /// Zero blocking errors and valid digests, but fallback degradations or warnings exist.
    Degraded,
    /// Blocking errors, missing required tracks, timecode errors, or tampered digests detected.
    Unhealthy,
}

impl NarrativeMediaHealthStatus {
    /// Returns the canonical lowercase label for this health status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// Returns `true` when the health status is [`Self::Healthy`].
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

/// Deterministic sort order for rows in [`NarrativeMediaBundlePanelSnapshot`].
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum NarrativeMediaSortOrder {
    /// Sort by `scene_id` ascending, then `line_key` ascending, then `requested_locale` ascending.
    #[default]
    SceneThenLineAscending,
    /// Sort by `line_key` ascending, then `requested_locale` ascending.
    LineKeyAscending,
    /// Sort by `requested_locale` ascending, then `scene_id` ascending, then `line_key` ascending.
    LocaleAscending,
    /// Sort by highest alert severity descending, blocking descending, missing/fallback rank descending, then scene/line/locale ascending.
    SeverityDescending,
    /// Sort by maximum fallback depth descending (missing tracks first), then scene/line/locale ascending.
    FallbackDepthDescending,
    /// Sort by `voiceover_duration_ms` descending, then scene/line/locale ascending.
    DurationDescending,
}

impl NarrativeMediaSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SceneThenLineAscending => "scene_then_line_ascending",
            Self::LineKeyAscending => "line_key_ascending",
            Self::LocaleAscending => "locale_ascending",
            Self::SeverityDescending => "severity_descending",
            Self::FallbackDepthDescending => "fallback_depth_descending",
            Self::DurationDescending => "duration_descending",
        }
    }
}

/// Deterministic multi-dimensional filter and sort specification for [`NarrativeMediaBundlePanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleFilter {
    /// Allowed requested locales (empty means all locales; canonicalized via BCP-47).
    pub locales: BTreeSet<String>,
    /// Allowed exact scene IDs (empty means all scenes; matched case-insensitively).
    pub scene_ids: BTreeSet<String>,
    /// Allowed voiceover track resolution statuses (empty means all).
    pub voiceover_statuses: BTreeSet<NarrativeMediaTrackResolutionStatus>,
    /// Allowed subtitle track resolution statuses (empty means all).
    pub subtitle_statuses: BTreeSet<NarrativeMediaTrackResolutionStatus>,
    /// Minimum alert severity threshold (inclusive).
    pub min_alert_severity: Option<NarrativeMediaPanelSeverity>,
    /// Explicit set of allowed alert severities (empty means all).
    pub alert_severities: BTreeSet<NarrativeMediaPanelSeverity>,
    /// Explicit set of allowed alert kinds (empty means all).
    pub alert_kinds: BTreeSet<NarrativeMediaAlertKind>,
    /// Case-insensitive keyword matched against `scene_id`.
    pub scene_keyword: Option<String>,
    /// Case-insensitive keyword matched against `line_key`, `speaker_id`, `voiceover_audio_path`, `subtitle_key`, or mount IDs.
    pub track_keyword: Option<String>,
    /// When `true`, retains only blocking rows and blocking alerts.
    pub only_blocking: bool,
    /// When `true`, retains only rows using voiceover/subtitle fallback and fallback-related alerts.
    pub only_fallback: bool,
    /// Deterministic sort order applied to `rows`.
    pub sort_order: NarrativeMediaSortOrder,
}

impl NarrativeMediaBundleFilter {
    /// Creates an empty default filter (`SceneThenLineAscending`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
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

    /// Adds an exact scene ID predicate.
    #[must_use]
    pub fn with_scene_id(mut self, scene_id: impl Into<String>) -> Self {
        let trimmed = scene_id.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.scene_ids.insert(trimmed);
        }
        self
    }

    /// Adds a voiceover track resolution status predicate.
    #[must_use]
    pub fn with_voiceover_status(mut self, status: NarrativeMediaTrackResolutionStatus) -> Self {
        self.voiceover_statuses.insert(status);
        self
    }

    /// Adds a subtitle track resolution status predicate.
    #[must_use]
    pub fn with_subtitle_status(mut self, status: NarrativeMediaTrackResolutionStatus) -> Self {
        self.subtitle_statuses.insert(status);
        self
    }

    /// Sets the minimum alert severity threshold (inclusive).
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: NarrativeMediaPanelSeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// Adds an exact alert severity predicate.
    #[must_use]
    pub fn with_alert_severity(mut self, severity: NarrativeMediaPanelSeverity) -> Self {
        self.alert_severities.insert(severity);
        self
    }

    /// Adds an alert kind predicate.
    #[must_use]
    pub fn with_alert_kind(mut self, kind: NarrativeMediaAlertKind) -> Self {
        self.alert_kinds.insert(kind);
        self
    }

    /// Sets a case-insensitive scene ID keyword filter.
    #[must_use]
    pub fn with_scene_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.scene_keyword = Some(keyword.into());
        self
    }

    /// Sets a case-insensitive track keyword filter (matches line key, speaker, audio path, subtitle key, or mount ID).
    #[must_use]
    pub fn with_track_keyword(mut self, keyword: impl Into<String>) -> Self {
        self.track_keyword = Some(keyword.into());
        self
    }

    /// Restricts results to blocking rows and blocking alerts.
    #[must_use]
    pub const fn with_only_blocking(mut self, enabled: bool) -> Self {
        self.only_blocking = enabled;
        self
    }

    /// Restricts results to rows that fell back on voiceover or subtitle tracks and fallback alerts.
    #[must_use]
    pub const fn with_only_fallback(mut self, enabled: bool) -> Self {
        self.only_fallback = enabled;
        self
    }

    /// Sets the deterministic sort order applied to rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: NarrativeMediaSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` when no filtering predicates are active (ignoring `sort_order`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locales.is_empty()
            && self.scene_ids.is_empty()
            && self.voiceover_statuses.is_empty()
            && self.subtitle_statuses.is_empty()
            && self.min_alert_severity.is_none()
            && self.alert_severities.is_empty()
            && self.alert_kinds.is_empty()
            && self.normalized_scene_keyword().is_none()
            && self.normalized_track_keyword().is_none()
            && !self.only_blocking
            && !self.only_fallback
    }

    fn has_alert_predicates(&self) -> bool {
        self.min_alert_severity.is_some()
            || !self.alert_severities.is_empty()
            || !self.alert_kinds.is_empty()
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

    fn normalized_scene_ids(&self) -> BTreeSet<String> {
        self.scene_ids
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect()
    }

    fn normalized_scene_keyword(&self) -> Option<String> {
        self.scene_keyword
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn normalized_track_keyword(&self) -> Option<String> {
        self.track_keyword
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

    fn matches_scene(
        normalized_scenes: &BTreeSet<String>,
        scene_kw: Option<&str>,
        scene_id: Option<&str>,
    ) -> bool {
        if !normalized_scenes.is_empty() {
            let Some(scene) = scene_id else {
                return false;
            };
            if !normalized_scenes.contains(&scene.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(kw) = scene_kw {
            let hit = scene_id.is_some_and(|s| s.to_ascii_lowercase().contains(kw));
            if !hit {
                return false;
            }
        }
        true
    }

    fn matches_alert_severity(&self, severity: NarrativeMediaPanelSeverity) -> bool {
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

    fn matches_alert_kind(&self, kind: NarrativeMediaAlertKind) -> bool {
        self.alert_kinds.is_empty() || self.alert_kinds.contains(&kind)
    }
}

/// Shadowed mount-layer entry captured in a resolved narrative media slot's override chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaOverrideLayerEntry {
    /// Mount identifier of the shadowed layer.
    pub mount_id: String,
    /// Canonical tier label (`"base"`, `"dlc"`, `"mod"`, `"patch"`).
    pub tier_label: String,
    /// Numeric priority within the tier (0 for Base).
    pub tier_priority: i32,
    /// Mount origin priority.
    pub priority: i32,
    /// Optional voiceover virtual path supplied by the shadowed layer.
    pub voiceover_audio_path: Option<String>,
    /// Optional lowercase BLAKE3 digest of the shadowed voiceover audio.
    pub voiceover_blake3_hex: Option<String>,
    /// Byte size of the shadowed voiceover payload.
    pub voiceover_byte_size: u64,
    /// Duration of the shadowed voiceover payload in milliseconds.
    pub voiceover_duration_ms: u32,
    /// Optional subtitle key supplied by the shadowed layer.
    pub subtitle_key: Option<String>,
    /// Number of timed subtitle cues in the shadowed layer.
    pub subtitle_cue_count: usize,
    /// Number of lip-sync viseme cues in the shadowed layer.
    pub lip_sync_cue_count: usize,
}

/// Projected resolution row for a single `(line_key, requested_locale)` narrative track pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaTrackRow {
    /// Canonical narrative line key.
    pub line_key: String,
    /// Scene identifier (`"<unregistered>"` when the line has no registered [`unbound_engine_assets::NarrativeLineSpec`]).
    pub scene_id: String,
    /// Optional speaker identifier from the line specification.
    pub speaker_id: Option<String>,
    /// Canonical requested BCP-47 locale tag.
    pub requested_locale: String,
    /// Ordered locale fallback chain attempted for this request.
    pub requested_chain: Vec<String>,
    /// Whether voiceover audio is required for this line.
    pub require_voiceover: bool,
    /// Whether subtitle text/cues are required for this line.
    pub require_subtitle: bool,
    /// Whether this line key is unregistered (missing from `manifest.lines`).
    pub is_unregistered_line: bool,
    /// Classified voiceover track resolution status.
    pub voiceover_status: NarrativeMediaTrackResolutionStatus,
    /// Matched locale for the voiceover track, when resolved.
    pub voiceover_matched_locale: Option<String>,
    /// Zero-based fallback depth for the voiceover track, when resolved.
    pub voiceover_fallback_depth: Option<usize>,
    /// Whether voiceover resolution fell back to `default_locale`.
    pub voiceover_hit_default_locale: bool,
    /// Resolved voiceover virtual audio path, when resolved.
    pub voiceover_audio_path: Option<String>,
    /// Lowercase BLAKE3 digest of the resolved voiceover audio, when resolved.
    pub voiceover_blake3_hex: Option<String>,
    /// Byte length of the resolved voiceover audio (`0` when unresolved).
    pub voiceover_byte_size: u64,
    /// Duration in milliseconds of the resolved voiceover audio (`0` when unresolved).
    pub voiceover_duration_ms: u32,
    /// Winning mount-layer origin for the voiceover track, when resolved.
    pub voiceover_origin: Option<MountLayerOrigin>,
    /// Number of lip-sync cues attached to the resolved voiceover track.
    pub lip_sync_cue_count: usize,
    /// Classified subtitle track resolution status.
    pub subtitle_status: NarrativeMediaTrackResolutionStatus,
    /// Matched locale for the subtitle track, when resolved from a locale binding.
    pub subtitle_matched_locale: Option<String>,
    /// Zero-based fallback depth for the subtitle track, when resolved from a locale binding.
    pub subtitle_fallback_depth: Option<usize>,
    /// Whether subtitle resolution fell back to `default_locale`.
    pub subtitle_hit_default_locale: bool,
    /// Whether subtitle resolution fell back to `NarrativeLineSpec::default_subtitle_key`.
    pub subtitle_used_spec_default: bool,
    /// Resolved subtitle localization key, when available.
    pub subtitle_key: Option<String>,
    /// Winning mount-layer origin for the subtitle track, when resolved from a binding.
    pub subtitle_origin: Option<MountLayerOrigin>,
    /// Number of timed subtitle cues attached to the resolved subtitle track.
    pub subtitle_cue_count: usize,
    /// Number of shadowed lower-priority layers in the matched slot.
    pub override_count: usize,
    /// Shadowed layers in descending priority order.
    pub override_chain: Vec<NarrativeMediaOverrideLayerEntry>,
    /// Whether the matched slot has a same-priority layer conflict.
    pub has_same_priority_conflict: bool,
    /// Canonically sorted contending mount IDs when a same-priority conflict exists.
    pub conflict_contenders: Vec<String>,
    /// Number of timecode or cue-range errors targeting this `(line_key, requested_locale)` row.
    pub timecode_error_count: usize,
    /// Whether either voiceover or subtitle resolved via fallback.
    pub used_any_fallback: bool,
    /// Whether this row has at least one blocking alert or missing required track.
    pub is_blocking: bool,
    /// Highest alert severity targeting this row, if any.
    pub highest_alert_severity: Option<NarrativeMediaPanelSeverity>,
    /// Total number of alerts targeting this row.
    pub alert_count: usize,
    /// Lowercase BLAKE3 self-digest of [`unbound_engine_assets::ResolvedNarrativeLine`], when resolved.
    pub resolution_digest_blake3: Option<String>,
}

/// Per-locale pure-integer coverage and health summary computed over displayed rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaLocaleSummary {
    /// Canonical BCP-47 locale tag.
    pub locale_tag: String,
    /// Total displayed lines for this locale.
    pub total_lines: usize,
    /// Lines requiring voiceover audio.
    pub voiceover_required_lines: usize,
    /// Voiceover exact-hit count.
    pub voiceover_exact_hits: usize,
    /// Voiceover fallback count (intermediate + default baseline).
    pub voiceover_fallbacks: usize,
    /// Voiceover default-baseline fallback count.
    pub voiceover_default_fallbacks: usize,
    /// Voiceover missing count.
    pub voiceover_missing: usize,
    /// Integer permille (`0..=1000`) of exact voiceover hits over required voiceover lines.
    pub voiceover_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved voiceover lines over required voiceover lines.
    pub voiceover_resolved_coverage_permille: u32,
    /// Lines requiring subtitles.
    pub subtitle_required_lines: usize,
    /// Subtitle exact-hit count.
    pub subtitle_exact_hits: usize,
    /// Subtitle fallback count (intermediate + default baseline + spec default).
    pub subtitle_fallbacks: usize,
    /// Subtitle default-baseline fallback count.
    pub subtitle_default_fallbacks: usize,
    /// Subtitle missing count.
    pub subtitle_missing: usize,
    /// Integer permille (`0..=1000`) of exact subtitle hits over required subtitle lines.
    pub subtitle_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved subtitle lines over required subtitle lines.
    pub subtitle_resolved_coverage_permille: u32,
    /// Total resolved voiceover audio bytes across displayed rows for this locale.
    pub total_voiceover_bytes: u64,
    /// Total resolved voiceover duration in milliseconds across displayed rows for this locale.
    pub total_voiceover_duration_ms: u64,
    /// Total subtitle cues across displayed rows for this locale.
    pub total_subtitle_cues: usize,
    /// Total lip-sync cues across displayed rows for this locale.
    pub total_lip_sync_cues: usize,
    /// Rows with same-priority conflicts for this locale.
    pub conflict_count: usize,
    /// Total timecode errors targeting rows in this locale.
    pub timecode_error_count: usize,
    /// Rows with blocking issues in this locale.
    pub blocking_row_count: usize,
    /// Pure-integer health score (`0..=1000`) for this locale.
    pub health_score_permille: u32,
}

/// Per-scene pure-integer coverage and health summary computed over displayed rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaSceneSummary {
    /// Scene identifier.
    pub scene_id: String,
    /// Distinct narrative line count displayed in this scene.
    pub line_count: usize,
    /// Total `(line_key, locale)` rows displayed in this scene.
    pub displayed_row_count: usize,
    /// Voiceover exact-hit count across displayed rows in this scene.
    pub voiceover_exact_hits: usize,
    /// Voiceover fallback count across displayed rows in this scene.
    pub voiceover_fallbacks: usize,
    /// Voiceover missing count across displayed rows in this scene.
    pub voiceover_missing: usize,
    /// Integer permille (`0..=1000`) of exact voiceover hits over required voiceover rows in this scene.
    pub voiceover_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved voiceover rows over required voiceover rows in this scene.
    pub voiceover_resolved_coverage_permille: u32,
    /// Subtitle exact-hit count across displayed rows in this scene.
    pub subtitle_exact_hits: usize,
    /// Subtitle fallback count across displayed rows in this scene.
    pub subtitle_fallbacks: usize,
    /// Subtitle missing count across displayed rows in this scene.
    pub subtitle_missing: usize,
    /// Integer permille (`0..=1000`) of exact subtitle hits over required subtitle rows in this scene.
    pub subtitle_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved subtitle rows over required subtitle rows in this scene.
    pub subtitle_resolved_coverage_permille: u32,
    /// Total resolved voiceover audio bytes in this scene.
    pub total_voiceover_bytes: u64,
    /// Total resolved voiceover duration in milliseconds in this scene.
    pub total_voiceover_duration_ms: u64,
    /// Total subtitle cues in this scene.
    pub total_subtitle_cues: usize,
    /// Total lip-sync cues in this scene.
    pub total_lip_sync_cues: usize,
    /// Rows with blocking issues in this scene.
    pub blocking_row_count: usize,
    /// Pure-integer health score (`0..=1000`) for this scene.
    pub health_score_permille: u32,
}

/// Structured diagnostic alert produced by [`NarrativeMediaBundlePanel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaAlert {
    /// Deterministic unique identifier for this alert.
    pub alert_id: String,
    /// Diagnostic severity level.
    pub severity: NarrativeMediaPanelSeverity,
    /// Alert classification.
    pub kind: NarrativeMediaAlertKind,
    /// Whether this alert blocks validation/release (`Error` or `Critical`).
    pub is_blocking: bool,
    /// Whether this alert relates to fallback degradation.
    pub is_fallback: bool,
    /// Associated scene identifier, when line-scoped.
    pub scene_id: Option<String>,
    /// Associated narrative line key, when line-scoped.
    pub line_key: Option<String>,
    /// Associated locale tag, when locale-scoped.
    pub locale_tag: Option<String>,
    /// Associated virtual audio asset path, when asset-scoped.
    pub asset_path: Option<String>,
    /// Winning or primary mount ID, when applicable.
    pub mount_id: Option<String>,
    /// Canonically sorted contending or shadowed mount IDs, when applicable.
    pub contenders: Vec<String>,
    /// Human-readable deterministic diagnostic message.
    pub message: String,
}

/// Aggregated pure-integer coverage, track, diagnostic, and health summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundleSummary {
    /// Total registered line specs in the underlying manifest.
    pub manifest_registered_line_count: usize,
    /// Total unregistered line keys present in `manifest.bindings`.
    pub manifest_unregistered_line_count: usize,
    /// Total known audio assets registered in the underlying manifest.
    pub manifest_known_audio_asset_count: usize,
    /// Total orphan audio assets never referenced by any binding.
    pub manifest_orphan_audio_asset_count: usize,
    /// Total same-priority layer conflicts in the underlying manifest.
    pub manifest_same_priority_conflict_count: usize,
    /// Number of audited locales in the snapshot.
    pub audited_locale_count: usize,
    /// Number of distinct scenes displayed in `scene_summaries`.
    pub scene_count: usize,
    /// Total number of displayed `(line_key, requested_locale)` rows (post-filter).
    pub total_displayed_rows: usize,
    /// Displayed voiceover exact-hit count.
    pub voiceover_exact_hit_count: usize,
    /// Displayed voiceover fallback count (intermediate + default baseline).
    pub voiceover_fallback_count: usize,
    /// Displayed voiceover default-baseline fallback count.
    pub voiceover_default_fallback_count: usize,
    /// Displayed voiceover missing count.
    pub voiceover_missing_count: usize,
    /// Integer permille (`0..=1000`) of exact voiceover hits over required voiceover rows.
    pub voiceover_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved voiceover rows over required voiceover rows.
    pub voiceover_resolved_coverage_permille: u32,
    /// Displayed subtitle exact-hit count.
    pub subtitle_exact_hit_count: usize,
    /// Displayed subtitle fallback count (intermediate + default baseline + spec default).
    pub subtitle_fallback_count: usize,
    /// Displayed subtitle default-baseline fallback count.
    pub subtitle_default_fallback_count: usize,
    /// Displayed subtitle missing count.
    pub subtitle_missing_count: usize,
    /// Integer permille (`0..=1000`) of exact subtitle hits over required subtitle rows.
    pub subtitle_exact_coverage_permille: u32,
    /// Integer permille (`0..=1000`) of resolved subtitle rows over required subtitle rows.
    pub subtitle_resolved_coverage_permille: u32,
    /// Total resolved voiceover audio bytes across displayed rows.
    pub total_voiceover_bytes: u64,
    /// Total resolved voiceover duration in milliseconds across displayed rows.
    pub total_voiceover_duration_ms: u64,
    /// Total subtitle cues across displayed rows.
    pub total_subtitle_cues: usize,
    /// Total lip-sync cues across displayed rows.
    pub total_lip_sync_cues: usize,
    /// Number of displayed rows using any fallback.
    pub fallback_row_count: usize,
    /// Number of displayed rows with same-priority conflicts.
    pub conflict_row_count: usize,
    /// Total number of timecode/cue-range alerts currently in the snapshot.
    pub timecode_error_count: usize,
    /// Number of displayed rows with blocking issues.
    pub blocking_row_count: usize,
    /// Total number of alerts currently in the snapshot (post-filter).
    pub total_alert_count: usize,
    /// Number of blocking (`Error` or `Critical`) alerts currently in the snapshot.
    pub blocking_alert_count: usize,
    /// Alert counts grouped by lowercase severity label.
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts grouped by snake_case alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Displayed row counts grouped by `scene_id`.
    pub scene_row_counts: BTreeMap<String, usize>,
    /// Highest alert severity present in the snapshot, if any.
    pub highest_severity: Option<NarrativeMediaPanelSeverity>,
    /// Deterministic pure-integer health score (`0..=1000`).
    pub health_score_permille: u32,
    /// Overall health classification.
    pub health_status: NarrativeMediaHealthStatus,
    /// Single-line deterministic diagnostic summary.
    pub one_line_summary: String,
}

/// Borrowed input bundle for projecting a [`NarrativeMediaBundlePanelSnapshot`].
#[derive(Debug, Clone)]
pub struct NarrativeMediaBundlePanelInput<'a> {
    /// Optional human-readable bundle label (for example `"chapter1-narrative-vo"`).
    pub bundle_label: Option<String>,
    /// Reference [`NarrativeMediaBundleManifest`] to inspect.
    pub manifest: &'a NarrativeMediaBundleManifest,
    /// Audit and resolution options (target locales, fallback policy, escalations).
    pub audit_options: NarrativeAuditOptions,
    /// Optional precomputed [`NarrativeMediaAuditReport`]; when `None`, computed from `manifest`.
    pub precomputed_audit: Option<&'a NarrativeMediaAuditReport>,
    /// Whether to include unregistered lines present only in `manifest.bindings` as rows.
    pub include_unregistered_lines: bool,
    /// Whether shadowed Mod/Patch layer overrides emit `Info`-level alerts.
    pub emit_mod_override_info_alerts: bool,
}

impl<'a> NarrativeMediaBundlePanelInput<'a> {
    /// Creates a default projection input for `manifest`.
    #[must_use]
    pub fn new(manifest: &'a NarrativeMediaBundleManifest) -> Self {
        Self {
            bundle_label: None,
            manifest,
            audit_options: NarrativeAuditOptions::default(),
            precomputed_audit: None,
            include_unregistered_lines: true,
            emit_mod_override_info_alerts: true,
        }
    }

    /// Attaches an optional human-readable bundle label.
    #[must_use]
    pub fn with_bundle_label(mut self, label: impl Into<String>) -> Self {
        self.bundle_label = Some(label.into());
        self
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

    /// Sets the [`NarrativeFallbackPolicy`] used for resolution and auditing.
    #[must_use]
    pub const fn with_policy(mut self, policy: NarrativeFallbackPolicy) -> Self {
        self.audit_options.policy = policy;
        self
    }

    /// Configures whether falling back to `default_locale` escalates to a blocking `Error` alert.
    #[must_use]
    pub const fn with_treat_default_fallback_as_error(mut self, treat_as_error: bool) -> Self {
        self.audit_options.treat_default_fallback_as_error = treat_as_error;
        self
    }

    /// Configures whether same-priority mod conflicts escalate to a blocking `Error` alert.
    #[must_use]
    pub const fn with_treat_same_priority_conflict_as_error(
        mut self,
        treat_as_error: bool,
    ) -> Self {
        self.audit_options.treat_same_priority_conflict_as_error = treat_as_error;
        self
    }

    /// Replaces the full [`NarrativeAuditOptions`].
    #[must_use]
    pub fn with_audit_options(mut self, options: NarrativeAuditOptions) -> Self {
        self.audit_options = options;
        self
    }

    /// Supplies a precomputed [`NarrativeMediaAuditReport`] to avoid redundant auditing.
    #[must_use]
    pub const fn with_precomputed_audit(mut self, report: &'a NarrativeMediaAuditReport) -> Self {
        self.precomputed_audit = Some(report);
        self
    }

    /// Controls whether unregistered lines present only in `manifest.bindings` are projected as rows.
    #[must_use]
    pub const fn with_include_unregistered_lines(mut self, include: bool) -> Self {
        self.include_unregistered_lines = include;
        self
    }

    /// Controls whether shadowed Mod/Patch layer overrides emit `Info`-level alerts.
    #[must_use]
    pub const fn with_emit_mod_override_info_alerts(mut self, emit: bool) -> Self {
        self.emit_mod_override_info_alerts = emit;
        self
    }
}

/// Serializable, deterministic snapshot of the multi-language narrative media bundle inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeMediaBundlePanelSnapshot {
    /// Explicit schema version (`NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Optional human-readable bundle label.
    pub bundle_label: Option<String>,
    /// Schema version of the inspected [`NarrativeMediaBundleManifest`].
    pub manifest_schema_version: u32,
    /// Lowercase hex BLAKE3 digest of the inspected manifest.
    pub manifest_digest_blake3: String,
    /// Whether the inspected manifest's internal BLAKE3 self-digest verified cleanly.
    pub manifest_self_digest_valid: bool,
    /// Lowercase hex BLAKE3 digest of the underlying audit report, when available.
    pub audit_report_digest_blake3: Option<String>,
    /// Whether the underlying audit report's self-digest verified cleanly, when available.
    pub audit_report_self_digest_valid: Option<bool>,
    /// Canonical default baseline locale of the manifest.
    pub default_locale: String,
    /// Active fallback policy.
    pub policy: NarrativeFallbackPolicy,
    /// Canonically sorted list of audited locales.
    pub audited_locales: Vec<String>,
    /// Per-locale coverage and health summaries.
    pub locale_summaries: Vec<NarrativeMediaLocaleSummary>,
    /// Per-scene coverage and health summaries.
    pub scene_summaries: Vec<NarrativeMediaSceneSummary>,
    /// Projected `(line_key, requested_locale)` track resolution rows.
    pub rows: Vec<NarrativeMediaTrackRow>,
    /// Structured diagnostic alerts.
    pub alerts: Vec<NarrativeMediaAlert>,
    /// Aggregated pure-integer coverage, track, diagnostic, and health summary.
    pub summary: NarrativeMediaBundleSummary,
    /// Domain-separated lowercase hex BLAKE3 fingerprint of this snapshot.
    pub state_hash_blake3: String,
}

impl NarrativeMediaBundlePanelSnapshot {
    /// Produces a deterministically filtered and sorted projection of this snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &NarrativeMediaBundleFilter) -> Self {
        let normalized_locales = filter.normalized_locales();
        let normalized_scenes = filter.normalized_scene_ids();
        let scene_kw = filter.normalized_scene_keyword();
        let track_kw = filter.normalized_track_keyword();

        let mut alerts: Vec<NarrativeMediaAlert> = self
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
                    && !NarrativeMediaBundleFilter::matches_locale(
                        &normalized_locales,
                        alert.locale_tag.as_deref(),
                    )
                {
                    return false;
                }
                if (!normalized_scenes.is_empty() || scene_kw.is_some())
                    && !NarrativeMediaBundleFilter::matches_scene(
                        &normalized_scenes,
                        scene_kw.as_deref(),
                        alert.scene_id.as_deref(),
                    )
                {
                    return false;
                }
                if let Some(kw) = track_kw.as_deref() {
                    let line_hit = alert
                        .line_key
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(kw));
                    let asset_hit = alert
                        .asset_path
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(kw));
                    let mount_hit = alert
                        .mount_id
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains(kw));
                    let contender_hit = alert
                        .contenders
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(kw));
                    if !(line_hit || asset_hit || mount_hit || contender_hit) {
                        return false;
                    }
                }
                if filter.only_blocking && !alert.is_blocking {
                    return false;
                }
                if filter.only_fallback && !alert.is_fallback {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        sort_alerts(&mut alerts);

        let alert_row_keys: BTreeSet<(&str, Option<&str>)> = alerts
            .iter()
            .filter_map(|a| {
                a.line_key
                    .as_deref()
                    .map(|line| (line, a.locale_tag.as_deref()))
            })
            .collect();

        let mut rows: Vec<NarrativeMediaTrackRow> = self
            .rows
            .iter()
            .filter(|row| {
                if !NarrativeMediaBundleFilter::matches_locale(
                    &normalized_locales,
                    Some(row.requested_locale.as_str()),
                ) {
                    return false;
                }
                if !NarrativeMediaBundleFilter::matches_scene(
                    &normalized_scenes,
                    scene_kw.as_deref(),
                    Some(row.scene_id.as_str()),
                ) {
                    return false;
                }
                if !filter.voiceover_statuses.is_empty()
                    && !filter.voiceover_statuses.contains(&row.voiceover_status)
                {
                    return false;
                }
                if !filter.subtitle_statuses.is_empty()
                    && !filter.subtitle_statuses.contains(&row.subtitle_status)
                {
                    return false;
                }
                if let Some(kw) = track_kw.as_deref()
                    && !row_matches_track_keyword(row, kw)
                {
                    return false;
                }
                if filter.only_blocking && !row.is_blocking {
                    return false;
                }
                if filter.only_fallback && !row.used_any_fallback {
                    return false;
                }
                if filter.has_alert_predicates() {
                    let exact_hit = alert_row_keys
                        .contains(&(row.line_key.as_str(), Some(row.requested_locale.as_str())));
                    let line_wide_hit = alert_row_keys.contains(&(row.line_key.as_str(), None));
                    if !(exact_hit || line_wide_hit) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        sort_rows(&mut rows, filter.sort_order);

        let has_track_status_filter =
            !filter.voiceover_statuses.is_empty() || !filter.subtitle_statuses.is_empty();
        if has_track_status_filter {
            let visible_lines: BTreeSet<&str> = rows.iter().map(|r| r.line_key.as_str()).collect();
            alerts.retain(|alert| {
                alert
                    .line_key
                    .as_deref()
                    .is_none_or(|line| visible_lines.contains(line))
            });
        }

        let mut out = Self {
            schema_version: self.schema_version,
            bundle_label: self.bundle_label.clone(),
            manifest_schema_version: self.manifest_schema_version,
            manifest_digest_blake3: self.manifest_digest_blake3.clone(),
            manifest_self_digest_valid: self.manifest_self_digest_valid,
            audit_report_digest_blake3: self.audit_report_digest_blake3.clone(),
            audit_report_self_digest_valid: self.audit_report_self_digest_valid,
            default_locale: self.default_locale.clone(),
            policy: self.policy,
            audited_locales: self.audited_locales.clone(),
            locale_summaries: Vec::new(),
            scene_summaries: Vec::new(),
            rows,
            alerts,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summaries_and_hash(
            self.summary.manifest_registered_line_count,
            self.summary.manifest_unregistered_line_count,
            self.summary.manifest_known_audio_asset_count,
            self.summary.manifest_orphan_audio_asset_count,
            self.summary.manifest_same_priority_conflict_count,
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
        let mut out = String::with_capacity(512);
        let _ = writeln!(
            out,
            "Narrative Media Bundle Inspection Summary ({})",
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
            "manifest_digest_blake3: {} (self_valid={})",
            self.manifest_digest_blake3, self.manifest_self_digest_valid
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for loc in &self.locale_summaries {
            let _ = writeln!(
                out,
                "locale[{}] lines={} vo_exact={} vo_fb={} vo_missing={} sub_exact={} sub_fb={} sub_missing={} health={}permille",
                loc.locale_tag,
                loc.total_lines,
                loc.voiceover_exact_hits,
                loc.voiceover_fallbacks,
                loc.voiceover_missing,
                loc.subtitle_exact_hits,
                loc.subtitle_fallbacks,
                loc.subtitle_missing,
                loc.health_score_permille
            );
        }
        for scene in &self.scene_summaries {
            let _ = writeln!(
                out,
                "scene[{}] lines={} rows={} vo_cov={}permille sub_cov={}permille health={}permille",
                scene.scene_id,
                scene.line_count,
                scene.displayed_row_count,
                scene.voiceover_resolved_coverage_permille,
                scene.subtitle_resolved_coverage_permille,
                scene.health_score_permille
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
        if self.schema_version != NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported narrative media bundle panel schema_version {} (expected {})",
                    self.schema_version, NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            let computed = encode_lower_hex(&self.compute_state_hash());
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "narrative media bundle panel state_hash_blake3 mismatch: expected {}, computed {}",
                    self.state_hash_blake3, computed
                ),
            });
        }
        Ok(())
    }

    fn recompute_summaries_and_hash(
        &mut self,
        manifest_registered_line_count: usize,
        manifest_unregistered_line_count: usize,
        manifest_known_audio_asset_count: usize,
        manifest_orphan_audio_asset_count: usize,
        manifest_same_priority_conflict_count: usize,
    ) {
        let mut per_locale: BTreeMap<String, LocaleAcc> = BTreeMap::new();
        for loc in &self.audited_locales {
            per_locale.insert(loc.clone(), LocaleAcc::new(loc.clone()));
        }
        let mut per_scene: BTreeMap<String, SceneAcc> = BTreeMap::new();
        let mut scene_row_counts: BTreeMap<String, usize> = BTreeMap::new();

        let mut vo_required_total = 0_usize;
        let mut vo_exact_total = 0_usize;
        let mut vo_fallback_total = 0_usize;
        let mut vo_default_fb_total = 0_usize;
        let mut vo_missing_total = 0_usize;

        let mut sub_required_total = 0_usize;
        let mut sub_exact_total = 0_usize;
        let mut sub_fallback_total = 0_usize;
        let mut sub_default_fb_total = 0_usize;
        let mut sub_missing_total = 0_usize;

        let mut total_voiceover_bytes = 0_u64;
        let mut total_voiceover_duration_ms = 0_u64;
        let mut total_subtitle_cues = 0_usize;
        let mut total_lip_sync_cues = 0_usize;
        let mut fallback_row_count = 0_usize;
        let mut conflict_row_count = 0_usize;
        let mut blocking_row_count = 0_usize;

        for row in &self.rows {
            *scene_row_counts.entry(row.scene_id.clone()).or_insert(0) += 1;

            let loc_acc = per_locale
                .entry(row.requested_locale.clone())
                .or_insert_with(|| LocaleAcc::new(row.requested_locale.clone()));
            let scene_acc = per_scene
                .entry(row.scene_id.clone())
                .or_insert_with(|| SceneAcc::new(row.scene_id.clone()));

            loc_acc.total_lines += 1;
            scene_acc.line_keys.insert(row.line_key.clone());
            scene_acc.displayed_row_count += 1;

            if row.require_voiceover {
                vo_required_total += 1;
                loc_acc.voiceover_required_lines += 1;
                scene_acc.voiceover_required_rows += 1;
            }
            match row.voiceover_status {
                NarrativeMediaTrackResolutionStatus::ExactHit => {
                    vo_exact_total += 1;
                    loc_acc.voiceover_exact_hits += 1;
                    scene_acc.voiceover_exact_hits += 1;
                }
                NarrativeMediaTrackResolutionStatus::FallbackChainDegraded => {
                    vo_fallback_total += 1;
                    loc_acc.voiceover_fallbacks += 1;
                    scene_acc.voiceover_fallbacks += 1;
                }
                NarrativeMediaTrackResolutionStatus::DefaultBaselineFallback => {
                    vo_fallback_total += 1;
                    vo_default_fb_total += 1;
                    loc_acc.voiceover_fallbacks += 1;
                    loc_acc.voiceover_default_fallbacks += 1;
                    scene_acc.voiceover_fallbacks += 1;
                    scene_acc.voiceover_default_fallbacks += 1;
                }
                NarrativeMediaTrackResolutionStatus::Missing => {
                    vo_missing_total += 1;
                    loc_acc.voiceover_missing += 1;
                    scene_acc.voiceover_missing += 1;
                }
                NarrativeMediaTrackResolutionStatus::NotRequired => {}
            }

            if row.require_subtitle {
                sub_required_total += 1;
                loc_acc.subtitle_required_lines += 1;
                scene_acc.subtitle_required_rows += 1;
            }
            match row.subtitle_status {
                NarrativeMediaTrackResolutionStatus::ExactHit => {
                    sub_exact_total += 1;
                    loc_acc.subtitle_exact_hits += 1;
                    scene_acc.subtitle_exact_hits += 1;
                }
                NarrativeMediaTrackResolutionStatus::FallbackChainDegraded => {
                    sub_fallback_total += 1;
                    loc_acc.subtitle_fallbacks += 1;
                    scene_acc.subtitle_fallbacks += 1;
                }
                NarrativeMediaTrackResolutionStatus::DefaultBaselineFallback => {
                    sub_fallback_total += 1;
                    sub_default_fb_total += 1;
                    loc_acc.subtitle_fallbacks += 1;
                    loc_acc.subtitle_default_fallbacks += 1;
                    scene_acc.subtitle_fallbacks += 1;
                    scene_acc.subtitle_default_fallbacks += 1;
                }
                NarrativeMediaTrackResolutionStatus::Missing => {
                    sub_missing_total += 1;
                    loc_acc.subtitle_missing += 1;
                    scene_acc.subtitle_missing += 1;
                }
                NarrativeMediaTrackResolutionStatus::NotRequired => {}
            }

            total_voiceover_bytes = total_voiceover_bytes.saturating_add(row.voiceover_byte_size);
            total_voiceover_duration_ms =
                total_voiceover_duration_ms.saturating_add(u64::from(row.voiceover_duration_ms));
            total_subtitle_cues = total_subtitle_cues.saturating_add(row.subtitle_cue_count);
            total_lip_sync_cues = total_lip_sync_cues.saturating_add(row.lip_sync_cue_count);

            loc_acc.total_voiceover_bytes = loc_acc
                .total_voiceover_bytes
                .saturating_add(row.voiceover_byte_size);
            loc_acc.total_voiceover_duration_ms = loc_acc
                .total_voiceover_duration_ms
                .saturating_add(u64::from(row.voiceover_duration_ms));
            loc_acc.total_subtitle_cues = loc_acc
                .total_subtitle_cues
                .saturating_add(row.subtitle_cue_count);
            loc_acc.total_lip_sync_cues = loc_acc
                .total_lip_sync_cues
                .saturating_add(row.lip_sync_cue_count);
            loc_acc.timecode_error_count = loc_acc
                .timecode_error_count
                .saturating_add(row.timecode_error_count);

            scene_acc.total_voiceover_bytes = scene_acc
                .total_voiceover_bytes
                .saturating_add(row.voiceover_byte_size);
            scene_acc.total_voiceover_duration_ms = scene_acc
                .total_voiceover_duration_ms
                .saturating_add(u64::from(row.voiceover_duration_ms));
            scene_acc.total_subtitle_cues = scene_acc
                .total_subtitle_cues
                .saturating_add(row.subtitle_cue_count);
            scene_acc.total_lip_sync_cues = scene_acc
                .total_lip_sync_cues
                .saturating_add(row.lip_sync_cue_count);

            if row.used_any_fallback {
                fallback_row_count += 1;
            }
            if row.has_same_priority_conflict {
                conflict_row_count += 1;
                loc_acc.conflict_count += 1;
            }
            if row.is_blocking {
                blocking_row_count += 1;
                loc_acc.blocking_row_count += 1;
                scene_acc.blocking_row_count += 1;
            }
        }

        self.locale_summaries = per_locale.into_values().map(LocaleAcc::finish).collect();
        self.scene_summaries = per_scene.into_values().map(SceneAcc::finish).collect();

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            NarrativeMediaPanelSeverity::Info,
            NarrativeMediaPanelSeverity::Warning,
            NarrativeMediaPanelSeverity::Error,
            NarrativeMediaPanelSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<NarrativeMediaPanelSeverity> = None;
        let mut blocking_alert_count = 0_usize;
        let mut timecode_error_count = 0_usize;
        let mut alert_penalty = 0_u32;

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
            if alert.kind.is_timecode_issue() {
                timecode_error_count += 1;
            }
            let penalty_step = match alert.severity {
                NarrativeMediaPanelSeverity::Critical => 300_u32,
                NarrativeMediaPanelSeverity::Error => 150_u32,
                NarrativeMediaPanelSeverity::Warning => 40_u32,
                NarrativeMediaPanelSeverity::Info => 0_u32,
            };
            alert_penalty = alert_penalty.saturating_add(penalty_step);
        }

        let voiceover_exact_coverage_permille =
            compute_track_permille(vo_exact_total, vo_required_total);
        let voiceover_resolved_coverage_permille = compute_track_permille(
            vo_required_total.saturating_sub(vo_missing_total),
            vo_required_total,
        );
        let subtitle_exact_coverage_permille =
            compute_track_permille(sub_exact_total, sub_required_total);
        let subtitle_resolved_coverage_permille = compute_track_permille(
            sub_required_total.saturating_sub(sub_missing_total),
            sub_required_total,
        );

        let base_health = compute_combined_track_health_permille(
            vo_required_total,
            vo_exact_total,
            vo_fallback_total.saturating_sub(vo_default_fb_total),
            vo_default_fb_total,
            sub_required_total,
            sub_exact_total,
            sub_fallback_total.saturating_sub(sub_default_fb_total),
            sub_default_fb_total,
        );
        let digest_penalty = if !self.manifest_self_digest_valid
            || self.audit_report_self_digest_valid == Some(false)
        {
            400_u32
        } else {
            0_u32
        };
        let health_score_permille = base_health
            .saturating_sub(alert_penalty.min(700))
            .saturating_sub(digest_penalty)
            .min(1000);

        let has_blocking = blocking_alert_count > 0
            || blocking_row_count > 0
            || vo_missing_total > 0
            || sub_missing_total > 0
            || timecode_error_count > 0
            || !self.manifest_self_digest_valid
            || self.audit_report_self_digest_valid == Some(false);
        let has_degraded = fallback_row_count > 0
            || conflict_row_count > 0
            || matches!(highest_severity, Some(NarrativeMediaPanelSeverity::Warning));

        let health_status = if has_blocking {
            NarrativeMediaHealthStatus::Unhealthy
        } else if has_degraded {
            NarrativeMediaHealthStatus::Degraded
        } else {
            NarrativeMediaHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille rows={} vo_cov={}permille sub_cov={}permille fallbacks={} conflicts={} timecode_errs={} alerts={} (blocking={})",
            health_status.as_str(),
            health_score_permille,
            self.rows.len(),
            voiceover_resolved_coverage_permille,
            subtitle_resolved_coverage_permille,
            fallback_row_count,
            conflict_row_count,
            timecode_error_count,
            self.alerts.len(),
            blocking_alert_count,
        );

        self.summary = NarrativeMediaBundleSummary {
            manifest_registered_line_count,
            manifest_unregistered_line_count,
            manifest_known_audio_asset_count,
            manifest_orphan_audio_asset_count,
            manifest_same_priority_conflict_count,
            audited_locale_count: self.audited_locales.len(),
            scene_count: self.scene_summaries.len(),
            total_displayed_rows: self.rows.len(),
            voiceover_exact_hit_count: vo_exact_total,
            voiceover_fallback_count: vo_fallback_total,
            voiceover_default_fallback_count: vo_default_fb_total,
            voiceover_missing_count: vo_missing_total,
            voiceover_exact_coverage_permille,
            voiceover_resolved_coverage_permille,
            subtitle_exact_hit_count: sub_exact_total,
            subtitle_fallback_count: sub_fallback_total,
            subtitle_default_fallback_count: sub_default_fb_total,
            subtitle_missing_count: sub_missing_total,
            subtitle_exact_coverage_permille,
            subtitle_resolved_coverage_permille,
            total_voiceover_bytes,
            total_voiceover_duration_ms,
            total_subtitle_cues,
            total_lip_sync_cues,
            fallback_row_count,
            conflict_row_count,
            timecode_error_count,
            blocking_row_count,
            total_alert_count: self.alerts.len(),
            blocking_alert_count,
            severity_counts,
            alert_kind_counts,
            scene_row_counts,
            highest_severity,
            health_score_permille,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Deterministic multi-language narrative voiceover and subtitle bundle inspection panel.
///
/// Supports both stateless one-shot projection ([`Self::project`]) and stateful inspection
/// with retained filter/options and canonical RON/JSON export.
#[derive(Debug, Clone)]
pub struct NarrativeMediaBundlePanel {
    bundle_label: Option<String>,
    manifest: NarrativeMediaBundleManifest,
    audit_options: NarrativeAuditOptions,
    include_unregistered_lines: bool,
    emit_mod_override_info_alerts: bool,
    filter: NarrativeMediaBundleFilter,
    base_snapshot: NarrativeMediaBundlePanelSnapshot,
    latest_snapshot: NarrativeMediaBundlePanelSnapshot,
}

impl NarrativeMediaBundlePanel {
    /// Performs a stateless deterministic projection from [`NarrativeMediaBundlePanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if any requested target locale is invalid or auditing fails.
    pub fn project(
        input: &NarrativeMediaBundlePanelInput<'_>,
    ) -> Result<NarrativeMediaBundlePanelSnapshot, InspectorError> {
        project_snapshot_impl(input)
    }

    /// Creates a stateful inspection panel initialized from [`NarrativeMediaBundlePanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &NarrativeMediaBundlePanelInput<'_>) -> Result<Self, InspectorError> {
        let base_snapshot = project_snapshot_impl(input)?;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            bundle_label: input.bundle_label.clone(),
            manifest: input.manifest.clone(),
            audit_options: input.audit_options.clone(),
            include_unregistered_lines: input.include_unregistered_lines,
            emit_mod_override_info_alerts: input.emit_mod_override_info_alerts,
            filter: NarrativeMediaBundleFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &NarrativeMediaBundlePanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &NarrativeMediaBundlePanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &NarrativeMediaBundleFilter {
        &self.filter
    }

    /// Returns the current health status of the active snapshot.
    #[must_use]
    pub const fn health_status(&self) -> NarrativeMediaHealthStatus {
        self.latest_snapshot.summary.health_status
    }

    /// Updates the panel filter and recomputes the active snapshot deterministically.
    pub fn set_filter(
        &mut self,
        filter: NarrativeMediaBundleFilter,
    ) -> &NarrativeMediaBundlePanelSnapshot {
        self.latest_snapshot = self.base_snapshot.filtered(&filter);
        self.filter = filter;
        &self.latest_snapshot
    }

    /// Clears the active filter (restoring default ordering) and returns the snapshot.
    pub fn clear_filter(&mut self) -> &NarrativeMediaBundlePanelSnapshot {
        self.set_filter(NarrativeMediaBundleFilter::default())
    }

    /// Returns a one-shot filtered snapshot without mutating the panel's stored filter.
    #[must_use]
    pub fn filtered_snapshot(
        &self,
        filter: &NarrativeMediaBundleFilter,
    ) -> NarrativeMediaBundlePanelSnapshot {
        self.base_snapshot.filtered(filter)
    }

    /// Updates the active [`NarrativeFallbackPolicy`] and recomputes the panel snapshot.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-projection fails.
    pub fn set_policy(
        &mut self,
        policy: NarrativeFallbackPolicy,
    ) -> Result<&NarrativeMediaBundlePanelSnapshot, InspectorError> {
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
    ) -> Result<&NarrativeMediaBundlePanelSnapshot, InspectorError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.audit_options.target_locales = locales.into_iter().map(Into::into).collect();
        self.rebuild_snapshots()?;
        Ok(&self.latest_snapshot)
    }

    /// Replaces the inspected manifest and recomputes the panel snapshot while preserving the filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-projection fails.
    pub fn update_manifest(
        &mut self,
        manifest: NarrativeMediaBundleManifest,
    ) -> Result<&NarrativeMediaBundlePanelSnapshot, InspectorError> {
        self.manifest = manifest;
        self.rebuild_snapshots()?;
        Ok(&self.latest_snapshot)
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
        let input = NarrativeMediaBundlePanelInput {
            bundle_label: self.bundle_label.clone(),
            manifest: &self.manifest,
            audit_options: self.audit_options.clone(),
            precomputed_audit: None,
            include_unregistered_lines: self.include_unregistered_lines,
            emit_mod_override_info_alerts: self.emit_mod_override_info_alerts,
        };
        self.base_snapshot = project_snapshot_impl(&input)?;
        self.latest_snapshot = if self.filter.is_empty()
            && self.filter.sort_order == NarrativeMediaSortOrder::SceneThenLineAscending
        {
            self.base_snapshot.clone()
        } else {
            self.base_snapshot.filtered(&self.filter)
        };
        Ok(())
    }
}

struct LocaleAcc {
    locale_tag: String,
    total_lines: usize,
    voiceover_required_lines: usize,
    voiceover_exact_hits: usize,
    voiceover_fallbacks: usize,
    voiceover_default_fallbacks: usize,
    voiceover_missing: usize,
    subtitle_required_lines: usize,
    subtitle_exact_hits: usize,
    subtitle_fallbacks: usize,
    subtitle_default_fallbacks: usize,
    subtitle_missing: usize,
    total_voiceover_bytes: u64,
    total_voiceover_duration_ms: u64,
    total_subtitle_cues: usize,
    total_lip_sync_cues: usize,
    conflict_count: usize,
    timecode_error_count: usize,
    blocking_row_count: usize,
}

impl LocaleAcc {
    fn new(locale_tag: String) -> Self {
        Self {
            locale_tag,
            total_lines: 0,
            voiceover_required_lines: 0,
            voiceover_exact_hits: 0,
            voiceover_fallbacks: 0,
            voiceover_default_fallbacks: 0,
            voiceover_missing: 0,
            subtitle_required_lines: 0,
            subtitle_exact_hits: 0,
            subtitle_fallbacks: 0,
            subtitle_default_fallbacks: 0,
            subtitle_missing: 0,
            total_voiceover_bytes: 0,
            total_voiceover_duration_ms: 0,
            total_subtitle_cues: 0,
            total_lip_sync_cues: 0,
            conflict_count: 0,
            timecode_error_count: 0,
            blocking_row_count: 0,
        }
    }

    fn finish(self) -> NarrativeMediaLocaleSummary {
        let vo_exact_pm =
            compute_track_permille(self.voiceover_exact_hits, self.voiceover_required_lines);
        let vo_resolved_pm = compute_track_permille(
            self.voiceover_required_lines
                .saturating_sub(self.voiceover_missing),
            self.voiceover_required_lines,
        );
        let sub_exact_pm =
            compute_track_permille(self.subtitle_exact_hits, self.subtitle_required_lines);
        let sub_resolved_pm = compute_track_permille(
            self.subtitle_required_lines
                .saturating_sub(self.subtitle_missing),
            self.subtitle_required_lines,
        );
        let base_health = compute_combined_track_health_permille(
            self.voiceover_required_lines,
            self.voiceover_exact_hits,
            self.voiceover_fallbacks
                .saturating_sub(self.voiceover_default_fallbacks),
            self.voiceover_default_fallbacks,
            self.subtitle_required_lines,
            self.subtitle_exact_hits,
            self.subtitle_fallbacks
                .saturating_sub(self.subtitle_default_fallbacks),
            self.subtitle_default_fallbacks,
        );
        let penalty = (self.conflict_count as u32)
            .saturating_mul(60)
            .saturating_add((self.timecode_error_count as u32).saturating_mul(150));
        let health_score_permille = base_health.saturating_sub(penalty).min(1000);

        NarrativeMediaLocaleSummary {
            locale_tag: self.locale_tag,
            total_lines: self.total_lines,
            voiceover_required_lines: self.voiceover_required_lines,
            voiceover_exact_hits: self.voiceover_exact_hits,
            voiceover_fallbacks: self.voiceover_fallbacks,
            voiceover_default_fallbacks: self.voiceover_default_fallbacks,
            voiceover_missing: self.voiceover_missing,
            voiceover_exact_coverage_permille: vo_exact_pm,
            voiceover_resolved_coverage_permille: vo_resolved_pm,
            subtitle_required_lines: self.subtitle_required_lines,
            subtitle_exact_hits: self.subtitle_exact_hits,
            subtitle_fallbacks: self.subtitle_fallbacks,
            subtitle_default_fallbacks: self.subtitle_default_fallbacks,
            subtitle_missing: self.subtitle_missing,
            subtitle_exact_coverage_permille: sub_exact_pm,
            subtitle_resolved_coverage_permille: sub_resolved_pm,
            total_voiceover_bytes: self.total_voiceover_bytes,
            total_voiceover_duration_ms: self.total_voiceover_duration_ms,
            total_subtitle_cues: self.total_subtitle_cues,
            total_lip_sync_cues: self.total_lip_sync_cues,
            conflict_count: self.conflict_count,
            timecode_error_count: self.timecode_error_count,
            blocking_row_count: self.blocking_row_count,
            health_score_permille,
        }
    }
}

struct SceneAcc {
    scene_id: String,
    line_keys: BTreeSet<String>,
    displayed_row_count: usize,
    voiceover_required_rows: usize,
    voiceover_exact_hits: usize,
    voiceover_fallbacks: usize,
    voiceover_default_fallbacks: usize,
    voiceover_missing: usize,
    subtitle_required_rows: usize,
    subtitle_exact_hits: usize,
    subtitle_fallbacks: usize,
    subtitle_default_fallbacks: usize,
    subtitle_missing: usize,
    total_voiceover_bytes: u64,
    total_voiceover_duration_ms: u64,
    total_subtitle_cues: usize,
    total_lip_sync_cues: usize,
    blocking_row_count: usize,
}

impl SceneAcc {
    fn new(scene_id: String) -> Self {
        Self {
            scene_id,
            line_keys: BTreeSet::new(),
            displayed_row_count: 0,
            voiceover_required_rows: 0,
            voiceover_exact_hits: 0,
            voiceover_fallbacks: 0,
            voiceover_default_fallbacks: 0,
            voiceover_missing: 0,
            subtitle_required_rows: 0,
            subtitle_exact_hits: 0,
            subtitle_fallbacks: 0,
            subtitle_default_fallbacks: 0,
            subtitle_missing: 0,
            total_voiceover_bytes: 0,
            total_voiceover_duration_ms: 0,
            total_subtitle_cues: 0,
            total_lip_sync_cues: 0,
            blocking_row_count: 0,
        }
    }

    fn finish(self) -> NarrativeMediaSceneSummary {
        let vo_exact_pm =
            compute_track_permille(self.voiceover_exact_hits, self.voiceover_required_rows);
        let vo_resolved_pm = compute_track_permille(
            self.voiceover_required_rows
                .saturating_sub(self.voiceover_missing),
            self.voiceover_required_rows,
        );
        let sub_exact_pm =
            compute_track_permille(self.subtitle_exact_hits, self.subtitle_required_rows);
        let sub_resolved_pm = compute_track_permille(
            self.subtitle_required_rows
                .saturating_sub(self.subtitle_missing),
            self.subtitle_required_rows,
        );
        let base_health = compute_combined_track_health_permille(
            self.voiceover_required_rows,
            self.voiceover_exact_hits,
            self.voiceover_fallbacks
                .saturating_sub(self.voiceover_default_fallbacks),
            self.voiceover_default_fallbacks,
            self.subtitle_required_rows,
            self.subtitle_exact_hits,
            self.subtitle_fallbacks
                .saturating_sub(self.subtitle_default_fallbacks),
            self.subtitle_default_fallbacks,
        );
        let penalty = (self.blocking_row_count as u32).saturating_mul(120);
        let health_score_permille = base_health.saturating_sub(penalty).min(1000);

        NarrativeMediaSceneSummary {
            scene_id: self.scene_id,
            line_count: self.line_keys.len(),
            displayed_row_count: self.displayed_row_count,
            voiceover_exact_hits: self.voiceover_exact_hits,
            voiceover_fallbacks: self.voiceover_fallbacks,
            voiceover_missing: self.voiceover_missing,
            voiceover_exact_coverage_permille: vo_exact_pm,
            voiceover_resolved_coverage_permille: vo_resolved_pm,
            subtitle_exact_hits: self.subtitle_exact_hits,
            subtitle_fallbacks: self.subtitle_fallbacks,
            subtitle_missing: self.subtitle_missing,
            subtitle_exact_coverage_permille: sub_exact_pm,
            subtitle_resolved_coverage_permille: sub_resolved_pm,
            total_voiceover_bytes: self.total_voiceover_bytes,
            total_voiceover_duration_ms: self.total_voiceover_duration_ms,
            total_subtitle_cues: self.total_subtitle_cues,
            total_lip_sync_cues: self.total_lip_sync_cues,
            blocking_row_count: self.blocking_row_count,
            health_score_permille,
        }
    }
}

fn project_snapshot_impl(
    input: &NarrativeMediaBundlePanelInput<'_>,
) -> Result<NarrativeMediaBundlePanelSnapshot, InspectorError> {
    let manifest = input.manifest;
    let resolver = NarrativeMediaResolver::new(manifest);

    let owned_audit: Option<NarrativeMediaAuditReport> = if input.precomputed_audit.is_some() {
        None
    } else {
        Some(
            resolver
                .audit(&input.audit_options)
                .map_err(|err| InspectorError::Asset(err.to_string()))?,
        )
    };
    let audit_report = input.precomputed_audit.or(owned_audit.as_ref());

    let audited_locales = resolve_audited_locales(manifest, &input.audit_options, audit_report)?;
    let inspected_lines = collect_inspected_lines(manifest, input.include_unregistered_lines);

    let manifest_self_digest_valid = manifest.verify_self_digest();
    let audit_report_self_digest_valid =
        audit_report.map(NarrativeMediaAuditReport::verify_self_digest);

    let mut alerts: Vec<NarrativeMediaAlert> = Vec::new();
    let mut seen_alert_keys: BTreeSet<String> = BTreeSet::new();

    // 1. Validate manifest schema, self-digest, and audit report integrity.
    if manifest.schema_version != NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION {
        push_unique_alert(
            &mut alerts,
            &mut seen_alert_keys,
            NarrativeMediaAlert {
                alert_id: format!(
                    "{}:<manifest_schema>",
                    NarrativeMediaAlertKind::ManifestDigestTampered.as_str()
                ),
                severity: NarrativeMediaPanelSeverity::Critical,
                kind: NarrativeMediaAlertKind::ManifestDigestTampered,
                is_blocking: true,
                is_fallback: false,
                scene_id: None,
                line_key: None,
                locale_tag: None,
                asset_path: None,
                mount_id: None,
                contenders: Vec::new(),
                message: format!(
                    "unsupported narrative media manifest schema_version {} (expected {})",
                    manifest.schema_version, NARRATIVE_MEDIA_BUNDLE_SCHEMA_VERSION
                ),
            },
        );
    }

    if !manifest_self_digest_valid {
        push_unique_alert(
            &mut alerts,
            &mut seen_alert_keys,
            NarrativeMediaAlert {
                alert_id: format!(
                    "{}:<manifest>",
                    NarrativeMediaAlertKind::ManifestDigestTampered.as_str()
                ),
                severity: NarrativeMediaPanelSeverity::Critical,
                kind: NarrativeMediaAlertKind::ManifestDigestTampered,
                is_blocking: true,
                is_fallback: false,
                scene_id: None,
                line_key: None,
                locale_tag: None,
                asset_path: None,
                mount_id: None,
                contenders: Vec::new(),
                message: format!(
                    "narrative media manifest BLAKE3 self-digest verification failed (recorded {})",
                    manifest.manifest_digest_hex()
                ),
            },
        );
    }

    if let Some(report) = audit_report {
        if audit_report_self_digest_valid == Some(false) {
            push_unique_alert(
                &mut alerts,
                &mut seen_alert_keys,
                NarrativeMediaAlert {
                    alert_id: format!(
                        "{}:<audit_report>",
                        NarrativeMediaAlertKind::ManifestDigestTampered.as_str()
                    ),
                    severity: NarrativeMediaPanelSeverity::Critical,
                    kind: NarrativeMediaAlertKind::ManifestDigestTampered,
                    is_blocking: true,
                    is_fallback: false,
                    scene_id: None,
                    line_key: None,
                    locale_tag: None,
                    asset_path: None,
                    mount_id: None,
                    contenders: Vec::new(),
                    message: format!(
                        "precomputed narrative media audit report BLAKE3 self-digest verification failed (recorded {})",
                        report.report_digest_hex()
                    ),
                },
            );
        }
        if report.manifest_digest_blake3 != manifest.manifest_digest_blake3 {
            push_unique_alert(
                &mut alerts,
                &mut seen_alert_keys,
                NarrativeMediaAlert {
                    alert_id: format!(
                        "{}:<audit_manifest_mismatch>",
                        NarrativeMediaAlertKind::ManifestDigestTampered.as_str()
                    ),
                    severity: NarrativeMediaPanelSeverity::Critical,
                    kind: NarrativeMediaAlertKind::ManifestDigestTampered,
                    is_blocking: true,
                    is_fallback: false,
                    scene_id: None,
                    line_key: None,
                    locale_tag: None,
                    asset_path: None,
                    mount_id: None,
                    contenders: Vec::new(),
                    message: format!(
                        "precomputed audit report targets manifest digest {} instead of {}",
                        encode_lower_hex(&report.manifest_digest_blake3),
                        manifest.manifest_digest_hex()
                    ),
                },
            );
        }
    }

    // 2. Inspect structural integrity of known_audio_assets and binding slots (path/digest/duplicates).
    for known_path in &manifest.known_audio_assets {
        match validate_narrative_virtual_path(known_path) {
            Ok(norm) if norm == *known_path => {}
            Ok(norm) => {
                push_unique_alert(
                    &mut alerts,
                    &mut seen_alert_keys,
                    NarrativeMediaAlert {
                        alert_id: format!(
                            "{}:known:{known_path}",
                            NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                        ),
                        severity: NarrativeMediaPanelSeverity::Critical,
                        kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                        is_blocking: true,
                        is_fallback: false,
                        scene_id: None,
                        line_key: None,
                        locale_tag: None,
                        asset_path: Some(known_path.clone()),
                        mount_id: None,
                        contenders: Vec::new(),
                        message: format!(
                            "known audio asset path `{known_path}` is not canonical (expected `{norm}`)"
                        ),
                    },
                );
            }
            Err(err) => {
                push_unique_alert(
                    &mut alerts,
                    &mut seen_alert_keys,
                    NarrativeMediaAlert {
                        alert_id: format!(
                            "{}:known:{known_path}",
                            NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                        ),
                        severity: NarrativeMediaPanelSeverity::Critical,
                        kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                        is_blocking: true,
                        is_fallback: false,
                        scene_id: None,
                        line_key: None,
                        locale_tag: None,
                        asset_path: Some(known_path.clone()),
                        mount_id: None,
                        contenders: Vec::new(),
                        message: err.to_string(),
                    },
                );
            }
        }
    }

    for (line_key, locales) in &manifest.bindings {
        let scene_id = manifest
            .lines
            .get(line_key)
            .map(|spec| spec.scene_id.clone())
            .unwrap_or_else(|| String::from(UNREGISTERED_SCENE_ID));

        for (locale_tag, slot) in locales {
            inspect_slot_integrity(
                line_key,
                &scene_id,
                locale_tag,
                slot,
                &mut alerts,
                &mut seen_alert_keys,
            );
        }
    }

    // 3. Project all audit findings into structured panel alerts.
    if let Some(report) = audit_report {
        let mut sorted_findings: Vec<&NarrativeAuditFinding> = report.findings.iter().collect();
        sorted_findings.sort();
        let mut base_id_counts: BTreeMap<String, usize> = BTreeMap::new();
        for finding in sorted_findings {
            let alert = project_audit_finding(manifest, finding, &mut base_id_counts);
            push_unique_alert(&mut alerts, &mut seen_alert_keys, alert);
        }
    }

    // 4. Project each (line_key, requested_locale) track row.
    let mut rows = Vec::with_capacity(inspected_lines.len().saturating_mul(audited_locales.len()));

    for line_meta in &inspected_lines {
        for requested_locale in &audited_locales {
            match resolver.resolve_line_for_locale(
                &line_meta.line_key,
                requested_locale,
                input.audit_options.policy,
            ) {
                Ok(res) => {
                    let voiceover_status = if let Some(depth) = res.voiceover_fallback_depth {
                        if depth == 0 {
                            NarrativeMediaTrackResolutionStatus::ExactHit
                        } else if res.voiceover_hit_default_locale
                            && *requested_locale != manifest.default_locale
                        {
                            NarrativeMediaTrackResolutionStatus::DefaultBaselineFallback
                        } else {
                            NarrativeMediaTrackResolutionStatus::FallbackChainDegraded
                        }
                    } else if line_meta.require_voiceover {
                        NarrativeMediaTrackResolutionStatus::Missing
                    } else {
                        NarrativeMediaTrackResolutionStatus::NotRequired
                    };

                    let subtitle_status = if let Some(depth) = res.subtitle_fallback_depth {
                        if depth == 0 && !res.subtitle_used_spec_default {
                            NarrativeMediaTrackResolutionStatus::ExactHit
                        } else if res.subtitle_hit_default_locale
                            && *requested_locale != manifest.default_locale
                        {
                            NarrativeMediaTrackResolutionStatus::DefaultBaselineFallback
                        } else {
                            NarrativeMediaTrackResolutionStatus::FallbackChainDegraded
                        }
                    } else if res.subtitle_used_spec_default {
                        NarrativeMediaTrackResolutionStatus::FallbackChainDegraded
                    } else if line_meta.require_subtitle {
                        NarrativeMediaTrackResolutionStatus::Missing
                    } else {
                        NarrativeMediaTrackResolutionStatus::NotRequired
                    };

                    let slot_locale = res
                        .voiceover_matched_locale
                        .as_deref()
                        .or(res.subtitle_matched_locale.as_deref());
                    let matched_slot: Option<&NarrativeMediaSlot> = slot_locale.and_then(|loc| {
                        manifest
                            .bindings
                            .get(&line_meta.line_key)
                            .and_then(|locales| locales.get(loc))
                    });

                    let (override_chain, has_same_priority_conflict, conflict_contenders) =
                        match matched_slot {
                            Some(slot) => {
                                let chain = slot
                                    .override_chain
                                    .iter()
                                    .map(project_override_layer_entry)
                                    .collect::<Vec<_>>();
                                let mut contenders = slot
                                    .same_priority_conflict
                                    .as_ref()
                                    .map(|c| c.same_priority_contenders.clone())
                                    .unwrap_or_default();
                                contenders.sort();
                                contenders.dedup();
                                (chain, slot.has_same_priority_conflict(), contenders)
                            }
                            None => (Vec::new(), false, Vec::new()),
                        };

                    if input.emit_mod_override_info_alerts
                        && res.override_count > 0
                        && !has_same_priority_conflict
                        && let Some(slot_loc) = slot_locale
                        && let Some(slot) = matched_slot
                    {
                        let mut shadowed_ids: Vec<String> = override_chain
                            .iter()
                            .map(|layer| layer.mount_id.clone())
                            .collect();
                        shadowed_ids.sort();
                        shadowed_ids.dedup();
                        push_unique_alert(
                            &mut alerts,
                            &mut seen_alert_keys,
                            NarrativeMediaAlert {
                                alert_id: format!(
                                    "{}:{}:{}",
                                    NarrativeMediaAlertKind::ModLayerOverride.as_str(),
                                    line_meta.line_key,
                                    slot_loc
                                ),
                                severity: NarrativeMediaPanelSeverity::Info,
                                kind: NarrativeMediaAlertKind::ModLayerOverride,
                                is_blocking: false,
                                is_fallback: false,
                                scene_id: Some(line_meta.scene_id.clone()),
                                line_key: Some(line_meta.line_key.clone()),
                                locale_tag: Some(slot_loc.to_owned()),
                                asset_path: slot.active.voiceover_audio_path.clone(),
                                mount_id: Some(slot.active.origin.mount_id.clone()),
                                contenders: shadowed_ids.clone(),
                                message: format!(
                                    "layer `{}` ({}) overrides {} lower layer(s) [{}] for `{}` [{}]",
                                    slot.active.origin.mount_id,
                                    tier_label(slot.active.origin.tier),
                                    res.override_count,
                                    shadowed_ids.join(", "),
                                    line_meta.line_key,
                                    slot_loc
                                ),
                            },
                        );
                    }

                    let used_any_fallback =
                        voiceover_status.is_fallback() || subtitle_status.is_fallback();

                    rows.push(NarrativeMediaTrackRow {
                        line_key: line_meta.line_key.clone(),
                        scene_id: line_meta.scene_id.clone(),
                        speaker_id: line_meta.speaker_id.clone(),
                        requested_locale: requested_locale.clone(),
                        requested_chain: res.requested_chain.clone(),
                        require_voiceover: line_meta.require_voiceover,
                        require_subtitle: line_meta.require_subtitle,
                        is_unregistered_line: line_meta.is_unregistered_line,
                        voiceover_status,
                        voiceover_matched_locale: res.voiceover_matched_locale.clone(),
                        voiceover_fallback_depth: res.voiceover_fallback_depth,
                        voiceover_hit_default_locale: res.voiceover_hit_default_locale,
                        voiceover_audio_path: res.voiceover_audio_path.clone(),
                        voiceover_blake3_hex: res.voiceover_blake3_hex.clone(),
                        voiceover_byte_size: res.voiceover_byte_size,
                        voiceover_duration_ms: res.voiceover_duration_ms,
                        voiceover_origin: res.voiceover_origin.clone(),
                        lip_sync_cue_count: res.lip_sync_cues.len(),
                        subtitle_status,
                        subtitle_matched_locale: res.subtitle_matched_locale.clone(),
                        subtitle_fallback_depth: res.subtitle_fallback_depth,
                        subtitle_hit_default_locale: res.subtitle_hit_default_locale,
                        subtitle_used_spec_default: res.subtitle_used_spec_default,
                        subtitle_key: res.subtitle_key.clone(),
                        subtitle_origin: res.subtitle_origin.clone(),
                        subtitle_cue_count: res.subtitle_cues.len(),
                        override_count: res.override_count,
                        override_chain,
                        has_same_priority_conflict,
                        conflict_contenders,
                        timecode_error_count: 0,
                        used_any_fallback,
                        is_blocking: voiceover_status.is_missing() || subtitle_status.is_missing(),
                        highest_alert_severity: None,
                        alert_count: 0,
                        resolution_digest_blake3: Some(res.resolution_digest_hex()),
                    });
                }
                Err(_) => {
                    let requested_chain =
                        build_locale_fallback_chain(requested_locale, &manifest.default_locale)
                            .unwrap_or_else(|_| vec![requested_locale.clone()]);
                    let voiceover_status = if line_meta.require_voiceover {
                        NarrativeMediaTrackResolutionStatus::Missing
                    } else {
                        NarrativeMediaTrackResolutionStatus::NotRequired
                    };
                    let subtitle_status = if line_meta.require_subtitle {
                        NarrativeMediaTrackResolutionStatus::Missing
                    } else {
                        NarrativeMediaTrackResolutionStatus::NotRequired
                    };

                    rows.push(NarrativeMediaTrackRow {
                        line_key: line_meta.line_key.clone(),
                        scene_id: line_meta.scene_id.clone(),
                        speaker_id: line_meta.speaker_id.clone(),
                        requested_locale: requested_locale.clone(),
                        requested_chain,
                        require_voiceover: line_meta.require_voiceover,
                        require_subtitle: line_meta.require_subtitle,
                        is_unregistered_line: line_meta.is_unregistered_line,
                        voiceover_status,
                        voiceover_matched_locale: None,
                        voiceover_fallback_depth: None,
                        voiceover_hit_default_locale: false,
                        voiceover_audio_path: None,
                        voiceover_blake3_hex: None,
                        voiceover_byte_size: 0,
                        voiceover_duration_ms: 0,
                        voiceover_origin: None,
                        lip_sync_cue_count: 0,
                        subtitle_status,
                        subtitle_matched_locale: None,
                        subtitle_fallback_depth: None,
                        subtitle_hit_default_locale: false,
                        subtitle_used_spec_default: false,
                        subtitle_key: None,
                        subtitle_origin: None,
                        subtitle_cue_count: 0,
                        override_count: 0,
                        override_chain: Vec::new(),
                        has_same_priority_conflict: false,
                        conflict_contenders: Vec::new(),
                        timecode_error_count: 0,
                        used_any_fallback: false,
                        is_blocking: voiceover_status.is_missing() || subtitle_status.is_missing(),
                        highest_alert_severity: None,
                        alert_count: 0,
                        resolution_digest_blake3: None,
                    });
                }
            }
        }
    }

    sort_alerts(&mut alerts);

    // 5. Back-propagate per-row alert counts, highest severity, blocking flag, and timecode error counts.
    for row in &mut rows {
        let mut count = 0_usize;
        let mut highest: Option<NarrativeMediaPanelSeverity> = None;
        let mut blocking = row.is_blocking;
        let mut tc_errors = 0_usize;

        for alert in &alerts {
            let line_matches = alert.line_key.as_deref() == Some(row.line_key.as_str());
            if !line_matches {
                continue;
            }
            let locale_matches = match alert.locale_tag.as_deref() {
                None => true,
                Some(loc) => {
                    loc == row.requested_locale
                        || row.voiceover_matched_locale.as_deref() == Some(loc)
                        || row.subtitle_matched_locale.as_deref() == Some(loc)
                }
            };
            if !locale_matches {
                continue;
            }
            count += 1;
            highest = Some(match highest {
                Some(cur) if cur >= alert.severity => cur,
                _ => alert.severity,
            });
            if alert.is_blocking {
                blocking = true;
            }
            if alert.kind.is_timecode_issue() {
                tc_errors += 1;
            }
        }

        row.alert_count = count;
        row.highest_alert_severity = highest;
        row.is_blocking = blocking;
        row.timecode_error_count = tc_errors;
    }

    sort_rows(&mut rows, NarrativeMediaSortOrder::SceneThenLineAscending);

    let manifest_unregistered_line_count = if manifest.lines.is_empty() {
        0
    } else {
        manifest
            .bindings
            .keys()
            .filter(|k| !manifest.lines.contains_key(*k))
            .count()
    };
    let manifest_orphan_audio_asset_count = audit_report.map_or(0, |r| r.orphan_audio_asset_count);
    let manifest_same_priority_conflict_count = manifest.same_priority_conflicts().len();

    let mut snapshot = NarrativeMediaBundlePanelSnapshot {
        schema_version: NARRATIVE_MEDIA_BUNDLE_PANEL_SCHEMA_VERSION,
        bundle_label: input
            .bundle_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        manifest_schema_version: manifest.schema_version,
        manifest_digest_blake3: manifest.manifest_digest_hex(),
        manifest_self_digest_valid,
        audit_report_digest_blake3: audit_report.map(NarrativeMediaAuditReport::report_digest_hex),
        audit_report_self_digest_valid,
        default_locale: manifest.default_locale.clone(),
        policy: input.audit_options.policy,
        audited_locales,
        locale_summaries: Vec::new(),
        scene_summaries: Vec::new(),
        rows,
        alerts,
        summary: NarrativeMediaBundleSummary {
            manifest_registered_line_count: manifest.lines.len(),
            manifest_unregistered_line_count,
            manifest_known_audio_asset_count: manifest.known_audio_assets.len(),
            manifest_orphan_audio_asset_count,
            manifest_same_priority_conflict_count,
            audited_locale_count: 0,
            scene_count: 0,
            total_displayed_rows: 0,
            voiceover_exact_hit_count: 0,
            voiceover_fallback_count: 0,
            voiceover_default_fallback_count: 0,
            voiceover_missing_count: 0,
            voiceover_exact_coverage_permille: 1000,
            voiceover_resolved_coverage_permille: 1000,
            subtitle_exact_hit_count: 0,
            subtitle_fallback_count: 0,
            subtitle_default_fallback_count: 0,
            subtitle_missing_count: 0,
            subtitle_exact_coverage_permille: 1000,
            subtitle_resolved_coverage_permille: 1000,
            total_voiceover_bytes: 0,
            total_voiceover_duration_ms: 0,
            total_subtitle_cues: 0,
            total_lip_sync_cues: 0,
            fallback_row_count: 0,
            conflict_row_count: 0,
            timecode_error_count: 0,
            blocking_row_count: 0,
            total_alert_count: 0,
            blocking_alert_count: 0,
            severity_counts: BTreeMap::new(),
            alert_kind_counts: BTreeMap::new(),
            scene_row_counts: BTreeMap::new(),
            highest_severity: None,
            health_score_permille: 1000,
            health_status: NarrativeMediaHealthStatus::Healthy,
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summaries_and_hash(
        manifest.lines.len(),
        manifest_unregistered_line_count,
        manifest.known_audio_assets.len(),
        manifest_orphan_audio_asset_count,
        manifest_same_priority_conflict_count,
    );

    Ok(snapshot)
}

struct InspectedLineMeta {
    line_key: String,
    scene_id: String,
    speaker_id: Option<String>,
    require_voiceover: bool,
    require_subtitle: bool,
    is_unregistered_line: bool,
}

fn collect_inspected_lines(
    manifest: &NarrativeMediaBundleManifest,
    include_unregistered_lines: bool,
) -> Vec<InspectedLineMeta> {
    let mut lines: BTreeMap<String, InspectedLineMeta> = BTreeMap::new();
    for (line_key, spec) in &manifest.lines {
        lines.insert(
            line_key.clone(),
            InspectedLineMeta {
                line_key: line_key.clone(),
                scene_id: spec.scene_id.clone(),
                speaker_id: spec.speaker_id.clone(),
                require_voiceover: spec.require_voiceover,
                require_subtitle: spec.require_subtitle,
                is_unregistered_line: false,
            },
        );
    }
    if include_unregistered_lines || manifest.lines.is_empty() {
        for line_key in manifest.bindings.keys() {
            if lines.contains_key(line_key) {
                continue;
            }
            lines.insert(
                line_key.clone(),
                InspectedLineMeta {
                    line_key: line_key.clone(),
                    scene_id: String::from(UNREGISTERED_SCENE_ID),
                    speaker_id: None,
                    require_voiceover: true,
                    require_subtitle: true,
                    is_unregistered_line: !manifest.lines.is_empty(),
                },
            );
        }
    }
    lines.into_values().collect()
}

fn resolve_audited_locales(
    manifest: &NarrativeMediaBundleManifest,
    options: &NarrativeAuditOptions,
    audit_report: Option<&NarrativeMediaAuditReport>,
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
        locales.insert(manifest.default_locale.clone());
        for loc_map in manifest.bindings.values() {
            for loc in loc_map.keys() {
                locales.insert(loc.clone());
            }
        }
    }
    Ok(locales.into_iter().collect())
}

fn inspect_slot_integrity(
    line_key: &str,
    scene_id: &str,
    locale_tag: &str,
    slot: &NarrativeMediaSlot,
    alerts: &mut Vec<NarrativeMediaAlert>,
    seen_keys: &mut BTreeSet<String>,
) {
    let mut seen_mounts = BTreeSet::new();
    for (layer_idx, entry) in std::iter::once(&slot.active)
        .chain(slot.override_chain.iter())
        .enumerate()
    {
        if entry.line_key != line_key || entry.locale_tag != locale_tag {
            push_unique_alert(
                alerts,
                seen_keys,
                NarrativeMediaAlert {
                    alert_id: format!(
                        "{}:{line_key}:{locale_tag}:mismatch:{layer_idx}",
                        NarrativeMediaAlertKind::DuplicateOrNonCanonicalTrack.as_str()
                    ),
                    severity: NarrativeMediaPanelSeverity::Error,
                    kind: NarrativeMediaAlertKind::DuplicateOrNonCanonicalTrack,
                    is_blocking: true,
                    is_fallback: false,
                    scene_id: Some(scene_id.to_owned()),
                    line_key: Some(line_key.to_owned()),
                    locale_tag: Some(locale_tag.to_owned()),
                    asset_path: entry.voiceover_audio_path.clone(),
                    mount_id: Some(entry.origin.mount_id.clone()),
                    contenders: Vec::new(),
                    message: format!(
                        "binding entry `{}`[{}] mismatches slot key `{line_key}`[{locale_tag}]",
                        entry.line_key, entry.locale_tag
                    ),
                },
            );
        }

        if !seen_mounts.insert(entry.origin.mount_id.clone()) {
            push_unique_alert(
                alerts,
                seen_keys,
                NarrativeMediaAlert {
                    alert_id: format!(
                        "{}:{line_key}:{locale_tag}:dup:{}",
                        NarrativeMediaAlertKind::DuplicateOrNonCanonicalTrack.as_str(),
                        entry.origin.mount_id
                    ),
                    severity: NarrativeMediaPanelSeverity::Error,
                    kind: NarrativeMediaAlertKind::DuplicateOrNonCanonicalTrack,
                    is_blocking: true,
                    is_fallback: false,
                    scene_id: Some(scene_id.to_owned()),
                    line_key: Some(line_key.to_owned()),
                    locale_tag: Some(locale_tag.to_owned()),
                    asset_path: entry.voiceover_audio_path.clone(),
                    mount_id: Some(entry.origin.mount_id.clone()),
                    contenders: Vec::new(),
                    message: format!(
                        "duplicate mount `{}` inside narrative slot `{line_key}`[{locale_tag}]",
                        entry.origin.mount_id
                    ),
                },
            );
        }

        match (&entry.voiceover_audio_path, &entry.voiceover_blake3_hex) {
            (Some(path), Some(digest)) => {
                match validate_narrative_virtual_path(path) {
                    Ok(norm) if norm == *path => {}
                    Ok(norm) => {
                        push_unique_alert(
                            alerts,
                            seen_keys,
                            NarrativeMediaAlert {
                                alert_id: format!(
                                    "{}:{line_key}:{locale_tag}:path:{layer_idx}",
                                    NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                                ),
                                severity: NarrativeMediaPanelSeverity::Critical,
                                kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                                is_blocking: true,
                                is_fallback: false,
                                scene_id: Some(scene_id.to_owned()),
                                line_key: Some(line_key.to_owned()),
                                locale_tag: Some(locale_tag.to_owned()),
                                asset_path: Some(path.clone()),
                                mount_id: Some(entry.origin.mount_id.clone()),
                                contenders: Vec::new(),
                                message: format!(
                                    "voiceover path `{path}` is not canonical (expected `{norm}`)"
                                ),
                            },
                        );
                    }
                    Err(err) => {
                        push_unique_alert(
                            alerts,
                            seen_keys,
                            NarrativeMediaAlert {
                                alert_id: format!(
                                    "{}:{line_key}:{locale_tag}:path:{layer_idx}",
                                    NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                                ),
                                severity: NarrativeMediaPanelSeverity::Critical,
                                kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                                is_blocking: true,
                                is_fallback: false,
                                scene_id: Some(scene_id.to_owned()),
                                line_key: Some(line_key.to_owned()),
                                locale_tag: Some(locale_tag.to_owned()),
                                asset_path: Some(path.clone()),
                                mount_id: Some(entry.origin.mount_id.clone()),
                                contenders: Vec::new(),
                                message: err.to_string(),
                            },
                        );
                    }
                }
                if !is_valid_hex_digest(digest) {
                    push_unique_alert(
                        alerts,
                        seen_keys,
                        NarrativeMediaAlert {
                            alert_id: format!(
                                "{}:{line_key}:{locale_tag}:digest:{layer_idx}",
                                NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                            ),
                            severity: NarrativeMediaPanelSeverity::Critical,
                            kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                            is_blocking: true,
                            is_fallback: false,
                            scene_id: Some(scene_id.to_owned()),
                            line_key: Some(line_key.to_owned()),
                            locale_tag: Some(locale_tag.to_owned()),
                            asset_path: Some(path.clone()),
                            mount_id: Some(entry.origin.mount_id.clone()),
                            contenders: Vec::new(),
                            message: format!(
                                "invalid voiceover BLAKE3 hex digest `{digest}` for `{line_key}`[{locale_tag}]"
                            ),
                        },
                    );
                }
            }
            (Some(path), None) => {
                push_unique_alert(
                    alerts,
                    seen_keys,
                    NarrativeMediaAlert {
                        alert_id: format!(
                            "{}:{line_key}:{locale_tag}:missing_digest:{layer_idx}",
                            NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                        ),
                        severity: NarrativeMediaPanelSeverity::Critical,
                        kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                        is_blocking: true,
                        is_fallback: false,
                        scene_id: Some(scene_id.to_owned()),
                        line_key: Some(line_key.to_owned()),
                        locale_tag: Some(locale_tag.to_owned()),
                        asset_path: Some(path.clone()),
                        mount_id: Some(entry.origin.mount_id.clone()),
                        contenders: Vec::new(),
                        message: format!(
                            "voiceover `{path}` is missing required BLAKE3 digest in `{line_key}`[{locale_tag}]"
                        ),
                    },
                );
            }
            (None, Some(digest)) => {
                push_unique_alert(
                    alerts,
                    seen_keys,
                    NarrativeMediaAlert {
                        alert_id: format!(
                            "{}:{line_key}:{locale_tag}:dangling_digest:{layer_idx}",
                            NarrativeMediaAlertKind::InvalidPathOrDigest.as_str()
                        ),
                        severity: NarrativeMediaPanelSeverity::Critical,
                        kind: NarrativeMediaAlertKind::InvalidPathOrDigest,
                        is_blocking: true,
                        is_fallback: false,
                        scene_id: Some(scene_id.to_owned()),
                        line_key: Some(line_key.to_owned()),
                        locale_tag: Some(locale_tag.to_owned()),
                        asset_path: None,
                        mount_id: Some(entry.origin.mount_id.clone()),
                        contenders: Vec::new(),
                        message: format!(
                            "dangling voiceover BLAKE3 digest `{digest}` without audio path in `{line_key}`[{locale_tag}]"
                        ),
                    },
                );
            }
            (None, None) => {}
        }
    }
}

fn project_audit_finding(
    manifest: &NarrativeMediaBundleManifest,
    finding: &NarrativeAuditFinding,
    base_id_counts: &mut BTreeMap<String, usize>,
) -> NarrativeMediaAlert {
    let kind = map_audit_finding_kind(finding.kind);
    let severity = NarrativeMediaPanelSeverity::from_audit_severity(finding.severity);
    let scene_id = finding.line_key.as_deref().map(|key| {
        manifest
            .lines
            .get(key)
            .map(|spec| spec.scene_id.clone())
            .unwrap_or_else(|| String::from(UNREGISTERED_SCENE_ID))
    });

    let (mount_id, contenders) =
        if finding.kind == NarrativeAuditFindingKind::SamePriorityModConflict {
            let slot_conflict = finding
                .line_key
                .as_deref()
                .zip(finding.locale_tag.as_deref())
                .and_then(|(line, loc)| {
                    manifest
                        .bindings
                        .get(line)
                        .and_then(|locales| locales.get(loc))
                        .and_then(|slot| slot.same_priority_conflict.as_ref())
                });
            match slot_conflict {
                Some(conflict) => {
                    let mut c = conflict.same_priority_contenders.clone();
                    c.sort();
                    c.dedup();
                    (Some(conflict.winner.mount_id.clone()), c)
                }
                None => (None, Vec::new()),
            }
        } else {
            (None, Vec::new())
        };

    let base_id = format!(
        "{}:{}:{}:{}",
        kind.as_str(),
        finding.line_key.as_deref().unwrap_or("-"),
        finding.locale_tag.as_deref().unwrap_or("-"),
        finding.asset_path.as_deref().unwrap_or("-")
    );
    let seq = base_id_counts.entry(base_id.clone()).or_insert(0);
    *seq += 1;
    let alert_id = if *seq == 1 {
        base_id
    } else {
        format!("{base_id}#{seq}")
    };

    NarrativeMediaAlert {
        alert_id,
        severity,
        kind,
        is_blocking: severity.is_blocking(),
        is_fallback: kind.is_fallback_issue(),
        scene_id,
        line_key: finding.line_key.clone(),
        locale_tag: finding.locale_tag.clone(),
        asset_path: finding.asset_path.clone(),
        mount_id,
        contenders,
        message: finding.detail.clone(),
    }
}

const fn map_audit_finding_kind(kind: NarrativeAuditFindingKind) -> NarrativeMediaAlertKind {
    match kind {
        NarrativeAuditFindingKind::MissingVoiceoverBinding => {
            NarrativeMediaAlertKind::MissingVoiceoverBinding
        }
        NarrativeAuditFindingKind::MissingSubtitleBinding => {
            NarrativeMediaAlertKind::MissingSubtitleBinding
        }
        NarrativeAuditFindingKind::DefaultLocaleFallbackOnly => {
            NarrativeMediaAlertKind::DefaultLocaleFallback
        }
        NarrativeAuditFindingKind::SamePriorityModConflict => {
            NarrativeMediaAlertKind::SamePriorityLayerConflict
        }
        NarrativeAuditFindingKind::UnregisteredLineBinding => {
            NarrativeMediaAlertKind::UnregisteredLineTrack
        }
        NarrativeAuditFindingKind::MissingAudioAsset => NarrativeMediaAlertKind::MissingAudioAsset,
        NarrativeAuditFindingKind::OrphanAudioAsset => NarrativeMediaAlertKind::OrphanAudioAsset,
        NarrativeAuditFindingKind::TimecodeNonMonotonic => {
            NarrativeMediaAlertKind::TimecodeOverlapOrNonMonotonic
        }
        NarrativeAuditFindingKind::TimecodeOutOfBounds => {
            NarrativeMediaAlertKind::TimecodeOutOfBounds
        }
        NarrativeAuditFindingKind::InvalidCueRange => NarrativeMediaAlertKind::InvalidCueRange,
    }
}

fn project_override_layer_entry(
    entry: &NarrativeMediaBindingEntry,
) -> NarrativeMediaOverrideLayerEntry {
    NarrativeMediaOverrideLayerEntry {
        mount_id: entry.origin.mount_id.clone(),
        tier_label: String::from(tier_label(entry.origin.tier)),
        tier_priority: tier_priority(entry.origin.tier),
        priority: entry.origin.priority,
        voiceover_audio_path: entry.voiceover_audio_path.clone(),
        voiceover_blake3_hex: entry.voiceover_blake3_hex.clone(),
        voiceover_byte_size: entry.voiceover_byte_size,
        voiceover_duration_ms: entry.voiceover_duration_ms,
        subtitle_key: entry.subtitle_key.clone(),
        subtitle_cue_count: entry.subtitle_cues.len(),
        lip_sync_cue_count: entry.lip_sync_cues.len(),
    }
}

fn push_unique_alert(
    alerts: &mut Vec<NarrativeMediaAlert>,
    seen_keys: &mut BTreeSet<String>,
    alert: NarrativeMediaAlert,
) {
    if seen_keys.insert(alert.alert_id.clone()) {
        alerts.push(alert);
    }
}

fn row_matches_track_keyword(row: &NarrativeMediaTrackRow, kw: &str) -> bool {
    if row.line_key.to_ascii_lowercase().contains(kw) {
        return true;
    }
    if row
        .speaker_id
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains(kw))
    {
        return true;
    }
    if row
        .voiceover_audio_path
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains(kw))
    {
        return true;
    }
    if row
        .subtitle_key
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains(kw))
    {
        return true;
    }
    if row
        .voiceover_origin
        .as_ref()
        .is_some_and(|o| o.mount_id.to_ascii_lowercase().contains(kw))
    {
        return true;
    }
    if row
        .subtitle_origin
        .as_ref()
        .is_some_and(|o| o.mount_id.to_ascii_lowercase().contains(kw))
    {
        return true;
    }
    row.override_chain
        .iter()
        .any(|layer| layer.mount_id.to_ascii_lowercase().contains(kw))
}

fn compute_track_permille(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        1000
    } else {
        u32::from(compute_coverage_permille(
            numerator as u64,
            denominator as u64,
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_combined_track_health_permille(
    vo_required: usize,
    vo_exact: usize,
    vo_chain_fb: usize,
    vo_default_fb: usize,
    sub_required: usize,
    sub_exact: usize,
    sub_chain_fb: usize,
    sub_default_fb: usize,
) -> u32 {
    let total_required = vo_required.saturating_add(sub_required);
    if total_required == 0 {
        return 1000;
    }
    let exact_total = vo_exact.saturating_add(sub_exact);
    let chain_fb_total = vo_chain_fb.saturating_add(sub_chain_fb);
    let default_fb_total = vo_default_fb.saturating_add(sub_default_fb);
    let weighted = (exact_total as u64)
        .saturating_mul(1000)
        .saturating_add((chain_fb_total as u64).saturating_mul(750))
        .saturating_add((default_fb_total as u64).saturating_mul(400));
    ((weighted / (total_required as u64)) as u32).min(1000)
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

fn row_max_fallback_depth(row: &NarrativeMediaTrackRow) -> usize {
    if row.voiceover_status.is_missing() || row.subtitle_status.is_missing() {
        return usize::MAX;
    }
    let vo_d = row.voiceover_fallback_depth.unwrap_or(0);
    let sub_d = row.subtitle_fallback_depth.unwrap_or(0);
    let spec_d = usize::from(row.subtitle_used_spec_default);
    vo_d.max(sub_d).max(spec_d)
}

fn sort_rows(rows: &mut [NarrativeMediaTrackRow], order: NarrativeMediaSortOrder) {
    rows.sort_by(|a, b| match order {
        NarrativeMediaSortOrder::SceneThenLineAscending => a
            .scene_id
            .cmp(&b.scene_id)
            .then_with(|| a.line_key.cmp(&b.line_key))
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        NarrativeMediaSortOrder::LineKeyAscending => a
            .line_key
            .cmp(&b.line_key)
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        NarrativeMediaSortOrder::LocaleAscending => a
            .requested_locale
            .cmp(&b.requested_locale)
            .then_with(|| a.scene_id.cmp(&b.scene_id))
            .then_with(|| a.line_key.cmp(&b.line_key)),
        NarrativeMediaSortOrder::SeverityDescending => {
            let sev_a = a.highest_alert_severity.map_or(0, |s| s.rank() + 1);
            let sev_b = b.highest_alert_severity.map_or(0, |s| s.rank() + 1);
            let track_rank_a = a.voiceover_status.rank().max(a.subtitle_status.rank());
            let track_rank_b = b.voiceover_status.rank().max(b.subtitle_status.rank());
            sev_b
                .cmp(&sev_a)
                .then_with(|| b.is_blocking.cmp(&a.is_blocking))
                .then_with(|| track_rank_b.cmp(&track_rank_a))
                .then_with(|| a.scene_id.cmp(&b.scene_id))
                .then_with(|| a.line_key.cmp(&b.line_key))
                .then_with(|| a.requested_locale.cmp(&b.requested_locale))
        }
        NarrativeMediaSortOrder::FallbackDepthDescending => row_max_fallback_depth(b)
            .cmp(&row_max_fallback_depth(a))
            .then_with(|| a.scene_id.cmp(&b.scene_id))
            .then_with(|| a.line_key.cmp(&b.line_key))
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
        NarrativeMediaSortOrder::DurationDescending => b
            .voiceover_duration_ms
            .cmp(&a.voiceover_duration_ms)
            .then_with(|| a.scene_id.cmp(&b.scene_id))
            .then_with(|| a.line_key.cmp(&b.line_key))
            .then_with(|| a.requested_locale.cmp(&b.requested_locale)),
    });
}

fn sort_alerts(alerts: &mut [NarrativeMediaAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.tag().cmp(&b.kind.tag()))
            .then_with(|| a.scene_id.cmp(&b.scene_id))
            .then_with(|| a.line_key.cmp(&b.line_key))
            .then_with(|| a.locale_tag.cmp(&b.locale_tag))
            .then_with(|| a.alert_id.cmp(&b.alert_id))
            .then_with(|| a.message.cmp(&b.message))
            .then_with(|| Ordering::Equal)
    });
}

fn encode_snapshot_canonical_bytes_into(
    snapshot: &NarrativeMediaBundlePanelSnapshot,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(NARRATIVE_MEDIA_BUNDLE_PANEL_DIGEST_DOMAIN);
    encode_u32(out, snapshot.schema_version);
    encode_opt_str(out, snapshot.bundle_label.as_deref());
    encode_u32(out, snapshot.manifest_schema_version);
    encode_str(out, &snapshot.manifest_digest_blake3);
    encode_bool(out, snapshot.manifest_self_digest_valid);
    encode_opt_str(out, snapshot.audit_report_digest_blake3.as_deref());
    encode_opt_bool(out, snapshot.audit_report_self_digest_valid);
    encode_str(out, &snapshot.default_locale);
    encode_str(out, snapshot.policy.as_str());

    encode_len(out, snapshot.audited_locales.len());
    for loc in &snapshot.audited_locales {
        encode_str(out, loc);
    }

    encode_len(out, snapshot.locale_summaries.len());
    for ls in &snapshot.locale_summaries {
        encode_str(out, &ls.locale_tag);
        encode_len(out, ls.total_lines);
        encode_len(out, ls.voiceover_required_lines);
        encode_len(out, ls.voiceover_exact_hits);
        encode_len(out, ls.voiceover_fallbacks);
        encode_len(out, ls.voiceover_default_fallbacks);
        encode_len(out, ls.voiceover_missing);
        encode_u32(out, ls.voiceover_exact_coverage_permille);
        encode_u32(out, ls.voiceover_resolved_coverage_permille);
        encode_len(out, ls.subtitle_required_lines);
        encode_len(out, ls.subtitle_exact_hits);
        encode_len(out, ls.subtitle_fallbacks);
        encode_len(out, ls.subtitle_default_fallbacks);
        encode_len(out, ls.subtitle_missing);
        encode_u32(out, ls.subtitle_exact_coverage_permille);
        encode_u32(out, ls.subtitle_resolved_coverage_permille);
        encode_u64(out, ls.total_voiceover_bytes);
        encode_u64(out, ls.total_voiceover_duration_ms);
        encode_len(out, ls.total_subtitle_cues);
        encode_len(out, ls.total_lip_sync_cues);
        encode_len(out, ls.conflict_count);
        encode_len(out, ls.timecode_error_count);
        encode_len(out, ls.blocking_row_count);
        encode_u32(out, ls.health_score_permille);
    }

    encode_len(out, snapshot.scene_summaries.len());
    for ss in &snapshot.scene_summaries {
        encode_str(out, &ss.scene_id);
        encode_len(out, ss.line_count);
        encode_len(out, ss.displayed_row_count);
        encode_len(out, ss.voiceover_exact_hits);
        encode_len(out, ss.voiceover_fallbacks);
        encode_len(out, ss.voiceover_missing);
        encode_u32(out, ss.voiceover_exact_coverage_permille);
        encode_u32(out, ss.voiceover_resolved_coverage_permille);
        encode_len(out, ss.subtitle_exact_hits);
        encode_len(out, ss.subtitle_fallbacks);
        encode_len(out, ss.subtitle_missing);
        encode_u32(out, ss.subtitle_exact_coverage_permille);
        encode_u32(out, ss.subtitle_resolved_coverage_permille);
        encode_u64(out, ss.total_voiceover_bytes);
        encode_u64(out, ss.total_voiceover_duration_ms);
        encode_len(out, ss.total_subtitle_cues);
        encode_len(out, ss.total_lip_sync_cues);
        encode_len(out, ss.blocking_row_count);
        encode_u32(out, ss.health_score_permille);
    }

    encode_len(out, snapshot.rows.len());
    for row in &snapshot.rows {
        encode_str(out, &row.line_key);
        encode_str(out, &row.scene_id);
        encode_opt_str(out, row.speaker_id.as_deref());
        encode_str(out, &row.requested_locale);
        encode_len(out, row.requested_chain.len());
        for hop in &row.requested_chain {
            encode_str(out, hop);
        }
        encode_bool(out, row.require_voiceover);
        encode_bool(out, row.require_subtitle);
        encode_bool(out, row.is_unregistered_line);
        out.push(row.voiceover_status.tag());
        encode_opt_str(out, row.voiceover_matched_locale.as_deref());
        encode_opt_usize(out, row.voiceover_fallback_depth);
        encode_bool(out, row.voiceover_hit_default_locale);
        encode_opt_str(out, row.voiceover_audio_path.as_deref());
        encode_opt_str(out, row.voiceover_blake3_hex.as_deref());
        encode_u64(out, row.voiceover_byte_size);
        encode_u32(out, row.voiceover_duration_ms);
        encode_opt_origin(out, row.voiceover_origin.as_ref());
        encode_len(out, row.lip_sync_cue_count);
        out.push(row.subtitle_status.tag());
        encode_opt_str(out, row.subtitle_matched_locale.as_deref());
        encode_opt_usize(out, row.subtitle_fallback_depth);
        encode_bool(out, row.subtitle_hit_default_locale);
        encode_bool(out, row.subtitle_used_spec_default);
        encode_opt_str(out, row.subtitle_key.as_deref());
        encode_opt_origin(out, row.subtitle_origin.as_ref());
        encode_len(out, row.subtitle_cue_count);
        encode_len(out, row.override_count);
        encode_len(out, row.override_chain.len());
        for layer in &row.override_chain {
            encode_str(out, &layer.mount_id);
            encode_str(out, &layer.tier_label);
            encode_i32(out, layer.tier_priority);
            encode_i32(out, layer.priority);
            encode_opt_str(out, layer.voiceover_audio_path.as_deref());
            encode_opt_str(out, layer.voiceover_blake3_hex.as_deref());
            encode_u64(out, layer.voiceover_byte_size);
            encode_u32(out, layer.voiceover_duration_ms);
            encode_opt_str(out, layer.subtitle_key.as_deref());
            encode_len(out, layer.subtitle_cue_count);
            encode_len(out, layer.lip_sync_cue_count);
        }
        encode_bool(out, row.has_same_priority_conflict);
        encode_len(out, row.conflict_contenders.len());
        for contender in &row.conflict_contenders {
            encode_str(out, contender);
        }
        encode_len(out, row.timecode_error_count);
        encode_bool(out, row.used_any_fallback);
        encode_bool(out, row.is_blocking);
        encode_opt_u8(
            out,
            row.highest_alert_severity
                .map(NarrativeMediaPanelSeverity::tag),
        );
        encode_len(out, row.alert_count);
        encode_opt_str(out, row.resolution_digest_blake3.as_deref());
    }

    encode_len(out, snapshot.alerts.len());
    for alert in &snapshot.alerts {
        encode_str(out, &alert.alert_id);
        out.push(alert.severity.tag());
        out.push(alert.kind.tag());
        encode_bool(out, alert.is_blocking);
        encode_bool(out, alert.is_fallback);
        encode_opt_str(out, alert.scene_id.as_deref());
        encode_opt_str(out, alert.line_key.as_deref());
        encode_opt_str(out, alert.locale_tag.as_deref());
        encode_opt_str(out, alert.asset_path.as_deref());
        encode_opt_str(out, alert.mount_id.as_deref());
        encode_len(out, alert.contenders.len());
        for contender in &alert.contenders {
            encode_str(out, contender);
        }
        encode_str(out, &alert.message);
    }

    let s = &snapshot.summary;
    encode_len(out, s.manifest_registered_line_count);
    encode_len(out, s.manifest_unregistered_line_count);
    encode_len(out, s.manifest_known_audio_asset_count);
    encode_len(out, s.manifest_orphan_audio_asset_count);
    encode_len(out, s.manifest_same_priority_conflict_count);
    encode_len(out, s.audited_locale_count);
    encode_len(out, s.scene_count);
    encode_len(out, s.total_displayed_rows);
    encode_len(out, s.voiceover_exact_hit_count);
    encode_len(out, s.voiceover_fallback_count);
    encode_len(out, s.voiceover_default_fallback_count);
    encode_len(out, s.voiceover_missing_count);
    encode_u32(out, s.voiceover_exact_coverage_permille);
    encode_u32(out, s.voiceover_resolved_coverage_permille);
    encode_len(out, s.subtitle_exact_hit_count);
    encode_len(out, s.subtitle_fallback_count);
    encode_len(out, s.subtitle_default_fallback_count);
    encode_len(out, s.subtitle_missing_count);
    encode_u32(out, s.subtitle_exact_coverage_permille);
    encode_u32(out, s.subtitle_resolved_coverage_permille);
    encode_u64(out, s.total_voiceover_bytes);
    encode_u64(out, s.total_voiceover_duration_ms);
    encode_len(out, s.total_subtitle_cues);
    encode_len(out, s.total_lip_sync_cues);
    encode_len(out, s.fallback_row_count);
    encode_len(out, s.conflict_row_count);
    encode_len(out, s.timecode_error_count);
    encode_len(out, s.blocking_row_count);
    encode_len(out, s.total_alert_count);
    encode_len(out, s.blocking_alert_count);
    encode_str_usize_map(out, &s.severity_counts);
    encode_str_usize_map(out, &s.alert_kind_counts);
    encode_str_usize_map(out, &s.scene_row_counts);
    encode_opt_u8(
        out,
        s.highest_severity.map(NarrativeMediaPanelSeverity::tag),
    );
    encode_u32(out, s.health_score_permille);
    out.push(s.health_status.tag());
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

fn encode_i32(out: &mut Vec<u8>, value: i32) {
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

fn encode_opt_usize(out: &mut Vec<u8>, value: Option<usize>) {
    match value {
        Some(v) => {
            out.push(1);
            encode_len(out, v);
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

fn encode_str_usize_map(out: &mut Vec<u8>, map: &BTreeMap<String, usize>) {
    encode_len(out, map.len());
    for (k, &v) in map {
        encode_str(out, k);
        encode_len(out, v);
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
