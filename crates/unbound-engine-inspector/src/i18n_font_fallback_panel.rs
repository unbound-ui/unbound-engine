//! Deterministic multi-language font fallback chain and glyph coverage inspection panel (Spec #297).
//!
//! Projects versioned multi-language font fallback policies, ordered fallback chains, pure-integer
//! basis-point glyph coverage (`0..=10_000` bps), missing-glyph/tofu alert severities, two-layer
//! domain-separated BLAKE3 integrity verification (`policy_blake3_hex` + `content_blake3_hex`), and
//! quarantine recovery records into a strongly-typed [`I18nFontFallbackPanelSnapshot`].
//!
//! Fully decoupled from `debug-overlay` (zero wall-clock time, zero floats, `BTreeMap`/`BTreeSet`
//! deterministic ordering, canonical LF-only RON/JSON export with `*_into(&mut String)` buffer reuse,
//! tamper-resistant deserialization, and one-click read-only diagnostic text summary).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Schema version for serialized [`I18nFontFallbackPanelSnapshot`] documents.
pub const I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`I18nFontFallbackPanelSnapshot`] BLAKE3 state digests.
pub const I18N_FONT_FALLBACK_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-font-fallback-panel:v1\0";

/// Domain separation prefix for [`I18nFontFallbackVersionDiff`] BLAKE3 digests.
pub const I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-font-fallback-diff:v1\0";

/// Pure-integer basis-point scale for glyph coverage (`10_000` bps = 100.00%).
pub const I18N_FONT_FALLBACK_PANEL_BPS_SCALE: u32 = 10_000;

/// Multi-language script profile classification (decoupled mirror of persist script profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackScriptProfile {
    /// Latin script family.
    Latin,
    /// CJK Unified Ideographs, Kana, and Hangul.
    Cjk,
    /// Right-to-left scripts (Arabic, Hebrew, etc.).
    Rtl,
    /// Color/monochrome Emoji symbols.
    Emoji,
    /// Cyrillic script family.
    Cyrillic,
    /// Devanagari and South Asian scripts.
    Devanagari,
    /// Mathematical and technical symbols.
    Symbol,
}

impl I18nFontFallbackScriptProfile {
    /// Returns the canonical lowercase label for this script profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::Cjk => "cjk",
            Self::Rtl => "rtl",
            Self::Emoji => "emoji",
            Self::Cyrillic => "cyrillic",
            Self::Devanagari => "devanagari",
            Self::Symbol => "symbol",
        }
    }

    /// Returns a deterministic numeric rank (`0..=6`) for hashing and sorting.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Latin => 0,
            Self::Cjk => 1,
            Self::Rtl => 2,
            Self::Emoji => 3,
            Self::Cyrillic => 4,
            Self::Devanagari => 5,
            Self::Symbol => 6,
        }
    }
}

/// Role of a font entry within a locale's ordered fallback chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackRoleView {
    /// Preferred primary font for the locale.
    Primary,
    /// Secondary fallback font for same-script or cross-script coverage.
    ScriptFallback,
    /// Dedicated Emoji fallback font.
    EmojiFallback,
    /// Last-resort catch-all fallback font.
    LastResort,
}

impl I18nFontFallbackRoleView {
    /// Returns the canonical snake_case label for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ScriptFallback => "script_fallback",
            Self::EmojiFallback => "emoji_fallback",
            Self::LastResort => "last_resort",
        }
    }

    /// Returns a deterministic numeric rank (`0..=3`) for hashing and sorting.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Primary => 0,
            Self::ScriptFallback => 1,
            Self::EmojiFallback => 2,
            Self::LastResort => 3,
        }
    }
}

/// Glyph coverage status classification for a `(locale_tag, script_profile)` diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontGlyphCoverageStatus {
    /// All required codepoints are covered (`missing_codepoints == 0`).
    Full,
    /// Some non-critical codepoints are missing (tofu risk / degraded coverage).
    Degraded,
    /// Required codepoints are missing or coverage fell below acceptable baseline.
    MissingRequired,
}

impl I18nFontGlyphCoverageStatus {
    /// Returns the canonical snake_case label for this coverage status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Degraded => "degraded",
            Self::MissingRequired => "missing_required",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Full .. `2` = MissingRequired).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Degraded => 1,
            Self::MissingRequired => 2,
        }
    }
}

/// Diagnostic alert severity for font fallback chain & glyph coverage inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackSeverity {
    /// Informational observation (for example, sequence gap or cleaned temp files).
    Info,
    /// Non-blocking warning (for example, degraded tofu risk, backup recovery, or coverage regression).
    Warning,
    /// Structural error (for example, coverage below threshold, empty fallback chain, or quarantined file).
    Error,
    /// Critical integrity or rendering hazard (for example, missing required glyphs or digest tampering).
    Critical,
}

impl I18nFontFallbackSeverity {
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

/// Overall health status for the font fallback inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackHealthStatus {
    /// Active snapshot intact, all digests verified, zero missing glyphs, zero blocking alerts.
    Healthy,
    /// Usable state with non-blocking warnings (for example, tofu risk, backup recovery, or regression).
    Degraded,
    /// Blocking integrity, quarantine, empty chain, threshold breach, or missing-required-glyph hazards.
    Unhealthy,
}

impl I18nFontFallbackHealthStatus {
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

/// Source used to recover or load the active font fallback policy snapshot.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nFontFallbackRecoverySourceView {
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

impl I18nFontFallbackRecoverySourceView {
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

/// Diff change kind for locale font policies and glyph coverage diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackDiffKindView {
    /// Item was added in the target snapshot.
    Added,
    /// Item was removed in the target snapshot.
    Removed,
    /// Item existed in both snapshots with changed chain, parameters, or coverage metrics.
    Modified,
}

impl I18nFontFallbackDiffKindView {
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

/// Direction of an alert severity transition between two compared snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackAlertTransitionKind {
    /// Alert newly appeared or increased in severity in the target snapshot.
    Escalated,
    /// Alert disappeared or decreased in severity in the target snapshot.
    DeEscalated,
}

impl I18nFontFallbackAlertTransitionKind {
    /// Returns the canonical snake_case label for this transition kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Escalated => "escalated",
            Self::DeEscalated => "de_escalated",
        }
    }

    /// Returns a deterministic numeric rank (`1` = Escalated, `2` = DeEscalated).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Escalated => 1,
            Self::DeEscalated => 2,
        }
    }
}

/// Classification of diagnostic alerts emitted by the font fallback inspection panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontFallbackAlertKind {
    /// Required glyphs are missing for a `(locale, script)` pair (severe tofu hazard).
    MissingRequiredGlyphs,
    /// Locale glyph coverage fell below `min_acceptable_coverage_bps`.
    CoverageBelowThreshold,
    /// Non-required glyphs are missing (tofu fallback risk).
    TofuGlyphDegraded,
    /// Locale policy has an empty fallback chain.
    EmptyFallbackChain,
    /// Snapshot policy-layer BLAKE3 digest verification failed (tamper hazard).
    PolicyDigestMismatch,
    /// Snapshot document-layer BLAKE3 digest verification failed (tamper hazard).
    ContentDigestMismatch,
    /// One or more corrupted or tampered files were isolated into `quarantine/`.
    QuarantinedCorruptedFile,
    /// Active snapshot was corrupted with no valid backup or history; degraded to empty.
    ActiveDegradedToEmpty,
    /// Active snapshot had to be recovered from a `.bak` backup file.
    ActiveRecoveredFromBackup,
    /// Active snapshot had to be recovered from the latest valid history snapshot.
    ActiveRecoveredFromHistory,
    /// No active snapshot is currently set while history exists.
    ActiveSnapshotMissing,
    /// Configured `active_seq` does not match any snapshot present in the history list.
    ActiveSequenceNotInHistory,
    /// Duplicate `snapshot_seq` entries were detected in the input stream.
    DuplicateSnapshotSequence,
    /// Non-contiguous logical sequence gap was observed between adjacent retained snapshots.
    SequenceGapDetected,
    /// Compared versions show a glyph coverage regression (`coverage_bps_delta < 0`).
    CoverageRegression,
    /// Compared versions changed the policy's `default_locale`.
    DefaultLocaleChanged,
    /// Stale `.tmp` or `.bak` artifacts were cleaned during recovery.
    TempFilesCleaned,
}

impl I18nFontFallbackAlertKind {
    /// Returns the canonical snake_case label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingRequiredGlyphs => "missing_required_glyphs",
            Self::CoverageBelowThreshold => "coverage_below_threshold",
            Self::TofuGlyphDegraded => "tofu_glyph_degraded",
            Self::EmptyFallbackChain => "empty_fallback_chain",
            Self::PolicyDigestMismatch => "policy_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::QuarantinedCorruptedFile => "quarantined_corrupted_file",
            Self::ActiveDegradedToEmpty => "active_degraded_to_empty",
            Self::ActiveRecoveredFromBackup => "active_recovered_from_backup",
            Self::ActiveRecoveredFromHistory => "active_recovered_from_history",
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::ActiveSequenceNotInHistory => "active_sequence_not_in_history",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::SequenceGapDetected => "sequence_gap_detected",
            Self::CoverageRegression => "coverage_regression",
            Self::DefaultLocaleChanged => "default_locale_changed",
            Self::TempFilesCleaned => "temp_files_cleaned",
        }
    }

    /// Returns a deterministic numeric rank (`0..=16`) for sorting and hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::MissingRequiredGlyphs => 0,
            Self::CoverageBelowThreshold => 1,
            Self::TofuGlyphDegraded => 2,
            Self::EmptyFallbackChain => 3,
            Self::PolicyDigestMismatch => 4,
            Self::ContentDigestMismatch => 5,
            Self::QuarantinedCorruptedFile => 6,
            Self::ActiveDegradedToEmpty => 7,
            Self::ActiveRecoveredFromBackup => 8,
            Self::ActiveRecoveredFromHistory => 9,
            Self::ActiveSnapshotMissing => 10,
            Self::ActiveSequenceNotInHistory => 11,
            Self::DuplicateSnapshotSequence => 12,
            Self::SequenceGapDetected => 13,
            Self::CoverageRegression => 14,
            Self::DefaultLocaleChanged => 15,
            Self::TempFilesCleaned => 16,
        }
    }
}

/// Maps an [`I18nFontFallbackAlertKind`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_font_fallback_alert_severity(
    kind: I18nFontFallbackAlertKind,
) -> I18nFontFallbackSeverity {
    match kind {
        I18nFontFallbackAlertKind::SequenceGapDetected
        | I18nFontFallbackAlertKind::TempFilesCleaned => I18nFontFallbackSeverity::Info,
        I18nFontFallbackAlertKind::TofuGlyphDegraded
        | I18nFontFallbackAlertKind::ActiveRecoveredFromBackup
        | I18nFontFallbackAlertKind::ActiveRecoveredFromHistory
        | I18nFontFallbackAlertKind::ActiveSnapshotMissing
        | I18nFontFallbackAlertKind::CoverageRegression
        | I18nFontFallbackAlertKind::DefaultLocaleChanged => I18nFontFallbackSeverity::Warning,
        I18nFontFallbackAlertKind::CoverageBelowThreshold
        | I18nFontFallbackAlertKind::EmptyFallbackChain
        | I18nFontFallbackAlertKind::QuarantinedCorruptedFile
        | I18nFontFallbackAlertKind::ActiveSequenceNotInHistory
        | I18nFontFallbackAlertKind::DuplicateSnapshotSequence => I18nFontFallbackSeverity::Error,
        I18nFontFallbackAlertKind::MissingRequiredGlyphs
        | I18nFontFallbackAlertKind::PolicyDigestMismatch
        | I18nFontFallbackAlertKind::ContentDigestMismatch
        | I18nFontFallbackAlertKind::ActiveDegradedToEmpty => I18nFontFallbackSeverity::Critical,
    }
}

/// Maps an [`I18nFontFallbackRecoverySourceView`] to its canonical diagnostic severity.
#[must_use]
pub const fn classify_font_fallback_recovery_severity(
    source: I18nFontFallbackRecoverySourceView,
) -> I18nFontFallbackSeverity {
    match source {
        I18nFontFallbackRecoverySourceView::PrimaryIntact
        | I18nFontFallbackRecoverySourceView::Empty => I18nFontFallbackSeverity::Info,
        I18nFontFallbackRecoverySourceView::BackupFile
        | I18nFontFallbackRecoverySourceView::LatestValidHistory => {
            I18nFontFallbackSeverity::Warning
        }
        I18nFontFallbackRecoverySourceView::DegradedToEmpty => I18nFontFallbackSeverity::Critical,
    }
}

/// Maps a glyph coverage diagnostic status and missing-codepoint count to an alert severity.
#[must_use]
pub const fn classify_glyph_coverage_severity(
    status: I18nFontGlyphCoverageStatus,
    coverage_bps: u32,
    min_acceptable_coverage_bps: u32,
    missing_codepoints: u32,
) -> I18nFontFallbackSeverity {
    if matches!(status, I18nFontGlyphCoverageStatus::MissingRequired) {
        I18nFontFallbackSeverity::Critical
    } else if coverage_bps < min_acceptable_coverage_bps {
        I18nFontFallbackSeverity::Error
    } else if matches!(status, I18nFontGlyphCoverageStatus::Degraded) || missing_codepoints > 0 {
        I18nFontFallbackSeverity::Warning
    } else {
        I18nFontFallbackSeverity::Info
    }
}

/// Deterministic sort order for snapshot rows in [`I18nFontFallbackPanelSnapshot`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nFontFallbackSortOrder {
    /// Newest logical sequence first (`snapshot_seq` descending).
    #[default]
    SequenceDesc,
    /// Oldest logical sequence first (`snapshot_seq` ascending).
    SequenceAsc,
    /// Lowest minimum glyph coverage first for QA triage, tie-broken by `snapshot_seq` descending.
    CoverageBpsAsc,
    /// Highest minimum glyph coverage first, tie-broken by `snapshot_seq` descending.
    CoverageBpsDesc,
    /// Highest total missing glyph count first, tie-broken by `snapshot_seq` descending.
    MissingGlyphsDesc,
    /// Most locales covered first, tie-broken by `snapshot_seq` descending.
    LocaleCountDesc,
    /// Longest total fallback chain entry count first, tie-broken by `snapshot_seq` descending.
    FallbackChainLenDesc,
}

impl I18nFontFallbackSortOrder {
    /// Returns the canonical snake_case label for this sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::CoverageBpsAsc => "coverage_bps_asc",
            Self::CoverageBpsDesc => "coverage_bps_desc",
            Self::MissingGlyphsDesc => "missing_glyphs_desc",
            Self::LocaleCountDesc => "locale_count_desc",
            Self::FallbackChainLenDesc => "fallback_chain_len_desc",
        }
    }

    /// Returns a deterministic numeric rank (`0..=6`) for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SequenceDesc => 0,
            Self::SequenceAsc => 1,
            Self::CoverageBpsAsc => 2,
            Self::CoverageBpsDesc => 3,
            Self::MissingGlyphsDesc => 4,
            Self::LocaleCountDesc => 5,
            Self::FallbackChainLenDesc => 6,
        }
    }
}

/// Deterministic sort order for locale policy rows within each snapshot.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nFontLocaleRowSortOrder {
    /// Lexicographical ascending by `locale_tag`.
    #[default]
    LocaleAsc,
    /// Lowest glyph coverage bps first, tie-broken by `locale_tag` ascending.
    CoverageBpsAsc,
    /// Highest glyph coverage bps first, tie-broken by `locale_tag` ascending.
    CoverageBpsDesc,
    /// Highest missing glyph count first, tie-broken by `locale_tag` ascending.
    MissingGlyphsDesc,
    /// Longest fallback chain first, tie-broken by `locale_tag` ascending.
    ChainLenDesc,
}

impl I18nFontLocaleRowSortOrder {
    /// Returns the canonical snake_case label for this locale sort order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocaleAsc => "locale_asc",
            Self::CoverageBpsAsc => "coverage_bps_asc",
            Self::CoverageBpsDesc => "coverage_bps_desc",
            Self::MissingGlyphsDesc => "missing_glyphs_desc",
            Self::ChainLenDesc => "chain_len_desc",
        }
    }

    /// Returns a deterministic numeric rank (`0..=4`) for hashing.
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::LocaleAsc => 0,
            Self::CoverageBpsAsc => 1,
            Self::CoverageBpsDesc => 2,
            Self::MissingGlyphsDesc => 3,
            Self::ChainLenDesc => 4,
        }
    }
}

/// Multi-dimensional filter and sort specification for [`I18nFontFallbackPanelSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct I18nFontFallbackFilter {
    /// Retain only snapshots/rows matching this locale tag (case-insensitive exact match).
    pub locale_filter: Option<String>,
    /// Retain only snapshots/rows containing a fallback font matching this family name (case-insensitive substring).
    pub font_family_filter: Option<String>,
    /// Retain only locale/coverage rows matching this script profile.
    pub script_profile_filter: Option<I18nFontFallbackScriptProfile>,
    /// Retain only snapshots/rows with `coverage_bps >= min_coverage_bps`.
    pub min_coverage_bps: Option<u32>,
    /// Retain only snapshots/rows with `coverage_bps <= max_coverage_bps`.
    pub max_coverage_bps: Option<u32>,
    /// Retain only alerts whose severity is at least `min_alert_severity`.
    pub min_alert_severity: Option<I18nFontFallbackSeverity>,
    /// Retain only alerts matching this alert kind.
    pub alert_kind_filter: Option<I18nFontFallbackAlertKind>,
    /// Retain only the currently active snapshot row.
    pub only_active: bool,
    /// Retain only snapshots with failed policy/content BLAKE3 verification (tampered/invalid).
    pub only_tampered: bool,
    /// Retain only snapshots/rows that have at least one missing glyph (`total_missing_codepoints > 0`).
    pub only_with_missing_glyphs: bool,
    /// Retain only snapshots when quarantine records are present (or focus quarantine view).
    pub only_quarantined: bool,
    /// Case-insensitive substring keyword query applied across snapshots, locales, fonts, diffs, quarantine, and alerts.
    pub search_query: Option<String>,
    /// Deterministic ordering of snapshot rows.
    pub sort_order: I18nFontFallbackSortOrder,
    /// Deterministic ordering of locale policy rows within each snapshot.
    pub locale_sort_order: I18nFontLocaleRowSortOrder,
}

impl I18nFontFallbackFilter {
    /// Creates an empty default filter (`SequenceDesc`, `LocaleAsc`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts snapshots and locale rows to `locale` (case-insensitive).
    #[must_use]
    pub fn with_locale_filter(mut self, locale: impl Into<String>) -> Self {
        self.locale_filter = Some(locale.into());
        self
    }

    /// Restricts snapshots and locale rows to those containing `font_family` (case-insensitive substring).
    #[must_use]
    pub fn with_font_family_filter(mut self, font_family: impl Into<String>) -> Self {
        self.font_family_filter = Some(font_family.into());
        self
    }

    /// Restricts locale and coverage rows to `script_profile`.
    #[must_use]
    pub const fn with_script_profile_filter(
        mut self,
        script_profile: I18nFontFallbackScriptProfile,
    ) -> Self {
        self.script_profile_filter = Some(script_profile);
        self
    }

    /// Restricts snapshots and locale rows to a glyph coverage bps range (inclusive bounds).
    #[must_use]
    pub const fn with_coverage_bps_range(
        mut self,
        min_bps: Option<u32>,
        max_bps: Option<u32>,
    ) -> Self {
        self.min_coverage_bps = min_bps;
        self.max_coverage_bps = max_bps;
        self
    }

    /// Restricts alerts to at least `severity`.
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: I18nFontFallbackSeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// Restricts alerts to a single [`I18nFontFallbackAlertKind`].
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: I18nFontFallbackAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// Restricts snapshot rows to only the active snapshot.
    #[must_use]
    pub const fn with_only_active(mut self, enabled: bool) -> Self {
        self.only_active = enabled;
        self
    }

    /// Restricts snapshot rows to tampered/digest-invalid snapshots.
    #[must_use]
    pub const fn with_only_tampered(mut self, enabled: bool) -> Self {
        self.only_tampered = enabled;
        self
    }

    /// Restricts snapshots and locale rows to those with missing glyphs (tofu risk).
    #[must_use]
    pub const fn with_only_with_missing_glyphs(mut self, enabled: bool) -> Self {
        self.only_with_missing_glyphs = enabled;
        self
    }

    /// Restricts view to quarantined state.
    #[must_use]
    pub const fn with_only_quarantined(mut self, enabled: bool) -> Self {
        self.only_quarantined = enabled;
        self
    }

    /// Sets a case-insensitive substring keyword query.
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// Sets the deterministic sort order for snapshot rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nFontFallbackSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Sets the deterministic sort order for locale rows within each snapshot.
    #[must_use]
    pub const fn with_locale_sort_order(
        mut self,
        locale_sort_order: I18nFontLocaleRowSortOrder,
    ) -> Self {
        self.locale_sort_order = locale_sort_order;
        self
    }

    /// Returns `true` when no filter predicate is active (ignoring sort orders).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locale_filter.is_none()
            && self.font_family_filter.is_none()
            && self.script_profile_filter.is_none()
            && self.min_coverage_bps.is_none()
            && self.max_coverage_bps.is_none()
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && !self.only_active
            && !self.only_tampered
            && !self.only_with_missing_glyphs
            && !self.only_quarantined
            && self.search_query.is_none()
    }
}

/// Pure-data input representation of a single font entry in a locale's fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackEntryInput {
    /// Font family name (for example, `"Noto Sans CJK SC"`).
    pub font_family: String,
    /// Normalized virtual font asset path (for example, `"fonts/cjk/NotoSansCJKsc-Regular.otf"`).
    pub asset_virtual_path: String,
    /// Target script profile.
    pub script_profile: I18nFontFallbackScriptProfile,
    /// Role in the fallback chain.
    pub role: I18nFontFallbackRoleView,
    /// Font weight class (`100..=900`).
    pub weight_class: u16,
    /// Relative optical size adjustment in basis points (`5_000..=20_000`).
    pub size_adjust_bps: u32,
    /// Font asset file BLAKE3 digest hex.
    pub font_blake3_hex: String,
    /// Available glyph count in this font file.
    pub glyph_count: u32,
}

/// Pure-data input representation of a locale's ordered font fallback policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleFontPolicyInput {
    /// Normalized BCP-47 locale tag (for example, `"zh-Hans-CN"`, `"ar-SA"`, `"en-US"`).
    pub locale_tag: String,
    /// Primary script profile for this locale.
    pub primary_script: I18nFontFallbackScriptProfile,
    /// Whether this locale defaults to right-to-left layout.
    pub is_rtl: bool,
    /// Minimum acceptable glyph coverage threshold in basis points (`0..=10_000`).
    pub min_acceptable_coverage_bps: u32,
    /// Priority-ordered font fallback chain.
    pub fallback_chain: Vec<I18nFontFallbackEntryInput>,
}

/// Pure-data input representation of a `(locale_tag, script_profile)` glyph coverage diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nGlyphCoverageDiagnosticInput {
    /// Normalized BCP-47 locale tag.
    pub locale_tag: String,
    /// Target script profile.
    pub script_profile: I18nFontFallbackScriptProfile,
    /// Total required codepoints for this `(locale, script)`.
    pub required_codepoints: u32,
    /// Covered codepoints resolved by the fallback chain.
    pub covered_codepoints: u32,
    /// Missing codepoints (`required_codepoints - covered_codepoints`).
    pub missing_codepoints: u32,
    /// Pure-integer glyph coverage in basis points (`0..=10_000`).
    pub coverage_bps: u32,
    /// Sorted unique sample of missing Unicode scalar values.
    pub sample_missing_codepoints: BTreeSet<u32>,
    /// Diagnostic coverage status.
    pub status: I18nFontGlyphCoverageStatus,
    /// Ordered list of font families that resolved glyphs for this diagnostic.
    pub resolved_by_fonts: Vec<String>,
}

/// Pure-data input representation of a versioned multi-language font fallback policy snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackSnapshotInput {
    /// Monotonic logical snapshot sequence (`>= 1`, zero wall-clock).
    pub snapshot_seq: u64,
    /// Default fallback locale tag.
    pub default_locale: String,
    /// Locale font fallback policies (order-independent; normalized by `locale_tag`).
    pub locale_policies: Vec<I18nLocaleFontPolicyInput>,
    /// Glyph coverage diagnostics (order-independent; normalized by `(locale_tag, script_profile)`).
    pub coverage_diagnostics: Vec<I18nGlyphCoverageDiagnosticInput>,
    /// Optional deterministic snapshot tags.
    pub tags: BTreeSet<String>,
    /// Optional deterministic key-value metadata.
    pub metadata: BTreeMap<String, String>,
    /// Domain-separated BLAKE3 digest hex of the policy payload layer.
    pub policy_blake3_hex: String,
    /// Domain-separated BLAKE3 digest hex of the full snapshot document layer.
    pub content_blake3_hex: String,
    /// Whether the policy-layer BLAKE3 digest verified cleanly.
    pub policy_digest_verified: bool,
    /// Whether the document-layer BLAKE3 digest verified cleanly.
    pub content_digest_verified: bool,
}

impl I18nFontFallbackSnapshotInput {
    /// Returns `true` when both policy-layer and content-layer BLAKE3 digests verified cleanly.
    #[must_use]
    pub const fn is_fully_verified(&self) -> bool {
        self.policy_digest_verified && self.content_digest_verified
    }
}

/// Pure-data input representation of a quarantined corrupted or tampered file record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackQuarantineInput {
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
pub struct I18nFontFallbackRecoveryInput {
    /// Recovery source used to establish the active snapshot.
    pub active_recovery_source: I18nFontFallbackRecoverySourceView,
    /// Active logical snapshot sequence after recovery (`None` if empty or degraded).
    pub active_seq: Option<u64>,
    /// Stale `.tmp` file paths removed during recovery.
    pub removed_temp_files: Vec<String>,
    /// Stale `.bak` file paths cleaned during recovery.
    pub cleaned_backups: Vec<String>,
    /// Historical snapshot sequences restored from `.bak` backups.
    pub restored_history_sequences: Vec<u64>,
    /// Corrupted/tampered files isolated during recovery.
    pub quarantined_files: Vec<I18nFontFallbackQuarantineInput>,
    /// Old quarantine files pruned due to capacity limits.
    pub pruned_quarantine_files: Vec<String>,
}

/// Aggregated projection input for [`I18nFontFallbackPanel`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackPanelInput {
    /// Currently active logical snapshot sequence (`None` if empty or unset).
    pub active_seq: Option<u64>,
    /// Retained font fallback policy snapshots (order-independent; normalized deterministically).
    pub snapshots: Vec<I18nFontFallbackSnapshotInput>,
    /// Additional quarantined file records (merged & deduplicated with `recovery.quarantined_files`).
    pub quarantined_files: Vec<I18nFontFallbackQuarantineInput>,
    /// Optional recovery report from store initialization or fault scan.
    pub recovery: Option<I18nFontFallbackRecoveryInput>,
    /// Optional explicit baseline sequence for version diffing.
    pub compare_from_seq: Option<u64>,
    /// Optional explicit target sequence for version diffing.
    pub compare_to_seq: Option<u64>,
    /// Optional configured bounded history capacity limit (`max_history`).
    pub max_history_limit: Option<usize>,
}

impl I18nFontFallbackPanelInput {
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

    /// Sets the list of font fallback policy snapshots.
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Vec<I18nFontFallbackSnapshotInput>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// Sets standalone quarantine records.
    #[must_use]
    pub fn with_quarantined_files(
        mut self,
        quarantined_files: Vec<I18nFontFallbackQuarantineInput>,
    ) -> Self {
        self.quarantined_files = quarantined_files;
        self
    }

    /// Attaches a recovery report.
    #[must_use]
    pub fn with_recovery(mut self, recovery: I18nFontFallbackRecoveryInput) -> Self {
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

    /// Sets the configured bounded history capacity limit (`max_history`).
    #[must_use]
    pub const fn with_max_history_limit(mut self, max_history_limit: usize) -> Self {
        self.max_history_limit = Some(max_history_limit);
        self
    }
}

/// Projected row representing one font entry in a locale's ordered fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackChainEntryRow {
    /// Zero-based priority index in the locale's fallback chain.
    pub chain_index: usize,
    /// Font family name.
    pub font_family: String,
    /// Normalized virtual font asset path.
    pub asset_virtual_path: String,
    /// Script profile.
    pub script_profile: I18nFontFallbackScriptProfile,
    /// Fallback role.
    pub role: I18nFontFallbackRoleView,
    /// Font weight class (`100..=900`).
    pub weight_class: u16,
    /// Optical size adjustment in basis points (`5_000..=20_000`).
    pub size_adjust_bps: u32,
    /// Font asset BLAKE3 digest hex.
    pub font_blake3_hex: String,
    /// Available glyph count in this font file.
    pub glyph_count: u32,
}

/// Projected row representing one `(locale_tag, script_profile)` glyph coverage diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontGlyphCoverageRow {
    /// Normalized BCP-47 locale tag.
    pub locale_tag: String,
    /// Target script profile.
    pub script_profile: I18nFontFallbackScriptProfile,
    /// Total required codepoints.
    pub required_codepoints: u32,
    /// Covered codepoints.
    pub covered_codepoints: u32,
    /// Missing codepoints (tofu count).
    pub missing_codepoints: u32,
    /// Pure-integer glyph coverage in basis points (`0..=10_000`).
    pub coverage_bps: u32,
    /// Sorted unique sample of missing Unicode scalar values.
    pub sample_missing_codepoints: Vec<u32>,
    /// Diagnostic coverage status.
    pub status: I18nFontGlyphCoverageStatus,
    /// Derived alert severity for this coverage diagnostic.
    pub severity: I18nFontFallbackSeverity,
    /// Ordered list of font families that resolved glyphs.
    pub resolved_by_fonts: Vec<String>,
}

/// Projected row representing a single locale's font fallback chain and aggregated coverage status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackLocaleRow {
    /// Normalized BCP-47 locale tag.
    pub locale_tag: String,
    /// Primary script profile.
    pub primary_script: I18nFontFallbackScriptProfile,
    /// Whether the locale defaults to right-to-left layout.
    pub is_rtl: bool,
    /// Minimum acceptable glyph coverage threshold in basis points (`0..=10_000`).
    pub min_acceptable_coverage_bps: u32,
    /// Length of the ordered fallback chain.
    pub fallback_chain_len: usize,
    /// Ordered fallback chain entries.
    pub fallback_chain: Vec<I18nFontFallbackChainEntryRow>,
    /// Minimum glyph coverage bps across diagnostics for this locale (`10_000` if no diagnostics).
    pub min_coverage_bps: u32,
    /// Mean glyph coverage bps across diagnostics for this locale (pure integer division).
    pub avg_coverage_bps: u32,
    /// Total missing codepoints across diagnostics for this locale.
    pub total_missing_codepoints: u32,
    /// Worst coverage status across diagnostics for this locale.
    pub worst_coverage_status: I18nFontGlyphCoverageStatus,
    /// Highest alert severity derived for this locale.
    pub alert_severity: I18nFontFallbackSeverity,
    /// Whether `min_coverage_bps < min_acceptable_coverage_bps`.
    pub below_threshold: bool,
    /// Per-script glyph coverage rows for this locale (sorted by `script_profile`).
    pub coverage_rows: Vec<I18nFontGlyphCoverageRow>,
}

/// Projected row representing one versioned font fallback policy snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackSnapshotRow {
    /// Monotonic logical snapshot sequence (`>= 1`).
    pub snapshot_seq: u64,
    /// Whether this snapshot is currently active.
    pub is_active: bool,
    /// Default fallback locale tag.
    pub default_locale: String,
    /// Number of locales in this snapshot (after filtering).
    pub locale_count: usize,
    /// Total fallback font entries across all displayed locales.
    pub total_fallback_entries: usize,
    /// Number of glyph coverage diagnostics across all displayed locales.
    pub diagnostic_count: usize,
    /// Sorted list of locale tags in this snapshot.
    pub locales: Vec<String>,
    /// Minimum glyph coverage in basis points across all displayed locales (`0..=10_000`).
    pub min_coverage_bps: u32,
    /// Mean glyph coverage in basis points across all displayed locales (pure integer division).
    pub avg_coverage_bps: u32,
    /// Total missing codepoints across all displayed locales.
    pub total_missing_codepoints: u32,
    /// Highest alert severity observed within this snapshot.
    pub highest_alert_severity: I18nFontFallbackSeverity,
    /// Sorted snapshot tags.
    pub tags: Vec<String>,
    /// Deterministic snapshot metadata map.
    pub metadata: BTreeMap<String, String>,
    /// Policy-layer domain-separated BLAKE3 digest hex.
    pub policy_blake3_hex: String,
    /// Document-layer domain-separated BLAKE3 digest hex.
    pub content_blake3_hex: String,
    /// Whether the policy-layer digest verified cleanly.
    pub policy_digest_verified: bool,
    /// Whether the document-layer digest verified cleanly.
    pub content_digest_verified: bool,
    /// Whether both layers of BLAKE3 integrity verification passed.
    pub digest_verified: bool,
    /// Deterministically sorted locale fallback policy rows.
    pub locale_rows: Vec<I18nFontFallbackLocaleRow>,
}

/// Single locale fallback chain diff between two snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackLocaleDiffRow {
    /// Locale tag.
    pub locale_tag: String,
    /// Diff classification (`Added`, `Removed`, or `Modified`).
    pub kind: I18nFontFallbackDiffKindView,
    /// Ordered font family chain in baseline snapshot (empty for `Added`).
    pub before_chain: Vec<String>,
    /// Ordered font family chain in target snapshot (empty for `Removed`).
    pub after_chain: Vec<String>,
    /// Font families added relative to baseline (sorted).
    pub added_fonts: BTreeSet<String>,
    /// Font families removed relative to baseline (sorted).
    pub removed_fonts: BTreeSet<String>,
    /// Whether the relative order of retained font families changed.
    pub reordered: bool,
    /// Whether `min_acceptable_coverage_bps` changed.
    pub threshold_changed: bool,
    /// Baseline `min_acceptable_coverage_bps` (`None` for `Added`).
    pub before_min_acceptable_bps: Option<u32>,
    /// Target `min_acceptable_coverage_bps` (`None` for `Removed`).
    pub after_min_acceptable_bps: Option<u32>,
}

/// Pure-integer glyph coverage diff for a `(locale_tag, script_profile)` pair between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontGlyphCoverageDiffRow {
    /// Locale tag.
    pub locale_tag: String,
    /// Script profile.
    pub script_profile: I18nFontFallbackScriptProfile,
    /// Diff classification (`Added`, `Removed`, or `Modified`).
    pub kind: I18nFontFallbackDiffKindView,
    /// Baseline coverage in basis points (`0` for `Added`).
    pub before_coverage_bps: u32,
    /// Target coverage in basis points (`0` for `Removed`).
    pub after_coverage_bps: u32,
    /// Net coverage delta in basis points (`after - before`).
    pub coverage_bps_delta: i32,
    /// Net covered codepoint delta (`after - before`).
    pub covered_codepoints_delta: i64,
    /// Net missing codepoint delta (`after - before`).
    pub missing_codepoints_delta: i64,
    /// Baseline coverage status (`None` for `Added`).
    pub before_status: Option<I18nFontGlyphCoverageStatus>,
    /// Target coverage status (`None` for `Removed`).
    pub after_status: Option<I18nFontGlyphCoverageStatus>,
    /// Baseline derived alert severity (`None` for `Added`).
    pub before_severity: Option<I18nFontFallbackSeverity>,
    /// Target derived alert severity (`None` for `Removed`).
    pub after_severity: Option<I18nFontFallbackSeverity>,
}

/// Alert severity escalation or de-escalation record between two compared snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackAlertTransitionRow {
    /// Subject key (for example, `"zh-Hans-CN:cjk"` or `"ar-SA"`).
    pub subject: String,
    /// Transition direction (`Escalated` or `DeEscalated`).
    pub transition: I18nFontFallbackAlertTransitionKind,
    /// Severity in baseline snapshot (`None` if no alert existed).
    pub before_severity: Option<I18nFontFallbackSeverity>,
    /// Severity in target snapshot (`None` if alert was resolved).
    pub after_severity: Option<I18nFontFallbackSeverity>,
}

/// Deterministic structural diff between two font fallback policy snapshot versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackVersionDiff {
    /// Baseline snapshot logical sequence.
    pub from_seq: u64,
    /// Target snapshot logical sequence.
    pub to_seq: u64,
    /// Baseline policy BLAKE3 digest hex.
    pub from_policy_blake3_hex: String,
    /// Target policy BLAKE3 digest hex.
    pub to_policy_blake3_hex: String,
    /// Whether `default_locale` changed between baseline and target.
    pub default_locale_changed: bool,
    /// Baseline `default_locale`.
    pub from_default_locale: String,
    /// Target `default_locale`.
    pub to_default_locale: String,
    /// Count of added locale policies.
    pub added_locale_count: usize,
    /// Count of removed locale policies.
    pub removed_locale_count: usize,
    /// Count of modified locale policies.
    pub modified_locale_count: usize,
    /// Count of unchanged locale policies.
    pub unchanged_locale_count: usize,
    /// Count of locales whose retained fallback chain was reordered.
    pub reordered_locale_count: usize,
    /// Count of alert escalations (new or higher severity alerts).
    pub escalated_alert_count: usize,
    /// Count of alert de-escalations (resolved or lower severity alerts).
    pub de_escalated_alert_count: usize,
    /// Deterministically sorted locale fallback policy diffs by `locale_tag`.
    pub locale_diffs: Vec<I18nFontFallbackLocaleDiffRow>,
    /// Deterministically sorted glyph coverage diffs by `(locale_tag, script_profile)`.
    pub coverage_diffs: Vec<I18nFontGlyphCoverageDiffRow>,
    /// Deterministically sorted alert severity transitions by `subject`.
    pub alert_transitions: Vec<I18nFontFallbackAlertTransitionRow>,
    /// Domain-separated BLAKE3 digest hex covering this version diff.
    pub diff_blake3_hex: String,
}

impl I18nFontFallbackVersionDiff {
    /// Returns `true` when there are no locale diffs, coverage diffs, alert transitions, or default locale changes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.default_locale_changed
            && self.locale_diffs.is_empty()
            && self.coverage_diffs.is_empty()
            && self.alert_transitions.is_empty()
    }
}

/// Projected row representing an isolated corrupted or tampered file in `quarantine/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackQuarantineRow {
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
    pub severity: I18nFontFallbackSeverity,
}

/// Structured diagnostic alert entry emitted by the font fallback panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackAlert {
    /// Severity level.
    pub severity: I18nFontFallbackSeverity,
    /// Alert classification kind.
    pub kind: I18nFontFallbackAlertKind,
    /// Optional associated logical snapshot sequence.
    pub snapshot_seq: Option<u64>,
    /// Canonical subject identifier (for example, `"zh-Hans-CN:cjk"`, `"seq:2"`, or file path).
    pub subject: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

/// Aggregated summary metrics for [`I18nFontFallbackPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackSummary {
    /// Total retained snapshots before filtering.
    pub total_snapshot_count: usize,
    /// Number of snapshot rows visible after applying the active filter.
    pub displayed_snapshot_count: usize,
    /// Number of retained snapshots whose dual-layer BLAKE3 digests verified cleanly.
    pub verified_snapshot_count: usize,
    /// Number of retained snapshots whose policy or content BLAKE3 digest failed verification.
    pub tampered_snapshot_count: usize,
    /// Currently active logical sequence.
    pub active_seq: Option<u64>,
    /// Highest logical sequence among retained snapshots.
    pub latest_seq: Option<u64>,
    /// Lowest logical sequence among retained snapshots.
    pub oldest_seq: Option<u64>,
    /// Minimum glyph coverage bps across displayed snapshots (`10_000` when empty).
    pub min_coverage_bps: u32,
    /// Total missing codepoints across displayed snapshots.
    pub total_missing_codepoints: u32,
    /// Recovery source reported for the active snapshot.
    pub active_recovery_source: I18nFontFallbackRecoverySourceView,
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
    pub health_status: I18nFontFallbackHealthStatus,
    /// Total number of displayed alerts.
    pub total_alert_count: usize,
    /// Alert counts keyed by severity label (`"info"`, `"warning"`, `"error"`, `"critical"`).
    pub severity_counts: BTreeMap<String, usize>,
    /// Alert counts keyed by alert kind label.
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// Highest severity among displayed alerts (`None` when no alerts exist).
    pub highest_severity: Option<I18nFontFallbackSeverity>,
    /// Single-line deterministic status summary suitable for logs or status bars.
    pub one_line_summary: String,
}

/// Complete deterministic projection snapshot of the multi-language font fallback inspection panel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackPanelSnapshot {
    /// Serialized document schema version (`I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Currently active logical snapshot sequence.
    pub active_seq: Option<u64>,
    /// Recovery source for the active snapshot.
    pub active_recovery_source: I18nFontFallbackRecoverySourceView,
    /// Active filter and sort specification.
    pub filter: I18nFontFallbackFilter,
    /// Filtered and deterministically sorted snapshot rows.
    pub snapshots: Vec<I18nFontFallbackSnapshotRow>,
    /// Optional inter-version diff between two selected snapshots.
    pub version_diff: Option<I18nFontFallbackVersionDiff>,
    /// Filtered and deterministically sorted quarantine records.
    pub quarantined_files: Vec<I18nFontFallbackQuarantineRow>,
    /// Filtered and deterministically sorted diagnostic alerts.
    pub alerts: Vec<I18nFontFallbackAlert>,
    /// Aggregated summary counters and health status.
    pub summary: I18nFontFallbackSummary,
    /// Domain-separated BLAKE3 state digest hex covering the entire snapshot.
    pub state_hash_blake3: String,
}

impl I18nFontFallbackPanelSnapshot {
    /// Computes the domain-separated BLAKE3 state hash into a caller-provided scratch buffer.
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(I18N_FONT_FALLBACK_PANEL_DIGEST_DOMAIN);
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

        write_usize(scratch, self.alerts.len());
        for alert in &self.alerts {
            scratch.push(alert.severity.rank());
            scratch.push(alert.kind.rank());
            write_opt_u64(scratch, alert.snapshot_seq);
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

    /// Verifies that `state_hash_blake3` matches the recomputed state hash.
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        encode_lower_hex(&self.compute_state_hash()) == self.state_hash_blake3
    }

    /// Produces a filtered and sorted copy of this snapshot with updated summary and state hash.
    #[must_use]
    pub fn filtered(&self, filter: &I18nFontFallbackFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let query_lower = normalize_opt_lower(filter.search_query.as_deref());
        let locale_lower = normalize_opt_lower(filter.locale_filter.as_deref());
        let font_lower = normalize_opt_lower(filter.font_family_filter.as_deref());

        let has_quarantine = !next.quarantined_files.is_empty();

        next.snapshots.retain_mut(|row| {
            if filter.only_active && !row.is_active {
                return false;
            }
            if filter.only_tampered && row.digest_verified {
                return false;
            }
            if filter.only_quarantined && !has_quarantine {
                return false;
            }

            let locale_level_filtering = locale_lower.is_some()
                || font_lower.is_some()
                || filter.script_profile_filter.is_some()
                || filter.min_coverage_bps.is_some()
                || filter.max_coverage_bps.is_some()
                || filter.only_with_missing_glyphs;

            if locale_level_filtering {
                row.locale_rows.retain(|loc| {
                    if let Some(ref target_loc) = locale_lower
                        && loc.locale_tag.to_ascii_lowercase() != *target_loc
                    {
                        return false;
                    }
                    if let Some(ref target_font) = font_lower {
                        let has_font = loc.fallback_chain.iter().any(|entry| {
                            entry
                                .font_family
                                .to_ascii_lowercase()
                                .contains(target_font.as_str())
                        });
                        if !has_font {
                            return false;
                        }
                    }
                    if let Some(script) = filter.script_profile_filter {
                        let matches_script = loc.primary_script == script
                            || loc
                                .fallback_chain
                                .iter()
                                .any(|entry| entry.script_profile == script)
                            || loc
                                .coverage_rows
                                .iter()
                                .any(|cov| cov.script_profile == script);
                        if !matches_script {
                            return false;
                        }
                    }
                    if let Some(min_bps) = filter.min_coverage_bps
                        && loc.min_coverage_bps < min_bps
                    {
                        return false;
                    }
                    if let Some(max_bps) = filter.max_coverage_bps
                        && loc.min_coverage_bps > max_bps
                    {
                        return false;
                    }
                    !(filter.only_with_missing_glyphs && loc.total_missing_codepoints == 0)
                });

                if row.locale_rows.is_empty() {
                    return false;
                }
            }

            sort_locale_rows(&mut row.locale_rows, filter.locale_sort_order);
            refresh_snapshot_row_metrics(row);

            if let Some(ref q) = query_lower {
                let seq_str = row.snapshot_seq.to_string();
                let hit = seq_str.contains(q.as_str())
                    || row.default_locale.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .policy_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                    || row.locale_rows.iter().any(|loc| {
                        loc.locale_tag.to_ascii_lowercase().contains(q.as_str())
                            || loc.primary_script.as_str().contains(q.as_str())
                            || loc.fallback_chain.iter().any(|entry| {
                                entry.font_family.to_ascii_lowercase().contains(q.as_str())
                                    || entry
                                        .asset_virtual_path
                                        .to_ascii_lowercase()
                                        .contains(q.as_str())
                            })
                    });
                if !hit {
                    return false;
                }
            }

            true
        });

        sort_snapshot_rows(&mut next.snapshots, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.locale_diffs.retain(|item| {
                if let Some(ref target_loc) = locale_lower
                    && item.locale_tag.to_ascii_lowercase() != *target_loc
                {
                    return false;
                }
                if let Some(ref target_font) = font_lower {
                    let hit = item
                        .before_chain
                        .iter()
                        .chain(item.after_chain.iter())
                        .any(|f| f.to_ascii_lowercase().contains(target_font.as_str()));
                    if !hit {
                        return false;
                    }
                }
                if let Some(ref q) = query_lower {
                    let hit = item.locale_tag.to_ascii_lowercase().contains(q.as_str())
                        || item
                            .before_chain
                            .iter()
                            .chain(item.after_chain.iter())
                            .any(|f| f.to_ascii_lowercase().contains(q.as_str()));
                    if !hit {
                        return false;
                    }
                }
                true
            });

            diff.coverage_diffs.retain(|item| {
                if let Some(ref target_loc) = locale_lower
                    && item.locale_tag.to_ascii_lowercase() != *target_loc
                {
                    return false;
                }
                if let Some(script) = filter.script_profile_filter
                    && item.script_profile != script
                {
                    return false;
                }
                if let Some(min_bps) = filter.min_coverage_bps
                    && item.after_coverage_bps < min_bps
                {
                    return false;
                }
                if let Some(max_bps) = filter.max_coverage_bps
                    && item.after_coverage_bps > max_bps
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let hit = item.locale_tag.to_ascii_lowercase().contains(q.as_str())
                        || item.script_profile.as_str().contains(q.as_str());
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
            if let Some(ref target_loc) = locale_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                if !subj_lower.contains(target_loc.as_str())
                    && !alert
                        .message
                        .to_ascii_lowercase()
                        .contains(target_loc.as_str())
                {
                    return false;
                }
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
            "I18n Font Fallback Chain & Glyph Coverage Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_seq: {} recovery_source: {} min_coverage_bps: {} missing_glyphs: {}",
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.active_recovery_source.as_str(),
            self.summary.min_coverage_bps,
            self.summary.total_missing_codepoints
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}->{}] added={} removed={} modified={} reordered={} escalated={} de_escalated={} diff_hash={}",
                diff.from_seq,
                diff.to_seq,
                diff.added_locale_count,
                diff.removed_locale_count,
                diff.modified_locale_count,
                diff.reordered_locale_count,
                diff.escalated_alert_count,
                diff.de_escalated_alert_count,
                diff.diff_blake3_hex
            );
        }
        for q in &self.quarantined_files {
            let _ = writeln!(
                out,
                "quarantine[{}] original={} isolated={} hash={}",
                q.error_code, q.original_path, q.quarantined_path, q.raw_blake3_hex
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
        if self.schema_version != I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION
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
            I18nFontFallbackSeverity::Info,
            I18nFontFallbackSeverity::Warning,
            I18nFontFallbackSeverity::Error,
            I18nFontFallbackSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<I18nFontFallbackSeverity> = None;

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

        let min_coverage_bps = self
            .snapshots
            .iter()
            .map(|row| row.min_coverage_bps)
            .min()
            .unwrap_or(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
        let total_missing_codepoints = self.snapshots.iter().fold(0_u32, |acc, row| {
            acc.saturating_add(row.total_missing_codepoints)
        });

        self.summary.displayed_snapshot_count = self.snapshots.len();
        self.summary.quarantined_file_count = self.quarantined_files.len();
        self.summary.total_alert_count = self.alerts.len();
        self.summary.min_coverage_bps = min_coverage_bps;
        self.summary.total_missing_codepoints = total_missing_codepoints;

        let critical_count = severity_counts
            .get(I18nFontFallbackSeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(I18nFontFallbackSeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(I18nFontFallbackSeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = (critical_count as u32)
            .saturating_mul(350)
            .saturating_add((error_count as u32).saturating_mul(200))
            .saturating_add((warning_count as u32).saturating_mul(75));
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.tampered_snapshot_count > 0
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                I18nFontFallbackRecoverySourceView::DegradedToEmpty
            ) {
            I18nFontFallbackHealthStatus::Unhealthy
        } else if warning_count > 0 || self.active_recovery_source.is_fault_recovery() {
            I18nFontFallbackHealthStatus::Degraded
        } else {
            I18nFontFallbackHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille snapshots={}/{} active={} min_cov={}bps missing={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_snapshot_count,
            self.summary.total_snapshot_count,
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            min_coverage_bps,
            total_missing_codepoints,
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

/// Stateful headless inspection panel for multi-language font fallback chains & glyph coverage.
#[derive(Debug, Clone)]
pub struct I18nFontFallbackPanel {
    normalized_snapshots: BTreeMap<u64, I18nFontFallbackSnapshotInput>,
    filter: I18nFontFallbackFilter,
    base_snapshot: I18nFontFallbackPanelSnapshot,
    latest_snapshot: I18nFontFallbackPanelSnapshot,
}

impl I18nFontFallbackPanel {
    /// Performs a stateless deterministic projection from [`I18nFontFallbackPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if explicit compare sequences are requested but missing.
    pub fn project(
        input: &I18nFontFallbackPanelInput,
    ) -> Result<I18nFontFallbackPanelSnapshot, InspectorError> {
        let (snapshot, _) = project_font_fallback_impl(input)?;
        Ok(snapshot)
    }

    /// Creates a stateful inspection panel initialized from [`I18nFontFallbackPanelInput`].
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if initial projection fails.
    pub fn from_input(input: &I18nFontFallbackPanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_snapshots) = project_font_fallback_impl(input)?;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_snapshots,
            filter: I18nFontFallbackFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// Returns the currently active (filtered & sorted) snapshot.
    #[must_use]
    pub const fn snapshot(&self) -> &I18nFontFallbackPanelSnapshot {
        &self.latest_snapshot
    }

    /// Returns the unfiltered base snapshot.
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nFontFallbackPanelSnapshot {
        &self.base_snapshot
    }

    /// Returns the currently active filter.
    #[must_use]
    pub const fn filter(&self) -> &I18nFontFallbackFilter {
        &self.filter
    }

    /// Applies a new filter and sort order to the panel and returns the updated snapshot.
    pub fn apply_filter(
        &mut self,
        filter: I18nFontFallbackFilter,
    ) -> &I18nFontFallbackPanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// Resets the active filter back to default and returns the updated snapshot.
    pub fn reset_filter(&mut self) -> &I18nFontFallbackPanelSnapshot {
        self.apply_filter(I18nFontFallbackFilter::default())
    }

    /// Computes a deterministic structural diff between any two retained snapshot sequences.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either `from_seq` or `to_seq` is not present.
    pub fn compare_versions(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<I18nFontFallbackVersionDiff, InspectorError> {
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

    /// Updates the panel's selected version diff pair and re-applies the active filter.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if either sequence does not exist.
    pub fn set_compare_pair(
        &mut self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<&I18nFontFallbackPanelSnapshot, InspectorError> {
        let diff = self.compare_versions(from_seq, to_seq)?;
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

    /// Formats a deterministic LF-only diagnostic summary into `out`.
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.latest_snapshot.one_click_diagnostic_summary_into(out);
    }

    /// Formats a deterministic LF-only diagnostic summary string.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.latest_snapshot.one_click_diagnostic_summary()
    }
}

/// Computes a deterministic structural diff between any two font fallback snapshot inputs.
#[must_use]
pub fn diff_font_fallback_snapshots(
    from: &I18nFontFallbackSnapshotInput,
    to: &I18nFontFallbackSnapshotInput,
) -> I18nFontFallbackVersionDiff {
    let norm_from = normalize_snapshot_input(from);
    let norm_to = normalize_snapshot_input(to);
    compute_version_diff(&norm_from, &norm_to)
}

fn normalize_snapshot_input(raw: &I18nFontFallbackSnapshotInput) -> I18nFontFallbackSnapshotInput {
    let mut snap = raw.clone();
    snap.locale_policies
        .sort_by(|a, b| a.locale_tag.cmp(&b.locale_tag));
    snap.coverage_diagnostics.sort_by(|a, b| {
        a.locale_tag
            .cmp(&b.locale_tag)
            .then_with(|| a.script_profile.cmp(&b.script_profile))
    });
    snap
}

fn project_font_fallback_impl(
    input: &I18nFontFallbackPanelInput,
) -> Result<
    (
        I18nFontFallbackPanelSnapshot,
        BTreeMap<u64, I18nFontFallbackSnapshotInput>,
    ),
    InspectorError,
> {
    let active_recovery_source = input
        .recovery
        .as_ref()
        .map_or(I18nFontFallbackRecoverySourceView::PrimaryIntact, |r| {
            r.active_recovery_source
        });
    let active_seq = input
        .active_seq
        .or_else(|| input.recovery.as_ref().and_then(|r| r.active_seq));

    let mut alerts: Vec<I18nFontFallbackAlert> = Vec::new();
    let mut normalized_map: BTreeMap<u64, I18nFontFallbackSnapshotInput> = BTreeMap::new();
    let mut duplicate_seqs: BTreeSet<u64> = BTreeSet::new();

    let mut raw_snapshots: Vec<I18nFontFallbackSnapshotInput> = input
        .snapshots
        .iter()
        .map(normalize_snapshot_input)
        .collect();
    raw_snapshots.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
            .then_with(|| a.policy_blake3_hex.cmp(&b.policy_blake3_hex))
    });

    for snap in raw_snapshots {
        if normalized_map.contains_key(&snap.snapshot_seq) {
            duplicate_seqs.insert(snap.snapshot_seq);
        }
        normalized_map.insert(snap.snapshot_seq, snap);
    }

    for dup_seq in duplicate_seqs {
        alerts.push(make_alert(
            I18nFontFallbackAlertKind::DuplicateSnapshotSequence,
            Some(dup_seq),
            format!("seq:{dup_seq}"),
            format!("duplicate snapshot sequence {dup_seq} detected in input"),
        ));
    }

    match active_recovery_source {
        I18nFontFallbackRecoverySourceView::BackupFile => {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::ActiveRecoveredFromBackup,
                active_seq,
                String::from("active_snapshot"),
                String::from("active font fallback policy was recovered from .bak backup"),
            ));
        }
        I18nFontFallbackRecoverySourceView::LatestValidHistory => {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::ActiveRecoveredFromHistory,
                active_seq,
                String::from("active_snapshot"),
                String::from("active font fallback policy fell back to latest valid history"),
            ));
        }
        I18nFontFallbackRecoverySourceView::DegradedToEmpty => {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::ActiveDegradedToEmpty,
                None,
                String::from("active_snapshot"),
                String::from(
                    "active font fallback policy was corrupted with no valid backup or history; degraded to empty",
                ),
            ));
        }
        I18nFontFallbackRecoverySourceView::PrimaryIntact
        | I18nFontFallbackRecoverySourceView::Empty => {}
    }

    if let Some(seq) = active_seq {
        if !normalized_map.contains_key(&seq) {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::ActiveSequenceNotInHistory,
                Some(seq),
                format!("seq:{seq}"),
                format!("active snapshot sequence {seq} is missing from retained history"),
            ));
        }
    } else if !normalized_map.is_empty()
        && !matches!(
            active_recovery_source,
            I18nFontFallbackRecoverySourceView::DegradedToEmpty
        )
    {
        alerts.push(make_alert(
            I18nFontFallbackAlertKind::ActiveSnapshotMissing,
            None,
            String::from("active_snapshot"),
            String::from("history contains snapshots but no active sequence is set"),
        ));
    }

    let mut rows: Vec<I18nFontFallbackSnapshotRow> = Vec::with_capacity(normalized_map.len());
    let mut verified_snapshot_count = 0_usize;
    let mut tampered_snapshot_count = 0_usize;
    let mut prev_seq: Option<u64> = None;

    for (seq, snap) in &normalized_map {
        if let Some(prev) = prev_seq
            && *seq > prev.saturating_add(1)
        {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::SequenceGapDetected,
                Some(*seq),
                format!("seq:{prev}->{seq}"),
                format!("logical sequence gap detected between {prev} and {seq}"),
            ));
        }
        prev_seq = Some(*seq);

        if snap.is_fully_verified() {
            verified_snapshot_count += 1;
        } else {
            tampered_snapshot_count += 1;
            if !snap.policy_digest_verified {
                alerts.push(make_alert(
                    I18nFontFallbackAlertKind::PolicyDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:policy"),
                    format!("snapshot sequence {seq} failed policy_blake3_hex verification"),
                ));
            }
            if !snap.content_digest_verified {
                alerts.push(make_alert(
                    I18nFontFallbackAlertKind::ContentDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:content"),
                    format!("snapshot sequence {seq} failed content_blake3_hex verification"),
                ));
            }
        }

        let is_active = active_seq == Some(*seq);
        let row = build_snapshot_row(snap, is_active, &mut alerts);
        rows.push(row);
    }

    sort_snapshot_rows(&mut rows, I18nFontFallbackSortOrder::SequenceDesc);

    let mut quarantine_dedup: BTreeMap<(String, String, String), I18nFontFallbackQuarantineRow> =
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
                I18nFontFallbackAlertKind::TempFilesCleaned,
                active_seq,
                String::from("recovery_cleanup"),
                format!(
                    "cleaned {removed_temp_file_count} stale temp file(s) and {cleaned_backup_count} backup file(s)"
                ),
            ));
        }
    }
    let quarantined_files: Vec<I18nFontFallbackQuarantineRow> =
        quarantine_dedup.into_values().collect();
    for q in &quarantined_files {
        alerts.push(make_alert(
            I18nFontFallbackAlertKind::QuarantinedCorruptedFile,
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
                I18nFontFallbackAlertKind::DefaultLocaleChanged,
                Some(diff.to_seq),
                format!("{}->{}", diff.from_default_locale, diff.to_default_locale),
                format!(
                    "default locale changed from {} to {} between seq {} and seq {}",
                    diff.from_default_locale, diff.to_default_locale, diff.from_seq, diff.to_seq
                ),
            ));
        }
        for cov_diff in &diff.coverage_diffs {
            if cov_diff.coverage_bps_delta < 0 {
                alerts.push(make_alert(
                    I18nFontFallbackAlertKind::CoverageRegression,
                    Some(diff.to_seq),
                    format!(
                        "{}:{}",
                        cov_diff.locale_tag,
                        cov_diff.script_profile.as_str()
                    ),
                    format!(
                        "glyph coverage for {}[{}] regressed by {} bps ({} -> {})",
                        cov_diff.locale_tag,
                        cov_diff.script_profile.as_str(),
                        cov_diff.coverage_bps_delta,
                        cov_diff.before_coverage_bps,
                        cov_diff.after_coverage_bps
                    ),
                ));
            }
        }
    }

    sort_alerts(&mut alerts);

    let total_snapshot_count = normalized_map.len();
    let oldest_seq = normalized_map.keys().next().copied();
    let latest_seq = normalized_map.keys().next_back().copied();
    let history_utilization_bps = input.max_history_limit.and_then(|limit| {
        if limit == 0 {
            None
        } else {
            let scaled = (total_snapshot_count as u64)
                .saturating_mul(u64::from(I18N_FONT_FALLBACK_PANEL_BPS_SCALE));
            Some(
                (scaled / (limit as u64)).min(u64::from(I18N_FONT_FALLBACK_PANEL_BPS_SCALE)) as u32,
            )
        }
    });

    let summary = I18nFontFallbackSummary {
        total_snapshot_count,
        displayed_snapshot_count: rows.len(),
        verified_snapshot_count,
        tampered_snapshot_count,
        active_seq,
        latest_seq,
        oldest_seq,
        min_coverage_bps: I18N_FONT_FALLBACK_PANEL_BPS_SCALE,
        total_missing_codepoints: 0,
        active_recovery_source,
        quarantined_file_count: quarantined_files.len(),
        removed_temp_file_count,
        cleaned_backup_count,
        restored_history_count,
        max_history_limit: input.max_history_limit,
        history_utilization_bps,
        health_score_permille: 1000,
        health_status: I18nFontFallbackHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = I18nFontFallbackPanelSnapshot {
        schema_version: I18N_FONT_FALLBACK_PANEL_SCHEMA_VERSION,
        active_seq,
        active_recovery_source,
        filter: I18nFontFallbackFilter::default(),
        snapshots: rows,
        version_diff,
        quarantined_files,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_map))
}

fn build_snapshot_row(
    snap: &I18nFontFallbackSnapshotInput,
    is_active: bool,
    alerts: &mut Vec<I18nFontFallbackAlert>,
) -> I18nFontFallbackSnapshotRow {
    let mut diags_by_locale: BTreeMap<&str, Vec<&I18nGlyphCoverageDiagnosticInput>> =
        BTreeMap::new();
    for diag in &snap.coverage_diagnostics {
        diags_by_locale
            .entry(diag.locale_tag.as_str())
            .or_default()
            .push(diag);
    }

    let mut locale_rows = Vec::with_capacity(snap.locale_policies.len());
    for policy in &snap.locale_policies {
        let fallback_chain: Vec<I18nFontFallbackChainEntryRow> = policy
            .fallback_chain
            .iter()
            .enumerate()
            .map(|(idx, entry)| I18nFontFallbackChainEntryRow {
                chain_index: idx,
                font_family: entry.font_family.clone(),
                asset_virtual_path: entry.asset_virtual_path.clone(),
                script_profile: entry.script_profile,
                role: entry.role,
                weight_class: entry.weight_class,
                size_adjust_bps: entry.size_adjust_bps,
                font_blake3_hex: entry.font_blake3_hex.clone(),
                glyph_count: entry.glyph_count,
            })
            .collect();

        if fallback_chain.is_empty() {
            alerts.push(make_alert(
                I18nFontFallbackAlertKind::EmptyFallbackChain,
                Some(snap.snapshot_seq),
                policy.locale_tag.clone(),
                format!(
                    "locale {} in seq {} has an empty font fallback chain",
                    policy.locale_tag, snap.snapshot_seq
                ),
            ));
        }

        let mut coverage_rows = Vec::new();
        let mut min_bps = I18N_FONT_FALLBACK_PANEL_BPS_SCALE;
        let mut sum_bps = 0_u64;
        let mut total_missing = 0_u32;
        let mut worst_status = I18nFontGlyphCoverageStatus::Full;
        let mut loc_severity = if fallback_chain.is_empty() {
            I18nFontFallbackSeverity::Error
        } else {
            I18nFontFallbackSeverity::Info
        };

        if let Some(diags) = diags_by_locale.get(policy.locale_tag.as_str()) {
            for diag in diags {
                let clamped_bps = diag.coverage_bps.min(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
                let sev = classify_glyph_coverage_severity(
                    diag.status,
                    clamped_bps,
                    policy.min_acceptable_coverage_bps,
                    diag.missing_codepoints,
                );
                if clamped_bps < min_bps {
                    min_bps = clamped_bps;
                }
                sum_bps = sum_bps.saturating_add(u64::from(clamped_bps));
                total_missing = total_missing.saturating_add(diag.missing_codepoints);
                if diag.status > worst_status {
                    worst_status = diag.status;
                }
                if sev > loc_severity {
                    loc_severity = sev;
                }

                let subject = format!("{}:{}", diag.locale_tag, diag.script_profile.as_str());
                if matches!(diag.status, I18nFontGlyphCoverageStatus::MissingRequired) {
                    alerts.push(make_alert(
                        I18nFontFallbackAlertKind::MissingRequiredGlyphs,
                        Some(snap.snapshot_seq),
                        subject,
                        format!(
                            "locale {}[{}] missing {} required glyph(s) (coverage {} bps)",
                            diag.locale_tag,
                            diag.script_profile.as_str(),
                            diag.missing_codepoints,
                            clamped_bps
                        ),
                    ));
                } else if clamped_bps < policy.min_acceptable_coverage_bps {
                    alerts.push(make_alert(
                        I18nFontFallbackAlertKind::CoverageBelowThreshold,
                        Some(snap.snapshot_seq),
                        subject,
                        format!(
                            "locale {}[{}] coverage {} bps is below threshold {} bps",
                            diag.locale_tag,
                            diag.script_profile.as_str(),
                            clamped_bps,
                            policy.min_acceptable_coverage_bps
                        ),
                    ));
                } else if matches!(diag.status, I18nFontGlyphCoverageStatus::Degraded)
                    || diag.missing_codepoints > 0
                {
                    alerts.push(make_alert(
                        I18nFontFallbackAlertKind::TofuGlyphDegraded,
                        Some(snap.snapshot_seq),
                        subject,
                        format!(
                            "locale {}[{}] has {} missing glyph(s) with tofu risk (coverage {} bps)",
                            diag.locale_tag,
                            diag.script_profile.as_str(),
                            diag.missing_codepoints,
                            clamped_bps
                        ),
                    ));
                }

                coverage_rows.push(I18nFontGlyphCoverageRow {
                    locale_tag: diag.locale_tag.clone(),
                    script_profile: diag.script_profile,
                    required_codepoints: diag.required_codepoints,
                    covered_codepoints: diag.covered_codepoints,
                    missing_codepoints: diag.missing_codepoints,
                    coverage_bps: clamped_bps,
                    sample_missing_codepoints: diag
                        .sample_missing_codepoints
                        .iter()
                        .copied()
                        .collect(),
                    status: diag.status,
                    severity: sev,
                    resolved_by_fonts: diag.resolved_by_fonts.clone(),
                });
            }
        }

        let avg_bps = if coverage_rows.is_empty() {
            I18N_FONT_FALLBACK_PANEL_BPS_SCALE
        } else {
            (sum_bps / (coverage_rows.len() as u64)) as u32
        };
        let below_threshold = min_bps < policy.min_acceptable_coverage_bps;

        locale_rows.push(I18nFontFallbackLocaleRow {
            locale_tag: policy.locale_tag.clone(),
            primary_script: policy.primary_script,
            is_rtl: policy.is_rtl,
            min_acceptable_coverage_bps: policy.min_acceptable_coverage_bps,
            fallback_chain_len: fallback_chain.len(),
            fallback_chain,
            min_coverage_bps: min_bps,
            avg_coverage_bps: avg_bps,
            total_missing_codepoints: total_missing,
            worst_coverage_status: worst_status,
            alert_severity: loc_severity,
            below_threshold,
            coverage_rows,
        });
    }

    sort_locale_rows(&mut locale_rows, I18nFontLocaleRowSortOrder::LocaleAsc);

    let mut row = I18nFontFallbackSnapshotRow {
        snapshot_seq: snap.snapshot_seq,
        is_active,
        default_locale: snap.default_locale.clone(),
        locale_count: 0,
        total_fallback_entries: 0,
        diagnostic_count: 0,
        locales: Vec::new(),
        min_coverage_bps: I18N_FONT_FALLBACK_PANEL_BPS_SCALE,
        avg_coverage_bps: I18N_FONT_FALLBACK_PANEL_BPS_SCALE,
        total_missing_codepoints: 0,
        highest_alert_severity: I18nFontFallbackSeverity::Info,
        tags: snap.tags.iter().cloned().collect(),
        metadata: snap.metadata.clone(),
        policy_blake3_hex: snap.policy_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        policy_digest_verified: snap.policy_digest_verified,
        content_digest_verified: snap.content_digest_verified,
        digest_verified: snap.is_fully_verified(),
        locale_rows,
    };
    refresh_snapshot_row_metrics(&mut row);
    row
}

fn refresh_snapshot_row_metrics(row: &mut I18nFontFallbackSnapshotRow) {
    row.locale_count = row.locale_rows.len();
    row.locales = row
        .locale_rows
        .iter()
        .map(|l| l.locale_tag.clone())
        .collect();
    row.locales.sort();
    row.total_fallback_entries = row.locale_rows.iter().map(|l| l.fallback_chain_len).sum();
    row.diagnostic_count = row.locale_rows.iter().map(|l| l.coverage_rows.len()).sum();
    row.total_missing_codepoints = row.locale_rows.iter().fold(0_u32, |acc, l| {
        acc.saturating_add(l.total_missing_codepoints)
    });

    if row.locale_rows.is_empty() {
        row.min_coverage_bps = I18N_FONT_FALLBACK_PANEL_BPS_SCALE;
        row.avg_coverage_bps = I18N_FONT_FALLBACK_PANEL_BPS_SCALE;
    } else {
        let mut min_bps = I18N_FONT_FALLBACK_PANEL_BPS_SCALE;
        let mut sum_bps = 0_u64;
        for loc in &row.locale_rows {
            if loc.min_coverage_bps < min_bps {
                min_bps = loc.min_coverage_bps;
            }
            sum_bps = sum_bps.saturating_add(u64::from(loc.avg_coverage_bps));
        }
        row.min_coverage_bps = min_bps;
        row.avg_coverage_bps = (sum_bps / (row.locale_rows.len() as u64)) as u32;
    }

    let mut highest = if row.digest_verified {
        I18nFontFallbackSeverity::Info
    } else {
        I18nFontFallbackSeverity::Critical
    };
    for loc in &row.locale_rows {
        if loc.alert_severity > highest {
            highest = loc.alert_severity;
        }
    }
    row.highest_alert_severity = highest;
}

fn compute_version_diff(
    from: &I18nFontFallbackSnapshotInput,
    to: &I18nFontFallbackSnapshotInput,
) -> I18nFontFallbackVersionDiff {
    let from_policies: BTreeMap<&str, &I18nLocaleFontPolicyInput> = from
        .locale_policies
        .iter()
        .map(|p| (p.locale_tag.as_str(), p))
        .collect();
    let to_policies: BTreeMap<&str, &I18nLocaleFontPolicyInput> = to
        .locale_policies
        .iter()
        .map(|p| (p.locale_tag.as_str(), p))
        .collect();

    let mut all_locales: BTreeSet<&str> = BTreeSet::new();
    all_locales.extend(from_policies.keys().copied());
    all_locales.extend(to_policies.keys().copied());

    let mut added_locale_count = 0_usize;
    let mut removed_locale_count = 0_usize;
    let mut modified_locale_count = 0_usize;
    let mut unchanged_locale_count = 0_usize;
    let mut reordered_locale_count = 0_usize;
    let mut locale_diffs = Vec::new();

    for locale in all_locales {
        match (from_policies.get(locale), to_policies.get(locale)) {
            (None, Some(after)) => {
                added_locale_count += 1;
                let after_chain: Vec<String> = after
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                let added_fonts: BTreeSet<String> = after_chain.iter().cloned().collect();
                locale_diffs.push(I18nFontFallbackLocaleDiffRow {
                    locale_tag: after.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKindView::Added,
                    before_chain: Vec::new(),
                    after_chain,
                    added_fonts,
                    removed_fonts: BTreeSet::new(),
                    reordered: false,
                    threshold_changed: false,
                    before_min_acceptable_bps: None,
                    after_min_acceptable_bps: Some(after.min_acceptable_coverage_bps),
                });
            }
            (Some(before), None) => {
                removed_locale_count += 1;
                let before_chain: Vec<String> = before
                    .fallback_chain
                    .iter()
                    .map(|e| e.font_family.clone())
                    .collect();
                let removed_fonts: BTreeSet<String> = before_chain.iter().cloned().collect();
                locale_diffs.push(I18nFontFallbackLocaleDiffRow {
                    locale_tag: before.locale_tag.clone(),
                    kind: I18nFontFallbackDiffKindView::Removed,
                    before_chain,
                    after_chain: Vec::new(),
                    added_fonts: BTreeSet::new(),
                    removed_fonts,
                    reordered: false,
                    threshold_changed: false,
                    before_min_acceptable_bps: Some(before.min_acceptable_coverage_bps),
                    after_min_acceptable_bps: None,
                });
            }
            (Some(before), Some(after)) => {
                if *before == *after {
                    unchanged_locale_count += 1;
                } else {
                    modified_locale_count += 1;
                    let before_chain: Vec<String> = before
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.clone())
                        .collect();
                    let after_chain: Vec<String> = after
                        .fallback_chain
                        .iter()
                        .map(|e| e.font_family.clone())
                        .collect();
                    let before_set: BTreeSet<&str> =
                        before_chain.iter().map(String::as_str).collect();
                    let after_set: BTreeSet<&str> =
                        after_chain.iter().map(String::as_str).collect();
                    let added_fonts: BTreeSet<String> = after_set
                        .difference(&before_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let removed_fonts: BTreeSet<String> = before_set
                        .difference(&after_set)
                        .map(|&s| s.to_owned())
                        .collect();
                    let before_common: Vec<&str> = before_chain
                        .iter()
                        .map(String::as_str)
                        .filter(|f| after_set.contains(f))
                        .collect();
                    let after_common: Vec<&str> = after_chain
                        .iter()
                        .map(String::as_str)
                        .filter(|f| before_set.contains(f))
                        .collect();
                    let reordered = before_common != after_common;
                    if reordered {
                        reordered_locale_count += 1;
                    }
                    let threshold_changed =
                        before.min_acceptable_coverage_bps != after.min_acceptable_coverage_bps;
                    locale_diffs.push(I18nFontFallbackLocaleDiffRow {
                        locale_tag: before.locale_tag.clone(),
                        kind: I18nFontFallbackDiffKindView::Modified,
                        before_chain,
                        after_chain,
                        added_fonts,
                        removed_fonts,
                        reordered,
                        threshold_changed,
                        before_min_acceptable_bps: Some(before.min_acceptable_coverage_bps),
                        after_min_acceptable_bps: Some(after.min_acceptable_coverage_bps),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_diags: BTreeMap<
        (&str, I18nFontFallbackScriptProfile),
        &I18nGlyphCoverageDiagnosticInput,
    > = from
        .coverage_diagnostics
        .iter()
        .map(|d| ((d.locale_tag.as_str(), d.script_profile), d))
        .collect();
    let to_diags: BTreeMap<
        (&str, I18nFontFallbackScriptProfile),
        &I18nGlyphCoverageDiagnosticInput,
    > = to
        .coverage_diagnostics
        .iter()
        .map(|d| ((d.locale_tag.as_str(), d.script_profile), d))
        .collect();

    let mut all_diag_keys: BTreeSet<(&str, I18nFontFallbackScriptProfile)> = BTreeSet::new();
    all_diag_keys.extend(from_diags.keys().copied());
    all_diag_keys.extend(to_diags.keys().copied());

    let mut coverage_diffs = Vec::new();
    let mut alert_transitions = Vec::new();
    let mut escalated_alert_count = 0_usize;
    let mut de_escalated_alert_count = 0_usize;

    for key in all_diag_keys {
        let before_threshold = from_policies
            .get(key.0)
            .map_or(I18N_FONT_FALLBACK_PANEL_BPS_SCALE, |p| {
                p.min_acceptable_coverage_bps
            });
        let after_threshold = to_policies
            .get(key.0)
            .map_or(I18N_FONT_FALLBACK_PANEL_BPS_SCALE, |p| {
                p.min_acceptable_coverage_bps
            });

        match (from_diags.get(&key), to_diags.get(&key)) {
            (None, Some(&after)) => {
                let after_bps = after.coverage_bps.min(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
                let after_sev = classify_glyph_coverage_severity(
                    after.status,
                    after_bps,
                    after_threshold,
                    after.missing_codepoints,
                );
                coverage_diffs.push(I18nFontGlyphCoverageDiffRow {
                    locale_tag: after.locale_tag.clone(),
                    script_profile: after.script_profile,
                    kind: I18nFontFallbackDiffKindView::Added,
                    before_coverage_bps: 0,
                    after_coverage_bps: after_bps,
                    coverage_bps_delta: after_bps as i32,
                    covered_codepoints_delta: i64::from(after.covered_codepoints),
                    missing_codepoints_delta: i64::from(after.missing_codepoints),
                    before_status: None,
                    after_status: Some(after.status),
                    before_severity: None,
                    after_severity: Some(after_sev),
                });
                if after_sev > I18nFontFallbackSeverity::Info {
                    escalated_alert_count += 1;
                    alert_transitions.push(I18nFontFallbackAlertTransitionRow {
                        subject: format!("{}:{}", after.locale_tag, after.script_profile.as_str()),
                        transition: I18nFontFallbackAlertTransitionKind::Escalated,
                        before_severity: None,
                        after_severity: Some(after_sev),
                    });
                }
            }
            (Some(&before), None) => {
                let before_bps = before.coverage_bps.min(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
                let before_sev = classify_glyph_coverage_severity(
                    before.status,
                    before_bps,
                    before_threshold,
                    before.missing_codepoints,
                );
                coverage_diffs.push(I18nFontGlyphCoverageDiffRow {
                    locale_tag: before.locale_tag.clone(),
                    script_profile: before.script_profile,
                    kind: I18nFontFallbackDiffKindView::Removed,
                    before_coverage_bps: before_bps,
                    after_coverage_bps: 0,
                    coverage_bps_delta: -(before_bps as i32),
                    covered_codepoints_delta: -i64::from(before.covered_codepoints),
                    missing_codepoints_delta: -i64::from(before.missing_codepoints),
                    before_status: Some(before.status),
                    after_status: None,
                    before_severity: Some(before_sev),
                    after_severity: None,
                });
                if before_sev > I18nFontFallbackSeverity::Info {
                    de_escalated_alert_count += 1;
                    alert_transitions.push(I18nFontFallbackAlertTransitionRow {
                        subject: format!(
                            "{}:{}",
                            before.locale_tag,
                            before.script_profile.as_str()
                        ),
                        transition: I18nFontFallbackAlertTransitionKind::DeEscalated,
                        before_severity: Some(before_sev),
                        after_severity: None,
                    });
                }
            }
            (Some(&before), Some(&after)) => {
                let before_bps = before.coverage_bps.min(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
                let after_bps = after.coverage_bps.min(I18N_FONT_FALLBACK_PANEL_BPS_SCALE);
                let before_sev = classify_glyph_coverage_severity(
                    before.status,
                    before_bps,
                    before_threshold,
                    before.missing_codepoints,
                );
                let after_sev = classify_glyph_coverage_severity(
                    after.status,
                    after_bps,
                    after_threshold,
                    after.missing_codepoints,
                );
                if before != after || before_sev != after_sev {
                    coverage_diffs.push(I18nFontGlyphCoverageDiffRow {
                        locale_tag: before.locale_tag.clone(),
                        script_profile: before.script_profile,
                        kind: I18nFontFallbackDiffKindView::Modified,
                        before_coverage_bps: before_bps,
                        after_coverage_bps: after_bps,
                        coverage_bps_delta: (after_bps as i32).saturating_sub(before_bps as i32),
                        covered_codepoints_delta: i64::from(after.covered_codepoints)
                            - i64::from(before.covered_codepoints),
                        missing_codepoints_delta: i64::from(after.missing_codepoints)
                            - i64::from(before.missing_codepoints),
                        before_status: Some(before.status),
                        after_status: Some(after.status),
                        before_severity: Some(before_sev),
                        after_severity: Some(after_sev),
                    });
                }
                if after_sev > before_sev {
                    escalated_alert_count += 1;
                    alert_transitions.push(I18nFontFallbackAlertTransitionRow {
                        subject: format!("{}:{}", after.locale_tag, after.script_profile.as_str()),
                        transition: I18nFontFallbackAlertTransitionKind::Escalated,
                        before_severity: Some(before_sev),
                        after_severity: Some(after_sev),
                    });
                } else if after_sev < before_sev {
                    de_escalated_alert_count += 1;
                    alert_transitions.push(I18nFontFallbackAlertTransitionRow {
                        subject: format!("{}:{}", after.locale_tag, after.script_profile.as_str()),
                        transition: I18nFontFallbackAlertTransitionKind::DeEscalated,
                        before_severity: Some(before_sev),
                        after_severity: Some(after_sev),
                    });
                }
            }
            (None, None) => {}
        }
    }

    alert_transitions.sort_by(|a, b| a.subject.cmp(&b.subject));

    let mut diff = I18nFontFallbackVersionDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_policy_blake3_hex: from.policy_blake3_hex.clone(),
        to_policy_blake3_hex: to.policy_blake3_hex.clone(),
        default_locale_changed: from.default_locale != to.default_locale,
        from_default_locale: from.default_locale.clone(),
        to_default_locale: to.default_locale.clone(),
        added_locale_count,
        removed_locale_count,
        modified_locale_count,
        unchanged_locale_count,
        reordered_locale_count,
        escalated_alert_count,
        de_escalated_alert_count,
        locale_diffs,
        coverage_diffs,
        alert_transitions,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(String, String, String), I18nFontFallbackQuarantineRow>,
    input: &I18nFontFallbackQuarantineInput,
) {
    let key = (
        input.original_path.clone(),
        input.quarantined_path.clone(),
        input.raw_blake3_hex.clone(),
    );
    map.entry(key)
        .or_insert_with(|| I18nFontFallbackQuarantineRow {
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity: classify_font_fallback_alert_severity(
                I18nFontFallbackAlertKind::QuarantinedCorruptedFile,
            ),
        });
}

fn make_alert(
    kind: I18nFontFallbackAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    message: String,
) -> I18nFontFallbackAlert {
    I18nFontFallbackAlert {
        severity: classify_font_fallback_alert_severity(kind),
        kind,
        snapshot_seq,
        subject,
        message,
    }
}

fn sort_alerts(alerts: &mut [I18nFontFallbackAlert]) {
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
    rows: &mut [I18nFontFallbackSnapshotRow],
    sort_order: I18nFontFallbackSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        I18nFontFallbackSortOrder::SequenceDesc => b.snapshot_seq.cmp(&a.snapshot_seq),
        I18nFontFallbackSortOrder::SequenceAsc => a.snapshot_seq.cmp(&b.snapshot_seq),
        I18nFontFallbackSortOrder::CoverageBpsAsc => a
            .min_coverage_bps
            .cmp(&b.min_coverage_bps)
            .then_with(|| a.avg_coverage_bps.cmp(&b.avg_coverage_bps))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nFontFallbackSortOrder::CoverageBpsDesc => b
            .min_coverage_bps
            .cmp(&a.min_coverage_bps)
            .then_with(|| b.avg_coverage_bps.cmp(&a.avg_coverage_bps))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nFontFallbackSortOrder::MissingGlyphsDesc => b
            .total_missing_codepoints
            .cmp(&a.total_missing_codepoints)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nFontFallbackSortOrder::LocaleCountDesc => b
            .locale_count
            .cmp(&a.locale_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        I18nFontFallbackSortOrder::FallbackChainLenDesc => b
            .total_fallback_entries
            .cmp(&a.total_fallback_entries)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
    });
}

fn sort_locale_rows(
    rows: &mut [I18nFontFallbackLocaleRow],
    sort_order: I18nFontLocaleRowSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        I18nFontLocaleRowSortOrder::LocaleAsc => a.locale_tag.cmp(&b.locale_tag),
        I18nFontLocaleRowSortOrder::CoverageBpsAsc => a
            .min_coverage_bps
            .cmp(&b.min_coverage_bps)
            .then_with(|| a.avg_coverage_bps.cmp(&b.avg_coverage_bps))
            .then_with(|| a.locale_tag.cmp(&b.locale_tag)),
        I18nFontLocaleRowSortOrder::CoverageBpsDesc => b
            .min_coverage_bps
            .cmp(&a.min_coverage_bps)
            .then_with(|| b.avg_coverage_bps.cmp(&a.avg_coverage_bps))
            .then_with(|| a.locale_tag.cmp(&b.locale_tag)),
        I18nFontLocaleRowSortOrder::MissingGlyphsDesc => b
            .total_missing_codepoints
            .cmp(&a.total_missing_codepoints)
            .then_with(|| a.locale_tag.cmp(&b.locale_tag)),
        I18nFontLocaleRowSortOrder::ChainLenDesc => b
            .fallback_chain_len
            .cmp(&a.fallback_chain_len)
            .then_with(|| a.locale_tag.cmp(&b.locale_tag)),
    });
}

fn normalize_opt_lower(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn compute_version_diff_digest_hex(diff: &I18nFontFallbackVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(I18N_FONT_FALLBACK_DIFF_DIGEST_DOMAIN);
    write_version_diff_body_bytes(&mut buf, diff);
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &I18nFontFallbackVersionDiff) {
    write_version_diff_body_bytes(out, diff);
    write_str(out, &diff.diff_blake3_hex);
}

fn write_version_diff_body_bytes(out: &mut Vec<u8>, diff: &I18nFontFallbackVersionDiff) {
    write_u64(out, diff.from_seq);
    write_u64(out, diff.to_seq);
    write_str(out, &diff.from_policy_blake3_hex);
    write_str(out, &diff.to_policy_blake3_hex);
    out.push(u8::from(diff.default_locale_changed));
    write_str(out, &diff.from_default_locale);
    write_str(out, &diff.to_default_locale);
    write_usize(out, diff.added_locale_count);
    write_usize(out, diff.removed_locale_count);
    write_usize(out, diff.modified_locale_count);
    write_usize(out, diff.unchanged_locale_count);
    write_usize(out, diff.reordered_locale_count);
    write_usize(out, diff.escalated_alert_count);
    write_usize(out, diff.de_escalated_alert_count);

    write_usize(out, diff.locale_diffs.len());
    for item in &diff.locale_diffs {
        write_str(out, &item.locale_tag);
        out.push(item.kind.rank());
        write_str_slice(out, &item.before_chain);
        write_str_slice(out, &item.after_chain);
        write_usize(out, item.added_fonts.len());
        for f in &item.added_fonts {
            write_str(out, f);
        }
        write_usize(out, item.removed_fonts.len());
        for f in &item.removed_fonts {
            write_str(out, f);
        }
        out.push(u8::from(item.reordered));
        out.push(u8::from(item.threshold_changed));
        write_opt_u32(out, item.before_min_acceptable_bps);
        write_opt_u32(out, item.after_min_acceptable_bps);
    }

    write_usize(out, diff.coverage_diffs.len());
    for cov in &diff.coverage_diffs {
        write_str(out, &cov.locale_tag);
        out.push(cov.script_profile.rank());
        out.push(cov.kind.rank());
        write_u32(out, cov.before_coverage_bps);
        write_u32(out, cov.after_coverage_bps);
        write_i32(out, cov.coverage_bps_delta);
        write_i64(out, cov.covered_codepoints_delta);
        write_i64(out, cov.missing_codepoints_delta);
        write_opt_u8(
            out,
            cov.before_status.map(I18nFontGlyphCoverageStatus::rank),
        );
        write_opt_u8(out, cov.after_status.map(I18nFontGlyphCoverageStatus::rank));
        write_opt_u8(out, cov.before_severity.map(I18nFontFallbackSeverity::rank));
        write_opt_u8(out, cov.after_severity.map(I18nFontFallbackSeverity::rank));
    }

    write_usize(out, diff.alert_transitions.len());
    for tr in &diff.alert_transitions {
        write_str(out, &tr.subject);
        out.push(tr.transition.rank());
        write_opt_u8(out, tr.before_severity.map(I18nFontFallbackSeverity::rank));
        write_opt_u8(out, tr.after_severity.map(I18nFontFallbackSeverity::rank));
    }
}

fn write_snapshot_row_bytes(out: &mut Vec<u8>, row: &I18nFontFallbackSnapshotRow) {
    write_u64(out, row.snapshot_seq);
    out.push(u8::from(row.is_active));
    write_str(out, &row.default_locale);
    write_usize(out, row.locale_count);
    write_usize(out, row.total_fallback_entries);
    write_usize(out, row.diagnostic_count);
    write_str_slice(out, &row.locales);
    write_u32(out, row.min_coverage_bps);
    write_u32(out, row.avg_coverage_bps);
    write_u32(out, row.total_missing_codepoints);
    out.push(row.highest_alert_severity.rank());
    write_str_slice(out, &row.tags);
    write_usize(out, row.metadata.len());
    for (k, v) in &row.metadata {
        write_str(out, k);
        write_str(out, v);
    }
    write_str(out, &row.policy_blake3_hex);
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.policy_digest_verified));
    out.push(u8::from(row.content_digest_verified));
    out.push(u8::from(row.digest_verified));

    write_usize(out, row.locale_rows.len());
    for loc in &row.locale_rows {
        write_str(out, &loc.locale_tag);
        out.push(loc.primary_script.rank());
        out.push(u8::from(loc.is_rtl));
        write_u32(out, loc.min_acceptable_coverage_bps);
        write_usize(out, loc.fallback_chain_len);
        write_usize(out, loc.fallback_chain.len());
        for entry in &loc.fallback_chain {
            write_usize(out, entry.chain_index);
            write_str(out, &entry.font_family);
            write_str(out, &entry.asset_virtual_path);
            out.push(entry.script_profile.rank());
            out.push(entry.role.rank());
            write_u16(out, entry.weight_class);
            write_u32(out, entry.size_adjust_bps);
            write_str(out, &entry.font_blake3_hex);
            write_u32(out, entry.glyph_count);
        }
        write_u32(out, loc.min_coverage_bps);
        write_u32(out, loc.avg_coverage_bps);
        write_u32(out, loc.total_missing_codepoints);
        out.push(loc.worst_coverage_status.rank());
        out.push(loc.alert_severity.rank());
        out.push(u8::from(loc.below_threshold));
        write_usize(out, loc.coverage_rows.len());
        for cov in &loc.coverage_rows {
            write_str(out, &cov.locale_tag);
            out.push(cov.script_profile.rank());
            write_u32(out, cov.required_codepoints);
            write_u32(out, cov.covered_codepoints);
            write_u32(out, cov.missing_codepoints);
            write_u32(out, cov.coverage_bps);
            write_usize(out, cov.sample_missing_codepoints.len());
            for &cp in &cov.sample_missing_codepoints {
                write_u32(out, cp);
            }
            out.push(cov.status.rank());
            out.push(cov.severity.rank());
            write_str_slice(out, &cov.resolved_by_fonts);
        }
    }
}

fn write_filter_bytes(out: &mut Vec<u8>, filter: &I18nFontFallbackFilter) {
    write_opt_str(out, filter.locale_filter.as_deref());
    write_opt_str(out, filter.font_family_filter.as_deref());
    write_opt_u8(
        out,
        filter
            .script_profile_filter
            .map(I18nFontFallbackScriptProfile::rank),
    );
    write_opt_u32(out, filter.min_coverage_bps);
    write_opt_u32(out, filter.max_coverage_bps);
    write_opt_u8(
        out,
        filter
            .min_alert_severity
            .map(I18nFontFallbackSeverity::rank),
    );
    write_opt_u8(
        out,
        filter
            .alert_kind_filter
            .map(I18nFontFallbackAlertKind::rank),
    );
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_tampered));
    out.push(u8::from(filter.only_with_missing_glyphs));
    out.push(u8::from(filter.only_quarantined));
    write_opt_str(out, filter.search_query.as_deref());
    out.push(filter.sort_order.rank());
    out.push(filter.locale_sort_order.rank());
}

fn write_summary_bytes(out: &mut Vec<u8>, summary: &I18nFontFallbackSummary) {
    write_usize(out, summary.total_snapshot_count);
    write_usize(out, summary.displayed_snapshot_count);
    write_usize(out, summary.verified_snapshot_count);
    write_usize(out, summary.tampered_snapshot_count);
    write_opt_u64(out, summary.active_seq);
    write_opt_u64(out, summary.latest_seq);
    write_opt_u64(out, summary.oldest_seq);
    write_u32(out, summary.min_coverage_bps);
    write_u32(out, summary.total_missing_codepoints);
    out.push(summary.active_recovery_source.rank());
    write_usize(out, summary.quarantined_file_count);
    write_usize(out, summary.removed_temp_file_count);
    write_usize(out, summary.cleaned_backup_count);
    write_usize(out, summary.restored_history_count);
    write_opt_usize(out, summary.max_history_limit);
    write_opt_u32(out, summary.history_utilization_bps);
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
    write_opt_u8(
        out,
        summary.highest_severity.map(I18nFontFallbackSeverity::rank),
    );
    write_str(out, &summary.one_line_summary);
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

fn write_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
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

fn write_opt_u8(out: &mut Vec<u8>, v: Option<u8>) {
    match v {
        Some(val) => {
            out.push(1);
            out.push(val);
        }
        None => out.push(0),
    }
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
impl From<unbound_engine_persist::I18nFontScriptProfile> for I18nFontFallbackScriptProfile {
    fn from(value: unbound_engine_persist::I18nFontScriptProfile) -> Self {
        match value {
            unbound_engine_persist::I18nFontScriptProfile::Latin => Self::Latin,
            unbound_engine_persist::I18nFontScriptProfile::Cjk => Self::Cjk,
            unbound_engine_persist::I18nFontScriptProfile::Rtl => Self::Rtl,
            unbound_engine_persist::I18nFontScriptProfile::Emoji => Self::Emoji,
            unbound_engine_persist::I18nFontScriptProfile::Cyrillic => Self::Cyrillic,
            unbound_engine_persist::I18nFontScriptProfile::Devanagari => Self::Devanagari,
            unbound_engine_persist::I18nFontScriptProfile::Symbol => Self::Symbol,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nFontFallbackRole> for I18nFontFallbackRoleView {
    fn from(value: unbound_engine_persist::I18nFontFallbackRole) -> Self {
        match value {
            unbound_engine_persist::I18nFontFallbackRole::Primary => Self::Primary,
            unbound_engine_persist::I18nFontFallbackRole::ScriptFallback => Self::ScriptFallback,
            unbound_engine_persist::I18nFontFallbackRole::EmojiFallback => Self::EmojiFallback,
            unbound_engine_persist::I18nFontFallbackRole::LastResort => Self::LastResort,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nGlyphCoverageStatus> for I18nFontGlyphCoverageStatus {
    fn from(value: unbound_engine_persist::I18nGlyphCoverageStatus) -> Self {
        match value {
            unbound_engine_persist::I18nGlyphCoverageStatus::Full => Self::Full,
            unbound_engine_persist::I18nGlyphCoverageStatus::Degraded => Self::Degraded,
            unbound_engine_persist::I18nGlyphCoverageStatus::MissingRequired => {
                Self::MissingRequired
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nFontFallbackRecoverySource>
    for I18nFontFallbackRecoverySourceView
{
    fn from(value: unbound_engine_persist::I18nFontFallbackRecoverySource) -> Self {
        match value {
            unbound_engine_persist::I18nFontFallbackRecoverySource::PrimaryIntact => {
                Self::PrimaryIntact
            }
            unbound_engine_persist::I18nFontFallbackRecoverySource::Empty => Self::Empty,
            unbound_engine_persist::I18nFontFallbackRecoverySource::BackupFile => Self::BackupFile,
            unbound_engine_persist::I18nFontFallbackRecoverySource::LatestValidHistory => {
                Self::LatestValidHistory
            }
            unbound_engine_persist::I18nFontFallbackRecoverySource::DegradedToEmpty => {
                Self::DegradedToEmpty
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::I18nFontFallbackDiffKind> for I18nFontFallbackDiffKindView {
    fn from(value: unbound_engine_persist::I18nFontFallbackDiffKind) -> Self {
        match value {
            unbound_engine_persist::I18nFontFallbackDiffKind::Added => Self::Added,
            unbound_engine_persist::I18nFontFallbackDiffKind::Removed => Self::Removed,
            unbound_engine_persist::I18nFontFallbackDiffKind::Modified => Self::Modified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nFontFallbackEntry> for I18nFontFallbackEntryInput {
    fn from(value: &unbound_engine_persist::I18nFontFallbackEntry) -> Self {
        Self {
            font_family: value.font_family.clone(),
            asset_virtual_path: value.asset_virtual_path.clone(),
            script_profile: value.script_profile.into(),
            role: value.role.into(),
            weight_class: value.weight_class,
            size_adjust_bps: value.size_adjust_bps,
            font_blake3_hex: value.font_blake3_hex.clone(),
            glyph_count: value.glyph_count,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nLocaleFontPolicy> for I18nLocaleFontPolicyInput {
    fn from(value: &unbound_engine_persist::I18nLocaleFontPolicy) -> Self {
        Self {
            locale_tag: value.locale_tag.clone(),
            primary_script: value.primary_script.into(),
            is_rtl: value.is_rtl,
            min_acceptable_coverage_bps: value.min_acceptable_coverage_bps,
            fallback_chain: value
                .fallback_chain
                .iter()
                .map(I18nFontFallbackEntryInput::from)
                .collect(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nGlyphCoverageDiagnostic>
    for I18nGlyphCoverageDiagnosticInput
{
    fn from(value: &unbound_engine_persist::I18nGlyphCoverageDiagnostic) -> Self {
        Self {
            locale_tag: value.locale_tag.clone(),
            script_profile: value.script_profile.into(),
            required_codepoints: value.required_codepoints,
            covered_codepoints: value.covered_codepoints,
            missing_codepoints: value.missing_codepoints,
            coverage_bps: value.coverage_bps,
            sample_missing_codepoints: value.sample_missing_codepoints.clone(),
            status: value.status.into(),
            resolved_by_fonts: value.resolved_by_fonts.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nFontFallbackPolicySnapshot>
    for I18nFontFallbackSnapshotInput
{
    fn from(value: &unbound_engine_persist::I18nFontFallbackPolicySnapshot) -> Self {
        let policy_digest_verified = value
            .compute_policy_blake3_hex()
            .is_ok_and(|expected| expected == value.policy_blake3_hex);
        let content_digest_verified = value
            .compute_content_blake3_hex()
            .is_ok_and(|expected| expected == value.content_blake3_hex);
        Self {
            snapshot_seq: value.snapshot_seq,
            default_locale: value.default_locale.clone(),
            locale_policies: value
                .locale_policies
                .values()
                .map(I18nLocaleFontPolicyInput::from)
                .collect(),
            coverage_diagnostics: value
                .coverage_diagnostics
                .iter()
                .map(I18nGlyphCoverageDiagnosticInput::from)
                .collect(),
            tags: value.tags.clone(),
            metadata: value.metadata.clone(),
            policy_blake3_hex: value.policy_blake3_hex.clone(),
            content_blake3_hex: value.content_blake3_hex.clone(),
            policy_digest_verified,
            content_digest_verified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::I18nFontFallbackQuarantineRecord>
    for I18nFontFallbackQuarantineInput
{
    fn from(value: &unbound_engine_persist::I18nFontFallbackQuarantineRecord) -> Self {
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
impl From<&unbound_engine_persist::I18nFontFallbackRecoveryReport>
    for I18nFontFallbackRecoveryInput
{
    fn from(value: &unbound_engine_persist::I18nFontFallbackRecoveryReport) -> Self {
        Self {
            active_recovery_source: value.active_recovery_source.into(),
            active_seq: value.active_seq,
            removed_temp_files: value.removed_temp_files.clone(),
            cleaned_backups: value.cleaned_backups.clone(),
            restored_history_sequences: value.restored_history_sequences.clone(),
            quarantined_files: value
                .quarantined_files
                .iter()
                .map(I18nFontFallbackQuarantineInput::from)
                .collect(),
            pruned_quarantine_files: value.pruned_quarantine_files.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_font(
        family: &str,
        path: &str,
        script: I18nFontFallbackScriptProfile,
    ) -> I18nFontFallbackEntryInput {
        I18nFontFallbackEntryInput {
            font_family: String::from(family),
            asset_virtual_path: String::from(path),
            script_profile: script,
            role: I18nFontFallbackRoleView::Primary,
            weight_class: 400,
            size_adjust_bps: 10_000,
            font_blake3_hex: String::from(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            glyph_count: 8_192,
        }
    }

    #[test]
    fn unit_severity_classification_helpers_cover_all_tiers() {
        assert_eq!(
            classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::SequenceGapDetected),
            I18nFontFallbackSeverity::Info
        );
        assert_eq!(
            classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::TofuGlyphDegraded),
            I18nFontFallbackSeverity::Warning
        );
        assert_eq!(
            classify_font_fallback_alert_severity(
                I18nFontFallbackAlertKind::CoverageBelowThreshold
            ),
            I18nFontFallbackSeverity::Error
        );
        assert_eq!(
            classify_font_fallback_alert_severity(I18nFontFallbackAlertKind::MissingRequiredGlyphs),
            I18nFontFallbackSeverity::Critical
        );
        assert_eq!(
            classify_font_fallback_recovery_severity(
                I18nFontFallbackRecoverySourceView::PrimaryIntact
            ),
            I18nFontFallbackSeverity::Info
        );
        assert_eq!(
            classify_font_fallback_recovery_severity(
                I18nFontFallbackRecoverySourceView::DegradedToEmpty
            ),
            I18nFontFallbackSeverity::Critical
        );
        assert_eq!(
            classify_glyph_coverage_severity(I18nFontGlyphCoverageStatus::Full, 10_000, 9_500, 0),
            I18nFontFallbackSeverity::Info
        );
        assert_eq!(
            classify_glyph_coverage_severity(
                I18nFontGlyphCoverageStatus::Degraded,
                9_800,
                9_500,
                4
            ),
            I18nFontFallbackSeverity::Warning
        );
        assert_eq!(
            classify_glyph_coverage_severity(
                I18nFontGlyphCoverageStatus::Degraded,
                9_100,
                9_500,
                9
            ),
            I18nFontFallbackSeverity::Error
        );
        assert_eq!(
            classify_glyph_coverage_severity(
                I18nFontGlyphCoverageStatus::MissingRequired,
                9_900,
                9_500,
                1
            ),
            I18nFontFallbackSeverity::Critical
        );
    }

    #[test]
    fn unit_diff_detects_reordering_and_alert_escalation() {
        let f_a = sample_font(
            "Noto Sans CJK SC",
            "fonts/cjk/sc.otf",
            I18nFontFallbackScriptProfile::Cjk,
        );
        let f_b = sample_font(
            "Inter",
            "fonts/latin/inter.ttf",
            I18nFontFallbackScriptProfile::Latin,
        );
        let f_c = sample_font(
            "Noto Color Emoji",
            "fonts/emoji/noto.ttf",
            I18nFontFallbackScriptProfile::Emoji,
        );

        let snap_1 = I18nFontFallbackSnapshotInput {
            snapshot_seq: 1,
            default_locale: String::from("en-US"),
            locale_policies: vec![I18nLocaleFontPolicyInput {
                locale_tag: String::from("zh-Hans-CN"),
                primary_script: I18nFontFallbackScriptProfile::Cjk,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_800,
                fallback_chain: vec![f_a.clone(), f_b.clone()],
            }],
            coverage_diagnostics: vec![I18nGlyphCoverageDiagnosticInput {
                locale_tag: String::from("zh-Hans-CN"),
                script_profile: I18nFontFallbackScriptProfile::Cjk,
                required_codepoints: 1000,
                covered_codepoints: 1000,
                missing_codepoints: 0,
                coverage_bps: 10_000,
                sample_missing_codepoints: BTreeSet::new(),
                status: I18nFontGlyphCoverageStatus::Full,
                resolved_by_fonts: vec![String::from("Noto Sans CJK SC")],
            }],
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            policy_blake3_hex: String::from("pol_1"),
            content_blake3_hex: String::from("doc_1"),
            policy_digest_verified: true,
            content_digest_verified: true,
        };

        let snap_2 = I18nFontFallbackSnapshotInput {
            snapshot_seq: 2,
            default_locale: String::from("en-US"),
            locale_policies: vec![I18nLocaleFontPolicyInput {
                locale_tag: String::from("zh-Hans-CN"),
                primary_script: I18nFontFallbackScriptProfile::Cjk,
                is_rtl: false,
                min_acceptable_coverage_bps: 9_800,
                fallback_chain: vec![f_b, f_a, f_c],
            }],
            coverage_diagnostics: vec![I18nGlyphCoverageDiagnosticInput {
                locale_tag: String::from("zh-Hans-CN"),
                script_profile: I18nFontFallbackScriptProfile::Cjk,
                required_codepoints: 1000,
                covered_codepoints: 950,
                missing_codepoints: 50,
                coverage_bps: 9_500,
                sample_missing_codepoints: BTreeSet::from([0x9F99]),
                status: I18nFontGlyphCoverageStatus::MissingRequired,
                resolved_by_fonts: vec![String::from("Inter"), String::from("Noto Sans CJK SC")],
            }],
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            policy_blake3_hex: String::from("pol_2"),
            content_blake3_hex: String::from("doc_2"),
            policy_digest_verified: true,
            content_digest_verified: true,
        };

        let diff = diff_font_fallback_snapshots(&snap_1, &snap_2);
        assert_eq!(diff.reordered_locale_count, 1);
        assert!(diff.locale_diffs[0].reordered);
        assert!(
            diff.locale_diffs[0]
                .added_fonts
                .contains("Noto Color Emoji")
        );
        assert_eq!(diff.coverage_diffs[0].coverage_bps_delta, -500);
        assert_eq!(diff.escalated_alert_count, 1);
        assert_eq!(diff.de_escalated_alert_count, 0);
        assert_eq!(diff.diff_blake3_hex.len(), 64);
    }
}
