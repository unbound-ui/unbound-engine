//! Deterministic multi-language font fallback and localization hot-switch inspection panel.
//!
//! Aggregates active locale state, fallback-chain candidate status, font fallback hit details,
//! cross-script (CJK/Latin/RTL/Symbols) missing-glyph and fallback alerts, and pseudo-localization
//! text-expansion overflow hints into a strongly-typed snapshot with deterministic filtering,
//! sorting, controlled debug actions (locale preview switch, pseudo-localization toggle, audit
//! snapshot refresh), domain-separated BLAKE3 digests, and canonical RON/JSON serialization
//! (including reusable-buffer `*_into(&mut String)` APIs).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    FontAuditOptions, FontCoverageAuditReport, FontFallbackRegistry, FontMatchSource, FontRole,
    FontScript, MissingGlyphRecord, TofuSeverity, build_locale_fallback_chain,
    normalize_locale_tag,
};

use crate::error::InspectorError;
use crate::i18n_qa_panel::compute_coverage_permille;

/// Schema version for serialized [`I18nFontLocaleSnapshot`] documents.
pub const I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`I18nFontLocaleSnapshot`] BLAKE3 state digests.
pub const I18N_FONT_LOCALE_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:i18n-font-locale-panel:v1\0";

/// Default integer permille budget for pseudo-localized/translated text expansion (`1350` = 135.0%).
pub const DEFAULT_TEXT_EXPANSION_BUDGET_PERMILLE: u32 = 1350;

/// Maximum permitted pseudo-localization expansion factor in integer permille (`4000` = 400.0%).
pub const MAX_PSEUDO_EXPANSION_PERMILLE: u16 = 4000;

/// Severity level for font fallback and localization inspection alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nFontLocaleAlertSeverity {
    /// Informational advisory (for example, secondary fallback font or skipped optional pack).
    Info,
    /// Non-fatal warning (for example, isolated missing glyph or moderate text expansion overflow).
    Warning,
    /// Critical alert (for example, severe tofu risk, exhausted fallback chain, or severe overflow).
    Critical,
}

impl I18nFontLocaleAlertSeverity {
    /// Returns the canonical lowercase label for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Info, `1` = Warning, `2` = Critical).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Critical => 2,
        }
    }

    /// Maps an asset-layer [`TofuSeverity`] into an inspector alert severity.
    #[must_use]
    pub const fn from_tofu_severity(severity: TofuSeverity) -> Option<Self> {
        match severity {
            TofuSeverity::None => None,
            TofuSeverity::Info => Some(Self::Info),
            TofuSeverity::Warning => Some(Self::Warning),
            TofuSeverity::Critical => Some(Self::Critical),
        }
    }
}

/// High-level cross-script grouping for multi-language font diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nScriptGroup {
    /// Latin scripts.
    Latin,
    /// East Asian CJK scripts (Simplified/Traditional Han, Japanese, Korean).
    Cjk,
    /// Right-to-left scripts (Arabic, Hebrew).
    Rtl,
    /// Symbols, punctuation, and pictographic codepoints.
    Symbols,
    /// Other scripts (Cyrillic, Greek, Devanagari, Thai, Common).
    Other,
}

impl I18nScriptGroup {
    /// Returns the canonical snake_case label for this script group.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Latin => "latin",
            Self::Cjk => "cjk",
            Self::Rtl => "rtl",
            Self::Symbols => "symbols",
            Self::Other => "other",
        }
    }

    /// Classifies an ISO-15924 [`FontScript`] into a cross-script diagnostic group.
    #[must_use]
    pub const fn from_font_script(script: FontScript) -> Self {
        match script {
            FontScript::Latin => Self::Latin,
            FontScript::HanSimplified
            | FontScript::HanTraditional
            | FontScript::Japanese
            | FontScript::Korean => Self::Cjk,
            FontScript::Arabic | FontScript::Hebrew => Self::Rtl,
            FontScript::Symbols => Self::Symbols,
            FontScript::Cyrillic
            | FontScript::Greek
            | FontScript::Devanagari
            | FontScript::Thai
            | FontScript::Common => Self::Other,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Latin => 0,
            Self::Cjk => 1,
            Self::Rtl => 2,
            Self::Symbols => 3,
            Self::Other => 4,
        }
    }
}

/// Machine-readable reason classification for missing-glyph and fallback alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nMissingGlyphReason {
    /// No font in the resolved fallback chain covers the required codepoint (tofu risk).
    NoCoveringFont,
    /// Codepoint was satisfied by a non-primary fallback font (`priority_rank > 0`).
    FallbackFontUsed,
    /// A candidate locale in the fallback chain has no registered locale pack.
    MissingLocalePack,
    /// Translated or pseudo-localized string exceeds its UI character budget.
    TextExpansionOverflow,
}

impl I18nMissingGlyphReason {
    /// Returns the canonical snake_case label for this reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCoveringFont => "no_covering_font",
            Self::FallbackFontUsed => "fallback_font_used",
            Self::MissingLocalePack => "missing_locale_pack",
            Self::TextExpansionOverflow => "text_expansion_overflow",
        }
    }

    /// Returns the default severity associated with this reason.
    #[must_use]
    pub const fn default_severity(self) -> I18nFontLocaleAlertSeverity {
        match self {
            Self::NoCoveringFont => I18nFontLocaleAlertSeverity::Critical,
            Self::MissingLocalePack | Self::TextExpansionOverflow => {
                I18nFontLocaleAlertSeverity::Warning
            }
            Self::FallbackFontUsed => I18nFontLocaleAlertSeverity::Info,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::NoCoveringFont => 0,
            Self::FallbackFontUsed => 1,
            Self::MissingLocalePack => 2,
            Self::TextExpansionOverflow => 3,
        }
    }
}

/// Resolution status of a single candidate locale hop in the fallback chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LocaleCandidateStatus {
    /// Matched a registered locale pack and became the effective active locale.
    ResolvedActive,
    /// Registered locale pack retained as a secondary fallback candidate.
    FallbackCandidate,
    /// Candidate locale has no registered pack and was skipped.
    SkippedMissingPack,
    /// Active effective locale with pseudo-localization debug overlay applied.
    PseudoOverlay,
    /// Fallback chain was exhausted without resolving any registered locale pack.
    FallbackExhausted,
}

impl LocaleCandidateStatus {
    /// Returns the canonical snake_case label for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResolvedActive => "resolved_active",
            Self::FallbackCandidate => "fallback_candidate",
            Self::SkippedMissingPack => "skipped_missing_pack",
            Self::PseudoOverlay => "pseudo_overlay",
            Self::FallbackExhausted => "fallback_exhausted",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::ResolvedActive => 0,
            Self::FallbackCandidate => 1,
            Self::SkippedMissingPack => 2,
            Self::PseudoOverlay => 3,
            Self::FallbackExhausted => 4,
        }
    }
}

/// Text writing direction for locale layout inspection.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum LocaleTextDirection {
    /// Left-to-right writing direction.
    #[default]
    Ltr,
    /// Right-to-left writing direction.
    Rtl,
}

impl LocaleTextDirection {
    /// Returns the canonical lowercase label (`"ltr"` or `"rtl"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }

    /// Returns the opposite writing direction (used when bidi mirror simulation is enabled).
    #[must_use]
    pub const fn inverted(self) -> Self {
        match self {
            Self::Ltr => Self::Rtl,
            Self::Rtl => Self::Ltr,
        }
    }

    /// Constructs a writing direction from a boolean RTL indicator.
    #[must_use]
    pub const fn from_is_rtl(is_rtl: bool) -> Self {
        if is_rtl { Self::Rtl } else { Self::Ltr }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Ltr => 0,
            Self::Rtl => 1,
        }
    }
}

/// Controlled pseudo-localization preview mode.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum PseudoPreviewMode {
    /// Pseudo-localization preview is disabled.
    #[default]
    Disabled,
    /// Light text expansion (+15%, 1150 permille).
    Compact,
    /// Standard QA text expansion (+35%, 1350 permille).
    Expanded,
    /// Standard expansion (+35%) combined with RTL/LTR bidi layout mirroring.
    BidiMirror,
    /// Custom integer permille expansion factor.
    Custom,
}

impl PseudoPreviewMode {
    /// Returns the canonical snake_case label for this preview mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Compact => "compact",
            Self::Expanded => "expanded",
            Self::BidiMirror => "bidi_mirror",
            Self::Custom => "custom",
        }
    }

    /// Returns `true` if pseudo-localization preview is active.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Disabled)
    }

    /// Returns the default expansion factor in integer permille for this mode.
    #[must_use]
    pub const fn default_expansion_permille(self) -> u16 {
        match self {
            Self::Disabled => 1000,
            Self::Compact => 1150,
            Self::Expanded | Self::BidiMirror | Self::Custom => 1350,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Compact => 1,
            Self::Expanded => 2,
            Self::BidiMirror => 3,
            Self::Custom => 4,
        }
    }
}

/// Deterministic pseudo-localization preview configuration (integer-only, zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PseudoPreviewConfig {
    /// Active pseudo-localization preview mode.
    pub mode: PseudoPreviewMode,
    /// Expansion factor in integer permille (`1000` = 100%, `1350` = 135%).
    pub expansion_permille: u16,
    /// Whether diacritic/accent substitutions are active.
    pub accent_marks: bool,
    /// Whether bracket delimiters (`[...]`) wrap rendered preview text.
    pub bracket_delimiters: bool,
    /// Whether bidirectional RTL/LTR layout mirroring is forced.
    pub rtl_mirror: bool,
}

impl Default for PseudoPreviewConfig {
    fn default() -> Self {
        Self {
            mode: PseudoPreviewMode::Disabled,
            expansion_permille: 1000,
            accent_marks: false,
            bracket_delimiters: false,
            rtl_mirror: false,
        }
    }
}

impl PseudoPreviewConfig {
    /// Creates an enabled standard expanded pseudo-localization configuration (+35%).
    #[must_use]
    pub const fn expanded() -> Self {
        Self {
            mode: PseudoPreviewMode::Expanded,
            expansion_permille: 1350,
            accent_marks: true,
            bracket_delimiters: true,
            rtl_mirror: false,
        }
    }

    /// Creates an enabled bidi-mirror pseudo-localization configuration (+35% + RTL mirror).
    #[must_use]
    pub const fn bidi_mirror() -> Self {
        Self {
            mode: PseudoPreviewMode::BidiMirror,
            expansion_permille: 1350,
            accent_marks: true,
            bracket_delimiters: true,
            rtl_mirror: true,
        }
    }

    /// Returns a normalized copy with `expansion_permille` clamped to `1000..=MAX_PSEUDO_EXPANSION_PERMILLE`.
    #[must_use]
    pub const fn normalized(mut self) -> Self {
        match self.mode {
            PseudoPreviewMode::Disabled => {
                self.expansion_permille = 1000;
            }
            PseudoPreviewMode::Compact => {
                self.expansion_permille = 1150;
            }
            PseudoPreviewMode::Expanded => {
                self.expansion_permille = 1350;
            }
            PseudoPreviewMode::BidiMirror => {
                self.expansion_permille = 1350;
                self.rtl_mirror = true;
            }
            PseudoPreviewMode::Custom => {
                if self.expansion_permille < 1000 {
                    self.expansion_permille = 1000;
                } else if self.expansion_permille > MAX_PSEUDO_EXPANSION_PERMILLE {
                    self.expansion_permille = MAX_PSEUDO_EXPANSION_PERMILLE;
                }
            }
        }
        self
    }

    /// Returns `true` if pseudo-localization preview is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.mode.is_enabled()
    }

    /// Returns the effective integer permille expansion factor.
    #[must_use]
    pub const fn effective_expansion_permille(&self) -> u16 {
        self.normalized().expansion_permille
    }

    /// Returns whether bidi mirroring is effectively active.
    #[must_use]
    pub const fn effective_rtl_mirror(&self) -> bool {
        self.is_enabled() && (self.rtl_mirror || matches!(self.mode, PseudoPreviewMode::BidiMirror))
    }
}

/// Per-locale catalog input supplied to [`I18nFontLocalePanel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalePackCatalogInput {
    /// BCP-47 locale tag for this pack.
    pub locale: String,
    /// Canonical map of localization key to translated text.
    pub entries: BTreeMap<String, String>,
    /// Total expected canonical keys for coverage calculation (defaults to `entries.len()` if 0).
    pub total_expected_keys: u64,
    /// Optional per-key maximum character budget for text-expansion overflow auditing.
    pub key_char_budgets: BTreeMap<String, u32>,
}

impl LocalePackCatalogInput {
    /// Constructs a locale pack catalog input from an order-independent iterator of `(key, value)` pairs.
    #[must_use]
    pub fn from_entries<K, V>(
        locale: impl Into<String>,
        entries: impl IntoIterator<Item = (K, V)>,
    ) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        let canonical_entries: BTreeMap<String, String> = entries
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let total_expected_keys = canonical_entries.len() as u64;
        Self {
            locale: locale.into().trim().to_owned(),
            entries: canonical_entries,
            total_expected_keys,
            key_char_budgets: BTreeMap::new(),
        }
    }

    /// Overrides the expected total key count used for integer permille coverage calculation.
    #[must_use]
    pub const fn with_total_expected_keys(mut self, total_expected_keys: u64) -> Self {
        self.total_expected_keys = total_expected_keys;
        self
    }

    /// Attaches per-key maximum character budgets for text-expansion overflow checks.
    #[must_use]
    pub fn with_key_char_budgets<K>(mut self, budgets: impl IntoIterator<Item = (K, u32)>) -> Self
    where
        K: Into<String>,
    {
        for (key, budget) in budgets {
            self.key_char_budgets.insert(key.into(), budget);
        }
        self
    }
}

/// Candidate locale entry in the resolved localization fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocaleCandidateEntry {
    /// Zero-based step index in the fallback chain.
    pub step_index: usize,
    /// Canonical BCP-47 locale tag.
    pub locale: String,
    /// Inferred ISO-15924 primary script for this locale.
    pub inferred_script: FontScript,
    /// High-level cross-script group (Latin, CJK, RTL, Symbols, Other).
    pub script_group: I18nScriptGroup,
    /// Natural writing direction for this locale.
    pub direction: LocaleTextDirection,
    /// Resolution status of this candidate hop.
    pub status: LocaleCandidateStatus,
    /// Total expected keys for this candidate pack (`0` if pack missing).
    pub total_keys: u64,
    /// Directly translated keys present in this candidate pack (`0` if pack missing).
    pub translated_keys: u64,
    /// Missing keys relative to `total_keys`.
    pub missing_keys: u64,
    /// Integer permille coverage (`0..=1000`).
    pub coverage_permille: u16,
    /// Deterministic machine-readable resolution note.
    pub reason: String,
}

/// Resolved font fallback chain entry paired with audit hit counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FontFallbackHitEntry {
    /// Zero-based priority rank in the resolved font fallback chain.
    pub priority_rank: usize,
    /// Unique font asset identifier.
    pub font_id: String,
    /// Human-readable font family name from [`unbound_engine_assets::FontAssetDescriptor`].
    pub family_name: String,
    /// Normalized virtual asset path.
    pub asset_path: String,
    /// Functional role in the fallback chain.
    pub role: FontRole,
    /// Rule provenance explaining why this font joined the chain.
    pub match_source: FontMatchSource,
    /// Number of glyph occurrences satisfied by this font during audit.
    pub hit_occurrences: u64,
    /// Number of unique Unicode codepoints satisfied by this font during audit.
    pub unique_codepoints: usize,
    /// Whether this entry is a fallback font (`priority_rank > 0`).
    pub is_fallback: bool,
    /// Share of audited glyph occurrences in integer basis points (`0..=10_000`).
    pub hit_share_bps: u32,
}

/// Text expansion overflow warning emitted for a localization key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TextExpansionWarning {
    /// Locale tag where the text expansion overflow occurred.
    pub locale: String,
    /// Localization key identifier.
    pub key: String,
    /// Original character count prior to pseudo-localization.
    pub source_chars: u32,
    /// Effective character count after applying pseudo-localization expansion.
    pub effective_chars: u32,
    /// Maximum allowed character budget for this key.
    pub max_chars: u32,
    /// Effective length relative to `max_chars` in integer permille (`1000` = 100.0%).
    pub expansion_permille: u32,
    /// Whether pseudo-localization preview was active when measured.
    pub pseudo_active: bool,
    /// Severity level for this overflow warning.
    pub severity: I18nFontLocaleAlertSeverity,
    /// Deterministic diagnostic message.
    pub message: String,
}

/// Structured multi-language font fallback or localization alert entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontLocaleAlert {
    /// Deterministic canonical identifier for this alert.
    pub alert_id: String,
    /// Locale tag associated with this alert.
    pub locale: String,
    /// ISO-15924 script associated with this alert.
    pub script: FontScript,
    /// High-level cross-script group (CJK/Latin/RTL/Symbols/Other).
    pub script_group: I18nScriptGroup,
    /// Alert severity level.
    pub severity: I18nFontLocaleAlertSeverity,
    /// Machine-readable alert reason.
    pub reason: I18nMissingGlyphReason,
    /// Optional font ID involved (for fallback hit alerts).
    pub font_id: Option<String>,
    /// Optional font family name involved (for fallback hit alerts).
    pub font_family: Option<String>,
    /// Optional localization key involved.
    pub key: Option<String>,
    /// Optional Unicode codepoint hex label (for example, `"U+4E2D"`).
    pub codepoint_hex: Option<String>,
    /// Number of glyph or key occurrences associated with this alert.
    pub occurrence_count: u64,
    /// Optional measured character length (for expansion overflow alerts).
    pub measured_length: Option<u32>,
    /// Optional maximum character budget (for expansion overflow alerts).
    pub max_length: Option<u32>,
    /// Optional expansion ratio in integer permille (`1000` = 100.0%).
    pub expansion_permille: Option<u32>,
    /// Deterministic human-readable diagnostic message.
    pub message: String,
}

/// Deterministic sort order for filtered [`I18nFontLocaleSnapshot`] alert views.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum I18nFontLocaleSortOrder {
    /// Sort by severity descending (Critical -> Warning -> Info), then locale, then alert ID.
    #[default]
    SeverityDescending,
    /// Sort by locale ascending, then severity descending, then alert ID.
    LocaleAscending,
    /// Sort by script group ascending, then severity descending, then alert ID.
    ScriptGroupAscending,
    /// Sort by font family ascending, then severity descending, then alert ID.
    FontFamilyAscending,
    /// Sort by occurrence count descending, then severity descending, then alert ID.
    OccurrencesDescending,
}

/// Deterministic filter and sort specification for querying [`I18nFontLocaleSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontLocaleFilter {
    /// Restrict results to these exact locale tags (empty means all locales).
    pub locales: BTreeSet<String>,
    /// Restrict alerts to these ISO-15924 scripts (empty means all scripts).
    pub scripts: BTreeSet<FontScript>,
    /// Restrict alerts to these cross-script groups (empty means all groups).
    pub script_groups: BTreeSet<I18nScriptGroup>,
    /// Restrict alerts to these exact severities (empty means all severities).
    pub severities: BTreeSet<I18nFontLocaleAlertSeverity>,
    /// Minimum alert severity threshold.
    pub min_severity: Option<I18nFontLocaleAlertSeverity>,
    /// Restrict font hits and alerts to these exact font family names (empty means all families).
    pub font_families: BTreeSet<String>,
    /// Restrict font hits and alerts to these exact font IDs (empty means all font IDs).
    pub font_ids: BTreeSet<String>,
    /// Restrict alerts to these missing-glyph / fallback reasons (empty means all reasons).
    pub reasons: BTreeSet<I18nMissingGlyphReason>,
    /// Keep only non-primary fallback font hits (`is_fallback == true`).
    pub only_fallback_hits: bool,
    /// Keep only missing-glyph tofu alerts (`reason == NoCoveringFont`).
    pub only_tofu_alerts: bool,
    /// Deterministic sort order applied to alerts.
    pub sort_order: I18nFontLocaleSortOrder,
}

impl I18nFontLocaleFilter {
    /// Creates an empty filter that retains all entries in default deterministic order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a locale tag to the locale filter allow-list.
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        let trimmed = locale.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.locales.insert(trimmed);
        }
        self
    }

    /// Adds an ISO-15924 script to the script filter allow-list.
    #[must_use]
    pub fn with_script(mut self, script: FontScript) -> Self {
        self.scripts.insert(script);
        self
    }

    /// Adds a cross-script group (CJK/Latin/RTL/Symbols/Other) to the filter allow-list.
    #[must_use]
    pub fn with_script_group(mut self, group: I18nScriptGroup) -> Self {
        self.script_groups.insert(group);
        self
    }

    /// Adds an exact severity level to the severity filter allow-list.
    #[must_use]
    pub fn with_severity(mut self, severity: I18nFontLocaleAlertSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Sets the minimum alert severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: I18nFontLocaleAlertSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Adds a font family name to the font-family filter allow-list.
    #[must_use]
    pub fn with_font_family(mut self, family: impl Into<String>) -> Self {
        let trimmed = family.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.font_families.insert(trimmed);
        }
        self
    }

    /// Adds a font ID to the font-ID filter allow-list.
    #[must_use]
    pub fn with_font_id(mut self, font_id: impl Into<String>) -> Self {
        let trimmed = font_id.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.font_ids.insert(trimmed);
        }
        self
    }

    /// Adds an alert reason to the reason filter allow-list.
    #[must_use]
    pub fn with_reason(mut self, reason: I18nMissingGlyphReason) -> Self {
        self.reasons.insert(reason);
        self
    }

    /// Toggles filtering font hit entries to fallback fonts only (`priority_rank > 0`).
    #[must_use]
    pub const fn with_only_fallback_hits(mut self, only_fallback_hits: bool) -> Self {
        self.only_fallback_hits = only_fallback_hits;
        self
    }

    /// Toggles filtering alerts to missing-glyph tofu alerts only.
    #[must_use]
    pub const fn with_only_tofu_alerts(mut self, only_tofu_alerts: bool) -> Self {
        self.only_tofu_alerts = only_tofu_alerts;
        self
    }

    /// Sets the deterministic sort order for alerts.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nFontLocaleSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` if no filtering predicates are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locales.is_empty()
            && self.scripts.is_empty()
            && self.script_groups.is_empty()
            && self.severities.is_empty()
            && self.min_severity.is_none()
            && self.font_families.is_empty()
            && self.font_ids.is_empty()
            && self.reasons.is_empty()
            && !self.only_fallback_hits
            && !self.only_tofu_alerts
    }

    fn matches_locale(&self, locale: &str) -> bool {
        self.locales.is_empty() || self.locales.contains(locale)
    }

    fn matches_script(&self, script: FontScript) -> bool {
        let group = I18nScriptGroup::from_font_script(script);
        (self.scripts.is_empty() || self.scripts.contains(&script))
            && (self.script_groups.is_empty() || self.script_groups.contains(&group))
    }

    fn matches_severity(&self, severity: I18nFontLocaleAlertSeverity) -> bool {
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

    fn matches_font(&self, font_id: Option<&str>, font_family: Option<&str>) -> bool {
        if !self.font_ids.is_empty() {
            match font_id {
                Some(id) if self.font_ids.contains(id) => {}
                _ => return false,
            }
        }
        if !self.font_families.is_empty() {
            match font_family {
                Some(family) if self.font_families.contains(family) => {}
                _ => return false,
            }
        }
        true
    }

    fn matches_reason(&self, reason: I18nMissingGlyphReason) -> bool {
        if self.only_tofu_alerts && reason != I18nMissingGlyphReason::NoCoveringFont {
            return false;
        }
        self.reasons.is_empty() || self.reasons.contains(&reason)
    }
}

/// Aggregate coverage and missing-glyph summary for [`I18nFontLocaleSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontLocaleSummary {
    /// Active normalized preview locale.
    pub active_locale: String,
    /// Effective resolved locale pack, if any.
    pub effective_locale: Option<String>,
    /// Whether the effective locale differed from the requested active locale.
    pub used_locale_fallback: bool,
    /// Number of candidate locales in the fallback chain.
    pub candidate_count: usize,
    /// Number of missing locale packs skipped in the fallback chain.
    pub missing_pack_candidate_count: usize,
    /// Length of the resolved font fallback chain.
    pub font_chain_len: usize,
    /// Number of fonts in the chain with at least one glyph hit.
    pub active_font_hit_count: usize,
    /// Total localization keys audited.
    pub total_keys_audited: usize,
    /// Number of audited keys with one or more missing glyphs.
    pub affected_key_count: usize,
    /// Total glyph occurrences audited.
    pub total_glyph_occurrences: u64,
    /// Total glyph occurrences covered by at least one font in the chain.
    pub covered_glyph_occurrences: u64,
    /// Total glyph occurrences satisfied by a non-primary fallback font.
    pub fallback_glyph_occurrences: u64,
    /// Total glyph occurrences missing from all fonts in the chain (tofu).
    pub missing_glyph_occurrences: u64,
    /// Number of distinct missing Unicode codepoints.
    pub unique_missing_codepoints: usize,
    /// Glyph coverage in integer basis points (`0..=10_000`, `10_000` = 100.00%).
    pub glyph_coverage_bps: u32,
    /// Active locale translation coverage in integer permille (`0..=1000`).
    pub locale_coverage_permille: u16,
    /// Number of keys exceeding their text-expansion character budget.
    pub expansion_overflow_count: usize,
    /// Total number of alerts in the snapshot.
    pub total_alert_count: usize,
    /// Alert counts grouped by canonical severity label.
    pub alert_counts_by_severity: BTreeMap<String, usize>,
    /// Alert counts grouped by canonical script group label.
    pub alert_counts_by_script_group: BTreeMap<String, usize>,
    /// Alert counts grouped by canonical reason label.
    pub alert_counts_by_reason: BTreeMap<String, usize>,
    /// Highest alert severity present in this snapshot, if any.
    pub highest_severity: Option<I18nFontLocaleAlertSeverity>,
    /// Canonical health status (`"clean"`, `"advisory"`, `"warning"`, or `"critical"`).
    pub health_status: String,
    /// Compact deterministic one-line diagnostic summary.
    pub one_line_summary: String,
}

/// Strongly-typed, deterministic multi-language font fallback and locale inspection snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontLocaleSnapshot {
    /// Schema version (always [`I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Monotonic deterministic panel revision counter (zero wall clock).
    pub revision: u64,
    /// Original locale tag requested for preview.
    pub requested_locale: String,
    /// Normalized active preview locale tag.
    pub active_locale: String,
    /// First registered locale pack resolved in the fallback chain, if any.
    pub effective_locale: Option<String>,
    /// Default fallback locale from the font registry.
    pub default_fallback_locale: String,
    /// Inferred ISO-15924 script for `active_locale`.
    pub inferred_script: FontScript,
    /// Natural writing direction for `active_locale`.
    pub base_direction: LocaleTextDirection,
    /// Effective writing direction after applying pseudo-localization bidi mirroring.
    pub effective_direction: LocaleTextDirection,
    /// Whether bidi mirroring is currently active.
    pub bidi_mirrored: bool,
    /// Current pseudo-localization preview settings.
    pub pseudo_preview: PseudoPreviewConfig,
    /// Hex-encoded BLAKE3 digest of the underlying [`FontFallbackRegistry`].
    pub registry_digest_blake3: String,
    /// Hex-encoded BLAKE3 digest of the underlying [`FontCoverageAuditReport`].
    pub audit_report_digest_blake3: String,
    /// Ordered candidate locales in the fallback chain.
    pub locale_candidates: Vec<LocaleCandidateEntry>,
    /// Ordered font fallback chain entries with glyph hit telemetry.
    pub font_fallback_hits: Vec<FontFallbackHitEntry>,
    /// Deterministically sorted missing-glyph records from the font audit.
    pub missing_glyphs: Vec<MissingGlyphRecord>,
    /// Deterministically sorted text-expansion overflow warnings.
    pub expansion_warnings: Vec<TextExpansionWarning>,
    /// Deterministically sorted font fallback and localization alerts.
    pub alerts: Vec<I18nFontLocaleAlert>,
    /// Aggregate coverage and missing-glyph summary.
    pub summary: I18nFontLocaleSummary,
    /// Domain-separated lowercase hex BLAKE3 state digest of this snapshot.
    pub state_hash_blake3: String,
}

impl I18nFontLocaleSnapshot {
    /// Produces a deterministically filtered, sorted, and re-hashed sub-snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &I18nFontLocaleFilter) -> Self {
        let locale_candidates: Vec<LocaleCandidateEntry> = self
            .locale_candidates
            .iter()
            .filter(|entry| {
                filter.matches_locale(&entry.locale) && filter.matches_script(entry.inferred_script)
            })
            .cloned()
            .collect();

        let font_fallback_hits: Vec<FontFallbackHitEntry> = self
            .font_fallback_hits
            .iter()
            .filter(|entry| {
                if filter.only_fallback_hits && !entry.is_fallback {
                    return false;
                }
                filter.matches_font(Some(&entry.font_id), Some(&entry.family_name))
            })
            .cloned()
            .collect();

        let missing_glyphs: Vec<MissingGlyphRecord> = self
            .missing_glyphs
            .iter()
            .filter(|rec| filter.matches_script(rec.script))
            .cloned()
            .collect();

        let expansion_warnings: Vec<TextExpansionWarning> = self
            .expansion_warnings
            .iter()
            .filter(|warn| {
                filter.matches_locale(&warn.locale)
                    && filter.matches_severity(warn.severity)
                    && filter.matches_reason(I18nMissingGlyphReason::TextExpansionOverflow)
            })
            .cloned()
            .collect();

        let mut alerts: Vec<I18nFontLocaleAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                filter.matches_locale(&alert.locale)
                    && filter.matches_script(alert.script)
                    && filter.matches_severity(alert.severity)
                    && filter.matches_font(alert.font_id.as_deref(), alert.font_family.as_deref())
                    && filter.matches_reason(alert.reason)
            })
            .cloned()
            .collect();
        sort_alerts(&mut alerts, filter.sort_order);

        let mut out = Self {
            schema_version: self.schema_version,
            revision: self.revision,
            requested_locale: self.requested_locale.clone(),
            active_locale: self.active_locale.clone(),
            effective_locale: self.effective_locale.clone(),
            default_fallback_locale: self.default_fallback_locale.clone(),
            inferred_script: self.inferred_script,
            base_direction: self.base_direction,
            effective_direction: self.effective_direction,
            bidi_mirrored: self.bidi_mirrored,
            pseudo_preview: self.pseudo_preview,
            registry_digest_blake3: self.registry_digest_blake3.clone(),
            audit_report_digest_blake3: self.audit_report_digest_blake3.clone(),
            locale_candidates,
            font_fallback_hits,
            missing_glyphs,
            expansion_warnings,
            alerts,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash(
            self.summary.total_keys_audited,
            self.summary.affected_key_count,
            self.summary.total_glyph_occurrences,
            self.summary.covered_glyph_occurrences,
            self.summary.fallback_glyph_occurrences,
            self.summary.missing_glyph_occurrences,
            self.summary.glyph_coverage_bps,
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

    /// Returns the lowercase hex-encoded BLAKE3 state digest stored in this snapshot.
    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        self.state_hash_blake3.clone()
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

    /// Formats a deterministic LF-only diagnostic summary suitable for clipboard or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "I18n Font Fallback & Locale Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_locale: {} (effective: {}, script: {}, dir: {})",
            self.active_locale,
            self.effective_locale.as_deref().unwrap_or("-"),
            self.inferred_script.as_iso15924(),
            self.effective_direction.as_str()
        );
        let _ = writeln!(
            out,
            "pseudo_preview: mode={} expansion={}permille bidi_mirror={}",
            self.pseudo_preview.mode.as_str(),
            self.pseudo_preview.effective_expansion_permille(),
            self.bidi_mirrored
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for hit in &self.font_fallback_hits {
            let _ = writeln!(
                out,
                "font[{}] {} ({}) hits={} unique={} share={}bps",
                hit.priority_rank,
                hit.font_id,
                hit.family_name,
                hit.hit_occurrences,
                hit.unique_codepoints,
                hit.hit_share_bps
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert [{}] {} ({}): {}",
                alert.severity.as_str(),
                alert.alert_id,
                alert.reason.as_str(),
                alert.message
            );
        }
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported i18n font locale panel schema_version {} (expected {})",
                    self.schema_version, I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_self_digest() {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "i18n font locale panel state_hash_blake3 mismatch (stored {})",
                    self.state_hash_blake3
                ),
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn recompute_summary_and_hash(
        &mut self,
        total_keys_audited: usize,
        affected_key_count: usize,
        total_glyph_occurrences: u64,
        covered_glyph_occurrences: u64,
        fallback_glyph_occurrences: u64,
        missing_glyph_occurrences: u64,
        glyph_coverage_bps: u32,
    ) {
        let used_locale_fallback = self
            .effective_locale
            .as_deref()
            .is_some_and(|eff| eff != self.active_locale);
        let candidate_count = self.locale_candidates.len();
        let missing_pack_candidate_count = self
            .locale_candidates
            .iter()
            .filter(|c| {
                matches!(
                    c.status,
                    LocaleCandidateStatus::SkippedMissingPack
                        | LocaleCandidateStatus::FallbackExhausted
                )
            })
            .count();

        let font_chain_len = self.font_fallback_hits.len();
        let active_font_hit_count = self
            .font_fallback_hits
            .iter()
            .filter(|h| h.hit_occurrences > 0)
            .count();

        let locale_coverage_permille = self
            .locale_candidates
            .iter()
            .find(|c| {
                matches!(
                    c.status,
                    LocaleCandidateStatus::ResolvedActive | LocaleCandidateStatus::PseudoOverlay
                )
            })
            .map_or(0, |c| c.coverage_permille);

        let mut alert_counts_by_severity = BTreeMap::new();
        alert_counts_by_severity.insert(
            String::from(I18nFontLocaleAlertSeverity::Info.as_str()),
            0usize,
        );
        alert_counts_by_severity.insert(
            String::from(I18nFontLocaleAlertSeverity::Warning.as_str()),
            0usize,
        );
        alert_counts_by_severity.insert(
            String::from(I18nFontLocaleAlertSeverity::Critical.as_str()),
            0usize,
        );

        let mut alert_counts_by_script_group = BTreeMap::new();
        alert_counts_by_script_group.insert(String::from(I18nScriptGroup::Latin.as_str()), 0usize);
        alert_counts_by_script_group.insert(String::from(I18nScriptGroup::Cjk.as_str()), 0usize);
        alert_counts_by_script_group.insert(String::from(I18nScriptGroup::Rtl.as_str()), 0usize);
        alert_counts_by_script_group
            .insert(String::from(I18nScriptGroup::Symbols.as_str()), 0usize);
        alert_counts_by_script_group.insert(String::from(I18nScriptGroup::Other.as_str()), 0usize);

        let mut alert_counts_by_reason = BTreeMap::new();
        alert_counts_by_reason.insert(
            String::from(I18nMissingGlyphReason::NoCoveringFont.as_str()),
            0usize,
        );
        alert_counts_by_reason.insert(
            String::from(I18nMissingGlyphReason::FallbackFontUsed.as_str()),
            0usize,
        );
        alert_counts_by_reason.insert(
            String::from(I18nMissingGlyphReason::MissingLocalePack.as_str()),
            0usize,
        );
        alert_counts_by_reason.insert(
            String::from(I18nMissingGlyphReason::TextExpansionOverflow.as_str()),
            0usize,
        );

        let mut highest_severity: Option<I18nFontLocaleAlertSeverity> = None;
        for alert in &self.alerts {
            *alert_counts_by_severity
                .entry(alert.severity.as_str().to_owned())
                .or_insert(0) += 1;
            *alert_counts_by_script_group
                .entry(alert.script_group.as_str().to_owned())
                .or_insert(0) += 1;
            *alert_counts_by_reason
                .entry(alert.reason.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, alert.severity);
        }

        let health_status = match highest_severity {
            None => String::from("clean"),
            Some(I18nFontLocaleAlertSeverity::Info) => String::from("advisory"),
            Some(I18nFontLocaleAlertSeverity::Warning) => String::from("warning"),
            Some(I18nFontLocaleAlertSeverity::Critical) => String::from("critical"),
        };

        let one_line_summary = format!(
            "status={health_status}; locale={}; effective={}; glyph_cov={glyph_coverage_bps}bps; missing_glyphs={missing_glyph_occurrences}; overflows={}; alerts={}",
            self.active_locale,
            self.effective_locale.as_deref().unwrap_or("-"),
            self.expansion_warnings.len(),
            self.alerts.len()
        );

        self.summary = I18nFontLocaleSummary {
            active_locale: self.active_locale.clone(),
            effective_locale: self.effective_locale.clone(),
            used_locale_fallback,
            candidate_count,
            missing_pack_candidate_count,
            font_chain_len,
            active_font_hit_count,
            total_keys_audited,
            affected_key_count,
            total_glyph_occurrences,
            covered_glyph_occurrences,
            fallback_glyph_occurrences,
            missing_glyph_occurrences,
            unique_missing_codepoints: self.missing_glyphs.len(),
            glyph_coverage_bps,
            locale_coverage_permille,
            expansion_overflow_count: self.expansion_warnings.len(),
            total_alert_count: self.alerts.len(),
            alert_counts_by_severity,
            alert_counts_by_script_group,
            alert_counts_by_reason,
            highest_severity,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// Controlled debug actions supported by [`I18nFontLocalePanel`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontLocaleAction {
    /// Switch the preview locale and recompute the fallback/font audit snapshot.
    SwitchPreviewLocale {
        /// Target BCP-47 locale tag to preview.
        locale: String,
    },
    /// Apply a full pseudo-localization preview configuration and recompute the snapshot.
    SetPseudoPreview {
        /// New pseudo-localization configuration.
        config: PseudoPreviewConfig,
    },
    /// Enable or disable standard pseudo-localization preview mode.
    TogglePseudoPreview {
        /// Whether pseudo-localization preview should be enabled.
        enabled: bool,
    },
    /// Re-run the font fallback and locale audit snapshot deterministically.
    RefreshAuditSnapshot,
}

/// Stateful deterministic multi-language font fallback and localization hot-switch panel.
///
/// Operates purely on [`FontFallbackRegistry`] and [`LocalePackCatalogInput`] without touching
/// wall clocks or rendering pipelines.
#[derive(Debug, Clone)]
pub struct I18nFontLocalePanel {
    registry: FontFallbackRegistry,
    audit_options: FontAuditOptions,
    locale_packs: BTreeMap<String, LocalePackCatalogInput>,
    requested_locale: String,
    active_locale: String,
    explicit_fallback_chain: Vec<String>,
    pseudo_preview: PseudoPreviewConfig,
    revision: u64,
    latest_snapshot: I18nFontLocaleSnapshot,
}

impl I18nFontLocalePanel {
    /// Creates a new panel and computes its initial deterministic audit snapshot.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if `active_locale`, any pack locale, or font audit fails validation.
    pub fn new(
        registry: FontFallbackRegistry,
        active_locale: impl Into<String>,
        locale_packs: impl IntoIterator<Item = LocalePackCatalogInput>,
    ) -> Result<Self, InspectorError> {
        Self::with_options(
            registry,
            active_locale,
            locale_packs,
            FontAuditOptions::default(),
            Vec::new(),
            PseudoPreviewConfig::default(),
        )
    }

    /// Creates a new panel with custom audit options, explicit fallback chain, and pseudo-preview config.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if locale tags or font auditing fail validation.
    pub fn with_options(
        registry: FontFallbackRegistry,
        active_locale: impl Into<String>,
        locale_packs: impl IntoIterator<Item = LocalePackCatalogInput>,
        audit_options: FontAuditOptions,
        explicit_fallback_chain: Vec<String>,
        pseudo_preview: PseudoPreviewConfig,
    ) -> Result<Self, InspectorError> {
        let requested_locale = active_locale.into().trim().to_owned();
        let normalized_active = normalize_locale_tag(&requested_locale)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;

        let mut canonical_packs = BTreeMap::new();
        for mut pack in locale_packs {
            let norm = normalize_locale_tag(&pack.locale)
                .map_err(|err| InspectorError::Asset(err.to_string()))?;
            pack.locale = norm.clone();
            if pack.total_expected_keys < pack.entries.len() as u64 {
                pack.total_expected_keys = pack.entries.len() as u64;
            }
            canonical_packs.insert(norm, pack);
        }

        let mut canonical_explicit = Vec::new();
        for raw in explicit_fallback_chain {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_locale_tag(trimmed)
                .map_err(|err| InspectorError::Asset(err.to_string()))?;
            if !canonical_explicit.contains(&norm) {
                canonical_explicit.push(norm);
            }
        }

        let normalized_pseudo = pseudo_preview.normalized();
        let revision = 1;
        let latest_snapshot = build_snapshot(
            &registry,
            &audit_options,
            &canonical_packs,
            &requested_locale,
            &normalized_active,
            &canonical_explicit,
            normalized_pseudo,
            revision,
        )?;

        Ok(Self {
            registry,
            audit_options,
            locale_packs: canonical_packs,
            requested_locale,
            active_locale: normalized_active,
            explicit_fallback_chain: canonical_explicit,
            pseudo_preview: normalized_pseudo,
            revision,
            latest_snapshot,
        })
    }

    /// Returns the latest computed deterministic panel snapshot.
    #[must_use]
    pub fn snapshot(&self) -> &I18nFontLocaleSnapshot {
        &self.latest_snapshot
    }

    /// Returns a deterministically filtered and sorted sub-view of the latest snapshot.
    #[must_use]
    pub fn filtered_snapshot(&self, filter: &I18nFontLocaleFilter) -> I18nFontLocaleSnapshot {
        self.latest_snapshot.filtered(filter)
    }

    /// Returns the current monotonic panel revision number.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns the currently active normalized preview locale.
    #[must_use]
    pub fn active_locale(&self) -> &str {
        &self.active_locale
    }

    /// Returns the current pseudo-localization preview configuration.
    #[must_use]
    pub const fn pseudo_preview(&self) -> PseudoPreviewConfig {
        self.pseudo_preview
    }

    /// Inserts or replaces a locale pack catalog without automatically refreshing until requested.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if the pack's locale tag is invalid.
    pub fn upsert_locale_pack(
        &mut self,
        mut pack: LocalePackCatalogInput,
    ) -> Result<(), InspectorError> {
        let norm = normalize_locale_tag(&pack.locale)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        pack.locale = norm.clone();
        if pack.total_expected_keys < pack.entries.len() as u64 {
            pack.total_expected_keys = pack.entries.len() as u64;
        }
        self.locale_packs.insert(norm, pack);
        Ok(())
    }

    /// Applies a controlled debug action and returns the updated deterministic snapshot.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if a target locale tag or font audit is invalid.
    pub fn apply_action(
        &mut self,
        action: I18nFontLocaleAction,
    ) -> Result<&I18nFontLocaleSnapshot, InspectorError> {
        match action {
            I18nFontLocaleAction::SwitchPreviewLocale { locale } => {
                let requested = locale.trim().to_owned();
                let normalized = normalize_locale_tag(&requested)
                    .map_err(|err| InspectorError::Asset(err.to_string()))?;
                self.requested_locale = requested;
                self.active_locale = normalized;
            }
            I18nFontLocaleAction::SetPseudoPreview { config } => {
                self.pseudo_preview = config.normalized();
            }
            I18nFontLocaleAction::TogglePseudoPreview { enabled } => {
                self.pseudo_preview = if enabled {
                    if self.pseudo_preview.is_enabled() {
                        self.pseudo_preview.normalized()
                    } else {
                        PseudoPreviewConfig::expanded()
                    }
                } else {
                    PseudoPreviewConfig::default()
                };
            }
            I18nFontLocaleAction::RefreshAuditSnapshot => {}
        }

        let next_revision = self.revision.saturating_add(1);
        let next_snapshot = build_snapshot(
            &self.registry,
            &self.audit_options,
            &self.locale_packs,
            &self.requested_locale,
            &self.active_locale,
            &self.explicit_fallback_chain,
            self.pseudo_preview,
            next_revision,
        )?;
        self.revision = next_revision;
        self.latest_snapshot = next_snapshot;
        Ok(&self.latest_snapshot)
    }

    /// Convenience helper to switch the preview locale.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if `locale` is invalid.
    pub fn switch_preview_locale(
        &mut self,
        locale: impl Into<String>,
    ) -> Result<&I18nFontLocaleSnapshot, InspectorError> {
        self.apply_action(I18nFontLocaleAction::SwitchPreviewLocale {
            locale: locale.into(),
        })
    }

    /// Convenience helper to set pseudo-localization preview configuration.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-auditing fails.
    pub fn set_pseudo_preview(
        &mut self,
        config: PseudoPreviewConfig,
    ) -> Result<&I18nFontLocaleSnapshot, InspectorError> {
        self.apply_action(I18nFontLocaleAction::SetPseudoPreview { config })
    }

    /// Convenience helper to toggle pseudo-localization preview on or off.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-auditing fails.
    pub fn toggle_pseudo_preview(
        &mut self,
        enabled: bool,
    ) -> Result<&I18nFontLocaleSnapshot, InspectorError> {
        self.apply_action(I18nFontLocaleAction::TogglePseudoPreview { enabled })
    }

    /// Convenience helper to refresh the audit snapshot deterministically.
    ///
    /// # Errors
    /// Returns [`InspectorError::Asset`] if re-auditing fails.
    pub fn refresh_audit_snapshot(&mut self) -> Result<&I18nFontLocaleSnapshot, InspectorError> {
        self.apply_action(I18nFontLocaleAction::RefreshAuditSnapshot)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    registry: &FontFallbackRegistry,
    audit_options: &FontAuditOptions,
    locale_packs: &BTreeMap<String, LocalePackCatalogInput>,
    requested_locale: &str,
    active_locale: &str,
    explicit_fallback_chain: &[String],
    pseudo_preview: PseudoPreviewConfig,
    revision: u64,
) -> Result<I18nFontLocaleSnapshot, InspectorError> {
    let mut candidate_tags = build_locale_fallback_chain(active_locale, &registry.default_locale)
        .map_err(|err| InspectorError::Asset(err.to_string()))?;
    for extra in explicit_fallback_chain {
        if !candidate_tags.contains(extra) {
            candidate_tags.push(extra.clone());
        }
    }

    let mut effective_locale: Option<String> = None;
    let mut locale_candidates = Vec::with_capacity(candidate_tags.len());
    let mut alerts = Vec::new();

    for (step_index, tag) in candidate_tags.iter().enumerate() {
        let inferred_script = FontScript::infer_from_locale(tag)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let script_group = I18nScriptGroup::from_font_script(inferred_script);
        let direction = LocaleTextDirection::from_is_rtl(inferred_script.is_rtl());

        if let Some(pack) = locale_packs.get(tag) {
            let translated = pack.entries.len() as u64;
            let total = pack.total_expected_keys.max(translated);
            let missing = total.saturating_sub(translated);
            let coverage_permille = compute_coverage_permille(translated, total);
            let (status, reason) = if effective_locale.is_none() {
                effective_locale = Some(tag.clone());
                if pseudo_preview.is_enabled() {
                    (
                        LocaleCandidateStatus::PseudoOverlay,
                        format!(
                            "resolved pack with pseudo-localization ({}permille)",
                            pseudo_preview.effective_expansion_permille()
                        ),
                    )
                } else {
                    (
                        LocaleCandidateStatus::ResolvedActive,
                        String::from("resolved active locale pack"),
                    )
                }
            } else {
                (
                    LocaleCandidateStatus::FallbackCandidate,
                    String::from("available secondary fallback pack"),
                )
            };

            locale_candidates.push(LocaleCandidateEntry {
                step_index,
                locale: tag.clone(),
                inferred_script,
                script_group,
                direction,
                status,
                total_keys: total,
                translated_keys: translated,
                missing_keys: missing,
                coverage_permille,
                reason,
            });
        } else {
            locale_candidates.push(LocaleCandidateEntry {
                step_index,
                locale: tag.clone(),
                inferred_script,
                script_group,
                direction,
                status: LocaleCandidateStatus::SkippedMissingPack,
                total_keys: 0,
                translated_keys: 0,
                missing_keys: 0,
                coverage_permille: 0,
                reason: String::from("locale pack not registered"),
            });
        }
    }

    if effective_locale.is_none() {
        if let Some(last) = locale_candidates.last_mut() {
            last.status = LocaleCandidateStatus::FallbackExhausted;
            last.reason = String::from("fallback chain exhausted without any registered pack");
        }
        let active_script = FontScript::infer_from_locale(active_locale)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        alerts.push(I18nFontLocaleAlert {
            alert_id: format!("{active_locale}::missing_locale_pack::exhausted"),
            locale: active_locale.to_owned(),
            script: active_script,
            script_group: I18nScriptGroup::from_font_script(active_script),
            severity: I18nFontLocaleAlertSeverity::Critical,
            reason: I18nMissingGlyphReason::MissingLocalePack,
            font_id: None,
            font_family: None,
            key: None,
            codepoint_hex: None,
            occurrence_count: candidate_tags.len() as u64,
            measured_length: None,
            max_length: None,
            expansion_permille: None,
            message: format!(
                "no registered locale pack found in fallback chain for `{active_locale}`"
            ),
        });
    } else {
        for cand in &locale_candidates {
            if cand.status == LocaleCandidateStatus::SkippedMissingPack {
                let sev = if cand.locale == active_locale {
                    I18nFontLocaleAlertSeverity::Warning
                } else {
                    I18nFontLocaleAlertSeverity::Info
                };
                alerts.push(I18nFontLocaleAlert {
                    alert_id: format!(
                        "{}::missing_locale_pack::step_{}",
                        cand.locale, cand.step_index
                    ),
                    locale: cand.locale.clone(),
                    script: cand.inferred_script,
                    script_group: cand.script_group,
                    severity: sev,
                    reason: I18nMissingGlyphReason::MissingLocalePack,
                    font_id: None,
                    font_family: None,
                    key: None,
                    codepoint_hex: None,
                    occurrence_count: 1,
                    measured_length: None,
                    max_length: None,
                    expansion_permille: None,
                    message: format!(
                        "locale pack `{}` is missing; resolved via fallback chain",
                        cand.locale
                    ),
                });
            }
        }
    }

    let empty_entries: BTreeMap<String, String> = BTreeMap::new();
    let audit_entries = effective_locale
        .as_deref()
        .and_then(|eff| locale_packs.get(eff))
        .map_or(&empty_entries, |pack| &pack.entries);

    let audit_report: FontCoverageAuditReport = registry
        .audit_entries(active_locale, audit_entries.iter(), audit_options)
        .map_err(|err| InspectorError::Asset(err.to_string()))?;

    let inferred_script = audit_report.resolved_chain.inferred_script;
    let base_direction = LocaleTextDirection::from_is_rtl(audit_report.resolved_chain.is_rtl);
    let bidi_mirrored = pseudo_preview.effective_rtl_mirror();
    let effective_direction = if bidi_mirrored {
        base_direction.inverted()
    } else {
        base_direction
    };

    let hit_lookup: BTreeMap<&str, (u64, usize)> = audit_report
        .font_hit_stats
        .iter()
        .map(|stat| {
            (
                stat.font_id.as_str(),
                (stat.hit_occurrences, stat.unique_codepoints),
            )
        })
        .collect();

    let mut font_fallback_hits = Vec::with_capacity(audit_report.resolved_chain.entries.len());
    for entry in &audit_report.resolved_chain.entries {
        let family_name = registry
            .fonts
            .get(&entry.font_id)
            .map_or_else(|| entry.font_id.clone(), |desc| desc.family_name.clone());
        let (hit_occurrences, unique_codepoints) = hit_lookup
            .get(entry.font_id.as_str())
            .copied()
            .unwrap_or((0, 0));
        let is_fallback = entry.priority_rank > 0;
        let hit_share_bps =
            compute_share_bps(hit_occurrences, audit_report.total_glyph_occurrences);

        if is_fallback && hit_occurrences > 0 {
            let alert_script = match &entry.source {
                FontMatchSource::ScriptFallback { script }
                | FontMatchSource::ScriptDeclared { script } => *script,
                _ => inferred_script,
            };
            alerts.push(I18nFontLocaleAlert {
                alert_id: format!(
                    "{active_locale}::fallback_font_used::{}::rank_{}",
                    entry.font_id, entry.priority_rank
                ),
                locale: active_locale.to_owned(),
                script: alert_script,
                script_group: I18nScriptGroup::from_font_script(alert_script),
                severity: I18nFontLocaleAlertSeverity::Info,
                reason: I18nMissingGlyphReason::FallbackFontUsed,
                font_id: Some(entry.font_id.clone()),
                font_family: Some(family_name.clone()),
                key: None,
                codepoint_hex: None,
                occurrence_count: hit_occurrences,
                measured_length: None,
                max_length: None,
                expansion_permille: None,
                message: format!(
                    "fallback font `{}` ({family_name}, rank {}) satisfied {hit_occurrences} glyph(s)",
                    entry.font_id, entry.priority_rank
                ),
            });
        }

        font_fallback_hits.push(FontFallbackHitEntry {
            priority_rank: entry.priority_rank,
            font_id: entry.font_id.clone(),
            family_name,
            asset_path: entry.asset_path.clone(),
            role: entry.role,
            match_source: entry.source.clone(),
            hit_occurrences,
            unique_codepoints,
            is_fallback,
            hit_share_bps,
        });
    }

    let missing_glyph_severity =
        I18nFontLocaleAlertSeverity::from_tofu_severity(audit_report.severity)
            .unwrap_or(I18nFontLocaleAlertSeverity::Warning);
    for rec in &audit_report.missing_glyphs {
        let group = I18nScriptGroup::from_font_script(rec.script);
        alerts.push(I18nFontLocaleAlert {
            alert_id: format!("{active_locale}::no_covering_font::{}", rec.codepoint_hex),
            locale: active_locale.to_owned(),
            script: rec.script,
            script_group: group,
            severity: missing_glyph_severity,
            reason: I18nMissingGlyphReason::NoCoveringFont,
            font_id: None,
            font_family: None,
            key: rec.sample_keys.first().cloned(),
            codepoint_hex: Some(rec.codepoint_hex.clone()),
            occurrence_count: rec.occurrence_count,
            measured_length: None,
            max_length: None,
            expansion_permille: None,
            message: format!(
                "missing glyph {} ({}/{}) in {} key(s), {} occurrence(s)",
                rec.codepoint_hex,
                rec.script.as_iso15924(),
                group.as_str(),
                rec.affected_key_count,
                rec.occurrence_count
            ),
        });
    }

    let mut expansion_warnings = Vec::new();
    if let Some(pack) = effective_locale
        .as_deref()
        .and_then(|eff| locale_packs.get(eff))
    {
        let expansion_factor = pseudo_preview.effective_expansion_permille() as u64;
        let bracket_overhead: u32 =
            if pseudo_preview.is_enabled() && pseudo_preview.bracket_delimiters {
                2
            } else {
                0
            };
        for (key, value) in &pack.entries {
            let Some(&max_chars) = pack.key_char_budgets.get(key) else {
                continue;
            };
            if max_chars == 0 {
                continue;
            }
            let source_chars = value.chars().count() as u32;
            let effective_chars = if pseudo_preview.is_enabled() {
                (((source_chars as u64) * expansion_factor).div_ceil(1000) as u32)
                    .saturating_add(bracket_overhead)
            } else {
                source_chars
            };
            if effective_chars > max_chars {
                let measured_permille =
                    ((effective_chars as u64 * 1000) / (max_chars as u64)) as u32;
                let severity = if measured_permille >= 1500 {
                    I18nFontLocaleAlertSeverity::Critical
                } else {
                    I18nFontLocaleAlertSeverity::Warning
                };
                let msg = format!(
                    "key `{key}` length {effective_chars} exceeds budget {max_chars} ({measured_permille}permille, pseudo={})",
                    pseudo_preview.is_enabled()
                );
                expansion_warnings.push(TextExpansionWarning {
                    locale: active_locale.to_owned(),
                    key: key.clone(),
                    source_chars,
                    effective_chars,
                    max_chars,
                    expansion_permille: measured_permille,
                    pseudo_active: pseudo_preview.is_enabled(),
                    severity,
                    message: msg.clone(),
                });
                alerts.push(I18nFontLocaleAlert {
                    alert_id: format!("{active_locale}::text_expansion_overflow::{key}"),
                    locale: active_locale.to_owned(),
                    script: inferred_script,
                    script_group: I18nScriptGroup::from_font_script(inferred_script),
                    severity,
                    reason: I18nMissingGlyphReason::TextExpansionOverflow,
                    font_id: None,
                    font_family: None,
                    key: Some(key.clone()),
                    codepoint_hex: None,
                    occurrence_count: 1,
                    measured_length: Some(effective_chars),
                    max_length: Some(max_chars),
                    expansion_permille: Some(measured_permille),
                    message: msg,
                });
            }
        }
    }

    sort_alerts(&mut alerts, I18nFontLocaleSortOrder::SeverityDescending);

    let mut snapshot = I18nFontLocaleSnapshot {
        schema_version: I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION,
        revision,
        requested_locale: requested_locale.to_owned(),
        active_locale: active_locale.to_owned(),
        effective_locale,
        default_fallback_locale: registry.default_locale.clone(),
        inferred_script,
        base_direction,
        effective_direction,
        bidi_mirrored,
        pseudo_preview,
        registry_digest_blake3: registry.config_digest_hex(),
        audit_report_digest_blake3: audit_report.report_digest_hex(),
        locale_candidates,
        font_fallback_hits,
        missing_glyphs: audit_report.missing_glyphs.clone(),
        expansion_warnings,
        alerts,
        summary: I18nFontLocaleSummary {
            active_locale: active_locale.to_owned(),
            effective_locale: None,
            used_locale_fallback: false,
            candidate_count: 0,
            missing_pack_candidate_count: 0,
            font_chain_len: 0,
            active_font_hit_count: 0,
            total_keys_audited: 0,
            affected_key_count: 0,
            total_glyph_occurrences: 0,
            covered_glyph_occurrences: 0,
            fallback_glyph_occurrences: 0,
            missing_glyph_occurrences: 0,
            unique_missing_codepoints: 0,
            glyph_coverage_bps: 0,
            locale_coverage_permille: 0,
            expansion_overflow_count: 0,
            total_alert_count: 0,
            alert_counts_by_severity: BTreeMap::new(),
            alert_counts_by_script_group: BTreeMap::new(),
            alert_counts_by_reason: BTreeMap::new(),
            highest_severity: None,
            health_status: String::from("clean"),
            one_line_summary: String::new(),
        },
        state_hash_blake3: String::new(),
    };

    snapshot.recompute_summary_and_hash(
        audit_report.total_keys_audited,
        audit_report.affected_key_count,
        audit_report.total_glyph_occurrences,
        audit_report.covered_glyph_occurrences,
        audit_report.fallback_glyph_occurrences,
        audit_report.missing_glyph_occurrences,
        audit_report.coverage_bps,
    );

    Ok(snapshot)
}

const fn compute_share_bps(part: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    let clamped = if part > total { total } else { part };
    ((clamped as u128 * 10_000) / (total as u128)) as u32
}

fn bump_max_severity(
    slot: &mut Option<I18nFontLocaleAlertSeverity>,
    candidate: I18nFontLocaleAlertSeverity,
) {
    match slot {
        Some(current) if *current >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

fn sort_alerts(alerts: &mut [I18nFontLocaleAlert], order: I18nFontLocaleSortOrder) {
    alerts.sort_by(|a, b| compare_alerts(a, b, order));
}

fn compare_alerts(
    a: &I18nFontLocaleAlert,
    b: &I18nFontLocaleAlert,
    order: I18nFontLocaleSortOrder,
) -> Ordering {
    let primary = match order {
        I18nFontLocaleSortOrder::SeverityDescending => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.locale.cmp(&b.locale)),
        I18nFontLocaleSortOrder::LocaleAscending => a
            .locale
            .cmp(&b.locale)
            .then_with(|| b.severity.rank().cmp(&a.severity.rank())),
        I18nFontLocaleSortOrder::ScriptGroupAscending => a
            .script_group
            .tag()
            .cmp(&b.script_group.tag())
            .then_with(|| b.severity.rank().cmp(&a.severity.rank())),
        I18nFontLocaleSortOrder::FontFamilyAscending => a
            .font_family
            .as_deref()
            .unwrap_or("")
            .cmp(b.font_family.as_deref().unwrap_or(""))
            .then_with(|| b.severity.rank().cmp(&a.severity.rank())),
        I18nFontLocaleSortOrder::OccurrencesDescending => b
            .occurrence_count
            .cmp(&a.occurrence_count)
            .then_with(|| b.severity.rank().cmp(&a.severity.rank())),
    };

    primary
        .then_with(|| a.reason.tag().cmp(&b.reason.tag()))
        .then_with(|| a.alert_id.cmp(&b.alert_id))
}

fn push_len_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(value) => {
            out.push(1);
            push_len_str(out, value);
        }
        None => out.push(0),
    }
}

fn push_opt_u32(out: &mut Vec<u8>, opt: Option<u32>) {
    match opt {
        Some(value) => {
            out.push(1);
            out.extend_from_slice(&value.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn encode_snapshot_canonical_bytes_into(snapshot: &I18nFontLocaleSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(I18N_FONT_LOCALE_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    out.extend_from_slice(&snapshot.revision.to_le_bytes());
    push_len_str(out, &snapshot.requested_locale);
    push_len_str(out, &snapshot.active_locale);
    push_opt_str(out, snapshot.effective_locale.as_deref());
    push_len_str(out, &snapshot.default_fallback_locale);
    push_len_str(out, snapshot.inferred_script.as_iso15924());
    out.push(snapshot.base_direction.tag());
    out.push(snapshot.effective_direction.tag());
    out.push(u8::from(snapshot.bidi_mirrored));

    out.push(snapshot.pseudo_preview.mode.tag());
    out.extend_from_slice(&snapshot.pseudo_preview.expansion_permille.to_le_bytes());
    out.push(u8::from(snapshot.pseudo_preview.accent_marks));
    out.push(u8::from(snapshot.pseudo_preview.bracket_delimiters));
    out.push(u8::from(snapshot.pseudo_preview.rtl_mirror));

    push_len_str(out, &snapshot.registry_digest_blake3);
    push_len_str(out, &snapshot.audit_report_digest_blake3);

    out.extend_from_slice(&(snapshot.locale_candidates.len() as u64).to_le_bytes());
    for cand in &snapshot.locale_candidates {
        out.extend_from_slice(&(cand.step_index as u64).to_le_bytes());
        push_len_str(out, &cand.locale);
        push_len_str(out, cand.inferred_script.as_iso15924());
        out.push(cand.script_group.tag());
        out.push(cand.direction.tag());
        out.push(cand.status.tag());
        out.extend_from_slice(&cand.total_keys.to_le_bytes());
        out.extend_from_slice(&cand.translated_keys.to_le_bytes());
        out.extend_from_slice(&cand.missing_keys.to_le_bytes());
        out.extend_from_slice(&cand.coverage_permille.to_le_bytes());
        push_len_str(out, &cand.reason);
    }

    out.extend_from_slice(&(snapshot.font_fallback_hits.len() as u64).to_le_bytes());
    for hit in &snapshot.font_fallback_hits {
        out.extend_from_slice(&(hit.priority_rank as u64).to_le_bytes());
        push_len_str(out, &hit.font_id);
        push_len_str(out, &hit.family_name);
        push_len_str(out, &hit.asset_path);
        push_len_str(out, hit.role.as_str());
        push_len_str(out, hit.match_source.kind_str());
        out.extend_from_slice(&hit.hit_occurrences.to_le_bytes());
        out.extend_from_slice(&(hit.unique_codepoints as u64).to_le_bytes());
        out.push(u8::from(hit.is_fallback));
        out.extend_from_slice(&hit.hit_share_bps.to_le_bytes());
    }

    out.extend_from_slice(&(snapshot.missing_glyphs.len() as u64).to_le_bytes());
    for rec in &snapshot.missing_glyphs {
        out.extend_from_slice(&rec.codepoint.to_le_bytes());
        push_len_str(out, &rec.codepoint_hex);
        push_len_str(out, rec.script.as_iso15924());
        out.extend_from_slice(&rec.occurrence_count.to_le_bytes());
        out.extend_from_slice(&(rec.affected_key_count as u64).to_le_bytes());
        out.extend_from_slice(&(rec.sample_keys.len() as u64).to_le_bytes());
        for key in &rec.sample_keys {
            push_len_str(out, key);
        }
    }

    out.extend_from_slice(&(snapshot.expansion_warnings.len() as u64).to_le_bytes());
    for warn in &snapshot.expansion_warnings {
        push_len_str(out, &warn.locale);
        push_len_str(out, &warn.key);
        out.extend_from_slice(&warn.source_chars.to_le_bytes());
        out.extend_from_slice(&warn.effective_chars.to_le_bytes());
        out.extend_from_slice(&warn.max_chars.to_le_bytes());
        out.extend_from_slice(&warn.expansion_permille.to_le_bytes());
        out.push(u8::from(warn.pseudo_active));
        out.push(warn.severity.rank());
        push_len_str(out, &warn.message);
    }

    out.extend_from_slice(&(snapshot.alerts.len() as u64).to_le_bytes());
    for alert in &snapshot.alerts {
        push_len_str(out, &alert.alert_id);
        push_len_str(out, &alert.locale);
        push_len_str(out, alert.script.as_iso15924());
        out.push(alert.script_group.tag());
        out.push(alert.severity.rank());
        out.push(alert.reason.tag());
        push_opt_str(out, alert.font_id.as_deref());
        push_opt_str(out, alert.font_family.as_deref());
        push_opt_str(out, alert.key.as_deref());
        push_opt_str(out, alert.codepoint_hex.as_deref());
        out.extend_from_slice(&alert.occurrence_count.to_le_bytes());
        push_opt_u32(out, alert.measured_length);
        push_opt_u32(out, alert.max_length);
        push_opt_u32(out, alert.expansion_permille);
        push_len_str(out, &alert.message);
    }
}

fn encode_lower_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use unbound_engine_assets::{
        FontAssetDescriptor, FontFallbackRegistry, FontRole, FontScript, UnicodeRangeSet,
    };

    use super::*;

    fn build_sample_registry() -> FontFallbackRegistry {
        let latin = FontAssetDescriptor::new(
            "noto-sans-latin",
            "fonts/noto_sans_latin.ttf",
            "Noto Sans",
            FontRole::Primary,
            UnicodeRangeSet::basic_latin(),
        )
        .expect("latin font")
        .with_script(FontScript::Latin)
        .with_locale("en-US")
        .expect("en-US locale");

        let cjk = FontAssetDescriptor::new(
            "noto-sans-sc",
            "fonts/noto_sans_sc.otf",
            "Noto Sans CJK SC",
            FontRole::ScriptFallback,
            UnicodeRangeSet::cjk_unified(),
        )
        .expect("cjk font")
        .with_script(FontScript::HanSimplified)
        .with_locale("zh-Hans")
        .expect("zh-Hans locale");

        let symbols = FontAssetDescriptor::new(
            "noto-symbols",
            "fonts/noto_symbols.ttf",
            "Noto Sans Symbols",
            FontRole::SymbolFallback,
            UnicodeRangeSet::common_symbols(),
        )
        .expect("symbols font")
        .with_script(FontScript::Symbols);

        FontFallbackRegistry::builder()
            .with_default_locale("en-US")
            .add_font(latin)
            .add_font(cjk)
            .add_font(symbols)
            .add_locale_rule("zh-Hans", ["noto-sans-sc", "noto-sans-latin"])
            .add_locale_rule("en-US", ["noto-sans-latin"])
            .add_script_fallback(FontScript::Symbols, ["noto-symbols"])
            .set_global_fallbacks(["noto-symbols"])
            .build()
            .expect("registry build")
    }

    #[test]
    fn panel_projects_fallback_hits_missing_glyphs_and_expansion_overflow() {
        let registry = build_sample_registry();
        let zh_pack = LocalePackCatalogInput::from_entries(
            "zh-Hans",
            [
                ("ui.title", "冒险开始★"),
                ("ui.rtl_sample", "مرحبا"),
                ("ui.short_btn", "确认开始游戏"),
            ],
        )
        .with_key_char_budgets([("ui.short_btn", 5)]);

        let en_pack = LocalePackCatalogInput::from_entries("en-US", [("ui.title", "Start")]);

        let panel = I18nFontLocalePanel::new(registry, "zh-Hans", [zh_pack, en_pack])
            .expect("panel creation");
        let snap = panel.snapshot();

        assert_eq!(snap.schema_version, I18N_FONT_LOCALE_PANEL_SCHEMA_VERSION);
        assert_eq!(snap.active_locale, "zh-Hans");
        assert_eq!(snap.effective_locale.as_deref(), Some("zh-Hans"));
        assert!(snap.verify_self_digest());
        assert!(!snap.missing_glyphs.is_empty());
        assert_eq!(snap.expansion_warnings.len(), 1);
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.reason == I18nMissingGlyphReason::NoCoveringFont
                    && a.script_group == I18nScriptGroup::Rtl)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.reason == I18nMissingGlyphReason::FallbackFontUsed
                    && a.font_family.as_deref() == Some("Noto Sans Symbols"))
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.reason == I18nMissingGlyphReason::TextExpansionOverflow)
        );
    }

    #[test]
    fn controlled_actions_switch_locale_toggle_pseudo_and_refresh() {
        let registry = build_sample_registry();
        let en_pack = LocalePackCatalogInput::from_entries("en-US", [("ui.ok", "Confirm")])
            .with_key_char_budgets([("ui.ok", 8)]);
        let zh_pack = LocalePackCatalogInput::from_entries("zh-Hans", [("ui.ok", "确认")]);

        let mut panel =
            I18nFontLocalePanel::new(registry, "en-US", [en_pack, zh_pack]).expect("panel");
        assert_eq!(panel.revision(), 1);
        assert!(panel.snapshot().expansion_warnings.is_empty());

        let pseudo_snap = panel
            .toggle_pseudo_preview(true)
            .expect("toggle pseudo")
            .clone();
        assert_eq!(panel.revision(), 2);
        assert!(pseudo_snap.pseudo_preview.is_enabled());
        assert_eq!(pseudo_snap.expansion_warnings.len(), 1);

        let zh_snap = panel
            .switch_preview_locale("zh-Hans")
            .expect("switch to zh-Hans")
            .clone();
        assert_eq!(panel.revision(), 3);
        assert_eq!(zh_snap.active_locale, "zh-Hans");
        assert_eq!(zh_snap.inferred_script, FontScript::HanSimplified);

        let refreshed = panel.refresh_audit_snapshot().expect("refresh").clone();
        assert_eq!(panel.revision(), 4);
        assert_ne!(refreshed.state_hash_blake3, zh_snap.state_hash_blake3);
    }

    #[test]
    fn ron_and_json_roundtrip_and_reused_buffer_are_byte_identical() {
        let registry = build_sample_registry();
        let pack = LocalePackCatalogInput::from_entries("zh-Hans", [("ui.greeting", "你好★")]);
        let panel = I18nFontLocalePanel::new(registry, "zh-Hans", [pack]).expect("panel");
        let snap = panel.snapshot();

        let ron_fresh = snap.to_canonical_ron().expect("ron fresh");
        let mut ron_reused = String::from("dirty-prefix-payload\r\n");
        snap.to_canonical_ron_into(&mut ron_reused)
            .expect("ron reused");
        assert_eq!(ron_fresh, ron_reused);
        let parsed_ron = I18nFontLocaleSnapshot::from_ron_str(&ron_fresh).expect("ron parse");
        assert_eq!(&parsed_ron, snap);

        let json_fresh = snap.to_canonical_json().expect("json fresh");
        let mut json_reused = String::from("dirty-json-buffer\r\n");
        snap.to_canonical_json_into(&mut json_reused)
            .expect("json reused");
        assert_eq!(json_fresh, json_reused);
        let parsed_json = I18nFontLocaleSnapshot::from_json_str(&json_fresh).expect("json parse");
        assert_eq!(&parsed_json, snap);
    }

    #[test]
    fn cross_input_order_produces_identical_snapshot_and_digest() {
        let reg_a = build_sample_registry();
        let reg_b = build_sample_registry();

        let pack_a_1 =
            LocalePackCatalogInput::from_entries("zh-Hans", [("k.b", "世界★"), ("k.a", "你好")]);
        let pack_a_2 = LocalePackCatalogInput::from_entries("en-US", [("k.a", "Hello")]);

        let pack_b_1 = LocalePackCatalogInput::from_entries("en-US", [("k.a", "Hello")]);
        let pack_b_2 =
            LocalePackCatalogInput::from_entries("zh-Hans", [("k.a", "你好"), ("k.b", "世界★")]);

        let snap_a = I18nFontLocalePanel::new(reg_a, "zh-Hans", [pack_a_1, pack_a_2])
            .expect("panel a")
            .snapshot()
            .clone();
        let snap_b = I18nFontLocalePanel::new(reg_b, "zh-Hans", [pack_b_1, pack_b_2])
            .expect("panel b")
            .snapshot()
            .clone();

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
}
