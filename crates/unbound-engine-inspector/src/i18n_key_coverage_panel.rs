//! Headless deterministic multilingual localization key coverage, placeholder
//! mismatch, and runtime fallback hit audit panel.
//!
//! Uses `BTreeMap`/`BTreeSet` exclusively with pure-integer permille coverage
//! math (`0..=1000`), domain-separated BLAKE3 state hashing, deterministic
//! JSON/RON summary export, and [`PieParticipant`] snapshot/rollback isolation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

use crate::error::InspectorError;

/// Schema version for [`CoverageAuditSnapshot`].
pub const I18N_KEY_COVERAGE_PANEL_SCHEMA_VERSION: u32 = 1;

/// Fixed-point permille scale (`1_000` permille = `100.0%`).
pub const I18N_KEY_COVERAGE_PERMILLE_SCALE: u16 = 1_000;

/// Default warning coverage threshold (`950` permille = `95.0%`).
pub const DEFAULT_WARN_COVERAGE_PERMILLE: u16 = 950;

/// Default failing coverage threshold (`800` permille = `80.0%`).
pub const DEFAULT_FAIL_COVERAGE_PERMILLE: u16 = 800;

/// Default maximum diagnostic entries retained per category per locale row.
pub const DEFAULT_MAX_DIAGNOSTICS: usize = 64;

/// Default baseline locale tag used by [`I18nKeyCoveragePanel::default`].
pub const DEFAULT_BASELINE_LOCALE: &str = "en-US";

/// Domain separation prefix for [`I18nKeyCoveragePanel::state_hash`].
pub const I18N_KEY_COVERAGE_STATE_HASH_DOMAIN: &[u8] =
    b"unbound.inspector.i18n_key_coverage_panel.v1";

/// Domain separation prefix for [`CoverageAuditSnapshot::compute_digest_hex`].
pub const I18N_KEY_COVERAGE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound.inspector.i18n_key_coverage_panel.snapshot.v1";

/// Canonical, non-empty BCP-47 / locale identifier ordered lexicographically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LocaleTag(String);

impl LocaleTag {
    /// Construct a validated [`LocaleTag`], trimming outer whitespace and
    /// rejecting empty strings.
    pub fn try_new(tag: impl Into<String>) -> Result<Self, I18nCoveragePanelError> {
        let trimmed = tag.into().trim().to_owned();
        if trimmed.is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        Ok(Self(trimmed))
    }

    /// Borrow the underlying locale tag string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for LocaleTag {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for LocaleTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical, non-empty localization key identifier ordered lexicographically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LocKeyId(String);

impl LocKeyId {
    /// Construct a validated [`LocKeyId`], trimming outer whitespace and
    /// rejecting empty strings.
    pub fn try_new(key: impl Into<String>) -> Result<Self, I18nCoveragePanelError> {
        let trimmed = key.into().trim().to_owned();
        if trimmed.is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        Ok(Self(trimmed))
    }

    /// Borrow the underlying key identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for LocKeyId {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for LocKeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Audit severity level for a single locale coverage row.
///
/// Ordered from lowest to highest severity: `Pass < Warn < Fail`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageSeverity {
    Pass,
    Warn,
    Fail,
}

impl CoverageSeverity {
    /// Stable numeric tag used in BLAKE3 hashing.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Warn => 1,
            Self::Fail => 2,
        }
    }

    /// Canonical lowercase label for deterministic rendering.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

impl fmt::Display for CoverageSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit error returned by [`I18nKeyCoveragePanel`] operations on invalid
/// input, inverted thresholds, malformed placeholders, or missing locales.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum I18nCoveragePanelError {
    /// A locale tag was empty or whitespace-only.
    EmptyLocaleTag,
    /// A localization key identifier was empty or whitespace-only.
    EmptyKeyId,
    /// Threshold configuration had `fail_permille > warn_permille` or a value
    /// greater than `1_000`.
    InvalidThresholdConfig {
        warn_permille: u16,
        fail_permille: u16,
    },
    /// Template contained an unclosed `{`, nested `{`, or unmatched `}` brace.
    UnclosedPlaceholder { key: LocKeyId, template: String },
    /// Requested locale was not registered in the audit panel.
    LocaleNotFound { locale: LocaleTag },
}

impl fmt::Display for I18nCoveragePanelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLocaleTag => f.write_str("locale tag must not be empty"),
            Self::EmptyKeyId => f.write_str("localization key id must not be empty"),
            Self::InvalidThresholdConfig {
                warn_permille,
                fail_permille,
            } => write!(
                f,
                "invalid coverage threshold config: warn={warn_permille}, fail={fail_permille} (expected 0 <= fail <= warn <= {I18N_KEY_COVERAGE_PERMILLE_SCALE})"
            ),
            Self::UnclosedPlaceholder { key, template } => write!(
                f,
                "unclosed or malformed placeholder syntax in key `{key}`: `{template}`"
            ),
            Self::LocaleNotFound { locale } => {
                write!(f, "locale `{locale}` is not registered in coverage panel")
            }
        }
    }
}

impl std::error::Error for I18nCoveragePanelError {}

/// Coverage threshold and diagnostic truncation configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageThresholdConfig {
    /// Minimum permille coverage required to avoid [`CoverageSeverity::Warn`] (`0..=1000`).
    pub warn_coverage_permille: u16,
    /// Minimum permille coverage required to avoid [`CoverageSeverity::Fail`] (`0..=1000`).
    pub fail_coverage_permille: u16,
    /// Maximum number of diagnostic items retained per category in each
    /// [`LocaleCoverageRow`].
    pub max_diagnostics: usize,
}

impl Default for CoverageThresholdConfig {
    fn default() -> Self {
        Self {
            warn_coverage_permille: DEFAULT_WARN_COVERAGE_PERMILLE,
            fail_coverage_permille: DEFAULT_FAIL_COVERAGE_PERMILLE,
            max_diagnostics: DEFAULT_MAX_DIAGNOSTICS,
        }
    }
}

impl CoverageThresholdConfig {
    /// Construct and strictly validate a threshold configuration.
    ///
    /// Returns [`I18nCoveragePanelError::InvalidThresholdConfig`] when either
    /// threshold exceeds `1_000` or when `fail_coverage_permille > warn_coverage_permille`.
    pub fn try_new(
        warn_coverage_permille: u16,
        fail_coverage_permille: u16,
        max_diagnostics: usize,
    ) -> Result<Self, I18nCoveragePanelError> {
        let cfg = Self {
            warn_coverage_permille,
            fail_coverage_permille,
            max_diagnostics,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Construct a threshold configuration by clamping out-of-range values to
    /// `0..=1000` and clamping `fail_coverage_permille <= warn_coverage_permille`.
    #[must_use]
    pub fn clamped(
        warn_coverage_permille: u16,
        fail_coverage_permille: u16,
        max_diagnostics: usize,
    ) -> Self {
        let warn = warn_coverage_permille.min(I18N_KEY_COVERAGE_PERMILLE_SCALE);
        let fail = fail_coverage_permille
            .min(I18N_KEY_COVERAGE_PERMILLE_SCALE)
            .min(warn);
        Self {
            warn_coverage_permille: warn,
            fail_coverage_permille: fail,
            max_diagnostics,
        }
    }

    /// Validate that thresholds are within `0..=1000` and `fail <= warn`.
    pub fn validate(&self) -> Result<(), I18nCoveragePanelError> {
        if self.warn_coverage_permille > I18N_KEY_COVERAGE_PERMILLE_SCALE
            || self.fail_coverage_permille > I18N_KEY_COVERAGE_PERMILLE_SCALE
            || self.fail_coverage_permille > self.warn_coverage_permille
        {
            return Err(I18nCoveragePanelError::InvalidThresholdConfig {
                warn_permille: self.warn_coverage_permille,
                fail_permille: self.fail_coverage_permille,
            });
        }
        Ok(())
    }
}

/// Single localization entry observed for a target locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleKeyEntry {
    pub key: LocKeyId,
    pub placeholders: BTreeSet<String>,
    pub fallback_hit: bool,
    pub suspected_raw_key_leak: bool,
}

impl LocaleKeyEntry {
    /// Construct a [`LocaleKeyEntry`] directly from pre-extracted metadata.
    #[must_use]
    pub fn new(
        key: LocKeyId,
        placeholders: BTreeSet<String>,
        fallback_hit: bool,
        suspected_raw_key_leak: bool,
    ) -> Self {
        Self {
            key,
            placeholders,
            fallback_hit,
            suspected_raw_key_leak,
        }
    }

    /// Construct a [`LocaleKeyEntry`] by parsing placeholders from `template`
    /// and checking for suspected raw-key leakage.
    pub fn from_template(
        key: LocKeyId,
        template: &str,
        fallback_hit: bool,
    ) -> Result<Self, I18nCoveragePanelError> {
        let placeholders = extract_placeholders(&key, template)?;
        let suspected_raw_key_leak = is_suspected_raw_key_leak(&key, template);
        Ok(Self {
            key,
            placeholders,
            fallback_hit,
            suspected_raw_key_leak,
        })
    }
}

/// Deterministic placeholder mismatch record for a single localization key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceholderMismatchDetail {
    pub key: LocKeyId,
    pub expected_placeholders: BTreeSet<String>,
    pub actual_placeholders: BTreeSet<String>,
}

/// Audited localization coverage and diagnostic summary for a single target locale.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleCoverageRow {
    pub locale: LocaleTag,
    pub baseline_total: usize,
    pub translated_count: usize,
    pub missing_count: usize,
    pub orphan_count: usize,
    pub placeholder_mismatch_count: usize,
    pub raw_key_leak_count: usize,
    pub fallback_hit_count: u64,
    pub coverage_permille: u16,
    pub severity: CoverageSeverity,
    pub missing_keys: Vec<LocKeyId>,
    pub orphan_keys: Vec<LocKeyId>,
    pub placeholder_mismatches: Vec<PlaceholderMismatchDetail>,
    pub raw_key_leak_keys: Vec<LocKeyId>,
}

/// Deterministic localization key coverage audit snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageAuditSnapshot {
    pub schema_version: u32,
    pub baseline_locale: LocaleTag,
    pub baseline_key_count: usize,
    pub thresholds: CoverageThresholdConfig,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub total_fallback_hits: u64,
    /// Locale audit rows strictly ordered lexicographically by [`LocaleTag`].
    pub rows: Vec<LocaleCoverageRow>,
    pub digest_hex: String,
}

impl CoverageAuditSnapshot {
    /// Recompute the domain-separated BLAKE3 hex digest for this snapshot.
    #[must_use]
    pub fn compute_digest_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_KEY_COVERAGE_SNAPSHOT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_str(&mut hasher, self.baseline_locale.as_str());
        hasher.update(&(self.baseline_key_count as u64).to_le_bytes());
        hasher.update(&self.thresholds.warn_coverage_permille.to_le_bytes());
        hasher.update(&self.thresholds.fail_coverage_permille.to_le_bytes());
        hasher.update(&(self.thresholds.max_diagnostics as u64).to_le_bytes());
        hasher.update(&(self.pass_count as u64).to_le_bytes());
        hasher.update(&(self.warn_count as u64).to_le_bytes());
        hasher.update(&(self.fail_count as u64).to_le_bytes());
        hasher.update(&self.total_fallback_hits.to_le_bytes());

        hasher.update(&(self.rows.len() as u64).to_le_bytes());
        for row in &self.rows {
            hash_coverage_row(&mut hasher, row);
        }

        hasher.finalize().to_hex().to_string()
    }

    /// Return `true` when `self.digest_hex` matches the recomputed digest.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.digest_hex == self.compute_digest_hex()
    }

    /// Render a deterministic plain-text summary table with `\n` line endings.
    #[must_use]
    pub fn format_summary_table(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "locale | severity | permille | translated/baseline | missing | orphan | ph_mismatch | raw_leak | fallback_hits\n",
        );
        for row in &self.rows {
            out.push_str(&format!(
                "{} | {} | {} | {}/{} | {} | {} | {} | {} | {}\n",
                row.locale,
                row.severity.as_str(),
                row.coverage_permille,
                row.translated_count,
                row.baseline_total,
                row.missing_count,
                row.orphan_count,
                row.placeholder_mismatch_count,
                row.raw_key_leak_count,
                row.fallback_hit_count,
            ));
        }
        out.push_str(&format!(
            "TOTAL | baseline={} ({} keys) | pass={} warn={} fail={} | fallback_hits={}\n",
            self.baseline_locale,
            self.baseline_key_count,
            self.pass_count,
            self.warn_count,
            self.fail_count,
            self.total_fallback_hits,
        ));
        out
    }

    /// Serialize this snapshot to deterministic pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, InspectorError> {
        serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Deserialize a snapshot from JSON.
    pub fn from_json_str(input: &str) -> Result<Self, InspectorError> {
        serde_json::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    /// Serialize this snapshot to deterministic pretty-printed RON with `\n`
    /// line endings.
    pub fn to_ron_pretty(&self) -> Result<String, InspectorError> {
        let cfg = ron::ser::PrettyConfig::new()
            .new_line("\n")
            .struct_names(true);
        ron::ser::to_string_pretty(self, cfg).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }

    /// Deserialize a snapshot from RON.
    pub fn from_ron_str(input: &str) -> Result<Self, InspectorError> {
        ron::from_str(input).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })
    }
}

#[derive(Debug, Clone)]
struct I18nCoveragePieSnapshot {
    baseline_locale: LocaleTag,
    thresholds: CoverageThresholdConfig,
    baseline_keys: BTreeMap<LocKeyId, BTreeSet<String>>,
    locale_entries: BTreeMap<LocaleTag, BTreeMap<LocKeyId, LocaleKeyEntry>>,
    runtime_fallback_hits: BTreeMap<LocaleTag, BTreeMap<LocKeyId, u64>>,
}

/// Headless deterministic multilingual localization key coverage, placeholder
/// mismatch, and runtime fallback hit audit panel.
#[derive(Debug, Clone)]
pub struct I18nKeyCoveragePanel {
    baseline_locale: LocaleTag,
    thresholds: CoverageThresholdConfig,
    baseline_keys: BTreeMap<LocKeyId, BTreeSet<String>>,
    locale_entries: BTreeMap<LocaleTag, BTreeMap<LocKeyId, LocaleKeyEntry>>,
    runtime_fallback_hits: BTreeMap<LocaleTag, BTreeMap<LocKeyId, u64>>,
    pie_snapshot: Option<I18nCoveragePieSnapshot>,
}

impl Default for I18nKeyCoveragePanel {
    fn default() -> Self {
        Self {
            baseline_locale: LocaleTag(DEFAULT_BASELINE_LOCALE.to_owned()),
            thresholds: CoverageThresholdConfig::default(),
            baseline_keys: BTreeMap::new(),
            locale_entries: BTreeMap::new(),
            runtime_fallback_hits: BTreeMap::new(),
            pie_snapshot: None,
        }
    }
}

impl I18nKeyCoveragePanel {
    /// Create a new audit panel with validated threshold configuration.
    pub fn new(
        baseline_locale: LocaleTag,
        thresholds: CoverageThresholdConfig,
    ) -> Result<Self, I18nCoveragePanelError> {
        if baseline_locale.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        thresholds.validate()?;
        Ok(Self {
            baseline_locale,
            thresholds,
            baseline_keys: BTreeMap::new(),
            locale_entries: BTreeMap::new(),
            runtime_fallback_hits: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    /// Create a new audit panel while clamping out-of-range or inverted
    /// thresholds safely without failing.
    #[must_use]
    pub fn with_clamped_thresholds(
        baseline_locale: LocaleTag,
        thresholds: CoverageThresholdConfig,
    ) -> Self {
        let clamped = CoverageThresholdConfig::clamped(
            thresholds.warn_coverage_permille,
            thresholds.fail_coverage_permille,
            thresholds.max_diagnostics,
        );
        Self {
            baseline_locale,
            thresholds: clamped,
            baseline_keys: BTreeMap::new(),
            locale_entries: BTreeMap::new(),
            runtime_fallback_hits: BTreeMap::new(),
            pie_snapshot: None,
        }
    }

    /// Active baseline locale tag.
    #[must_use]
    pub const fn baseline_locale(&self) -> &LocaleTag {
        &self.baseline_locale
    }

    /// Active coverage threshold configuration.
    #[must_use]
    pub const fn thresholds(&self) -> &CoverageThresholdConfig {
        &self.thresholds
    }

    /// Update coverage thresholds with strict validation.
    pub fn set_thresholds(
        &mut self,
        thresholds: CoverageThresholdConfig,
    ) -> Result<(), I18nCoveragePanelError> {
        thresholds.validate()?;
        self.thresholds = thresholds;
        Ok(())
    }

    /// Read-only view of baseline keys and their expected placeholder sets.
    #[must_use]
    pub const fn baseline_keys(&self) -> &BTreeMap<LocKeyId, BTreeSet<String>> {
        &self.baseline_keys
    }

    /// Register or update a baseline key with its expected placeholder set.
    pub fn register_baseline_key(
        &mut self,
        key: LocKeyId,
        placeholders: BTreeSet<String>,
    ) -> Result<(), I18nCoveragePanelError> {
        if key.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        self.baseline_keys.insert(key, placeholders);
        Ok(())
    }

    /// Register or update a baseline key by parsing placeholders from `template`.
    pub fn register_baseline_template(
        &mut self,
        key: LocKeyId,
        template: &str,
    ) -> Result<(), I18nCoveragePanelError> {
        if key.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        let placeholders = extract_placeholders(&key, template)?;
        self.baseline_keys.insert(key, placeholders);
        Ok(())
    }

    /// Remove a baseline key if present.
    pub fn remove_baseline_key(&mut self, key: &LocKeyId) -> Option<BTreeSet<String>> {
        self.baseline_keys.remove(key)
    }

    /// Register a target locale (even with zero entries) so it appears in audit
    /// snapshots.
    pub fn register_locale(&mut self, locale: LocaleTag) -> Result<(), I18nCoveragePanelError> {
        if locale.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        self.locale_entries.entry(locale).or_default();
        Ok(())
    }

    /// Remove a target locale and its runtime fallback hit counters.
    pub fn remove_locale(&mut self, locale: &LocaleTag) -> bool {
        let removed_entries = self.locale_entries.remove(locale).is_some();
        let removed_hits = self.runtime_fallback_hits.remove(locale).is_some();
        removed_entries || removed_hits
    }

    /// Insert or replace a localization entry for `locale`.
    pub fn upsert_locale_entry(
        &mut self,
        locale: LocaleTag,
        entry: LocaleKeyEntry,
    ) -> Result<(), I18nCoveragePanelError> {
        if locale.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        if entry.key.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        self.locale_entries
            .entry(locale)
            .or_default()
            .insert(entry.key.clone(), entry);
        Ok(())
    }

    /// Parse `template` for `(locale, key)` and upsert the resulting
    /// [`LocaleKeyEntry`].
    pub fn upsert_locale_template(
        &mut self,
        locale: LocaleTag,
        key: LocKeyId,
        template: &str,
        fallback_hit: bool,
    ) -> Result<(), I18nCoveragePanelError> {
        if locale.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        if key.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        let entry = LocaleKeyEntry::from_template(key, template, fallback_hit)?;
        self.locale_entries
            .entry(locale)
            .or_default()
            .insert(entry.key.clone(), entry);
        Ok(())
    }

    /// Record `count` runtime fallback hits for `(locale, key)` using
    /// saturating arithmetic. Returns the new saturated total for `(locale, key)`.
    pub fn record_fallback_hit(
        &mut self,
        locale: LocaleTag,
        key: LocKeyId,
        count: u64,
    ) -> Result<u64, I18nCoveragePanelError> {
        if locale.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyLocaleTag);
        }
        if key.as_str().trim().is_empty() {
            return Err(I18nCoveragePanelError::EmptyKeyId);
        }
        let slot = self
            .runtime_fallback_hits
            .entry(locale)
            .or_default()
            .entry(key)
            .or_insert(0);
        *slot = slot.saturating_add(count);
        Ok(*slot)
    }

    /// Clear all runtime fallback hit counters while preserving static catalog
    /// definitions and thresholds.
    pub fn clear_runtime_fallback_hits(&mut self) {
        self.runtime_fallback_hits.clear();
    }

    /// Saturated total runtime fallback hits recorded for `locale`.
    #[must_use]
    pub fn runtime_fallback_hits_for_locale(&self, locale: &LocaleTag) -> u64 {
        self.runtime_fallback_hits.get(locale).map_or(0, |per_key| {
            per_key.values().copied().fold(0u64, u64::saturating_add)
        })
    }

    /// Produce a complete deterministic audit snapshot covering all registered
    /// or hit-tracked locales in lexicographic [`LocaleTag`] order.
    #[must_use]
    pub fn snapshot(&self) -> CoverageAuditSnapshot {
        self.build_snapshot_with_predicate(|_| true)
    }

    /// Produce a deterministic audit snapshot filtered to rows whose severity
    /// equals `severity`.
    #[must_use]
    pub fn snapshot_by_severity(&self, severity: CoverageSeverity) -> CoverageAuditSnapshot {
        self.build_snapshot_with_predicate(|row| row.severity == severity)
    }

    /// Produce a deterministic audit snapshot filtered to rows whose severity
    /// is at least `min_severity`.
    #[must_use]
    pub fn snapshot_min_severity(&self, min_severity: CoverageSeverity) -> CoverageAuditSnapshot {
        self.build_snapshot_with_predicate(|row| row.severity >= min_severity)
    }

    /// Produce a single-locale deterministic audit snapshot, or return
    /// [`I18nCoveragePanelError::LocaleNotFound`] if `locale` is unknown.
    pub fn snapshot_for_locale(
        &self,
        locale: &LocaleTag,
    ) -> Result<CoverageAuditSnapshot, I18nCoveragePanelError> {
        if !self.locale_entries.contains_key(locale)
            && !self.runtime_fallback_hits.contains_key(locale)
        {
            return Err(I18nCoveragePanelError::LocaleNotFound {
                locale: locale.clone(),
            });
        }
        Ok(self.build_snapshot_with_predicate(|row| &row.locale == locale))
    }

    /// Export a single-locale deterministic pretty-printed JSON summary.
    pub fn export_locale_json(&self, locale: &LocaleTag) -> Result<String, I18nCoveragePanelError> {
        let snapshot = self.snapshot_for_locale(locale)?;
        Ok(snapshot
            .to_json_pretty()
            .unwrap_or_else(|_| "{}".to_owned()))
    }

    /// Export a single-locale deterministic pretty-printed RON summary.
    pub fn export_locale_ron(&self, locale: &LocaleTag) -> Result<String, I18nCoveragePanelError> {
        let snapshot = self.snapshot_for_locale(locale)?;
        Ok(snapshot.to_ron_pretty().unwrap_or_else(|_| "()".to_owned()))
    }

    /// Compute the domain-separated BLAKE3 state hash of this panel.
    ///
    /// Covers domain prefix `unbound.inspector.i18n_key_coverage_panel.v1`,
    /// baseline locale, threshold config, baseline key set, per-locale entries,
    /// and runtime fallback hit counters.
    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_KEY_COVERAGE_STATE_HASH_DOMAIN);
        hash_str(&mut hasher, self.baseline_locale.as_str());
        hasher.update(&self.thresholds.warn_coverage_permille.to_le_bytes());
        hasher.update(&self.thresholds.fail_coverage_permille.to_le_bytes());
        hasher.update(&(self.thresholds.max_diagnostics as u64).to_le_bytes());

        hasher.update(&(self.baseline_keys.len() as u64).to_le_bytes());
        for (key, placeholders) in &self.baseline_keys {
            hash_str(&mut hasher, key.as_str());
            hash_string_set(&mut hasher, placeholders);
        }

        hasher.update(&(self.locale_entries.len() as u64).to_le_bytes());
        for (locale, entries) in &self.locale_entries {
            hash_str(&mut hasher, locale.as_str());
            hasher.update(&(entries.len() as u64).to_le_bytes());
            for (key, entry) in entries {
                hash_str(&mut hasher, key.as_str());
                hash_str(&mut hasher, entry.key.as_str());
                hash_string_set(&mut hasher, &entry.placeholders);
                hasher.update(&[
                    u8::from(entry.fallback_hit),
                    u8::from(entry.suspected_raw_key_leak),
                ]);
            }
        }

        hasher.update(&(self.runtime_fallback_hits.len() as u64).to_le_bytes());
        for (locale, hits) in &self.runtime_fallback_hits {
            hash_str(&mut hasher, locale.as_str());
            hasher.update(&(hits.len() as u64).to_le_bytes());
            for (key, count) in hits {
                hash_str(&mut hasher, key.as_str());
                hasher.update(&count.to_le_bytes());
            }
        }

        *hasher.finalize().as_bytes()
    }

    fn build_snapshot_with_predicate<F>(&self, predicate: F) -> CoverageAuditSnapshot
    where
        F: Fn(&LocaleCoverageRow) -> bool,
    {
        let mut locales = BTreeSet::new();
        locales.extend(self.locale_entries.keys().cloned());
        locales.extend(self.runtime_fallback_hits.keys().cloned());

        let mut rows = Vec::with_capacity(locales.len());
        for locale in locales {
            let row = self.build_row(&locale);
            if predicate(&row) {
                rows.push(row);
            }
        }

        let mut pass_count = 0usize;
        let mut warn_count = 0usize;
        let mut fail_count = 0usize;
        let mut total_fallback_hits = 0u64;

        for row in &rows {
            total_fallback_hits = total_fallback_hits.saturating_add(row.fallback_hit_count);
            match row.severity {
                CoverageSeverity::Pass => pass_count = pass_count.saturating_add(1),
                CoverageSeverity::Warn => warn_count = warn_count.saturating_add(1),
                CoverageSeverity::Fail => fail_count = fail_count.saturating_add(1),
            }
        }

        let mut snapshot = CoverageAuditSnapshot {
            schema_version: I18N_KEY_COVERAGE_PANEL_SCHEMA_VERSION,
            baseline_locale: self.baseline_locale.clone(),
            baseline_key_count: self.baseline_keys.len(),
            thresholds: self.thresholds,
            pass_count,
            warn_count,
            fail_count,
            total_fallback_hits,
            rows,
            digest_hex: String::new(),
        };
        snapshot.digest_hex = snapshot.compute_digest_hex();
        snapshot
    }

    fn build_row(&self, locale: &LocaleTag) -> LocaleCoverageRow {
        let entries = self.locale_entries.get(locale);
        let max_diag = self.thresholds.max_diagnostics;
        let baseline_total = self.baseline_keys.len();

        let mut translated_count = 0usize;
        let mut missing_count = 0usize;
        let mut placeholder_mismatch_count = 0usize;
        let mut static_fallback_hits = 0u64;

        let mut missing_keys = Vec::new();
        let mut placeholder_mismatches = Vec::new();

        for (base_key, expected_placeholders) in &self.baseline_keys {
            match entries.and_then(|map| map.get(base_key)) {
                Some(entry) => {
                    if entry.fallback_hit {
                        static_fallback_hits = static_fallback_hits.saturating_add(1);
                    } else {
                        translated_count = translated_count.saturating_add(1);
                    }
                    if &entry.placeholders != expected_placeholders {
                        placeholder_mismatch_count = placeholder_mismatch_count.saturating_add(1);
                        if placeholder_mismatches.len() < max_diag {
                            placeholder_mismatches.push(PlaceholderMismatchDetail {
                                key: base_key.clone(),
                                expected_placeholders: expected_placeholders.clone(),
                                actual_placeholders: entry.placeholders.clone(),
                            });
                        }
                    }
                }
                None => {
                    missing_count = missing_count.saturating_add(1);
                    if missing_keys.len() < max_diag {
                        missing_keys.push(base_key.clone());
                    }
                }
            }
        }

        let mut orphan_count = 0usize;
        let mut orphan_keys = Vec::new();
        let mut raw_key_leak_count = 0usize;
        let mut raw_key_leak_keys = Vec::new();

        if let Some(map) = entries {
            for (key, entry) in map {
                if !self.baseline_keys.contains_key(key) {
                    orphan_count = orphan_count.saturating_add(1);
                    if orphan_keys.len() < max_diag {
                        orphan_keys.push(key.clone());
                    }
                    if entry.fallback_hit {
                        static_fallback_hits = static_fallback_hits.saturating_add(1);
                    }
                }
                if entry.suspected_raw_key_leak {
                    raw_key_leak_count = raw_key_leak_count.saturating_add(1);
                    if raw_key_leak_keys.len() < max_diag {
                        raw_key_leak_keys.push(key.clone());
                    }
                }
            }
        }

        let runtime_hits = self.runtime_fallback_hits_for_locale(locale);
        let fallback_hit_count = static_fallback_hits.saturating_add(runtime_hits);
        let coverage_permille = compute_key_coverage_permille(translated_count, baseline_total);

        let severity = if coverage_permille < self.thresholds.fail_coverage_permille
            || placeholder_mismatch_count > 0
            || raw_key_leak_count > 0
        {
            CoverageSeverity::Fail
        } else if coverage_permille < self.thresholds.warn_coverage_permille
            || orphan_count > 0
            || fallback_hit_count > 0
        {
            CoverageSeverity::Warn
        } else {
            CoverageSeverity::Pass
        };

        LocaleCoverageRow {
            locale: locale.clone(),
            baseline_total,
            translated_count,
            missing_count,
            orphan_count,
            placeholder_mismatch_count,
            raw_key_leak_count,
            fallback_hit_count,
            coverage_permille,
            severity,
            missing_keys,
            orphan_keys,
            placeholder_mismatches,
            raw_key_leak_keys,
        }
    }
}

impl PieParticipant for I18nKeyCoveragePanel {
    fn participant_name(&self) -> &'static str {
        "i18n_key_coverage_panel"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(I18nCoveragePieSnapshot {
            baseline_locale: self.baseline_locale.clone(),
            thresholds: self.thresholds,
            baseline_keys: self.baseline_keys.clone(),
            locale_entries: self.locale_entries.clone(),
            runtime_fallback_hits: self.runtime_fallback_hits.clone(),
        });
    }

    fn reset_pie_state(&mut self) {
        self.runtime_fallback_hits.clear();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.baseline_locale = snapshot.baseline_locale;
            self.thresholds = snapshot.thresholds;
            self.baseline_keys = snapshot.baseline_keys;
            self.locale_entries = snapshot.locale_entries;
            self.runtime_fallback_hits = snapshot.runtime_fallback_hits;
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

/// Pure-integer localization key coverage calculation:
/// `coverage_permille = (translated * 1000) / baseline_total`.
///
/// Safely returns `1_000` when `baseline_total == 0` (zero division-by-zero risk),
/// and clamps `translated` to `baseline_total`.
#[must_use]
pub fn compute_key_coverage_permille(translated: usize, baseline_total: usize) -> u16 {
    if baseline_total == 0 {
        return I18N_KEY_COVERAGE_PERMILLE_SCALE;
    }
    let capped = translated.min(baseline_total);
    let permille = ((capped as u128).saturating_mul(u128::from(I18N_KEY_COVERAGE_PERMILLE_SCALE)))
        / (baseline_total as u128);
    u16::try_from(permille)
        .unwrap_or(I18N_KEY_COVERAGE_PERMILLE_SCALE)
        .min(I18N_KEY_COVERAGE_PERMILLE_SCALE)
}

/// Extract brace-delimited placeholder identifiers (e.g. `{player}`, `{hp:02}`)
/// into a deterministic [`BTreeSet`].
///
/// Escaped braces `{{` and `}}` are treated as literal characters. Unclosed `{`,
/// nested `{`, or unmatched `}` return [`I18nCoveragePanelError::UnclosedPlaceholder`].
pub fn extract_placeholders(
    key: &LocKeyId,
    template: &str,
) -> Result<BTreeSet<String>, I18nCoveragePanelError> {
    let mut placeholders = BTreeSet::new();
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                if chars.peek() == Some(&'{') {
                    let _ = chars.next();
                    continue;
                }
                let mut raw_token = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '{' {
                        return Err(I18nCoveragePanelError::UnclosedPlaceholder {
                            key: key.clone(),
                            template: template.to_owned(),
                        });
                    }
                    if inner == '}' {
                        closed = true;
                        break;
                    }
                    raw_token.push(inner);
                }
                if !closed {
                    return Err(I18nCoveragePanelError::UnclosedPlaceholder {
                        key: key.clone(),
                        template: template.to_owned(),
                    });
                }
                let name = raw_token
                    .split_once(':')
                    .map_or(raw_token.as_str(), |(n, _)| n)
                    .trim();
                placeholders.insert(name.to_owned());
            }
            '}' => {
                if chars.peek() == Some(&'}') {
                    let _ = chars.next();
                    continue;
                }
                return Err(I18nCoveragePanelError::UnclosedPlaceholder {
                    key: key.clone(),
                    template: template.to_owned(),
                });
            }
            _ => {}
        }
    }

    Ok(placeholders)
}

/// Heuristic detector for suspected untranslated raw localization key leaks
/// (e.g., `"ui.menu.play"`, `"[ui.menu.play]"`, `"{{ui.menu.play}}"`, or
/// `"MISSING:ui.menu.play"`).
#[must_use]
pub fn is_suspected_raw_key_leak(key: &LocKeyId, text: &str) -> bool {
    let trimmed = text.trim();
    let k = key.as_str();
    if trimmed.is_empty() || k.is_empty() {
        return false;
    }
    if trimmed == k {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.trim() == k
    {
        return true;
    }
    if let Some(inner) = trimmed
        .strip_prefix("{{")
        .and_then(|s| s.strip_suffix("}}"))
        && inner.trim() == k
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("MISSING:")
        && rest.trim() == k
    {
        return true;
    }
    false
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_string_set(hasher: &mut blake3::Hasher, values: &BTreeSet<String>) {
    hasher.update(&(values.len() as u64).to_le_bytes());
    for value in values {
        hash_str(hasher, value);
    }
}

fn hash_coverage_row(hasher: &mut blake3::Hasher, row: &LocaleCoverageRow) {
    hash_str(hasher, row.locale.as_str());
    hasher.update(&(row.baseline_total as u64).to_le_bytes());
    hasher.update(&(row.translated_count as u64).to_le_bytes());
    hasher.update(&(row.missing_count as u64).to_le_bytes());
    hasher.update(&(row.orphan_count as u64).to_le_bytes());
    hasher.update(&(row.placeholder_mismatch_count as u64).to_le_bytes());
    hasher.update(&(row.raw_key_leak_count as u64).to_le_bytes());
    hasher.update(&row.fallback_hit_count.to_le_bytes());
    hasher.update(&row.coverage_permille.to_le_bytes());
    hasher.update(&[row.severity.tag()]);

    hasher.update(&(row.missing_keys.len() as u64).to_le_bytes());
    for key in &row.missing_keys {
        hash_str(hasher, key.as_str());
    }

    hasher.update(&(row.orphan_keys.len() as u64).to_le_bytes());
    for key in &row.orphan_keys {
        hash_str(hasher, key.as_str());
    }

    hasher.update(&(row.placeholder_mismatches.len() as u64).to_le_bytes());
    for mismatch in &row.placeholder_mismatches {
        hash_str(hasher, mismatch.key.as_str());
        hash_string_set(hasher, &mismatch.expected_placeholders);
        hash_string_set(hasher, &mismatch.actual_placeholders);
    }

    hasher.update(&(row.raw_key_leak_keys.len() as u64).to_le_bytes());
    for key in &row.raw_key_leak_keys {
        hash_str(hasher, key.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permille_handles_zero_baseline_and_bounds() {
        assert_eq!(compute_key_coverage_permille(0, 0), 1_000);
        assert_eq!(compute_key_coverage_permille(5, 0), 1_000);
        assert_eq!(compute_key_coverage_permille(0, 10), 0);
        assert_eq!(compute_key_coverage_permille(3, 4), 750);
        assert_eq!(compute_key_coverage_permille(12, 10), 1_000);
    }

    #[test]
    fn placeholder_extraction_handles_escaped_and_unclosed_braces() {
        let key = LocKeyId::try_new("hud.hp").expect("key");
        let parsed = extract_placeholders(&key, "HP: {current}/{max:03} ({{raw}})").expect("ok");
        assert_eq!(
            parsed,
            BTreeSet::from(["current".to_owned(), "max".to_owned()])
        );

        let err = extract_placeholders(&key, "HP: {current").expect_err("unclosed");
        assert!(matches!(
            err,
            I18nCoveragePanelError::UnclosedPlaceholder { .. }
        ));
    }
}
