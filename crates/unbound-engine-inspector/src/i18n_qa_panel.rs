//! Deterministic localization and narrative QA inspection panel.
//!
//! Provides a strongly-typed, read-only inspection model for active locale state,
//! integer-permille coverage metrics, QA alert filtering (missing keys, placeholder
//! mismatches, text expansion overflow, fallback usage, hot-reload rollbacks),
//! pseudo-localization toggles, hot-reload transaction history, canonical LF JSON
//! serialization, domain-separated `blake3` state digests, and snapshot diffing.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;
use crate::protocol::deserialize_json;

/// Schema version for serialized [`I18nQaPanelSnapshot`] documents.
pub const I18N_QA_PANEL_SCHEMA_VERSION: u32 = 1;

/// Domain separation prefix for [`I18nQaPanelSnapshot`] `blake3` state digests.
pub const I18N_QA_PANEL_DIGEST_DOMAIN: &[u8] = b"unbound-engine-inspector:i18n-qa-panel:v1\0";

/// Severity level for localization and narrative QA alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nQaSeverity {
    /// Informational advisory (for example, expected fallback resolution).
    Info,
    /// Non-fatal QA warning (for example, text expansion overflow).
    Warning,
    /// Blocking QA error (for example, missing key, placeholder conflict, or rollback).
    Error,
}

impl I18nQaSeverity {
    /// Returns the canonical lowercase string label for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    /// Returns a deterministic numeric rank (`0` = Info, `1` = Warning, `2` = Error).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

/// Category of a localization or narrative QA alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nQaAlertKind {
    /// A localization key is missing in the target locale catalog.
    MissingKey,
    /// Placeholder variables in a translation disagree with the source string.
    PlaceholderMismatch,
    /// Translated or pseudo-localized text exceeds its UI layout budget.
    TextExpansionOverflow,
    /// A key resolved through a fallback locale instead of the active locale.
    FallbackUsed,
    /// A hot-reload transaction failed validation and was rolled back.
    HotReloadRollback,
}

impl I18nQaAlertKind {
    /// Returns the canonical snake_case string label for this alert kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingKey => "missing_key",
            Self::PlaceholderMismatch => "placeholder_mismatch",
            Self::TextExpansionOverflow => "text_expansion_overflow",
            Self::FallbackUsed => "fallback_used",
            Self::HotReloadRollback => "hot_reload_rollback",
        }
    }

    /// Returns the default QA severity associated with this alert kind.
    #[must_use]
    pub const fn default_severity(self) -> I18nQaSeverity {
        match self {
            Self::MissingKey | Self::PlaceholderMismatch | Self::HotReloadRollback => {
                I18nQaSeverity::Error
            }
            Self::TextExpansionOverflow => I18nQaSeverity::Warning,
            Self::FallbackUsed => I18nQaSeverity::Info,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::MissingKey => 0,
            Self::PlaceholderMismatch => 1,
            Self::TextExpansionOverflow => 2,
            Self::FallbackUsed => 3,
            Self::HotReloadRollback => 4,
        }
    }
}

/// Outcome status of a localization hot-reload transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nHotReloadStatus {
    /// The catalog update validated cleanly and was committed.
    Committed,
    /// The catalog update failed validation and was rolled back to the prior revision.
    RolledBack,
}

impl I18nHotReloadStatus {
    /// Returns the canonical snake_case label for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::RolledBack => "rolled_back",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Committed => 0,
            Self::RolledBack => 1,
        }
    }
}

/// Deterministic ordering mode for [`LocaleCoverageRow`] entries.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum I18nLocaleSortOrder {
    /// Sort lexicographically by locale tag ascending.
    #[default]
    LocaleAscending,
    /// Sort by integer permille coverage ascending (least covered first).
    CoverageAscending,
    /// Sort by integer permille coverage descending (most covered first).
    CoverageDescending,
    /// Sort by alert count descending, then locale tag ascending.
    AlertCountDescending,
}

/// Read-only pseudo-localization QA toggle state (integer-only, zero floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PseudoLocalizationState {
    /// Whether pseudo-localization is currently active.
    pub enabled: bool,
    /// Target expansion factor in integer permille (`1000` = 100%, `1350` = 135%).
    pub expansion_permille: u16,
    /// Whether diacritic/accent substitutions are enabled.
    pub accent_marks: bool,
    /// Whether bracket delimiters (for example, `[...]`) wrap rendered strings.
    pub bracket_delimiters: bool,
    /// Whether right-to-left layout mirroring is active.
    pub rtl_mirror: bool,
}

impl Default for PseudoLocalizationState {
    fn default() -> Self {
        Self {
            enabled: false,
            expansion_permille: 1000,
            accent_marks: false,
            bracket_delimiters: false,
            rtl_mirror: false,
        }
    }
}

/// Computes deterministic integer permille coverage in `0..=1000` without floating point.
///
/// Returns `0` when `total_keys == 0`, and clamps `translated_keys` to `total_keys`.
#[must_use]
pub const fn compute_coverage_permille(translated_keys: u64, total_keys: u64) -> u16 {
    if total_keys == 0 {
        return 0;
    }
    let clamped = if translated_keys > total_keys {
        total_keys
    } else {
        translated_keys
    };
    ((clamped as u128 * 1000) / (total_keys as u128)) as u16
}

/// Per-locale translation coverage and alert summary row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleCoverageRow {
    /// Canonical locale tag (for example, `"en-US"`, `"zh-Hans"`, `"ja-JP"`).
    pub locale: String,
    /// Whether this locale is the currently active runtime locale.
    pub is_active: bool,
    /// Zero-based position in the active fallback chain, if present.
    pub fallback_rank: Option<u32>,
    /// Total number of canonical keys tracked for this locale.
    pub total_keys: u64,
    /// Number of keys directly translated in this locale.
    pub translated_keys: u64,
    /// Number of keys missing from this locale.
    pub missing_keys: u64,
    /// Number of keys satisfied via fallback locale resolution.
    pub fallback_keys: u64,
    /// Integer permille coverage in `0..=1000` (`1000` = 100.0%).
    pub coverage_permille: u16,
    /// Number of QA alerts currently attributed to this locale.
    pub alert_count: usize,
    /// Highest alert severity attributed to this locale, if any.
    pub max_alert_severity: Option<I18nQaSeverity>,
}

impl LocaleCoverageRow {
    /// Creates a new coverage row with integer permille coverage derived from counts.
    #[must_use]
    pub fn new(
        locale: impl Into<String>,
        total_keys: u64,
        translated_keys: u64,
        missing_keys: u64,
        fallback_keys: u64,
    ) -> Self {
        let clamped_translated = translated_keys.min(total_keys);
        Self {
            locale: locale.into().trim().to_owned(),
            is_active: false,
            fallback_rank: None,
            total_keys,
            translated_keys: clamped_translated,
            missing_keys,
            fallback_keys,
            coverage_permille: compute_coverage_permille(clamped_translated, total_keys),
            alert_count: 0,
            max_alert_severity: None,
        }
    }

    /// Returns `true` if this locale is incomplete (`coverage_permille < 1000` or `missing_keys > 0`).
    #[must_use]
    pub const fn is_incomplete(&self) -> bool {
        self.coverage_permille < 1000 || self.missing_keys > 0
    }
}

/// Structured localization or narrative QA alert entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nQaAlert {
    /// Locale tag where the alert occurred.
    pub locale: String,
    /// Localization or narrative namespace (for example, `"ui.hud"`, `"dialogue.ch1"`).
    pub namespace: String,
    /// Canonical string or dialogue key identifier.
    pub key: String,
    /// Category of the QA alert.
    pub kind: I18nQaAlertKind,
    /// Severity level of the QA alert.
    pub severity: I18nQaSeverity,
    /// Expected placeholder identifiers (populated for [`I18nQaAlertKind::PlaceholderMismatch`]).
    pub expected_placeholders: BTreeSet<String>,
    /// Actual placeholder identifiers found in the translation.
    pub actual_placeholders: BTreeSet<String>,
    /// Measured rendered/character length (populated for [`I18nQaAlertKind::TextExpansionOverflow`]).
    pub measured_length: Option<u32>,
    /// Maximum allowed length budget.
    pub max_length: Option<u32>,
    /// Measured expansion ratio in integer permille (`1000` = 100%).
    pub expansion_permille: Option<u32>,
    /// Human-readable deterministic diagnostic message.
    pub message: String,
}

impl I18nQaAlert {
    /// Creates a new QA alert with the default severity for `kind`.
    #[must_use]
    pub fn new(
        locale: impl Into<String>,
        namespace: impl Into<String>,
        key: impl Into<String>,
        kind: I18nQaAlertKind,
        message: impl Into<String>,
    ) -> Self {
        Self {
            locale: locale.into().trim().to_owned(),
            namespace: namespace.into().trim().to_owned(),
            key: key.into().trim().to_owned(),
            kind,
            severity: kind.default_severity(),
            expected_placeholders: BTreeSet::new(),
            actual_placeholders: BTreeSet::new(),
            measured_length: None,
            max_length: None,
            expansion_permille: None,
            message: message.into(),
        }
    }

    /// Overrides the severity of this alert.
    #[must_use]
    pub const fn with_severity(mut self, severity: I18nQaSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Attaches expected and actual placeholder sets for placeholder-mismatch diagnostics.
    #[must_use]
    pub fn with_placeholders(
        mut self,
        expected: impl IntoIterator<Item = impl Into<String>>,
        actual: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.expected_placeholders = expected.into_iter().map(Into::into).collect();
        self.actual_placeholders = actual.into_iter().map(Into::into).collect();
        self
    }

    /// Attaches integer length-overflow measurements and computes integer permille expansion.
    #[must_use]
    pub const fn with_overflow_metrics(mut self, measured_length: u32, max_length: u32) -> Self {
        self.measured_length = Some(measured_length);
        self.max_length = Some(max_length);
        self.expansion_permille = if max_length == 0 {
            None
        } else {
            Some(((measured_length as u64 * 1000) / (max_length as u64)) as u32)
        };
        self
    }

    /// Returns a canonical stable identifier for diffing and log reporting.
    #[must_use]
    pub fn alert_id(&self) -> String {
        format!(
            "{}::{}::{}::{}",
            self.locale,
            self.namespace,
            self.key,
            self.kind.as_str()
        )
    }
}

/// Record of a recent localization or narrative catalog hot-reload transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nHotReloadRecord {
    /// Monotonic catalog revision number for this transaction.
    pub revision: u64,
    /// Deterministic engine tick at which the reload transaction completed.
    pub tick: u64,
    /// Locale tag affected by the hot-reload transaction.
    pub locale: String,
    /// Namespace affected by the hot-reload transaction.
    pub namespace: String,
    /// Whether the transaction committed or rolled back.
    pub status: I18nHotReloadStatus,
    /// Number of keys added in this transaction.
    pub keys_added: u64,
    /// Number of existing keys updated in this transaction.
    pub keys_updated: u64,
    /// Number of keys removed in this transaction.
    pub keys_removed: u64,
    /// Optional lowercase hex `blake3` digest of the reloaded catalog payload.
    pub content_blake3: Option<String>,
    /// Optional deterministic reason when `status == I18nHotReloadStatus::RolledBack`.
    pub rollback_reason: Option<String>,
}

/// Filter criteria for querying a deterministic sub-view of [`I18nQaPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nQaPanelFilter {
    /// Restrict output to these exact locale tags (empty means all locales).
    pub locales: BTreeSet<String>,
    /// Restrict alerts, reloads, and digests to these namespaces (empty means all).
    pub namespaces: BTreeSet<String>,
    /// Restrict alerts to these kinds (empty means all kinds).
    pub alert_kinds: BTreeSet<I18nQaAlertKind>,
    /// Restrict alerts to these exact severities (empty means all severities).
    pub severities: BTreeSet<I18nQaSeverity>,
    /// Minimum alert severity threshold.
    pub min_severity: Option<I18nQaSeverity>,
    /// Optional prefix filter applied to alert keys (and `namespace::key`).
    pub key_prefix: Option<String>,
    /// Keep only locales with `coverage_permille < 1000` or `missing_keys > 0`.
    pub only_incomplete_locales: bool,
    /// Keep only hot-reload records with [`I18nHotReloadStatus::RolledBack`].
    pub only_rolled_back_reloads: bool,
    /// Deterministic sort order for `locale_coverage` rows.
    pub sort_order: I18nLocaleSortOrder,
}

impl I18nQaPanelFilter {
    /// Creates an empty filter that retains all records in default order.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a locale tag to the locale allow-list.
    #[must_use]
    pub fn with_locale(mut self, locale: impl Into<String>) -> Self {
        let trimmed = locale.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.locales.insert(trimmed);
        }
        self
    }

    /// Adds a namespace to the namespace allow-list.
    #[must_use]
    pub fn with_namespace(mut self, namespace: impl Into<String>) -> Self {
        let trimmed = namespace.into().trim().to_owned();
        if !trimmed.is_empty() {
            self.namespaces.insert(trimmed);
        }
        self
    }

    /// Adds an alert kind to the kind allow-list.
    #[must_use]
    pub fn with_alert_kind(mut self, kind: I18nQaAlertKind) -> Self {
        self.alert_kinds.insert(kind);
        self
    }

    /// Adds an exact severity level to the severity allow-list.
    #[must_use]
    pub fn with_severity(mut self, severity: I18nQaSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    /// Sets the minimum severity threshold.
    #[must_use]
    pub const fn with_min_severity(mut self, severity: I18nQaSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    /// Sets a key prefix filter for alerts.
    #[must_use]
    pub fn with_key_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.key_prefix = Some(prefix.into());
        self
    }

    /// Toggles filtering to incomplete locales only.
    #[must_use]
    pub const fn with_only_incomplete_locales(mut self, only_incomplete: bool) -> Self {
        self.only_incomplete_locales = only_incomplete;
        self
    }

    /// Toggles filtering to rolled-back hot-reload records only.
    #[must_use]
    pub const fn with_only_rolled_back_reloads(mut self, only_rolled_back: bool) -> Self {
        self.only_rolled_back_reloads = only_rolled_back;
        self
    }

    /// Sets the sort order for locale coverage rows.
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: I18nLocaleSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// Returns `true` if no filtering predicates are active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.locales.is_empty()
            && self.namespaces.is_empty()
            && self.alert_kinds.is_empty()
            && self.severities.is_empty()
            && self.min_severity.is_none()
            && self.normalized_key_prefix().is_none()
            && !self.only_incomplete_locales
            && !self.only_rolled_back_reloads
    }

    fn normalized_key_prefix(&self) -> Option<String> {
        self.key_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn matches_locale(&self, locale: &str) -> bool {
        self.locales.is_empty() || self.locales.contains(locale)
    }

    fn matches_namespace(&self, namespace: &str) -> bool {
        self.namespaces.is_empty() || self.namespaces.contains(namespace)
    }

    fn matches_alert_kind(&self, kind: I18nQaAlertKind) -> bool {
        self.alert_kinds.is_empty() || self.alert_kinds.contains(&kind)
    }

    fn matches_severity(&self, severity: I18nQaSeverity) -> bool {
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

/// Raw inputs used to construct a canonical [`I18nQaPanelSnapshot`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct I18nQaPanelInput {
    /// Currently active runtime locale tag.
    pub active_locale: String,
    /// Ordered fallback locale chain (highest priority first).
    pub fallback_chain: Vec<String>,
    /// Current pseudo-localization toggle state.
    pub pseudo_localization: PseudoLocalizationState,
    /// Per-locale coverage metrics (order-independent; sorted canonically on build).
    pub locale_coverage: Vec<LocaleCoverageRow>,
    /// QA alerts (order-independent; sorted and deduplicated canonically on build).
    pub alerts: Vec<I18nQaAlert>,
    /// Recent hot-reload transaction records (order-independent; sorted canonically on build).
    pub hot_reload_records: Vec<I18nHotReloadRecord>,
    /// Optional per-namespace `blake3` content digests.
    pub namespace_digests: BTreeMap<String, String>,
}

/// Aggregate summary metrics computed deterministically for an [`I18nQaPanelSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nQaPanelSummary {
    /// Total number of locales represented in `locale_coverage`.
    pub locale_count: usize,
    /// Number of locales with 100.0% coverage (`coverage_permille == 1000` and `missing_keys == 0`).
    pub complete_locale_count: usize,
    /// Number of locales with incomplete coverage.
    pub incomplete_locale_count: usize,
    /// Sum of `total_keys` across all rows.
    pub total_keys: u64,
    /// Sum of `translated_keys` across all rows.
    pub translated_keys: u64,
    /// Sum of `missing_keys` across all rows.
    pub missing_keys: u64,
    /// Sum of `fallback_keys` across all rows.
    pub fallback_keys: u64,
    /// Aggregate integer permille coverage across all rows (`0..=1000`).
    pub overall_coverage_permille: u16,
    /// Total number of QA alerts in the snapshot.
    pub total_alert_count: usize,
    /// Alert counts grouped by canonical kind label.
    pub alert_counts_by_kind: BTreeMap<String, usize>,
    /// Alert counts grouped by canonical severity label.
    pub severity_counts: BTreeMap<String, usize>,
    /// Total number of hot-reload records in the snapshot.
    pub hot_reload_count: usize,
    /// Number of hot-reload records with [`I18nHotReloadStatus::RolledBack`].
    pub hot_reload_rollback_count: usize,
    /// Highest hot-reload revision present, if any.
    pub latest_revision: Option<u64>,
    /// Highest severity observed across alerts and rollbacks, if any.
    pub highest_severity: Option<I18nQaSeverity>,
    /// Canonical health status (`"clean"`, `"advisory"`, `"warning"`, or `"error"`).
    pub health_status: String,
    /// Compact deterministic one-line status summary.
    pub one_line_summary: String,
}

/// Strongly-typed, read-only localization and narrative QA panel snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nQaPanelSnapshot {
    /// Schema version (always [`I18N_QA_PANEL_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Currently active runtime locale tag.
    pub active_locale: String,
    /// Ordered deduplicated fallback locale chain.
    pub fallback_chain: Vec<String>,
    /// Current pseudo-localization QA toggle state.
    pub pseudo_localization: PseudoLocalizationState,
    /// Deterministically sorted per-locale coverage rows.
    pub locale_coverage: Vec<LocaleCoverageRow>,
    /// Deterministically sorted and deduplicated QA alerts.
    pub alerts: Vec<I18nQaAlert>,
    /// Deterministically sorted and deduplicated hot-reload transaction records.
    pub hot_reload_records: Vec<I18nHotReloadRecord>,
    /// Deterministic map of namespace to `blake3` content digest.
    pub namespace_digests: BTreeMap<String, String>,
    /// Aggregate QA summary metrics.
    pub summary: I18nQaPanelSummary,
    /// Domain-separated lowercase hex `blake3` state digest.
    pub state_hash_blake3: String,
}

/// Deterministic difference report between two [`I18nQaPanelSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct I18nQaPanelDiff {
    /// State hash of the `before` snapshot.
    pub before_state_hash: String,
    /// State hash of the `after` snapshot.
    pub after_state_hash: String,
    /// Whether the canonical state hash changed.
    pub state_hash_changed: bool,
    /// Whether `active_locale` changed.
    pub active_locale_changed: bool,
    /// Whether `fallback_chain` changed.
    pub fallback_chain_changed: bool,
    /// Whether `pseudo_localization` changed.
    pub pseudo_localization_changed: bool,
    /// Locales newly added in `after`, sorted ascending.
    pub added_locales: Vec<String>,
    /// Locales removed since `before`, sorted ascending.
    pub removed_locales: Vec<String>,
    /// Integer permille coverage deltas (`after - before`) for locales whose coverage changed.
    pub coverage_permille_deltas: BTreeMap<String, i32>,
    /// Canonical alert IDs newly introduced in `after`, sorted ascending.
    pub added_alerts: Vec<String>,
    /// Canonical alert IDs resolved since `before`, sorted ascending.
    pub resolved_alerts: Vec<String>,
    /// Hot-reload revisions newly added in `after`, sorted ascending.
    pub added_reload_revisions: Vec<u64>,
    /// Hot-reload revisions no longer present in `after`, sorted ascending.
    pub removed_reload_revisions: Vec<u64>,
}

impl I18nQaPanelDiff {
    /// Returns `true` if no tracked state or hash differences were observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.state_hash_changed
            && !self.active_locale_changed
            && !self.fallback_chain_changed
            && !self.pseudo_localization_changed
            && self.added_locales.is_empty()
            && self.removed_locales.is_empty()
            && self.coverage_permille_deltas.is_empty()
            && self.added_alerts.is_empty()
            && self.resolved_alerts.is_empty()
            && self.added_reload_revisions.is_empty()
            && self.removed_reload_revisions.is_empty()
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

/// Computes a deterministic structural diff between `before` and `after` QA panel snapshots.
#[must_use]
pub fn diff_i18n_qa_panels(
    before: &I18nQaPanelSnapshot,
    after: &I18nQaPanelSnapshot,
) -> I18nQaPanelDiff {
    let before_locales: BTreeMap<&str, u16> = before
        .locale_coverage
        .iter()
        .map(|row| (row.locale.as_str(), row.coverage_permille))
        .collect();
    let after_locales: BTreeMap<&str, u16> = after
        .locale_coverage
        .iter()
        .map(|row| (row.locale.as_str(), row.coverage_permille))
        .collect();

    let added_locales: Vec<String> = after_locales
        .keys()
        .filter(|locale| !before_locales.contains_key(*locale))
        .map(|locale| (*locale).to_owned())
        .collect();
    let removed_locales: Vec<String> = before_locales
        .keys()
        .filter(|locale| !after_locales.contains_key(*locale))
        .map(|locale| (*locale).to_owned())
        .collect();

    let mut coverage_permille_deltas: BTreeMap<String, i32> = BTreeMap::new();
    for (&locale, &after_cov) in &after_locales {
        if let Some(&before_cov) = before_locales.get(locale) {
            let delta = i32::from(after_cov) - i32::from(before_cov);
            if delta != 0 {
                coverage_permille_deltas.insert(locale.to_owned(), delta);
            }
        }
    }

    let before_alerts: BTreeSet<String> = before.alerts.iter().map(I18nQaAlert::alert_id).collect();
    let after_alerts: BTreeSet<String> = after.alerts.iter().map(I18nQaAlert::alert_id).collect();
    let added_alerts: Vec<String> = after_alerts.difference(&before_alerts).cloned().collect();
    let resolved_alerts: Vec<String> = before_alerts.difference(&after_alerts).cloned().collect();

    let before_revs: BTreeSet<u64> = before
        .hot_reload_records
        .iter()
        .map(|rec| rec.revision)
        .collect();
    let after_revs: BTreeSet<u64> = after
        .hot_reload_records
        .iter()
        .map(|rec| rec.revision)
        .collect();
    let added_reload_revisions: Vec<u64> = after_revs.difference(&before_revs).copied().collect();
    let removed_reload_revisions: Vec<u64> = before_revs.difference(&after_revs).copied().collect();

    I18nQaPanelDiff {
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        active_locale_changed: before.active_locale != after.active_locale,
        fallback_chain_changed: before.fallback_chain != after.fallback_chain,
        pseudo_localization_changed: before.pseudo_localization != after.pseudo_localization,
        added_locales,
        removed_locales,
        coverage_permille_deltas,
        added_alerts,
        resolved_alerts,
        added_reload_revisions,
        removed_reload_revisions,
    }
}

impl I18nQaPanelSnapshot {
    /// Builds a clean, empty localization QA panel snapshot.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_input(&I18nQaPanelInput::default())
    }

    /// Builds a canonical, deterministically ordered and hashed snapshot from raw inputs.
    #[must_use]
    pub fn from_input(input: &I18nQaPanelInput) -> Self {
        let active_locale = input.active_locale.trim().to_owned();

        let mut seen_fallback: BTreeSet<String> = BTreeSet::new();
        let mut fallback_chain: Vec<String> = Vec::with_capacity(input.fallback_chain.len());
        for raw in &input.fallback_chain {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && seen_fallback.insert(trimmed.to_owned()) {
                fallback_chain.push(trimmed.to_owned());
            }
        }

        let mut fallback_rank_by_locale: BTreeMap<String, u32> = BTreeMap::new();
        for (idx, locale) in fallback_chain.iter().enumerate() {
            fallback_rank_by_locale.insert(locale.clone(), idx as u32);
        }

        let mut alerts: Vec<I18nQaAlert> = input
            .alerts
            .iter()
            .map(|alert| I18nQaAlert {
                locale: alert.locale.trim().to_owned(),
                namespace: alert.namespace.trim().to_owned(),
                key: alert.key.trim().to_owned(),
                kind: alert.kind,
                severity: alert.severity,
                expected_placeholders: alert
                    .expected_placeholders
                    .iter()
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect(),
                actual_placeholders: alert
                    .actual_placeholders
                    .iter()
                    .map(|p| p.trim().to_owned())
                    .filter(|p| !p.is_empty())
                    .collect(),
                measured_length: alert.measured_length,
                max_length: alert.max_length,
                expansion_permille: alert.expansion_permille.or_else(|| {
                    match (alert.measured_length, alert.max_length) {
                        (Some(measured), Some(max)) if max > 0 => {
                            Some(((u64::from(measured) * 1000) / u64::from(max)) as u32)
                        }
                        _ => None,
                    }
                }),
                message: alert.message.clone(),
            })
            .collect();
        alerts.sort_by(compare_alerts);
        alerts.dedup();

        let mut hot_reload_records: Vec<I18nHotReloadRecord> = input
            .hot_reload_records
            .iter()
            .map(|rec| I18nHotReloadRecord {
                revision: rec.revision,
                tick: rec.tick,
                locale: rec.locale.trim().to_owned(),
                namespace: rec.namespace.trim().to_owned(),
                status: rec.status,
                keys_added: rec.keys_added,
                keys_updated: rec.keys_updated,
                keys_removed: rec.keys_removed,
                content_blake3: rec
                    .content_blake3
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                rollback_reason: rec
                    .rollback_reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
            })
            .collect();
        hot_reload_records.sort_by(compare_hot_reload_records);
        hot_reload_records.dedup();

        let mut coverage_by_locale: BTreeMap<String, LocaleCoverageRow> = BTreeMap::new();
        for row in &input.locale_coverage {
            let locale = row.locale.trim().to_owned();
            if locale.is_empty() {
                continue;
            }
            let entry =
                coverage_by_locale
                    .entry(locale.clone())
                    .or_insert_with(|| LocaleCoverageRow {
                        locale: locale.clone(),
                        is_active: false,
                        fallback_rank: None,
                        total_keys: 0,
                        translated_keys: 0,
                        missing_keys: 0,
                        fallback_keys: 0,
                        coverage_permille: 0,
                        alert_count: 0,
                        max_alert_severity: None,
                    });
            entry.total_keys = entry.total_keys.max(row.total_keys);
            entry.translated_keys = entry
                .translated_keys
                .max(row.translated_keys)
                .min(entry.total_keys);
            entry.missing_keys = entry.missing_keys.max(row.missing_keys);
            entry.fallback_keys = entry.fallback_keys.max(row.fallback_keys);
        }

        for row in coverage_by_locale.values_mut() {
            row.is_active = !active_locale.is_empty() && row.locale == active_locale;
            row.fallback_rank = fallback_rank_by_locale.get(&row.locale).copied();
            row.coverage_permille = compute_coverage_permille(row.translated_keys, row.total_keys);
            row.alert_count = 0;
            row.max_alert_severity = None;
        }

        for alert in &alerts {
            if let Some(row) = coverage_by_locale.get_mut(&alert.locale) {
                row.alert_count = row.alert_count.saturating_add(1);
                bump_max_severity(&mut row.max_alert_severity, alert.severity);
            }
        }

        let mut locale_coverage: Vec<LocaleCoverageRow> =
            coverage_by_locale.into_values().collect();
        sort_locale_coverage(&mut locale_coverage, I18nLocaleSortOrder::LocaleAscending);

        let namespace_digests: BTreeMap<String, String> = input
            .namespace_digests
            .iter()
            .filter_map(|(ns, digest)| {
                let key = ns.trim();
                let val = digest.trim();
                if key.is_empty() || val.is_empty() {
                    None
                } else {
                    Some((key.to_owned(), val.to_owned()))
                }
            })
            .collect();

        let mut snapshot = Self {
            schema_version: I18N_QA_PANEL_SCHEMA_VERSION,
            active_locale,
            fallback_chain,
            pseudo_localization: input.pseudo_localization,
            locale_coverage,
            alerts,
            hot_reload_records,
            namespace_digests,
            summary: I18nQaPanelSummary {
                locale_count: 0,
                complete_locale_count: 0,
                incomplete_locale_count: 0,
                total_keys: 0,
                translated_keys: 0,
                missing_keys: 0,
                fallback_keys: 0,
                overall_coverage_permille: 0,
                total_alert_count: 0,
                alert_counts_by_kind: BTreeMap::new(),
                severity_counts: BTreeMap::new(),
                hot_reload_count: 0,
                hot_reload_rollback_count: 0,
                latest_revision: None,
                highest_severity: None,
                health_status: String::from("clean"),
                one_line_summary: String::new(),
            },
            state_hash_blake3: String::new(),
        };
        snapshot.recompute_summary_and_hash();
        snapshot
    }

    /// Produces a deterministically filtered and re-hashed sub-snapshot.
    #[must_use]
    pub fn filtered(&self, filter: &I18nQaPanelFilter) -> Self {
        let key_prefix = filter.normalized_key_prefix();

        let mut alerts: Vec<I18nQaAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if !filter.matches_locale(&alert.locale) {
                    return false;
                }
                if !filter.matches_namespace(&alert.namespace) {
                    return false;
                }
                if !filter.matches_alert_kind(alert.kind) {
                    return false;
                }
                if !filter.matches_severity(alert.severity) {
                    return false;
                }
                if let Some(prefix) = &key_prefix {
                    let ns_key = format!("{}::{}", alert.namespace, alert.key);
                    if !alert.key.starts_with(prefix) && !ns_key.starts_with(prefix) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        alerts.sort_by(compare_alerts);

        let mut alert_stats_by_locale: BTreeMap<&str, (usize, Option<I18nQaSeverity>)> =
            BTreeMap::new();
        for alert in &alerts {
            let entry = alert_stats_by_locale
                .entry(alert.locale.as_str())
                .or_insert((0, None));
            entry.0 = entry.0.saturating_add(1);
            bump_max_severity(&mut entry.1, alert.severity);
        }

        let mut locale_coverage: Vec<LocaleCoverageRow> = self
            .locale_coverage
            .iter()
            .filter(|row| {
                if !filter.matches_locale(&row.locale) {
                    return false;
                }
                if filter.only_incomplete_locales && !row.is_incomplete() {
                    return false;
                }
                true
            })
            .cloned()
            .map(|mut row| {
                if let Some(&(count, max_sev)) = alert_stats_by_locale.get(row.locale.as_str()) {
                    row.alert_count = count;
                    row.max_alert_severity = max_sev;
                } else {
                    row.alert_count = 0;
                    row.max_alert_severity = None;
                }
                row
            })
            .collect();
        sort_locale_coverage(&mut locale_coverage, filter.sort_order);

        let mut hot_reload_records: Vec<I18nHotReloadRecord> = self
            .hot_reload_records
            .iter()
            .filter(|rec| {
                if !filter.matches_locale(&rec.locale) {
                    return false;
                }
                if !filter.matches_namespace(&rec.namespace) {
                    return false;
                }
                if filter.only_rolled_back_reloads && rec.status != I18nHotReloadStatus::RolledBack
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        hot_reload_records.sort_by(compare_hot_reload_records);

        let namespace_digests: BTreeMap<String, String> = self
            .namespace_digests
            .iter()
            .filter(|(ns, _)| filter.matches_namespace(ns))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let mut out = Self {
            schema_version: self.schema_version,
            active_locale: self.active_locale.clone(),
            fallback_chain: self.fallback_chain.clone(),
            pseudo_localization: self.pseudo_localization,
            locale_coverage,
            alerts,
            hot_reload_records,
            namespace_digests,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        out.recompute_summary_and_hash();
        out
    }

    /// Looks up the coverage row for an exact locale tag.
    #[must_use]
    pub fn coverage_for_locale(&self, locale: &str) -> Option<&LocaleCoverageRow> {
        let trimmed = locale.trim();
        self.locale_coverage
            .iter()
            .find(|row| row.locale == trimmed)
    }

    /// Returns all QA alerts belonging to `locale` in canonical order.
    #[must_use]
    pub fn alerts_for_locale(&self, locale: &str) -> Vec<&I18nQaAlert> {
        let trimmed = locale.trim();
        self.alerts
            .iter()
            .filter(|alert| alert.locale == trimmed)
            .collect()
    }

    /// Returns all QA alerts of the specified `kind` in canonical order.
    #[must_use]
    pub fn alerts_by_kind(&self, kind: I18nQaAlertKind) -> Vec<&I18nQaAlert> {
        self.alerts
            .iter()
            .filter(|alert| alert.kind == kind)
            .collect()
    }

    /// Returns all hot-reload records that ended in [`I18nHotReloadStatus::RolledBack`].
    #[must_use]
    pub fn rolled_back_reloads(&self) -> Vec<&I18nHotReloadRecord> {
        self.hot_reload_records
            .iter()
            .filter(|rec| rec.status == I18nHotReloadStatus::RolledBack)
            .collect()
    }

    /// Formats a deterministic LF-only diagnostic summary suitable for clipboard or bug reports.
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "I18n QA Diagnostic Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_locale: {}",
            if self.active_locale.is_empty() {
                "-"
            } else {
                &self.active_locale
            }
        );
        let _ = writeln!(
            out,
            "fallback_chain: [{}]",
            self.fallback_chain.join(" -> ")
        );
        let _ = writeln!(
            out,
            "pseudo_localization: enabled={} expansion_permille={} accents={} brackets={} rtl={}",
            self.pseudo_localization.enabled,
            self.pseudo_localization.expansion_permille,
            self.pseudo_localization.accent_marks,
            self.pseudo_localization.bracket_delimiters,
            self.pseudo_localization.rtl_mirror
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for row in &self.locale_coverage {
            let _ = writeln!(
                out,
                "locale {} coverage={}‰ ({}/{} missing={} fallback={} alerts={})",
                row.locale,
                row.coverage_permille,
                row.translated_keys,
                row.total_keys,
                row.missing_keys,
                row.fallback_keys,
                row.alert_count
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert [{}] {}: {}",
                alert.severity.as_str(),
                alert.alert_id(),
                alert.message
            );
        }
        for rec in &self.hot_reload_records {
            let _ = writeln!(
                out,
                "hot_reload rev={} tick={} {}::{} status={} +{} ~{} -{}",
                rec.revision,
                rec.tick,
                rec.locale,
                rec.namespace,
                rec.status.as_str(),
                rec.keys_added,
                rec.keys_updated,
                rec.keys_removed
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

    fn recompute_summary_and_hash(&mut self) {
        let locale_count = self.locale_coverage.len();
        let complete_locale_count = self
            .locale_coverage
            .iter()
            .filter(|row| !row.is_incomplete())
            .count();
        let incomplete_locale_count = locale_count.saturating_sub(complete_locale_count);

        let mut total_keys: u64 = 0;
        let mut translated_keys: u64 = 0;
        let mut missing_keys: u64 = 0;
        let mut fallback_keys: u64 = 0;
        for row in &self.locale_coverage {
            total_keys = total_keys.saturating_add(row.total_keys);
            translated_keys = translated_keys.saturating_add(row.translated_keys);
            missing_keys = missing_keys.saturating_add(row.missing_keys);
            fallback_keys = fallback_keys.saturating_add(row.fallback_keys);
        }
        let overall_coverage_permille = compute_coverage_permille(translated_keys, total_keys);

        let mut alert_counts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
        alert_counts_by_kind.insert(String::from(I18nQaAlertKind::MissingKey.as_str()), 0);
        alert_counts_by_kind.insert(
            String::from(I18nQaAlertKind::PlaceholderMismatch.as_str()),
            0,
        );
        alert_counts_by_kind.insert(
            String::from(I18nQaAlertKind::TextExpansionOverflow.as_str()),
            0,
        );
        alert_counts_by_kind.insert(String::from(I18nQaAlertKind::FallbackUsed.as_str()), 0);
        alert_counts_by_kind.insert(String::from(I18nQaAlertKind::HotReloadRollback.as_str()), 0);

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        severity_counts.insert(String::from(I18nQaSeverity::Info.as_str()), 0);
        severity_counts.insert(String::from(I18nQaSeverity::Warning.as_str()), 0);
        severity_counts.insert(String::from(I18nQaSeverity::Error.as_str()), 0);

        let mut highest_severity: Option<I18nQaSeverity> = None;
        for alert in &self.alerts {
            *alert_counts_by_kind
                .entry(alert.kind.as_str().to_owned())
                .or_insert(0) += 1;
            *severity_counts
                .entry(alert.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, alert.severity);
        }

        let hot_reload_count = self.hot_reload_records.len();
        let hot_reload_rollback_count = self
            .hot_reload_records
            .iter()
            .filter(|rec| rec.status == I18nHotReloadStatus::RolledBack)
            .count();
        let latest_revision = self.hot_reload_records.iter().map(|rec| rec.revision).max();
        if hot_reload_rollback_count > 0 {
            bump_max_severity(&mut highest_severity, I18nQaSeverity::Error);
        }

        let health_status = match highest_severity {
            None => String::from("clean"),
            Some(I18nQaSeverity::Info) => String::from("advisory"),
            Some(I18nQaSeverity::Warning) => String::from("warning"),
            Some(I18nQaSeverity::Error) => String::from("error"),
        };

        let active_label = if self.active_locale.is_empty() {
            "-"
        } else {
            &self.active_locale
        };
        let one_line_summary = format!(
            "status={health_status}; active={active_label}; locales={locale_count}; coverage={overall_coverage_permille}permille; alerts={}; rollbacks={hot_reload_rollback_count}",
            self.alerts.len()
        );

        self.summary = I18nQaPanelSummary {
            locale_count,
            complete_locale_count,
            incomplete_locale_count,
            total_keys,
            translated_keys,
            missing_keys,
            fallback_keys,
            overall_coverage_permille,
            total_alert_count: self.alerts.len(),
            alert_counts_by_kind,
            severity_counts,
            hot_reload_count,
            hot_reload_rollback_count,
            latest_revision,
            highest_severity,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

fn bump_max_severity(slot: &mut Option<I18nQaSeverity>, candidate: I18nQaSeverity) {
    match slot {
        Some(existing) if *existing >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

fn sort_locale_coverage(rows: &mut [LocaleCoverageRow], order: I18nLocaleSortOrder) {
    rows.sort_by(|lhs, rhs| match order {
        I18nLocaleSortOrder::LocaleAscending => lhs.locale.cmp(&rhs.locale),
        I18nLocaleSortOrder::CoverageAscending => lhs
            .coverage_permille
            .cmp(&rhs.coverage_permille)
            .then_with(|| lhs.locale.cmp(&rhs.locale)),
        I18nLocaleSortOrder::CoverageDescending => rhs
            .coverage_permille
            .cmp(&lhs.coverage_permille)
            .then_with(|| lhs.locale.cmp(&rhs.locale)),
        I18nLocaleSortOrder::AlertCountDescending => rhs
            .alert_count
            .cmp(&lhs.alert_count)
            .then_with(|| lhs.locale.cmp(&rhs.locale)),
    });
}

fn compare_alerts(lhs: &I18nQaAlert, rhs: &I18nQaAlert) -> Ordering {
    rhs.severity
        .cmp(&lhs.severity)
        .then_with(|| lhs.locale.cmp(&rhs.locale))
        .then_with(|| lhs.namespace.cmp(&rhs.namespace))
        .then_with(|| lhs.key.cmp(&rhs.key))
        .then_with(|| lhs.kind.cmp(&rhs.kind))
        .then_with(|| lhs.message.cmp(&rhs.message))
        .then_with(|| lhs.expected_placeholders.cmp(&rhs.expected_placeholders))
        .then_with(|| lhs.actual_placeholders.cmp(&rhs.actual_placeholders))
        .then_with(|| lhs.measured_length.cmp(&rhs.measured_length))
        .then_with(|| lhs.max_length.cmp(&rhs.max_length))
        .then_with(|| lhs.expansion_permille.cmp(&rhs.expansion_permille))
}

fn compare_hot_reload_records(lhs: &I18nHotReloadRecord, rhs: &I18nHotReloadRecord) -> Ordering {
    rhs.revision
        .cmp(&lhs.revision)
        .then_with(|| rhs.tick.cmp(&lhs.tick))
        .then_with(|| lhs.locale.cmp(&rhs.locale))
        .then_with(|| lhs.namespace.cmp(&rhs.namespace))
        .then_with(|| lhs.status.cmp(&rhs.status))
        .then_with(|| lhs.keys_added.cmp(&rhs.keys_added))
        .then_with(|| lhs.keys_updated.cmp(&rhs.keys_updated))
        .then_with(|| lhs.keys_removed.cmp(&rhs.keys_removed))
        .then_with(|| lhs.content_blake3.cmp(&rhs.content_blake3))
        .then_with(|| lhs.rollback_reason.cmp(&rhs.rollback_reason))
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

fn encode_panel_canonical_bytes_into(snapshot: &I18nQaPanelSnapshot, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(I18N_QA_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&snapshot.schema_version.to_le_bytes());
    write_len_str(out, &snapshot.active_locale);

    out.extend_from_slice(&(snapshot.fallback_chain.len() as u64).to_le_bytes());
    for locale in &snapshot.fallback_chain {
        write_len_str(out, locale);
    }

    out.push(u8::from(snapshot.pseudo_localization.enabled));
    out.extend_from_slice(
        &snapshot
            .pseudo_localization
            .expansion_permille
            .to_le_bytes(),
    );
    out.push(u8::from(snapshot.pseudo_localization.accent_marks));
    out.push(u8::from(snapshot.pseudo_localization.bracket_delimiters));
    out.push(u8::from(snapshot.pseudo_localization.rtl_mirror));

    out.extend_from_slice(&(snapshot.locale_coverage.len() as u64).to_le_bytes());
    for row in &snapshot.locale_coverage {
        write_len_str(out, &row.locale);
        out.push(u8::from(row.is_active));
        write_opt_u32(out, row.fallback_rank);
        out.extend_from_slice(&row.total_keys.to_le_bytes());
        out.extend_from_slice(&row.translated_keys.to_le_bytes());
        out.extend_from_slice(&row.missing_keys.to_le_bytes());
        out.extend_from_slice(&row.fallback_keys.to_le_bytes());
        out.extend_from_slice(&row.coverage_permille.to_le_bytes());
        out.extend_from_slice(&(row.alert_count as u64).to_le_bytes());
        write_opt_severity(out, row.max_alert_severity);
    }

    out.extend_from_slice(&(snapshot.alerts.len() as u64).to_le_bytes());
    for alert in &snapshot.alerts {
        write_len_str(out, &alert.locale);
        write_len_str(out, &alert.namespace);
        write_len_str(out, &alert.key);
        out.push(alert.kind.tag());
        out.push(alert.severity.rank());
        out.extend_from_slice(&(alert.expected_placeholders.len() as u64).to_le_bytes());
        for ph in &alert.expected_placeholders {
            write_len_str(out, ph);
        }
        out.extend_from_slice(&(alert.actual_placeholders.len() as u64).to_le_bytes());
        for ph in &alert.actual_placeholders {
            write_len_str(out, ph);
        }
        write_opt_u32(out, alert.measured_length);
        write_opt_u32(out, alert.max_length);
        write_opt_u32(out, alert.expansion_permille);
        write_len_str(out, &alert.message);
    }

    out.extend_from_slice(&(snapshot.hot_reload_records.len() as u64).to_le_bytes());
    for rec in &snapshot.hot_reload_records {
        out.extend_from_slice(&rec.revision.to_le_bytes());
        out.extend_from_slice(&rec.tick.to_le_bytes());
        write_len_str(out, &rec.locale);
        write_len_str(out, &rec.namespace);
        out.push(rec.status.tag());
        out.extend_from_slice(&rec.keys_added.to_le_bytes());
        out.extend_from_slice(&rec.keys_updated.to_le_bytes());
        out.extend_from_slice(&rec.keys_removed.to_le_bytes());
        write_opt_str(out, rec.content_blake3.as_deref());
        write_opt_str(out, rec.rollback_reason.as_deref());
    }

    out.extend_from_slice(&(snapshot.namespace_digests.len() as u64).to_le_bytes());
    for (ns, digest) in &snapshot.namespace_digests {
        write_len_str(out, ns);
        write_len_str(out, digest);
    }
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

fn write_opt_u32(out: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn write_opt_severity(out: &mut Vec<u8>, value: Option<I18nQaSeverity>) {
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
    use std::collections::BTreeMap;

    use super::{
        I18N_QA_PANEL_SCHEMA_VERSION, I18nHotReloadRecord, I18nHotReloadStatus,
        I18nLocaleSortOrder, I18nQaAlert, I18nQaAlertKind, I18nQaPanelFilter, I18nQaPanelInput,
        I18nQaPanelSnapshot, I18nQaSeverity, LocaleCoverageRow, PseudoLocalizationState,
        compute_coverage_permille, diff_i18n_qa_panels,
    };

    #[test]
    fn empty_snapshot_has_clean_health_and_stable_lf_json_roundtrip() {
        let snap = I18nQaPanelSnapshot::empty();
        assert_eq!(snap.schema_version, I18N_QA_PANEL_SCHEMA_VERSION);
        assert_eq!(snap.summary.health_status, "clean");
        assert_eq!(snap.summary.locale_count, 0);
        assert_eq!(snap.summary.overall_coverage_permille, 0);
        assert_eq!(snap.state_hash_blake3.len(), 64);

        let json = snap.to_deterministic_json().expect("json");
        assert!(!json.contains("\r\n"));
        assert!(json.ends_with('\n'));
        let parsed = I18nQaPanelSnapshot::from_json(&json).expect("roundtrip");
        assert_eq!(parsed, snap);
    }

    #[test]
    fn compute_coverage_permille_handles_zero_and_clamping() {
        assert_eq!(compute_coverage_permille(0, 0), 0);
        assert_eq!(compute_coverage_permille(10, 0), 0);
        assert_eq!(compute_coverage_permille(0, 100), 0);
        assert_eq!(compute_coverage_permille(1, 3), 333);
        assert_eq!(compute_coverage_permille(2, 3), 666);
        assert_eq!(compute_coverage_permille(3, 3), 1000);
        assert_eq!(compute_coverage_permille(150, 100), 1000);
    }

    #[test]
    fn cross_order_inputs_and_buffer_reuse_are_bit_identical() {
        let row_en = LocaleCoverageRow::new("en-US", 100, 100, 0, 0);
        let row_ja = LocaleCoverageRow::new("ja-JP", 100, 82, 12, 6);

        let alert_a = I18nQaAlert::new(
            "ja-JP",
            "ui.hud",
            "btn.confirm",
            I18nQaAlertKind::TextExpansionOverflow,
            "button label exceeds 16 chars",
        )
        .with_overflow_metrics(22, 16);
        let alert_b = I18nQaAlert::new(
            "ja-JP",
            "dialogue.ch1",
            "intro.greeting",
            I18nQaAlertKind::PlaceholderMismatch,
            "missing {player} placeholder",
        )
        .with_placeholders(["player", "title"], ["title"]);

        let rec_1 = I18nHotReloadRecord {
            revision: 1,
            tick: 120,
            locale: String::from("ja-JP"),
            namespace: String::from("ui.hud"),
            status: I18nHotReloadStatus::Committed,
            keys_added: 4,
            keys_updated: 2,
            keys_removed: 0,
            content_blake3: Some(String::from("aaaa")),
            rollback_reason: None,
        };
        let rec_2 = I18nHotReloadRecord {
            revision: 2,
            tick: 240,
            locale: String::from("ja-JP"),
            namespace: String::from("dialogue.ch1"),
            status: I18nHotReloadStatus::RolledBack,
            keys_added: 0,
            keys_updated: 1,
            keys_removed: 0,
            content_blake3: None,
            rollback_reason: Some(String::from("invalid placeholder syntax")),
        };

        let mut digests = BTreeMap::new();
        digests.insert(String::from("ui.hud"), String::from("1111"));
        digests.insert(String::from("dialogue.ch1"), String::from("2222"));

        let snap_a = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
            active_locale: String::from("ja-JP"),
            fallback_chain: vec![String::from("ja-JP"), String::from("en-US")],
            pseudo_localization: PseudoLocalizationState {
                enabled: true,
                expansion_permille: 1350,
                accent_marks: true,
                bracket_delimiters: true,
                rtl_mirror: false,
            },
            locale_coverage: vec![row_en.clone(), row_ja.clone()],
            alerts: vec![alert_a.clone(), alert_b.clone()],
            hot_reload_records: vec![rec_1.clone(), rec_2.clone()],
            namespace_digests: digests.clone(),
        });

        let snap_b = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
            active_locale: String::from("ja-JP"),
            fallback_chain: vec![String::from("ja-JP"), String::from("en-US")],
            pseudo_localization: PseudoLocalizationState {
                enabled: true,
                expansion_permille: 1350,
                accent_marks: true,
                bracket_delimiters: true,
                rtl_mirror: false,
            },
            locale_coverage: vec![row_ja, row_en],
            alerts: vec![alert_b, alert_a],
            hot_reload_records: vec![rec_2, rec_1],
            namespace_digests: digests,
        });

        assert_eq!(snap_a.state_hash_blake3, snap_b.state_hash_blake3);
        assert_eq!(snap_a, snap_b);

        let mut buf = vec![b'Z'; 48];
        snap_a
            .to_deterministic_json_into(&mut buf)
            .expect("pretty 1");
        let first = buf.clone();
        snap_b
            .to_deterministic_json_into(&mut buf)
            .expect("pretty 2");
        assert_eq!(first, buf);

        let mut compact = vec![b'Y'; 16];
        snap_a
            .to_compact_json_into(&mut compact)
            .expect("compact 1");
        let first_compact = compact.clone();
        snap_b
            .to_compact_json_into(&mut compact)
            .expect("compact 2");
        assert_eq!(first_compact, compact);
        assert!(!first_compact.contains(&b'\n'));
    }

    #[test]
    fn filter_and_diff_track_alerts_coverage_and_rollbacks() {
        let before = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
            active_locale: String::from("en-US"),
            fallback_chain: vec![String::from("en-US")],
            pseudo_localization: PseudoLocalizationState::default(),
            locale_coverage: vec![
                LocaleCoverageRow::new("en-US", 100, 100, 0, 0),
                LocaleCoverageRow::new("zh-Hans", 100, 75, 25, 0),
            ],
            alerts: vec![I18nQaAlert::new(
                "zh-Hans",
                "ui.menu",
                "play.start",
                I18nQaAlertKind::MissingKey,
                "missing translation",
            )],
            hot_reload_records: Vec::new(),
            namespace_digests: BTreeMap::new(),
        });

        let after = I18nQaPanelSnapshot::from_input(&I18nQaPanelInput {
            active_locale: String::from("zh-Hans"),
            fallback_chain: vec![String::from("zh-Hans"), String::from("en-US")],
            pseudo_localization: PseudoLocalizationState {
                enabled: true,
                expansion_permille: 1300,
                accent_marks: false,
                bracket_delimiters: true,
                rtl_mirror: false,
            },
            locale_coverage: vec![
                LocaleCoverageRow::new("en-US", 100, 100, 0, 0),
                LocaleCoverageRow::new("zh-Hans", 100, 90, 10, 0),
            ],
            alerts: vec![
                I18nQaAlert::new(
                    "zh-Hans",
                    "ui.menu",
                    "play.title",
                    I18nQaAlertKind::TextExpansionOverflow,
                    "title overflow",
                )
                .with_overflow_metrics(30, 20),
            ],
            hot_reload_records: vec![I18nHotReloadRecord {
                revision: 7,
                tick: 500,
                locale: String::from("zh-Hans"),
                namespace: String::from("ui.menu"),
                status: I18nHotReloadStatus::RolledBack,
                keys_added: 0,
                keys_updated: 3,
                keys_removed: 0,
                content_blake3: None,
                rollback_reason: Some(String::from("checksum mismatch")),
            }],
            namespace_digests: BTreeMap::new(),
        });

        let filter = I18nQaPanelFilter::new()
            .with_locale("zh-Hans")
            .with_min_severity(I18nQaSeverity::Warning)
            .with_only_incomplete_locales(true)
            .with_only_rolled_back_reloads(true)
            .with_sort_order(I18nLocaleSortOrder::CoverageAscending);
        let filtered = after.filtered(&filter);
        assert_eq!(filtered.locale_coverage.len(), 1);
        assert_eq!(filtered.alerts.len(), 1);
        assert_eq!(filtered.hot_reload_records.len(), 1);
        assert_eq!(filtered.summary.health_status, "error");

        let diff = diff_i18n_qa_panels(&before, &after);
        assert!(!diff.is_empty());
        assert!(diff.active_locale_changed);
        assert!(diff.fallback_chain_changed);
        assert!(diff.pseudo_localization_changed);
        assert_eq!(diff.coverage_permille_deltas.get("zh-Hans"), Some(&150));
        assert_eq!(diff.added_alerts.len(), 1);
        assert_eq!(diff.resolved_alerts.len(), 1);
        assert_eq!(diff.added_reload_revisions, vec![7]);
    }
}
