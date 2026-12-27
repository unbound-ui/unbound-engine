use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::{Blake3Hasher, DeterministicHasher};
use unbound_i18n::{
    Locale, MISSING_KEY_PLACEHOLDER, MissingKeyPolicy, contains_raw_i18n_key_token,
    looks_like_raw_i18n_key, normalize_bcp47_tag,
};

use crate::i18n::LocalePreference;

pub const LOCALE_BUNDLE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LocalizationStatus {
    Exact,
    FallbackLocale,
    MissingKey,
}

impl LocalizationStatus {
    #[must_use]
    pub const fn discriminant(self) -> u64 {
        match self {
            Self::Exact => 1,
            Self::FallbackLocale => 2,
            Self::MissingKey => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TableMissingKeyPolicy {
    #[default]
    Marker,
    Placeholder,
    ReturnKey,
    StrictError,
}

impl TableMissingKeyPolicy {
    #[must_use]
    pub const fn from_i18n_policy(policy: MissingKeyPolicy) -> Self {
        match policy {
            MissingKeyPolicy::FallbackToKey => Self::ReturnKey,
            MissingKeyPolicy::FallbackToPlaceholder => Self::Placeholder,
            MissingKeyPolicy::Panic => Self::StrictError,
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u64 {
        match self {
            Self::Marker => 1,
            Self::Placeholder => 2,
            Self::ReturnKey => 3,
            Self::StrictError => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaceholderKind {
    Plain,
    Int,
}

impl PlaceholderKind {
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Plain => "str",
            Self::Int => "int",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocArg<'a> {
    Str(&'a str),
    Int(i64),
}

impl<'a> From<&'a str> for LocArg<'a> {
    fn from(value: &'a str) -> Self {
        Self::Str(value)
    }
}

impl From<i64> for LocArg<'_> {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for LocArg<'_> {
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u32> for LocArg<'_> {
    fn from(value: u32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<usize> for LocArg<'_> {
    fn from(value: usize) -> Self {
        Self::Int(i64::try_from(value).unwrap_or(i64::MAX))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluralForms {
    pub zero: Option<String>,
    pub one: String,
    pub other: String,
}

impl PluralForms {
    #[must_use]
    pub fn new(one: impl Into<String>, other: impl Into<String>) -> Self {
        Self {
            zero: None,
            one: one.into(),
            other: other.into(),
        }
    }

    #[must_use]
    pub fn with_zero(
        zero: impl Into<String>,
        one: impl Into<String>,
        other: impl Into<String>,
    ) -> Self {
        Self {
            zero: Some(zero.into()),
            one: one.into(),
            other: other.into(),
        }
    }

    #[must_use]
    pub fn select(&self, count: i64) -> &str {
        if count == 0
            && let Some(zero) = &self.zero
        {
            return zero.as_str();
        }
        if count == 1 {
            return self.one.as_str();
        }
        self.other.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocEntry {
    Text(String),
    Plural(PluralForms),
}

impl LocEntry {
    #[must_use]
    pub fn default_template(&self) -> &str {
        match self {
            Self::Text(text) => text.as_str(),
            Self::Plural(forms) => forms.other.as_str(),
        }
    }

    #[must_use]
    pub fn template_for_count(&self, count: i64) -> &str {
        match self {
            Self::Text(text) => text.as_str(),
            Self::Plural(forms) => forms.select(count),
        }
    }

    pub(crate) fn for_each_form<'a>(&'a self, mut f: impl FnMut(&'static str, &'a str)) {
        match self {
            Self::Text(text) => f("text", text.as_str()),
            Self::Plural(forms) => {
                if let Some(zero) = &forms.zero {
                    f("zero", zero.as_str());
                }
                f("one", forms.one.as_str());
                f("other", forms.other.as_str());
            }
        }
    }

    pub(crate) fn collect_placeholders(&self) -> Result<BTreeMap<String, PlaceholderKind>, String> {
        let mut combined = BTreeMap::new();
        match self {
            Self::Text(text) => {
                combined = parse_template_placeholders(text)?;
            }
            Self::Plural(forms) => {
                let mut form_list: Vec<(&'static str, &str)> = Vec::with_capacity(3);
                if let Some(zero) = &forms.zero {
                    form_list.push(("zero", zero.as_str()));
                }
                form_list.push(("one", forms.one.as_str()));
                form_list.push(("other", forms.other.as_str()));
                for (form_name, template) in form_list {
                    let parsed = parse_template_placeholders(template)?;
                    for (name, kind) in parsed {
                        if let Some(existing) = combined.get(&name).copied()
                            && existing != kind
                        {
                            return Err(format!(
                                "placeholder '{name}' has conflicting types across plural forms ('{}' vs '{}' in '{form_name}')",
                                existing.tag(),
                                kind.tag()
                            ));
                        }
                        combined.insert(name, kind);
                    }
                }
            }
        }
        Ok(combined)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalizationError {
    RonSyntax {
        line: usize,
        col: usize,
        message: String,
    },
    UnknownField {
        context: &'static str,
        field: String,
    },
    DuplicateField {
        context: &'static str,
        field: String,
    },
    MissingField {
        context: &'static str,
        field: &'static str,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    InvalidLocaleTag {
        tag: String,
    },
    EmptyKey,
    DuplicateKey {
        key: String,
    },
    DuplicateLocaleInBatch {
        locale: Locale,
    },
    InvalidPlaceholderSyntax {
        key: String,
        template: String,
        reason: String,
    },
    MissingKey {
        locale: Locale,
        key: String,
    },
}

impl fmt::Display for LocalizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RonSyntax { line, col, message } => {
                write!(f, "RON syntax error at {line}:{col}: {message}")
            }
            Self::UnknownField { context, field } => {
                write!(f, "unknown field '{field}' in {context}")
            }
            Self::DuplicateField { context, field } => {
                write!(f, "duplicate field '{field}' in {context}")
            }
            Self::MissingField { context, field } => {
                write!(f, "missing required field '{field}' in {context}")
            }
            Self::UnsupportedSchemaVersion { expected, actual } => {
                write!(
                    f,
                    "unsupported localization schema_version {actual} (expected {expected})"
                )
            }
            Self::InvalidLocaleTag { tag } => {
                write!(f, "invalid or unsupported locale tag '{tag}'")
            }
            Self::EmptyKey => write!(
                f,
                "localization key must not be empty or contain whitespace"
            ),
            Self::DuplicateKey { key } => {
                write!(f, "duplicate localization key '{key}' in bundle")
            }
            Self::DuplicateLocaleInBatch { locale } => {
                write!(f, "duplicate locale '{}' in reload batch", locale.tag())
            }
            Self::InvalidPlaceholderSyntax {
                key,
                template,
                reason,
            } => write!(
                f,
                "invalid placeholder syntax in key '{key}' (template '{template}'): {reason}"
            ),
            Self::MissingKey { locale, key } => {
                write!(
                    f,
                    "missing localization key '{key}' for locale '{}'",
                    locale.tag()
                )
            }
        }
    }
}

impl std::error::Error for LocalizationError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocaleBundleDef {
    pub schema_version: u32,
    pub locale: String,
    pub entries: BTreeMap<String, LocEntry>,
}

impl LocaleBundleDef {
    #[must_use]
    pub fn new(locale: impl Into<String>, entries: BTreeMap<String, LocEntry>) -> Self {
        Self {
            schema_version: LOCALE_BUNDLE_SCHEMA_VERSION,
            locale: locale.into(),
            entries,
        }
    }

    pub fn parse_ron_strict(source: &str) -> Result<Self, LocalizationError> {
        let mut parser = RonParser::new(source);
        let bundle = parser.parse_bundle()?;
        bundle.validate()?;
        Ok(bundle)
    }

    pub fn validate(&self) -> Result<Locale, LocalizationError> {
        if self.schema_version != LOCALE_BUNDLE_SCHEMA_VERSION {
            return Err(LocalizationError::UnsupportedSchemaVersion {
                expected: LOCALE_BUNDLE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let resolved_locale = resolve_strict_locale_tag(&self.locale)?;
        for (key, entry) in &self.entries {
            if key.trim().is_empty() || key.chars().any(char::is_whitespace) {
                return Err(LocalizationError::EmptyKey);
            }
            let mut validation_error: Option<LocalizationError> = None;
            entry.for_each_form(|_, template| {
                if validation_error.is_none()
                    && let Err(reason) = parse_template_placeholders(template)
                {
                    validation_error = Some(LocalizationError::InvalidPlaceholderSyntax {
                        key: key.clone(),
                        template: template.to_owned(),
                        reason,
                    });
                }
            });
            if let Some(err) = validation_error {
                return Err(err);
            }
            if let Err(reason) = entry.collect_placeholders() {
                return Err(LocalizationError::InvalidPlaceholderSyntax {
                    key: key.clone(),
                    template: entry.default_template().to_owned(),
                    reason,
                });
            }
        }
        Ok(resolved_locale)
    }

    #[must_use]
    pub fn to_ron_canonical(&self) -> String {
        let mut out = String::new();
        out.push_str("LocaleBundleDef(\n");
        out.push_str("    schema_version: ");
        push_i64_into(&mut out, i64::from(self.schema_version));
        out.push_str(",\n    locale: ");
        push_ron_escaped_str(&mut out, &self.locale);
        out.push_str(",\n    entries: {\n");
        for (key, entry) in &self.entries {
            out.push_str("        ");
            push_ron_escaped_str(&mut out, key);
            out.push_str(": ");
            match entry {
                LocEntry::Text(text) => {
                    out.push_str("Text(");
                    push_ron_escaped_str(&mut out, text);
                    out.push(')');
                }
                LocEntry::Plural(forms) => {
                    out.push_str("Plural(\n            zero: ");
                    match &forms.zero {
                        Some(zero) => {
                            out.push_str("Some(");
                            push_ron_escaped_str(&mut out, zero);
                            out.push(')');
                        }
                        None => out.push_str("None"),
                    }
                    out.push_str(",\n            one: ");
                    push_ron_escaped_str(&mut out, &forms.one);
                    out.push_str(",\n            other: ");
                    push_ron_escaped_str(&mut out, &forms.other);
                    out.push_str(",\n        )");
                }
            }
            out.push_str(",\n");
        }
        out.push_str("    },\n)\n");
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalizationAuditSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalizationDiagnosticKind {
    MissingKey,
    UnusedKey,
    PlaceholderMismatch,
    RawKeyLeak,
}

impl LocalizationDiagnosticKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingKey => "E_LOC_MISSING_KEY",
            Self::UnusedKey => "W_LOC_UNUSED_KEY",
            Self::PlaceholderMismatch => "E_LOC_PLACEHOLDER_MISMATCH",
            Self::RawKeyLeak => "E_LOC_RAW_KEY_LEAK",
        }
    }

    #[must_use]
    pub const fn severity(self) -> LocalizationAuditSeverity {
        match self {
            Self::UnusedKey => LocalizationAuditSeverity::Warning,
            Self::MissingKey | Self::PlaceholderMismatch | Self::RawKeyLeak => {
                LocalizationAuditSeverity::Error
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocalizationDiagnostic {
    pub kind: LocalizationDiagnosticKind,
    pub severity: LocalizationAuditSeverity,
    pub locale: Locale,
    pub key: String,
    pub detail: String,
}

impl LocalizationDiagnostic {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizationAuditReport {
    pub base_locale: Locale,
    pub diagnostics: Vec<LocalizationDiagnostic>,
}

impl LocalizationAuditReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == LocalizationAuditSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.severity == LocalizationAuditSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn diagnostics_for_kind(
        &self,
        kind: LocalizationDiagnosticKind,
    ) -> Vec<&LocalizationDiagnostic> {
        self.diagnostics
            .iter()
            .filter(|diag| diag.kind == kind)
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatIntoOutcome {
    pub requested_locale: Locale,
    pub resolved_locale: Option<Locale>,
    pub status: LocalizationStatus,
    pub missing_placeholder_count: usize,
    pub raw_key_leak_detected: bool,
}

impl FormatIntoOutcome {
    #[must_use]
    pub const fn is_exact(self) -> bool {
        matches!(self.status, LocalizationStatus::Exact)
    }

    #[must_use]
    pub const fn is_missing_key(self) -> bool {
        matches!(self.status, LocalizationStatus::MissingKey)
    }

    #[must_use]
    pub const fn has_diagnostics(self) -> bool {
        !self.is_exact() || self.missing_placeholder_count > 0 || self.raw_key_leak_detected
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizedResolution {
    pub key: String,
    pub requested_locale: Locale,
    pub resolved_locale: Option<Locale>,
    pub status: LocalizationStatus,
    pub text: String,
    pub missing_placeholders: Vec<String>,
}

impl LocalizedResolution {
    #[must_use]
    pub const fn is_exact(&self) -> bool {
        matches!(self.status, LocalizationStatus::Exact)
    }

    #[must_use]
    pub const fn is_missing_key(&self) -> bool {
        matches!(self.status, LocalizationStatus::MissingKey)
    }

    #[must_use]
    pub fn contains_raw_key_leak(&self) -> bool {
        is_raw_key_leak(&self.text)
    }

    #[must_use]
    pub fn has_diagnostics(&self) -> bool {
        !self.is_exact() || !self.missing_placeholders.is_empty()
    }

    #[must_use]
    pub fn diagnostic_summary(&self) -> Option<String> {
        if !self.has_diagnostics() {
            return None;
        }
        let mut parts = Vec::new();
        match self.status {
            LocalizationStatus::Exact => {}
            LocalizationStatus::FallbackLocale => {
                let resolved_tag = self.resolved_locale.map_or("none", Locale::tag);
                parts.push(format!(
                    "fallback_locale:{}->{}",
                    self.requested_locale.tag(),
                    resolved_tag
                ));
            }
            LocalizationStatus::MissingKey => {
                parts.push(format!(
                    "missing_key:{}@{}",
                    self.key,
                    self.requested_locale.tag()
                ));
            }
        }
        if !self.missing_placeholders.is_empty() {
            parts.push(format!(
                "missing_placeholders:{}",
                self.missing_placeholders.join(",")
            ));
        }
        Some(parts.join("; "))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalizationTable {
    active_locale: Locale,
    fallback_locale: Locale,
    base_locale: Locale,
    missing_key_policy: TableMissingKeyPolicy,
    entries: BTreeMap<Locale, BTreeMap<String, LocEntry>>,
}

impl Default for LocalizationTable {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalizationTable {
    #[must_use]
    pub fn new() -> Self {
        Self::with_fallback_locale(Locale::EnUs)
    }

    #[must_use]
    pub fn with_fallback_locale(fallback_locale: Locale) -> Self {
        Self {
            active_locale: Locale::EnUs,
            fallback_locale,
            base_locale: Locale::EnUs,
            missing_key_policy: TableMissingKeyPolicy::Marker,
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_locale_chain(
        active_locale: Locale,
        fallback_locale: Locale,
        base_locale: Locale,
    ) -> Self {
        Self {
            active_locale,
            fallback_locale,
            base_locale,
            missing_key_policy: TableMissingKeyPolicy::Marker,
            entries: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn active_locale(&self) -> Locale {
        self.active_locale
    }

    pub fn set_active_locale(&mut self, locale: Locale) {
        self.active_locale = locale;
    }

    #[must_use]
    pub const fn fallback_locale(&self) -> Locale {
        self.fallback_locale
    }

    pub fn set_fallback_locale(&mut self, locale: Locale) {
        self.fallback_locale = locale;
    }

    #[must_use]
    pub const fn base_locale(&self) -> Locale {
        self.base_locale
    }

    pub fn set_base_locale(&mut self, locale: Locale) {
        self.base_locale = locale;
    }

    #[must_use]
    pub const fn missing_key_policy(&self) -> TableMissingKeyPolicy {
        self.missing_key_policy
    }

    pub fn set_missing_key_policy(&mut self, policy: TableMissingKeyPolicy) {
        self.missing_key_policy = policy;
    }

    pub fn insert(&mut self, locale: Locale, key: impl Into<String>, value: impl Into<String>) {
        self.entries
            .entry(locale)
            .or_default()
            .insert(key.into(), LocEntry::Text(value.into()));
    }

    pub fn insert_entry(&mut self, locale: Locale, key: impl Into<String>, entry: LocEntry) {
        self.entries
            .entry(locale)
            .or_default()
            .insert(key.into(), entry);
    }

    pub fn insert_plural(&mut self, locale: Locale, key: impl Into<String>, forms: PluralForms) {
        self.insert_entry(locale, key, LocEntry::Plural(forms));
    }

    pub fn insert_batch<K, V>(&mut self, locale: Locale, pairs: impl IntoIterator<Item = (K, V)>)
    where
        K: Into<String>,
        V: Into<String>,
    {
        let table = self.entries.entry(locale).or_default();
        for (key, value) in pairs {
            table.insert(key.into(), LocEntry::Text(value.into()));
        }
    }

    pub fn remove(&mut self, locale: Locale, key: &str) -> Option<String> {
        let removed = self.remove_entry(locale, key)?;
        Some(match removed {
            LocEntry::Text(text) => text,
            LocEntry::Plural(forms) => forms.other,
        })
    }

    pub fn remove_entry(&mut self, locale: Locale, key: &str) -> Option<LocEntry> {
        let table = self.entries.get_mut(&locale)?;
        let removed = table.remove(key);
        if table.is_empty() {
            self.entries.remove(&locale);
        }
        removed
    }

    #[must_use]
    pub fn get_entry(&self, locale: Locale, key: &str) -> Option<&LocEntry> {
        self.entries.get(&locale).and_then(|table| table.get(key))
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn apply_bundle(&mut self, bundle: LocaleBundleDef) -> Result<Locale, LocalizationError> {
        let locale = bundle.validate()?;
        if bundle.entries.is_empty() {
            self.entries.remove(&locale);
        } else {
            self.entries.insert(locale, bundle.entries);
        }
        Ok(locale)
    }

    pub fn reload_bundle_ron(&mut self, ron_source: &str) -> Result<Locale, LocalizationError> {
        let bundle = LocaleBundleDef::parse_ron_strict(ron_source)?;
        self.apply_bundle(bundle)
    }

    pub fn reload_all_bundles(
        &mut self,
        bundles: Vec<LocaleBundleDef>,
    ) -> Result<(), LocalizationError> {
        let mut staged: BTreeMap<Locale, BTreeMap<String, LocEntry>> = BTreeMap::new();
        for bundle in bundles {
            let locale = bundle.validate()?;
            if staged.contains_key(&locale) {
                return Err(LocalizationError::DuplicateLocaleInBatch { locale });
            }
            if !bundle.entries.is_empty() {
                staged.insert(locale, bundle.entries);
            }
        }
        self.entries = staged;
        Ok(())
    }

    pub fn reload_all_ron(&mut self, ron_sources: &[&str]) -> Result<(), LocalizationError> {
        let mut bundles = Vec::with_capacity(ron_sources.len());
        for source in ron_sources {
            bundles.push(LocaleBundleDef::parse_ron_strict(source)?);
        }
        self.reload_all_bundles(bundles)
    }

    #[must_use]
    pub fn locale_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn key_count(&self, locale: Locale) -> usize {
        self.entries.get(&locale).map_or(0, BTreeMap::len)
    }

    #[must_use]
    pub fn contains_key(&self, locale: Locale, key: &str) -> bool {
        self.entries
            .get(&locale)
            .is_some_and(|table| table.contains_key(key))
    }

    #[must_use]
    pub fn lookup(&self, locale: Locale, key: &str) -> LocalizedResolution {
        self.format(locale, key, &[])
    }

    #[must_use]
    pub fn lookup_active(&self, key: &str) -> LocalizedResolution {
        self.lookup(self.active_locale, key)
    }

    #[must_use]
    pub fn format(&self, locale: Locale, key: &str, args: &[(&str, &str)]) -> LocalizedResolution {
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            return self.build_missing_resolution(locale, key);
        };

        let mut text = String::with_capacity(entry.default_template().len());
        let mut missing_placeholders = Vec::new();
        interpolate_placeholders_into(
            entry.default_template(),
            |name| {
                args.iter()
                    .rev()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| LocArg::Str(v))
            },
            &mut text,
            Some(&mut missing_placeholders),
        );

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_active(&self, key: &str, args: &[(&str, &str)]) -> LocalizedResolution {
        self.format(self.active_locale, key, args)
    }

    #[must_use]
    pub fn format_values(
        &self,
        locale: Locale,
        key: &str,
        args: &[(&str, LocArg<'_>)],
    ) -> LocalizedResolution {
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            return self.build_missing_resolution(locale, key);
        };

        let mut text = String::with_capacity(entry.default_template().len());
        let mut missing_placeholders = Vec::new();
        interpolate_placeholders_into(
            entry.default_template(),
            |name| args.iter().rev().find(|(k, _)| *k == name).map(|(_, v)| *v),
            &mut text,
            Some(&mut missing_placeholders),
        );

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_active_values(
        &self,
        key: &str,
        args: &[(&str, LocArg<'_>)],
    ) -> LocalizedResolution {
        self.format_values(self.active_locale, key, args)
    }

    #[must_use]
    pub fn format_plural(
        &self,
        locale: Locale,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
    ) -> LocalizedResolution {
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            return self.build_missing_resolution(locale, key);
        };

        let template = entry.template_for_count(count);
        let mut text = String::with_capacity(template.len());
        let mut missing_placeholders = Vec::new();
        interpolate_placeholders_into(
            template,
            |name| {
                args.iter()
                    .rev()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| *v)
                    .or_else(|| (name == "count").then_some(LocArg::Int(count)))
            },
            &mut text,
            Some(&mut missing_placeholders),
        );

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_plural_active(
        &self,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
    ) -> LocalizedResolution {
        self.format_plural(self.active_locale, key, count, args)
    }

    pub fn try_format(
        &self,
        locale: Locale,
        key: &str,
        args: &[(&str, LocArg<'_>)],
    ) -> Result<LocalizedResolution, LocalizationError> {
        if self.missing_key_policy == TableMissingKeyPolicy::StrictError
            && self.resolve_entry(locale, key).is_none()
        {
            return Err(LocalizationError::MissingKey {
                locale,
                key: key.to_owned(),
            });
        }
        Ok(self.format_values(locale, key, args))
    }

    pub fn try_format_plural(
        &self,
        locale: Locale,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
    ) -> Result<LocalizedResolution, LocalizationError> {
        if self.missing_key_policy == TableMissingKeyPolicy::StrictError
            && self.resolve_entry(locale, key).is_none()
        {
            return Err(LocalizationError::MissingKey {
                locale,
                key: key.to_owned(),
            });
        }
        Ok(self.format_plural(locale, key, count, args))
    }

    pub fn format_into(
        &self,
        locale: Locale,
        key: &str,
        args: &[(&str, LocArg<'_>)],
        out: &mut String,
    ) -> FormatIntoOutcome {
        out.clear();
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            self.write_missing_key_into(key, out);
            return FormatIntoOutcome {
                requested_locale: locale,
                resolved_locale: None,
                status: LocalizationStatus::MissingKey,
                missing_placeholder_count: 0,
                raw_key_leak_detected: is_raw_key_leak(out.as_str()),
            };
        };

        let missing_placeholder_count = interpolate_placeholders_into(
            entry.default_template(),
            |name| args.iter().rev().find(|(k, _)| *k == name).map(|(_, v)| *v),
            out,
            None,
        );

        FormatIntoOutcome {
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            missing_placeholder_count,
            raw_key_leak_detected: is_raw_key_leak(out.as_str()),
        }
    }

    pub fn format_plural_into(
        &self,
        locale: Locale,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
        out: &mut String,
    ) -> FormatIntoOutcome {
        out.clear();
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            self.write_missing_key_into(key, out);
            return FormatIntoOutcome {
                requested_locale: locale,
                resolved_locale: None,
                status: LocalizationStatus::MissingKey,
                missing_placeholder_count: 0,
                raw_key_leak_detected: is_raw_key_leak(out.as_str()),
            };
        };

        let template = entry.template_for_count(count);
        let missing_placeholder_count = interpolate_placeholders_into(
            template,
            |name| {
                args.iter()
                    .rev()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| *v)
                    .or_else(|| (name == "count").then_some(LocArg::Int(count)))
            },
            out,
            None,
        );

        FormatIntoOutcome {
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            missing_placeholder_count,
            raw_key_leak_detected: is_raw_key_leak(out.as_str()),
        }
    }

    pub fn try_format_into(
        &self,
        locale: Locale,
        key: &str,
        args: &[(&str, LocArg<'_>)],
        out: &mut String,
    ) -> Result<FormatIntoOutcome, LocalizationError> {
        if self.missing_key_policy == TableMissingKeyPolicy::StrictError
            && self.resolve_entry(locale, key).is_none()
        {
            return Err(LocalizationError::MissingKey {
                locale,
                key: key.to_owned(),
            });
        }
        Ok(self.format_into(locale, key, args, out))
    }

    pub fn try_format_plural_into(
        &self,
        locale: Locale,
        key: &str,
        count: i64,
        args: &[(&str, LocArg<'_>)],
        out: &mut String,
    ) -> Result<FormatIntoOutcome, LocalizationError> {
        if self.missing_key_policy == TableMissingKeyPolicy::StrictError
            && self.resolve_entry(locale, key).is_none()
        {
            return Err(LocalizationError::MissingKey {
                locale,
                key: key.to_owned(),
            });
        }
        Ok(self.format_plural_into(locale, key, count, args, out))
    }

    #[must_use]
    pub fn format_map(
        &self,
        locale: Locale,
        key: &str,
        args: &BTreeMap<String, String>,
    ) -> LocalizedResolution {
        let Some((resolved_locale, status, entry)) = self.resolve_entry(locale, key) else {
            return self.build_missing_resolution(locale, key);
        };

        let mut text = String::with_capacity(entry.default_template().len());
        let mut missing_placeholders = Vec::new();
        interpolate_placeholders_into(
            entry.default_template(),
            |name| args.get(name).map(|v| LocArg::Str(v.as_str())),
            &mut text,
            Some(&mut missing_placeholders),
        );

        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: Some(resolved_locale),
            status,
            text,
            missing_placeholders,
        }
    }

    #[must_use]
    pub fn format_for_preference(
        &self,
        preference: LocalePreference,
        key: &str,
        args: &[(&str, &str)],
    ) -> LocalizedResolution {
        self.format(preference.resolve(), key, args)
    }

    #[must_use]
    pub fn missing_keys_for_locale(&self, locale: Locale) -> Vec<String> {
        let mut all_keys = BTreeSet::new();
        for table in self.entries.values() {
            for key in table.keys() {
                all_keys.insert(key.as_str());
            }
        }
        let target = self.entries.get(&locale);
        all_keys
            .into_iter()
            .filter(|key| target.is_none_or(|table| !table.contains_key(*key)))
            .map(ToOwned::to_owned)
            .collect()
    }

    #[must_use]
    pub fn detect_raw_key_leaks(&self) -> Vec<LocalizationDiagnostic> {
        let mut diagnostics = Vec::new();
        for (&locale, table) in &self.entries {
            for (key, entry) in table {
                entry.for_each_form(|form_name, template| {
                    if is_raw_key_leak(template) {
                        diagnostics.push(LocalizationDiagnostic {
                            kind: LocalizationDiagnosticKind::RawKeyLeak,
                            severity: LocalizationDiagnosticKind::RawKeyLeak.severity(),
                            locale,
                            key: key.clone(),
                            detail: format!("form '{form_name}' appears to leak raw key text"),
                        });
                    }
                });
            }
        }
        diagnostics.sort();
        diagnostics
    }

    #[must_use]
    pub fn audit(&self) -> LocalizationAuditReport {
        self.audit_with_required_keys(&BTreeSet::new())
    }

    #[must_use]
    pub fn audit_with_required_keys(
        &self,
        required_keys: &BTreeSet<String>,
    ) -> LocalizationAuditReport {
        let mut diagnostics = Vec::new();
        let base_table = self.entries.get(&self.base_locale);
        let mut reference_keys: BTreeSet<String> = required_keys.clone();
        if let Some(base) = base_table {
            for key in base.keys() {
                reference_keys.insert(key.clone());
            }
        }

        let mut base_placeholders: BTreeMap<String, BTreeMap<String, PlaceholderKind>> =
            BTreeMap::new();
        if let Some(base) = base_table {
            for (key, entry) in base {
                if let Ok(map) = entry.collect_placeholders() {
                    base_placeholders.insert(key.clone(), map);
                }
            }
        }

        for (&locale, table) in &self.entries {
            for key in &reference_keys {
                if !table.contains_key(key) {
                    diagnostics.push(LocalizationDiagnostic {
                        kind: LocalizationDiagnosticKind::MissingKey,
                        severity: LocalizationDiagnosticKind::MissingKey.severity(),
                        locale,
                        key: key.clone(),
                        detail: format!(
                            "missing key relative to base locale '{}'",
                            self.base_locale.tag()
                        ),
                    });
                }
            }

            for (key, entry) in table {
                let is_orphan = if required_keys.is_empty() {
                    locale != self.base_locale
                        && base_table.is_some_and(|base| !base.contains_key(key))
                } else {
                    !required_keys.contains(key)
                };
                if is_orphan {
                    diagnostics.push(LocalizationDiagnostic {
                        kind: LocalizationDiagnosticKind::UnusedKey,
                        severity: LocalizationDiagnosticKind::UnusedKey.severity(),
                        locale,
                        key: key.clone(),
                        detail: if required_keys.is_empty() {
                            format!(
                                "key not present in base locale '{}'",
                                self.base_locale.tag()
                            )
                        } else {
                            "key not referenced by required key set".to_owned()
                        },
                    });
                }

                if locale != self.base_locale
                    && let Some(expected_ph) = base_placeholders.get(key)
                {
                    match entry.collect_placeholders() {
                        Ok(actual_ph) => {
                            if &actual_ph != expected_ph {
                                diagnostics.push(LocalizationDiagnostic {
                                    kind: LocalizationDiagnosticKind::PlaceholderMismatch,
                                    severity: LocalizationDiagnosticKind::PlaceholderMismatch
                                        .severity(),
                                    locale,
                                    key: key.clone(),
                                    detail: format!(
                                        "expected placeholders [{}], got [{}]",
                                        format_placeholder_signature(expected_ph),
                                        format_placeholder_signature(&actual_ph)
                                    ),
                                });
                            }
                        }
                        Err(reason) => {
                            diagnostics.push(LocalizationDiagnostic {
                                kind: LocalizationDiagnosticKind::PlaceholderMismatch,
                                severity: LocalizationDiagnosticKind::PlaceholderMismatch
                                    .severity(),
                                locale,
                                key: key.clone(),
                                detail: reason,
                            });
                        }
                    }
                }

                entry.for_each_form(|form_name, template| {
                    if is_raw_key_leak(template) {
                        diagnostics.push(LocalizationDiagnostic {
                            kind: LocalizationDiagnosticKind::RawKeyLeak,
                            severity: LocalizationDiagnosticKind::RawKeyLeak.severity(),
                            locale,
                            key: key.clone(),
                            detail: format!("form '{form_name}' appears to leak raw key text"),
                        });
                    }
                });
            }
        }

        if !self.entries.contains_key(&self.base_locale) {
            for key in required_keys {
                diagnostics.push(LocalizationDiagnostic {
                    kind: LocalizationDiagnosticKind::MissingKey,
                    severity: LocalizationDiagnosticKind::MissingKey.severity(),
                    locale: self.base_locale,
                    key: key.clone(),
                    detail: format!("missing key in base locale '{}'", self.base_locale.tag()),
                });
            }
        }

        diagnostics.sort();
        LocalizationAuditReport {
            base_locale: self.base_locale,
            diagnostics,
        }
    }

    #[must_use]
    pub fn content_digest(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(LOCALE_BUNDLE_SCHEMA_VERSION);
        hasher.write_u64(self.active_locale.index() as u64);
        hasher.write_u64(self.fallback_locale.index() as u64);
        hasher.write_u64(self.base_locale.index() as u64);
        hasher.write_u64(self.missing_key_policy.discriminant());
        hasher.write_u64(self.entries.len() as u64);
        for (locale, table) in &self.entries {
            hasher.write_u64(locale.index() as u64);
            hasher.write_u64(table.len() as u64);
            for (key, entry) in table {
                hasher.write_str(key);
                match entry {
                    LocEntry::Text(text) => {
                        hasher.write_u32(1);
                        hasher.write_str(text);
                    }
                    LocEntry::Plural(forms) => {
                        hasher.write_u32(2);
                        match &forms.zero {
                            Some(zero) => {
                                hasher.write_bool(true);
                                hasher.write_str(zero);
                            }
                            None => hasher.write_bool(false),
                        }
                        hasher.write_str(&forms.one);
                        hasher.write_str(&forms.other);
                    }
                }
            }
        }
        hasher.finalize()
    }

    #[must_use]
    pub fn content_digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.content_digest())
    }

    #[must_use]
    pub fn state_hash(&self) -> u64 {
        let mut hasher = DeterministicHasher::new();
        hasher.write_u64(self.active_locale.index() as u64);
        hasher.write_u64(self.fallback_locale.index() as u64);
        hasher.write_u64(self.base_locale.index() as u64);
        hasher.write_u64(self.missing_key_policy.discriminant());
        hasher.write_u64(self.entries.len() as u64);
        for (locale, table) in &self.entries {
            hasher.write_u64(locale.index() as u64);
            hasher.write_u64(table.len() as u64);
            for (key, entry) in table {
                write_len_str_hash(&mut hasher, key);
                match entry {
                    LocEntry::Text(text) => {
                        hasher.write_u64(1);
                        write_len_str_hash(&mut hasher, text);
                    }
                    LocEntry::Plural(forms) => {
                        hasher.write_u64(2);
                        match &forms.zero {
                            Some(zero) => {
                                hasher.write_u64(1);
                                write_len_str_hash(&mut hasher, zero);
                            }
                            None => hasher.write_u64(0),
                        }
                        write_len_str_hash(&mut hasher, &forms.one);
                        write_len_str_hash(&mut hasher, &forms.other);
                    }
                }
            }
        }
        hasher.finish()
    }

    pub(crate) fn entries_map(&self) -> &BTreeMap<Locale, BTreeMap<String, LocEntry>> {
        &self.entries
    }

    pub(crate) fn entries_map_mut(&mut self) -> &mut BTreeMap<Locale, BTreeMap<String, LocEntry>> {
        &mut self.entries
    }

    pub(crate) fn resolve_entry(
        &self,
        requested: Locale,
        key: &str,
    ) -> Option<(Locale, LocalizationStatus, &LocEntry)> {
        if let Some(entry) = self.entries.get(&requested).and_then(|t| t.get(key)) {
            return Some((requested, LocalizationStatus::Exact, entry));
        }
        if self.fallback_locale != requested
            && let Some(entry) = self
                .entries
                .get(&self.fallback_locale)
                .and_then(|t| t.get(key))
        {
            return Some((
                self.fallback_locale,
                LocalizationStatus::FallbackLocale,
                entry,
            ));
        }
        if self.base_locale != requested
            && self.base_locale != self.fallback_locale
            && let Some(entry) = self.entries.get(&self.base_locale).and_then(|t| t.get(key))
        {
            return Some((self.base_locale, LocalizationStatus::FallbackLocale, entry));
        }
        None
    }

    fn write_missing_key_into(&self, key: &str, out: &mut String) {
        match self.missing_key_policy {
            TableMissingKeyPolicy::Marker => {
                out.push_str("[[missing:");
                out.push_str(key);
                out.push_str("]]");
            }
            TableMissingKeyPolicy::Placeholder | TableMissingKeyPolicy::StrictError => {
                out.push_str(MISSING_KEY_PLACEHOLDER);
            }
            TableMissingKeyPolicy::ReturnKey => {
                out.push_str(key);
            }
        }
    }

    fn build_missing_resolution(&self, locale: Locale, key: &str) -> LocalizedResolution {
        let mut text = String::with_capacity(key.len() + 12);
        self.write_missing_key_into(key, &mut text);
        LocalizedResolution {
            key: key.to_owned(),
            requested_locale: locale,
            resolved_locale: None,
            status: LocalizationStatus::MissingKey,
            text,
            missing_placeholders: Vec::new(),
        }
    }
}

#[must_use]
pub fn is_raw_key_leak(text: &str) -> bool {
    looks_like_raw_i18n_key(text) || contains_raw_i18n_key_token(text).is_some()
}

pub fn resolve_strict_locale_tag(tag: &str) -> Result<Locale, LocalizationError> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return Err(LocalizationError::InvalidLocaleTag {
            tag: tag.to_owned(),
        });
    }
    let normalized = normalize_bcp47_tag(trimmed);
    if normalized.is_empty() {
        return Err(LocalizationError::InvalidLocaleTag {
            tag: tag.to_owned(),
        });
    }
    let lower = normalized.to_ascii_lowercase();
    let resolved = Locale::from_tag(&normalized);
    if resolved == Locale::EnUs && lower != "en" && !lower.starts_with("en-") {
        return Err(LocalizationError::InvalidLocaleTag {
            tag: tag.to_owned(),
        });
    }
    Ok(resolved)
}

pub fn parse_template_placeholders(
    template: &str,
) -> Result<BTreeMap<String, PlaceholderKind>, String> {
    let mut placeholders: BTreeMap<String, PlaceholderKind> = BTreeMap::new();
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(c) = template[i..].chars().next() else {
            break;
        };
        if c == '{' {
            if template[i + 1..].starts_with('{') {
                i += 2;
                continue;
            }
            let Some(rel_end) = template[i + 1..].find('}') else {
                return Err("unclosed '{' in template".to_owned());
            };
            let inner = &template[i + 1..i + 1 + rel_end];
            if inner.contains('{') {
                return Err(format!("nested '{{' inside placeholder '{{{inner}}}'"));
            }
            let (name, kind) = parse_placeholder_spec(inner)?;
            if let Some(existing) = placeholders.get(name).copied()
                && existing != kind
            {
                return Err(format!(
                    "placeholder '{name}' used with conflicting types ('{}' vs '{}')",
                    existing.tag(),
                    kind.tag()
                ));
            }
            placeholders.insert(name.to_owned(), kind);
            i += 2 + rel_end;
        } else if c == '}' {
            if template[i + 1..].starts_with('}') {
                i += 2;
            } else {
                return Err("unmatched '}' in template".to_owned());
            }
        } else {
            i += c.len_utf8();
        }
    }

    Ok(placeholders)
}

fn parse_placeholder_spec(raw: &str) -> Result<(&str, PlaceholderKind), String> {
    if raw.is_empty() {
        return Err("empty placeholder '{}'".to_owned());
    }
    if let Some((name, spec)) = raw.split_once(':') {
        if !is_valid_placeholder_name(name) {
            return Err(format!("invalid placeholder name '{name}'"));
        }
        match spec {
            "int" => Ok((name, PlaceholderKind::Int)),
            _ => Err(format!(
                "unsupported placeholder format specifier ':{spec}' for '{name}'"
            )),
        }
    } else {
        if !is_valid_placeholder_name(raw) {
            return Err(format!("invalid placeholder name '{raw}'"));
        }
        Ok((raw, PlaceholderKind::Plain))
    }
}

fn is_valid_placeholder_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub(crate) fn format_placeholder_signature(map: &BTreeMap<String, PlaceholderKind>) -> String {
    let mut parts = Vec::with_capacity(map.len());
    for (name, kind) in map {
        match kind {
            PlaceholderKind::Plain => parts.push(format!("{{{name}}}")),
            PlaceholderKind::Int => parts.push(format!("{{{name}:int}}")),
        }
    }
    parts.join(", ")
}

fn interpolate_placeholders_into<'a>(
    template: &str,
    mut lookup: impl FnMut(&str) -> Option<LocArg<'a>>,
    output: &mut String,
    mut missing: Option<&mut Vec<String>>,
) -> usize {
    let mut missing_count = 0usize;
    let bytes = template.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        let Some(c) = template[i..].chars().next() else {
            break;
        };
        if c == '{' {
            if template[i + 1..].starts_with('{') {
                output.push('{');
                i += 2;
                continue;
            }
            if let Some(rel_end) = template[i + 1..].find('}') {
                let raw = &template[i + 1..i + 1 + rel_end];
                if !raw.is_empty() && !raw.contains('{') {
                    let parsed = parse_placeholder_spec(raw);
                    let (name, kind) = match parsed {
                        Ok(spec) => spec,
                        Err(_) => (raw, PlaceholderKind::Plain),
                    };
                    let substituted = match (kind, lookup(name)) {
                        (PlaceholderKind::Plain, Some(LocArg::Str(value))) => {
                            output.push_str(value);
                            true
                        }
                        (PlaceholderKind::Plain, Some(LocArg::Int(value))) => {
                            push_i64_into(output, value);
                            true
                        }
                        (PlaceholderKind::Int, Some(LocArg::Int(value))) => {
                            push_i64_into(output, value);
                            true
                        }
                        (PlaceholderKind::Int, Some(LocArg::Str(value))) => {
                            if let Ok(parsed_int) = value.trim().parse::<i64>() {
                                push_i64_into(output, parsed_int);
                                true
                            } else {
                                false
                            }
                        }
                        (_, None) => false,
                    };
                    if !substituted {
                        output.push('{');
                        output.push_str(raw);
                        output.push('}');
                        missing_count += 1;
                        if let Some(missing_list) = missing.as_deref_mut()
                            && !missing_list.iter().any(|existing| existing == raw)
                        {
                            missing_list.push(raw.to_owned());
                        }
                    }
                    i += 2 + rel_end;
                    continue;
                }
            }
            output.push('{');
            i += 1;
        } else if c == '}' && template[i + 1..].starts_with('}') {
            output.push('}');
            i += 2;
        } else {
            output.push(c);
            i += c.len_utf8();
        }
    }

    missing_count
}

fn push_i64_into(out: &mut String, value: i64) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    let negative = value < 0;
    let mut mag = value.unsigned_abs();
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if negative {
        pos -= 1;
        buf[pos] = b'-';
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

fn push_ron_escaped_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            other => out.push(other),
        }
    }
    out.push('"');
}

fn write_len_str_hash(hasher: &mut DeterministicHasher, value: &str) {
    hasher.write_u64(value.len() as u64);
    hasher.write_bytes(value.as_bytes());
}

struct RonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> RonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn syntax_err(&self, message: impl Into<String>) -> LocalizationError {
        LocalizationError::RonSyntax {
            line: self.line,
            col: self.col,
            message: message.into(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn advance_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn advance_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), LocalizationError> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.advance_byte();
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'/') {
                self.advance_byte();
                self.advance_byte();
                while let Some(b) = self.peek() {
                    self.advance_byte();
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_at(1) == Some(b'*') {
                self.advance_byte();
                self.advance_byte();
                let mut depth = 1usize;
                while depth > 0 {
                    let Some(b) = self.peek() else {
                        return Err(self.syntax_err("unterminated block comment"));
                    };
                    if b == b'/' && self.peek_at(1) == Some(b'*') {
                        self.advance_byte();
                        self.advance_byte();
                        depth += 1;
                    } else if b == b'*' && self.peek_at(1) == Some(b'/') {
                        self.advance_byte();
                        self.advance_byte();
                        depth -= 1;
                    } else {
                        self.advance_byte();
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), LocalizationError> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b) if b == expected => {
                self.advance_byte();
                Ok(())
            }
            Some(found) => Err(self.syntax_err(format!(
                "expected '{}', found '{}'",
                expected as char, found as char
            ))),
            None => Err(self.syntax_err(format!(
                "expected '{}', found end of input",
                expected as char
            ))),
        }
    }

    fn parse_ident(&mut self) -> Result<String, LocalizationError> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(self.syntax_err("expected identifier, found end of input"));
        };
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return Err(self.syntax_err(format!("expected identifier, found '{}'", first as char)));
        }
        self.advance_byte();
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.advance_byte();
            } else {
                break;
            }
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_u32(&mut self) -> Result<u32, LocalizationError> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        let mut digits = String::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                digits.push(b as char);
                self.advance_byte();
            } else if b == b'_' && !digits.is_empty() {
                self.advance_byte();
            } else {
                break;
            }
        }
        if digits.is_empty() {
            return Err(
                self.syntax_err(format!("expected unsigned integer at byte offset {start}"))
            );
        }
        digits
            .parse::<u32>()
            .map_err(|_| self.syntax_err(format!("integer '{digits}' out of u32 range")))
    }

    fn parse_string(&mut self) -> Result<String, LocalizationError> {
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'r')
            && (self.peek_at(1) == Some(b'"') || self.peek_at(1) == Some(b'#'))
        {
            return self.parse_raw_string();
        }
        self.expect_byte(b'"')?;
        let mut out = String::new();
        loop {
            let Some(ch) = self.advance_char() else {
                return Err(self.syntax_err("unterminated string literal"));
            };
            match ch {
                '"' => return Ok(out),
                '\\' => {
                    let Some(esc) = self.advance_char() else {
                        return Err(self.syntax_err("unterminated escape sequence"));
                    };
                    match esc {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        '\'' => out.push('\''),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '0' => out.push('\0'),
                        'u' => {
                            let Some('{') = self.advance_char() else {
                                return Err(self.syntax_err("expected '{' after \\u"));
                            };
                            let mut hex = String::new();
                            loop {
                                let Some(hc) = self.advance_char() else {
                                    return Err(self.syntax_err("unterminated \\u{...} escape"));
                                };
                                if hc == '}' {
                                    break;
                                }
                                if hc.is_ascii_hexdigit() && hex.len() < 6 {
                                    hex.push(hc);
                                } else {
                                    return Err(self.syntax_err("invalid hex digit in \\u{...}"));
                                }
                            }
                            let code = u32::from_str_radix(&hex, 16)
                                .map_err(|_| self.syntax_err("invalid unicode scalar value"))?;
                            let decoded = char::from_u32(code)
                                .ok_or_else(|| self.syntax_err("invalid unicode scalar value"))?;
                            out.push(decoded);
                        }
                        other => {
                            return Err(self.syntax_err(format!("unknown escape '\\{other}'")));
                        }
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn parse_raw_string(&mut self) -> Result<String, LocalizationError> {
        self.advance_byte();
        let mut hashes = 0usize;
        while self.peek() == Some(b'#') {
            self.advance_byte();
            hashes += 1;
        }
        self.expect_byte(b'"')?;
        let start = self.pos;
        loop {
            let Some(ch) = self.advance_char() else {
                return Err(self.syntax_err("unterminated raw string literal"));
            };
            if ch == '"' {
                let end_before_quote = self.pos - 1;
                let mut matched = 0usize;
                while matched < hashes && self.peek() == Some(b'#') {
                    self.advance_byte();
                    matched += 1;
                }
                if matched == hashes {
                    return Ok(self.src[start..end_before_quote].to_owned());
                }
            }
        }
    }

    fn parse_bundle(&mut self) -> Result<LocaleBundleDef, LocalizationError> {
        self.skip_ws_and_comments()?;
        if self.peek() != Some(b'(') {
            let name = self.parse_ident()?;
            if name != "LocaleBundleDef" {
                return Err(
                    self.syntax_err(format!("expected 'LocaleBundleDef' or '(', found '{name}'"))
                );
            }
        }
        self.expect_byte(b'(')?;

        let mut schema_version: Option<u32> = None;
        let mut locale: Option<String> = None;
        let mut entries: Option<BTreeMap<String, LocEntry>> = None;

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.advance_byte();
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field.as_str() {
                "schema_version" => {
                    if schema_version.is_some() {
                        return Err(LocalizationError::DuplicateField {
                            context: "LocaleBundleDef",
                            field,
                        });
                    }
                    schema_version = Some(self.parse_u32()?);
                }
                "locale" => {
                    if locale.is_some() {
                        return Err(LocalizationError::DuplicateField {
                            context: "LocaleBundleDef",
                            field,
                        });
                    }
                    locale = Some(self.parse_string()?);
                }
                "entries" => {
                    if entries.is_some() {
                        return Err(LocalizationError::DuplicateField {
                            context: "LocaleBundleDef",
                            field,
                        });
                    }
                    entries = Some(self.parse_entries_map()?);
                }
                _ => {
                    return Err(LocalizationError::UnknownField {
                        context: "LocaleBundleDef",
                        field,
                    });
                }
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.advance_byte();
            } else if self.peek() != Some(b')') {
                return Err(self.syntax_err("expected ',' or ')' after struct field"));
            }
        }

        self.skip_ws_and_comments()?;
        if self.pos < self.bytes.len() {
            return Err(self.syntax_err("unexpected trailing tokens after LocaleBundleDef"));
        }

        let schema_version = schema_version.ok_or(LocalizationError::MissingField {
            context: "LocaleBundleDef",
            field: "schema_version",
        })?;
        let locale = locale.ok_or(LocalizationError::MissingField {
            context: "LocaleBundleDef",
            field: "locale",
        })?;
        let entries = entries.ok_or(LocalizationError::MissingField {
            context: "LocaleBundleDef",
            field: "entries",
        })?;

        Ok(LocaleBundleDef {
            schema_version,
            locale,
            entries,
        })
    }

    fn parse_entries_map(&mut self) -> Result<BTreeMap<String, LocEntry>, LocalizationError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.advance_byte();
                break;
            }
            let key = self.parse_string()?;
            self.expect_byte(b':')?;
            let entry = self.parse_loc_entry()?;
            if map.contains_key(&key) {
                return Err(LocalizationError::DuplicateKey { key });
            }
            map.insert(key, entry);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.advance_byte();
            } else if self.peek() != Some(b'}') {
                return Err(self.syntax_err("expected ',' or '}' in entries map"));
            }
        }
        Ok(map)
    }

    fn parse_loc_entry(&mut self) -> Result<LocEntry, LocalizationError> {
        let variant = self.parse_ident()?;
        match variant.as_str() {
            "Text" => {
                self.expect_byte(b'(')?;
                let value = self.parse_string()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.advance_byte();
                }
                self.expect_byte(b')')?;
                Ok(LocEntry::Text(value))
            }
            "Plural" => {
                self.expect_byte(b'(')?;
                self.skip_ws_and_comments()?;
                let forms = if self.peek() == Some(b'(') {
                    self.advance_byte();
                    let inner = self.parse_plural_fields()?;
                    self.skip_ws_and_comments()?;
                    if self.peek() == Some(b',') {
                        self.advance_byte();
                    }
                    self.expect_byte(b')')?;
                    inner
                } else {
                    let saved = (self.pos, self.line, self.col);
                    let first_ident = self.parse_ident()?;
                    self.skip_ws_and_comments()?;
                    if first_ident == "PluralForms" && self.peek() == Some(b'(') {
                        self.advance_byte();
                        let inner = self.parse_plural_fields()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.advance_byte();
                        }
                        self.expect_byte(b')')?;
                        inner
                    } else {
                        self.pos = saved.0;
                        self.line = saved.1;
                        self.col = saved.2;
                        self.parse_plural_fields()?
                    }
                };
                Ok(LocEntry::Plural(forms))
            }
            _ => Err(self.syntax_err(format!(
                "unknown LocEntry variant '{variant}' (expected 'Text' or 'Plural')"
            ))),
        }
    }

    fn parse_plural_fields(&mut self) -> Result<PluralForms, LocalizationError> {
        let mut zero_seen = false;
        let mut zero: Option<String> = None;
        let mut one: Option<String> = None;
        let mut other: Option<String> = None;

        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.advance_byte();
                break;
            }
            let field = self.parse_ident()?;
            self.expect_byte(b':')?;
            match field.as_str() {
                "zero" => {
                    if zero_seen {
                        return Err(LocalizationError::DuplicateField {
                            context: "PluralForms",
                            field,
                        });
                    }
                    zero_seen = true;
                    zero = self.parse_option_string()?;
                }
                "one" => {
                    if one.is_some() {
                        return Err(LocalizationError::DuplicateField {
                            context: "PluralForms",
                            field,
                        });
                    }
                    one = Some(self.parse_string()?);
                }
                "other" => {
                    if other.is_some() {
                        return Err(LocalizationError::DuplicateField {
                            context: "PluralForms",
                            field,
                        });
                    }
                    other = Some(self.parse_string()?);
                }
                _ => {
                    return Err(LocalizationError::UnknownField {
                        context: "PluralForms",
                        field,
                    });
                }
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.advance_byte();
            } else if self.peek() != Some(b')') {
                return Err(self.syntax_err("expected ',' or ')' after PluralForms field"));
            }
        }

        let one = one.ok_or(LocalizationError::MissingField {
            context: "PluralForms",
            field: "one",
        })?;
        let other = other.ok_or(LocalizationError::MissingField {
            context: "PluralForms",
            field: "other",
        })?;
        Ok(PluralForms { zero, one, other })
    }

    fn parse_option_string(&mut self) -> Result<Option<String>, LocalizationError> {
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "None" => Ok(None),
            "Some" => {
                self.expect_byte(b'(')?;
                let value = self.parse_string()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.advance_byte();
                }
                self.expect_byte(b')')?;
                Ok(Some(value))
            }
            _ => Err(self.syntax_err(format!("expected 'Some(...)' or 'None', found '{ident}'"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use unbound_i18n::Locale;

    use super::{
        LOCALE_BUNDLE_SCHEMA_VERSION, LocArg, LocEntry, LocaleBundleDef, LocalizationError,
        LocalizationStatus, LocalizationTable, PluralForms, TableMissingKeyPolicy,
    };

    #[test]
    fn localization_table_interpolation_and_fallback_diagnostics() {
        let mut table = LocalizationTable::new();
        table.insert_batch(
            Locale::EnUs,
            [
                ("hud.hp", "HP: {cur}/{max}"),
                ("hud.escaped", "{{literal}} {item}"),
            ],
        );
        table.insert(Locale::ZhCn, "hud.hp", "生命: {cur}/{max}");

        let exact = table.format(Locale::ZhCn, "hud.hp", &[("cur", "80"), ("max", "100")]);
        assert_eq!(exact.status, LocalizationStatus::Exact);
        assert_eq!(exact.resolved_locale, Some(Locale::ZhCn));
        assert_eq!(exact.text, "生命: 80/100");
        assert!(!exact.has_diagnostics());

        let fallback = table.format(Locale::ZhCn, "hud.escaped", &[("item", "Potion")]);
        assert_eq!(fallback.status, LocalizationStatus::FallbackLocale);
        assert_eq!(fallback.resolved_locale, Some(Locale::EnUs));
        assert_eq!(fallback.text, "{literal} Potion");
        assert!(fallback.has_diagnostics());

        let missing_arg = table.format(Locale::EnUs, "hud.hp", &[("cur", "50")]);
        assert_eq!(missing_arg.text, "HP: 50/{max}");
        assert_eq!(missing_arg.missing_placeholders, vec!["max"]);
        assert!(missing_arg.has_diagnostics());

        let missing_key = table.lookup(Locale::JaJp, "hud.unknown");
        assert_eq!(missing_key.status, LocalizationStatus::MissingKey);
        assert_eq!(missing_key.resolved_locale, None);
        assert_eq!(missing_key.text, "[[missing:hud.unknown]]");
        assert!(missing_key.diagnostic_summary().is_some());

        assert_eq!(
            table.missing_keys_for_locale(Locale::ZhCn),
            vec!["hud.escaped".to_owned()]
        );
    }

    #[test]
    fn strict_ron_bundle_parse_and_canonical_roundtrip() {
        let ron_src = r#"LocaleBundleDef(
            schema_version: 1,
            locale: "en-US",
            entries: {
                "hud.greeting": Text("Hello, {player}!"),
                "inv.apples": Plural(
                    zero: Some("No apples"),
                    one: "1 apple",
                    other: "{count:int} apples",
                ),
            },
        )"#;

        let bundle = LocaleBundleDef::parse_ron_strict(ron_src).expect("valid bundle");
        assert_eq!(bundle.schema_version, LOCALE_BUNDLE_SCHEMA_VERSION);
        assert_eq!(bundle.locale, "en-US");
        assert_eq!(bundle.entries.len(), 2);

        let canonical = bundle.to_ron_canonical();
        let reparsed = LocaleBundleDef::parse_ron_strict(&canonical).expect("roundtrip");
        assert_eq!(bundle, reparsed);

        let unknown_field = r#"LocaleBundleDef(
            schema_version: 1,
            locale: "en-US",
            extra_field: 42,
            entries: {},
        )"#;
        assert!(matches!(
            LocaleBundleDef::parse_ron_strict(unknown_field),
            Err(LocalizationError::UnknownField { .. })
        ));
    }

    #[test]
    fn plural_selection_format_into_and_strict_missing_policy() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
        table.insert_plural(
            Locale::EnUs,
            "inv.arrows",
            PluralForms::with_zero("No arrows", "{count:int} arrow", "{count:int} arrows"),
        );
        table.insert_entry(
            Locale::ZhCn,
            "hud.banner",
            LocEntry::Text("欢迎 {name} (#{rank:int})".to_owned()),
        );

        let mut buf = String::with_capacity(64);
        let initial_cap = buf.capacity();
        let zero = table.format_plural_into(Locale::JaJp, "inv.arrows", 0, &[], &mut buf);
        assert_eq!(zero.status, LocalizationStatus::FallbackLocale);
        assert_eq!(zero.resolved_locale, Some(Locale::EnUs));
        assert_eq!(buf, "No arrows");
        assert_eq!(buf.capacity(), initial_cap);

        let one = table.format_plural_into(Locale::JaJp, "inv.arrows", 1, &[], &mut buf);
        assert_eq!(one.resolved_locale, Some(Locale::EnUs));
        assert_eq!(buf, "1 arrow");

        let many = table.format_plural_into(Locale::JaJp, "inv.arrows", 7, &[], &mut buf);
        assert_eq!(many.resolved_locale, Some(Locale::EnUs));
        assert_eq!(buf, "7 arrows");
        assert_eq!(buf.capacity(), initial_cap);

        let banner = table.format_into(
            Locale::JaJp,
            "hud.banner",
            &[("name", LocArg::Str("Alex")), ("rank", LocArg::Int(3))],
            &mut buf,
        );
        assert_eq!(banner.resolved_locale, Some(Locale::ZhCn));
        assert_eq!(buf, "欢迎 Alex (#3)");

        table.set_missing_key_policy(TableMissingKeyPolicy::StrictError);
        assert!(matches!(
            table.try_format(Locale::JaJp, "hud.missing", &[]),
            Err(LocalizationError::MissingKey { .. })
        ));
    }
}
