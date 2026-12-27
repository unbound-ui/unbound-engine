use std::collections::{BTreeMap, BTreeSet};

use unbound_engine_core::Blake3Hasher;
use unbound_i18n::Locale;

use crate::localization::{
    LOCALE_BUNDLE_SCHEMA_VERSION, LocEntry, LocaleBundleDef, LocalizationError, LocalizationTable,
    PlaceholderKind, PluralForms, format_placeholder_signature, is_raw_key_leak,
    parse_template_placeholders,
};

pub const I18N_QA_REPORT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_PSEUDO_EXPANSION_PERCENT: u16 = 35;
pub const DEFAULT_PSEUDO_PREFIX: &str = "[";
pub const DEFAULT_PSEUDO_SUFFIX: &str = "]";
pub const DEFAULT_PSEUDO_PAD_PATTERN: &str = "~";
pub const DEFAULT_MAX_EXPANSION_RATIO_PERMILLE: u32 = 2000;
pub const DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PseudoLocaleConfig {
    pub expansion_percent: u16,
    pub prefix: String,
    pub suffix: String,
    pub pad_pattern: String,
    pub accent_ascii: bool,
    pub preserve_placeholders: bool,
}

impl Default for PseudoLocaleConfig {
    fn default() -> Self {
        Self {
            expansion_percent: DEFAULT_PSEUDO_EXPANSION_PERCENT,
            prefix: DEFAULT_PSEUDO_PREFIX.to_owned(),
            suffix: DEFAULT_PSEUDO_SUFFIX.to_owned(),
            pad_pattern: DEFAULT_PSEUDO_PAD_PATTERN.to_owned(),
            accent_ascii: true,
            preserve_placeholders: true,
        }
    }
}

impl PseudoLocaleConfig {
    #[must_use]
    pub fn with_expansion_percent(mut self, expansion_percent: u16) -> Self {
        self.expansion_percent = expansion_percent;
        self
    }

    #[must_use]
    pub fn with_delimiters(mut self, prefix: impl Into<String>, suffix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self.suffix = suffix.into();
        self
    }

    #[must_use]
    pub fn with_pad_pattern(mut self, pad_pattern: impl Into<String>) -> Self {
        self.pad_pattern = pad_pattern.into();
        self
    }

    #[must_use]
    pub const fn with_accent_ascii(mut self, accent_ascii: bool) -> Self {
        self.accent_ascii = accent_ascii;
        self
    }

    #[must_use]
    pub const fn with_preserve_placeholders(mut self, preserve_placeholders: bool) -> Self {
        self.preserve_placeholders = preserve_placeholders;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nQaSeverity {
    Error,
    Warning,
}

impl I18nQaSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Error => 1,
            Self::Warning => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nQaIssueKind {
    RawKeyLeak,
    MalformedBraces,
    PlaceholderMismatch,
    MissingPluralBranch,
    ExcessiveExpansion,
}

impl I18nQaIssueKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::RawKeyLeak => "E_I18N_QA_RAW_KEY_LEAK",
            Self::MalformedBraces => "E_I18N_QA_MALFORMED_BRACES",
            Self::PlaceholderMismatch => "E_I18N_QA_PLACEHOLDER_MISMATCH",
            Self::MissingPluralBranch => "E_I18N_QA_MISSING_PLURAL_BRANCH",
            Self::ExcessiveExpansion => "W_I18N_QA_EXCESSIVE_EXPANSION",
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawKeyLeak => "raw_key_leak",
            Self::MalformedBraces => "malformed_braces",
            Self::PlaceholderMismatch => "placeholder_mismatch",
            Self::MissingPluralBranch => "missing_plural_branch",
            Self::ExcessiveExpansion => "excessive_expansion",
        }
    }

    #[must_use]
    pub const fn severity(self) -> I18nQaSeverity {
        match self {
            Self::RawKeyLeak
            | Self::MalformedBraces
            | Self::PlaceholderMismatch
            | Self::MissingPluralBranch => I18nQaSeverity::Error,
            Self::ExcessiveExpansion => I18nQaSeverity::Warning,
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::RawKeyLeak => 1,
            Self::MalformedBraces => 2,
            Self::PlaceholderMismatch => 3,
            Self::MissingPluralBranch => 4,
            Self::ExcessiveExpansion => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nQaConfig {
    pub max_expansion_ratio_permille: u32,
    pub min_base_chars_for_expansion: usize,
    pub ignored_locales: BTreeSet<Locale>,
}

impl Default for I18nQaConfig {
    fn default() -> Self {
        Self {
            max_expansion_ratio_permille: DEFAULT_MAX_EXPANSION_RATIO_PERMILLE,
            min_base_chars_for_expansion: DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION,
            ignored_locales: BTreeSet::new(),
        }
    }
}

impl I18nQaConfig {
    #[must_use]
    pub const fn with_max_expansion_ratio_permille(mut self, permille: u32) -> Self {
        self.max_expansion_ratio_permille = permille;
        self
    }

    #[must_use]
    pub const fn with_min_base_chars_for_expansion(mut self, min_chars: usize) -> Self {
        self.min_base_chars_for_expansion = min_chars;
        self
    }

    #[must_use]
    pub fn with_ignored_locale(mut self, locale: Locale) -> Self {
        self.ignored_locales.insert(locale);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nQaIssue {
    pub kind: I18nQaIssueKind,
    pub severity: I18nQaSeverity,
    pub locale: Locale,
    pub key: String,
    pub form: String,
    pub detail: String,
}

impl I18nQaIssue {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nQaReport {
    pub schema_version: u32,
    pub base_locale: Locale,
    pub locales: Vec<Locale>,
    pub audited_entry_count: usize,
    pub max_expansion_ratio_permille: u32,
    pub min_base_chars_for_expansion: usize,
    pub issue_counts: BTreeMap<I18nQaIssueKind, usize>,
    pub issues: Vec<I18nQaIssue>,
    pub digest_blake3: [u8; 32],
}

impl I18nQaReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == I18nQaSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.issues
            .iter()
            .filter(|issue| issue.severity == I18nQaSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn issues_for_kind(&self, kind: I18nQaIssueKind) -> Vec<&I18nQaIssue> {
        self.issues
            .iter()
            .filter(|issue| issue.kind == kind)
            .collect()
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format_i18n_qa_report_json(self)
    }

    pub fn to_json_into(&self, out: &mut String) {
        format_i18n_qa_report_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.schema_version);
        hasher.write_str(self.base_locale.tag());
        hasher.write_u64(self.locales.len() as u64);
        for locale in &self.locales {
            hasher.write_str(locale.tag());
        }
        hasher.write_u64(self.audited_entry_count as u64);
        hasher.write_u32(self.max_expansion_ratio_permille);
        hasher.write_u64(self.min_base_chars_for_expansion as u64);
        hasher.write_u64(self.issues.len() as u64);
        for issue in &self.issues {
            hasher.write_u32(issue.kind.discriminant());
            hasher.write_u32(issue.severity.discriminant());
            hasher.write_str(issue.locale.tag());
            hasher.write_str(&issue.key);
            hasher.write_str(&issue.form);
            hasher.write_str(&issue.detail);
        }
        self.digest_blake3 = hasher.finalize();
    }
}

impl LocalizationTable {
    #[must_use]
    pub fn build_pseudo_locale_bundle(
        &self,
        source_locale: Locale,
        target_locale: Locale,
        config: &PseudoLocaleConfig,
    ) -> LocaleBundleDef {
        build_pseudo_locale_bundle(self, source_locale, target_locale, config)
    }

    pub fn mount_pseudo_locale(
        &mut self,
        source_locale: Locale,
        target_locale: Locale,
        config: &PseudoLocaleConfig,
    ) -> Result<Locale, LocalizationError> {
        let bundle = build_pseudo_locale_bundle(self, source_locale, target_locale, config);
        self.apply_bundle(bundle)
    }

    #[must_use]
    pub fn audit_i18n_qa(&self) -> I18nQaReport {
        audit_i18n_qa(self)
    }

    #[must_use]
    pub fn audit_i18n_qa_with_config(&self, config: &I18nQaConfig) -> I18nQaReport {
        audit_i18n_qa_with_config(self, config)
    }

    #[must_use]
    pub fn export_i18n_qa_report_json(&self) -> String {
        export_i18n_qa_report_json(self)
    }

    pub fn export_i18n_qa_report_json_into(&self, out: &mut String) {
        export_i18n_qa_report_json_into(self, out);
    }
}

#[must_use]
pub fn pseudolocalize_text(input: &str, config: &PseudoLocaleConfig) -> String {
    let mut out = String::with_capacity(input.len().saturating_mul(2).saturating_add(16));
    pseudolocalize_text_into(input, config, &mut out);
    out
}

pub fn pseudolocalize_text_into(input: &str, config: &PseudoLocaleConfig, out: &mut String) {
    out.clear();
    out.push_str(&config.prefix);

    let mut literal_chars = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(ch) = input[i..].chars().next() else {
            break;
        };

        if config.preserve_placeholders && ch == '{' {
            if input[i + 1..].starts_with('{') {
                out.push_str("{{");
                literal_chars += 1;
                i += 2;
                continue;
            }
            if let Some(rel_end) = input[i + 1..].find('}') {
                let candidate = &input[i..=i + 1 + rel_end];
                if !input[i + 1..i + 1 + rel_end].contains('{')
                    && parse_template_placeholders(candidate).is_ok()
                {
                    out.push_str(candidate);
                    i += 2 + rel_end;
                    continue;
                }
            }
            out.push('{');
            literal_chars += 1;
            i += 1;
            continue;
        }

        if config.preserve_placeholders && ch == '}' && input[i + 1..].starts_with('}') {
            out.push_str("}}");
            literal_chars += 1;
            i += 2;
            continue;
        }

        if config.accent_ascii {
            out.push(accent_ascii_char(ch));
        } else {
            out.push(ch);
        }
        literal_chars += 1;
        i += ch.len_utf8();
    }

    if config.expansion_percent > 0 && literal_chars > 0 {
        let pad_count = ((literal_chars as u128)
            .saturating_mul(u128::from(config.expansion_percent))
            .saturating_add(99)
            / 100) as usize;
        if pad_count > 0 {
            let pattern = if config.pad_pattern.is_empty() {
                DEFAULT_PSEUDO_PAD_PATTERN
            } else {
                config.pad_pattern.as_str()
            };
            for pad_ch in pattern.chars().cycle().take(pad_count) {
                out.push(pad_ch);
            }
        }
    }

    out.push_str(&config.suffix);
}

#[must_use]
pub fn pseudolocalize_entry(entry: &LocEntry, config: &PseudoLocaleConfig) -> LocEntry {
    match entry {
        LocEntry::Text(text) => LocEntry::Text(pseudolocalize_text(text, config)),
        LocEntry::Plural(forms) => LocEntry::Plural(PluralForms {
            zero: forms
                .zero
                .as_deref()
                .map(|z| pseudolocalize_text(z, config)),
            one: pseudolocalize_text(&forms.one, config),
            other: pseudolocalize_text(&forms.other, config),
        }),
    }
}

#[must_use]
pub fn build_pseudo_locale_bundle(
    table: &LocalizationTable,
    source_locale: Locale,
    target_locale: Locale,
    config: &PseudoLocaleConfig,
) -> LocaleBundleDef {
    let mut entries = BTreeMap::new();
    if let Some(source_entries) = table.entries_map().get(&source_locale) {
        for (key, entry) in source_entries {
            entries.insert(key.clone(), pseudolocalize_entry(entry, config));
        }
    }
    LocaleBundleDef {
        schema_version: LOCALE_BUNDLE_SCHEMA_VERSION,
        locale: target_locale.tag().to_owned(),
        entries,
    }
}

#[must_use]
pub fn build_pseudo_locale_bundle_from_def(
    source_bundle: &LocaleBundleDef,
    target_locale: Locale,
    config: &PseudoLocaleConfig,
) -> LocaleBundleDef {
    let mut entries = BTreeMap::new();
    for (key, entry) in &source_bundle.entries {
        entries.insert(key.clone(), pseudolocalize_entry(entry, config));
    }
    LocaleBundleDef {
        schema_version: LOCALE_BUNDLE_SCHEMA_VERSION,
        locale: target_locale.tag().to_owned(),
        entries,
    }
}

#[must_use]
pub fn audit_i18n_qa(table: &LocalizationTable) -> I18nQaReport {
    audit_i18n_qa_with_config(table, &I18nQaConfig::default())
}

#[must_use]
pub fn audit_i18n_qa_with_config(table: &LocalizationTable, config: &I18nQaConfig) -> I18nQaReport {
    let entries = table.entries_map();
    let base_locale = table.base_locale();
    let base_table = entries.get(&base_locale);

    let mut base_placeholders: BTreeMap<String, BTreeMap<String, PlaceholderKind>> =
        BTreeMap::new();
    if let Some(base) = base_table {
        for (key, entry) in base {
            if let Ok(map) = entry.collect_placeholders() {
                base_placeholders.insert(key.clone(), map);
            }
        }
    }

    let locales = sorted_locales(entries);
    let mut issues: Vec<I18nQaIssue> = Vec::new();
    let mut audited_entry_count = 0usize;

    for &locale in &locales {
        if config.ignored_locales.contains(&locale) {
            continue;
        }
        let Some(locale_table) = entries.get(&locale) else {
            continue;
        };

        for (key, entry) in locale_table {
            audited_entry_count += 1;

            let mut form_syntax_ok = true;
            entry.for_each_form(|form_name, template| {
                if is_raw_key_leak(template) {
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::RawKeyLeak,
                        severity: I18nQaIssueKind::RawKeyLeak.severity(),
                        locale,
                        key: key.clone(),
                        form: form_name.to_owned(),
                        detail: format!("form '{form_name}' appears to leak raw key text"),
                    });
                }

                if let Err(reason) = parse_template_placeholders(template) {
                    form_syntax_ok = false;
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::MalformedBraces,
                        severity: I18nQaIssueKind::MalformedBraces.severity(),
                        locale,
                        key: key.clone(),
                        form: form_name.to_owned(),
                        detail: reason,
                    });
                }
            });

            if form_syntax_ok && let Err(reason) = entry.collect_placeholders() {
                form_syntax_ok = false;
                issues.push(I18nQaIssue {
                    kind: I18nQaIssueKind::MalformedBraces,
                    severity: I18nQaIssueKind::MalformedBraces.severity(),
                    locale,
                    key: key.clone(),
                    form: "plural".to_owned(),
                    detail: reason,
                });
            }

            if let LocEntry::Plural(forms) = entry {
                if forms.one.trim().is_empty() {
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::MissingPluralBranch,
                        severity: I18nQaIssueKind::MissingPluralBranch.severity(),
                        locale,
                        key: key.clone(),
                        form: "one".to_owned(),
                        detail: "plural branch 'one' is empty".to_owned(),
                    });
                }
                if forms.other.trim().is_empty() {
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::MissingPluralBranch,
                        severity: I18nQaIssueKind::MissingPluralBranch.severity(),
                        locale,
                        key: key.clone(),
                        form: "other".to_owned(),
                        detail: "plural branch 'other' is empty".to_owned(),
                    });
                }
                if let Some(zero) = &forms.zero
                    && zero.trim().is_empty()
                {
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::MissingPluralBranch,
                        severity: I18nQaIssueKind::MissingPluralBranch.severity(),
                        locale,
                        key: key.clone(),
                        form: "zero".to_owned(),
                        detail: "plural branch 'zero' is empty".to_owned(),
                    });
                }
            }

            if locale != base_locale
                && let Some(base_entry) = base_table.and_then(|t| t.get(key))
            {
                if form_syntax_ok
                    && let Some(expected_ph) = base_placeholders.get(key)
                    && let Ok(actual_ph) = entry.collect_placeholders()
                    && &actual_ph != expected_ph
                {
                    issues.push(I18nQaIssue {
                        kind: I18nQaIssueKind::PlaceholderMismatch,
                        severity: I18nQaIssueKind::PlaceholderMismatch.severity(),
                        locale,
                        key: key.clone(),
                        form: entry_primary_form(entry).to_owned(),
                        detail: format!(
                            "expected placeholders [{}], got [{}]",
                            format_placeholder_signature(expected_ph),
                            format_placeholder_signature(&actual_ph)
                        ),
                    });
                }

                match (base_entry, entry) {
                    (LocEntry::Plural(base_forms), LocEntry::Text(_)) => {
                        issues.push(I18nQaIssue {
                            kind: I18nQaIssueKind::MissingPluralBranch,
                            severity: I18nQaIssueKind::MissingPluralBranch.severity(),
                            locale,
                            key: key.clone(),
                            form: "plural".to_owned(),
                            detail: format!(
                                "base locale '{}' defines plural forms (zero={}) but target is plain text",
                                base_locale.tag(),
                                base_forms.zero.is_some()
                            ),
                        });
                    }
                    (LocEntry::Plural(base_forms), LocEntry::Plural(target_forms)) => {
                        if base_forms.zero.is_some() && target_forms.zero.is_none() {
                            issues.push(I18nQaIssue {
                                kind: I18nQaIssueKind::MissingPluralBranch,
                                severity: I18nQaIssueKind::MissingPluralBranch.severity(),
                                locale,
                                key: key.clone(),
                                form: "zero".to_owned(),
                                detail: format!(
                                    "missing 'zero' plural branch defined in base locale '{}'",
                                    base_locale.tag()
                                ),
                            });
                        }
                    }
                    _ => {}
                }

                if config.max_expansion_ratio_permille > 0 {
                    entry.for_each_form(|form_name, target_template| {
                        let Some(base_template) = entry_form_template(base_entry, form_name) else {
                            return;
                        };
                        let base_chars = base_template.chars().count();
                        if base_chars < config.min_base_chars_for_expansion {
                            return;
                        }
                        let target_chars = target_template.chars().count();
                        let lhs = (target_chars as u128).saturating_mul(1000);
                        let rhs = (base_chars as u128)
                            .saturating_mul(u128::from(config.max_expansion_ratio_permille));
                        if lhs > rhs {
                            let ratio_permille = lhs / (base_chars as u128);
                            issues.push(I18nQaIssue {
                                kind: I18nQaIssueKind::ExcessiveExpansion,
                                severity: I18nQaIssueKind::ExcessiveExpansion.severity(),
                                locale,
                                key: key.clone(),
                                form: form_name.to_owned(),
                                detail: format!(
                                    "length {target_chars} exceeds base '{base_tag}' length {base_chars} ({ratio_permille} permille > limit {limit} permille)",
                                    base_tag = base_locale.tag(),
                                    limit = config.max_expansion_ratio_permille
                                ),
                            });
                        }
                    });
                }
            }
        }
    }

    issues.sort_by(|a, b| {
        (
            a.locale.tag(),
            a.key.as_str(),
            a.form.as_str(),
            a.kind,
            a.detail.as_str(),
        )
            .cmp(&(
                b.locale.tag(),
                b.key.as_str(),
                b.form.as_str(),
                b.kind,
                b.detail.as_str(),
            ))
    });

    let mut issue_counts = BTreeMap::new();
    for issue in &issues {
        *issue_counts.entry(issue.kind).or_insert(0) += 1;
    }

    let mut report = I18nQaReport {
        schema_version: I18N_QA_REPORT_SCHEMA_VERSION,
        base_locale,
        locales,
        audited_entry_count,
        max_expansion_ratio_permille: config.max_expansion_ratio_permille,
        min_base_chars_for_expansion: config.min_base_chars_for_expansion,
        issue_counts,
        issues,
        digest_blake3: [0u8; 32],
    };
    report.compute_digest();
    report
}

#[must_use]
pub fn export_i18n_qa_report_json(table: &LocalizationTable) -> String {
    let mut out = String::new();
    export_i18n_qa_report_json_into(table, &mut out);
    out
}

pub fn export_i18n_qa_report_json_into(table: &LocalizationTable, out: &mut String) {
    let report = audit_i18n_qa(table);
    format_i18n_qa_report_json_into(&report, out);
}

#[must_use]
pub fn export_i18n_qa_report_json_with_config(
    table: &LocalizationTable,
    config: &I18nQaConfig,
) -> String {
    let mut out = String::new();
    export_i18n_qa_report_json_with_config_into(table, config, &mut out);
    out
}

pub fn export_i18n_qa_report_json_with_config_into(
    table: &LocalizationTable,
    config: &I18nQaConfig,
    out: &mut String,
) {
    let report = audit_i18n_qa_with_config(table, config);
    format_i18n_qa_report_json_into(&report, out);
}

#[must_use]
pub fn format_i18n_qa_report_json(report: &I18nQaReport) -> String {
    let mut out = String::new();
    format_i18n_qa_report_json_into(report, &mut out);
    out
}

pub fn format_i18n_qa_report_json_into(report: &I18nQaReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"base_locale\": ");
    push_json_str(out, report.base_locale.tag());
    out.push_str(",\n");

    out.push_str("  \"locales\": [");
    if !report.locales.is_empty() {
        out.push('\n');
        for (idx, locale) in report.locales.iter().enumerate() {
            out.push_str("    ");
            push_json_str(out, locale.tag());
            if idx + 1 < report.locales.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"audited_entry_count\": ");
    push_usize_into(out, report.audited_entry_count);
    out.push_str(",\n");

    out.push_str("  \"max_expansion_ratio_permille\": ");
    push_usize_into(out, report.max_expansion_ratio_permille as usize);
    out.push_str(",\n");

    out.push_str("  \"min_base_chars_for_expansion\": ");
    push_usize_into(out, report.min_base_chars_for_expansion);
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex_32(out, &report.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"total_issues\": ");
    push_usize_into(out, report.issues.len());
    out.push_str(",\n");
    out.push_str("    \"error_count\": ");
    push_usize_into(out, report.error_count());
    out.push_str(",\n");
    out.push_str("    \"warning_count\": ");
    push_usize_into(out, report.warning_count());
    out.push_str(",\n");
    out.push_str("    \"raw_key_leak_count\": ");
    push_usize_into(
        out,
        report
            .issue_counts
            .get(&I18nQaIssueKind::RawKeyLeak)
            .copied()
            .unwrap_or(0),
    );
    out.push_str(",\n");
    out.push_str("    \"malformed_braces_count\": ");
    push_usize_into(
        out,
        report
            .issue_counts
            .get(&I18nQaIssueKind::MalformedBraces)
            .copied()
            .unwrap_or(0),
    );
    out.push_str(",\n");
    out.push_str("    \"placeholder_mismatch_count\": ");
    push_usize_into(
        out,
        report
            .issue_counts
            .get(&I18nQaIssueKind::PlaceholderMismatch)
            .copied()
            .unwrap_or(0),
    );
    out.push_str(",\n");
    out.push_str("    \"missing_plural_branch_count\": ");
    push_usize_into(
        out,
        report
            .issue_counts
            .get(&I18nQaIssueKind::MissingPluralBranch)
            .copied()
            .unwrap_or(0),
    );
    out.push_str(",\n");
    out.push_str("    \"excessive_expansion_count\": ");
    push_usize_into(
        out,
        report
            .issue_counts
            .get(&I18nQaIssueKind::ExcessiveExpansion)
            .copied()
            .unwrap_or(0),
    );
    out.push_str("\n  },\n");

    out.push_str("  \"issues\": [");
    if !report.issues.is_empty() {
        out.push('\n');
        for (idx, issue) in report.issues.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, issue.code());
            out.push_str(",\n      \"kind\": ");
            push_json_str(out, issue.kind.as_str());
            out.push_str(",\n      \"severity\": ");
            push_json_str(out, issue.severity.as_str());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, issue.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &issue.key);
            out.push_str(",\n      \"form\": ");
            push_json_str(out, &issue.form);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &issue.detail);
            out.push_str("\n    }");
            if idx + 1 < report.issues.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

const fn accent_ascii_char(ch: char) -> char {
    match ch {
        'A' => 'Å',
        'B' => 'Ɓ',
        'C' => 'Ç',
        'D' => 'Ð',
        'E' => 'É',
        'F' => 'Ƒ',
        'G' => 'Ĝ',
        'H' => 'Ĥ',
        'I' => 'Ï',
        'J' => 'Ĵ',
        'K' => 'Ķ',
        'L' => 'Ļ',
        'M' => 'Ḿ',
        'N' => 'Ñ',
        'O' => 'Ö',
        'P' => 'Ƥ',
        'Q' => 'Ǫ',
        'R' => 'Ŕ',
        'S' => 'Š',
        'T' => 'Ţ',
        'U' => 'Û',
        'V' => 'Ṽ',
        'W' => 'Ŵ',
        'X' => 'Ẍ',
        'Y' => 'Ý',
        'Z' => 'Ž',
        'a' => 'å',
        'b' => 'ƀ',
        'c' => 'ç',
        'd' => 'đ',
        'e' => 'é',
        'f' => 'ƒ',
        'g' => 'ĝ',
        'h' => 'ĥ',
        'i' => 'ï',
        'j' => 'ĵ',
        'k' => 'ķ',
        'l' => 'ļ',
        'm' => 'ḿ',
        'n' => 'ñ',
        'o' => 'ö',
        'p' => 'ƥ',
        'q' => 'ǫ',
        'r' => 'ŕ',
        's' => 'š',
        't' => 'ţ',
        'u' => 'û',
        'v' => 'ṽ',
        'w' => 'ŵ',
        'x' => 'ẍ',
        'y' => 'ý',
        'z' => 'ž',
        other => other,
    }
}

fn sorted_locales(entries: &BTreeMap<Locale, BTreeMap<String, LocEntry>>) -> Vec<Locale> {
    let mut by_tag: BTreeMap<&'static str, Locale> = BTreeMap::new();
    for &locale in entries.keys() {
        by_tag.insert(locale.tag(), locale);
    }
    by_tag.into_values().collect()
}

const fn entry_primary_form(entry: &LocEntry) -> &'static str {
    match entry {
        LocEntry::Text(_) => "text",
        LocEntry::Plural(_) => "plural",
    }
}

fn entry_form_template<'a>(entry: &'a LocEntry, form: &str) -> Option<&'a str> {
    match (entry, form) {
        (LocEntry::Text(text), "text") => Some(text.as_str()),
        (LocEntry::Plural(forms), "zero") => forms.zero.as_deref(),
        (LocEntry::Plural(forms), "one") => Some(forms.one.as_str()),
        (LocEntry::Plural(forms), "other") => Some(forms.other.as_str()),
        _ => None,
    }
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0xF) as usize] as char);
                out.push(hex[(code & 0xF) as usize] as char);
            }
            other => out.push(other),
        }
    }
    out.push('"');
}

fn push_json_hex_32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push('"');
}

fn push_usize_into(out: &mut String, mut value: usize) {
    if value == 0 {
        out.push('0');
        return;
    }
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    while value > 0 {
        pos -= 1;
        buf[pos] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    if let Ok(text) = std::str::from_utf8(&buf[pos..]) {
        out.push_str(text);
    }
}

#[cfg(test)]
mod tests {
    use unbound_i18n::Locale;

    use super::{
        DEFAULT_PSEUDO_EXPANSION_PERCENT, I18N_QA_REPORT_SCHEMA_VERSION, I18nQaConfig,
        I18nQaIssueKind, I18nQaSeverity, PseudoLocaleConfig, audit_i18n_qa,
        audit_i18n_qa_with_config, build_pseudo_locale_bundle, export_i18n_qa_report_json,
        export_i18n_qa_report_json_into, pseudolocalize_text, pseudolocalize_text_into,
    };
    use crate::localization::{
        LocArg, LocalizationStatus, LocalizationTable, PluralForms, parse_template_placeholders,
    };

    #[test]
    fn pseudolocalize_preserves_placeholders_and_escaped_braces_deterministically() {
        let cfg = PseudoLocaleConfig::default();
        assert_eq!(cfg.expansion_percent, DEFAULT_PSEUDO_EXPANSION_PERCENT);

        let src = "Hello, {player}! Score: {score:int} ({{raw}})";
        let pseudo_a = pseudolocalize_text(src, &cfg);
        let pseudo_b = pseudolocalize_text(src, &cfg);
        assert_eq!(pseudo_a, pseudo_b);
        assert!(pseudo_a.starts_with('['));
        assert!(pseudo_a.ends_with(']'));
        assert!(pseudo_a.contains("{player}"));
        assert!(pseudo_a.contains("{score:int}"));
        assert!(pseudo_a.contains("{{"));
        assert!(pseudo_a.contains("}}"));
        assert!(!pseudo_a.contains("Hello"));
        assert_eq!(
            parse_template_placeholders(src),
            parse_template_placeholders(&pseudo_a)
        );

        let mut buf = String::with_capacity(256);
        let cap_before = buf.capacity();
        let ptr_before = buf.as_ptr();
        pseudolocalize_text_into(src, &cfg, &mut buf);
        assert_eq!(buf, pseudo_a);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
    }

    #[test]
    fn pseudolocalize_expansion_boundaries_and_empty_input() {
        let zero_cfg = PseudoLocaleConfig::default().with_expansion_percent(0);
        assert_eq!(pseudolocalize_text("Play", &zero_cfg), "[Ƥļåý]");
        assert_eq!(pseudolocalize_text("", &zero_cfg), "[]");

        let no_delim_cfg = PseudoLocaleConfig::default()
            .with_expansion_percent(0)
            .with_delimiters("", "");
        assert_eq!(pseudolocalize_text("Play", &no_delim_cfg), "Ƥļåý");

        let expand_40 = PseudoLocaleConfig::default().with_expansion_percent(40);
        // "Settings!!" = 10 literal chars -> ceil(10 * 40 / 100) = 4 '~' chars
        let expanded = pseudolocalize_text("Settings!!", &expand_40);
        assert_eq!(expanded, "[Šéţţïñĝš!!~~~~]");

        let only_ph = pseudolocalize_text("{count:int}", &expand_40);
        assert_eq!(only_ph, "[{count:int}]");
    }

    #[test]
    fn pseudo_locale_bundle_mounts_and_switches_losslessly() {
        let mut table = LocalizationTable::new();
        table.insert(Locale::EnUs, "hud.welcome", "Welcome, {player}!");
        table.insert_plural(
            Locale::EnUs,
            "bag.apples",
            PluralForms::with_zero("No apples", "{count:int} apple", "{count:int} apples"),
        );

        let cfg = PseudoLocaleConfig::default();
        let bundle = build_pseudo_locale_bundle(&table, Locale::EnUs, Locale::DeDe, &cfg);
        assert_eq!(bundle.locale, "de-DE");
        assert!(bundle.validate().is_ok());

        let mounted = table
            .apply_bundle(bundle)
            .expect("pseudo bundle should apply cleanly");
        assert_eq!(mounted, Locale::DeDe);

        table.set_active_locale(Locale::DeDe);
        let pseudo_res =
            table.format_active_values("hud.welcome", &[("player", LocArg::Str("Ada"))]);
        assert_eq!(pseudo_res.status, LocalizationStatus::Exact);
        assert!(pseudo_res.text.starts_with('['));
        assert!(pseudo_res.text.contains("Ada"));
        assert!(pseudo_res.missing_placeholders.is_empty());

        let pseudo_plural = table.format_plural_active("bag.apples", 3, &[]);
        assert_eq!(pseudo_plural.status, LocalizationStatus::Exact);
        assert!(pseudo_plural.text.contains('3'));
        assert!(pseudo_plural.missing_placeholders.is_empty());

        table.set_active_locale(Locale::EnUs);
        let orig_res = table.format_active_values("hud.welcome", &[("player", LocArg::Str("Ada"))]);
        assert_eq!(orig_res.text, "Welcome, Ada!");
    }

    #[test]
    fn audit_i18n_qa_detects_all_issue_kinds_and_exports_deterministic_json() {
        let mut table = LocalizationTable::new();
        table.insert(Locale::EnUs, "hud.ok", "Confirm Action");
        table.insert(Locale::EnUs, "hud.hp", "HP: {cur:int}/{max:int}");
        table.insert_plural(
            Locale::EnUs,
            "bag.gems",
            PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
        );

        // Raw key leak + excessive expansion + malformed braces + mismatch + missing plural
        table.insert(
            Locale::ZhCn,
            "hud.ok",
            "这是一个非常非常非常非常非常非常非常长并且严重超长的确认操作文案用于触发溢出告警",
        );
        table.insert(Locale::ZhCn, "hud.hp", "生命: {cur}/{max:int}");
        table.insert(Locale::ZhCn, "hud.broken", "未闭合 {player");
        table.insert(Locale::ZhCn, "hud.leak", "toast.clipboard.copy_badge");
        table.insert_plural(
            Locale::ZhCn,
            "bag.gems",
            PluralForms::new("{count:int} 颗宝石", "{count:int} 颗宝石"),
        );

        let report = audit_i18n_qa(&table);
        assert_eq!(report.schema_version, I18N_QA_REPORT_SCHEMA_VERSION);
        assert!(!report.is_clean());
        assert_eq!(report.issues_for_kind(I18nQaIssueKind::RawKeyLeak).len(), 1);
        assert_eq!(
            report
                .issues_for_kind(I18nQaIssueKind::MalformedBraces)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(I18nQaIssueKind::PlaceholderMismatch)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(I18nQaIssueKind::MissingPluralBranch)
                .len(),
            1
        );
        assert_eq!(
            report
                .issues_for_kind(I18nQaIssueKind::ExcessiveExpansion)
                .len(),
            1
        );
        assert_eq!(report.error_count(), 4);
        assert_eq!(report.warning_count(), 1);
        assert!(
            report
                .issues_for_kind(I18nQaIssueKind::ExcessiveExpansion)
                .iter()
                .all(|i| i.severity == I18nQaSeverity::Warning)
        );

        let json_a = export_i18n_qa_report_json(&table);
        let mut buf = String::with_capacity(4096);
        let cap_before = buf.capacity();
        let ptr_before = buf.as_ptr();
        export_i18n_qa_report_json_into(&table, &mut buf);
        assert_eq!(buf, json_a);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert!(!json_a.contains("\r\n"));
        assert!(json_a.ends_with("}\n"));
        assert!(json_a.contains("\"E_I18N_QA_RAW_KEY_LEAK\""));
        assert!(json_a.contains("\"E_I18N_QA_MALFORMED_BRACES\""));
        assert!(json_a.contains("\"E_I18N_QA_PLACEHOLDER_MISMATCH\""));
        assert!(json_a.contains("\"E_I18N_QA_MISSING_PLURAL_BRANCH\""));
        assert!(json_a.contains("\"W_I18N_QA_EXCESSIVE_EXPANSION\""));

        let relaxed = I18nQaConfig::default().with_max_expansion_ratio_permille(5000);
        let relaxed_report = audit_i18n_qa_with_config(&table, &relaxed);
        assert!(
            relaxed_report
                .issues_for_kind(I18nQaIssueKind::ExcessiveExpansion)
                .is_empty()
        );
    }
}
