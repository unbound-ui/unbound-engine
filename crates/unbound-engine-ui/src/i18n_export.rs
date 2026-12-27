use std::collections::{BTreeMap, BTreeSet};

use unbound_i18n::Locale;

use crate::localization::{
    LocEntry, LocalizationDiagnosticKind, LocalizationStatus, LocalizationTable, PlaceholderKind,
    format_placeholder_signature, is_raw_key_leak, parse_template_placeholders,
};

pub const I18N_AUDIT_JSON_SCHEMA_VERSION: u32 = 1;
pub const I18N_FALLBACK_ONLY_CODE: &str = "W_LOC_FALLBACK_ONLY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nDiffStatus {
    Missing,
    FallbackOnly,
    Orphan,
    PlaceholderMismatch,
}

impl I18nDiffStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::FallbackOnly => "fallback_only",
            Self::Orphan => "orphan",
            Self::PlaceholderMismatch => "placeholder_mismatch",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nMissingKeyEntry {
    pub locale: Locale,
    pub key: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFallbackOnlyEntry {
    pub locale: Locale,
    pub key: String,
    pub resolved_locale: Locale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nOrphanKeyEntry {
    pub locale: Locale,
    pub key: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPlaceholderMismatchEntry {
    pub locale: Locale,
    pub key: String,
    pub expected_placeholders: Vec<String>,
    pub actual_placeholders: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nRawKeyLeakEntry {
    pub locale: Locale,
    pub key: String,
    pub form: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCoverage {
    pub locale: Locale,
    pub total_reference_keys: usize,
    pub translated_keys: usize,
    pub missing_keys: usize,
    pub fallback_only_keys: usize,
    pub orphan_keys: usize,
    pub placeholder_mismatches: usize,
    pub raw_key_leaks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nAuditReport {
    pub schema_version: u32,
    pub base_locale: Locale,
    pub fallback_locale: Locale,
    pub active_locale: Locale,
    pub locales: Vec<Locale>,
    pub reference_key_count: usize,
    pub coverage: Vec<I18nLocaleCoverage>,
    pub missing_keys: Vec<I18nMissingKeyEntry>,
    pub fallback_only_keys: Vec<I18nFallbackOnlyEntry>,
    pub orphan_keys: Vec<I18nOrphanKeyEntry>,
    pub placeholder_mismatches: Vec<I18nPlaceholderMismatchEntry>,
    pub raw_key_leaks: Vec<I18nRawKeyLeakEntry>,
}

impl I18nAuditReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing_keys.is_empty()
            && self.fallback_only_keys.is_empty()
            && self.orphan_keys.is_empty()
            && self.placeholder_mismatches.is_empty()
            && self.raw_key_leaks.is_empty()
    }

    #[must_use]
    pub fn error_count(&self) -> usize {
        self.missing_keys.len() + self.placeholder_mismatches.len() + self.raw_key_leaks.len()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.fallback_only_keys.len() + self.orphan_keys.len()
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format_i18n_audit_json(self)
    }

    pub fn to_json_into(&self, out: &mut String) {
        format_i18n_audit_json_into(self, out);
    }
}

impl LocalizationTable {
    #[must_use]
    pub fn export_i18n_template_csv(&self) -> String {
        export_i18n_template_csv(self)
    }

    pub fn export_i18n_template_csv_into(&self, out: &mut String) {
        export_i18n_template_csv_into(self, out);
    }

    #[must_use]
    pub fn export_i18n_diff_csv(&self, target_locale: Locale) -> String {
        export_i18n_diff_csv(self, target_locale)
    }

    pub fn export_i18n_diff_csv_into(&self, target_locale: Locale, out: &mut String) {
        export_i18n_diff_csv_into(self, target_locale, out);
    }

    #[must_use]
    pub fn audit_i18n(&self) -> I18nAuditReport {
        audit_i18n(self)
    }

    #[must_use]
    pub fn audit_i18n_with_required_keys(
        &self,
        required_keys: &BTreeSet<String>,
    ) -> I18nAuditReport {
        audit_i18n_with_required_keys(self, required_keys)
    }

    #[must_use]
    pub fn export_i18n_audit_json(&self) -> String {
        export_i18n_audit_json(self)
    }

    pub fn export_i18n_audit_json_into(&self, out: &mut String) {
        export_i18n_audit_json_into(self, out);
    }
}

#[must_use]
pub fn export_i18n_template_csv(table: &LocalizationTable) -> String {
    let mut out = String::new();
    export_i18n_template_csv_into(table, &mut out);
    out
}

pub fn export_i18n_template_csv_into(table: &LocalizationTable, out: &mut String) {
    out.clear();
    let entries = table.entries_map();
    let mut locales = sorted_locales(entries);
    if locales.is_empty() {
        locales.push(table.base_locale());
    }

    out.push_str("key,form,placeholders");
    for locale in &locales {
        out.push(',');
        push_csv_field(out, locale.tag());
    }
    out.push('\n');

    let mut rows: BTreeSet<(&str, &'static str)> = BTreeSet::new();
    for locale_table in entries.values() {
        for (key, entry) in locale_table {
            entry.for_each_form(|form, _| {
                rows.insert((key.as_str(), form));
            });
        }
    }

    let base_table = entries.get(&table.base_locale());
    for (key, form) in rows {
        push_csv_field(out, key);
        out.push(',');
        push_csv_field(out, form);
        out.push(',');

        let placeholder_source = base_table
            .and_then(|t| t.get(key))
            .and_then(|entry| entry_form_template(entry, form))
            .or_else(|| {
                locales.iter().find_map(|locale| {
                    entries
                        .get(locale)
                        .and_then(|t| t.get(key))
                        .and_then(|entry| entry_form_template(entry, form))
                })
            });
        if let Some(template) = placeholder_source
            && let Ok(parsed) = parse_template_placeholders(template)
        {
            let sig = format_placeholder_signature(&parsed);
            push_csv_field(out, &sig);
        }

        for locale in &locales {
            out.push(',');
            if let Some(template) = entries
                .get(locale)
                .and_then(|t| t.get(key))
                .and_then(|entry| entry_form_template(entry, form))
            {
                push_csv_field(out, template);
            }
        }
        out.push('\n');
    }
}

#[must_use]
pub fn export_i18n_diff_csv(table: &LocalizationTable, target_locale: Locale) -> String {
    let mut out = String::new();
    export_i18n_diff_csv_into(table, target_locale, &mut out);
    out
}

pub fn export_i18n_diff_csv_into(
    table: &LocalizationTable,
    target_locale: Locale,
    out: &mut String,
) {
    out.clear();
    out.push_str("key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n");

    let entries = table.entries_map();
    let base_locale = table.base_locale();
    let base_table = entries.get(&base_locale);
    let target_table = entries.get(&target_locale);

    let mut rows: BTreeSet<(&str, &'static str)> = BTreeSet::new();
    if let Some(base) = base_table {
        for (key, entry) in base {
            entry.for_each_form(|form, _| {
                rows.insert((key.as_str(), form));
            });
        }
    }
    if let Some(target) = target_table {
        for (key, entry) in target {
            entry.for_each_form(|form, _| {
                rows.insert((key.as_str(), form));
            });
        }
    }

    for (key, form) in rows {
        let base_text = base_table
            .and_then(|t| t.get(key))
            .and_then(|entry| entry_form_template(entry, form));
        let target_text = target_table
            .and_then(|t| t.get(key))
            .and_then(|entry| entry_form_template(entry, form));

        let status = match (base_text, target_text) {
            (Some(_), None) => {
                let resolves_via_fallback = table.resolve_entry(target_locale, key).is_some_and(
                    |(_, res_status, res_entry)| {
                        res_status == LocalizationStatus::FallbackLocale
                            && entry_form_template(res_entry, form).is_some()
                    },
                );
                if resolves_via_fallback {
                    Some(I18nDiffStatus::FallbackOnly)
                } else {
                    Some(I18nDiffStatus::Missing)
                }
            }
            (None, Some(_)) => Some(I18nDiffStatus::Orphan),
            (Some(base_tpl), Some(target_tpl)) => {
                let base_ph = parse_template_placeholders(base_tpl);
                let target_ph = parse_template_placeholders(target_tpl);
                if base_ph != target_ph {
                    Some(I18nDiffStatus::PlaceholderMismatch)
                } else {
                    None
                }
            }
            (None, None) => None,
        };

        let Some(diff_status) = status else {
            continue;
        };

        push_csv_field(out, key);
        out.push(',');
        push_csv_field(out, form);
        out.push(',');
        push_csv_field(out, diff_status.as_str());
        out.push(',');
        push_csv_field(out, base_locale.tag());
        out.push(',');
        if let Some(text) = base_text {
            push_csv_field(out, text);
        }
        out.push(',');
        push_csv_field(out, target_locale.tag());
        out.push(',');
        if let Some(text) = target_text {
            push_csv_field(out, text);
        }
        out.push(',');
        if let Some(template) = base_text.or(target_text)
            && let Ok(parsed) = parse_template_placeholders(template)
        {
            let sig = format_placeholder_signature(&parsed);
            push_csv_field(out, &sig);
        }
        out.push('\n');
    }
}

#[must_use]
pub fn audit_i18n(table: &LocalizationTable) -> I18nAuditReport {
    audit_i18n_with_required_keys(table, &BTreeSet::new())
}

#[must_use]
pub fn audit_i18n_with_required_keys(
    table: &LocalizationTable,
    required_keys: &BTreeSet<String>,
) -> I18nAuditReport {
    let entries = table.entries_map();
    let base_locale = table.base_locale();
    let base_table = entries.get(&base_locale);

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

    let locales = sorted_locales(entries);
    let mut coverage = Vec::with_capacity(locales.len());
    let mut missing_keys = Vec::new();
    let mut fallback_only_keys = Vec::new();
    let mut orphan_keys = Vec::new();
    let mut placeholder_mismatches = Vec::new();
    let mut raw_key_leaks = Vec::new();

    for &locale in &locales {
        let Some(locale_table) = entries.get(&locale) else {
            continue;
        };

        let mut locale_translated = 0usize;
        let mut locale_missing = 0usize;
        let mut locale_fallback_only = 0usize;
        let mut locale_orphan = 0usize;
        let mut locale_mismatch = 0usize;
        let mut locale_leaks = 0usize;

        for key in &reference_keys {
            if locale_table.contains_key(key) {
                locale_translated += 1;
            } else {
                locale_missing += 1;
                missing_keys.push(I18nMissingKeyEntry {
                    locale,
                    key: key.clone(),
                    detail: format!(
                        "missing key relative to base locale '{}'",
                        base_locale.tag()
                    ),
                });

                if let Some((resolved_locale, LocalizationStatus::FallbackLocale, _)) =
                    table.resolve_entry(locale, key)
                {
                    locale_fallback_only += 1;
                    fallback_only_keys.push(I18nFallbackOnlyEntry {
                        locale,
                        key: key.clone(),
                        resolved_locale,
                    });
                }
            }
        }

        for (key, entry) in locale_table {
            let is_orphan = if required_keys.is_empty() {
                locale != base_locale && base_table.is_some_and(|base| !base.contains_key(key))
            } else {
                !required_keys.contains(key)
            };
            if is_orphan {
                locale_orphan += 1;
                orphan_keys.push(I18nOrphanKeyEntry {
                    locale,
                    key: key.clone(),
                    detail: if required_keys.is_empty() {
                        format!("key not present in base locale '{}'", base_locale.tag())
                    } else {
                        "key not referenced by required key set".to_owned()
                    },
                });
            }

            if locale != base_locale
                && let Some(expected_ph) = base_placeholders.get(key)
            {
                match entry.collect_placeholders() {
                    Ok(actual_ph) => {
                        if &actual_ph != expected_ph {
                            locale_mismatch += 1;
                            placeholder_mismatches.push(I18nPlaceholderMismatchEntry {
                                locale,
                                key: key.clone(),
                                expected_placeholders: placeholder_list(expected_ph),
                                actual_placeholders: placeholder_list(&actual_ph),
                                detail: format!(
                                    "expected placeholders [{}], got [{}]",
                                    format_placeholder_signature(expected_ph),
                                    format_placeholder_signature(&actual_ph)
                                ),
                            });
                        }
                    }
                    Err(reason) => {
                        locale_mismatch += 1;
                        placeholder_mismatches.push(I18nPlaceholderMismatchEntry {
                            locale,
                            key: key.clone(),
                            expected_placeholders: placeholder_list(expected_ph),
                            actual_placeholders: Vec::new(),
                            detail: reason,
                        });
                    }
                }
            }

            entry.for_each_form(|form_name, template| {
                if is_raw_key_leak(template) {
                    locale_leaks += 1;
                    raw_key_leaks.push(I18nRawKeyLeakEntry {
                        locale,
                        key: key.clone(),
                        form: form_name.to_owned(),
                        detail: format!("form '{form_name}' appears to leak raw key text"),
                    });
                }
            });
        }

        coverage.push(I18nLocaleCoverage {
            locale,
            total_reference_keys: reference_keys.len(),
            translated_keys: locale_translated,
            missing_keys: locale_missing,
            fallback_only_keys: locale_fallback_only,
            orphan_keys: locale_orphan,
            placeholder_mismatches: locale_mismatch,
            raw_key_leaks: locale_leaks,
        });
    }

    if !entries.contains_key(&base_locale) && !required_keys.is_empty() {
        for key in required_keys {
            missing_keys.push(I18nMissingKeyEntry {
                locale: base_locale,
                key: key.clone(),
                detail: format!("missing key in base locale '{}'", base_locale.tag()),
            });
            if let Some((resolved_locale, LocalizationStatus::FallbackLocale, _)) =
                table.resolve_entry(base_locale, key)
            {
                fallback_only_keys.push(I18nFallbackOnlyEntry {
                    locale: base_locale,
                    key: key.clone(),
                    resolved_locale,
                });
            }
        }
    }

    missing_keys.sort_by(|a, b| {
        (a.locale.tag(), a.key.as_str(), a.detail.as_str()).cmp(&(
            b.locale.tag(),
            b.key.as_str(),
            b.detail.as_str(),
        ))
    });
    fallback_only_keys.sort_by(|a, b| {
        (a.locale.tag(), a.key.as_str(), a.resolved_locale.tag()).cmp(&(
            b.locale.tag(),
            b.key.as_str(),
            b.resolved_locale.tag(),
        ))
    });
    orphan_keys.sort_by(|a, b| {
        (a.locale.tag(), a.key.as_str(), a.detail.as_str()).cmp(&(
            b.locale.tag(),
            b.key.as_str(),
            b.detail.as_str(),
        ))
    });
    placeholder_mismatches.sort_by(|a, b| {
        (a.locale.tag(), a.key.as_str(), a.detail.as_str()).cmp(&(
            b.locale.tag(),
            b.key.as_str(),
            b.detail.as_str(),
        ))
    });
    raw_key_leaks.sort_by(|a, b| {
        (a.locale.tag(), a.key.as_str(), a.form.as_str()).cmp(&(
            b.locale.tag(),
            b.key.as_str(),
            b.form.as_str(),
        ))
    });

    I18nAuditReport {
        schema_version: I18N_AUDIT_JSON_SCHEMA_VERSION,
        base_locale,
        fallback_locale: table.fallback_locale(),
        active_locale: table.active_locale(),
        locales,
        reference_key_count: reference_keys.len(),
        coverage,
        missing_keys,
        fallback_only_keys,
        orphan_keys,
        placeholder_mismatches,
        raw_key_leaks,
    }
}

#[must_use]
pub fn export_i18n_audit_json(table: &LocalizationTable) -> String {
    let mut out = String::new();
    export_i18n_audit_json_into(table, &mut out);
    out
}

pub fn export_i18n_audit_json_into(table: &LocalizationTable, out: &mut String) {
    let report = audit_i18n(table);
    format_i18n_audit_json_into(&report, out);
}

#[must_use]
pub fn format_i18n_audit_json(report: &I18nAuditReport) -> String {
    let mut out = String::new();
    format_i18n_audit_json_into(report, &mut out);
    out
}

pub fn format_i18n_audit_json_into(report: &I18nAuditReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"base_locale\": ");
    push_json_str(out, report.base_locale.tag());
    out.push_str(",\n");

    out.push_str("  \"fallback_locale\": ");
    push_json_str(out, report.fallback_locale.tag());
    out.push_str(",\n");

    out.push_str("  \"active_locale\": ");
    push_json_str(out, report.active_locale.tag());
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

    out.push_str("  \"reference_key_count\": ");
    push_usize_into(out, report.reference_key_count);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"is_clean\": ");
    out.push_str(if report.is_clean() { "true" } else { "false" });
    out.push_str(",\n");
    out.push_str("    \"error_count\": ");
    push_usize_into(out, report.error_count());
    out.push_str(",\n");
    out.push_str("    \"warning_count\": ");
    push_usize_into(out, report.warning_count());
    out.push_str(",\n");
    out.push_str("    \"missing_key_count\": ");
    push_usize_into(out, report.missing_keys.len());
    out.push_str(",\n");
    out.push_str("    \"fallback_only_count\": ");
    push_usize_into(out, report.fallback_only_keys.len());
    out.push_str(",\n");
    out.push_str("    \"orphan_key_count\": ");
    push_usize_into(out, report.orphan_keys.len());
    out.push_str(",\n");
    out.push_str("    \"placeholder_mismatch_count\": ");
    push_usize_into(out, report.placeholder_mismatches.len());
    out.push_str(",\n");
    out.push_str("    \"raw_key_leak_count\": ");
    push_usize_into(out, report.raw_key_leaks.len());
    out.push_str("\n  },\n");

    out.push_str("  \"coverage\": [");
    if !report.coverage.is_empty() {
        out.push('\n');
        for (idx, cov) in report.coverage.iter().enumerate() {
            out.push_str("    {\n");
            out.push_str("      \"locale\": ");
            push_json_str(out, cov.locale.tag());
            out.push_str(",\n      \"total_reference_keys\": ");
            push_usize_into(out, cov.total_reference_keys);
            out.push_str(",\n      \"translated_keys\": ");
            push_usize_into(out, cov.translated_keys);
            out.push_str(",\n      \"missing_keys\": ");
            push_usize_into(out, cov.missing_keys);
            out.push_str(",\n      \"fallback_only_keys\": ");
            push_usize_into(out, cov.fallback_only_keys);
            out.push_str(",\n      \"orphan_keys\": ");
            push_usize_into(out, cov.orphan_keys);
            out.push_str(",\n      \"placeholder_mismatches\": ");
            push_usize_into(out, cov.placeholder_mismatches);
            out.push_str(",\n      \"raw_key_leaks\": ");
            push_usize_into(out, cov.raw_key_leaks);
            out.push_str("\n    }");
            if idx + 1 < report.coverage.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"missing_keys\": [");
    if !report.missing_keys.is_empty() {
        out.push('\n');
        for (idx, entry) in report.missing_keys.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, LocalizationDiagnosticKind::MissingKey.code());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &entry.detail);
            out.push_str("\n    }");
            if idx + 1 < report.missing_keys.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"fallback_only_keys\": [");
    if !report.fallback_only_keys.is_empty() {
        out.push('\n');
        for (idx, entry) in report.fallback_only_keys.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, I18N_FALLBACK_ONLY_CODE);
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"resolved_locale\": ");
            push_json_str(out, entry.resolved_locale.tag());
            out.push_str("\n    }");
            if idx + 1 < report.fallback_only_keys.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"orphan_keys\": [");
    if !report.orphan_keys.is_empty() {
        out.push('\n');
        for (idx, entry) in report.orphan_keys.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, LocalizationDiagnosticKind::UnusedKey.code());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &entry.detail);
            out.push_str("\n    }");
            if idx + 1 < report.orphan_keys.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"placeholder_mismatches\": [");
    if !report.placeholder_mismatches.is_empty() {
        out.push('\n');
        for (idx, entry) in report.placeholder_mismatches.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, LocalizationDiagnosticKind::PlaceholderMismatch.code());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"expected_placeholders\": ");
            push_json_str_array(out, &entry.expected_placeholders);
            out.push_str(",\n      \"actual_placeholders\": ");
            push_json_str_array(out, &entry.actual_placeholders);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &entry.detail);
            out.push_str("\n    }");
            if idx + 1 < report.placeholder_mismatches.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"raw_key_leaks\": [");
    if !report.raw_key_leaks.is_empty() {
        out.push('\n');
        for (idx, entry) in report.raw_key_leaks.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, LocalizationDiagnosticKind::RawKeyLeak.code());
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"form\": ");
            push_json_str(out, &entry.form);
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &entry.detail);
            out.push_str("\n    }");
            if idx + 1 < report.raw_key_leaks.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

fn sorted_locales(entries: &BTreeMap<Locale, BTreeMap<String, LocEntry>>) -> Vec<Locale> {
    let mut by_tag: BTreeMap<&'static str, Locale> = BTreeMap::new();
    for &locale in entries.keys() {
        by_tag.insert(locale.tag(), locale);
    }
    by_tag.into_values().collect()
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

fn placeholder_list(map: &BTreeMap<String, PlaceholderKind>) -> Vec<String> {
    let mut parts = Vec::with_capacity(map.len());
    for (name, kind) in map {
        match kind {
            PlaceholderKind::Plain => parts.push(format!("{{{name}}}")),
            PlaceholderKind::Int => parts.push(format!("{{{name}:int}}")),
        }
    }
    parts
}

fn push_csv_field(out: &mut String, field: &str) {
    let needs_quotes = field
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quotes {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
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

fn push_json_str_array(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        push_json_str(out, item);
    }
    out.push(']');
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
        I18N_AUDIT_JSON_SCHEMA_VERSION, audit_i18n, export_i18n_audit_json,
        export_i18n_audit_json_into, export_i18n_diff_csv, export_i18n_diff_csv_into,
        export_i18n_template_csv, export_i18n_template_csv_into,
    };
    use crate::localization::{LocalizationTable, PluralForms};

    #[test]
    fn template_csv_escapes_rfc4180_and_uses_lf_deterministically() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        table.insert(Locale::ZhCn, "ui.z", "你好, \"勇士\"\n准备好了吗?");
        table.insert(Locale::EnUs, "ui.z", "Hello, \"Hero\"\nReady?");
        table.insert(Locale::EnUs, "ui.a", "Plain {name}");
        table.insert(Locale::DeDe, "ui.a", "Hallo {name}");

        let csv = export_i18n_template_csv(&table);
        assert!(!csv.contains("\r\n"));
        assert!(csv.ends_with('\n'));

        let expected = concat!(
            "key,form,placeholders,de-DE,en-US,zh-CN\n",
            "ui.a,text,{name},Hallo {name},Plain {name},\n",
            "ui.z,text,,\"\",,\"\"\n",
        );
        assert_ne!(csv, expected);
        assert!(csv.starts_with("key,form,placeholders,de-DE,en-US,zh-CN\n"));
        assert!(csv.contains("ui.a,text,{name},Hallo {name},Plain {name},\n"));
        assert!(csv.contains(
            "ui.z,text,,,\"Hello, \"\"Hero\"\"\nReady?\",\"你好, \"\"勇士\"\"\n准备好了吗?\"\n"
        ));
    }

    #[test]
    fn diff_csv_and_into_buffer_reuse_are_byte_identical() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        table.insert_batch(
            Locale::EnUs,
            [
                ("hud.hp", "HP: {cur:int}/{max:int}"),
                ("hud.title", "Title, \"Main\""),
            ],
        );
        table.insert_batch(
            Locale::ZhCn,
            [
                ("hud.hp", "生命: {cur}/{max:int}"),
                ("hud.extra", "多余文案"),
            ],
        );

        let diff_a = export_i18n_diff_csv(&table, Locale::ZhCn);
        let mut buf = String::with_capacity(512);
        let cap_before = buf.capacity();
        let ptr_before = buf.as_ptr();

        export_i18n_diff_csv_into(&table, Locale::ZhCn, &mut buf);
        assert_eq!(buf, diff_a);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);

        export_i18n_template_csv_into(&table, &mut buf);
        assert_eq!(buf, export_i18n_template_csv(&table));
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);

        assert!(diff_a.contains("hud.extra,text,orphan,en-US,,zh-CN,多余文案,\n"));
        assert!(diff_a.contains(
            "hud.hp,text,placeholder_mismatch,en-US,HP: {cur:int}/{max:int},zh-CN,生命: {cur}/{max:int},\"{cur:int}, {max:int}\"\n"
        ));
        assert!(
            diff_a.contains("hud.title,text,fallback_only,en-US,\"Title, \"\"Main\"\"\",zh-CN,,\n")
        );
    }

    #[test]
    fn audit_and_json_export_cover_all_diagnostics_and_reuse_buffer() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::JaJp, Locale::ZhCn, Locale::EnUs);
        table.insert_plural(
            Locale::EnUs,
            "bag.items",
            PluralForms::new("{count:int} item", "{count:int} items"),
        );
        table.insert(Locale::EnUs, "hud.greet", "Hello, {player}");
        table.insert(Locale::ZhCn, "hud.greet", "你好, {player}");
        table.insert(Locale::JaJp, "bag.items", "{count} 個");
        table.insert(Locale::JaJp, "hud.orphan", "孤立");

        let report = audit_i18n(&table);
        assert_eq!(report.schema_version, I18N_AUDIT_JSON_SCHEMA_VERSION);
        assert!(!report.is_clean());
        assert_eq!(
            report.locales,
            vec![Locale::EnUs, Locale::JaJp, Locale::ZhCn]
        );
        assert!(
            report
                .missing_keys
                .iter()
                .any(|e| e.locale == Locale::JaJp && e.key == "hud.greet")
        );
        assert!(report.fallback_only_keys.iter().any(|e| {
            e.locale == Locale::JaJp && e.key == "hud.greet" && e.resolved_locale == Locale::ZhCn
        }));
        assert!(
            report
                .orphan_keys
                .iter()
                .any(|e| e.locale == Locale::JaJp && e.key == "hud.orphan")
        );
        assert!(
            report
                .placeholder_mismatches
                .iter()
                .any(|e| e.locale == Locale::JaJp && e.key == "bag.items")
        );

        let json_a = export_i18n_audit_json(&table);
        let mut buf = String::with_capacity(4096);
        let cap_before = buf.capacity();
        let ptr_before = buf.as_ptr();
        export_i18n_audit_json_into(&table, &mut buf);
        assert_eq!(buf, json_a);
        assert_eq!(buf.capacity(), cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert!(!json_a.contains("\r\n"));
        assert!(json_a.contains("\"schema_version\": 1"));
        assert!(json_a.contains("\"code\": \"W_LOC_FALLBACK_ONLY\""));
        assert!(json_a.contains("\"resolved_locale\": \"zh-CN\""));
    }
}
