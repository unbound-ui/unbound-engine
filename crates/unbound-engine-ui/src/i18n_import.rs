use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use unbound_engine_core::Blake3Hasher;
use unbound_i18n::Locale;

use crate::localization::{
    LocEntry, LocalizationTable, PlaceholderKind, PluralForms, format_placeholder_signature,
    is_raw_key_leak, parse_template_placeholders, resolve_strict_locale_tag,
};

pub const I18N_IMPORT_REPORT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_CSV_FIELD_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nCsvFormat {
    Template,
    Diff,
}

impl I18nCsvFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::Diff => "diff",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Template => 1,
            Self::Diff => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum I18nImportPolicy {
    #[default]
    Strict,
    AllowPartial,
}

impl I18nImportPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::AllowPartial => "allow_partial",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Strict => 1,
            Self::AllowPartial => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nImportAction {
    Added,
    Updated,
    Unchanged,
    Rejected,
}

impl I18nImportAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Updated => "updated",
            Self::Unchanged => "unchanged",
            Self::Rejected => "rejected",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::Added => 1,
            Self::Updated => 2,
            Self::Unchanged => 3,
            Self::Rejected => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum I18nImportDiagnosticKind {
    EmptyCsv,
    MalformedQuote,
    UnclosedQuote,
    ColumnCountMismatch,
    MissingRequiredColumn,
    DuplicateColumn,
    InvalidLocaleTag,
    EmptyKey,
    InvalidForm,
    DuplicateKey,
    UnknownKey,
    PlaceholderMismatch,
    InvalidPlaceholderSyntax,
    EmptyTranslation,
    FieldTooLong,
    ConflictingEntryKind,
    IncompletePluralForms,
    RawKeyLeak,
}

impl I18nImportDiagnosticKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyCsv => "E_I18N_CSV_EMPTY",
            Self::MalformedQuote => "E_I18N_CSV_MALFORMED_QUOTE",
            Self::UnclosedQuote => "E_I18N_CSV_UNCLOSED_QUOTE",
            Self::ColumnCountMismatch => "E_I18N_CSV_COLUMN_MISMATCH",
            Self::MissingRequiredColumn => "E_I18N_CSV_MISSING_COLUMN",
            Self::DuplicateColumn => "E_I18N_CSV_DUPLICATE_COLUMN",
            Self::InvalidLocaleTag => "E_I18N_IMPORT_INVALID_LOCALE",
            Self::EmptyKey => "E_I18N_IMPORT_EMPTY_KEY",
            Self::InvalidForm => "E_I18N_IMPORT_INVALID_FORM",
            Self::DuplicateKey => "E_I18N_IMPORT_DUPLICATE_KEY",
            Self::UnknownKey => "E_I18N_IMPORT_UNKNOWN_KEY",
            Self::PlaceholderMismatch => "E_I18N_IMPORT_PLACEHOLDER_MISMATCH",
            Self::InvalidPlaceholderSyntax => "E_I18N_IMPORT_INVALID_PLACEHOLDER",
            Self::EmptyTranslation => "E_I18N_IMPORT_EMPTY_TRANSLATION",
            Self::FieldTooLong => "E_I18N_IMPORT_FIELD_TOO_LONG",
            Self::ConflictingEntryKind => "E_I18N_IMPORT_CONFLICTING_KIND",
            Self::IncompletePluralForms => "E_I18N_IMPORT_INCOMPLETE_PLURAL",
            Self::RawKeyLeak => "E_I18N_IMPORT_RAW_KEY_LEAK",
        }
    }

    #[must_use]
    pub const fn discriminant(self) -> u32 {
        match self {
            Self::EmptyCsv => 1,
            Self::MalformedQuote => 2,
            Self::UnclosedQuote => 3,
            Self::ColumnCountMismatch => 4,
            Self::MissingRequiredColumn => 5,
            Self::DuplicateColumn => 6,
            Self::InvalidLocaleTag => 7,
            Self::EmptyKey => 8,
            Self::InvalidForm => 9,
            Self::DuplicateKey => 10,
            Self::UnknownKey => 11,
            Self::PlaceholderMismatch => 12,
            Self::InvalidPlaceholderSyntax => 13,
            Self::EmptyTranslation => 14,
            Self::FieldTooLong => 15,
            Self::ConflictingEntryKind => 16,
            Self::IncompletePluralForms => 17,
            Self::RawKeyLeak => 18,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nImportOptions {
    pub policy: I18nImportPolicy,
    pub dry_run: bool,
    pub target_locale: Option<Locale>,
    pub allow_unknown_keys: bool,
    pub allow_empty_translations: bool,
    pub reject_raw_key_leaks: bool,
    pub max_field_bytes: usize,
}

impl Default for I18nImportOptions {
    fn default() -> Self {
        Self {
            policy: I18nImportPolicy::Strict,
            dry_run: false,
            target_locale: None,
            allow_unknown_keys: false,
            allow_empty_translations: false,
            reject_raw_key_leaks: false,
            max_field_bytes: DEFAULT_MAX_CSV_FIELD_BYTES,
        }
    }
}

impl I18nImportOptions {
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn allow_partial() -> Self {
        Self {
            policy: I18nImportPolicy::AllowPartial,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
    }

    #[must_use]
    pub const fn with_target_locale(mut self, locale: Option<Locale>) -> Self {
        self.target_locale = locale;
        self
    }

    #[must_use]
    pub const fn with_allow_unknown_keys(mut self, allow: bool) -> Self {
        self.allow_unknown_keys = allow;
        self
    }

    #[must_use]
    pub const fn with_allow_empty_translations(mut self, allow: bool) -> Self {
        self.allow_empty_translations = allow;
        self
    }

    #[must_use]
    pub const fn with_reject_raw_key_leaks(mut self, reject: bool) -> Self {
        self.reject_raw_key_leaks = reject;
        self
    }

    #[must_use]
    pub const fn with_max_field_bytes(mut self, max_bytes: usize) -> Self {
        self.max_field_bytes = max_bytes;
        self
    }
}

#[derive(Debug, Clone, Default)]
pub struct I18nImportScratch {
    normalized_fields: String,
    field_ranges: Vec<(usize, usize)>,
    row_ranges: Vec<(usize, usize)>,
}

impl I18nImportScratch {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_capacity(text_bytes: usize, fields: usize, rows: usize) -> Self {
        Self {
            normalized_fields: String::with_capacity(text_bytes),
            field_ranges: Vec::with_capacity(fields),
            row_ranges: Vec::with_capacity(rows),
        }
    }

    pub fn clear(&mut self) {
        self.normalized_fields.clear();
        self.field_ranges.clear();
        self.row_ranges.clear();
    }

    #[must_use]
    pub fn row_count(&self) -> usize {
        self.row_ranges.len()
    }

    #[must_use]
    pub fn field_count(&self) -> usize {
        self.field_ranges.len()
    }

    #[must_use]
    pub fn row_len(&self, row_idx: usize) -> usize {
        self.row_ranges
            .get(row_idx)
            .map_or(0, |(start, end)| end.saturating_sub(*start))
    }

    #[must_use]
    pub fn field(&self, row_idx: usize, col_idx: usize) -> Option<&str> {
        let &(row_start, row_end) = self.row_ranges.get(row_idx)?;
        let field_idx = row_start.checked_add(col_idx)?;
        if field_idx >= row_end {
            return None;
        }
        let &(byte_start, byte_end) = self.field_ranges.get(field_idx)?;
        self.normalized_fields.get(byte_start..byte_end)
    }

    #[must_use]
    pub fn buffer_capacities(&self) -> (usize, usize, usize) {
        (
            self.normalized_fields.capacity(),
            self.field_ranges.capacity(),
            self.row_ranges.capacity(),
        )
    }

    #[must_use]
    pub fn buffer_ptrs(&self) -> (*const u8, *const (usize, usize), *const (usize, usize)) {
        (
            self.normalized_fields.as_ptr(),
            self.field_ranges.as_ptr(),
            self.row_ranges.as_ptr(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nCsvParseError {
    pub kind: I18nImportDiagnosticKind,
    pub row: usize,
    pub column: usize,
    pub detail: String,
}

impl fmt::Display for I18nCsvParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at row {}, column {}: {}",
            self.kind.code(),
            self.row,
            self.column,
            self.detail
        )
    }
}

impl std::error::Error for I18nCsvParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nImportEntryOutcome {
    pub key: String,
    pub form: String,
    pub locale: Locale,
    pub action: I18nImportAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nImportDiagnostic {
    pub kind: I18nImportDiagnosticKind,
    pub key: String,
    pub form: String,
    pub locale: Option<Locale>,
    pub detail: String,
}

impl I18nImportDiagnostic {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nImportReport {
    pub schema_version: u32,
    pub format: I18nCsvFormat,
    pub policy: I18nImportPolicy,
    pub dry_run: bool,
    pub committed: bool,
    pub rolled_back: bool,
    pub parsed_rows: usize,
    pub added_count: usize,
    pub updated_count: usize,
    pub unchanged_count: usize,
    pub rejected_count: usize,
    pub entries: Vec<I18nImportEntryOutcome>,
    pub diagnostics: Vec<I18nImportDiagnostic>,
    pub table_digest_before: [u8; 32],
    pub table_digest_after: [u8; 32],
    pub digest_blake3: [u8; 32],
}

impl I18nImportReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self.rolled_back && self.diagnostics.is_empty() && self.rejected_count == 0
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.digest_blake3)
    }

    #[must_use]
    pub fn table_digest_before_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.table_digest_before)
    }

    #[must_use]
    pub fn table_digest_after_hex(&self) -> String {
        unbound_engine_core::hash_to_hex(&self.table_digest_after)
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        format_i18n_import_report_json(self)
    }

    pub fn to_json_into(&self, out: &mut String) {
        format_i18n_import_report_json_into(self, out);
    }

    fn compute_digest(&mut self) {
        let mut hasher = Blake3Hasher::new();
        hasher.write_u32(self.schema_version);
        hasher.write_u32(self.format.discriminant());
        hasher.write_u32(self.policy.discriminant());
        hasher.write_bool(self.dry_run);
        hasher.write_bool(self.committed);
        hasher.write_bool(self.rolled_back);
        hasher.write_u64(self.parsed_rows as u64);
        hasher.write_u64(self.added_count as u64);
        hasher.write_u64(self.updated_count as u64);
        hasher.write_u64(self.unchanged_count as u64);
        hasher.write_u64(self.rejected_count as u64);

        hasher.write_u64(self.entries.len() as u64);
        for entry in &self.entries {
            hasher.write_str(&entry.key);
            hasher.write_str(&entry.form);
            hasher.write_str(entry.locale.tag());
            hasher.write_u32(entry.action.discriminant());
        }

        hasher.write_u64(self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            hasher.write_u32(diag.kind.discriminant());
            hasher.write_str(&diag.key);
            hasher.write_str(&diag.form);
            match diag.locale {
                Some(locale) => {
                    hasher.write_bool(true);
                    hasher.write_str(locale.tag());
                }
                None => hasher.write_bool(false),
            }
            hasher.write_str(&diag.detail);
        }

        hasher.write_bytes(&self.table_digest_before);
        hasher.write_bytes(&self.table_digest_after);
        self.digest_blake3 = hasher.finalize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nImportError {
    pub report: I18nImportReport,
}

impl I18nImportError {
    #[must_use]
    pub fn report(&self) -> &I18nImportReport {
        &self.report
    }
}

impl fmt::Display for I18nImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "i18n CSV import rolled back ({} diagnostics, {} rejected)",
            self.report.diagnostics.len(),
            self.report.rejected_count
        )?;
        if let Some(first) = self.report.diagnostics.first() {
            write!(f, "; first: {} ({})", first.code(), first.detail)?;
        }
        Ok(())
    }
}

impl std::error::Error for I18nImportError {}

impl LocalizationTable {
    #[allow(clippy::result_large_err)]
    pub fn import_i18n_csv(
        &mut self,
        csv: &str,
        options: &I18nImportOptions,
    ) -> Result<I18nImportReport, I18nImportError> {
        import_i18n_csv(self, csv, options)
    }

    #[allow(clippy::result_large_err)]
    pub fn import_i18n_csv_with_scratch(
        &mut self,
        csv: &str,
        options: &I18nImportOptions,
        scratch: &mut I18nImportScratch,
    ) -> Result<I18nImportReport, I18nImportError> {
        import_i18n_csv_with_scratch(self, csv, options, scratch)
    }

    #[must_use]
    pub fn preview_i18n_csv_import(
        &self,
        csv: &str,
        options: &I18nImportOptions,
    ) -> I18nImportReport {
        preview_i18n_csv_import(self, csv, options)
    }

    #[must_use]
    pub fn preview_i18n_csv_import_with_scratch(
        &self,
        csv: &str,
        options: &I18nImportOptions,
        scratch: &mut I18nImportScratch,
    ) -> I18nImportReport {
        preview_i18n_csv_import_with_scratch(self, csv, options, scratch)
    }

    #[allow(clippy::result_large_err)]
    pub fn hot_reload_i18n_csv_batch(
        &mut self,
        csv_sources: &[&str],
        options: &I18nImportOptions,
    ) -> Result<I18nImportReport, I18nImportError> {
        hot_reload_i18n_csv_batch(self, csv_sources, options)
    }

    #[allow(clippy::result_large_err)]
    pub fn hot_reload_i18n_csv_batch_with_scratch(
        &mut self,
        csv_sources: &[&str],
        options: &I18nImportOptions,
        scratch: &mut I18nImportScratch,
    ) -> Result<I18nImportReport, I18nImportError> {
        hot_reload_i18n_csv_batch_with_scratch(self, csv_sources, options, scratch)
    }
}

pub fn parse_rfc4180_csv_into(
    csv: &str,
    scratch: &mut I18nImportScratch,
) -> Result<(), I18nCsvParseError> {
    scratch.clear();
    let input = csv.strip_prefix('\u{FEFF}').unwrap_or(csv);
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Err(I18nCsvParseError {
            kind: I18nImportDiagnosticKind::EmptyCsv,
            row: 1,
            column: 1,
            detail: "CSV input is empty".to_owned(),
        });
    }

    let mut pos = 0usize;
    let mut row_num = 1usize;
    let mut expected_cols: Option<usize> = None;

    while pos < bytes.len() {
        let row_field_start = scratch.field_ranges.len();
        let mut col_num = 1usize;

        loop {
            let field_byte_start = scratch.normalized_fields.len();

            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
                let mut closed = false;
                while pos < bytes.len() {
                    let b = bytes[pos];
                    if b == b'"' {
                        if pos + 1 < bytes.len() && bytes[pos + 1] == b'"' {
                            scratch.normalized_fields.push('"');
                            pos += 2;
                        } else {
                            pos += 1;
                            closed = true;
                            break;
                        }
                    } else if b == b'\r' {
                        if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                            pos += 2;
                        } else {
                            pos += 1;
                        }
                        scratch.normalized_fields.push('\n');
                    } else if b < 0x80 {
                        scratch.normalized_fields.push(b as char);
                        pos += 1;
                    } else if let Some(ch) = input[pos..].chars().next() {
                        scratch.normalized_fields.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }

                if !closed {
                    return Err(I18nCsvParseError {
                        kind: I18nImportDiagnosticKind::UnclosedQuote,
                        row: row_num,
                        column: col_num,
                        detail: format!("unclosed quoted field at row {row_num}, column {col_num}"),
                    });
                }

                let field_byte_end = scratch.normalized_fields.len();
                scratch
                    .field_ranges
                    .push((field_byte_start, field_byte_end));

                if pos >= bytes.len() {
                    break;
                }
                match bytes[pos] {
                    b',' => {
                        pos += 1;
                        col_num += 1;
                        continue;
                    }
                    b'\n' => {
                        pos += 1;
                        break;
                    }
                    b'\r' => {
                        if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                            pos += 2;
                        } else {
                            pos += 1;
                        }
                        break;
                    }
                    other => {
                        return Err(I18nCsvParseError {
                            kind: I18nImportDiagnosticKind::MalformedQuote,
                            row: row_num,
                            column: col_num,
                            detail: format!(
                                "unexpected character '{}' after closing quote at row {row_num}, column {col_num}",
                                other as char
                            ),
                        });
                    }
                }
            } else {
                let mut hit_comma = false;
                while pos < bytes.len() {
                    let b = bytes[pos];
                    match b {
                        b',' => {
                            pos += 1;
                            hit_comma = true;
                            break;
                        }
                        b'\n' => {
                            pos += 1;
                            break;
                        }
                        b'\r' => {
                            if pos + 1 < bytes.len() && bytes[pos + 1] == b'\n' {
                                pos += 2;
                            } else {
                                pos += 1;
                            }
                            break;
                        }
                        b'"' => {
                            return Err(I18nCsvParseError {
                                kind: I18nImportDiagnosticKind::MalformedQuote,
                                row: row_num,
                                column: col_num,
                                detail: format!(
                                    "unescaped quote inside unquoted field at row {row_num}, column {col_num}"
                                ),
                            });
                        }
                        _ if b < 0x80 => {
                            scratch.normalized_fields.push(b as char);
                            pos += 1;
                        }
                        _ => {
                            if let Some(ch) = input[pos..].chars().next() {
                                scratch.normalized_fields.push(ch);
                                pos += ch.len_utf8();
                            } else {
                                break;
                            }
                        }
                    }
                }

                let field_byte_end = scratch.normalized_fields.len();
                scratch
                    .field_ranges
                    .push((field_byte_start, field_byte_end));

                if hit_comma {
                    col_num += 1;
                    continue;
                }
                break;
            }
        }

        let row_field_end = scratch.field_ranges.len();
        let actual_cols = row_field_end.saturating_sub(row_field_start);
        match expected_cols {
            None => {
                if actual_cols == 0
                    || (actual_cols == 1
                        && scratch
                            .field_ranges
                            .get(row_field_start)
                            .is_some_and(|(s, e)| s == e))
                {
                    return Err(I18nCsvParseError {
                        kind: I18nImportDiagnosticKind::EmptyCsv,
                        row: row_num,
                        column: 1,
                        detail: "CSV header row is empty".to_owned(),
                    });
                }
                expected_cols = Some(actual_cols);
            }
            Some(expected) => {
                if actual_cols != expected {
                    return Err(I18nCsvParseError {
                        kind: I18nImportDiagnosticKind::ColumnCountMismatch,
                        row: row_num,
                        column: actual_cols.saturating_add(1),
                        detail: format!(
                            "row {row_num} has {actual_cols} columns, expected {expected}"
                        ),
                    });
                }
            }
        }

        scratch.row_ranges.push((row_field_start, row_field_end));
        row_num += 1;
    }

    if scratch.row_ranges.is_empty() {
        return Err(I18nCsvParseError {
            kind: I18nImportDiagnosticKind::EmptyCsv,
            row: 1,
            column: 1,
            detail: "CSV input contains no rows".to_owned(),
        });
    }

    Ok(())
}

#[allow(clippy::result_large_err)]
pub fn import_i18n_csv(
    table: &mut LocalizationTable,
    csv: &str,
    options: &I18nImportOptions,
) -> Result<I18nImportReport, I18nImportError> {
    let mut scratch = I18nImportScratch::new();
    import_i18n_csv_with_scratch(table, csv, options, &mut scratch)
}

#[allow(clippy::result_large_err)]
pub fn import_i18n_csv_with_scratch(
    table: &mut LocalizationTable,
    csv: &str,
    options: &I18nImportOptions,
    scratch: &mut I18nImportScratch,
) -> Result<I18nImportReport, I18nImportError> {
    let evaluation = evaluate_csv_import(table, csv, options, scratch);
    let table_digest_before = table.content_digest();

    let should_rollback = evaluation.fatal
        || (options.policy == I18nImportPolicy::Strict && !evaluation.diagnostics.is_empty());

    if should_rollback {
        let mut report = build_report(
            evaluation.format,
            options.policy,
            options.dry_run,
            false,
            true,
            evaluation.parsed_rows,
            Vec::new(),
            evaluation.diagnostics,
            evaluation.rejected_count,
            table_digest_before,
            table_digest_before,
        );
        report.compute_digest();
        return Err(I18nImportError { report });
    }

    let committed = !options.dry_run;
    if committed {
        apply_staged_entries(table, evaluation.staged_entries);
    }

    let table_digest_after = table.content_digest();
    let mut report = build_report(
        evaluation.format,
        options.policy,
        options.dry_run,
        committed,
        false,
        evaluation.parsed_rows,
        evaluation.entries,
        evaluation.diagnostics,
        evaluation.rejected_count,
        table_digest_before,
        table_digest_after,
    );
    report.compute_digest();
    Ok(report)
}

#[must_use]
pub fn preview_i18n_csv_import(
    table: &LocalizationTable,
    csv: &str,
    options: &I18nImportOptions,
) -> I18nImportReport {
    let mut scratch = I18nImportScratch::new();
    preview_i18n_csv_import_with_scratch(table, csv, options, &mut scratch)
}

#[must_use]
pub fn preview_i18n_csv_import_with_scratch(
    table: &LocalizationTable,
    csv: &str,
    options: &I18nImportOptions,
    scratch: &mut I18nImportScratch,
) -> I18nImportReport {
    let mut preview_options = options.clone();
    preview_options.dry_run = true;
    let evaluation = evaluate_csv_import(table, csv, &preview_options, scratch);
    let table_digest = table.content_digest();

    let rolled_back = evaluation.fatal
        || (preview_options.policy == I18nImportPolicy::Strict
            && !evaluation.diagnostics.is_empty());

    let entries = if rolled_back {
        Vec::new()
    } else {
        evaluation.entries
    };

    let mut report = build_report(
        evaluation.format,
        preview_options.policy,
        true,
        false,
        rolled_back,
        evaluation.parsed_rows,
        entries,
        evaluation.diagnostics,
        evaluation.rejected_count,
        table_digest,
        table_digest,
    );
    report.compute_digest();
    report
}

#[allow(clippy::result_large_err)]
pub fn hot_reload_i18n_csv_batch(
    table: &mut LocalizationTable,
    csv_sources: &[&str],
    options: &I18nImportOptions,
) -> Result<I18nImportReport, I18nImportError> {
    let mut scratch = I18nImportScratch::new();
    hot_reload_i18n_csv_batch_with_scratch(table, csv_sources, options, &mut scratch)
}

#[allow(clippy::result_large_err)]
pub fn hot_reload_i18n_csv_batch_with_scratch(
    table: &mut LocalizationTable,
    csv_sources: &[&str],
    options: &I18nImportOptions,
    scratch: &mut I18nImportScratch,
) -> Result<I18nImportReport, I18nImportError> {
    let table_digest_before = table.content_digest();
    let mut staged_table = table.clone();
    let mut stage_options = options.clone();
    stage_options.dry_run = false;

    let mut total_parsed_rows = 0usize;
    let mut total_rejected = 0usize;
    let mut all_entries: Vec<I18nImportEntryOutcome> = Vec::new();
    let mut all_diagnostics: Vec<I18nImportDiagnostic> = Vec::new();
    let mut detected_format = I18nCsvFormat::Template;
    let mut saw_format = false;
    let mut any_rolled_back = false;

    for csv in csv_sources {
        match import_i18n_csv_with_scratch(&mut staged_table, csv, &stage_options, scratch) {
            Ok(step_report) => {
                if !saw_format {
                    detected_format = step_report.format;
                    saw_format = true;
                }
                total_parsed_rows += step_report.parsed_rows;
                total_rejected += step_report.rejected_count;
                all_entries.extend(step_report.entries);
                all_diagnostics.extend(step_report.diagnostics);
            }
            Err(step_err) => {
                if !saw_format {
                    detected_format = step_err.report.format;
                    saw_format = true;
                }
                total_parsed_rows += step_err.report.parsed_rows;
                total_rejected += step_err.report.rejected_count;
                all_diagnostics.extend(step_err.report.diagnostics);
                any_rolled_back = true;
            }
        }
    }

    if any_rolled_back {
        let mut report = build_report(
            detected_format,
            options.policy,
            options.dry_run,
            false,
            true,
            total_parsed_rows,
            Vec::new(),
            all_diagnostics,
            total_rejected,
            table_digest_before,
            table_digest_before,
        );
        report.compute_digest();
        return Err(I18nImportError { report });
    }

    let committed = !options.dry_run;
    if committed {
        std::mem::swap(table.entries_map_mut(), staged_table.entries_map_mut());
    }

    let table_digest_after = table.content_digest();
    let mut report = build_report(
        detected_format,
        options.policy,
        options.dry_run,
        committed,
        false,
        total_parsed_rows,
        all_entries,
        all_diagnostics,
        total_rejected,
        table_digest_before,
        table_digest_after,
    );
    report.compute_digest();
    Ok(report)
}

#[must_use]
pub fn format_i18n_import_report_json(report: &I18nImportReport) -> String {
    let mut out = String::new();
    format_i18n_import_report_json_into(report, &mut out);
    out
}

pub fn format_i18n_import_report_json_into(report: &I18nImportReport, out: &mut String) {
    out.clear();
    out.push_str("{\n");

    out.push_str("  \"schema_version\": ");
    push_usize_into(out, report.schema_version as usize);
    out.push_str(",\n");

    out.push_str("  \"format\": ");
    push_json_str(out, report.format.as_str());
    out.push_str(",\n");

    out.push_str("  \"policy\": ");
    push_json_str(out, report.policy.as_str());
    out.push_str(",\n");

    out.push_str("  \"dry_run\": ");
    out.push_str(if report.dry_run { "true" } else { "false" });
    out.push_str(",\n");

    out.push_str("  \"committed\": ");
    out.push_str(if report.committed { "true" } else { "false" });
    out.push_str(",\n");

    out.push_str("  \"rolled_back\": ");
    out.push_str(if report.rolled_back { "true" } else { "false" });
    out.push_str(",\n");

    out.push_str("  \"digest_blake3\": ");
    push_json_hex32(out, &report.digest_blake3);
    out.push_str(",\n");

    out.push_str("  \"table_digest_before\": ");
    push_json_hex32(out, &report.table_digest_before);
    out.push_str(",\n");

    out.push_str("  \"table_digest_after\": ");
    push_json_hex32(out, &report.table_digest_after);
    out.push_str(",\n");

    out.push_str("  \"summary\": {\n");
    out.push_str("    \"parsed_rows\": ");
    push_usize_into(out, report.parsed_rows);
    out.push_str(",\n    \"added\": ");
    push_usize_into(out, report.added_count);
    out.push_str(",\n    \"updated\": ");
    push_usize_into(out, report.updated_count);
    out.push_str(",\n    \"unchanged\": ");
    push_usize_into(out, report.unchanged_count);
    out.push_str(",\n    \"rejected\": ");
    push_usize_into(out, report.rejected_count);
    out.push_str(",\n    \"diagnostic_count\": ");
    push_usize_into(out, report.diagnostics.len());
    out.push_str("\n  },\n");

    out.push_str("  \"entries\": [");
    if !report.entries.is_empty() {
        out.push('\n');
        for (idx, entry) in report.entries.iter().enumerate() {
            out.push_str("    {\n      \"key\": ");
            push_json_str(out, &entry.key);
            out.push_str(",\n      \"form\": ");
            push_json_str(out, &entry.form);
            out.push_str(",\n      \"locale\": ");
            push_json_str(out, entry.locale.tag());
            out.push_str(",\n      \"action\": ");
            push_json_str(out, entry.action.as_str());
            out.push_str("\n    }");
            if idx + 1 < report.entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("],\n");

    out.push_str("  \"diagnostics\": [");
    if !report.diagnostics.is_empty() {
        out.push('\n');
        for (idx, diag) in report.diagnostics.iter().enumerate() {
            out.push_str("    {\n      \"code\": ");
            push_json_str(out, diag.code());
            out.push_str(",\n      \"key\": ");
            push_json_str(out, &diag.key);
            out.push_str(",\n      \"form\": ");
            push_json_str(out, &diag.form);
            out.push_str(",\n      \"locale\": ");
            match diag.locale {
                Some(locale) => push_json_str(out, locale.tag()),
                None => out.push_str("null"),
            }
            out.push_str(",\n      \"detail\": ");
            push_json_str(out, &diag.detail);
            out.push_str("\n    }");
            if idx + 1 < report.diagnostics.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
}

enum ParsedHeader {
    Template {
        key_col: usize,
        form_col: usize,
        locale_cols: Vec<(usize, Locale)>,
    },
    Diff {
        key_col: usize,
        form_col: usize,
        target_locale_col: usize,
        target_text_col: usize,
    },
}

#[derive(Default)]
struct StagedFormPatch {
    text: Option<String>,
    zero: Option<String>,
    one: Option<String>,
    other: Option<String>,
}

struct ImportEvaluation {
    format: I18nCsvFormat,
    fatal: bool,
    parsed_rows: usize,
    rejected_count: usize,
    entries: Vec<I18nImportEntryOutcome>,
    diagnostics: Vec<I18nImportDiagnostic>,
    staged_entries: BTreeMap<(Locale, String), LocEntry>,
}

fn evaluate_csv_import(
    table: &LocalizationTable,
    csv: &str,
    options: &I18nImportOptions,
    scratch: &mut I18nImportScratch,
) -> ImportEvaluation {
    if let Err(err) = parse_rfc4180_csv_into(csv, scratch) {
        return ImportEvaluation {
            format: I18nCsvFormat::Template,
            fatal: true,
            parsed_rows: 0,
            rejected_count: 1,
            entries: Vec::new(),
            diagnostics: vec![I18nImportDiagnostic {
                kind: err.kind,
                key: String::new(),
                form: String::new(),
                locale: None,
                detail: err.detail,
            }],
            staged_entries: BTreeMap::new(),
        };
    }

    let (header, header_format, header_diags) = parse_header(scratch, options);
    let parsed_rows = scratch.row_count().saturating_sub(1);
    let Some(header) = header else {
        let rejected = header_diags.len();
        return ImportEvaluation {
            format: header_format,
            fatal: true,
            parsed_rows,
            rejected_count: rejected,
            entries: Vec::new(),
            diagnostics: header_diags,
            staged_entries: BTreeMap::new(),
        };
    };

    let base_locale = table.base_locale();
    let base_table = table.entries_map().get(&base_locale);

    let mut diagnostics = header_diags;
    let mut outcomes: Vec<I18nImportEntryOutcome> = Vec::new();
    let mut rejected_count = 0usize;
    let mut seen_cells: BTreeSet<(Locale, String, &'static str)> = BTreeSet::new();
    let mut staged_patches: BTreeMap<(Locale, String), StagedFormPatch> = BTreeMap::new();

    for row_idx in 1..scratch.row_count() {
        let (key_col, form_col) = match &header {
            ParsedHeader::Template {
                key_col, form_col, ..
            }
            | ParsedHeader::Diff {
                key_col, form_col, ..
            } => (*key_col, *form_col),
        };

        let key = scratch.field(row_idx, key_col).unwrap_or("");
        let form_raw = scratch.field(row_idx, form_col).unwrap_or("");

        if key.trim().is_empty() || key.chars().any(char::is_whitespace) {
            rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::EmptyKey,
                key: key.to_owned(),
                form: form_raw.to_owned(),
                locale: None,
                detail: "localization key must not be empty or contain whitespace".to_owned(),
            });
            continue;
        }

        let Some(form) = normalize_form_name(form_raw) else {
            rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::InvalidForm,
                key: key.to_owned(),
                form: form_raw.to_owned(),
                locale: None,
                detail: format!(
                    "unsupported form '{form_raw}' (expected 'text', 'zero', 'one', or 'other')"
                ),
            });
            continue;
        };

        match &header {
            ParsedHeader::Diff {
                target_locale_col,
                target_text_col,
                ..
            } => {
                let locale_raw = scratch.field(row_idx, *target_locale_col).unwrap_or("");
                let locale = match resolve_strict_locale_tag(locale_raw) {
                    Ok(loc) => loc,
                    Err(_) => {
                        rejected_count += 1;
                        diagnostics.push(I18nImportDiagnostic {
                            kind: I18nImportDiagnosticKind::InvalidLocaleTag,
                            key: key.to_owned(),
                            form: form.to_owned(),
                            locale: None,
                            detail: format!("invalid or unsupported locale tag '{locale_raw}'"),
                        });
                        continue;
                    }
                };
                if let Some(filter) = options.target_locale
                    && locale != filter
                {
                    continue;
                }
                let text = scratch.field(row_idx, *target_text_col).unwrap_or("");
                validate_and_stage_cell(
                    locale,
                    key,
                    form,
                    text,
                    base_locale,
                    base_table,
                    options,
                    &mut seen_cells,
                    &mut staged_patches,
                    &mut outcomes,
                    &mut diagnostics,
                    &mut rejected_count,
                );
            }
            ParsedHeader::Template { locale_cols, .. } => {
                for &(col_idx, locale) in locale_cols {
                    if let Some(filter) = options.target_locale
                        && locale != filter
                    {
                        continue;
                    }
                    let text = scratch.field(row_idx, col_idx).unwrap_or("");
                    if form == "zero" && text.is_empty() {
                        continue;
                    }
                    validate_and_stage_cell(
                        locale,
                        key,
                        form,
                        text,
                        base_locale,
                        base_table,
                        options,
                        &mut seen_cells,
                        &mut staged_patches,
                        &mut outcomes,
                        &mut diagnostics,
                        &mut rejected_count,
                    );
                }
            }
        }
    }

    let mut staged_entries: BTreeMap<(Locale, String), LocEntry> = BTreeMap::new();
    for ((locale, key), patch) in staged_patches {
        let existing = table.get_entry(locale, &key);
        let has_text = patch.text.is_some();
        let has_plural = patch.zero.is_some() || patch.one.is_some() || patch.other.is_some();

        if has_text && has_plural {
            rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::ConflictingEntryKind,
                key: key.clone(),
                form: "text".to_owned(),
                locale: Some(locale),
                detail: "entry mixes 'text' form with plural forms".to_owned(),
            });
            outcomes.push(I18nImportEntryOutcome {
                key,
                form: "text".to_owned(),
                locale,
                action: I18nImportAction::Rejected,
            });
            continue;
        }

        if let Some(text) = patch.text {
            let action = match existing {
                Some(LocEntry::Text(prev)) if prev == &text => I18nImportAction::Unchanged,
                Some(_) => I18nImportAction::Updated,
                None => I18nImportAction::Added,
            };
            outcomes.push(I18nImportEntryOutcome {
                key: key.clone(),
                form: "text".to_owned(),
                locale,
                action,
            });
            if action != I18nImportAction::Unchanged {
                staged_entries.insert((locale, key), LocEntry::Text(text));
            }
            continue;
        }

        let existing_plural = match existing {
            Some(LocEntry::Plural(forms)) => Some(forms),
            _ => None,
        };

        let merged_zero = patch
            .zero
            .clone()
            .or_else(|| existing_plural.and_then(|f| f.zero.clone()));
        let merged_one = patch
            .one
            .clone()
            .or_else(|| existing_plural.map(|f| f.one.clone()));
        let merged_other = patch
            .other
            .clone()
            .or_else(|| existing_plural.map(|f| f.other.clone()));

        let (Some(one), Some(other)) = (merged_one, merged_other) else {
            let has_one = patch.one.is_some() || existing_plural.is_some();
            let has_other = patch.other.is_some() || existing_plural.is_some();
            let missing_forms = match (has_one, has_other) {
                (false, false) => "one, other",
                (false, true) => "one",
                (true, false) => "other",
                (true, true) => "",
            };
            rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::IncompletePluralForms,
                key: key.clone(),
                form: "other".to_owned(),
                locale: Some(locale),
                detail: format!(
                    "plural entry requires both 'one' and 'other' forms (missing: {missing_forms})"
                ),
            });
            for (form_name, present) in [
                ("zero", patch.zero.is_some()),
                ("one", patch.one.is_some()),
                ("other", patch.other.is_some()),
            ] {
                if present {
                    outcomes.push(I18nImportEntryOutcome {
                        key: key.clone(),
                        form: form_name.to_owned(),
                        locale,
                        action: I18nImportAction::Rejected,
                    });
                }
            }
            continue;
        };

        let candidate = LocEntry::Plural(PluralForms {
            zero: merged_zero,
            one,
            other,
        });

        if let Err(reason) = candidate.collect_placeholders() {
            rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::InvalidPlaceholderSyntax,
                key: key.clone(),
                form: "other".to_owned(),
                locale: Some(locale),
                detail: reason,
            });
            for (form_name, present) in [
                ("zero", patch.zero.is_some()),
                ("one", patch.one.is_some()),
                ("other", patch.other.is_some()),
            ] {
                if present {
                    outcomes.push(I18nImportEntryOutcome {
                        key: key.clone(),
                        form: form_name.to_owned(),
                        locale,
                        action: I18nImportAction::Rejected,
                    });
                }
            }
            continue;
        }

        let mut any_changed = false;
        if let Some(ref z) = patch.zero {
            let action = match existing_plural.and_then(|f| f.zero.as_deref()) {
                Some(prev) if prev == z.as_str() => I18nImportAction::Unchanged,
                Some(_) => {
                    any_changed = true;
                    I18nImportAction::Updated
                }
                None => {
                    any_changed = true;
                    I18nImportAction::Added
                }
            };
            outcomes.push(I18nImportEntryOutcome {
                key: key.clone(),
                form: "zero".to_owned(),
                locale,
                action,
            });
        }
        if let Some(ref o) = patch.one {
            let action = match existing_plural {
                Some(prev) if prev.one == *o => I18nImportAction::Unchanged,
                Some(_) => {
                    any_changed = true;
                    I18nImportAction::Updated
                }
                None => {
                    any_changed = true;
                    I18nImportAction::Added
                }
            };
            outcomes.push(I18nImportEntryOutcome {
                key: key.clone(),
                form: "one".to_owned(),
                locale,
                action,
            });
        }
        if let Some(ref ot) = patch.other {
            let action = match existing_plural {
                Some(prev) if prev.other == *ot => I18nImportAction::Unchanged,
                Some(_) => {
                    any_changed = true;
                    I18nImportAction::Updated
                }
                None => {
                    any_changed = true;
                    I18nImportAction::Added
                }
            };
            outcomes.push(I18nImportEntryOutcome {
                key: key.clone(),
                form: "other".to_owned(),
                locale,
                action,
            });
        }

        if any_changed || existing_plural.is_none() {
            staged_entries.insert((locale, key), candidate);
        }
    }

    ImportEvaluation {
        format: header_format,
        fatal: false,
        parsed_rows,
        rejected_count,
        entries: outcomes,
        diagnostics,
        staged_entries,
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_and_stage_cell(
    locale: Locale,
    key: &str,
    form: &'static str,
    text: &str,
    base_locale: Locale,
    base_table: Option<&BTreeMap<String, LocEntry>>,
    options: &I18nImportOptions,
    seen_cells: &mut BTreeSet<(Locale, String, &'static str)>,
    staged_patches: &mut BTreeMap<(Locale, String), StagedFormPatch>,
    outcomes: &mut Vec<I18nImportEntryOutcome>,
    diagnostics: &mut Vec<I18nImportDiagnostic>,
    rejected_count: &mut usize,
) {
    if !seen_cells.insert((locale, key.to_owned(), form)) {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::DuplicateKey,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: format!(
                "duplicate entry for key '{key}', form '{form}', locale '{}'",
                locale.tag()
            ),
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    if text.len() > options.max_field_bytes {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::FieldTooLong,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: format!(
                "translation length {} exceeds max_field_bytes {}",
                text.len(),
                options.max_field_bytes
            ),
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    if !options.allow_empty_translations && text.trim().is_empty() {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::EmptyTranslation,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: format!(
                "empty translation for key '{key}', form '{form}', locale '{}'",
                locale.tag()
            ),
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    let base_entry = base_table.and_then(|t| t.get(key));
    if !options.allow_unknown_keys && base_entry.is_none() {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::UnknownKey,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: format!(
                "key '{key}' is not present in base locale '{}'",
                base_locale.tag()
            ),
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    if let Some(base) = base_entry {
        let kind_mismatch = !matches!(
            (base, form),
            (LocEntry::Text(_), "text") | (LocEntry::Plural(_), "zero" | "one" | "other")
        );
        if kind_mismatch {
            *rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::ConflictingEntryKind,
                key: key.to_owned(),
                form: form.to_owned(),
                locale: Some(locale),
                detail: format!(
                    "form '{form}' conflicts with entry kind in base locale '{}'",
                    base_locale.tag()
                ),
            });
            outcomes.push(I18nImportEntryOutcome {
                key: key.to_owned(),
                form: form.to_owned(),
                locale,
                action: I18nImportAction::Rejected,
            });
            return;
        }
    }

    let actual_placeholders = match parse_template_placeholders(text) {
        Ok(ph) => ph,
        Err(reason) => {
            *rejected_count += 1;
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::InvalidPlaceholderSyntax,
                key: key.to_owned(),
                form: form.to_owned(),
                locale: Some(locale),
                detail: reason,
            });
            outcomes.push(I18nImportEntryOutcome {
                key: key.to_owned(),
                form: form.to_owned(),
                locale,
                action: I18nImportAction::Rejected,
            });
            return;
        }
    };

    if let Some(base) = base_entry
        && let Some(mismatch_detail) =
            check_placeholders_against_base(base, form, &actual_placeholders)
    {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::PlaceholderMismatch,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: mismatch_detail,
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    if options.reject_raw_key_leaks && is_raw_key_leak(text) {
        *rejected_count += 1;
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::RawKeyLeak,
            key: key.to_owned(),
            form: form.to_owned(),
            locale: Some(locale),
            detail: format!("form '{form}' appears to leak raw key text"),
        });
        outcomes.push(I18nImportEntryOutcome {
            key: key.to_owned(),
            form: form.to_owned(),
            locale,
            action: I18nImportAction::Rejected,
        });
        return;
    }

    let patch = staged_patches.entry((locale, key.to_owned())).or_default();
    match form {
        "text" => patch.text = Some(text.to_owned()),
        "zero" => patch.zero = Some(text.to_owned()),
        "one" => patch.one = Some(text.to_owned()),
        "other" => patch.other = Some(text.to_owned()),
        _ => {}
    }
}

fn check_placeholders_against_base(
    base_entry: &LocEntry,
    form: &str,
    actual: &BTreeMap<String, PlaceholderKind>,
) -> Option<String> {
    if let Some(base_tpl) = entry_form_template(base_entry, form) {
        if let Ok(expected) = parse_template_placeholders(base_tpl)
            && actual != &expected
        {
            return Some(format!(
                "expected placeholders [{}], got [{}]",
                format_placeholder_signature(&expected),
                format_placeholder_signature(actual)
            ));
        }
        return None;
    }

    if form == "zero"
        && let Ok(base_all) = base_entry.collect_placeholders()
    {
        for (name, &kind) in actual {
            match base_all.get(name) {
                Some(&expected_kind) if expected_kind == kind => {}
                _ => {
                    return Some(format!(
                        "placeholder '{name}' in 'zero' form is not compatible with base placeholders [{}]",
                        format_placeholder_signature(&base_all)
                    ));
                }
            }
        }
    }

    None
}

fn parse_header(
    scratch: &I18nImportScratch,
    options: &I18nImportOptions,
) -> (
    Option<ParsedHeader>,
    I18nCsvFormat,
    Vec<I18nImportDiagnostic>,
) {
    let col_count = scratch.row_len(0);
    let mut diagnostics = Vec::new();
    let mut cols: BTreeMap<String, usize> = BTreeMap::new();
    let mut raw_cols: Vec<(usize, String)> = Vec::with_capacity(col_count);

    for col_idx in 0..col_count {
        let name = scratch.field(0, col_idx).unwrap_or("").trim();
        if cols.contains_key(name) {
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::DuplicateColumn,
                key: String::new(),
                form: String::new(),
                locale: None,
                detail: format!("duplicate CSV header column '{name}'"),
            });
        } else {
            cols.insert(name.to_owned(), col_idx);
        }
        raw_cols.push((col_idx, name.to_owned()));
    }

    let is_diff = cols.contains_key("status")
        || cols.contains_key("base_locale")
        || cols.contains_key("base_text")
        || cols.contains_key("target_locale")
        || cols.contains_key("target_text");
    let format = if is_diff {
        I18nCsvFormat::Diff
    } else {
        I18nCsvFormat::Template
    };

    if !diagnostics.is_empty() {
        return (None, format, diagnostics);
    }

    if is_diff {
        for required in ["key", "form", "target_locale", "target_text"] {
            if !cols.contains_key(required) {
                diagnostics.push(I18nImportDiagnostic {
                    kind: I18nImportDiagnosticKind::MissingRequiredColumn,
                    key: String::new(),
                    form: String::new(),
                    locale: None,
                    detail: format!("missing required diff CSV column '{required}'"),
                });
            }
        }
        if !diagnostics.is_empty() {
            return (None, format, diagnostics);
        }
        if let (Some(&key_col), Some(&form_col), Some(&target_locale_col), Some(&target_text_col)) = (
            cols.get("key"),
            cols.get("form"),
            cols.get("target_locale"),
            cols.get("target_text"),
        ) {
            return (
                Some(ParsedHeader::Diff {
                    key_col,
                    form_col,
                    target_locale_col,
                    target_text_col,
                }),
                format,
                diagnostics,
            );
        }
        return (None, format, diagnostics);
    }

    for required in ["key", "form"] {
        if !cols.contains_key(required) {
            diagnostics.push(I18nImportDiagnostic {
                kind: I18nImportDiagnosticKind::MissingRequiredColumn,
                key: String::new(),
                form: String::new(),
                locale: None,
                detail: format!("missing required template CSV column '{required}'"),
            });
        }
    }

    let mut locale_cols: Vec<(usize, Locale)> = Vec::new();
    let mut seen_locales: BTreeSet<Locale> = BTreeSet::new();

    for (col_idx, name) in raw_cols {
        if matches!(name.as_str(), "key" | "form" | "placeholders") {
            continue;
        }
        match resolve_strict_locale_tag(&name) {
            Ok(locale) => {
                if !seen_locales.insert(locale) {
                    diagnostics.push(I18nImportDiagnostic {
                        kind: I18nImportDiagnosticKind::DuplicateColumn,
                        key: String::new(),
                        form: String::new(),
                        locale: Some(locale),
                        detail: format!("duplicate locale column resolving to '{}'", locale.tag()),
                    });
                } else {
                    locale_cols.push((col_idx, locale));
                }
            }
            Err(_) => {
                diagnostics.push(I18nImportDiagnostic {
                    kind: I18nImportDiagnosticKind::InvalidLocaleTag,
                    key: String::new(),
                    form: String::new(),
                    locale: None,
                    detail: format!("invalid locale column header '{name}'"),
                });
            }
        }
    }

    if locale_cols.is_empty() && diagnostics.is_empty() {
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::MissingRequiredColumn,
            key: String::new(),
            form: String::new(),
            locale: None,
            detail: "template CSV must contain at least one locale column".to_owned(),
        });
    }

    if let Some(target) = options.target_locale
        && !seen_locales.contains(&target)
    {
        diagnostics.push(I18nImportDiagnostic {
            kind: I18nImportDiagnosticKind::MissingRequiredColumn,
            key: String::new(),
            form: String::new(),
            locale: Some(target),
            detail: format!("missing target locale column '{}'", target.tag()),
        });
    }

    if !diagnostics.is_empty() {
        return (None, format, diagnostics);
    }

    if let (Some(&key_col), Some(&form_col)) = (cols.get("key"), cols.get("form")) {
        return (
            Some(ParsedHeader::Template {
                key_col,
                form_col,
                locale_cols,
            }),
            format,
            diagnostics,
        );
    }

    (None, format, diagnostics)
}

fn apply_staged_entries(
    table: &mut LocalizationTable,
    staged_entries: BTreeMap<(Locale, String), LocEntry>,
) {
    let entries_map = table.entries_map_mut();
    for ((locale, key), entry) in staged_entries {
        entries_map.entry(locale).or_default().insert(key, entry);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    format: I18nCsvFormat,
    policy: I18nImportPolicy,
    dry_run: bool,
    committed: bool,
    rolled_back: bool,
    parsed_rows: usize,
    mut entries: Vec<I18nImportEntryOutcome>,
    mut diagnostics: Vec<I18nImportDiagnostic>,
    rejected_count: usize,
    table_digest_before: [u8; 32],
    table_digest_after: [u8; 32],
) -> I18nImportReport {
    entries.sort_by(|a, b| {
        (a.key.as_str(), a.form.as_str(), a.locale.tag(), a.action).cmp(&(
            b.key.as_str(),
            b.form.as_str(),
            b.locale.tag(),
            b.action,
        ))
    });

    diagnostics.sort_by(|a, b| {
        (
            a.key.as_str(),
            a.form.as_str(),
            a.locale.map_or("", Locale::tag),
            a.kind,
            a.detail.as_str(),
        )
            .cmp(&(
                b.key.as_str(),
                b.form.as_str(),
                b.locale.map_or("", Locale::tag),
                b.kind,
                b.detail.as_str(),
            ))
    });

    let mut added_count = 0usize;
    let mut updated_count = 0usize;
    let mut unchanged_count = 0usize;
    for entry in &entries {
        match entry.action {
            I18nImportAction::Added => added_count += 1,
            I18nImportAction::Updated => updated_count += 1,
            I18nImportAction::Unchanged => unchanged_count += 1,
            I18nImportAction::Rejected => {}
        }
    }

    I18nImportReport {
        schema_version: I18N_IMPORT_REPORT_SCHEMA_VERSION,
        format,
        policy,
        dry_run,
        committed,
        rolled_back,
        parsed_rows,
        added_count,
        updated_count,
        unchanged_count,
        rejected_count,
        entries,
        diagnostics,
        table_digest_before,
        table_digest_after,
        digest_blake3: [0u8; 32],
    }
}

fn normalize_form_name(raw: &str) -> Option<&'static str> {
    match raw.trim() {
        "text" => Some("text"),
        "zero" => Some("zero"),
        "one" => Some("one"),
        "other" => Some("other"),
        _ => None,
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

fn push_json_hex32(out: &mut String, bytes: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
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
        I18N_IMPORT_REPORT_SCHEMA_VERSION, I18nCsvFormat, I18nImportAction,
        I18nImportDiagnosticKind, I18nImportOptions, I18nImportPolicy, I18nImportScratch,
        format_i18n_import_report_json_into, import_i18n_csv, import_i18n_csv_with_scratch,
        parse_rfc4180_csv_into, preview_i18n_csv_import,
    };
    use crate::i18n_export::{export_i18n_diff_csv, export_i18n_template_csv};
    use crate::localization::{LocalizationTable, PluralForms};

    #[test]
    fn rfc4180_parser_handles_quotes_multiline_crlf_and_rejects_malformed() {
        let mut scratch = I18nImportScratch::with_capacity(512, 32, 8);
        let ptrs_before = scratch.buffer_ptrs();
        let caps_before = scratch.buffer_capacities();

        let csv = "\u{FEFF}key,form,en-US\r\nui.quote,text,\"She said, \"\"Hi\"\"\r\nLine 2\"\r\n";
        parse_rfc4180_csv_into(csv, &mut scratch).expect("valid RFC-4180 CSV");
        assert_eq!(scratch.row_count(), 2);
        assert_eq!(scratch.field(0, 0), Some("key"));
        assert_eq!(scratch.field(1, 0), Some("ui.quote"));
        assert_eq!(scratch.field(1, 2), Some("She said, \"Hi\"\nLine 2"));

        parse_rfc4180_csv_into(csv, &mut scratch).expect("repeat parse reuses buffers");
        assert_eq!(scratch.buffer_ptrs(), ptrs_before);
        assert_eq!(scratch.buffer_capacities(), caps_before);

        let unclosed = parse_rfc4180_csv_into("key,form,en-US\na,text,\"unclosed", &mut scratch)
            .expect_err("must reject unclosed quote");
        assert_eq!(unclosed.kind, I18nImportDiagnosticKind::UnclosedQuote);

        let bad_escape =
            parse_rfc4180_csv_into("key,form,en-US\na,text,\"hi\"oops\n", &mut scratch)
                .expect_err("must reject trailing chars after closing quote");
        assert_eq!(bad_escape.kind, I18nImportDiagnosticKind::MalformedQuote);

        let mid_quote = parse_rfc4180_csv_into("key,form,en-US\na,text,he\"llo\n", &mut scratch)
            .expect_err("must reject unescaped quote inside unquoted field");
        assert_eq!(mid_quote.kind, I18nImportDiagnosticKind::MalformedQuote);

        let col_mismatch = parse_rfc4180_csv_into("key,form,en-US\na,text\n", &mut scratch)
            .expect_err("must reject column mismatch");
        assert_eq!(
            col_mismatch.kind,
            I18nImportDiagnosticKind::ColumnCountMismatch
        );
    }

    #[test]
    fn template_export_translate_import_roundtrip_is_bit_exact() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        table.insert(Locale::EnUs, "ui.title", "Hello, \"Hero\"\nReady?");
        table.insert(Locale::ZhCn, "ui.title", "你好, \"勇士\"\n准备好了吗?");
        table.insert_plural(
            Locale::EnUs,
            "bag.gems",
            PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
        );
        table.insert_plural(
            Locale::ZhCn,
            "bag.gems",
            PluralForms::with_zero("无宝石", "{count:int} 颗宝石", "{count:int} 颗宝石"),
        );

        let exported = export_i18n_template_csv(&table);

        let mut target =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        target.insert(Locale::EnUs, "ui.title", "Hello, \"Hero\"\nReady?");
        target.insert_plural(
            Locale::EnUs,
            "bag.gems",
            PluralForms::with_zero("No gems", "{count:int} gem", "{count:int} gems"),
        );

        let report = import_i18n_csv(&mut target, &exported, &I18nImportOptions::strict())
            .expect("roundtrip import must succeed");
        assert_eq!(report.schema_version, I18N_IMPORT_REPORT_SCHEMA_VERSION);
        assert_eq!(report.format, I18nCsvFormat::Template);
        assert_eq!(report.policy, I18nImportPolicy::Strict);
        assert!(report.committed);
        assert!(!report.rolled_back);
        assert!(report.is_clean());
        assert_eq!(report.added_count, 4);
        assert_eq!(report.unchanged_count, 4);
        assert_eq!(target.content_digest(), table.content_digest());
        assert_eq!(export_i18n_template_csv(&target), exported);
    }

    #[test]
    fn strict_failure_rolls_back_without_mutating_table() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        table.insert(Locale::EnUs, "hud.hp", "HP: {cur:int}/{max:int}");
        table.insert(Locale::EnUs, "hud.ok", "OK");
        table.insert(Locale::ZhCn, "hud.ok", "确定");

        let digest_before = table.content_digest();
        let bad_diff = concat!(
            "key,form,status,base_locale,base_text,target_locale,target_text,placeholders\n",
            "hud.ok,text,missing,en-US,OK,zh-CN,好的,\n",
            "hud.hp,text,missing,en-US,HP: {cur:int}/{max:int},zh-CN,生命: {cur}/{max:int},\"{cur:int}, {max:int}\"\n",
        );

        let err = import_i18n_csv(&mut table, bad_diff, &I18nImportOptions::strict())
            .expect_err("strict mode must reject placeholder mismatch");
        assert!(err.report.rolled_back);
        assert!(!err.report.committed);
        assert_eq!(table.content_digest(), digest_before);
        assert_eq!(table.lookup(Locale::ZhCn, "hud.ok").text, "确定");
        assert!(
            err.report
                .diagnostics
                .iter()
                .any(|d| d.kind == I18nImportDiagnosticKind::PlaceholderMismatch)
        );
    }

    #[test]
    fn dry_run_and_json_buffer_reuse_preserve_table_and_capacity() {
        let mut table =
            LocalizationTable::with_locale_chain(Locale::ZhCn, Locale::EnUs, Locale::EnUs);
        table.insert(Locale::EnUs, "hud.play", "Play");
        let diff = export_i18n_diff_csv(&table, Locale::ZhCn).replace("zh-CN,,", "zh-CN,开始,");

        let digest_before = table.content_digest();
        let preview = preview_i18n_csv_import(&table, &diff, &I18nImportOptions::strict());
        assert!(preview.dry_run);
        assert!(!preview.committed);
        assert!(!preview.rolled_back);
        assert_eq!(preview.added_count, 1);
        assert_eq!(table.content_digest(), digest_before);
        assert_eq!(preview.entries[0].action, I18nImportAction::Added);

        let mut json_buf = String::with_capacity(4096);
        let ptr = json_buf.as_ptr();
        let cap = json_buf.capacity();
        format_i18n_import_report_json_into(&preview, &mut json_buf);
        assert_eq!(json_buf, preview.to_json());
        assert_eq!(json_buf.as_ptr(), ptr);
        assert_eq!(json_buf.capacity(), cap);
        assert!(!json_buf.contains("\r\n"));

        let mut scratch = I18nImportScratch::with_capacity(512, 32, 8);
        let report = import_i18n_csv_with_scratch(
            &mut table,
            &diff,
            &I18nImportOptions::strict(),
            &mut scratch,
        )
        .expect("commit after dry-run");
        assert!(report.committed);
        assert_eq!(table.lookup(Locale::ZhCn, "hud.play").text, "开始");
    }
}
