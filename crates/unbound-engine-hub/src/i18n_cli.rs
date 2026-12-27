use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::Blake3Hasher;

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_I18N_AUDIT_FAILED, EXIT_I18N_FAILED, EXIT_IO, EXIT_OK, HubError};

pub const I18N_AUDIT_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_DIFF_JSON_SCHEMA_VERSION: u64 = 1;
pub const I18N_PSEUDO_JSON_SCHEMA_VERSION: u64 = 1;

pub const DEFAULT_MAX_EXPANSION_RATIO_PERMILLE: u32 = 2000;
pub const DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION: usize = 4;
pub const DEFAULT_PSEUDO_EXPANSION_PERCENT: u16 = 35;
pub const DEFAULT_PSEUDO_PREFIX: &str = "[";
pub const DEFAULT_PSEUDO_SUFFIX: &str = "]";
pub const DEFAULT_PSEUDO_PAD_PATTERN: &str = "~";

pub const MAX_I18N_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_I18N_WALK_DEPTH: usize = 32;

pub const E_I18N_DUPLICATE_KEY: &str = "E_I18N_DUPLICATE_KEY";
pub const E_I18N_MISSING_KEY: &str = "E_I18N_MISSING_KEY";
pub const W_I18N_ORPHAN_KEY: &str = "W_I18N_ORPHAN_KEY";
pub const E_I18N_EMPTY_TRANSLATION: &str = "E_I18N_EMPTY_TRANSLATION";
pub const E_I18N_MALFORMED_PLACEHOLDER: &str = "E_I18N_MALFORMED_PLACEHOLDER";
pub const E_I18N_PLACEHOLDER_MISMATCH: &str = "E_I18N_PLACEHOLDER_MISMATCH";
pub const W_I18N_EXCESSIVE_EXPANSION: &str = "W_I18N_EXCESSIVE_EXPANSION";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum I18nDiagnosticSeverity {
    Error,
    Warning,
}

impl I18nDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    #[must_use]
    const fn sort_rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nAuditDiagnostic {
    pub severity: I18nDiagnosticSeverity,
    pub code: String,
    pub key: String,
    pub source: String,
    pub message: String,
}

impl I18nAuditDiagnostic {
    fn new(
        severity: I18nDiagnosticSeverity,
        code: &str,
        key: impl Into<String>,
        source: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.to_owned(),
            key: key.into(),
            source: source.into(),
            message: message.into(),
        }
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("code", JsonValue::string(&self.code)),
            ("key", JsonValue::string(&self.key)),
            ("message", JsonValue::string(&self.message)),
            ("severity", JsonValue::string(self.severity.as_str())),
            ("source", JsonValue::string(&self.source)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nAuditOptions {
    pub max_expansion_ratio_permille: u32,
    pub min_base_chars_for_expansion: usize,
    pub strict: bool,
    pub fail_on_warnings: bool,
}

impl Default for I18nAuditOptions {
    fn default() -> Self {
        Self {
            max_expansion_ratio_permille: DEFAULT_MAX_EXPANSION_RATIO_PERMILLE,
            min_base_chars_for_expansion: DEFAULT_MIN_BASE_CHARS_FOR_EXPANSION,
            strict: false,
            fail_on_warnings: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nAuditReport {
    pub base_path: String,
    pub target_path: String,
    pub strict: bool,
    pub fail_on_warnings: bool,
    pub max_expansion_ratio_permille: u32,
    pub min_base_chars_for_expansion: usize,
    pub base_file_count: usize,
    pub target_file_count: usize,
    pub base_key_count: usize,
    pub target_key_count: usize,
    pub translated_key_count: usize,
    pub coverage_permille: u32,
    pub missing_keys: Vec<String>,
    pub orphan_keys: Vec<String>,
    pub empty_translation_keys: Vec<String>,
    pub placeholder_mismatch_keys: Vec<String>,
    pub expansion_warning_keys: Vec<String>,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<I18nAuditDiagnostic>,
    pub base_snapshot_blake3: String,
    pub target_snapshot_blake3: String,
    pub report_blake3: String,
}

impl I18nAuditReport {
    #[must_use]
    pub fn gate_passed(&self) -> bool {
        if !self.strict {
            return true;
        }
        self.error_count == 0 && (!self.fail_on_warnings || self.warning_count == 0)
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.gate_passed() {
            EXIT_OK
        } else {
            EXIT_I18N_AUDIT_FAILED
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let mut out = String::with_capacity(256 + self.diagnostics.len() * 96);
        let _ = write!(
            out,
            "i18n-audit: status={status} base={} target={} strict={} base_keys={} target_keys={} translated={} coverage_permille={} errors={} warnings={} report_blake3={}",
            self.base_path,
            self.target_path,
            self.strict,
            self.base_key_count,
            self.target_key_count,
            self.translated_key_count,
            self.coverage_permille,
            self.error_count,
            self.warning_count,
            self.report_blake3
        );
        for diag in &self.diagnostics {
            let _ = write!(
                out,
                "\n  - [{}] code={} key={} source={} message={}",
                diag.severity.as_str(),
                diag.code,
                diag.key,
                diag.source,
                diag.message
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let diags = self
            .diagnostics
            .iter()
            .map(I18nAuditDiagnostic::to_json)
            .collect();
        JsonValue::object([
            ("base_file_count", JsonValue::usize(self.base_file_count)),
            ("base_key_count", JsonValue::usize(self.base_key_count)),
            ("base_path", JsonValue::string(&self.base_path)),
            (
                "base_snapshot_blake3",
                JsonValue::string(&self.base_snapshot_blake3),
            ),
            ("command", JsonValue::string("i18n-audit")),
            (
                "coverage_permille",
                JsonValue::U64(u64::from(self.coverage_permille)),
            ),
            ("diagnostics", JsonValue::Array(diags)),
            (
                "empty_translation_keys",
                string_array(&self.empty_translation_keys),
            ),
            ("error_count", JsonValue::usize(self.error_count)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "expansion_warning_keys",
                string_array(&self.expansion_warning_keys),
            ),
            ("fail_on_warnings", JsonValue::Bool(self.fail_on_warnings)),
            (
                "max_expansion_ratio_permille",
                JsonValue::U64(u64::from(self.max_expansion_ratio_permille)),
            ),
            (
                "min_base_chars_for_expansion",
                JsonValue::usize(self.min_base_chars_for_expansion),
            ),
            ("missing_keys", string_array(&self.missing_keys)),
            ("orphan_keys", string_array(&self.orphan_keys)),
            (
                "placeholder_mismatch_keys",
                string_array(&self.placeholder_mismatch_keys),
            ),
            ("report_blake3", JsonValue::string(&self.report_blake3)),
            (
                "schema_version",
                JsonValue::U64(I18N_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("strict", JsonValue::Bool(self.strict)),
            (
                "target_file_count",
                JsonValue::usize(self.target_file_count),
            ),
            ("target_key_count", JsonValue::usize(self.target_key_count)),
            ("target_path", JsonValue::string(&self.target_path)),
            (
                "target_snapshot_blake3",
                JsonValue::string(&self.target_snapshot_blake3),
            ),
            (
                "translated_key_count",
                JsonValue::usize(self.translated_key_count),
            ),
            ("warning_count", JsonValue::usize(self.warning_count)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDiffEntry {
    pub key: String,
    pub value: String,
}

impl I18nDiffEntry {
    fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("key", JsonValue::string(&self.key)),
            ("value", JsonValue::string(&self.value)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDiffModifiedEntry {
    pub key: String,
    pub old_value: String,
    pub new_value: String,
}

impl I18nDiffModifiedEntry {
    fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("key", JsonValue::string(&self.key)),
            ("new_value", JsonValue::string(&self.new_value)),
            ("old_value", JsonValue::string(&self.old_value)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nDiffReport {
    pub old_path: String,
    pub new_path: String,
    pub old_key_count: usize,
    pub new_key_count: usize,
    pub unchanged_count: usize,
    pub added: Vec<I18nDiffEntry>,
    pub removed: Vec<I18nDiffEntry>,
    pub modified: Vec<I18nDiffModifiedEntry>,
    pub old_snapshot_blake3: String,
    pub new_snapshot_blake3: String,
    pub diff_blake3: String,
}

impl I18nDiffReport {
    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty() || !self.modified.is_empty()
    }

    #[must_use]
    pub fn changed_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.modified.len()
    }

    #[must_use]
    pub fn to_plain_text(&self, fail_on_changes: bool) -> String {
        let failed = fail_on_changes && self.has_changes();
        let status = if failed { "changed" } else { "ok" };
        let mut out = String::with_capacity(256 + self.changed_count() * 64);
        let _ = write!(
            out,
            "i18n-diff: status={status} old={} new={} added={} removed={} modified={} unchanged={} diff_blake3={}",
            self.old_path,
            self.new_path,
            self.added.len(),
            self.removed.len(),
            self.modified.len(),
            self.unchanged_count,
            self.diff_blake3
        );
        for item in &self.added {
            let _ = write!(out, "\n  + {} = {:?}", item.key, item.value);
        }
        for item in &self.removed {
            let _ = write!(out, "\n  - {} = {:?}", item.key, item.value);
        }
        for item in &self.modified {
            let _ = write!(
                out,
                "\n  ~ {} : {:?} -> {:?}",
                item.key, item.old_value, item.new_value
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self, fail_on_changes: bool) -> String {
        let failed = fail_on_changes && self.has_changes();
        let exit_code = if failed {
            EXIT_I18N_AUDIT_FAILED
        } else {
            EXIT_OK
        };
        let status = if failed { "failed" } else { "ok" };
        JsonValue::object([
            (
                "added",
                JsonValue::Array(self.added.iter().map(I18nDiffEntry::to_json).collect()),
            ),
            ("added_count", JsonValue::usize(self.added.len())),
            ("changed_count", JsonValue::usize(self.changed_count())),
            ("command", JsonValue::string("i18n-diff")),
            ("diff_blake3", JsonValue::string(&self.diff_blake3)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("fail_on_changes", JsonValue::Bool(fail_on_changes)),
            ("has_changes", JsonValue::Bool(self.has_changes())),
            (
                "modified",
                JsonValue::Array(
                    self.modified
                        .iter()
                        .map(I18nDiffModifiedEntry::to_json)
                        .collect(),
                ),
            ),
            ("modified_count", JsonValue::usize(self.modified.len())),
            ("new_key_count", JsonValue::usize(self.new_key_count)),
            ("new_path", JsonValue::string(&self.new_path)),
            (
                "new_snapshot_blake3",
                JsonValue::string(&self.new_snapshot_blake3),
            ),
            ("old_key_count", JsonValue::usize(self.old_key_count)),
            ("old_path", JsonValue::string(&self.old_path)),
            (
                "old_snapshot_blake3",
                JsonValue::string(&self.old_snapshot_blake3),
            ),
            (
                "removed",
                JsonValue::Array(self.removed.iter().map(I18nDiffEntry::to_json).collect()),
            ),
            ("removed_count", JsonValue::usize(self.removed.len())),
            (
                "schema_version",
                JsonValue::U64(I18N_DIFF_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("unchanged_count", JsonValue::usize(self.unchanged_count)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPseudoOptions {
    pub expansion_percent: u16,
    pub prefix: String,
    pub suffix: String,
    pub pad_pattern: String,
    pub accent_ascii: bool,
    pub preserve_placeholders: bool,
}

impl Default for I18nPseudoOptions {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPseudoReport {
    pub base_path: String,
    pub out_path: String,
    pub entry_count: usize,
    pub expansion_percent: u16,
    pub prefix: String,
    pub suffix: String,
    pub output_bytes: usize,
    pub input_blake3: String,
    pub output_blake3: String,
}

impl I18nPseudoReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!(
                "i18n-pseudo: status=ok base={} out={}",
                self.base_path, self.out_path
            ),
            format!("entry_count: {}", self.entry_count),
            format!("expansion_percent: {}", self.expansion_percent),
            format!("output_bytes: {}", self.output_bytes),
            format!("input_blake3: {}", self.input_blake3),
            format!("output_blake3: {}", self.output_blake3),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("base_path", JsonValue::string(&self.base_path)),
            ("command", JsonValue::string("i18n-pseudo")),
            ("entry_count", JsonValue::usize(self.entry_count)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "expansion_percent",
                JsonValue::U64(u64::from(self.expansion_percent)),
            ),
            ("input_blake3", JsonValue::string(&self.input_blake3)),
            ("out_path", JsonValue::string(&self.out_path)),
            ("output_blake3", JsonValue::string(&self.output_blake3)),
            ("output_bytes", JsonValue::usize(self.output_bytes)),
            ("prefix", JsonValue::string(&self.prefix)),
            (
                "schema_version",
                JsonValue::U64(I18N_PSEUDO_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("suffix", JsonValue::string(&self.suffix)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone)]
struct LoadedI18nCatalog {
    file_count: usize,
    entries: BTreeMap<String, CatalogEntry>,
    duplicate_diagnostics: Vec<I18nAuditDiagnostic>,
    snapshot_blake3: String,
}

#[derive(Debug, Clone)]
struct CatalogEntry {
    value: String,
    source: String,
}

#[derive(Debug, Clone)]
struct I18nLoadError {
    code: &'static str,
    message: String,
    is_io: bool,
}

#[must_use]
pub fn i18n_audit_usage_text() -> &'static str {
    "usage: unbound-engine-hub i18n-audit (--base <base_csv_or_dir> --target <target_csv_or_dir> | <base_csv_or_dir> <target_csv_or_dir>) [--max-expansion-permille <u32>] [--min-base-chars <usize>] [--strict] [--fail-on-warnings] [--json]"
}

#[must_use]
pub fn i18n_diff_usage_text() -> &'static str {
    "usage: unbound-engine-hub i18n-diff (<old_csv_or_dir> <new_csv_or_dir> | --old <old_csv_or_dir> --new <new_csv_or_dir>) [--fail-on-changes] [--json]"
}

#[must_use]
pub fn i18n_pseudo_usage_text() -> &'static str {
    "usage: unbound-engine-hub i18n-pseudo (<base_csv_or_dir> | --base <base_csv_or_dir>) --out <out.csv> [--expansion-percent <u16>] [--prefix <str>] [--suffix <str>] [--pad <str>] [--json]"
}

pub fn audit_i18n_paths(
    base_path: &Path,
    target_path: &Path,
    options: &I18nAuditOptions,
) -> Result<I18nAuditReport, HubError> {
    audit_i18n_paths_inner(base_path, target_path, options, false)
}

pub fn diff_i18n_paths(old_path: &Path, new_path: &Path) -> Result<I18nDiffReport, HubError> {
    diff_i18n_paths_inner(old_path, new_path, false)
}

pub fn generate_pseudo_i18n_csv(
    base_path: &Path,
    out_path: &Path,
    options: &I18nPseudoOptions,
) -> Result<I18nPseudoReport, HubError> {
    generate_pseudo_i18n_csv_inner(base_path, out_path, options, false)
}

pub(crate) fn run_i18n_audit(args: &[String]) -> Result<String, HubError> {
    let mut base_path: Option<&str> = None;
    let mut target_path: Option<&str> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut options = I18nAuditOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_audit_usage_text().to_owned());
        } else if arg == "--base" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--base`",
                )));
            };
            base_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            base_path = Some(value);
            idx += 1;
        } else if arg == "--target" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--target`",
                )));
            };
            target_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--target=") {
            target_path = Some(value);
            idx += 1;
        } else if arg == "--max-expansion-permille" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--max-expansion-permille`",
                )));
            };
            options.max_expansion_ratio_permille =
                parse_u32_flag("--max-expansion-permille", value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--max-expansion-permille=") {
            options.max_expansion_ratio_permille =
                parse_u32_flag("--max-expansion-permille", value)?;
            idx += 1;
        } else if arg == "--min-base-chars" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--min-base-chars`",
                )));
            };
            options.min_base_chars_for_expansion = parse_usize_flag("--min-base-chars", value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--min-base-chars=") {
            options.min_base_chars_for_expansion = parse_usize_flag("--min-base-chars", value)?;
            idx += 1;
        } else if arg == "--strict" {
            options.strict = true;
            idx += 1;
        } else if arg == "--fail-on-warnings" {
            options.fail_on_warnings = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-audit`\n{}",
                i18n_audit_usage_text()
            )));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if base_path.is_none() {
            base_path = Some(pos);
        } else if target_path.is_none() {
            target_path = Some(pos);
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{pos}` for `i18n-audit`\n{}",
                i18n_audit_usage_text()
            )));
        }
    }

    let (Some(base), Some(target)) = (base_path, target_path) else {
        return Err(HubError::InvalidArguments(
            i18n_audit_usage_text().to_owned(),
        ));
    };
    validate_cli_path("base", base)?;
    validate_cli_path("target", target)?;

    let report = audit_i18n_paths_inner(Path::new(base), Path::new(target), &options, json_output)?;
    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };
    if !report.gate_passed() {
        return Err(HubError::I18nAuditFailed {
            code: "I18N_AUDIT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok(rendered)
}

pub(crate) fn run_i18n_diff(args: &[String]) -> Result<String, HubError> {
    let mut old_path: Option<&str> = None;
    let mut new_path: Option<&str> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut fail_on_changes = false;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_diff_usage_text().to_owned());
        } else if arg == "--old" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--old`",
                )));
            };
            old_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--old=") {
            old_path = Some(value);
            idx += 1;
        } else if arg == "--new" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--new`",
                )));
            };
            new_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--new=") {
            new_path = Some(value);
            idx += 1;
        } else if arg == "--fail-on-changes" {
            fail_on_changes = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-diff`\n{}",
                i18n_diff_usage_text()
            )));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if old_path.is_none() {
            old_path = Some(pos);
        } else if new_path.is_none() {
            new_path = Some(pos);
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{pos}` for `i18n-diff`\n{}",
                i18n_diff_usage_text()
            )));
        }
    }

    let (Some(old), Some(new)) = (old_path, new_path) else {
        return Err(HubError::InvalidArguments(
            i18n_diff_usage_text().to_owned(),
        ));
    };
    validate_cli_path("old", old)?;
    validate_cli_path("new", new)?;

    let report = diff_i18n_paths_inner(Path::new(old), Path::new(new), json_output)?;
    let rendered = if json_output {
        report.to_json_string(fail_on_changes)
    } else {
        report.to_plain_text(fail_on_changes)
    };
    if fail_on_changes && report.has_changes() {
        return Err(HubError::I18nAuditFailed {
            code: "I18N_DIFF_CHANGED",
            report: rendered,
        });
    }
    Ok(rendered)
}

pub(crate) fn run_i18n_pseudo(args: &[String]) -> Result<String, HubError> {
    let mut base_path: Option<&str> = None;
    let mut out_path: Option<&str> = None;
    let mut options = I18nPseudoOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(i18n_pseudo_usage_text().to_owned());
        } else if arg == "--base" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--base`",
                )));
            };
            base_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            base_path = Some(value);
            idx += 1;
        } else if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            out_path = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(value);
            idx += 1;
        } else if arg == "--expansion-percent" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--expansion-percent`",
                )));
            };
            options.expansion_percent = parse_u16_flag("--expansion-percent", value)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--expansion-percent=") {
            options.expansion_percent = parse_u16_flag("--expansion-percent", value)?;
            idx += 1;
        } else if arg == "--prefix" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--prefix`",
                )));
            };
            options.prefix = value.to_owned();
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--prefix=") {
            options.prefix = value.to_owned();
            idx += 1;
        } else if arg == "--suffix" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--suffix`",
                )));
            };
            options.suffix = value.to_owned();
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--suffix=") {
            options.suffix = value.to_owned();
            idx += 1;
        } else if arg == "--pad" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--pad`",
                )));
            };
            options.pad_pattern = value.to_owned();
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--pad=") {
            options.pad_pattern = value.to_owned();
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `i18n-pseudo`\n{}",
                i18n_pseudo_usage_text()
            )));
        } else if base_path.is_none() {
            base_path = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `i18n-pseudo`\n{}",
                i18n_pseudo_usage_text()
            )));
        }
    }

    let (Some(base), Some(out)) = (base_path, out_path) else {
        return Err(HubError::InvalidArguments(
            i18n_pseudo_usage_text().to_owned(),
        ));
    };
    validate_cli_path("base", base)?;
    validate_cli_path("out", out)?;

    let report =
        generate_pseudo_i18n_csv_inner(Path::new(base), Path::new(out), &options, json_output)?;
    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

fn audit_i18n_paths_inner(
    base_path: &Path,
    target_path: &Path,
    options: &I18nAuditOptions,
    json_output: bool,
) -> Result<I18nAuditReport, HubError> {
    let display_base = normalize_display_path(base_path);
    let display_target = normalize_display_path(target_path);

    let base_catalog = load_i18n_catalog(base_path, "base").map_err(|err| {
        map_load_error(
            "i18n-audit",
            I18N_AUDIT_JSON_SCHEMA_VERSION,
            &display_base,
            &err,
            json_output,
        )
    })?;
    let target_catalog = load_i18n_catalog(target_path, "target").map_err(|err| {
        map_load_error(
            "i18n-audit",
            I18N_AUDIT_JSON_SCHEMA_VERSION,
            &display_target,
            &err,
            json_output,
        )
    })?;

    let mut diagnostics = Vec::new();
    diagnostics.extend(base_catalog.duplicate_diagnostics.iter().cloned());
    diagnostics.extend(target_catalog.duplicate_diagnostics.iter().cloned());

    let mut missing_keys = BTreeSet::new();
    let mut orphan_keys = BTreeSet::new();
    let mut empty_translation_keys = BTreeSet::new();
    let mut placeholder_mismatch_keys = BTreeSet::new();
    let mut expansion_warning_keys = BTreeSet::new();
    let mut translated_key_count = 0usize;

    for (key, base_entry) in &base_catalog.entries {
        let base_placeholders = match extract_placeholders(&base_entry.value) {
            Ok(map) => Some(map),
            Err(err_msg) => {
                diagnostics.push(I18nAuditDiagnostic::new(
                    I18nDiagnosticSeverity::Error,
                    E_I18N_MALFORMED_PLACEHOLDER,
                    key,
                    &base_entry.source,
                    format!("malformed placeholder in base text: {err_msg}"),
                ));
                None
            }
        };

        let Some(target_entry) = target_catalog.entries.get(key) else {
            missing_keys.insert(key.clone());
            diagnostics.push(I18nAuditDiagnostic::new(
                I18nDiagnosticSeverity::Error,
                E_I18N_MISSING_KEY,
                key,
                &display_target,
                "key present in base locale is missing from target locale",
            ));
            continue;
        };

        let base_non_empty = !base_entry.value.trim().is_empty();
        if base_non_empty && target_entry.value.trim().is_empty() {
            empty_translation_keys.insert(key.clone());
            diagnostics.push(I18nAuditDiagnostic::new(
                I18nDiagnosticSeverity::Error,
                E_I18N_EMPTY_TRANSLATION,
                key,
                &target_entry.source,
                "target translation is empty for non-empty base text",
            ));
            continue;
        }

        translated_key_count += 1;

        match extract_placeholders(&target_entry.value) {
            Ok(target_placeholders) => {
                if let Some(expected_placeholders) = base_placeholders
                    && expected_placeholders != target_placeholders
                {
                    placeholder_mismatch_keys.insert(key.clone());
                    diagnostics.push(I18nAuditDiagnostic::new(
                        I18nDiagnosticSeverity::Error,
                        E_I18N_PLACEHOLDER_MISMATCH,
                        key,
                        &target_entry.source,
                        format!(
                            "placeholder mismatch: expected {}, got {}",
                            format_placeholder_counts(&expected_placeholders),
                            format_placeholder_counts(&target_placeholders)
                        ),
                    ));
                }
            }
            Err(err_msg) => {
                placeholder_mismatch_keys.insert(key.clone());
                diagnostics.push(I18nAuditDiagnostic::new(
                    I18nDiagnosticSeverity::Error,
                    E_I18N_MALFORMED_PLACEHOLDER,
                    key,
                    &target_entry.source,
                    format!("malformed placeholder in target text: {err_msg}"),
                ));
            }
        }

        let base_chars = base_entry.value.chars().count();
        let target_chars = target_entry.value.chars().count();
        if base_chars >= options.min_base_chars_for_expansion && base_chars > 0 {
            let lhs = (target_chars as u128) * 1000;
            let rhs = (base_chars as u128) * u128::from(options.max_expansion_ratio_permille);
            if lhs > rhs {
                let actual_permille = ((target_chars as u128) * 1000) / (base_chars as u128);
                expansion_warning_keys.insert(key.clone());
                diagnostics.push(I18nAuditDiagnostic::new(
                    I18nDiagnosticSeverity::Warning,
                    W_I18N_EXCESSIVE_EXPANSION,
                    key,
                    &target_entry.source,
                    format!(
                        "translation length expansion {actual_permille} permille exceeds threshold {} permille (base_chars={base_chars}, target_chars={target_chars})",
                        options.max_expansion_ratio_permille
                    ),
                ));
            }
        }
    }

    for (key, target_entry) in &target_catalog.entries {
        if !base_catalog.entries.contains_key(key) {
            orphan_keys.insert(key.clone());
            diagnostics.push(I18nAuditDiagnostic::new(
                I18nDiagnosticSeverity::Warning,
                W_I18N_ORPHAN_KEY,
                key,
                &target_entry.source,
                "key present in target locale does not exist in base locale",
            ));
        }
    }

    diagnostics.sort_by(|a, b| {
        a.severity
            .sort_rank()
            .cmp(&b.severity.sort_rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.key.cmp(&b.key))
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.message.cmp(&b.message))
    });

    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == I18nDiagnosticSeverity::Error)
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == I18nDiagnosticSeverity::Warning)
        .count();

    let base_key_count = base_catalog.entries.len();
    let target_key_count = target_catalog.entries.len();
    let coverage_permille = if base_key_count == 0 {
        1000
    } else {
        (((translated_key_count as u128) * 1000) / (base_key_count as u128)) as u32
    };

    let missing_vec: Vec<String> = missing_keys.into_iter().collect();
    let orphan_vec: Vec<String> = orphan_keys.into_iter().collect();
    let empty_vec: Vec<String> = empty_translation_keys.into_iter().collect();
    let mismatch_vec: Vec<String> = placeholder_mismatch_keys.into_iter().collect();
    let expansion_vec: Vec<String> = expansion_warning_keys.into_iter().collect();

    let report_blake3 = compute_audit_report_hash(
        &base_catalog.snapshot_blake3,
        &target_catalog.snapshot_blake3,
        coverage_permille,
        &diagnostics,
    );

    Ok(I18nAuditReport {
        base_path: display_base,
        target_path: display_target,
        strict: options.strict,
        fail_on_warnings: options.fail_on_warnings,
        max_expansion_ratio_permille: options.max_expansion_ratio_permille,
        min_base_chars_for_expansion: options.min_base_chars_for_expansion,
        base_file_count: base_catalog.file_count,
        target_file_count: target_catalog.file_count,
        base_key_count,
        target_key_count,
        translated_key_count,
        coverage_permille,
        missing_keys: missing_vec,
        orphan_keys: orphan_vec,
        empty_translation_keys: empty_vec,
        placeholder_mismatch_keys: mismatch_vec,
        expansion_warning_keys: expansion_vec,
        error_count,
        warning_count,
        diagnostics,
        base_snapshot_blake3: base_catalog.snapshot_blake3,
        target_snapshot_blake3: target_catalog.snapshot_blake3,
        report_blake3,
    })
}

fn diff_i18n_paths_inner(
    old_path: &Path,
    new_path: &Path,
    json_output: bool,
) -> Result<I18nDiffReport, HubError> {
    let display_old = normalize_display_path(old_path);
    let display_new = normalize_display_path(new_path);

    let old_catalog = load_i18n_catalog(old_path, "old").map_err(|err| {
        map_load_error(
            "i18n-diff",
            I18N_DIFF_JSON_SCHEMA_VERSION,
            &display_old,
            &err,
            json_output,
        )
    })?;
    let new_catalog = load_i18n_catalog(new_path, "new").map_err(|err| {
        map_load_error(
            "i18n-diff",
            I18N_DIFF_JSON_SCHEMA_VERSION,
            &display_new,
            &err,
            json_output,
        )
    })?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_count = 0usize;

    for (key, old_entry) in &old_catalog.entries {
        match new_catalog.entries.get(key) {
            None => removed.push(I18nDiffEntry {
                key: key.clone(),
                value: old_entry.value.clone(),
            }),
            Some(new_entry) if new_entry.value == old_entry.value => {
                unchanged_count += 1;
            }
            Some(new_entry) => modified.push(I18nDiffModifiedEntry {
                key: key.clone(),
                old_value: old_entry.value.clone(),
                new_value: new_entry.value.clone(),
            }),
        }
    }

    for (key, new_entry) in &new_catalog.entries {
        if !old_catalog.entries.contains_key(key) {
            added.push(I18nDiffEntry {
                key: key.clone(),
                value: new_entry.value.clone(),
            });
        }
    }

    let diff_blake3 = compute_diff_hash(
        &old_catalog.snapshot_blake3,
        &new_catalog.snapshot_blake3,
        &added,
        &removed,
        &modified,
    );

    Ok(I18nDiffReport {
        old_path: display_old,
        new_path: display_new,
        old_key_count: old_catalog.entries.len(),
        new_key_count: new_catalog.entries.len(),
        unchanged_count,
        added,
        removed,
        modified,
        old_snapshot_blake3: old_catalog.snapshot_blake3,
        new_snapshot_blake3: new_catalog.snapshot_blake3,
        diff_blake3,
    })
}

fn generate_pseudo_i18n_csv_inner(
    base_path: &Path,
    out_path: &Path,
    options: &I18nPseudoOptions,
    json_output: bool,
) -> Result<I18nPseudoReport, HubError> {
    let display_base = normalize_display_path(base_path);
    let display_out = normalize_display_path(out_path);

    let base_catalog = load_i18n_catalog(base_path, "base").map_err(|err| {
        map_load_error(
            "i18n-pseudo",
            I18N_PSEUDO_JSON_SCHEMA_VERSION,
            &display_base,
            &err,
            json_output,
        )
    })?;

    let mut rows: Vec<[String; 2]> = Vec::with_capacity(base_catalog.entries.len() + 1);
    rows.push([String::from("key"), String::from("value")]);
    for (key, entry) in &base_catalog.entries {
        let pseudo_val = pseudolocalize_text(&entry.value, options);
        rows.push([key.clone(), pseudo_val]);
    }
    let csv_output = format_rfc4180_csv(&rows);

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
        && let Err(io_err) = fs::create_dir_all(parent)
    {
        let err = I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to create output directory: {io_err}"),
            is_io: true,
        };
        return Err(map_load_error(
            "i18n-pseudo",
            I18N_PSEUDO_JSON_SCHEMA_VERSION,
            &display_out,
            &err,
            json_output,
        ));
    }

    if let Err(io_err) = fs::write(out_path, csv_output.as_bytes()) {
        let err = I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to write pseudo-localized CSV: {io_err}"),
            is_io: true,
        };
        return Err(map_load_error(
            "i18n-pseudo",
            I18N_PSEUDO_JSON_SCHEMA_VERSION,
            &display_out,
            &err,
            json_output,
        ));
    }

    let mut out_hasher = Blake3Hasher::new();
    out_hasher.write_bytes(csv_output.as_bytes());
    let output_blake3 = out_hasher.finalize_hex();

    Ok(I18nPseudoReport {
        base_path: display_base,
        out_path: display_out,
        entry_count: base_catalog.entries.len(),
        expansion_percent: options.expansion_percent,
        prefix: options.prefix.clone(),
        suffix: options.suffix.clone(),
        output_bytes: csv_output.len(),
        input_blake3: base_catalog.snapshot_blake3,
        output_blake3,
    })
}

fn load_i18n_catalog(path: &Path, role: &str) -> Result<LoadedI18nCatalog, I18nLoadError> {
    let meta = fs::metadata(path).map_err(|io_err| I18nLoadError {
        code: "IO_ERROR",
        message: format!("failed to read {role} path: {io_err}"),
        is_io: true,
    })?;

    let mut csv_files: Vec<(String, PathBuf)> = Vec::new();
    if meta.is_file() {
        let label = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("catalog.csv")
            .to_owned();
        csv_files.push((label, path.to_path_buf()));
    } else if meta.is_dir() {
        collect_csv_files(path, path, 0, &mut csv_files)?;
        csv_files.sort_by(|a, b| a.0.cmp(&b.0));
        if csv_files.is_empty() {
            return Err(I18nLoadError {
                code: "EMPTY_I18N_DIR",
                message: format!("no `.csv` localization files found under {role} directory"),
                is_io: false,
            });
        }
    } else {
        return Err(I18nLoadError {
            code: "INVALID_I18N_PATH",
            message: format!("{role} path must be a `.csv` file or directory"),
            is_io: false,
        });
    }

    let mut entries: BTreeMap<String, CatalogEntry> = BTreeMap::new();
    let mut duplicate_diagnostics: Vec<I18nAuditDiagnostic> = Vec::new();

    for (rel_label, file_path) in &csv_files {
        let file_meta = fs::metadata(file_path).map_err(|io_err| I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to stat `{rel_label}`: {io_err}"),
            is_io: true,
        })?;
        if file_meta.len() > MAX_I18N_FILE_BYTES {
            return Err(I18nLoadError {
                code: "I18N_FILE_TOO_LARGE",
                message: format!(
                    "`{rel_label}` exceeds maximum supported size of {MAX_I18N_FILE_BYTES} bytes"
                ),
                is_io: false,
            });
        }
        let raw = fs::read_to_string(file_path).map_err(|io_err| I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to read UTF-8 CSV `{rel_label}`: {io_err}"),
            is_io: true,
        })?;

        let records = parse_rfc4180_csv(&raw).map_err(|parse_err| I18nLoadError {
            code: "INVALID_CSV",
            message: format!("CSV parse error in `{rel_label}`: {parse_err}"),
            is_io: false,
        })?;

        let (key_col, val_col, start_row) = detect_csv_columns(&records, rel_label)?;
        for (row_offset, row) in records[start_row..].iter().enumerate() {
            if row.iter().all(|cell| cell.trim().is_empty()) {
                continue;
            }
            let row_number = start_row + row_offset + 1;
            let Some(raw_key) = row.get(key_col) else {
                return Err(I18nLoadError {
                    code: "INVALID_CSV_ROW",
                    message: format!(
                        "`{rel_label}` row {row_number} missing key column index {key_col}"
                    ),
                    is_io: false,
                });
            };
            let key = raw_key.trim().to_owned();
            if key.is_empty() {
                return Err(I18nLoadError {
                    code: "EMPTY_I18N_KEY",
                    message: format!("`{rel_label}` row {row_number} has an empty key"),
                    is_io: false,
                });
            }
            let value = row.get(val_col).cloned().unwrap_or_default();
            let source = format!("{role}:{rel_label}:row{row_number}");

            if let Some(prev) = entries.get(&key) {
                duplicate_diagnostics.push(I18nAuditDiagnostic::new(
                    I18nDiagnosticSeverity::Error,
                    E_I18N_DUPLICATE_KEY,
                    &key,
                    &source,
                    format!("duplicate key (previously defined at `{}`)", prev.source),
                ));
            } else {
                entries.insert(key, CatalogEntry { value, source });
            }
        }
    }

    let snapshot_blake3 = compute_catalog_snapshot_hash(&entries);
    Ok(LoadedI18nCatalog {
        file_count: csv_files.len(),
        entries,
        duplicate_diagnostics,
        snapshot_blake3,
    })
}

fn collect_csv_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), I18nLoadError> {
    if depth > MAX_I18N_WALK_DEPTH {
        return Err(I18nLoadError {
            code: "I18N_DIR_DEPTH_EXCEEDED",
            message: format!("directory nesting exceeds maximum depth of {MAX_I18N_WALK_DEPTH}"),
            is_io: false,
        });
    }
    let read_dir = fs::read_dir(dir).map_err(|io_err| I18nLoadError {
        code: "IO_ERROR",
        message: format!("failed to read directory `{}`: {io_err}", dir.display()),
        is_io: true,
    })?;

    let mut children: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|io_err| I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to iterate directory `{}`: {io_err}", dir.display()),
            is_io: true,
        })?;
        children.push(entry.path());
    }
    children.sort();

    for child in children {
        let meta = fs::symlink_metadata(&child).map_err(|io_err| I18nLoadError {
            code: "IO_ERROR",
            message: format!("failed to stat `{}`: {io_err}", child.display()),
            is_io: true,
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_csv_files(root, &child, depth + 1, out)?;
        } else if meta.is_file()
            && child
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
        {
            let rel = child
                .strip_prefix(root)
                .unwrap_or(&child)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, child));
        }
    }
    Ok(())
}

fn detect_csv_columns(
    records: &[Vec<String>],
    rel_label: &str,
) -> Result<(usize, usize, usize), I18nLoadError> {
    let Some(first_row) = records.first() else {
        return Ok((0, 1, 0));
    };
    if first_row.len() < 2 {
        return Err(I18nLoadError {
            code: "INVALID_CSV_HEADER",
            message: format!(
                "`{rel_label}` must have at least 2 columns (key, value), found {}",
                first_row.len()
            ),
            is_io: false,
        });
    }

    let lower: Vec<String> = first_row
        .iter()
        .map(|cell| cell.trim().to_ascii_lowercase())
        .collect();
    let key_idx = lower
        .iter()
        .position(|h| matches!(h.as_str(), "key" | "id" | "string_id" | "loc_key"));
    let val_idx = lower
        .iter()
        .position(|h| matches!(h.as_str(), "value" | "text" | "translation" | "message"));

    match (key_idx, val_idx) {
        (Some(k), Some(v)) if k != v => Ok((k, v, 1)),
        (Some(k), None) => {
            let v = usize::from(k == 0);
            Ok((k, v, 1))
        }
        _ => Ok((0, 1, 0)),
    }
}

/// Parses an RFC 4180 compliant CSV string with full support for multiline
/// quoted fields, doubled-quote escaping (`""`), CRLF/LF newlines, and UTF-8 BOM.
pub fn parse_rfc4180_csv(input: &str) -> Result<Vec<Vec<String>>, String> {
    let content = input.strip_prefix('\u{feff}').unwrap_or(input);
    if content.is_empty() {
        return Ok(Vec::new());
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = content.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut line: usize = 1;

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                    // After closing quote, next char must be comma, CR, LF, or EOF.
                    if let Some(&next_ch) = chars.peek()
                        && !matches!(next_ch, ',' | '\r' | '\n')
                    {
                        return Err(format!(
                            "unexpected character `{next_ch}` after closing quote on line {line}"
                        ));
                    }
                }
            } else {
                if ch == '\n' {
                    line += 1;
                }
                field.push(ch);
            }
        } else {
            match ch {
                '"' if !field_started => {
                    in_quotes = true;
                    field_started = true;
                }
                '"' => {
                    return Err(format!(
                        "unescaped quote inside unquoted field on line {line}"
                    ));
                }
                ',' => {
                    current_row.push(std::mem::take(&mut field));
                    field_started = false;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        let _ = chars.next();
                    }
                    line += 1;
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                '\n' => {
                    line += 1;
                    current_row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut current_row));
                    field_started = false;
                }
                other => {
                    field.push(other);
                    field_started = true;
                }
            }
        }
    }

    if in_quotes {
        return Err(format!("unterminated quoted field ending on line {line}"));
    }

    if field_started || !current_row.is_empty() {
        current_row.push(field);
        rows.push(current_row);
    }

    Ok(rows)
}

/// Formats two-column key/value rows into canonical RFC 4180 CSV using LF newlines.
#[must_use]
pub fn format_rfc4180_csv(rows: &[[String; 2]]) -> String {
    let mut out = String::with_capacity(rows.len() * 48);
    for [col0, col1] in rows {
        write_csv_field(col0, &mut out);
        out.push(',');
        write_csv_field(col1, &mut out);
        out.push('\n');
    }
    out
}

fn write_csv_field(value: &str, out: &mut String) {
    let needs_quotes = value.chars().any(|c| matches!(c, ',' | '"' | '\n' | '\r'));
    if !needs_quotes {
        out.push_str(value);
        return;
    }
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

/// Extracts placeholder names and occurrence counts from a template string.
/// Supports `{name}`, `{0}`, `{count:02}`, and escaped braces `{{` / `}}`.
pub fn extract_placeholders(text: &str) -> Result<BTreeMap<String, usize>, String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '{' => {
                if chars.peek() == Some(&'{') {
                    let _ = chars.next();
                    continue;
                }
                let mut token = String::new();
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == '}' {
                        closed = true;
                        break;
                    }
                    if inner == '{' {
                        return Err(String::from("nested `{` inside placeholder"));
                    }
                    token.push(inner);
                }
                if !closed {
                    return Err(String::from("unclosed `{` placeholder"));
                }
                let trimmed = token.trim();
                let name = trimmed.split(':').next().unwrap_or("").trim();
                if name.is_empty() {
                    return Err(String::from("empty `{}` placeholder"));
                }
                *counts.entry(name.to_owned()).or_insert(0) += 1;
            }
            '}' => {
                if chars.peek() == Some(&'}') {
                    let _ = chars.next();
                    continue;
                }
                return Err(String::from("unmatched closing `}`"));
            }
            _ => {}
        }
    }

    Ok(counts)
}

fn format_placeholder_counts(counts: &BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return String::from("{}");
    }
    let parts: Vec<String> = counts
        .iter()
        .map(|(name, count)| {
            if *count == 1 {
                format!("{{{name}}}")
            } else {
                format!("{{{name}}}x{count}")
            }
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

/// Deterministically transforms base text into accented, expanded, delimited pseudo-localized text
/// while preserving `{placeholder}` tokens and `{{`/`}}` escaped braces intact.
#[must_use]
pub fn pseudolocalize_text(input: &str, options: &I18nPseudoOptions) -> String {
    if input.is_empty() {
        return format!("{}{}", options.prefix, options.suffix);
    }

    let mut body = String::with_capacity(input.len() * 2);
    let mut visible_chars = 0usize;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if options.preserve_placeholders && ch == '{' {
            if chars.peek() == Some(&'{') {
                let _ = chars.next();
                body.push_str("{{");
                visible_chars += 1;
                continue;
            }
            let mut raw_token = String::from("{");
            let mut closed = false;
            for inner in chars.by_ref() {
                raw_token.push(inner);
                if inner == '}' {
                    closed = true;
                    break;
                }
            }
            if closed {
                body.push_str(&raw_token);
            } else {
                for fallback in raw_token.chars() {
                    body.push(if options.accent_ascii {
                        accent_ascii_char(fallback)
                    } else {
                        fallback
                    });
                    visible_chars += 1;
                }
            }
            continue;
        }
        if options.preserve_placeholders && ch == '}' && chars.peek() == Some(&'}') {
            let _ = chars.next();
            body.push_str("}}");
            visible_chars += 1;
            continue;
        }

        body.push(if options.accent_ascii {
            accent_ascii_char(ch)
        } else {
            ch
        });
        visible_chars += 1;
    }

    let pad_count = if options.expansion_percent == 0 || options.pad_pattern.is_empty() {
        0
    } else {
        (visible_chars * usize::from(options.expansion_percent)).div_ceil(100)
    };

    let mut out = String::with_capacity(
        options.prefix.len()
            + body.len()
            + pad_count * options.pad_pattern.len()
            + options.suffix.len(),
    );
    out.push_str(&options.prefix);
    out.push_str(&body);
    if pad_count > 0 {
        let pad_chars: Vec<char> = options.pad_pattern.chars().collect();
        if !pad_chars.is_empty() {
            out.push(' ');
            for i in 0..pad_count {
                out.push(pad_chars[i % pad_chars.len()]);
            }
        }
    }
    out.push_str(&options.suffix);
    out
}

#[must_use]
const fn accent_ascii_char(ch: char) -> char {
    match ch {
        'a' => 'á',
        'b' => 'ƀ',
        'c' => 'ç',
        'd' => 'ď',
        'e' => 'é',
        'f' => 'ƒ',
        'g' => 'ğ',
        'h' => 'ĥ',
        'i' => 'í',
        'j' => 'ĵ',
        'k' => 'ķ',
        'l' => 'ĺ',
        'm' => 'ɱ',
        'n' => 'ñ',
        'o' => 'ó',
        'p' => 'ƥ',
        'q' => 'ʠ',
        'r' => 'ŕ',
        's' => 'š',
        't' => 'ť',
        'u' => 'ú',
        'v' => 'ṽ',
        'w' => 'ŵ',
        'x' => 'ẋ',
        'y' => 'ý',
        'z' => 'ž',
        'A' => 'Á',
        'B' => 'Ɓ',
        'C' => 'Ç',
        'D' => 'Ď',
        'E' => 'É',
        'F' => 'Ƒ',
        'G' => 'Ğ',
        'H' => 'Ĥ',
        'I' => 'Í',
        'J' => 'Ĵ',
        'K' => 'Ķ',
        'L' => 'Ĺ',
        'M' => 'Ɱ',
        'N' => 'Ñ',
        'O' => 'Ó',
        'P' => 'Ƥ',
        'Q' => 'Ǫ',
        'R' => 'Ŕ',
        'S' => 'Š',
        'T' => 'Ť',
        'U' => 'Ú',
        'V' => 'Ṽ',
        'W' => 'Ŵ',
        'X' => 'Ẋ',
        'Y' => 'Ý',
        'Z' => 'Ž',
        other => other,
    }
}

fn compute_catalog_snapshot_hash(entries: &BTreeMap<String, CatalogEntry>) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str("unbound-engine-hub.i18n.catalog.v1");
    hasher.write_u64(entries.len() as u64);
    for (key, entry) in entries {
        hasher.write_str(key);
        hasher.write_str(&entry.value);
    }
    hasher.finalize_hex()
}

fn compute_audit_report_hash(
    base_hash: &str,
    target_hash: &str,
    coverage_permille: u32,
    diagnostics: &[I18nAuditDiagnostic],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str("unbound-engine-hub.i18n.audit.v1");
    hasher.write_str(base_hash);
    hasher.write_str(target_hash);
    hasher.write_u32(coverage_permille);
    hasher.write_u64(diagnostics.len() as u64);
    for diag in diagnostics {
        hasher.write_str(diag.severity.as_str());
        hasher.write_str(&diag.code);
        hasher.write_str(&diag.key);
        hasher.write_str(&diag.message);
    }
    hasher.finalize_hex()
}

fn compute_diff_hash(
    old_hash: &str,
    new_hash: &str,
    added: &[I18nDiffEntry],
    removed: &[I18nDiffEntry],
    modified: &[I18nDiffModifiedEntry],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str("unbound-engine-hub.i18n.diff.v1");
    hasher.write_str(old_hash);
    hasher.write_str(new_hash);
    hasher.write_u64(added.len() as u64);
    for item in added {
        hasher.write_str(&item.key);
        hasher.write_str(&item.value);
    }
    hasher.write_u64(removed.len() as u64);
    for item in removed {
        hasher.write_str(&item.key);
        hasher.write_str(&item.value);
    }
    hasher.write_u64(modified.len() as u64);
    for item in modified {
        hasher.write_str(&item.key);
        hasher.write_str(&item.old_value);
        hasher.write_str(&item.new_value);
    }
    hasher.finalize_hex()
}

fn map_load_error(
    command: &str,
    schema_version: u64,
    path_display: &str,
    err: &I18nLoadError,
    json_output: bool,
) -> HubError {
    let exit_code = if err.is_io { EXIT_IO } else { EXIT_I18N_FAILED };
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(err.code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(&err.message)),
            ("path", JsonValue::string(path_display)),
            ("schema_version", JsonValue::U64(schema_version)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!(
            "{command}: status=failed path={path_display} code={} message={}",
            err.code, err.message
        )
    };
    HubError::I18nFailed {
        code: err.code,
        report,
        is_io: err.is_io,
    }
}

fn string_array(values: &[String]) -> JsonValue {
    JsonValue::Array(values.iter().map(JsonValue::string).collect())
}

fn validate_cli_path(label: &str, raw: &str) -> Result<(), HubError> {
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(HubError::InvalidArguments(format!(
            "`{label}` path must not be empty or contain NUL bytes"
        )));
    }
    Ok(())
}

fn parse_u32_flag(flag: &str, raw: &str) -> Result<u32, HubError> {
    raw.parse::<u32>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid u32 value `{raw}` for `{flag}`")))
}

fn parse_u16_flag(flag: &str, raw: &str) -> Result<u16, HubError> {
    raw.parse::<u16>()
        .map_err(|_| HubError::InvalidArguments(format!("invalid u16 value `{raw}` for `{flag}`")))
}

fn parse_usize_flag(flag: &str, raw: &str) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        HubError::InvalidArguments(format!("invalid usize value `{raw}` for `{flag}`"))
    })
}

#[cfg(test)]
mod tests {
    use super::{
        I18nPseudoOptions, extract_placeholders, format_rfc4180_csv, parse_rfc4180_csv,
        pseudolocalize_text,
    };

    #[test]
    fn rfc4180_csv_roundtrip_preserves_multiline_quotes_and_escaped_quotes() {
        let rows = vec![
            [String::from("key"), String::from("value")],
            [
                String::from("dialogue.intro"),
                String::from("Hello, \"Hero\"!\nWelcome to line 2."),
            ],
            [
                String::from("ui.plain"),
                String::from("Press {key} to continue"),
            ],
        ];
        let encoded = format_rfc4180_csv(&rows);
        let decoded = parse_rfc4180_csv(&encoded).expect("decode generated CSV");
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0], vec!["key", "value"]);
        assert_eq!(
            decoded[1],
            vec!["dialogue.intro", "Hello, \"Hero\"!\nWelcome to line 2."]
        );
        assert_eq!(decoded[2], vec!["ui.plain", "Press {key} to continue"]);
    }

    #[test]
    fn rfc4180_csv_parses_bom_and_crlf_and_rejects_malformed_quotes() {
        let raw = "\u{feff}key,value\r\na,\"line1\r\n\"\"quoted\"\"\"\r\n";
        let rows = parse_rfc4180_csv(raw).expect("parse BOM + CRLF CSV");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1][0], "a");
        assert_eq!(rows[1][1], "line1\r\n\"quoted\"");

        assert!(parse_rfc4180_csv("key,value\na,\"unterminated").is_err());
        assert!(parse_rfc4180_csv("key,value\na,\"bad\"trailing\n").is_err());
        assert!(parse_rfc4180_csv("key,value\na,un\"quoted\n").is_err());
    }

    #[test]
    fn placeholder_extraction_handles_named_positional_escaped_and_errors() {
        let parsed =
            extract_placeholders("HP {hp}/{max_hp:03} for {0} ({{literal}})").expect("valid");
        assert_eq!(parsed.get("hp"), Some(&1));
        assert_eq!(parsed.get("max_hp"), Some(&1));
        assert_eq!(parsed.get("0"), Some(&1));
        assert_eq!(parsed.len(), 3);

        assert!(extract_placeholders("Broken {unclosed").is_err());
        assert!(extract_placeholders("Broken }").is_err());
        assert!(extract_placeholders("Empty {}").is_err());
        assert!(extract_placeholders("Nested {{a}").is_err());
    }

    #[test]
    fn pseudolocalize_preserves_placeholders_and_expands_deterministically() {
        let opts = I18nPseudoOptions::default();
        let input = "Hello {player}, score: {0}!";
        let out_a = pseudolocalize_text(input, &opts);
        let out_b = pseudolocalize_text(input, &opts);
        assert_eq!(out_a, out_b);
        assert!(out_a.starts_with('['));
        assert!(out_a.ends_with(']'));
        assert!(out_a.contains("{player}"));
        assert!(out_a.contains("{0}"));
        assert_eq!(
            extract_placeholders(&out_a).expect("pseudo placeholders"),
            extract_placeholders(input).expect("base placeholders")
        );
    }
}
