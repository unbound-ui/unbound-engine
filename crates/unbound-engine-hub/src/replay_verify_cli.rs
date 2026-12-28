use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_OK, EXIT_REPLAY_VERIFY_INCONSISTENT, EXIT_REPLAY_VERIFY_IO_ERROR,
    EXIT_REPLAY_VERIFY_MALFORMED, HubError,
};

pub const REPLAY_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;
pub const REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN: &str = "unbound.hub.replay_verify.entry.v1";
pub const REPLAY_VERIFY_BATCH_DIGEST_DOMAIN: &str = "unbound.hub.replay_verify.batch.v1";
pub const REPLAY_VERIFY_REPORT_DIGEST_DOMAIN: &str = "unbound.hub.replay_verify.report.v1";
pub const MAX_REPLAY_VERIFY_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_REPLAY_VERIFY_BATCH_FILES: usize = 256;
pub const MAX_REPLAY_VERIFY_PARSE_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReplayVerifyOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl ReplayVerifyOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid `--format` value `{other}` (expected `text`, `markdown`, or `json`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerifyInputFormat {
    Json,
    Ron,
}

impl ReplayVerifyInputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerifyArtifactKind {
    Replay,
    Save,
    Unknown,
}

impl ReplayVerifyArtifactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replay => "replay",
            Self::Save => "save",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerifySeverity {
    Error,
    Warning,
}

impl ReplayVerifySeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }

    #[must_use]
    const fn rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplayVerifyOptions {
    pub expected_digest: Option<String>,
    pub max_tick_gap: Option<u64>,
    pub strict_schema: Option<u64>,
    pub fail_on_warning: bool,
    pub output_format: ReplayVerifyOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayVerifyFinding {
    pub severity: ReplayVerifySeverity,
    pub code: String,
    pub entry_id: String,
    pub path: String,
    pub message: String,
}

impl ReplayVerifyFinding {
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("code", JsonValue::string(&self.code)),
            ("entry_id", JsonValue::string(&self.entry_id)),
            ("message", JsonValue::string(&self.message)),
            ("path", JsonValue::string(&self.path)),
            ("severity", JsonValue::string(self.severity.as_str())),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(self.severity.as_str());
        hasher.write_str(&self.code);
        hasher.write_str(&self.entry_id);
        hasher.write_str(&self.path);
        hasher.write_str(&self.message);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayVerifyEntryReport {
    pub entry_id: String,
    pub source_file: String,
    pub input_format: ReplayVerifyInputFormat,
    pub artifact_kind: ReplayVerifyArtifactKind,
    pub schema_version: Option<u64>,
    pub engine_version: Option<String>,
    pub tick_hz: Option<u64>,
    pub final_tick: Option<u64>,
    pub tick_count: u64,
    pub max_tick_gap_observed: u64,
    pub file_bytes: u64,
    pub file_blake3_hex: String,
    pub canonical_blake3_pass1: String,
    pub canonical_blake3_pass2: String,
    pub double_run_consistent: bool,
    pub declared_digest: Option<String>,
    pub dual_run_checked: bool,
    pub dual_run_matched: bool,
    pub error_count: u64,
    pub warning_count: u64,
}

impl ReplayVerifyEntryReport {
    fn to_json_value(&self) -> JsonValue {
        let schema_version = match self.schema_version {
            Some(v) => JsonValue::U64(v),
            None => JsonValue::Null,
        };
        let engine_version = match &self.engine_version {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let tick_hz = match self.tick_hz {
            Some(v) => JsonValue::U64(v),
            None => JsonValue::Null,
        };
        let final_tick = match self.final_tick {
            Some(v) => JsonValue::U64(v),
            None => JsonValue::Null,
        };
        let declared_digest = match &self.declared_digest {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };

        JsonValue::object([
            (
                "artifact_kind",
                JsonValue::string(self.artifact_kind.as_str()),
            ),
            (
                "canonical_blake3_pass1",
                JsonValue::string(&self.canonical_blake3_pass1),
            ),
            (
                "canonical_blake3_pass2",
                JsonValue::string(&self.canonical_blake3_pass2),
            ),
            ("declared_digest", declared_digest),
            (
                "double_run_consistent",
                JsonValue::Bool(self.double_run_consistent),
            ),
            ("dual_run_checked", JsonValue::Bool(self.dual_run_checked)),
            ("dual_run_matched", JsonValue::Bool(self.dual_run_matched)),
            ("engine_version", engine_version),
            ("entry_id", JsonValue::string(&self.entry_id)),
            ("error_count", JsonValue::U64(self.error_count)),
            ("file_blake3", JsonValue::string(&self.file_blake3_hex)),
            ("file_bytes", JsonValue::U64(self.file_bytes)),
            ("final_tick", final_tick),
            (
                "input_format",
                JsonValue::string(self.input_format.as_str()),
            ),
            (
                "max_tick_gap_observed",
                JsonValue::U64(self.max_tick_gap_observed),
            ),
            ("schema_version", schema_version),
            ("source_file", JsonValue::string(&self.source_file)),
            ("tick_count", JsonValue::U64(self.tick_count)),
            ("tick_hz", tick_hz),
            ("warning_count", JsonValue::U64(self.warning_count)),
        ])
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        hasher.write_str(&self.entry_id);
        hasher.write_str(&self.source_file);
        hasher.write_str(self.input_format.as_str());
        hasher.write_str(self.artifact_kind.as_str());
        hash_opt_u64(hasher, self.schema_version);
        hash_opt_str(hasher, self.engine_version.as_deref());
        hash_opt_u64(hasher, self.tick_hz);
        hash_opt_u64(hasher, self.final_tick);
        hasher.write_u64(self.tick_count);
        hasher.write_u64(self.max_tick_gap_observed);
        hasher.write_u64(self.file_bytes);
        hasher.write_str(&self.file_blake3_hex);
        hasher.write_str(&self.canonical_blake3_pass1);
        hasher.write_str(&self.canonical_blake3_pass2);
        hasher.write_u32(u32::from(self.double_run_consistent));
        hash_opt_str(hasher, self.declared_digest.as_deref());
        hasher.write_u32(u32::from(self.dual_run_checked));
        hasher.write_u32(u32::from(self.dual_run_matched));
        hasher.write_u64(self.error_count);
        hasher.write_u64(self.warning_count);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayVerifyBatchReport {
    pub schema_version: u64,
    pub status: String,
    pub exit_code: u8,
    pub consistent: bool,
    pub double_run_verified: bool,
    pub target_path: String,
    pub is_directory: bool,
    pub expected_digest: Option<String>,
    pub expected_digest_matched: Option<bool>,
    pub batch_blake3_pass1: String,
    pub batch_blake3_pass2: String,
    pub report_blake3_hex: String,
    pub entry_count: u64,
    pub json_entry_count: u64,
    pub ron_entry_count: u64,
    pub dual_run_checked_count: u64,
    pub error_count: u64,
    pub warning_count: u64,
    pub entries: Vec<ReplayVerifyEntryReport>,
    pub findings: Vec<ReplayVerifyFinding>,
}

impl ReplayVerifyBatchReport {
    #[must_use]
    pub fn render(&self, format: ReplayVerifyOutputFormat) -> String {
        match format {
            ReplayVerifyOutputFormat::Text => self.to_plain_text(),
            ReplayVerifyOutputFormat::Markdown => self.to_markdown(),
            ReplayVerifyOutputFormat::Json => self.to_json_string(),
        }
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let expected_digest = match &self.expected_digest {
            Some(v) => JsonValue::string(v),
            None => JsonValue::Null,
        };
        let expected_digest_matched = match self.expected_digest_matched {
            Some(v) => JsonValue::Bool(v),
            None => JsonValue::Null,
        };

        JsonValue::object([
            (
                "batch_blake3_pass1",
                JsonValue::string(&self.batch_blake3_pass1),
            ),
            (
                "batch_blake3_pass2",
                JsonValue::string(&self.batch_blake3_pass2),
            ),
            ("command", JsonValue::string("replay-verify")),
            ("consistent", JsonValue::Bool(self.consistent)),
            (
                "double_run_verified",
                JsonValue::Bool(self.double_run_verified),
            ),
            (
                "dual_run_checked_count",
                JsonValue::U64(self.dual_run_checked_count),
            ),
            (
                "entries",
                JsonValue::Array(
                    self.entries
                        .iter()
                        .map(ReplayVerifyEntryReport::to_json_value)
                        .collect(),
                ),
            ),
            ("entry_count", JsonValue::U64(self.entry_count)),
            ("error_count", JsonValue::U64(self.error_count)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("expected_digest", expected_digest),
            ("expected_digest_matched", expected_digest_matched),
            (
                "findings",
                JsonValue::Array(
                    self.findings
                        .iter()
                        .map(ReplayVerifyFinding::to_json_value)
                        .collect(),
                ),
            ),
            ("is_directory", JsonValue::Bool(self.is_directory)),
            ("json_entry_count", JsonValue::U64(self.json_entry_count)),
            ("report_blake3", JsonValue::string(&self.report_blake3_hex)),
            ("ron_entry_count", JsonValue::U64(self.ron_entry_count)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(&self.status)),
            ("target_path", JsonValue::string(&self.target_path)),
            ("warning_count", JsonValue::U64(self.warning_count)),
        ])
        .to_pretty_string()
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "replay-verify: status={} exit_code={} consistent={} double_run_verified={}",
            self.status, self.exit_code, self.consistent, self.double_run_verified
        );
        let _ = writeln!(
            out,
            "target: path={} is_directory={} entries={} (json={} ron={}) dual_run_checked={}",
            self.target_path,
            self.is_directory,
            self.entry_count,
            self.json_entry_count,
            self.ron_entry_count,
            self.dual_run_checked_count
        );
        let _ = writeln!(out, "batch_blake3_pass1: {}", self.batch_blake3_pass1);
        let _ = writeln!(out, "batch_blake3_pass2: {}", self.batch_blake3_pass2);
        let _ = writeln!(out, "report_blake3: {}", self.report_blake3_hex);
        if let Some(expected) = &self.expected_digest {
            let _ = writeln!(
                out,
                "expected_digest: {} matched={}",
                expected,
                self.expected_digest_matched.unwrap_or(false)
            );
        }
        let _ = writeln!(
            out,
            "diagnostics: errors={} warnings={}",
            self.error_count, self.warning_count
        );

        if !self.entries.is_empty() {
            let _ = writeln!(out, "entries:");
            for entry in &self.entries {
                let _ = writeln!(
                    out,
                    "  - id={} kind={} format={} file={} canonical_blake3={} double_run={} dual_run={}/{} errors={} warnings={}",
                    entry.entry_id,
                    entry.artifact_kind.as_str(),
                    entry.input_format.as_str(),
                    entry.source_file,
                    entry.canonical_blake3_pass1,
                    entry.double_run_consistent,
                    entry.dual_run_checked,
                    entry.dual_run_matched,
                    entry.error_count,
                    entry.warning_count
                );
            }
        }

        if !self.findings.is_empty() {
            let _ = writeln!(out, "findings:");
            for finding in &self.findings {
                let _ = writeln!(
                    out,
                    "  - [{}] code={} entry={} path={} message={}",
                    finding.severity.as_str(),
                    finding.code,
                    finding.entry_id,
                    finding.path,
                    finding.message
                );
            }
        }

        out.trim_end().to_owned()
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Replay & Save Batch Verification Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "## Summary");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Metric | Value |");
        let _ = writeln!(out, "| --- | --- |");
        let _ = writeln!(out, "| status | `{}` |", self.status);
        let _ = writeln!(out, "| exit_code | `{}` |", self.exit_code);
        let _ = writeln!(out, "| consistent | `{}` |", self.consistent);
        let _ = writeln!(
            out,
            "| double_run_verified | `{}` |",
            self.double_run_verified
        );
        let _ = writeln!(
            out,
            "| target_path | `{}` |",
            escape_md_cell(&self.target_path)
        );
        let _ = writeln!(out, "| is_directory | `{}` |", self.is_directory);
        let _ = writeln!(out, "| entry_count | `{}` |", self.entry_count);
        let _ = writeln!(out, "| json_entry_count | `{}` |", self.json_entry_count);
        let _ = writeln!(out, "| ron_entry_count | `{}` |", self.ron_entry_count);
        let _ = writeln!(
            out,
            "| dual_run_checked_count | `{}` |",
            self.dual_run_checked_count
        );
        let _ = writeln!(
            out,
            "| batch_blake3_pass1 | `{}` |",
            self.batch_blake3_pass1
        );
        let _ = writeln!(
            out,
            "| batch_blake3_pass2 | `{}` |",
            self.batch_blake3_pass2
        );
        let _ = writeln!(out, "| report_blake3 | `{}` |", self.report_blake3_hex);
        if let Some(expected) = &self.expected_digest {
            let _ = writeln!(out, "| expected_digest | `{expected}` |");
            let _ = writeln!(
                out,
                "| expected_digest_matched | `{}` |",
                self.expected_digest_matched.unwrap_or(false)
            );
        }
        let _ = writeln!(out, "| error_count | `{}` |", self.error_count);
        let _ = writeln!(out, "| warning_count | `{}` |", self.warning_count);

        let _ = writeln!(out);
        let _ = writeln!(out, "## Entries");
        let _ = writeln!(out);
        if self.entries.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(
                out,
                "| Entry ID | Kind | Format | Double-Run | Dual-Run | Errors | Warnings | Canonical BLAKE3 |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- | --- | --- |");
            for entry in &self.entries {
                let dual_label = if entry.dual_run_checked {
                    if entry.dual_run_matched {
                        "matched"
                    } else {
                        "diverged"
                    }
                } else {
                    "n/a"
                };
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` | `{}` |",
                    escape_md_cell(&entry.entry_id),
                    entry.artifact_kind.as_str(),
                    entry.input_format.as_str(),
                    entry.double_run_consistent,
                    dual_label,
                    entry.error_count,
                    entry.warning_count,
                    entry.canonical_blake3_pass1
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Findings");
        let _ = writeln!(out);
        if self.findings.is_empty() {
            let _ = writeln!(out, "_None._");
        } else {
            let _ = writeln!(out, "| Severity | Code | Entry | Path | Message |");
            let _ = writeln!(out, "| --- | --- | --- | --- | --- |");
            for finding in &self.findings {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | `{}` | {} |",
                    finding.severity.as_str(),
                    escape_md_cell(&finding.code),
                    escape_md_cell(&finding.entry_id),
                    escape_md_cell(&finding.path),
                    escape_md_cell(&finding.message)
                );
            }
        }

        out.trim_end().to_owned()
    }
}

#[must_use]
pub fn replay_verify_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub replay-verify <target_path> [--expected-digest <hex>] [--max-tick-gap <ticks>] [--strict-schema <version>] [--fail-on-warning] [--format text|markdown|json] [--markdown] [--json]",
        "",
        "OPTIONS:",
        "  --expected-digest <hex>    Require batch canonical BLAKE3 digest to match 64-char hex",
        "  --max-tick-gap <ticks>     Flag consecutive tick gaps exceeding threshold",
        "  --strict-schema <version>  Require all entries to declare matching schema_version",
        "  --fail-on-warning          Treat warning findings as consistency failures",
        "  --format <fmt>             Output format: text, markdown, or json (default: text)",
        "  --markdown                 Shorthand for --format markdown",
        "  --json                     Shorthand for --format json",
    ]
    .join("\n")
}

pub(crate) fn run_replay_verify(args: &[String]) -> Result<String, HubError> {
    let mut format = ReplayVerifyOutputFormat::Text;
    let mut expected_digest: Option<String> = None;
    let mut max_tick_gap: Option<u64> = None;
    let mut strict_schema: Option<u64> = None;
    let mut fail_on_warning = false;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(replay_verify_usage_text()),
            "--json" => format = ReplayVerifyOutputFormat::Json,
            "--markdown" | "--md" => format = ReplayVerifyOutputFormat::Markdown,
            "--fail-on-warning" => fail_on_warning = true,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_FORMAT_VALUE",
                        "`--format` requires a value (`text`, `markdown`, or `json`)",
                    ));
                };
                match ReplayVerifyOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
                idx += 1;
            }
            other if other.starts_with("--format=") => {
                let raw = &other["--format=".len()..];
                match ReplayVerifyOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
            }
            "--expected-digest" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_EXPECTED_DIGEST",
                        "`--expected-digest` requires a 64-character hex BLAKE3 digest",
                    ));
                };
                expected_digest = Some(validate_hex_digest(raw, format)?);
                idx += 1;
            }
            other if other.starts_with("--expected-digest=") => {
                let raw = &other["--expected-digest=".len()..];
                expected_digest = Some(validate_hex_digest(raw, format)?);
            }
            "--max-tick-gap" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_MAX_TICK_GAP",
                        "`--max-tick-gap` requires a non-negative integer tick count",
                    ));
                };
                max_tick_gap = Some(parse_u64_flag("--max-tick-gap", raw, format)?);
                idx += 1;
            }
            other if other.starts_with("--max-tick-gap=") => {
                let raw = &other["--max-tick-gap=".len()..];
                max_tick_gap = Some(parse_u64_flag("--max-tick-gap", raw, format)?);
            }
            "--strict-schema" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_STRICT_SCHEMA",
                        "`--strict-schema` requires a positive integer schema version",
                    ));
                };
                strict_schema = Some(parse_u64_flag("--strict-schema", raw, format)?);
                idx += 1;
            }
            other if other.starts_with("--strict-schema=") => {
                let raw = &other["--strict-schema=".len()..];
                strict_schema = Some(parse_u64_flag("--strict-schema", raw, format)?);
            }
            other if other.starts_with('-') => {
                let msg = format!("unknown flag `{other}` for `replay-verify`");
                return Err(io_error(format, "", "UNKNOWN_FLAG", &msg));
            }
            other => positional.push(other.to_owned()),
        }
        idx += 1;
    }

    if positional.len() != 1 {
        let msg = format!(
            "expected exactly 1 target file or directory path (<target_path>), got {}",
            positional.len()
        );
        return Err(io_error(
            format,
            positional.first().map_or("", String::as_str),
            "INVALID_ARGUMENT_COUNT",
            &msg,
        ));
    }

    let target_raw = &positional[0];
    if target_raw.trim().is_empty() || target_raw.contains('\0') {
        return Err(io_error(
            format,
            target_raw,
            "INVALID_PATH",
            "target path must not be empty or contain NUL bytes",
        ));
    }

    let options = ReplayVerifyOptions {
        expected_digest,
        max_tick_gap,
        strict_schema,
        fail_on_warning,
        output_format: format,
    };

    let report = verify_replay_batch_path(Path::new(target_raw), &options)?;
    let rendered = report.render(format);

    if !report.consistent {
        return Err(HubError::ReplayVerifyInconsistent {
            code: "REPLAY_VERIFY_INCONSISTENT",
            report: rendered,
        });
    }

    Ok(rendered)
}

pub fn verify_replay_batch_path(
    target_path: &Path,
    options: &ReplayVerifyOptions,
) -> Result<ReplayVerifyBatchReport, HubError> {
    let target_display = normalize_display_path(target_path);
    let meta = match fs::metadata(target_path) {
        Ok(meta) => meta,
        Err(err) => {
            let msg = format!("failed to stat target `{target_display}`: {err}");
            return Err(io_error(
                options.output_format,
                &target_display,
                "IO_ERROR",
                &msg,
            ));
        }
    };

    if meta.is_dir() {
        let files = collect_batch_files(target_path, &target_display, options.output_format)?;
        if files.is_empty() {
            let msg = format!(
                "directory `{target_display}` contains no `.json` or `.ron` replay/save files"
            );
            return Err(io_error(
                options.output_format,
                &target_display,
                "EMPTY_BATCH_DIRECTORY",
                &msg,
            ));
        }

        let mut loaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len());
        for file_path in files {
            let rel_display = file_path
                .strip_prefix(target_path)
                .map(normalize_display_path)
                .unwrap_or_else(|_| normalize_display_path(&file_path));
            let bytes = read_bounded_file(
                &file_path,
                &target_display,
                &rel_display,
                options.output_format,
            )?;
            loaded.push((rel_display, bytes));
        }

        return evaluate_loaded_sources(&target_display, true, &loaded, options);
    }

    let bytes = read_bounded_file(
        target_path,
        &target_display,
        &target_display,
        options.output_format,
    )?;
    verify_replay_batch_bytes(&target_display, &bytes, options)
}

pub fn verify_replay_batch_bytes(
    source_display: &str,
    bytes: &[u8],
    options: &ReplayVerifyOptions,
) -> Result<ReplayVerifyBatchReport, HubError> {
    if let Some(expected) = &options.expected_digest {
        validate_hex_digest(expected, options.output_format)?;
    }
    let sources = vec![(source_display.to_owned(), bytes.to_vec())];
    evaluate_loaded_sources(source_display, false, &sources, options)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CanonicalValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

impl CanonicalValue {
    fn from_parsed_json(value: ParsedJson) -> Self {
        match value {
            ParsedJson::Null => Self::Null,
            ParsedJson::Bool(b) => Self::Bool(b),
            ParsedJson::Number(n) => Self::Number(canonical_number_str(&n)),
            ParsedJson::String(s) => Self::String(s),
            ParsedJson::Array(items) => {
                Self::Array(items.into_iter().map(Self::from_parsed_json).collect())
            }
            ParsedJson::Object(map) => Self::Object(
                map.into_iter()
                    .map(|(k, v)| (k, Self::from_parsed_json(v)))
                    .collect(),
            ),
        }
    }

    fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "bool",
            Self::Number(_) => "number",
            Self::String(_) => "string",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&BTreeMap<String, CanonicalValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[CanonicalValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn hash_into(&self, hasher: &mut Blake3Hasher) {
        match self {
            Self::Null => {
                hasher.write_u32(0);
            }
            Self::Bool(b) => {
                hasher.write_u32(1);
                hasher.write_u32(u32::from(*b));
            }
            Self::Number(n) => {
                hasher.write_u32(2);
                hasher.write_str(n);
            }
            Self::String(s) => {
                hasher.write_u32(3);
                hasher.write_str(s);
            }
            Self::Array(items) => {
                hasher.write_u32(4);
                hasher.write_u64(items.len() as u64);
                for item in items {
                    item.hash_into(hasher);
                }
            }
            Self::Object(map) => {
                hasher.write_u32(5);
                hasher.write_u64(map.len() as u64);
                for (k, v) in map {
                    hasher.write_str(k);
                    v.hash_into(hasher);
                }
            }
        }
    }

    fn domain_blake3_hex(&self, domain: &str) -> String {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(domain);
        self.hash_into(&mut hasher);
        hash_to_hex(&hasher.finalize())
    }
}

struct ParsedEntryInput {
    entry_id: String,
    pair_key: Option<String>,
    source_file: String,
    input_format: ReplayVerifyInputFormat,
    file_bytes: u64,
    file_blake3_hex: String,
    object: BTreeMap<String, CanonicalValue>,
}

fn evaluate_loaded_sources(
    target_display: &str,
    is_directory: bool,
    sources: &[(String, Vec<u8>)],
    options: &ReplayVerifyOptions,
) -> Result<ReplayVerifyBatchReport, HubError> {
    let mut parsed_entries: Vec<ParsedEntryInput> = Vec::new();

    for (source_file, bytes) in sources {
        let (input_format, root_val, file_blake3_hex) =
            parse_artifact_bytes(target_display, source_file, bytes, options.output_format)?;
        let file_bytes = bytes.len() as u64;

        match root_val {
            CanonicalValue::Array(items) => {
                if items.is_empty() {
                    return Err(malformed_error(
                        options.output_format,
                        target_display,
                        "EMPTY_BATCH_ARRAY",
                        &format!("source `{source_file}` contains an empty top-level array"),
                    ));
                }
                for (idx, item) in items.into_iter().enumerate() {
                    let CanonicalValue::Object(obj) = item else {
                        return Err(malformed_error(
                            options.output_format,
                            target_display,
                            "INVALID_ENTRY_TYPE",
                            &format!(
                                "source `{source_file}` array element #{idx} must be an object/struct, found {}",
                                item.type_name()
                            ),
                        ));
                    };
                    if obj.is_empty() {
                        return Err(malformed_error(
                            options.output_format,
                            target_display,
                            "EMPTY_ENTRY_OBJECT",
                            &format!(
                                "source `{source_file}` array element #{idx} is an empty object"
                            ),
                        ));
                    }
                    let entry_id = extract_entry_id(&obj, source_file, Some(idx));
                    let pair_key = extract_optional_string(&obj, &["pair_key", "pair_id", "group"]);
                    parsed_entries.push(ParsedEntryInput {
                        entry_id,
                        pair_key,
                        source_file: source_file.clone(),
                        input_format,
                        file_bytes,
                        file_blake3_hex: file_blake3_hex.clone(),
                        object: obj,
                    });
                }
            }
            CanonicalValue::Object(mut obj) => {
                if obj.is_empty() {
                    return Err(malformed_error(
                        options.output_format,
                        target_display,
                        "EMPTY_OBJECT",
                        &format!("source `{source_file}` root object is empty"),
                    ));
                }

                let batch_key = ["entries", "artifacts", "saves", "replays"]
                    .into_iter()
                    .find(|key| obj.get(*key).is_some_and(|v| v.as_array().is_some()));

                if let Some(key) = batch_key {
                    let Some(CanonicalValue::Array(items)) = obj.remove(key) else {
                        return Err(malformed_error(
                            options.output_format,
                            target_display,
                            "INVALID_BATCH_CONTAINER",
                            &format!("source `{source_file}` `{key}` field must be an array"),
                        ));
                    };
                    if items.is_empty() {
                        return Err(malformed_error(
                            options.output_format,
                            target_display,
                            "EMPTY_BATCH_ARRAY",
                            &format!("source `{source_file}` `{key}` array is empty"),
                        ));
                    }
                    for (idx, item) in items.into_iter().enumerate() {
                        let CanonicalValue::Object(entry_obj) = item else {
                            return Err(malformed_error(
                                options.output_format,
                                target_display,
                                "INVALID_ENTRY_TYPE",
                                &format!(
                                    "source `{source_file}` `{key}[{idx}]` must be an object/struct, found {}",
                                    item.type_name()
                                ),
                            ));
                        };
                        if entry_obj.is_empty() {
                            return Err(malformed_error(
                                options.output_format,
                                target_display,
                                "EMPTY_ENTRY_OBJECT",
                                &format!(
                                    "source `{source_file}` `{key}[{idx}]` is an empty object"
                                ),
                            ));
                        }
                        let entry_id = extract_entry_id(&entry_obj, source_file, Some(idx));
                        let pair_key =
                            extract_optional_string(&entry_obj, &["pair_key", "pair_id", "group"]);
                        parsed_entries.push(ParsedEntryInput {
                            entry_id,
                            pair_key,
                            source_file: source_file.clone(),
                            input_format,
                            file_bytes,
                            file_blake3_hex: file_blake3_hex.clone(),
                            object: entry_obj,
                        });
                    }
                } else {
                    let entry_id = extract_entry_id(&obj, source_file, None);
                    let pair_key = extract_optional_string(&obj, &["pair_key", "pair_id", "group"]);
                    parsed_entries.push(ParsedEntryInput {
                        entry_id,
                        pair_key,
                        source_file: source_file.clone(),
                        input_format,
                        file_bytes,
                        file_blake3_hex,
                        object: obj,
                    });
                }
            }
            other => {
                return Err(malformed_error(
                    options.output_format,
                    target_display,
                    "INVALID_ROOT_TYPE",
                    &format!(
                        "source `{source_file}` root must be an object/struct or array, found {}",
                        other.type_name()
                    ),
                ));
            }
        }
    }

    parsed_entries.sort_by(|a, b| {
        a.entry_id
            .cmp(&b.entry_id)
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.file_blake3_hex.cmp(&b.file_blake3_hex))
    });

    let mut findings: Vec<ReplayVerifyFinding> = Vec::new();
    let mut entry_reports: Vec<ReplayVerifyEntryReport> = Vec::with_capacity(parsed_entries.len());
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut engine_versions: BTreeSet<String> = BTreeSet::new();
    let mut tick_hz_values: BTreeSet<u64> = BTreeSet::new();
    let mut pair_digests: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    let mut json_entry_count = 0u64;
    let mut ron_entry_count = 0u64;
    let mut dual_run_checked_count = 0u64;

    for parsed in &parsed_entries {
        match parsed.input_format {
            ReplayVerifyInputFormat::Json => {
                json_entry_count = json_entry_count.saturating_add(1);
            }
            ReplayVerifyInputFormat::Ron => {
                ron_entry_count = ron_entry_count.saturating_add(1);
            }
        }

        let mut entry_findings: Vec<ReplayVerifyFinding> = Vec::new();

        if !seen_ids.insert(parsed.entry_id.clone()) {
            entry_findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("DUPLICATE_ENTRY_ID"),
                entry_id: parsed.entry_id.clone(),
                path: parsed.source_file.clone(),
                message: format!("duplicate entry id `{}` detected in batch", parsed.entry_id),
            });
        }

        let artifact_kind = infer_artifact_kind(&parsed.object);
        let schema_version = extract_optional_u64(&parsed.object, &["schema_version", "version"]);
        let engine_version = extract_optional_string(&parsed.object, &["engine_version"]);
        let tick_hz = extract_optional_u64(&parsed.object, &["tick_hz"]);
        let final_tick = extract_optional_u64(&parsed.object, &["final_tick", "tick"]);

        if let Some(ev) = &engine_version {
            engine_versions.insert(ev.clone());
        }
        if let Some(hz) = tick_hz {
            tick_hz_values.insert(hz);
        }

        if let Some(required_schema) = options.strict_schema {
            match schema_version {
                Some(actual) if actual == required_schema => {}
                Some(actual) => {
                    entry_findings.push(ReplayVerifyFinding {
                        severity: ReplayVerifySeverity::Error,
                        code: String::from("SCHEMA_VERSION_MISMATCH"),
                        entry_id: parsed.entry_id.clone(),
                        path: String::from("schema_version"),
                        message: format!(
                            "expected schema_version {required_schema}, found {actual}"
                        ),
                    });
                }
                None => {
                    entry_findings.push(ReplayVerifyFinding {
                        severity: ReplayVerifySeverity::Error,
                        code: String::from("MISSING_SCHEMA_VERSION"),
                        entry_id: parsed.entry_id.clone(),
                        path: String::from("schema_version"),
                        message: format!(
                            "missing required schema_version (expected {required_schema})"
                        ),
                    });
                }
            }
        } else if schema_version.is_none() {
            entry_findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Warning,
                code: String::from("MISSING_SCHEMA_VERSION"),
                entry_id: parsed.entry_id.clone(),
                path: String::from("schema_version"),
                message: String::from("entry does not declare `schema_version`"),
            });
        }

        let (tick_count, max_tick_gap_observed) = verify_tick_timeline(
            &parsed.entry_id,
            &parsed.object,
            final_tick,
            options.max_tick_gap,
            &mut entry_findings,
        );

        let canonical_for_digest = strip_declared_digest_fields(&parsed.object);
        let canonical_pass1 =
            canonical_for_digest.domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
        let canonical_pass2 =
            canonical_for_digest.domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
        let double_run_consistent = canonical_pass1 == canonical_pass2;

        if !double_run_consistent {
            entry_findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("DOUBLE_RUN_DIGEST_DRIFT"),
                entry_id: parsed.entry_id.clone(),
                path: parsed.source_file.clone(),
                message: format!(
                    "independent pass 1 digest `{canonical_pass1}` diverged from pass 2 `{canonical_pass2}`"
                ),
            });
        }

        let declared_digest = extract_optional_string(
            &parsed.object,
            &["declared_digest", "expected_blake3", "canonical_blake3"],
        );
        if let Some(declared) = &declared_digest
            && !declared.eq_ignore_ascii_case(&canonical_pass1)
        {
            entry_findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("DECLARED_DIGEST_MISMATCH"),
                entry_id: parsed.entry_id.clone(),
                path: String::from("declared_digest"),
                message: format!(
                    "declared digest `{declared}` does not match computed canonical BLAKE3 `{canonical_pass1}`"
                ),
            });
        }

        let (dual_run_checked, dual_run_matched) =
            verify_entry_dual_run(&parsed.entry_id, &parsed.object, &mut entry_findings);
        if dual_run_checked {
            dual_run_checked_count = dual_run_checked_count.saturating_add(1);
        }

        if let Some(pair_key) = &parsed.pair_key {
            pair_digests
                .entry(pair_key.clone())
                .or_default()
                .push((parsed.entry_id.clone(), canonical_pass1.clone()));
        }

        let entry_error_count = entry_findings
            .iter()
            .filter(|f| f.severity == ReplayVerifySeverity::Error)
            .count() as u64;
        let entry_warning_count = entry_findings
            .iter()
            .filter(|f| f.severity == ReplayVerifySeverity::Warning)
            .count() as u64;

        findings.extend(entry_findings);

        entry_reports.push(ReplayVerifyEntryReport {
            entry_id: parsed.entry_id.clone(),
            source_file: parsed.source_file.clone(),
            input_format: parsed.input_format,
            artifact_kind,
            schema_version,
            engine_version,
            tick_hz,
            final_tick,
            tick_count,
            max_tick_gap_observed,
            file_bytes: parsed.file_bytes,
            file_blake3_hex: parsed.file_blake3_hex.clone(),
            canonical_blake3_pass1: canonical_pass1,
            canonical_blake3_pass2: canonical_pass2,
            double_run_consistent,
            declared_digest,
            dual_run_checked,
            dual_run_matched,
            error_count: entry_error_count,
            warning_count: entry_warning_count,
        });
    }

    if engine_versions.len() > 1 {
        let versions: Vec<&str> = engine_versions.iter().map(String::as_str).collect();
        findings.push(ReplayVerifyFinding {
            severity: ReplayVerifySeverity::Warning,
            code: String::from("MIXED_ENGINE_VERSION"),
            entry_id: String::from("<batch>"),
            path: String::from("engine_version"),
            message: format!(
                "batch mixes multiple engine versions: {}",
                versions.join(", ")
            ),
        });
    }

    if tick_hz_values.len() > 1 {
        let rates: Vec<String> = tick_hz_values.iter().map(u64::to_string).collect();
        findings.push(ReplayVerifyFinding {
            severity: ReplayVerifySeverity::Warning,
            code: String::from("MIXED_TICK_HZ"),
            entry_id: String::from("<batch>"),
            path: String::from("tick_hz"),
            message: format!("batch mixes multiple tick_hz values: {}", rates.join(", ")),
        });
    }

    for (pair_key, members) in &pair_digests {
        if let Some((first_id, first_digest)) = members.first() {
            for (other_id, other_digest) in members.iter().skip(1) {
                if other_digest != first_digest {
                    findings.push(ReplayVerifyFinding {
                        severity: ReplayVerifySeverity::Error,
                        code: String::from("PAIR_GROUP_DIGEST_MISMATCH"),
                        entry_id: other_id.clone(),
                        path: format!("pair_key:{pair_key}"),
                        message: format!(
                            "entry `{other_id}` digest `{other_digest}` diverges from paired entry `{first_id}` digest `{first_digest}`"
                        ),
                    });
                }
            }
        }
    }

    let batch_blake3_pass1 = compute_batch_digest_hex(&entry_reports);
    let batch_blake3_pass2 = compute_batch_digest_hex(&entry_reports);

    let expected_digest_matched = options.expected_digest.as_ref().map(|expected| {
        let matched = expected.eq_ignore_ascii_case(&batch_blake3_pass1);
        if !matched {
            findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("BATCH_DIGEST_MISMATCH"),
                entry_id: String::from("<batch>"),
                path: String::from("expected_digest"),
                message: format!(
                    "expected batch digest `{expected}` does not match computed `{batch_blake3_pass1}`"
                ),
            });
        }
        matched
    });

    findings.sort_by(|a, b| {
        a.severity
            .rank()
            .cmp(&b.severity.rank())
            .then_with(|| a.entry_id.cmp(&b.entry_id))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.message.cmp(&b.message))
    });

    let error_count = findings
        .iter()
        .filter(|f| f.severity == ReplayVerifySeverity::Error)
        .count() as u64;
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == ReplayVerifySeverity::Warning)
        .count() as u64;

    let double_run_verified = batch_blake3_pass1 == batch_blake3_pass2
        && entry_reports.iter().all(|e| e.double_run_consistent);

    let consistent =
        double_run_verified && error_count == 0 && (!options.fail_on_warning || warning_count == 0);

    let (status, exit_code) = if consistent {
        (String::from("ok"), EXIT_OK)
    } else {
        (
            String::from("inconsistent"),
            EXIT_REPLAY_VERIFY_INCONSISTENT,
        )
    };

    let mut report = ReplayVerifyBatchReport {
        schema_version: REPLAY_VERIFY_JSON_SCHEMA_VERSION,
        status,
        exit_code,
        consistent,
        double_run_verified,
        target_path: target_display.to_owned(),
        is_directory,
        expected_digest: options.expected_digest.clone(),
        expected_digest_matched,
        batch_blake3_pass1,
        batch_blake3_pass2,
        report_blake3_hex: String::new(),
        entry_count: entry_reports.len() as u64,
        json_entry_count,
        ron_entry_count,
        dual_run_checked_count,
        error_count,
        warning_count,
        entries: entry_reports,
        findings,
    };
    report.report_blake3_hex = compute_report_digest_hex(&report);
    Ok(report)
}

fn verify_tick_timeline(
    entry_id: &str,
    obj: &BTreeMap<String, CanonicalValue>,
    final_tick: Option<u64>,
    max_tick_gap: Option<u64>,
    findings: &mut Vec<ReplayVerifyFinding>,
) -> (u64, u64) {
    let mut ticks: Vec<u64> = Vec::new();
    let mut source_field = "ticks";

    if let Some(arr) = obj.get("ticks").and_then(CanonicalValue::as_array) {
        source_field = "ticks";
        for item in arr {
            if let Some(t) = item.as_u64() {
                ticks.push(t);
            } else if let Some(t) = item
                .as_object()
                .and_then(|m| m.get("tick"))
                .and_then(CanonicalValue::as_u64)
            {
                ticks.push(t);
            }
        }
    } else if let Some(arr) = obj.get("frames").and_then(CanonicalValue::as_array) {
        source_field = "frames";
        for item in arr {
            if let Some(t) = item
                .as_object()
                .and_then(|m| m.get("tick"))
                .and_then(CanonicalValue::as_u64)
            {
                ticks.push(t);
            }
        }
    } else if let Some(arr) = obj.get("checkpoints").and_then(CanonicalValue::as_array) {
        source_field = "checkpoints";
        for item in arr {
            if let Some(t) = item
                .as_object()
                .and_then(|m| m.get("tick"))
                .and_then(CanonicalValue::as_u64)
            {
                ticks.push(t);
            }
        }
    }

    let mut max_gap = 0u64;
    let mut prev: Option<u64> = None;
    let mut max_seen: Option<u64> = None;

    for (idx, &tick) in ticks.iter().enumerate() {
        max_seen = Some(max_seen.map_or(tick, |m| m.max(tick)));
        if let Some(p) = prev {
            if tick < p {
                findings.push(ReplayVerifyFinding {
                    severity: ReplayVerifySeverity::Error,
                    code: String::from("TICK_NON_MONOTONIC"),
                    entry_id: entry_id.to_owned(),
                    path: format!("{source_field}[{idx}]"),
                    message: format!("tick {tick} regressed below previous tick {p}"),
                });
            } else {
                let gap = tick.saturating_sub(p);
                if gap > max_gap {
                    max_gap = gap;
                }
                if let Some(limit) = max_tick_gap
                    && gap > limit
                {
                    findings.push(ReplayVerifyFinding {
                        severity: ReplayVerifySeverity::Warning,
                        code: String::from("TICK_GAP_EXCEEDED"),
                        entry_id: entry_id.to_owned(),
                        path: format!("{source_field}[{idx}]"),
                        message: format!(
                            "tick gap {gap} ({p} -> {tick}) exceeds threshold {limit}"
                        ),
                    });
                }
            }
        }
        prev = Some(tick);
    }

    if let (Some(declared_final), Some(observed_max)) = (final_tick, max_seen)
        && declared_final < observed_max
    {
        findings.push(ReplayVerifyFinding {
            severity: ReplayVerifySeverity::Error,
            code: String::from("FINAL_TICK_MISMATCH"),
            entry_id: entry_id.to_owned(),
            path: String::from("final_tick"),
            message: format!(
                "declared final_tick {declared_final} is less than observed max tick {observed_max}"
            ),
        });
    }

    (ticks.len() as u64, max_gap)
}

fn verify_entry_dual_run(
    entry_id: &str,
    obj: &BTreeMap<String, CanonicalValue>,
    findings: &mut Vec<ReplayVerifyFinding>,
) -> (bool, bool) {
    let mut checked = false;
    let mut matched = true;

    if let (Some(run_a), Some(run_b)) = (obj.get("run_a"), obj.get("run_b")) {
        checked = true;
        let hash_a = run_a.domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
        let hash_b = run_b.domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
        if hash_a != hash_b {
            matched = false;
            findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("DUAL_RUN_HASH_MISMATCH"),
                entry_id: entry_id.to_owned(),
                path: String::from("run_a..run_b"),
                message: format!(
                    "dual-run canonical digest mismatch: run_a={hash_a} vs run_b={hash_b}"
                ),
            });
            compare_subsystem_maps(entry_id, run_a, run_b, findings);
        }
    }

    if let (Some(baseline_hash), Some(replay_hash)) = (
        extract_optional_string(obj, &["baseline_hash", "expected_world_hash"]),
        extract_optional_string(obj, &["replay_hash", "actual_world_hash"]),
    ) {
        checked = true;
        if !baseline_hash.eq_ignore_ascii_case(&replay_hash) {
            matched = false;
            findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("DUAL_RUN_HASH_MISMATCH"),
                entry_id: entry_id.to_owned(),
                path: String::from("baseline_hash..replay_hash"),
                message: format!(
                    "baseline hash `{baseline_hash}` does not match replay hash `{replay_hash}`"
                ),
            });
        }
    }

    if let Some(runs) = obj.get("runs").and_then(CanonicalValue::as_array)
        && runs.len() >= 2
    {
        checked = true;
        let first_hash = runs[0].domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
        for (idx, run) in runs.iter().enumerate().skip(1) {
            let run_hash = run.domain_blake3_hex(REPLAY_VERIFY_ENTRY_DIGEST_DOMAIN);
            if run_hash != first_hash {
                matched = false;
                findings.push(ReplayVerifyFinding {
                    severity: ReplayVerifySeverity::Error,
                    code: String::from("DUAL_RUN_HASH_MISMATCH"),
                    entry_id: entry_id.to_owned(),
                    path: format!("runs[{idx}]"),
                    message: format!(
                        "runs[{idx}] canonical digest `{run_hash}` diverges from runs[0] `{first_hash}`"
                    ),
                });
                compare_subsystem_maps(entry_id, &runs[0], run, findings);
            }
        }
    }

    (checked, matched)
}

fn compare_subsystem_maps(
    entry_id: &str,
    run_a: &CanonicalValue,
    run_b: &CanonicalValue,
    findings: &mut Vec<ReplayVerifyFinding>,
) {
    let sub_a = extract_subsystem_hashes(run_a);
    let sub_b = extract_subsystem_hashes(run_b);
    if sub_a.is_empty() && sub_b.is_empty() {
        return;
    }

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    for k in sub_a.keys() {
        all_keys.insert(k.as_str());
    }
    for k in sub_b.keys() {
        all_keys.insert(k.as_str());
    }

    for key in all_keys {
        let va = sub_a.get(key).map(String::as_str);
        let vb = sub_b.get(key).map(String::as_str);
        if va != vb {
            findings.push(ReplayVerifyFinding {
                severity: ReplayVerifySeverity::Error,
                code: String::from("SUBSYSTEM_HASH_DIVERGENCE"),
                entry_id: entry_id.to_owned(),
                path: format!("subsystem_hashes.{key}"),
                message: format!(
                    "subsystem `{key}` diverged: run_a={} vs run_b={}",
                    va.unwrap_or("none"),
                    vb.unwrap_or("none")
                ),
            });
        }
    }
}

fn extract_subsystem_hashes(val: &CanonicalValue) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(obj) = val.as_object() else {
        return out;
    };
    for key in ["subsystem_hashes", "subsystems", "layer_hashes"] {
        if let Some(map) = obj.get(key).and_then(CanonicalValue::as_object) {
            for (k, v) in map {
                if let Some(s) = v.as_str() {
                    out.insert(k.clone(), s.to_owned());
                }
            }
        }
    }
    out
}

fn strip_declared_digest_fields(obj: &BTreeMap<String, CanonicalValue>) -> CanonicalValue {
    let mut filtered = BTreeMap::new();
    for (k, v) in obj {
        if matches!(
            k.as_str(),
            "declared_digest" | "expected_blake3" | "canonical_blake3"
        ) {
            continue;
        }
        filtered.insert(k.clone(), v.clone());
    }
    CanonicalValue::Object(filtered)
}

fn compute_batch_digest_hex(entries: &[ReplayVerifyEntryReport]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(REPLAY_VERIFY_BATCH_DIGEST_DOMAIN);
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        hasher.write_str(&entry.entry_id);
        hasher.write_str(entry.artifact_kind.as_str());
        hasher.write_str(&entry.canonical_blake3_pass1);
    }
    hash_to_hex(&hasher.finalize())
}

fn compute_report_digest_hex(report: &ReplayVerifyBatchReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(REPLAY_VERIFY_REPORT_DIGEST_DOMAIN);
    hasher.write_u64(report.schema_version);
    hasher.write_str(&report.status);
    hasher.write_u32(u32::from(report.exit_code));
    hasher.write_u32(u32::from(report.consistent));
    hasher.write_u32(u32::from(report.double_run_verified));
    hasher.write_str(&report.batch_blake3_pass1);
    hasher.write_str(&report.batch_blake3_pass2);
    hasher.write_u64(report.entry_count);
    hasher.write_u64(report.error_count);
    hasher.write_u64(report.warning_count);
    for entry in &report.entries {
        entry.hash_into(&mut hasher);
    }
    hasher.write_u64(report.findings.len() as u64);
    for finding in &report.findings {
        finding.hash_into(&mut hasher);
    }
    hash_to_hex(&hasher.finalize())
}

fn collect_batch_files(
    dir: &Path,
    target_display: &str,
    format: ReplayVerifyOutputFormat,
) -> Result<Vec<PathBuf>, HubError> {
    let mut files: Vec<PathBuf> = Vec::new();
    collect_batch_files_recursive(dir, target_display, format, 0, &mut files)?;
    files.sort_by_key(|p| normalize_display_path(p));
    Ok(files)
}

fn collect_batch_files_recursive(
    dir: &Path,
    target_display: &str,
    format: ReplayVerifyOutputFormat,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), HubError> {
    if depth > 8 {
        return Err(io_error(
            format,
            target_display,
            "DIRECTORY_DEPTH_EXCEEDED",
            "directory nesting depth exceeds maximum allowed limit (8)",
        ));
    }

    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) => {
            let msg = format!(
                "failed to read directory `{}`: {err}",
                normalize_display_path(dir)
            );
            return Err(io_error(format, target_display, "IO_ERROR", &msg));
        }
    };

    let mut entries: Vec<PathBuf> = Vec::new();
    for item in read_dir {
        let entry = match item {
            Ok(e) => e,
            Err(err) => {
                let msg = format!(
                    "failed to read directory entry in `{}`: {err}",
                    normalize_display_path(dir)
                );
                return Err(io_error(format, target_display, "IO_ERROR", &msg));
            }
        };
        entries.push(entry.path());
    }
    entries.sort_by_key(|p| normalize_display_path(p));

    for path in entries {
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                let msg = format!("failed to stat `{}`: {err}", normalize_display_path(&path));
                return Err(io_error(format, target_display, "IO_ERROR", &msg));
            }
        };
        if meta.is_dir() {
            collect_batch_files_recursive(&path, target_display, format, depth + 1, out)?;
        } else if meta.is_file() && is_supported_extension(&path) {
            if out.len() >= MAX_REPLAY_VERIFY_BATCH_FILES {
                return Err(io_error(
                    format,
                    target_display,
                    "TOO_MANY_BATCH_FILES",
                    &format!(
                        "batch directory exceeds maximum allowed file count ({MAX_REPLAY_VERIFY_BATCH_FILES})"
                    ),
                ));
            }
            out.push(path);
        }
    }

    Ok(())
}

fn is_supported_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("ron"))
}

fn read_bounded_file(
    path: &Path,
    target_display: &str,
    file_display: &str,
    format: ReplayVerifyOutputFormat,
) -> Result<Vec<u8>, HubError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            let msg = format!("failed to stat `{file_display}`: {err}");
            return Err(io_error(format, target_display, "IO_ERROR", &msg));
        }
    };

    if meta.len() > MAX_REPLAY_VERIFY_FILE_BYTES {
        let msg = format!(
            "file `{file_display}` size {} exceeds maximum allowed size of {MAX_REPLAY_VERIFY_FILE_BYTES} bytes",
            meta.len()
        );
        return Err(io_error(format, target_display, "FILE_TOO_LARGE", &msg));
    }

    fs::read(path).map_err(|err| {
        let msg = format!("failed to read `{file_display}`: {err}");
        io_error(format, target_display, "IO_ERROR", &msg)
    })
}

fn parse_artifact_bytes(
    target_display: &str,
    source_display: &str,
    bytes: &[u8],
    format: ReplayVerifyOutputFormat,
) -> Result<(ReplayVerifyInputFormat, CanonicalValue, String), HubError> {
    if bytes.is_empty() {
        return Err(malformed_error(
            format,
            target_display,
            "EMPTY_INPUT",
            &format!("source `{source_display}` is empty"),
        ));
    }

    if bytes.len() as u64 > MAX_REPLAY_VERIFY_FILE_BYTES {
        return Err(io_error(
            format,
            target_display,
            "FILE_TOO_LARGE",
            &format!(
                "source `{source_display}` size {} exceeds maximum allowed size of {MAX_REPLAY_VERIFY_FILE_BYTES} bytes",
                bytes.len()
            ),
        ));
    }

    if bytes.contains(&0) {
        return Err(malformed_error(
            format,
            target_display,
            "NUL_BYTE_DETECTED",
            &format!("source `{source_display}` contains NUL bytes"),
        ));
    }

    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => {
            return Err(malformed_error(
                format,
                target_display,
                "INVALID_UTF8",
                &format!("source `{source_display}` is not valid UTF-8: {err}"),
            ));
        }
    };

    let mut file_hasher = Blake3Hasher::new();
    file_hasher.write_bytes(bytes);
    let file_blake3_hex = hash_to_hex(&file_hasher.finalize());

    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(malformed_error(
            format,
            target_display,
            "EMPTY_INPUT",
            &format!("source `{source_display}` contains only whitespace"),
        ));
    }

    if let Ok(parsed_json) = ParsedJson::parse(trimmed) {
        return Ok((
            ReplayVerifyInputFormat::Json,
            CanonicalValue::from_parsed_json(parsed_json),
            file_blake3_hex,
        ));
    }

    match parse_ron_value(trimmed) {
        Ok(ron_val) => Ok((ReplayVerifyInputFormat::Ron, ron_val, file_blake3_hex)),
        Err(ron_err) => Err(malformed_error(
            format,
            target_display,
            "MALFORMED_SYNTAX",
            &format!("source `{source_display}` failed JSON and RON parsing: {ron_err}"),
        )),
    }
}

fn infer_artifact_kind(obj: &BTreeMap<String, CanonicalValue>) -> ReplayVerifyArtifactKind {
    if let Some(kind) = extract_optional_string(obj, &["kind", "artifact_kind", "type"]) {
        if kind.eq_ignore_ascii_case("replay") {
            return ReplayVerifyArtifactKind::Replay;
        }
        if kind.eq_ignore_ascii_case("save") || kind.eq_ignore_ascii_case("save_slot") {
            return ReplayVerifyArtifactKind::Save;
        }
    }
    if obj.contains_key("frames") || obj.contains_key("ticks") || obj.contains_key("tick_hz") {
        return ReplayVerifyArtifactKind::Replay;
    }
    if obj.contains_key("entities") || obj.contains_key("slot") || obj.contains_key("save_id") {
        return ReplayVerifyArtifactKind::Save;
    }
    ReplayVerifyArtifactKind::Unknown
}

fn extract_entry_id(
    obj: &BTreeMap<String, CanonicalValue>,
    source_file: &str,
    index: Option<usize>,
) -> String {
    if let Some(id) = extract_optional_string(obj, &["id", "entry_id", "name", "slot", "save_id"])
        && !id.trim().is_empty()
    {
        return id;
    }
    if let Some(id_num) = extract_optional_u64(obj, &["id", "entry_id"]) {
        return id_num.to_string();
    }
    match index {
        Some(idx) => format!("{source_file}#{idx}"),
        None => source_file.to_owned(),
    }
}

fn extract_optional_string(
    obj: &BTreeMap<String, CanonicalValue>,
    keys: &[&str],
) -> Option<String> {
    for key in keys {
        if let Some(val) = obj.get(*key)
            && let Some(s) = val.as_str()
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_optional_u64(obj: &BTreeMap<String, CanonicalValue>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(val) = obj.get(*key)
            && let Some(n) = val.as_u64()
        {
            return Some(n);
        }
    }
    None
}

fn validate_hex_digest(raw: &str, format: ReplayVerifyOutputFormat) -> Result<String, HubError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io_error(
            format,
            "",
            "INVALID_EXPECTED_DIGEST",
            &format!("invalid `--expected-digest` value `{raw}` (expected 64 hex characters)"),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: ReplayVerifyOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        io_error(
            format,
            "",
            "INVALID_FLAG_VALUE",
            &format!("invalid `{flag}` value `{raw}` (expected non-negative integer)"),
        )
    })
}

fn io_error(
    format: ReplayVerifyOutputFormat,
    target_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    let report = format_error_report(
        format,
        target_path,
        code,
        EXIT_REPLAY_VERIFY_IO_ERROR,
        message,
    );
    HubError::ReplayVerifyIoError { code, report }
}

fn malformed_error(
    format: ReplayVerifyOutputFormat,
    target_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    let report = format_error_report(
        format,
        target_path,
        code,
        EXIT_REPLAY_VERIFY_MALFORMED,
        message,
    );
    HubError::ReplayVerifyMalformed { code, report }
}

fn format_error_report(
    format: ReplayVerifyOutputFormat,
    target_path: &str,
    code: &'static str,
    exit_code: u8,
    message: &str,
) -> String {
    match format {
        ReplayVerifyOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("replay-verify")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(REPLAY_VERIFY_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
            ("target_path", JsonValue::string(target_path)),
        ])
        .to_pretty_string(),
        ReplayVerifyOutputFormat::Markdown => {
            let mut out = String::new();
            let _ = writeln!(out, "# Replay & Save Batch Verification Error");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Field | Value |");
            let _ = writeln!(out, "| --- | --- |");
            let _ = writeln!(out, "| status | `failed` |");
            let _ = writeln!(out, "| error_code | `{code}` |");
            let _ = writeln!(out, "| exit_code | `{exit_code}` |");
            let _ = writeln!(out, "| target_path | `{}` |", escape_md_cell(target_path));
            let _ = writeln!(out, "| message | {} |", escape_md_cell(message));
            out.trim_end().to_owned()
        }
        ReplayVerifyOutputFormat::Text => format!(
            "replay-verify: status=failed code={code} exit_code={exit_code} target={target_path} message={message}"
        ),
    }
}

fn hash_opt_str(hasher: &mut Blake3Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.write_u32(1);
            hasher.write_str(v);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn hash_opt_u64(hasher: &mut Blake3Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.write_u32(1);
            hasher.write_u64(v);
        }
        None => {
            hasher.write_u32(0);
        }
    }
}

fn escape_md_cell(raw: &str) -> String {
    raw.replace('|', "\\|").replace('\n', " ")
}

fn canonical_number_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::from("0");
    }
    if let Ok(int_val) = trimmed.parse::<i128>() {
        return int_val.to_string();
    }
    if let Ok(f_val) = trimmed.parse::<f64>()
        && f_val.is_finite()
    {
        if f_val == 0.0 {
            return String::from("0");
        }
        if f_val.fract() == 0.0 && f_val >= (i64::MIN as f64) && f_val <= (i64::MAX as f64) {
            return (f_val as i64).to_string();
        }
        let mut s = format!("{f_val}");
        if s.contains('.') {
            while s.ends_with('0') {
                s.pop();
            }
            if s.ends_with('.') {
                s.pop();
            }
        }
        return s;
    }
    trimmed.to_owned()
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_ron_value(input: &str) -> Result<CanonicalValue, String> {
    let mut parser = RonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    Ok(val)
}

impl<'a> RonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.bytes.get(self.pos..self.pos + 2) == Some(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if self.bytes.get(self.pos..self.pos + 2) == Some(b"*/") {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated RON block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), String> {
        if self.depth >= MAX_REPLAY_VERIFY_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum allowed limit ({MAX_REPLAY_VERIFY_PARSE_DEPTH})"
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<CanonicalValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected end of RON input"));
        };

        match b {
            b'"' => self.parse_string().map(CanonicalValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_map(),
            b'(' => self.parse_parens_struct_or_tuple(),
            b'-' | b'+' | b'0'..=b'9' => self.parse_number(),
            c if is_ident_start(c) => self.parse_ident_value(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.pos
            )),
        }
    }

    fn parse_array(&mut self) -> Result<CanonicalValue, String> {
        self.enter_depth()?;
        self.bump(); // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.bump();
                self.leave_depth();
                return Ok(CanonicalValue::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b']') => {
                    self.bump();
                    self.leave_depth();
                    return Ok(CanonicalValue::Array(items));
                }
                _ => {
                    self.leave_depth();
                    return Err(format!("expected `,` or `]` at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_map(&mut self) -> Result<CanonicalValue, String> {
        self.enter_depth()?;
        self.bump(); // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.bump();
                self.leave_depth();
                return Ok(CanonicalValue::Object(map));
            }
            let key = self.parse_key()?;
            self.skip_ws_and_comments()?;
            if self.bump() != Some(b':') {
                self.leave_depth();
                return Err(format!("expected `:` after map key at offset {}", self.pos));
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b'}') => {
                    self.bump();
                    self.leave_depth();
                    return Ok(CanonicalValue::Object(map));
                }
                _ => {
                    self.leave_depth();
                    return Err(format!("expected `,` or `}}` at offset {}", self.pos));
                }
            }
        }
    }

    fn parse_parens_struct_or_tuple(&mut self) -> Result<CanonicalValue, String> {
        self.enter_depth()?;
        self.bump(); // '('
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.bump();
            self.leave_depth();
            return Ok(CanonicalValue::Object(BTreeMap::new()));
        }

        let is_named_fields = self.looks_like_named_struct_field();
        if is_named_fields {
            let mut map = BTreeMap::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.bump();
                    self.leave_depth();
                    return Ok(CanonicalValue::Object(map));
                }
                let key = self.parse_key()?;
                self.skip_ws_and_comments()?;
                if self.bump() != Some(b':') {
                    self.leave_depth();
                    return Err(format!(
                        "expected `:` after struct field `{key}` at offset {}",
                        self.pos
                    ));
                }
                let val = self.parse_value()?;
                map.insert(key, val);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => {
                        self.bump();
                    }
                    Some(b')') => {
                        self.bump();
                        self.leave_depth();
                        return Ok(CanonicalValue::Object(map));
                    }
                    _ => {
                        self.leave_depth();
                        return Err(format!("expected `,` or `)` at offset {}", self.pos));
                    }
                }
            }
        }

        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.bump();
                self.leave_depth();
                return Ok(CanonicalValue::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.bump();
                }
                Some(b')') => {
                    self.bump();
                    self.leave_depth();
                    return Ok(CanonicalValue::Array(items));
                }
                _ => {
                    self.leave_depth();
                    return Err(format!("expected `,` or `)` at offset {}", self.pos));
                }
            }
        }
    }

    fn looks_like_named_struct_field(&self) -> bool {
        let mut cursor = self.pos;
        let Some(&first) = self.bytes.get(cursor) else {
            return false;
        };
        if is_ident_start(first) {
            cursor += 1;
            while let Some(&b) = self.bytes.get(cursor) {
                if is_ident_continue(b) {
                    cursor += 1;
                } else {
                    break;
                }
            }
        } else {
            return false;
        }
        while let Some(&b) = self.bytes.get(cursor) {
            if b.is_ascii_whitespace() {
                cursor += 1;
            } else {
                return b == b':';
            }
        }
        false
    }

    fn parse_key(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        match self.peek() {
            Some(b'"') => self.parse_string(),
            Some(b) if is_ident_start(b) => self.parse_ident(),
            Some(b) if b.is_ascii_digit() => {
                let start = self.pos;
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                std::str::from_utf8(&self.bytes[start..self.pos])
                    .map(str::to_owned)
                    .map_err(|_| String::from("invalid UTF-8 in numeric key"))
            }
            _ => Err(format!("expected key at offset {}", self.pos)),
        }
    }

    fn parse_ident_value(&mut self) -> Result<CanonicalValue, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(CanonicalValue::Bool(true)),
            "false" => Ok(CanonicalValue::Bool(false)),
            "None" | "null" => Ok(CanonicalValue::Null),
            "Some" => {
                if self.peek() != Some(b'(') {
                    return Err(format!("expected `(` after `Some` at offset {}", self.pos));
                }
                self.enter_depth()?;
                self.bump();
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.bump() != Some(b')') {
                    self.leave_depth();
                    return Err(format!(
                        "expected `)` after `Some(...)` at offset {}",
                        self.pos
                    ));
                }
                self.leave_depth();
                Ok(inner)
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_parens_struct_or_tuple()
                } else {
                    Ok(CanonicalValue::String(ident))
                }
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        if let Some(b) = self.peek()
            && is_ident_start(b)
        {
            self.pos += 1;
        } else {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        while let Some(b) = self.peek() {
            if is_ident_continue(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("invalid UTF-8 in identifier"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        let mut out = String::new();
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.bump() else {
                        return Err(String::from("unterminated string escape in RON"));
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        other => {
                            return Err(format!("unsupported RON escape `\\{}`", other as char));
                        }
                    }
                }
                byte => {
                    if byte < 0x80 {
                        out.push(byte as char);
                    } else {
                        let start = self.pos - 1;
                        let width = utf8_char_width(byte)?;
                        let end = start + width;
                        let Some(slice) = self.bytes.get(start..end) else {
                            return Err(String::from("truncated UTF-8 sequence in RON string"));
                        };
                        let s = std::str::from_utf8(slice)
                            .map_err(|_| String::from("invalid UTF-8 in RON string"))?;
                        out.push_str(s);
                        self.pos = end;
                    }
                }
            }
        }
        Err(String::from("unterminated RON string literal"))
    }

    fn parse_number(&mut self) -> Result<CanonicalValue, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            self.pos += 1;
        }
        let mut has_digits = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                if b.is_ascii_digit() {
                    has_digits = true;
                }
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    if b.is_ascii_digit() {
                        has_digits = true;
                    }
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'-' | b'+')) {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    if b.is_ascii_digit() {
                        exp_digits = true;
                    }
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !exp_digits {
                return Err(format!("invalid exponent in RON number at offset {start}"));
            }
        }
        if !has_digits {
            return Err(format!("invalid RON number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in RON number"))?;
        let cleaned = raw.replace('_', "");
        Ok(CanonicalValue::Number(canonical_number_str(&cleaned)))
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn utf8_char_width(first: u8) -> Result<usize, String> {
    if first & 0b1110_0000 == 0b1100_0000 {
        Ok(2)
    } else if first & 0b1111_0000 == 0b1110_0000 {
        Ok(3)
    } else if first & 0b1111_1000 == 0b1111_0000 {
        Ok(4)
    } else {
        Err(String::from("invalid UTF-8 lead byte in RON string"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_ron_produce_identical_canonical_digest() {
        let json_input = r#"{
            "id": "slot_alpha",
            "kind": "save",
            "schema_version": 2,
            "engine_version": "0.1.0",
            "tick_hz": 60,
            "final_tick": 120,
            "ticks": [0, 60, 120]
        }"#;
        let ron_input = r#"SaveRecord(
            // comments are ignored
            ticks: [0, 60, 120,],
            final_tick: 120,
            tick_hz: 60,
            engine_version: "0.1.0",
            schema_version: 2,
            kind: "save",
            id: "slot_alpha",
        )"#;

        let opts = ReplayVerifyOptions::default();
        let json_report = verify_replay_batch_bytes("alpha.json", json_input.as_bytes(), &opts)
            .expect("json verify");
        let ron_report = verify_replay_batch_bytes("alpha.ron", ron_input.as_bytes(), &opts)
            .expect("ron verify");

        assert!(json_report.consistent);
        assert!(ron_report.consistent);
        assert!(json_report.double_run_verified);
        assert!(ron_report.double_run_verified);
        assert_eq!(json_report.json_entry_count, 1);
        assert_eq!(ron_report.ron_entry_count, 1);
        assert_eq!(
            json_report.entries[0].canonical_blake3_pass1,
            ron_report.entries[0].canonical_blake3_pass1
        );
        assert_eq!(
            json_report.batch_blake3_pass1,
            ron_report.batch_blake3_pass1
        );
    }

    #[test]
    fn dual_run_divergence_flags_subsystem_and_marks_inconsistent() {
        let payload = r#"{
            "id": "replay_dual",
            "kind": "replay",
            "schema_version": 1,
            "run_a": {
                "final_tick": 200,
                "subsystem_hashes": { "ecs": "aaaa", "physics": "1111" }
            },
            "run_b": {
                "final_tick": 200,
                "subsystem_hashes": { "ecs": "aaaa", "physics": "2222" }
            }
        }"#;

        let report = verify_replay_batch_bytes(
            "dual.json",
            payload.as_bytes(),
            &ReplayVerifyOptions::default(),
        )
        .expect("should produce structured inconsistent report");

        assert!(!report.consistent);
        assert_eq!(report.exit_code, EXIT_REPLAY_VERIFY_INCONSISTENT);
        assert_eq!(report.dual_run_checked_count, 1);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "DUAL_RUN_HASH_MISMATCH")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.code == "SUBSYSTEM_HASH_DIVERGENCE"
                    && f.path == "subsystem_hashes.physics")
        );
    }

    #[test]
    fn malformed_and_empty_inputs_never_panic() {
        let opts = ReplayVerifyOptions::default();
        for bad in [
            b"".as_slice(),
            b"   \n\t  ".as_slice(),
            b"\0\x01\x02".as_slice(),
            b"\xff\xfe\xfd".as_slice(),
            b"{unclosed".as_slice(),
            b"{}".as_slice(),
            b"[]".as_slice(),
        ] {
            let err = verify_replay_batch_bytes("bad.ron", bad, &opts)
                .expect_err("bad input must fail cleanly");
            assert_eq!(err.exit_code(), EXIT_REPLAY_VERIFY_MALFORMED);
        }
    }

    #[test]
    fn ron_nesting_depth_limit_rejects_deeply_nested_input() {
        let mut deep = String::new();
        for _ in 0..(MAX_REPLAY_VERIFY_PARSE_DEPTH + 4) {
            deep.push('[');
        }
        deep.push('1');
        for _ in 0..(MAX_REPLAY_VERIFY_PARSE_DEPTH + 4) {
            deep.push(']');
        }
        let err = parse_ron_value(&deep).expect_err("deeply nested RON must be rejected");
        assert!(err.contains("nesting depth"));
    }

    #[test]
    fn renders_text_markdown_and_json_deterministically() {
        let payload = r#"{
            "entries": [
                { "id": "b_run", "kind": "replay", "schema_version": 1, "ticks": [0, 10, 20], "final_tick": 20 },
                { "id": "a_run", "kind": "save", "schema_version": 1, "ticks": [0, 5, 10], "final_tick": 10 }
            ]
        }"#;
        let opts = ReplayVerifyOptions::default();
        let r1 = verify_replay_batch_bytes("batch.json", payload.as_bytes(), &opts).expect("run 1");
        let r2 = verify_replay_batch_bytes("batch.json", payload.as_bytes(), &opts).expect("run 2");

        assert_eq!(r1.to_plain_text(), r2.to_plain_text());
        assert_eq!(r1.to_markdown(), r2.to_markdown());
        assert_eq!(r1.to_json_string(), r2.to_json_string());
        assert_eq!(r1.entries[0].entry_id, "a_run");
        assert_eq!(r1.entries[1].entry_id, "b_run");
        assert!(
            r1.to_markdown()
                .contains("# Replay & Save Batch Verification Report")
        );
        let parsed = ParsedJson::parse(&r1.to_json_string()).expect("valid json output");
        assert_eq!(
            parsed
                .as_object()
                .ok()
                .and_then(|m| m.get("command"))
                .and_then(|v| v.as_str().ok()),
            Some("replay-verify")
        );
    }
}
