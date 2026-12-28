use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_OK, EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED, EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION,
    EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT, HubError,
};

pub const SAVE_MIGRATION_AUDIT_SCHEMA_VERSION: u32 = 1;
pub const SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN: &[u8] =
    b"unbound.hub.save_migration_audit_cli.v1";
pub const MAX_SAVE_MIGRATION_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH: usize = 64;
pub const MAX_VERSION_SPAN: u32 = 1024;
pub const MAX_MIGRATION_STEPS: usize = 16_384;
pub const MAX_MIGRATION_FIXTURES: usize = 16_384;
pub const MAX_LOSSY_FIELDS_PER_STEP: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuditSeverity {
    Error,
    Warning,
    Info,
}

impl AuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SaveMigrationAuditExitCode {
    Passed,
    InvalidInput,
    GraphViolation,
    FixtureFailed,
}

impl SaveMigrationAuditExitCode {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Passed => EXIT_OK,
            Self::InvalidInput => EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT,
            Self::GraphViolation => EXIT_SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION,
            Self::FixtureFailed => EXIT_SAVE_MIGRATION_AUDIT_FIXTURE_FAILED,
        }
    }

    #[must_use]
    pub const fn as_i32(self) -> i32 {
        self.code() as i32
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::InvalidInput => "invalid_input",
            Self::GraphViolation => "graph_violation",
            Self::FixtureFailed => "fixture_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaveMigrationAuditOutputFormat {
    #[default]
    Json,
    Text,
    Markdown,
}

impl SaveMigrationAuditOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Text => "text",
            Self::Markdown => "markdown",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "json" => Ok(Self::Json),
            "text" | "plain" => Ok(Self::Text),
            "markdown" | "md" => Ok(Self::Markdown),
            other => Err(format!(
                "invalid `--format` value `{other}` (expected `json`, `text`, or `markdown`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaveMigrationAuditInputFormat {
    #[default]
    Auto,
    Json,
    Ron,
}

impl SaveMigrationAuditInputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "invalid `--input-format` value `{other}` (expected `auto`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MigrationStepSpec {
    pub from_version: u32,
    pub to_version: u32,
    pub reversible: bool,
    pub lossy_fields: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SaveFixtureCase {
    pub case_id: String,
    pub source_version: u32,
    pub corrupted: bool,
    pub expected_final_version: Option<u32>,
    pub expected_fallback_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationAuditManifest {
    pub target_version: u32,
    pub min_supported_version: u32,
    pub max_hop_count: u16,
    pub steps: Vec<MigrationStepSpec>,
    pub fixtures: Vec<SaveFixtureCase>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MigrationAuditFinding {
    pub severity: AuditSeverity,
    pub code: String,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveMigrationAuditError {
    pub code: &'static str,
    pub message: String,
}

impl SaveMigrationAuditError {
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub const fn exit_code(&self) -> SaveMigrationAuditExitCode {
        SaveMigrationAuditExitCode::InvalidInput
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveMigrationAuditReport {
    pub schema_version: u32,
    pub target_version: u32,
    pub reachable_versions: Vec<u32>,
    pub unreachable_versions: Vec<u32>,
    pub cycle_detected: bool,
    pub passed_fixtures: usize,
    pub failed_fixtures: usize,
    pub findings: Vec<MigrationAuditFinding>,
    pub exit_code: i32,
    pub report_hash: String,
}

impl SaveMigrationAuditReport {
    #[must_use]
    pub fn status_str(&self) -> &'static str {
        match self.exit_code {
            0 => SaveMigrationAuditExitCode::Passed.as_str(),
            192 => SaveMigrationAuditExitCode::InvalidInput.as_str(),
            193 => SaveMigrationAuditExitCode::GraphViolation.as_str(),
            194 => SaveMigrationAuditExitCode::FixtureFailed.as_str(),
            _ => "unknown",
        }
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let reachable_json = JsonValue::Array(
            self.reachable_versions
                .iter()
                .map(|v| JsonValue::U64(u64::from(*v)))
                .collect(),
        );
        let unreachable_json = JsonValue::Array(
            self.unreachable_versions
                .iter()
                .map(|v| JsonValue::U64(u64::from(*v)))
                .collect(),
        );
        let findings_json = JsonValue::Array(
            self.findings
                .iter()
                .map(|finding| {
                    JsonValue::object([
                        ("code", JsonValue::string(finding.code.as_str())),
                        ("detail", JsonValue::string(finding.detail.as_str())),
                        ("severity", JsonValue::string(finding.severity.as_str())),
                        ("subject", JsonValue::string(finding.subject.as_str())),
                    ])
                })
                .collect(),
        );

        let root = JsonValue::object([
            ("command", JsonValue::string("save-migration-audit")),
            ("cycle_detected", JsonValue::Bool(self.cycle_detected)),
            ("exit_code", JsonValue::I64(i64::from(self.exit_code))),
            ("failed_fixtures", JsonValue::usize(self.failed_fixtures)),
            ("findings", findings_json),
            ("passed_fixtures", JsonValue::usize(self.passed_fixtures)),
            ("reachable_versions", reachable_json),
            ("report_hash", JsonValue::string(self.report_hash.as_str())),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.schema_version)),
            ),
            ("status", JsonValue::string(self.status_str())),
            (
                "target_version",
                JsonValue::U64(u64::from(self.target_version)),
            ),
            ("unreachable_versions", unreachable_json),
        ]);
        root.to_pretty_string()
    }

    #[must_use]
    pub fn to_text_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "save-migration-audit: status={} exit_code={} target_version={} reachable={} unreachable={} cycle_detected={} passed_fixtures={} failed_fixtures={} findings={} report_hash={}",
            self.status_str(),
            self.exit_code,
            self.target_version,
            self.reachable_versions.len(),
            self.unreachable_versions.len(),
            self.cycle_detected,
            self.passed_fixtures,
            self.failed_fixtures,
            self.findings.len(),
            self.report_hash
        );
        for finding in &self.findings {
            let _ = writeln!(
                out,
                "  finding: severity={} code={} subject={} detail={}",
                finding.severity.as_str(),
                finding.code,
                finding.subject,
                finding.detail
            );
        }
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn to_markdown_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Save Schema Migration & Fallback Audit Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Status**: `{}`", self.status_str());
        let _ = writeln!(out, "- **Exit Code**: `{}`", self.exit_code);
        let _ = writeln!(out, "- **Schema Version**: `{}`", self.schema_version);
        let _ = writeln!(out, "- **Target Version**: `{}`", self.target_version);
        let _ = writeln!(
            out,
            "- **Reachable Versions**: {}",
            self.reachable_versions.len()
        );
        let _ = writeln!(
            out,
            "- **Unreachable Versions**: {}",
            self.unreachable_versions.len()
        );
        let _ = writeln!(out, "- **Cycle Detected**: `{}`", self.cycle_detected);
        let _ = writeln!(out, "- **Passed Fixtures**: {}", self.passed_fixtures);
        let _ = writeln!(out, "- **Failed Fixtures**: {}", self.failed_fixtures);
        let _ = writeln!(out, "- **Report Hash**: `{}`", self.report_hash);
        if !self.findings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Findings");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Severity | Code | Subject | Detail |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for finding in &self.findings {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` | {} |",
                    finding.severity.as_str(),
                    finding.code,
                    finding.subject,
                    finding.detail
                );
            }
        }
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn render(&self, format: SaveMigrationAuditOutputFormat) -> String {
        match format {
            SaveMigrationAuditOutputFormat::Json => self.to_json_string(),
            SaveMigrationAuditOutputFormat::Text => self.to_text_string(),
            SaveMigrationAuditOutputFormat::Markdown => self.to_markdown_string(),
        }
    }
}

#[must_use]
pub fn save_migration_audit_usage_text() -> String {
    [
        "usage: unbound-engine-hub save-migration-audit <manifest_path> [--input-format auto|json|ron] [--format json|text|markdown] [--json] [--markdown] [--output <path>]",
        "",
        "Exit codes:",
        "  0    Audit passed (all supported versions reach target_version without cycles, all fixtures and fallback assertions pass)",
        "  192  Missing input manifest, IO error, malformed JSON/RON, or schema/argument error",
        "  193  Migration graph structural violation (unreachable version, cycle, duplicate edge, invalid version span, or missing fallback declaration)",
        "  194  Fixture migration simulation or corrupted-save fallback assertion failed (version mismatch or max_hop_count exceeded)",
    ]
    .join("\n")
}

fn validate_identifier(raw: &str, field: &str) -> Result<String, SaveMigrationAuditError> {
    if raw.trim().is_empty() {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must be a non-empty string"),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must not contain control characters"),
        ));
    }
    Ok(raw.to_owned())
}

#[derive(Debug, Clone)]
enum RawValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<RawValue>),
    Map(BTreeMap<String, RawValue>),
}

impl RawValue {
    fn from_parsed_json(value: &ParsedJson, depth: usize) -> Result<Self, SaveMigrationAuditError> {
        if depth > MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH {
            return Err(SaveMigrationAuditError::new(
                "PARSE_DEPTH_EXCEEDED",
                format!(
                    "input nesting depth exceeds limit of {MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH}"
                ),
            ));
        }
        match value {
            ParsedJson::Null => Ok(Self::Null),
            ParsedJson::Bool(b) => Ok(Self::Bool(*b)),
            ParsedJson::String(s) => Ok(Self::String(s.clone())),
            ParsedJson::Number(raw_num) => {
                let parsed_u64 = raw_num.parse::<u64>().map_err(|_| {
                    SaveMigrationAuditError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        "numeric field must be a non-negative integer",
                    )
                })?;
                Ok(Self::U64(parsed_u64))
            }
            ParsedJson::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::from_parsed_json(item, depth + 1)?);
                }
                Ok(Self::Array(out))
            }
            ParsedJson::Object(map) => {
                let mut out = BTreeMap::new();
                for (k, v) in map {
                    out.insert(k.clone(), Self::from_parsed_json(v, depth + 1)?);
                }
                Ok(Self::Map(out))
            }
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(n) => Some(*n),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[RawValue]> {
        match self {
            Self::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, RawValue>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), SaveMigrationAuditError> {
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
                    return Err(SaveMigrationAuditError::new(
                        "MALFORMED_RON",
                        "unterminated block comment in RON input",
                    ));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_root(&mut self) -> Result<RawValue, SaveMigrationAuditError> {
        self.skip_ws_and_comments()?;
        let val = self.parse_value(0)?;
        self.skip_ws_and_comments()?;
        if self.pos < self.bytes.len() {
            return Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                "unexpected trailing tokens in RON input",
            ));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawValue, SaveMigrationAuditError> {
        if depth > MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH {
            return Err(SaveMigrationAuditError::new(
                "PARSE_DEPTH_EXCEEDED",
                format!(
                    "RON nesting depth exceeds limit of {MAX_SAVE_MIGRATION_AUDIT_PARSE_DEPTH}"
                ),
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                "unexpected end of RON input",
            ));
        };
        match b {
            b'"' => Ok(RawValue::String(self.parse_string()?)),
            b'[' => self.parse_array(depth + 1),
            b'(' => self.parse_struct_body(b')', depth + 1),
            b'{' => self.parse_map_body(b'}', depth + 1),
            b'0'..=b'9' => Ok(RawValue::U64(self.parse_u64()?)),
            b'-' => Err(SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "negative integers are not allowed in manifest",
            )),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                match ident.as_str() {
                    "true" => Ok(RawValue::Bool(true)),
                    "false" => Ok(RawValue::Bool(false)),
                    "None" => Ok(RawValue::Null),
                    "Some" => {
                        if self.peek() != Some(b'(') {
                            return Err(SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "expected `(` after `Some` in RON input",
                            ));
                        }
                        self.pos += 1;
                        let inner = self.parse_value(depth + 1)?;
                        self.skip_ws_and_comments()?;
                        if self.peek() != Some(b')') {
                            return Err(SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "expected `)` to close `Some(...)` in RON input",
                            ));
                        }
                        self.pos += 1;
                        Ok(inner)
                    }
                    _ => {
                        if self.peek() == Some(b'(') {
                            self.parse_struct_body(b')', depth + 1)
                        } else {
                            Err(SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                format!("unexpected bare identifier `{ident}` in RON input"),
                            ))
                        }
                    }
                }
            }
            _ => Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                format!("unexpected character `{}` in RON input", b as char),
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, SaveMigrationAuditError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                "expected identifier in RON input",
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            SaveMigrationAuditError::new("INVALID_UTF8", "invalid UTF-8 in RON identifier")
        })?;
        Ok(slice.to_owned())
    }

    fn parse_string(&mut self) -> Result<String, SaveMigrationAuditError> {
        if self.peek() != Some(b'"') {
            return Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                "expected `\"` to start RON string",
            ));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(SaveMigrationAuditError::new(
                        "MALFORMED_RON",
                        "unterminated escape sequence in RON string",
                    ));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "expected `{` after `\\u` in RON string",
                            ));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while let Some(hb) = self.peek() {
                            if hb == b'}' {
                                break;
                            }
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "unterminated `\\u{...}` escape in RON string",
                            ));
                        }
                        let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos]).map_err(
                            |_| {
                                SaveMigrationAuditError::new(
                                    "MALFORMED_RON",
                                    "invalid unicode escape",
                                )
                            },
                        )?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "invalid hex in unicode escape",
                            )
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            SaveMigrationAuditError::new(
                                "MALFORMED_RON",
                                "invalid scalar value in unicode escape",
                            )
                        })?;
                        out.push(ch);
                    }
                    _ => {
                        return Err(SaveMigrationAuditError::new(
                            "MALFORMED_RON",
                            "unsupported escape sequence in RON string",
                        ));
                    }
                }
                continue;
            }
            let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                SaveMigrationAuditError::new("INVALID_UTF8", "invalid UTF-8 in RON string")
            })?;
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(SaveMigrationAuditError::new(
            "MALFORMED_RON",
            "unterminated string literal in RON input",
        ))
    }

    fn parse_u64(&mut self) -> Result<u64, SaveMigrationAuditError> {
        let start = self.pos;
        let mut digits = String::new();
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                digits.push(b as char);
                self.pos += 1;
            } else if b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start || digits.is_empty() {
            return Err(SaveMigrationAuditError::new(
                "MALFORMED_RON",
                "expected unsigned integer in RON input",
            ));
        }
        digits.parse::<u64>().map_err(|_| {
            SaveMigrationAuditError::new("MALFORMED_RON", "unsigned integer overflow in RON input")
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<RawValue, SaveMigrationAuditError> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RawValue::Array(items));
            }
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RawValue::Array(items));
                }
                _ => {
                    return Err(SaveMigrationAuditError::new(
                        "MALFORMED_RON",
                        "expected `,` or `]` in RON list",
                    ));
                }
            }
        }
    }

    fn parse_struct_body(
        &mut self,
        close: u8,
        depth: usize,
    ) -> Result<RawValue, SaveMigrationAuditError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(RawValue::Map(map));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(SaveMigrationAuditError::new(
                    "MALFORMED_RON",
                    "expected `:` after field name in RON struct",
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(SaveMigrationAuditError::new(
                    "DUPLICATE_KEY",
                    format!("duplicate field `{key}` in RON struct"),
                ));
            }
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(RawValue::Map(map));
                }
                _ => {
                    return Err(SaveMigrationAuditError::new(
                        "MALFORMED_RON",
                        "expected `,` or `)` in RON struct",
                    ));
                }
            }
        }
    }

    fn parse_map_body(
        &mut self,
        close: u8,
        depth: usize,
    ) -> Result<RawValue, SaveMigrationAuditError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(close) {
                self.pos += 1;
                return Ok(RawValue::Map(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(SaveMigrationAuditError::new(
                    "MALFORMED_RON",
                    "expected `:` after map key in RON map",
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(SaveMigrationAuditError::new(
                    "DUPLICATE_KEY",
                    format!("duplicate key `{key}` in RON map"),
                ));
            }
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b) if b == close => {
                    self.pos += 1;
                    return Ok(RawValue::Map(map));
                }
                _ => {
                    return Err(SaveMigrationAuditError::new(
                        "MALFORMED_RON",
                        "expected `,` or `}` in RON map",
                    ));
                }
            }
        }
    }
}

fn require_u32(
    map: &BTreeMap<String, RawValue>,
    field: &str,
) -> Result<u32, SaveMigrationAuditError> {
    let raw = map
        .get(field)
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("missing required field `{field}`"),
            )
        })?
        .as_u64()
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("field `{field}` must be an unsigned integer"),
            )
        })?;
    u32::try_from(raw).map_err(|_| {
        SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` ({raw}) exceeds u32::MAX"),
        )
    })
}

fn require_u16(
    map: &BTreeMap<String, RawValue>,
    field: &str,
) -> Result<u16, SaveMigrationAuditError> {
    let raw = map
        .get(field)
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("missing required field `{field}`"),
            )
        })?
        .as_u64()
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("field `{field}` must be an unsigned integer"),
            )
        })?;
    u16::try_from(raw).map_err(|_| {
        SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` ({raw}) exceeds u16::MAX"),
        )
    })
}

fn require_bool(
    map: &BTreeMap<String, RawValue>,
    field: &str,
) -> Result<bool, SaveMigrationAuditError> {
    map.get(field)
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("missing required field `{field}`"),
            )
        })?
        .as_bool()
        .ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("field `{field}` must be a boolean"),
            )
        })
}

fn decode_manifest(root: &RawValue) -> Result<MigrationAuditManifest, SaveMigrationAuditError> {
    let Some(root_map) = root.as_map() else {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            "manifest root must be an object or struct",
        ));
    };

    if let Some(schema_val) = root_map.get("schema_version") {
        let ver = schema_val.as_u64().ok_or_else(|| {
            SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `schema_version` must be an unsigned integer",
            )
        })?;
        if ver != u64::from(SAVE_MIGRATION_AUDIT_SCHEMA_VERSION) {
            return Err(SaveMigrationAuditError::new(
                "SCHEMA_VERSION_MISMATCH",
                format!(
                    "unsupported `schema_version` `{ver}` (expected `{SAVE_MIGRATION_AUDIT_SCHEMA_VERSION}`)"
                ),
            ));
        }
    }

    let target_version = require_u32(root_map, "target_version")?;
    let min_supported_version = require_u32(root_map, "min_supported_version")?;
    let max_hop_count = require_u16(root_map, "max_hop_count")?;

    let steps_val = root_map.get("steps").ok_or_else(|| {
        SaveMigrationAuditError::new("SCHEMA_VALIDATION_FAILED", "missing required field `steps`")
    })?;
    let Some(steps_arr) = steps_val.as_array() else {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            "field `steps` must be an array",
        ));
    };
    if steps_arr.len() > MAX_MIGRATION_STEPS {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_LIMIT_EXCEEDED",
            format!("`steps` exceeds maximum count of {MAX_MIGRATION_STEPS}"),
        ));
    }

    let mut steps = Vec::with_capacity(steps_arr.len());
    for (idx, item) in steps_arr.iter().enumerate() {
        let Some(step_map) = item.as_map() else {
            return Err(SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("`steps[{idx}]` must be an object or struct"),
            ));
        };
        let from_version = require_u32(step_map, "from_version")?;
        let to_version = require_u32(step_map, "to_version")?;
        let reversible = require_bool(step_map, "reversible")?;
        let mut lossy_fields = Vec::new();
        if let Some(lossy_val) = step_map.get("lossy_fields") {
            let Some(lossy_arr) = lossy_val.as_array() else {
                return Err(SaveMigrationAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`steps[{idx}].lossy_fields` must be an array of strings"),
                ));
            };
            if lossy_arr.len() > MAX_LOSSY_FIELDS_PER_STEP {
                return Err(SaveMigrationAuditError::new(
                    "SCHEMA_LIMIT_EXCEEDED",
                    format!(
                        "`steps[{idx}].lossy_fields` exceeds maximum count of {MAX_LOSSY_FIELDS_PER_STEP}"
                    ),
                ));
            }
            for (f_idx, f_item) in lossy_arr.iter().enumerate() {
                let Some(field_raw) = f_item.as_str() else {
                    return Err(SaveMigrationAuditError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        format!("`steps[{idx}].lossy_fields[{f_idx}]` must be a string"),
                    ));
                };
                lossy_fields.push(validate_identifier(field_raw, "steps[].lossy_fields[]")?);
            }
        }
        steps.push(MigrationStepSpec {
            from_version,
            to_version,
            reversible,
            lossy_fields,
        });
    }

    let fixtures_val = root_map.get("fixtures").ok_or_else(|| {
        SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            "missing required field `fixtures`",
        )
    })?;
    let Some(fixtures_arr) = fixtures_val.as_array() else {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_VALIDATION_FAILED",
            "field `fixtures` must be an array",
        ));
    };
    if fixtures_arr.len() > MAX_MIGRATION_FIXTURES {
        return Err(SaveMigrationAuditError::new(
            "SCHEMA_LIMIT_EXCEEDED",
            format!("`fixtures` exceeds maximum count of {MAX_MIGRATION_FIXTURES}"),
        ));
    }

    let mut seen_case_ids = BTreeSet::new();
    let mut fixtures = Vec::with_capacity(fixtures_arr.len());
    for (idx, item) in fixtures_arr.iter().enumerate() {
        let Some(case_map) = item.as_map() else {
            return Err(SaveMigrationAuditError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("`fixtures[{idx}]` must be an object or struct"),
            ));
        };
        let case_id_raw = case_map
            .get("case_id")
            .ok_or_else(|| {
                SaveMigrationAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`fixtures[{idx}]` missing required field `case_id`"),
                )
            })?
            .as_str()
            .ok_or_else(|| {
                SaveMigrationAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`fixtures[{idx}].case_id` must be a string"),
                )
            })?;
        let case_id = validate_identifier(case_id_raw, "fixtures[].case_id")?;
        if !seen_case_ids.insert(case_id.clone()) {
            return Err(SaveMigrationAuditError::new(
                "DUPLICATE_CASE_ID",
                format!("duplicate `case_id` `{case_id}` in `fixtures`"),
            ));
        }
        let source_version = require_u32(case_map, "source_version")?;
        let corrupted = require_bool(case_map, "corrupted")?;
        let expected_final_version = match case_map.get("expected_final_version") {
            None | Some(RawValue::Null) => None,
            Some(RawValue::U64(n)) => {
                let parsed = u32::try_from(*n).map_err(|_| {
                    SaveMigrationAuditError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        format!("`fixtures[{idx}].expected_final_version` ({n}) exceeds u32::MAX"),
                    )
                })?;
                Some(parsed)
            }
            Some(_) => {
                return Err(SaveMigrationAuditError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!(
                        "`fixtures[{idx}].expected_final_version` must be an unsigned integer or null"
                    ),
                ));
            }
        };
        let expected_fallback_ok = require_bool(case_map, "expected_fallback_ok")?;
        fixtures.push(SaveFixtureCase {
            case_id,
            source_version,
            corrupted,
            expected_final_version,
            expected_fallback_ok,
        });
    }

    Ok(MigrationAuditManifest {
        target_version,
        min_supported_version,
        max_hop_count,
        steps,
        fixtures,
    })
}

pub fn parse_save_migration_audit_manifest_json(
    raw: &str,
) -> Result<MigrationAuditManifest, SaveMigrationAuditError> {
    if raw.trim().is_empty() {
        return Err(SaveMigrationAuditError::new(
            "EMPTY_INPUT",
            "manifest JSON input is empty",
        ));
    }
    let parsed = ParsedJson::parse(raw).map_err(|err| {
        SaveMigrationAuditError::new("MALFORMED_JSON", format!("failed to parse JSON: {err}"))
    })?;
    let raw_val = RawValue::from_parsed_json(&parsed, 0)?;
    decode_manifest(&raw_val)
}

pub fn parse_save_migration_audit_manifest_ron(
    raw: &str,
) -> Result<MigrationAuditManifest, SaveMigrationAuditError> {
    if raw.trim().is_empty() {
        return Err(SaveMigrationAuditError::new(
            "EMPTY_INPUT",
            "manifest RON input is empty",
        ));
    }
    let mut parser = RonParser::new(raw);
    let raw_val = parser.parse_root()?;
    decode_manifest(&raw_val)
}

pub fn parse_save_migration_audit_manifest_auto(
    raw: &str,
) -> Result<MigrationAuditManifest, SaveMigrationAuditError> {
    let trimmed = raw.trim_start();
    if trimmed.is_empty() {
        return Err(SaveMigrationAuditError::new(
            "EMPTY_INPUT",
            "manifest input is empty",
        ));
    }
    if trimmed.starts_with('{') {
        parse_save_migration_audit_manifest_json(raw)
    } else {
        parse_save_migration_audit_manifest_ron(raw)
    }
}

pub fn load_save_migration_audit_manifest_from_path(
    path: &Path,
    format: SaveMigrationAuditInputFormat,
) -> Result<MigrationAuditManifest, SaveMigrationAuditError> {
    let metadata =
        fs::metadata(path).map_err(|err| classify_io_error("stat manifest file", &err))?;
    if !metadata.is_file() {
        return Err(SaveMigrationAuditError::new(
            "IO_ERROR",
            "manifest path is not a regular file",
        ));
    }
    if metadata.len() > MAX_SAVE_MIGRATION_AUDIT_FILE_BYTES {
        return Err(SaveMigrationAuditError::new(
            "FILE_TOO_LARGE",
            format!(
                "manifest file exceeds maximum size of {MAX_SAVE_MIGRATION_AUDIT_FILE_BYTES} bytes"
            ),
        ));
    }
    let raw_bytes = fs::read(path).map_err(|err| classify_io_error("read manifest file", &err))?;
    let raw_str = String::from_utf8(raw_bytes).map_err(|_| {
        SaveMigrationAuditError::new("INVALID_UTF8", "manifest file is not valid UTF-8")
    })?;

    let effective_format = match format {
        SaveMigrationAuditInputFormat::Json => SaveMigrationAuditInputFormat::Json,
        SaveMigrationAuditInputFormat::Ron => SaveMigrationAuditInputFormat::Ron,
        SaveMigrationAuditInputFormat::Auto => {
            match path.extension().and_then(|ext| ext.to_str()) {
                Some(ext) if ext.eq_ignore_ascii_case("json") => {
                    SaveMigrationAuditInputFormat::Json
                }
                Some(ext) if ext.eq_ignore_ascii_case("ron") => SaveMigrationAuditInputFormat::Ron,
                _ => SaveMigrationAuditInputFormat::Auto,
            }
        }
    };

    match effective_format {
        SaveMigrationAuditInputFormat::Json => parse_save_migration_audit_manifest_json(&raw_str),
        SaveMigrationAuditInputFormat::Ron => parse_save_migration_audit_manifest_ron(&raw_str),
        SaveMigrationAuditInputFormat::Auto => parse_save_migration_audit_manifest_auto(&raw_str),
    }
}

fn classify_io_error(action: &str, err: &std::io::Error) -> SaveMigrationAuditError {
    let reason = match err.kind() {
        ErrorKind::NotFound => "file not found",
        ErrorKind::PermissionDenied => "permission denied",
        ErrorKind::InvalidInput => "invalid path",
        ErrorKind::Interrupted => "operation interrupted",
        _ => "io error",
    };
    SaveMigrationAuditError::new("IO_ERROR", format!("failed to {action}: {reason}"))
}

fn detect_cycles(
    nodes: &BTreeSet<u32>,
    adjacency: &BTreeMap<u32, BTreeMap<u32, MigrationStepSpec>>,
    findings: &mut BTreeSet<MigrationAuditFinding>,
) -> bool {
    let mut color: BTreeMap<u32, u8> = BTreeMap::new();
    let mut cycle_found = false;

    for &start in nodes {
        if color.get(&start).copied().unwrap_or(0) != 0 {
            continue;
        }
        let mut stack: Vec<(u32, Vec<u32>, usize)> = Vec::new();
        let neighbors = adjacency
            .get(&start)
            .map(|m| m.keys().copied().collect::<Vec<u32>>())
            .unwrap_or_default();
        color.insert(start, 1);
        stack.push((start, neighbors, 0));

        while let Some((u, next_list, idx)) = stack.last_mut() {
            let current_u = *u;
            if *idx >= next_list.len() {
                color.insert(current_u, 2);
                stack.pop();
                continue;
            }
            let v = next_list[*idx];
            *idx += 1;
            if current_u == v {
                cycle_found = true;
                continue;
            }
            match color.get(&v).copied().unwrap_or(0) {
                0 => {
                    let v_neighbors = adjacency
                        .get(&v)
                        .map(|m| m.keys().copied().collect::<Vec<u32>>())
                        .unwrap_or_default();
                    color.insert(v, 1);
                    stack.push((v, v_neighbors, 0));
                }
                1 => {
                    cycle_found = true;
                    findings.insert(MigrationAuditFinding {
                        severity: AuditSeverity::Error,
                        code: String::from("MIGRATION_CYCLE_DETECTED"),
                        subject: format!("v{current_u}->v{v}"),
                        detail: format!(
                            "back-edge from version {current_u} to active ancestor version {v} forms a migration cycle"
                        ),
                    });
                }
                _ => {}
            }
        }
    }

    cycle_found
}

fn shortest_path_to_target(
    start: u32,
    target: u32,
    adjacency: &BTreeMap<u32, BTreeMap<u32, MigrationStepSpec>>,
) -> Option<Vec<(u32, u32)>> {
    if start == target {
        return Some(Vec::new());
    }
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
    let mut queue: VecDeque<u32> = VecDeque::new();
    visited.insert(start);
    queue.push_back(start);

    while let Some(u) = queue.pop_front() {
        if let Some(neighbors) = adjacency.get(&u) {
            for &v in neighbors.keys() {
                if !visited.insert(v) {
                    continue;
                }
                parent.insert(v, u);
                if v == target {
                    let mut edges = Vec::new();
                    let mut cur = target;
                    while cur != start {
                        let &prev = parent.get(&cur)?;
                        edges.push((prev, cur));
                        cur = prev;
                    }
                    edges.reverse();
                    return Some(edges);
                }
                queue.push_back(v);
            }
        }
    }
    None
}

#[must_use]
pub fn evaluate_save_migration_audit(
    manifest: &MigrationAuditManifest,
) -> SaveMigrationAuditReport {
    let mut findings_set: BTreeSet<MigrationAuditFinding> = BTreeSet::new();
    let mut has_input_error = false;
    let mut has_graph_violation = false;

    let mut canonical_steps: Vec<MigrationStepSpec> = manifest
        .steps
        .iter()
        .map(|step| {
            let lossy_set: BTreeSet<String> = step.lossy_fields.iter().cloned().collect();
            MigrationStepSpec {
                from_version: step.from_version,
                to_version: step.to_version,
                reversible: step.reversible,
                lossy_fields: lossy_set.into_iter().collect(),
            }
        })
        .collect();
    canonical_steps.sort();

    let mut edge_counts: BTreeMap<(u32, u32), usize> = BTreeMap::new();
    let mut adjacency: BTreeMap<u32, BTreeMap<u32, MigrationStepSpec>> = BTreeMap::new();
    let mut reverse_adj: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut graph_nodes: BTreeSet<u32> = BTreeSet::new();
    let mut cycle_detected = false;

    for step in canonical_steps {
        let edge_key = (step.from_version, step.to_version);
        let count = edge_counts.entry(edge_key).or_insert(0);
        *count += 1;

        graph_nodes.insert(step.from_version);
        graph_nodes.insert(step.to_version);

        if step.from_version == step.to_version {
            cycle_detected = true;
            has_graph_violation = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("MIGRATION_SELF_LOOP"),
                subject: format!("v{}->v{}", step.from_version, step.to_version),
                detail: format!(
                    "migration step from version {} to itself forms a self-loop",
                    step.from_version
                ),
            });
        }

        if step.reversible && !step.lossy_fields.is_empty() {
            has_graph_violation = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("LOSSY_REVERSIBLE_CONTRADICTION"),
                subject: format!("v{}->v{}", step.from_version, step.to_version),
                detail: format!(
                    "step v{}->v{} is marked reversible but declares {} lossy field(s)",
                    step.from_version,
                    step.to_version,
                    step.lossy_fields.len()
                ),
            });
        }

        if !step.reversible && step.lossy_fields.is_empty() {
            has_graph_violation = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("MISSING_FALLBACK_DECLARATION"),
                subject: format!("v{}->v{}", step.from_version, step.to_version),
                detail: format!(
                    "irreversible step v{}->v{} must declare non-empty lossy_fields for fallback audit",
                    step.from_version, step.to_version
                ),
            });
        }

        adjacency
            .entry(step.from_version)
            .or_default()
            .entry(step.to_version)
            .or_insert(step.clone());
        reverse_adj
            .entry(step.to_version)
            .or_default()
            .insert(step.from_version);
    }

    for ((from_v, to_v), count) in &edge_counts {
        if *count > 1 {
            has_graph_violation = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("DUPLICATE_MIGRATION_EDGE"),
                subject: format!("v{from_v}->v{to_v}"),
                detail: format!(
                    "duplicate migration edge v{from_v}->v{to_v} declared {count} times"
                ),
            });
        }
    }

    if detect_cycles(&graph_nodes, &adjacency, &mut findings_set) {
        cycle_detected = true;
        has_graph_violation = true;
    }

    let mut reachable_from_reverse: BTreeSet<u32> = BTreeSet::new();
    let mut rev_queue: VecDeque<u32> = VecDeque::new();
    reachable_from_reverse.insert(manifest.target_version);
    rev_queue.push_back(manifest.target_version);
    while let Some(v) = rev_queue.pop_front() {
        if let Some(preds) = reverse_adj.get(&v) {
            for &p in preds {
                if reachable_from_reverse.insert(p) {
                    rev_queue.push_back(p);
                }
            }
        }
    }

    let mut reachable_versions = Vec::new();
    let mut unreachable_versions = Vec::new();

    if manifest.min_supported_version > manifest.target_version {
        has_graph_violation = true;
        findings_set.insert(MigrationAuditFinding {
            severity: AuditSeverity::Error,
            code: String::from("INVALID_VERSION_RANGE"),
            subject: format!(
                "v{}..=v{}",
                manifest.min_supported_version, manifest.target_version
            ),
            detail: format!(
                "min_supported_version ({}) exceeds target_version ({})",
                manifest.min_supported_version, manifest.target_version
            ),
        });
    } else {
        let span = manifest.target_version - manifest.min_supported_version;
        if span > MAX_VERSION_SPAN {
            has_graph_violation = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("VERSION_SPAN_EXCEEDED"),
                subject: format!(
                    "v{}..=v{}",
                    manifest.min_supported_version, manifest.target_version
                ),
                detail: format!(
                    "version span ({span}) exceeds maximum supported span of {MAX_VERSION_SPAN}"
                ),
            });
        } else {
            for version in manifest.min_supported_version..=manifest.target_version {
                if reachable_from_reverse.contains(&version) {
                    reachable_versions.push(version);
                } else {
                    has_graph_violation = true;
                    unreachable_versions.push(version);
                    findings_set.insert(MigrationAuditFinding {
                        severity: AuditSeverity::Error,
                        code: String::from("UNREACHABLE_VERSION"),
                        subject: format!("v{version}"),
                        detail: format!(
                            "supported version {version} has no directed migration path to target version {}",
                            manifest.target_version
                        ),
                    });
                }
            }
        }
    }

    let mut canonical_fixtures: BTreeMap<String, SaveFixtureCase> = BTreeMap::new();
    for fixture in &manifest.fixtures {
        if canonical_fixtures.contains_key(&fixture.case_id) {
            has_input_error = true;
            findings_set.insert(MigrationAuditFinding {
                severity: AuditSeverity::Error,
                code: String::from("DUPLICATE_CASE_ID"),
                subject: fixture.case_id.clone(),
                detail: format!("duplicate fixture case_id `{}`", fixture.case_id),
            });
        } else {
            canonical_fixtures.insert(fixture.case_id.clone(), fixture.clone());
        }
    }

    let mut passed_fixtures = 0usize;
    let mut failed_fixtures = 0usize;

    for (case_id, fixture) in &canonical_fixtures {
        let mut fixture_failed = false;
        let path_opt =
            shortest_path_to_target(fixture.source_version, manifest.target_version, &adjacency);
        let in_supported_range = fixture.source_version >= manifest.min_supported_version
            && fixture.source_version <= manifest.target_version;

        if fixture.corrupted {
            let path_is_reversible = match &path_opt {
                Some(edges) => edges.iter().all(|(u, v)| {
                    adjacency
                        .get(u)
                        .and_then(|m| m.get(v))
                        .is_some_and(|step| step.reversible)
                }),
                None => false,
            };
            let actual_fallback_ok = in_supported_range && path_is_reversible;
            let actual_final_version = if actual_fallback_ok {
                Some(fixture.source_version)
            } else {
                None
            };

            if actual_fallback_ok != fixture.expected_fallback_ok {
                fixture_failed = true;
                findings_set.insert(MigrationAuditFinding {
                    severity: AuditSeverity::Error,
                    code: String::from("CORRUPTED_FALLBACK_MISMATCH"),
                    subject: case_id.clone(),
                    detail: format!(
                        "corrupted fixture `{case_id}` at v{}: actual fallback_ok={actual_fallback_ok}, expected={}",
                        fixture.source_version, fixture.expected_fallback_ok
                    ),
                });
            }

            if let Some(expected_ver) = fixture.expected_final_version
                && actual_final_version != Some(expected_ver)
            {
                fixture_failed = true;
                findings_set.insert(MigrationAuditFinding {
                    severity: AuditSeverity::Error,
                    code: String::from("CORRUPTED_FINAL_VERSION_MISMATCH"),
                    subject: case_id.clone(),
                    detail: format!(
                        "corrupted fixture `{case_id}` at v{}: actual fallback version={actual_final_version:?}, expected=Some({expected_ver})",
                        fixture.source_version
                    ),
                });
            }
        } else {
            let (actual_final_version, hops_exceeded) = match &path_opt {
                Some(edges) => {
                    if edges.len() > usize::from(manifest.max_hop_count) {
                        (None, Some(edges.len()))
                    } else {
                        (Some(manifest.target_version), None)
                    }
                }
                None => (None, None),
            };

            if let Some(hops) = hops_exceeded {
                fixture_failed = true;
                findings_set.insert(MigrationAuditFinding {
                    severity: AuditSeverity::Error,
                    code: String::from("FIXTURE_MAX_HOP_EXCEEDED"),
                    subject: case_id.clone(),
                    detail: format!(
                        "fixture `{case_id}` from v{} to v{} requires {hops} hops, exceeding max_hop_count={}",
                        fixture.source_version, manifest.target_version, manifest.max_hop_count
                    ),
                });
            }

            if actual_final_version != fixture.expected_final_version {
                fixture_failed = true;
                findings_set.insert(MigrationAuditFinding {
                    severity: AuditSeverity::Error,
                    code: String::from("FIXTURE_VERSION_MISMATCH"),
                    subject: case_id.clone(),
                    detail: format!(
                        "fixture `{case_id}` from v{}: actual final_version={actual_final_version:?}, expected={:?}",
                        fixture.source_version, fixture.expected_final_version
                    ),
                });
            }
        }

        if fixture_failed {
            failed_fixtures += 1;
        } else {
            passed_fixtures += 1;
        }
    }

    let exit_enum = if has_input_error {
        SaveMigrationAuditExitCode::InvalidInput
    } else if has_graph_violation {
        SaveMigrationAuditExitCode::GraphViolation
    } else if failed_fixtures > 0 {
        SaveMigrationAuditExitCode::FixtureFailed
    } else {
        SaveMigrationAuditExitCode::Passed
    };

    let findings: Vec<MigrationAuditFinding> = findings_set.into_iter().collect();

    let mut report = SaveMigrationAuditReport {
        schema_version: SAVE_MIGRATION_AUDIT_SCHEMA_VERSION,
        target_version: manifest.target_version,
        reachable_versions,
        unreachable_versions,
        cycle_detected,
        passed_fixtures,
        failed_fixtures,
        findings,
        exit_code: exit_enum.as_i32(),
        report_hash: String::new(),
    };
    report.report_hash = compute_report_hash(&report);
    report
}

pub fn evaluate_save_migration_audit_path(
    path: &Path,
    format: SaveMigrationAuditInputFormat,
) -> Result<SaveMigrationAuditReport, SaveMigrationAuditError> {
    let manifest = load_save_migration_audit_manifest_from_path(path, format)?;
    Ok(evaluate_save_migration_audit(&manifest))
}

fn compute_report_hash(report: &SaveMigrationAuditReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN);
    hasher.write_u64(u64::from(report.schema_version));
    hasher.write_u64(u64::from(report.target_version));
    hasher.write_u64(report.reachable_versions.len() as u64);
    for &v in &report.reachable_versions {
        hasher.write_u64(u64::from(v));
    }
    hasher.write_u64(report.unreachable_versions.len() as u64);
    for &v in &report.unreachable_versions {
        hasher.write_u64(u64::from(v));
    }
    hasher.write_bytes(&[u8::from(report.cycle_detected)]);
    hasher.write_u64(report.passed_fixtures as u64);
    hasher.write_u64(report.failed_fixtures as u64);
    hasher.write_u64(report.findings.len() as u64);
    for finding in &report.findings {
        hasher.write_str(finding.severity.as_str());
        hasher.write_str(&finding.code);
        hasher.write_str(&finding.subject);
        hasher.write_str(&finding.detail);
    }
    hasher.write_u64(report.exit_code as u64);
    hash_to_hex(&hasher.finalize())
}

fn format_error_output(
    err: &SaveMigrationAuditError,
    format: SaveMigrationAuditOutputFormat,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(SAVE_MIGRATION_AUDIT_REPORT_HASH_DOMAIN);
    hasher.write_str("error");
    hasher.write_str(err.code);
    hasher.write_u64(u64::from(EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT));
    hasher.write_str(&err.message);
    let report_hash = hash_to_hex(&hasher.finalize());

    match format {
        SaveMigrationAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("save-migration-audit")),
            ("error_code", JsonValue::string(err.code)),
            (
                "exit_code",
                JsonValue::U64(u64::from(EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT)),
            ),
            ("message", JsonValue::string(err.message.as_str())),
            ("report_hash", JsonValue::string(report_hash.as_str())),
            (
                "schema_version",
                JsonValue::U64(u64::from(SAVE_MIGRATION_AUDIT_SCHEMA_VERSION)),
            ),
            ("status", JsonValue::string("error")),
        ])
        .to_pretty_string(),
        SaveMigrationAuditOutputFormat::Text | SaveMigrationAuditOutputFormat::Markdown => {
            format!(
                "save-migration-audit: status=error exit_code={EXIT_SAVE_MIGRATION_AUDIT_INVALID_INPUT} error_code={} message={} report_hash={report_hash}",
                err.code, err.message
            )
        }
    }
}

fn write_output_file(path: &Path, content: &str) -> Result<(), SaveMigrationAuditError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| classify_io_error("create output directory", &err))?;
    }
    let mut payload = String::with_capacity(content.len() + 1);
    payload.push_str(content);
    if !payload.ends_with('\n') {
        payload.push('\n');
    }
    fs::write(path, payload.as_bytes())
        .map_err(|err| classify_io_error("write output report", &err))
}

pub(crate) fn run_save_migration_audit(args: &[String]) -> Result<String, HubError> {
    let mut output_format = SaveMigrationAuditOutputFormat::Json;
    let mut input_format = SaveMigrationAuditInputFormat::Auto;
    let mut manifest_path: Option<String> = None;
    let mut output_path: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(save_migration_audit_usage_text()),
            "--json" => {
                output_format = SaveMigrationAuditOutputFormat::Json;
                idx += 1;
            }
            "--markdown" => {
                output_format = SaveMigrationAuditOutputFormat::Markdown;
                idx += 1;
            }
            "--format" => {
                let Some(val) = args.get(idx + 1) else {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "missing value for `--format`",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                };
                match SaveMigrationAuditOutputFormat::parse(val) {
                    Ok(parsed_fmt) => output_format = parsed_fmt,
                    Err(msg) => {
                        let err = SaveMigrationAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::SaveMigrationAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 2;
            }
            other if other.starts_with("--format=") => {
                let val = &other["--format=".len()..];
                match SaveMigrationAuditOutputFormat::parse(val) {
                    Ok(parsed_fmt) => output_format = parsed_fmt,
                    Err(msg) => {
                        let err = SaveMigrationAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::SaveMigrationAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 1;
            }
            "--input-format" => {
                let Some(val) = args.get(idx + 1) else {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "missing value for `--input-format`",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                };
                match SaveMigrationAuditInputFormat::parse(val) {
                    Ok(parsed_fmt) => input_format = parsed_fmt,
                    Err(msg) => {
                        let err = SaveMigrationAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::SaveMigrationAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 2;
            }
            other if other.starts_with("--input-format=") => {
                let val = &other["--input-format=".len()..];
                match SaveMigrationAuditInputFormat::parse(val) {
                    Ok(parsed_fmt) => input_format = parsed_fmt,
                    Err(msg) => {
                        let err = SaveMigrationAuditError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::SaveMigrationAuditInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 1;
            }
            "--output" | "--out" => {
                let Some(val) = args.get(idx + 1) else {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        format!("missing value for `{arg}`"),
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                };
                if val.trim().is_empty() || val.contains('\0') {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "output path must not be empty or contain NUL bytes",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                }
                output_path = Some(val.clone());
                idx += 2;
            }
            other if other.starts_with("--output=") || other.starts_with("--out=") => {
                let val = other
                    .strip_prefix("--output=")
                    .or_else(|| other.strip_prefix("--out="))
                    .unwrap_or("");
                if val.trim().is_empty() || val.contains('\0') {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "output path must not be empty or contain NUL bytes",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                }
                output_path = Some(val.to_owned());
                idx += 1;
            }
            other if other.starts_with('-') => {
                let err = SaveMigrationAuditError::new(
                    "INVALID_ARGUMENTS",
                    format!("unknown option `{other}`"),
                );
                return Err(HubError::SaveMigrationAuditInvalidInput {
                    code: err.code,
                    report: format_error_output(&err, output_format),
                });
            }
            positional => {
                if manifest_path.is_some() {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "unexpected extra positional argument",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                }
                if positional.trim().is_empty() || positional.contains('\0') {
                    let err = SaveMigrationAuditError::new(
                        "INVALID_ARGUMENTS",
                        "manifest path must not be empty or contain NUL bytes",
                    );
                    return Err(HubError::SaveMigrationAuditInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                }
                manifest_path = Some(positional.to_owned());
                idx += 1;
            }
        }
    }

    let Some(path_str) = manifest_path else {
        let err = SaveMigrationAuditError::new(
            "INVALID_ARGUMENTS",
            "missing required `<manifest_path>` argument",
        );
        return Err(HubError::SaveMigrationAuditInvalidInput {
            code: err.code,
            report: format_error_output(&err, output_format),
        });
    };

    let report = match evaluate_save_migration_audit_path(Path::new(&path_str), input_format) {
        Ok(report) => report,
        Err(err) => {
            return Err(HubError::SaveMigrationAuditInvalidInput {
                code: err.code,
                report: format_error_output(&err, output_format),
            });
        }
    };

    let rendered = report.render(output_format);
    if let Some(out_str) = output_path
        && let Err(err) = write_output_file(Path::new(&out_str), &rendered)
    {
        return Err(HubError::SaveMigrationAuditInvalidInput {
            code: err.code,
            report: format_error_output(&err, output_format),
        });
    }

    match report.exit_code {
        0 => Ok(rendered),
        192 => Err(HubError::SaveMigrationAuditInvalidInput {
            code: "SAVE_MIGRATION_AUDIT_INVALID_INPUT",
            report: rendered,
        }),
        193 => Err(HubError::SaveMigrationAuditGraphViolation {
            code: "SAVE_MIGRATION_AUDIT_GRAPH_VIOLATION",
            report: rendered,
        }),
        _ => Err(HubError::SaveMigrationAuditFixtureFailed {
            code: "SAVE_MIGRATION_AUDIT_FIXTURE_FAILED",
            report: rendered,
        }),
    }
}
