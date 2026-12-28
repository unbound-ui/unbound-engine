use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::i18n_cli::extract_placeholders;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_I18N_GATE_INVALID_INPUT, EXIT_MOD_I18N_GATE_PASSED, EXIT_MOD_I18N_GATE_VIOLATION,
    HubError,
};

pub const MOD_I18N_GATE_SCHEMA_VERSION: &str = "unbound.hub.mod_i18n_coverage_cli.v1";
pub const MOD_I18N_GATE_REPORT_HASH_DOMAIN: &str = "unbound.hub.mod_i18n_coverage_cli.v1";
pub const MAX_MOD_I18N_GATE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MOD_I18N_GATE_COVERAGE_PERMILLE: u32 = 1000;
pub const MAX_MOD_I18N_GATE_LOCALES: usize = 256;
pub const MAX_MOD_I18N_GATE_KEYS: usize = 65_536;
pub const MAX_MOD_I18N_GATE_MODS: usize = 1_024;
pub const MAX_MOD_I18N_GATE_RESERVED_PREFIXES: usize = 1_024;
pub const MAX_MOD_I18N_GATE_PARSE_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nGateExitCode {
    Passed,
    Violation,
    InvalidInput,
}

impl ModI18nGateExitCode {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Passed => EXIT_MOD_I18N_GATE_PASSED,
            Self::Violation => EXIT_MOD_I18N_GATE_VIOLATION,
            Self::InvalidInput => EXIT_MOD_I18N_GATE_INVALID_INPUT,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Violation => "violation",
            Self::InvalidInput => "invalid_input",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModI18nGateOutputFormat {
    #[default]
    Json,
    Text,
    Markdown,
}

impl ModI18nGateOutputFormat {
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
pub enum ModI18nGateInputFormat {
    #[default]
    Auto,
    Json,
    Ron,
}

impl ModI18nGateInputFormat {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModI18nGateViolationKind {
    MissingKey,
    PlaceholderMismatch,
    ReservedKeyCollision,
    RawKeyLeak,
}

impl ModI18nGateViolationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingKey => "missing_key",
            Self::PlaceholderMismatch => "placeholder_mismatch",
            Self::ReservedKeyCollision => "reserved_key_collision",
            Self::RawKeyLeak => "raw_key_leak",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nOverlayPack {
    pub mod_id: String,
    pub locales: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nGateInput {
    pub schema_version: String,
    pub base_locale: String,
    pub baseline_locales: BTreeMap<String, BTreeMap<String, String>>,
    pub mod_packs: BTreeMap<String, ModI18nOverlayPack>,
    pub min_coverage_permille: u32,
    pub reserved_key_prefixes: BTreeSet<String>,
    pub target_locales: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModI18nGateFinding {
    pub mod_id: String,
    pub locale: String,
    pub key: String,
    pub kind: ModI18nGateViolationKind,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nLocaleCoverage {
    pub locale: String,
    pub total_keys: usize,
    pub translated_keys: usize,
    pub missing_keys: usize,
    pub coverage_permille: u32,
    pub meets_threshold: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nGateError {
    pub code: &'static str,
    pub message: String,
}

impl ModI18nGateError {
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    #[must_use]
    pub const fn exit_code(&self) -> ModI18nGateExitCode {
        ModI18nGateExitCode::InvalidInput
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModI18nGateReport {
    pub schema_version: String,
    pub exit_code: ModI18nGateExitCode,
    pub status: String,
    pub base_locale: String,
    pub min_coverage_permille: u32,
    pub baseline_key_count: usize,
    pub mod_count: usize,
    pub locale_coverages: BTreeMap<String, ModI18nLocaleCoverage>,
    pub finding_counts: BTreeMap<String, usize>,
    pub total_findings: usize,
    pub findings: Vec<ModI18nGateFinding>,
    pub report_hash: String,
}

impl ModI18nGateReport {
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let mut coverage_map = BTreeMap::new();
        for (locale, cov) in &self.locale_coverages {
            coverage_map.insert(
                locale.clone(),
                JsonValue::object([
                    (
                        "coverage_permille",
                        JsonValue::U64(u64::from(cov.coverage_permille)),
                    ),
                    ("locale", JsonValue::string(cov.locale.as_str())),
                    ("meets_threshold", JsonValue::Bool(cov.meets_threshold)),
                    ("missing_keys", JsonValue::usize(cov.missing_keys)),
                    ("total_keys", JsonValue::usize(cov.total_keys)),
                    ("translated_keys", JsonValue::usize(cov.translated_keys)),
                ]),
            );
        }

        let mut counts_map = BTreeMap::new();
        for (kind, count) in &self.finding_counts {
            counts_map.insert(kind.clone(), JsonValue::usize(*count));
        }

        let findings_json = JsonValue::Array(
            self.findings
                .iter()
                .map(|finding| {
                    JsonValue::object([
                        ("detail", JsonValue::string(finding.detail.as_str())),
                        ("key", JsonValue::string(finding.key.as_str())),
                        ("kind", JsonValue::string(finding.kind.as_str())),
                        ("locale", JsonValue::string(finding.locale.as_str())),
                        ("mod_id", JsonValue::string(finding.mod_id.as_str())),
                    ])
                })
                .collect(),
        );

        let root = JsonValue::object([
            ("base_locale", JsonValue::string(self.base_locale.as_str())),
            (
                "baseline_key_count",
                JsonValue::usize(self.baseline_key_count),
            ),
            ("command", JsonValue::string("mod-i18n-gate")),
            (
                "exit_code",
                JsonValue::U64(u64::from(self.exit_code.code())),
            ),
            ("finding_counts", JsonValue::Object(counts_map)),
            ("findings", findings_json),
            ("locale_coverages", JsonValue::Object(coverage_map)),
            (
                "min_coverage_permille",
                JsonValue::U64(u64::from(self.min_coverage_permille)),
            ),
            ("mod_count", JsonValue::usize(self.mod_count)),
            ("report_hash", JsonValue::string(self.report_hash.as_str())),
            (
                "schema_version",
                JsonValue::string(self.schema_version.as_str()),
            ),
            ("status", JsonValue::string(self.status.as_str())),
            ("total_findings", JsonValue::usize(self.total_findings)),
        ]);
        root.to_pretty_string()
    }

    #[must_use]
    pub fn to_text_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "mod-i18n-gate: status={} exit_code={} base_locale={} baseline_keys={} mods={} min_coverage_permille={} findings={} report_hash={}",
            self.status,
            self.exit_code.code(),
            self.base_locale,
            self.baseline_key_count,
            self.mod_count,
            self.min_coverage_permille,
            self.total_findings,
            self.report_hash
        );
        for cov in self.locale_coverages.values() {
            let _ = writeln!(
                out,
                "  locale: {} translated={}/{} missing={} coverage_permille={} meets_threshold={}",
                cov.locale,
                cov.translated_keys,
                cov.total_keys,
                cov.missing_keys,
                cov.coverage_permille,
                cov.meets_threshold
            );
        }
        for finding in &self.findings {
            let _ = writeln!(
                out,
                "  finding: kind={} mod_id={} locale={} key={} detail={}",
                finding.kind.as_str(),
                finding.mod_id,
                finding.locale,
                finding.key,
                finding.detail
            );
        }
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn to_markdown_string(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# Mod I18n Coverage & Fallback Gate Report");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Status**: `{}`", self.status);
        let _ = writeln!(out, "- **Exit Code**: `{}`", self.exit_code.code());
        let _ = writeln!(out, "- **Base Locale**: `{}`", self.base_locale);
        let _ = writeln!(out, "- **Baseline Keys**: {}", self.baseline_key_count);
        let _ = writeln!(out, "- **Mods Audited**: {}", self.mod_count);
        let _ = writeln!(
            out,
            "- **Min Coverage Permille**: {}",
            self.min_coverage_permille
        );
        let _ = writeln!(out, "- **Total Findings**: {}", self.total_findings);
        let _ = writeln!(out, "- **Report Hash**: `{}`", self.report_hash);
        if !self.locale_coverages.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Locale Coverage");
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "| Locale | Translated | Total | Missing | Permille | Pass |"
            );
            let _ = writeln!(out, "| --- | ---: | ---: | ---: | ---: | --- |");
            for cov in self.locale_coverages.values() {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} | {} | {} |",
                    cov.locale,
                    cov.translated_keys,
                    cov.total_keys,
                    cov.missing_keys,
                    cov.coverage_permille,
                    cov.meets_threshold
                );
            }
        }
        out.trim_end_matches('\n').to_owned()
    }

    #[must_use]
    pub fn render(&self, format: ModI18nGateOutputFormat) -> String {
        match format {
            ModI18nGateOutputFormat::Json => self.to_json_string(),
            ModI18nGateOutputFormat::Text => self.to_text_string(),
            ModI18nGateOutputFormat::Markdown => self.to_markdown_string(),
        }
    }
}

#[must_use]
pub fn mod_i18n_gate_usage_text() -> String {
    [
        "usage: unbound-engine-hub mod-i18n-gate <manifest_path> [--input-format auto|json|ron] [--format json|text|markdown] [--json] [--markdown]",
        "",
        "Exit codes:",
        "  189  Gate passed (all locales meet coverage threshold, zero placeholder/reserved/raw-key violations)",
        "  190  Gate violation (coverage below threshold, placeholder mismatch, reserved key collision, or raw key leak)",
        "  191  Invalid input, malformed JSON/RON, schema validation error, threshold > 1000, or IO error",
    ]
    .join("\n")
}

fn validate_identifier(raw: &str, field: &str) -> Result<String, ModI18nGateError> {
    if raw.trim().is_empty() {
        return Err(ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must be a non-empty string"),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must not contain control characters"),
        ));
    }
    Ok(raw.to_owned())
}

fn validate_translation_text(raw: &str, field: &str) -> Result<String, ModI18nGateError> {
    if raw.contains('\0') {
        return Err(ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field}` must not contain NUL bytes"),
        ));
    }
    Ok(raw.to_owned())
}

#[derive(Debug, Clone)]
enum RawValue {
    String(String),
    U64(u64),
    Array(Vec<RawValue>),
    Map(BTreeMap<String, RawValue>),
}

impl RawValue {
    fn from_parsed_json(value: &ParsedJson, depth: usize) -> Result<Self, ModI18nGateError> {
        if depth > MAX_MOD_I18N_GATE_PARSE_DEPTH {
            return Err(ModI18nGateError::new(
                "PARSE_DEPTH_EXCEEDED",
                format!("input nesting depth exceeds limit of {MAX_MOD_I18N_GATE_PARSE_DEPTH}"),
            ));
        }
        match value {
            ParsedJson::String(s) => Ok(Self::String(s.clone())),
            ParsedJson::Number(raw_num) => {
                let parsed_u64 = raw_num.parse::<u64>().map_err(|_| {
                    ModI18nGateError::new(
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
            ParsedJson::Null | ParsedJson::Bool(_) => Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "unexpected null or boolean value in manifest",
            )),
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
            Self::U64(n) => Some(*n),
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

    fn skip_ws_and_comments(&mut self) -> Result<(), ModI18nGateError> {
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
                    return Err(ModI18nGateError::new(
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

    fn parse_root(&mut self) -> Result<RawValue, ModI18nGateError> {
        self.skip_ws_and_comments()?;
        let val = self.parse_value(0)?;
        self.skip_ws_and_comments()?;
        if self.pos < self.bytes.len() {
            return Err(ModI18nGateError::new(
                "MALFORMED_RON",
                "unexpected trailing tokens in RON input",
            ));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawValue, ModI18nGateError> {
        if depth > MAX_MOD_I18N_GATE_PARSE_DEPTH {
            return Err(ModI18nGateError::new(
                "PARSE_DEPTH_EXCEEDED",
                format!("RON nesting depth exceeds limit of {MAX_MOD_I18N_GATE_PARSE_DEPTH}"),
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(ModI18nGateError::new(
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
            b'-' => Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "negative integers are not allowed in manifest",
            )),
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let _ident = self.parse_ident()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b'(') {
                    self.parse_struct_body(b')', depth + 1)
                } else {
                    Err(ModI18nGateError::new(
                        "MALFORMED_RON",
                        "unexpected bare identifier in RON value position",
                    ))
                }
            }
            _ => Err(ModI18nGateError::new(
                "MALFORMED_RON",
                format!("unexpected character `{}` in RON input", b as char),
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, ModI18nGateError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(ModI18nGateError::new(
                "MALFORMED_RON",
                "expected identifier in RON input",
            ));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| {
            ModI18nGateError::new("INVALID_UTF8", "invalid UTF-8 in RON identifier")
        })?;
        Ok(slice.to_owned())
    }

    fn parse_string(&mut self) -> Result<String, ModI18nGateError> {
        if self.peek() != Some(b'"') {
            return Err(ModI18nGateError::new(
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
                    return Err(ModI18nGateError::new(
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
                            return Err(ModI18nGateError::new(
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
                            return Err(ModI18nGateError::new(
                                "MALFORMED_RON",
                                "unterminated `\\u{...}` escape in RON string",
                            ));
                        }
                        let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos]).map_err(
                            |_| ModI18nGateError::new("MALFORMED_RON", "invalid unicode escape"),
                        )?;
                        self.pos += 1;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| {
                            ModI18nGateError::new("MALFORMED_RON", "invalid hex in unicode escape")
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            ModI18nGateError::new(
                                "MALFORMED_RON",
                                "invalid scalar value in unicode escape",
                            )
                        })?;
                        out.push(ch);
                    }
                    _ => {
                        return Err(ModI18nGateError::new(
                            "MALFORMED_RON",
                            "unsupported escape sequence in RON string",
                        ));
                    }
                }
                continue;
            }
            let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                ModI18nGateError::new("INVALID_UTF8", "invalid UTF-8 in RON string")
            })?;
            let Some(ch) = rest.chars().next() else {
                break;
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(ModI18nGateError::new(
            "MALFORMED_RON",
            "unterminated string literal in RON input",
        ))
    }

    fn parse_u64(&mut self) -> Result<u64, ModI18nGateError> {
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
            return Err(ModI18nGateError::new(
                "MALFORMED_RON",
                "expected unsigned integer in RON input",
            ));
        }
        digits.parse::<u64>().map_err(|_| {
            ModI18nGateError::new("MALFORMED_RON", "unsigned integer overflow in RON input")
        })
    }

    fn parse_array(&mut self, depth: usize) -> Result<RawValue, ModI18nGateError> {
        self.pos += 1; // '['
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
                    return Err(ModI18nGateError::new(
                        "MALFORMED_RON",
                        "expected `,` or `]` in RON list",
                    ));
                }
            }
        }
    }

    fn parse_struct_body(&mut self, close: u8, depth: usize) -> Result<RawValue, ModI18nGateError> {
        self.pos += 1; // '('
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
                return Err(ModI18nGateError::new(
                    "MALFORMED_RON",
                    "expected `:` after field name in RON struct",
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(ModI18nGateError::new(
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
                    return Err(ModI18nGateError::new(
                        "MALFORMED_RON",
                        "expected `,` or `)` in RON struct",
                    ));
                }
            }
        }
    }

    fn parse_map_body(&mut self, close: u8, depth: usize) -> Result<RawValue, ModI18nGateError> {
        self.pos += 1; // '{'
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
                return Err(ModI18nGateError::new(
                    "MALFORMED_RON",
                    "expected `:` after map key in RON map",
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(ModI18nGateError::new(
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
                    return Err(ModI18nGateError::new(
                        "MALFORMED_RON",
                        "expected `,` or `}` in RON map",
                    ));
                }
            }
        }
    }
}

fn parse_locale_entries_map(
    raw: &RawValue,
    field_name: &str,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, ModI18nGateError> {
    let Some(locales_map) = raw.as_map() else {
        return Err(ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            format!("field `{field_name}` must be an object/map"),
        ));
    };
    if locales_map.len() > MAX_MOD_I18N_GATE_LOCALES {
        return Err(ModI18nGateError::new(
            "SCHEMA_LIMIT_EXCEEDED",
            format!("`{field_name}` exceeds maximum locale count of {MAX_MOD_I18N_GATE_LOCALES}"),
        ));
    }
    let mut out = BTreeMap::new();
    for (locale_raw, entries_val) in locales_map {
        let locale = validate_identifier(locale_raw, field_name)?;
        let Some(entries_map) = entries_val.as_map() else {
            return Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                format!("`{field_name}.{locale}` must be an object/map of key -> text"),
            ));
        };
        if entries_map.len() > MAX_MOD_I18N_GATE_KEYS {
            return Err(ModI18nGateError::new(
                "SCHEMA_LIMIT_EXCEEDED",
                format!(
                    "`{field_name}.{locale}` exceeds maximum key count of {MAX_MOD_I18N_GATE_KEYS}"
                ),
            ));
        }
        let mut entries = BTreeMap::new();
        for (key_raw, text_val) in entries_map {
            let key = validate_identifier(key_raw, "locale_key")?;
            let Some(text_raw) = text_val.as_str() else {
                return Err(ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`{field_name}.{locale}.{key}` must be a string"),
                ));
            };
            let text = validate_translation_text(text_raw, "translation_text")?;
            entries.insert(key, text);
        }
        out.insert(locale, entries);
    }
    Ok(out)
}

fn decode_gate_input(root: &RawValue) -> Result<ModI18nGateInput, ModI18nGateError> {
    let Some(root_map) = root.as_map() else {
        return Err(ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            "manifest root must be an object or struct",
        ));
    };

    let schema_version = root_map
        .get("schema_version")
        .ok_or_else(|| {
            ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "missing required field `schema_version`",
            )
        })?
        .as_str()
        .ok_or_else(|| {
            ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `schema_version` must be a string",
            )
        })?;

    if schema_version != MOD_I18N_GATE_SCHEMA_VERSION {
        return Err(ModI18nGateError::new(
            "SCHEMA_VERSION_MISMATCH",
            format!(
                "unsupported `schema_version` `{schema_version}` (expected `{MOD_I18N_GATE_SCHEMA_VERSION}`)"
            ),
        ));
    }

    let baseline_val = root_map.get("baseline_locales").ok_or_else(|| {
        ModI18nGateError::new(
            "SCHEMA_VALIDATION_FAILED",
            "missing required field `baseline_locales`",
        )
    })?;
    let baseline_locales = parse_locale_entries_map(baseline_val, "baseline_locales")?;
    if baseline_locales.is_empty() {
        return Err(ModI18nGateError::new(
            "EMPTY_BASELINE_KEYS",
            "`baseline_locales` must contain at least one locale with baseline keys",
        ));
    }

    let base_locale = match root_map.get("base_locale") {
        Some(val) => {
            let raw_loc = val.as_str().ok_or_else(|| {
                ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    "field `base_locale` must be a string",
                )
            })?;
            let loc = validate_identifier(raw_loc, "base_locale")?;
            if !baseline_locales.contains_key(&loc) {
                return Err(ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`base_locale` `{loc}` is not present in `baseline_locales`"),
                ));
            }
            loc
        }
        None => {
            if baseline_locales.contains_key("en-US") {
                String::from("en-US")
            } else {
                baseline_locales.keys().next().cloned().ok_or_else(|| {
                    ModI18nGateError::new(
                        "EMPTY_BASELINE_KEYS",
                        "`baseline_locales` must contain at least one locale",
                    )
                })?
            }
        }
    };

    let has_any_baseline_key = baseline_locales.values().any(|entries| !entries.is_empty());
    if !has_any_baseline_key {
        return Err(ModI18nGateError::new(
            "EMPTY_BASELINE_KEYS",
            "baseline key set must not be empty",
        ));
    }

    let min_coverage_u64 = match root_map.get("min_coverage_permille") {
        Some(val) => val.as_u64().ok_or_else(|| {
            ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `min_coverage_permille` must be an unsigned integer",
            )
        })?,
        None => u64::from(MAX_MOD_I18N_GATE_COVERAGE_PERMILLE),
    };
    if min_coverage_u64 > u64::from(MAX_MOD_I18N_GATE_COVERAGE_PERMILLE) {
        return Err(ModI18nGateError::new(
            "THRESHOLD_OUT_OF_RANGE",
            format!(
                "`min_coverage_permille` ({min_coverage_u64}) exceeds maximum allowed value of {MAX_MOD_I18N_GATE_COVERAGE_PERMILLE}"
            ),
        ));
    }
    #[allow(clippy::cast_possible_truncation)]
    let min_coverage_permille = min_coverage_u64 as u32;

    let mut reserved_key_prefixes = BTreeSet::new();
    if let Some(reserved_val) = root_map.get("reserved_key_prefixes") {
        let Some(arr) = reserved_val.as_array() else {
            return Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `reserved_key_prefixes` must be an array of strings",
            ));
        };
        if arr.len() > MAX_MOD_I18N_GATE_RESERVED_PREFIXES {
            return Err(ModI18nGateError::new(
                "SCHEMA_LIMIT_EXCEEDED",
                format!(
                    "`reserved_key_prefixes` exceeds maximum count of {MAX_MOD_I18N_GATE_RESERVED_PREFIXES}"
                ),
            ));
        }
        for (idx, item) in arr.iter().enumerate() {
            let Some(prefix_raw) = item.as_str() else {
                return Err(ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`reserved_key_prefixes[{idx}]` must be a string"),
                ));
            };
            let prefix = validate_identifier(prefix_raw, "reserved_key_prefixes[]")?;
            reserved_key_prefixes.insert(prefix);
        }
    }

    let mut target_locales = BTreeSet::new();
    if let Some(target_val) = root_map.get("target_locales") {
        let Some(arr) = target_val.as_array() else {
            return Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `target_locales` must be an array of strings",
            ));
        };
        if arr.len() > MAX_MOD_I18N_GATE_LOCALES {
            return Err(ModI18nGateError::new(
                "SCHEMA_LIMIT_EXCEEDED",
                format!("`target_locales` exceeds maximum count of {MAX_MOD_I18N_GATE_LOCALES}"),
            ));
        }
        for (idx, item) in arr.iter().enumerate() {
            let Some(loc_raw) = item.as_str() else {
                return Err(ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`target_locales[{idx}]` must be a string"),
                ));
            };
            let loc = validate_identifier(loc_raw, "target_locales[]")?;
            target_locales.insert(loc);
        }
    }

    let mut mod_packs = BTreeMap::new();
    if let Some(mods_val) = root_map.get("mod_packs") {
        let Some(arr) = mods_val.as_array() else {
            return Err(ModI18nGateError::new(
                "SCHEMA_VALIDATION_FAILED",
                "field `mod_packs` must be an array",
            ));
        };
        if arr.len() > MAX_MOD_I18N_GATE_MODS {
            return Err(ModI18nGateError::new(
                "SCHEMA_LIMIT_EXCEEDED",
                format!("`mod_packs` exceeds maximum count of {MAX_MOD_I18N_GATE_MODS}"),
            ));
        }
        for (idx, item) in arr.iter().enumerate() {
            let Some(obj) = item.as_map() else {
                return Err(ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`mod_packs[{idx}]` must be an object or struct"),
                ));
            };
            let mod_id_raw = obj
                .get("mod_id")
                .ok_or_else(|| {
                    ModI18nGateError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        format!("`mod_packs[{idx}]` missing required field `mod_id`"),
                    )
                })?
                .as_str()
                .ok_or_else(|| {
                    ModI18nGateError::new(
                        "SCHEMA_VALIDATION_FAILED",
                        format!("`mod_packs[{idx}].mod_id` must be a string"),
                    )
                })?;
            let mod_id = validate_identifier(mod_id_raw, "mod_packs[].mod_id")?;
            if mod_packs.contains_key(&mod_id) {
                return Err(ModI18nGateError::new(
                    "DUPLICATE_MOD_ID",
                    format!("duplicate `mod_id` `{mod_id}` in `mod_packs`"),
                ));
            }
            let locales_val = obj.get("locales").ok_or_else(|| {
                ModI18nGateError::new(
                    "SCHEMA_VALIDATION_FAILED",
                    format!("`mod_packs[{idx}]` missing required field `locales`"),
                )
            })?;
            let locales = parse_locale_entries_map(locales_val, "mod_packs[].locales")?;
            mod_packs.insert(mod_id.clone(), ModI18nOverlayPack { mod_id, locales });
        }
    }

    Ok(ModI18nGateInput {
        schema_version: schema_version.to_owned(),
        base_locale,
        baseline_locales,
        mod_packs,
        min_coverage_permille,
        reserved_key_prefixes,
        target_locales,
    })
}

pub fn parse_mod_i18n_gate_input_json(raw: &str) -> Result<ModI18nGateInput, ModI18nGateError> {
    if raw.trim().is_empty() {
        return Err(ModI18nGateError::new(
            "EMPTY_INPUT",
            "manifest JSON input is empty",
        ));
    }
    let parsed = ParsedJson::parse(raw).map_err(|err| {
        ModI18nGateError::new("MALFORMED_JSON", format!("failed to parse JSON: {err}"))
    })?;
    let raw_val = RawValue::from_parsed_json(&parsed, 0)?;
    decode_gate_input(&raw_val)
}

pub fn parse_mod_i18n_gate_input_ron(raw: &str) -> Result<ModI18nGateInput, ModI18nGateError> {
    if raw.trim().is_empty() {
        return Err(ModI18nGateError::new(
            "EMPTY_INPUT",
            "manifest RON input is empty",
        ));
    }
    let mut parser = RonParser::new(raw);
    let raw_val = parser.parse_root()?;
    decode_gate_input(&raw_val)
}

pub fn parse_mod_i18n_gate_input_auto(raw: &str) -> Result<ModI18nGateInput, ModI18nGateError> {
    let trimmed = raw.trim_start();
    if trimmed.is_empty() {
        return Err(ModI18nGateError::new(
            "EMPTY_INPUT",
            "manifest input is empty",
        ));
    }
    if trimmed.starts_with('{') {
        parse_mod_i18n_gate_input_json(raw)
    } else {
        parse_mod_i18n_gate_input_ron(raw)
    }
}

pub fn load_mod_i18n_gate_input_from_path(
    path: &Path,
    format: ModI18nGateInputFormat,
) -> Result<ModI18nGateInput, ModI18nGateError> {
    let metadata =
        fs::metadata(path).map_err(|err| classify_io_error("stat manifest file", &err))?;
    if !metadata.is_file() {
        return Err(ModI18nGateError::new(
            "IO_ERROR",
            "manifest path is not a regular file",
        ));
    }
    if metadata.len() > MAX_MOD_I18N_GATE_FILE_BYTES {
        return Err(ModI18nGateError::new(
            "FILE_TOO_LARGE",
            format!("manifest file exceeds maximum size of {MAX_MOD_I18N_GATE_FILE_BYTES} bytes"),
        ));
    }
    let raw_bytes = fs::read(path).map_err(|err| classify_io_error("read manifest file", &err))?;
    let raw_str = String::from_utf8(raw_bytes)
        .map_err(|_| ModI18nGateError::new("INVALID_UTF8", "manifest file is not valid UTF-8"))?;

    let effective_format = match format {
        ModI18nGateInputFormat::Json => ModI18nGateInputFormat::Json,
        ModI18nGateInputFormat::Ron => ModI18nGateInputFormat::Ron,
        ModI18nGateInputFormat::Auto => match path.extension().and_then(|ext| ext.to_str()) {
            Some(ext) if ext.eq_ignore_ascii_case("json") => ModI18nGateInputFormat::Json,
            Some(ext) if ext.eq_ignore_ascii_case("ron") => ModI18nGateInputFormat::Ron,
            _ => ModI18nGateInputFormat::Auto,
        },
    };

    match effective_format {
        ModI18nGateInputFormat::Json => parse_mod_i18n_gate_input_json(&raw_str),
        ModI18nGateInputFormat::Ron => parse_mod_i18n_gate_input_ron(&raw_str),
        ModI18nGateInputFormat::Auto => parse_mod_i18n_gate_input_auto(&raw_str),
    }
}

fn classify_io_error(action: &str, err: &std::io::Error) -> ModI18nGateError {
    let reason = match err.kind() {
        ErrorKind::NotFound => "file not found",
        ErrorKind::PermissionDenied => "permission denied",
        ErrorKind::InvalidInput => "invalid path",
        ErrorKind::Interrupted => "operation interrupted",
        _ => "io error",
    };
    ModI18nGateError::new("IO_ERROR", format!("failed to {action}: {reason}"))
}

fn detect_raw_key_leak(key: &str, text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let key_looks_structured =
        key.contains('.') || key.contains("::") || key.contains('/') || key.contains('_');
    if key_looks_structured && trimmed == key {
        return Some(format!("translation verbatim echoes raw key `{key}`"));
    }
    if trimmed.starts_with("[missing:") && trimmed.ends_with(']') {
        return Some(String::from(
            "translation contains unresolved `[missing:...]` fallback marker",
        ));
    }
    if trimmed.starts_with("LOC_KEY:") {
        return Some(String::from(
            "translation contains unresolved `LOC_KEY:` raw marker",
        ));
    }
    if trimmed.starts_with("??") && trimmed.ends_with("??") && trimmed.len() > 4 {
        return Some(String::from(
            "translation contains unresolved `??...??` raw key marker",
        ));
    }
    if trimmed.starts_with("[[") && trimmed.ends_with("]]") && trimmed.len() > 4 {
        let inner = &trimmed[2..trimmed.len() - 2];
        if inner == key || inner.contains('.') {
            return Some(format!(
                "translation contains unresolved `[[{inner}]]` raw key marker"
            ));
        }
    }
    None
}

#[must_use]
pub fn evaluate_mod_i18n_gate(input: &ModI18nGateInput) -> ModI18nGateReport {
    let mut findings_set: BTreeSet<ModI18nGateFinding> = BTreeSet::new();

    // Build canonical baseline key -> reference text map.
    let mut baseline_ref_texts: BTreeMap<String, String> = BTreeMap::new();
    if let Some(primary_entries) = input.baseline_locales.get(&input.base_locale) {
        for (key, text) in primary_entries {
            baseline_ref_texts.insert(key.clone(), text.clone());
        }
    }
    for entries in input.baseline_locales.values() {
        for (key, text) in entries {
            baseline_ref_texts
                .entry(key.clone())
                .or_insert_with(|| text.clone());
        }
    }

    // Extract expected placeholders for every baseline key.
    let mut expected_placeholders: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    for (key, text) in &baseline_ref_texts {
        match extract_placeholders(text) {
            Ok(counts) => {
                expected_placeholders.insert(key.clone(), counts);
            }
            Err(err) => {
                findings_set.insert(ModI18nGateFinding {
                    mod_id: String::from("<baseline>"),
                    locale: input.base_locale.clone(),
                    key: key.clone(),
                    kind: ModI18nGateViolationKind::PlaceholderMismatch,
                    detail: format!("baseline reference placeholder syntax error: {err}"),
                });
            }
        }
    }

    // Determine target locales in deterministic sorted order.
    let mut audited_locales: BTreeSet<String> = if input.target_locales.is_empty() {
        let mut union = BTreeSet::new();
        for loc in input.baseline_locales.keys() {
            union.insert(loc.clone());
        }
        for pack in input.mod_packs.values() {
            for loc in pack.locales.keys() {
                union.insert(loc.clone());
            }
        }
        union
    } else {
        input.target_locales.clone()
    };
    if audited_locales.is_empty() {
        audited_locales.insert(input.base_locale.clone());
    }

    // Audit baseline entries (for non-primary locales) for placeholder & raw-key leaks.
    for (locale, entries) in &input.baseline_locales {
        if !audited_locales.contains(locale) {
            continue;
        }
        for (key, text) in entries {
            if let Some(leak_detail) = detect_raw_key_leak(key, text) {
                findings_set.insert(ModI18nGateFinding {
                    mod_id: String::from("<baseline>"),
                    locale: locale.clone(),
                    key: key.clone(),
                    kind: ModI18nGateViolationKind::RawKeyLeak,
                    detail: leak_detail,
                });
            }
            match extract_placeholders(text) {
                Ok(actual) => {
                    if let Some(expected) = expected_placeholders.get(key)
                        && &actual != expected
                    {
                        findings_set.insert(ModI18nGateFinding {
                            mod_id: String::from("<baseline>"),
                            locale: locale.clone(),
                            key: key.clone(),
                            kind: ModI18nGateViolationKind::PlaceholderMismatch,
                            detail: format!(
                                "placeholder mismatch against `{}` baseline",
                                input.base_locale
                            ),
                        });
                    }
                }
                Err(err) => {
                    findings_set.insert(ModI18nGateFinding {
                        mod_id: String::from("<baseline>"),
                        locale: locale.clone(),
                        key: key.clone(),
                        kind: ModI18nGateViolationKind::PlaceholderMismatch,
                        detail: format!("malformed placeholder syntax: {err}"),
                    });
                }
            }
        }
    }

    // Build merged effective catalog per locale and audit every mod overlay pack.
    let mut merged_catalog: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for locale in &audited_locales {
        let base_entries = input
            .baseline_locales
            .get(locale)
            .cloned()
            .unwrap_or_default();
        merged_catalog.insert(locale.clone(), base_entries);
    }

    for (mod_id, pack) in &input.mod_packs {
        for (locale, entries) in &pack.locales {
            for (key, text) in entries {
                let mut reserved_hit = false;
                for prefix in &input.reserved_key_prefixes {
                    if key.starts_with(prefix) {
                        reserved_hit = true;
                        findings_set.insert(ModI18nGateFinding {
                            mod_id: mod_id.clone(),
                            locale: locale.clone(),
                            key: key.clone(),
                            kind: ModI18nGateViolationKind::ReservedKeyCollision,
                            detail: format!(
                                "mod `{mod_id}` attempted to override reserved prefix `{prefix}`"
                            ),
                        });
                    }
                }

                if let Some(leak_detail) = detect_raw_key_leak(key, text) {
                    findings_set.insert(ModI18nGateFinding {
                        mod_id: mod_id.clone(),
                        locale: locale.clone(),
                        key: key.clone(),
                        kind: ModI18nGateViolationKind::RawKeyLeak,
                        detail: leak_detail,
                    });
                }

                match extract_placeholders(text) {
                    Ok(actual) => {
                        if let Some(expected) = expected_placeholders.get(key)
                            && &actual != expected
                        {
                            findings_set.insert(ModI18nGateFinding {
                                mod_id: mod_id.clone(),
                                locale: locale.clone(),
                                key: key.clone(),
                                kind: ModI18nGateViolationKind::PlaceholderMismatch,
                                detail: format!(
                                    "mod `{mod_id}` placeholder mismatch against `{}` baseline",
                                    input.base_locale
                                ),
                            });
                        }
                    }
                    Err(err) => {
                        findings_set.insert(ModI18nGateFinding {
                            mod_id: mod_id.clone(),
                            locale: locale.clone(),
                            key: key.clone(),
                            kind: ModI18nGateViolationKind::PlaceholderMismatch,
                            detail: format!("mod `{mod_id}` malformed placeholder syntax: {err}"),
                        });
                    }
                }

                if !reserved_hit && let Some(target_entries) = merged_catalog.get_mut(locale) {
                    target_entries.insert(key.clone(), text.clone());
                }
            }
        }
    }

    // Compute per-locale coverage against the canonical baseline key set.
    let total_keys = baseline_ref_texts.len();
    let mut locale_coverages = BTreeMap::new();
    let mut any_coverage_below_threshold = false;

    for locale in &audited_locales {
        let entries = merged_catalog.get(locale);
        let mut translated_keys = 0usize;
        let mut missing_keys = 0usize;

        for key in baseline_ref_texts.keys() {
            match entries.and_then(|map| map.get(key)) {
                Some(text) if !text.trim().is_empty() => {
                    if detect_raw_key_leak(key, text).is_some() {
                        missing_keys += 1;
                    } else {
                        translated_keys += 1;
                    }
                }
                _ => {
                    missing_keys += 1;
                    findings_set.insert(ModI18nGateFinding {
                        mod_id: String::from("<merged>"),
                        locale: locale.clone(),
                        key: key.clone(),
                        kind: ModI18nGateViolationKind::MissingKey,
                        detail: format!(
                            "locale `{locale}` missing translation for baseline key `{key}`"
                        ),
                    });
                }
            }
        }

        #[allow(clippy::cast_possible_truncation)]
        let coverage_permille = if total_keys == 0 {
            0
        } else {
            ((translated_keys as u64).saturating_mul(1000) / (total_keys as u64)) as u32
        };
        let meets_threshold = coverage_permille >= input.min_coverage_permille;
        if !meets_threshold {
            any_coverage_below_threshold = true;
        }

        locale_coverages.insert(
            locale.clone(),
            ModI18nLocaleCoverage {
                locale: locale.clone(),
                total_keys,
                translated_keys,
                missing_keys,
                coverage_permille,
                meets_threshold,
            },
        );
    }

    let findings: Vec<ModI18nGateFinding> = findings_set.into_iter().collect();

    let mut finding_counts = BTreeMap::new();
    finding_counts.insert(
        String::from(ModI18nGateViolationKind::MissingKey.as_str()),
        0usize,
    );
    finding_counts.insert(
        String::from(ModI18nGateViolationKind::PlaceholderMismatch.as_str()),
        0usize,
    );
    finding_counts.insert(
        String::from(ModI18nGateViolationKind::RawKeyLeak.as_str()),
        0usize,
    );
    finding_counts.insert(
        String::from(ModI18nGateViolationKind::ReservedKeyCollision.as_str()),
        0usize,
    );

    let mut has_blocking_integrity_violation = false;
    for finding in &findings {
        if let Some(slot) = finding_counts.get_mut(finding.kind.as_str()) {
            *slot += 1;
        }
        if matches!(
            finding.kind,
            ModI18nGateViolationKind::PlaceholderMismatch
                | ModI18nGateViolationKind::ReservedKeyCollision
                | ModI18nGateViolationKind::RawKeyLeak
        ) {
            has_blocking_integrity_violation = true;
        }
    }

    let exit_code = if any_coverage_below_threshold || has_blocking_integrity_violation {
        ModI18nGateExitCode::Violation
    } else {
        ModI18nGateExitCode::Passed
    };
    let status = exit_code.as_str().to_owned();

    let mut report = ModI18nGateReport {
        schema_version: input.schema_version.clone(),
        exit_code,
        status,
        base_locale: input.base_locale.clone(),
        min_coverage_permille: input.min_coverage_permille,
        baseline_key_count: total_keys,
        mod_count: input.mod_packs.len(),
        locale_coverages,
        finding_counts,
        total_findings: findings.len(),
        findings,
        report_hash: String::new(),
    };
    report.report_hash = compute_report_hash(&report);
    report
}

pub fn evaluate_mod_i18n_gate_path(
    path: &Path,
    format: ModI18nGateInputFormat,
) -> Result<ModI18nGateReport, ModI18nGateError> {
    let input = load_mod_i18n_gate_input_from_path(path, format)?;
    Ok(evaluate_mod_i18n_gate(&input))
}

fn compute_report_hash(report: &ModI18nGateReport) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_I18N_GATE_REPORT_HASH_DOMAIN);
    hasher.write_str(&report.schema_version);
    hasher.write_u64(u64::from(report.exit_code.code()));
    hasher.write_str(&report.status);
    hasher.write_str(&report.base_locale);
    hasher.write_u64(u64::from(report.min_coverage_permille));
    hasher.write_u64(report.baseline_key_count as u64);
    hasher.write_u64(report.mod_count as u64);

    hasher.write_u64(report.locale_coverages.len() as u64);
    for (locale, cov) in &report.locale_coverages {
        hasher.write_str(locale);
        hasher.write_u64(cov.total_keys as u64);
        hasher.write_u64(cov.translated_keys as u64);
        hasher.write_u64(cov.missing_keys as u64);
        hasher.write_u64(u64::from(cov.coverage_permille));
        hasher.write_bytes(&[u8::from(cov.meets_threshold)]);
    }

    hasher.write_u64(report.finding_counts.len() as u64);
    for (kind, count) in &report.finding_counts {
        hasher.write_str(kind);
        hasher.write_u64(*count as u64);
    }

    hasher.write_u64(report.findings.len() as u64);
    for finding in &report.findings {
        hasher.write_str(&finding.mod_id);
        hasher.write_str(&finding.locale);
        hasher.write_str(&finding.key);
        hasher.write_str(finding.kind.as_str());
        hasher.write_str(&finding.detail);
    }

    hash_to_hex(&hasher.finalize())
}

fn format_error_output(err: &ModI18nGateError, format: ModI18nGateOutputFormat) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_I18N_GATE_REPORT_HASH_DOMAIN);
    hasher.write_str("error");
    hasher.write_str(err.code);
    hasher.write_u64(u64::from(EXIT_MOD_I18N_GATE_INVALID_INPUT));
    hasher.write_str(&err.message);
    let report_hash = hash_to_hex(&hasher.finalize());

    match format {
        ModI18nGateOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-i18n-gate")),
            ("error_code", JsonValue::string(err.code)),
            (
                "exit_code",
                JsonValue::U64(u64::from(EXIT_MOD_I18N_GATE_INVALID_INPUT)),
            ),
            ("message", JsonValue::string(err.message.as_str())),
            ("report_hash", JsonValue::string(report_hash.as_str())),
            (
                "schema_version",
                JsonValue::string(MOD_I18N_GATE_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("error")),
        ])
        .to_pretty_string(),
        ModI18nGateOutputFormat::Text | ModI18nGateOutputFormat::Markdown => format!(
            "mod-i18n-gate: status=error exit_code={EXIT_MOD_I18N_GATE_INVALID_INPUT} error_code={} message={} report_hash={report_hash}",
            err.code, err.message
        ),
    }
}

pub(crate) fn run_mod_i18n_gate(args: &[String]) -> Result<String, HubError> {
    let mut output_format = ModI18nGateOutputFormat::Json;
    let mut input_format = ModI18nGateInputFormat::Auto;
    let mut manifest_path: Option<String> = None;

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(mod_i18n_gate_usage_text()),
            "--json" => {
                output_format = ModI18nGateOutputFormat::Json;
                idx += 1;
            }
            "--markdown" => {
                output_format = ModI18nGateOutputFormat::Markdown;
                idx += 1;
            }
            "--format" => {
                let Some(val) = args.get(idx + 1) else {
                    let err =
                        ModI18nGateError::new("INVALID_ARGUMENTS", "missing value for `--format`");
                    return Err(HubError::ModI18nGateInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                };
                match ModI18nGateOutputFormat::parse(val) {
                    Ok(parsed_fmt) => output_format = parsed_fmt,
                    Err(msg) => {
                        let err = ModI18nGateError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::ModI18nGateInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 2;
            }
            other if other.starts_with("--format=") => {
                let val = &other["--format=".len()..];
                match ModI18nGateOutputFormat::parse(val) {
                    Ok(parsed_fmt) => output_format = parsed_fmt,
                    Err(msg) => {
                        let err = ModI18nGateError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::ModI18nGateInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 1;
            }
            "--input-format" => {
                let Some(val) = args.get(idx + 1) else {
                    let err = ModI18nGateError::new(
                        "INVALID_ARGUMENTS",
                        "missing value for `--input-format`",
                    );
                    return Err(HubError::ModI18nGateInvalidInput {
                        code: err.code,
                        report: format_error_output(&err, output_format),
                    });
                };
                match ModI18nGateInputFormat::parse(val) {
                    Ok(parsed_fmt) => input_format = parsed_fmt,
                    Err(msg) => {
                        let err = ModI18nGateError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::ModI18nGateInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 2;
            }
            other if other.starts_with("--input-format=") => {
                let val = &other["--input-format=".len()..];
                match ModI18nGateInputFormat::parse(val) {
                    Ok(parsed_fmt) => input_format = parsed_fmt,
                    Err(msg) => {
                        let err = ModI18nGateError::new("INVALID_ARGUMENTS", msg);
                        return Err(HubError::ModI18nGateInvalidInput {
                            code: err.code,
                            report: format_error_output(&err, output_format),
                        });
                    }
                }
                idx += 1;
            }
            other if other.starts_with('-') => {
                let err =
                    ModI18nGateError::new("INVALID_ARGUMENTS", format!("unknown option `{other}`"));
                return Err(HubError::ModI18nGateInvalidInput {
                    code: err.code,
                    report: format_error_output(&err, output_format),
                });
            }
            positional => {
                if manifest_path.is_some() {
                    let err = ModI18nGateError::new(
                        "INVALID_ARGUMENTS",
                        "unexpected extra positional argument",
                    );
                    return Err(HubError::ModI18nGateInvalidInput {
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
        let err = ModI18nGateError::new(
            "INVALID_ARGUMENTS",
            "missing required `<manifest_path>` argument",
        );
        return Err(HubError::ModI18nGateInvalidInput {
            code: err.code,
            report: format_error_output(&err, output_format),
        });
    };

    let report = match evaluate_mod_i18n_gate_path(Path::new(&path_str), input_format) {
        Ok(report) => report,
        Err(err) => {
            return Err(HubError::ModI18nGateInvalidInput {
                code: err.code,
                report: format_error_output(&err, output_format),
            });
        }
    };

    let rendered = report.render(output_format);
    match report.exit_code {
        ModI18nGateExitCode::Passed => Err(HubError::ModI18nGatePassed {
            code: "MOD_I18N_GATE_PASSED",
            report: rendered,
        }),
        ModI18nGateExitCode::Violation => Err(HubError::ModI18nGateViolation {
            code: "MOD_I18N_GATE_VIOLATION",
            report: rendered,
        }),
        ModI18nGateExitCode::InvalidInput => Err(HubError::ModI18nGateInvalidInput {
            code: "MOD_I18N_GATE_INVALID_INPUT",
            report: rendered,
        }),
    }
}
