use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_ANIM_CHECK_FAILED, EXIT_IO, EXIT_OK, HubError};

pub const ANIM_CHECK_JSON_SCHEMA_VERSION: u64 = 1;
pub const ANIM_GRAPH_SCHEMA_VERSION: i64 = 1;
pub const EVENT_BLUEPRINT_SCHEMA_VERSION: i64 = 1;
pub const MAX_RON_PARSE_DEPTH: usize = 64;
pub const MAX_SUB_STATE_MACHINE_DEPTH: usize = 8;
pub const MAX_COND_EXPR_DEPTH: usize = 16;
pub const BP_MAX_ACTIONS_PER_RULE: usize = 32;
pub const MAX_ANIM_ASSET_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ANIM_WALK_DEPTH: usize = 64;

pub const E_AG_SCHEMA_VERSION: &str = "E_AG_SCHEMA_VERSION";
pub const E_AG_DANGLING_REF: &str = "E_AG_DANGLING_REF";
pub const E_AG_POSE_DAG_CYCLE: &str = "E_AG_POSE_DAG_CYCLE";
pub const E_AG_ZERO_TIME_TRANSITION_CYCLE: &str = "E_AG_ZERO_TIME_TRANSITION_CYCLE";
pub const E_AG_PARAM_TYPE_MISMATCH: &str = "E_AG_PARAM_TYPE_MISMATCH";
pub const E_AG_NON_FINITE_FLOAT: &str = "E_AG_NON_FINITE_FLOAT";
pub const E_AG_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_AG_DEPTH_OR_BUDGET_EXCEEDED";
pub const W_AG_UNREACHABLE_STATE: &str = "W_AG_UNREACHABLE_STATE";
pub const W_AG_AMBIGUOUS_PRIORITY: &str = "W_AG_AMBIGUOUS_PRIORITY";

pub const E_BP_SCHEMA_VERSION: &str = "E_BP_SCHEMA_VERSION";
pub const E_BP_DUPLICATE_RULE_ID: &str = "E_BP_DUPLICATE_RULE_ID";
pub const E_BP_INVALID_ACTION_TARGET: &str = "E_BP_INVALID_ACTION_TARGET";
pub const E_BP_DEPTH_OR_BUDGET_EXCEEDED: &str = "E_BP_DEPTH_OR_BUDGET_EXCEEDED";
pub const E_BP_NON_FINITE_FLOAT: &str = "E_BP_NON_FINITE_FLOAT";
pub const E_BP_STATIC_FEEDBACK_LOOP: &str = "E_BP_STATIC_FEEDBACK_LOOP";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnimCheckSeverity {
    Error,
    Warning,
    Info,
}

impl AnimCheckSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }

    #[must_use]
    const fn sort_rank(self) -> u8 {
        match self {
            Self::Error => 0,
            Self::Warning => 1,
            Self::Info => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimCheckDiagnostic {
    pub severity: AnimCheckSeverity,
    pub code: String,
    pub asset_id: String,
    pub file: String,
    pub location: String,
    pub message: String,
}

impl AnimCheckDiagnostic {
    fn new(
        severity: AnimCheckSeverity,
        code: &str,
        asset_id: impl Into<String>,
        file: impl Into<String>,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            severity,
            code: code.to_owned(),
            asset_id: asset_id.into(),
            file: file.into(),
            location: location.into(),
            message: message.into(),
        }
    }

    fn to_json(&self) -> JsonValue {
        JsonValue::object([
            ("asset_id", JsonValue::string(&self.asset_id)),
            ("code", JsonValue::string(&self.code)),
            ("file", JsonValue::string(&self.file)),
            ("location", JsonValue::string(&self.location)),
            ("message", JsonValue::string(&self.message)),
            ("severity", JsonValue::string(self.severity.as_str())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnimCheckReport {
    pub target: String,
    pub strict: bool,
    pub files_checked: usize,
    pub anim_graph_count: usize,
    pub event_blueprint_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub diagnostics: Vec<AnimCheckDiagnostic>,
}

impl AnimCheckReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.error_count == 0 && (!self.strict || self.warning_count == 0)
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.passed() {
            EXIT_OK
        } else {
            EXIT_ANIM_CHECK_FAILED
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.passed() { "ok" } else { "failed" };
        let mut out = String::with_capacity(160 + self.diagnostics.len() * 128);
        let _ = write!(
            out,
            "anim-check: status={status} target={} strict={} files={} anim_graphs={} event_blueprints={} errors={} warnings={}",
            self.target,
            self.strict,
            self.files_checked,
            self.anim_graph_count,
            self.event_blueprint_count,
            self.error_count,
            self.warning_count
        );
        for diag in &self.diagnostics {
            let _ = write!(
                out,
                "\n  - [{}] code={} asset={} file={} location={} message={}",
                diag.severity.as_str(),
                diag.code,
                diag.asset_id,
                diag.file,
                diag.location,
                diag.message
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.passed() { "ok" } else { "failed" };
        let diags = self
            .diagnostics
            .iter()
            .map(AnimCheckDiagnostic::to_json)
            .collect();
        JsonValue::object([
            ("anim_graph_count", JsonValue::usize(self.anim_graph_count)),
            ("command", JsonValue::string("anim-check")),
            ("diagnostics", JsonValue::Array(diags)),
            ("error_count", JsonValue::usize(self.error_count)),
            (
                "event_blueprint_count",
                JsonValue::usize(self.event_blueprint_count),
            ),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("files_checked", JsonValue::usize(self.files_checked)),
            (
                "schema_version",
                JsonValue::U64(ANIM_CHECK_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("strict", JsonValue::Bool(self.strict)),
            ("target", JsonValue::string(&self.target)),
            ("warning_count", JsonValue::usize(self.warning_count)),
        ])
        .to_pretty_string()
    }
}

#[must_use]
pub fn anim_check_usage_text() -> &'static str {
    "usage: unbound-engine-hub anim-check <file_or_dir> [--strict] [--json]"
}

pub(crate) fn run_anim_check(args: &[String]) -> Result<String, HubError> {
    let mut target: Option<&str> = None;
    let mut strict = false;
    let mut json_output = false;

    for arg in args {
        let s = arg.as_str();
        if s == "--strict" {
            strict = true;
        } else if s == "--json" {
            json_output = true;
        } else if s == "--help" || s == "-h" {
            return Ok(anim_check_usage_text().to_owned());
        } else if s.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{s}` for `anim-check`\n{}",
                anim_check_usage_text()
            )));
        } else if target.is_none() {
            target = Some(s);
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{s}` for `anim-check`\n{}",
                anim_check_usage_text()
            )));
        }
    }

    let Some(target_str) = target else {
        return Err(HubError::InvalidArguments(
            anim_check_usage_text().to_owned(),
        ));
    };

    if target_str.trim().is_empty() || target_str.contains('\0') {
        return Err(HubError::InvalidArguments(String::from(
            "anim-check target path must not be empty or contain NUL bytes",
        )));
    }

    let path = Path::new(target_str);
    let report = match check_anim_assets_path(path, strict) {
        Ok(report) => report,
        Err(err) => {
            if json_output {
                let display = normalize_display_path(path);
                let (code, is_io, message) = match err {
                    HubError::Io { message, .. } => ("IO_ERROR", true, message),
                    HubError::AnimCheckFailed {
                        code,
                        report,
                        is_io,
                    } => (code, is_io, report),
                    other => ("ANIM_CHECK_FAILED", false, other.to_string()),
                };
                let exit_code = if is_io {
                    EXIT_IO
                } else {
                    EXIT_ANIM_CHECK_FAILED
                };
                let payload = JsonValue::object([
                    ("command", JsonValue::string("anim-check")),
                    ("error_code", JsonValue::string(code)),
                    ("exit_code", JsonValue::U64(u64::from(exit_code))),
                    ("message", JsonValue::string(message)),
                    (
                        "schema_version",
                        JsonValue::U64(ANIM_CHECK_JSON_SCHEMA_VERSION),
                    ),
                    ("status", JsonValue::string("failed")),
                    ("target", JsonValue::string(display)),
                ])
                .to_pretty_string();
                return Err(HubError::AnimCheckFailed {
                    code,
                    report: payload,
                    is_io,
                });
            }
            return Err(err);
        }
    };

    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };

    if report.passed() {
        Ok(rendered)
    } else {
        Err(HubError::AnimCheckFailed {
            code: "ANIM_CHECK_VALIDATION_FAILED",
            report: rendered,
            is_io: false,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssetFileKind {
    AnimGraph,
    EventBlueprint,
}

fn detect_file_kind(path: &Path) -> Option<AssetFileKind> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".animgraph.ron") {
        Some(AssetFileKind::AnimGraph)
    } else if name.ends_with(".eventbp.ron") {
        Some(AssetFileKind::EventBlueprint)
    } else {
        None
    }
}

fn collect_anim_files(
    root: &Path,
    depth: usize,
    out: &mut Vec<(PathBuf, String, AssetFileKind)>,
) -> Result<(), HubError> {
    if depth > MAX_ANIM_WALK_DEPTH {
        return Err(HubError::AnimCheckFailed {
            code: "DIRECTORY_DEPTH_EXCEEDED",
            report: format!(
                "anim-check directory `{}` exceeds maximum recursion depth of {MAX_ANIM_WALK_DEPTH}",
                normalize_display_path(root)
            ),
            is_io: false,
        });
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let rd = fs::read_dir(root).map_err(|err| HubError::Io {
        path: normalize_display_path(root),
        message: err.to_string(),
    })?;
    for entry in rd {
        let entry = entry.map_err(|err| HubError::Io {
            path: normalize_display_path(root),
            message: err.to_string(),
        })?;
        let path = entry.path();
        entries.push((normalize_display_path(&path), path));
    }
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));
    for (display, path) in entries {
        let meta = fs::symlink_metadata(&path).map_err(|err| HubError::Io {
            path: display.clone(),
            message: err.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_anim_files(&path, depth + 1, out)?;
        } else if meta.is_file()
            && let Some(kind) = detect_file_kind(&path)
        {
            out.push((path, display, kind));
        }
    }
    Ok(())
}

pub fn check_anim_assets_path(path: &Path, strict: bool) -> Result<AnimCheckReport, HubError> {
    let display_target = normalize_display_path(path);
    let meta = fs::metadata(path).map_err(|err| HubError::Io {
        path: display_target.clone(),
        message: err.to_string(),
    })?;

    let mut targets: Vec<(PathBuf, String, AssetFileKind)> = Vec::new();
    if meta.is_dir() {
        collect_anim_files(path, 0, &mut targets)?;
    } else if let Some(kind) = detect_file_kind(path) {
        targets.push((path.to_path_buf(), display_target.clone(), kind));
    } else {
        return Err(HubError::AnimCheckFailed {
            code: "UNSUPPORTED_FILE_EXTENSION",
            report: format!(
                "anim-check: expected `.animgraph.ron`, `.eventbp.ron`, or a directory, got `{display_target}`"
            ),
            is_io: false,
        });
    }

    let mut diagnostics = Vec::new();
    let mut anim_graph_count = 0usize;
    let mut event_blueprint_count = 0usize;

    for (file_path, file_display, kind) in &targets {
        let file_meta = fs::metadata(file_path).map_err(|err| HubError::Io {
            path: file_display.clone(),
            message: err.to_string(),
        })?;
        if file_meta.len() > MAX_ANIM_ASSET_BYTES {
            let code = match kind {
                AssetFileKind::AnimGraph => E_AG_SCHEMA_VERSION,
                AssetFileKind::EventBlueprint => E_BP_SCHEMA_VERSION,
            };
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                code,
                "<oversized>",
                file_display.as_str(),
                "document",
                format!(
                    "file size {} exceeds maximum allowed {MAX_ANIM_ASSET_BYTES} bytes",
                    file_meta.len()
                ),
            ));
            continue;
        }
        let raw_bytes = fs::read(file_path).map_err(|err| HubError::Io {
            path: file_display.clone(),
            message: err.to_string(),
        })?;
        let text = match String::from_utf8(raw_bytes) {
            Ok(text) => text,
            Err(_) => {
                let code = match kind {
                    AssetFileKind::AnimGraph => {
                        anim_graph_count += 1;
                        E_AG_SCHEMA_VERSION
                    }
                    AssetFileKind::EventBlueprint => {
                        event_blueprint_count += 1;
                        E_BP_SCHEMA_VERSION
                    }
                };
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    code,
                    "<parse_error>",
                    file_display.as_str(),
                    "document",
                    "file is not valid UTF-8",
                ));
                continue;
            }
        };

        match kind {
            AssetFileKind::AnimGraph => {
                anim_graph_count += 1;
                check_anim_graph_source(&text, file_display, &mut diagnostics);
            }
            AssetFileKind::EventBlueprint => {
                event_blueprint_count += 1;
                check_event_blueprint_source(&text, file_display, &mut diagnostics);
            }
        }
    }

    diagnostics.sort_by(|a, b| {
        (
            a.severity.sort_rank(),
            a.code.as_str(),
            a.asset_id.as_str(),
            a.location.as_str(),
            a.file.as_str(),
            a.message.as_str(),
        )
            .cmp(&(
                b.severity.sort_rank(),
                b.code.as_str(),
                b.asset_id.as_str(),
                b.location.as_str(),
                b.file.as_str(),
                b.message.as_str(),
            ))
    });

    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == AnimCheckSeverity::Error)
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == AnimCheckSeverity::Warning)
        .count();

    Ok(AnimCheckReport {
        target: display_target,
        strict,
        files_checked: targets.len(),
        anim_graph_count,
        event_blueprint_count,
        error_count,
        warning_count,
        diagnostics,
    })
}

// ---------------------------------------------------------------------------
// Deterministic self-contained RON parser (zero external deps, BTreeMap only)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum RonValue {
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Ident(String),
    List(Vec<RonValue>),
    Tuple(Vec<RonValue>),
    Map(BTreeMap<String, RonValue>),
    NamedStruct {
        fields: BTreeMap<String, RonValue>,
    },
    EnumTuple {
        name: String,
        items: Vec<RonValue>,
    },
    EnumStruct {
        name: String,
        fields: BTreeMap<String, RonValue>,
    },
}

impl RonValue {
    fn as_struct_fields(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::NamedStruct { fields } | Self::EnumStruct { fields, .. } => Some(fields),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(v) => Some(v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_ident(&self) -> Option<&str> {
        match self {
            Self::Ident(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(v) => Some(*v),
            Self::Int(v) => Some(*v as f64),
            _ => None,
        }
    }
}

struct RonParser<'a> {
    src: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            src: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'/'
            {
                self.pos += 2;
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
                continue;
            }
            if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.src.len() {
                    if self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated block comment"));
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<RonValue, String> {
        let val = self.parse_value()?;
        self.skip_ws_and_comments()?;
        if self.pos < self.src.len() {
            return Err(format!("unexpected trailing content at byte {}", self.pos));
        }
        Ok(val)
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        if self.depth >= MAX_RON_PARSE_DEPTH {
            return Err(format!("RON nesting depth exceeded {MAX_RON_PARSE_DEPTH}"));
        }
        let Some(ch) = self.peek() else {
            return Err(String::from("unexpected end of RON input"));
        };
        self.depth += 1;
        let res = match ch {
            b'"' => self.parse_string().map(RonValue::Str),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'(' => self.parse_paren(None),
            b'-' | b'+' | b'0'..=b'9' => self.parse_number(),
            c if is_ident_start(c) => self.parse_ident_or_struct(),
            other => Err(format!(
                "unexpected character `{}` at byte {}",
                other as char, self.pos
            )),
        };
        self.depth -= 1;
        res
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // skip '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let chunk_start = self.pos;
            while self.pos < self.src.len()
                && self.src[self.pos] != b'"'
                && self.src[self.pos] != b'\\'
            {
                self.pos += 1;
            }
            if self.pos > chunk_start {
                let chunk = std::str::from_utf8(&self.src[chunk_start..self.pos])
                    .map_err(|_| String::from("invalid utf-8 in string literal"))?;
                out.push_str(chunk);
            }
            if self.pos >= self.src.len() {
                break;
            }
            let b = self.src[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if self.pos >= self.src.len() {
                return Err(String::from("unterminated escape sequence"));
            }
            let esc = self.src[self.pos];
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => out.push(other as char),
            }
        }
        Err(String::from("unterminated string literal"))
    }

    fn parse_number(&mut self) -> Result<RonValue, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            self.pos += 1;
        }
        // Support -inf / +inf / -NaN
        if self.peek().is_some_and(is_ident_start) {
            let ident_start = self.pos;
            while self.pos < self.src.len() && is_ident_cont(self.src[self.pos]) {
                self.pos += 1;
            }
            let raw = std::str::from_utf8(&self.src[start..self.pos])
                .map_err(|_| String::from("invalid utf-8 in number"))?;
            let lower = std::str::from_utf8(&self.src[ident_start..self.pos])
                .unwrap_or("")
                .to_ascii_lowercase();
            return match lower.as_str() {
                "inf" => Ok(RonValue::Float(if raw.starts_with('-') {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                })),
                "nan" => Ok(RonValue::Float(f64::NAN)),
                _ => Err(format!("invalid numeric token `{raw}`")),
            };
        }

        let mut is_float = false;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else if b == b'.' || b == b'e' || b == b'E' {
                is_float = true;
                self.pos += 1;
                if (b == b'e' || b == b'E') && matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| String::from("invalid utf-8 in number"))?;
        let owned;
        let cleaned = if raw.as_bytes().contains(&b'_') {
            owned = raw.replace('_', "");
            owned.as_str()
        } else {
            raw
        };
        if is_float {
            cleaned
                .parse::<f64>()
                .map(RonValue::Float)
                .map_err(|_| format!("invalid float `{raw}`"))
        } else {
            cleaned
                .parse::<i64>()
                .map(RonValue::Int)
                .map_err(|_| format!("invalid integer `{raw}`"))
        }
    }

    fn parse_ident_raw(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.src.len() && is_ident_cont(self.src[self.pos]) {
            self.pos += 1;
        }
        std::str::from_utf8(&self.src[start..self.pos])
            .map(str::to_owned)
            .map_err(|_| String::from("invalid utf-8 identifier"))
    }

    fn parse_ident_or_struct(&mut self) -> Result<RonValue, String> {
        let ident = self.parse_ident_raw()?;
        match ident.as_str() {
            "true" => return Ok(RonValue::Bool(true)),
            "false" => return Ok(RonValue::Bool(false)),
            "NaN" | "nan" => return Ok(RonValue::Float(f64::NAN)),
            "inf" | "Inf" => return Ok(RonValue::Float(f64::INFINITY)),
            _ => {}
        }
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b'(') {
            self.parse_paren(Some(ident))
        } else {
            Ok(RonValue::Ident(ident))
        }
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // skip '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RonValue::List(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // skip '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RonValue::Map(map));
            }
            let key_val = self.parse_value()?;
            let key = match key_val {
                RonValue::Str(s) | RonValue::Ident(s) => s,
                _ => return Err(String::from("map keys must be strings or identifiers")),
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after map key at byte {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RonValue::Map(map));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }

    fn parse_paren(&mut self, name: Option<String>) -> Result<RonValue, String> {
        self.pos += 1; // skip '('
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(match name {
                Some(n) => RonValue::EnumTuple {
                    name: n,
                    items: Vec::new(),
                },
                None => RonValue::Tuple(Vec::new()),
            });
        }

        // Peek ahead to check whether this is a named-field struct `(field: val, ...)` or tuple `(v1, v2)`.
        let saved_pos = self.pos;
        let is_struct = if self.peek().is_some_and(is_ident_start) {
            while self.pos < self.src.len() && is_ident_cont(self.src[self.pos]) {
                self.pos += 1;
            }
            let _ = self.skip_ws_and_comments();
            let colon = self.peek() == Some(b':');
            self.pos = saved_pos;
            colon
        } else {
            false
        };

        if is_struct {
            let mut fields = BTreeMap::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    break;
                }
                let field_name = self.parse_ident_raw()?;
                self.skip_ws_and_comments()?;
                if self.peek() != Some(b':') {
                    return Err(format!(
                        "expected `:` after field `{field_name}` at byte {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                let value = self.parse_value()?;
                fields.insert(field_name, value);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b')') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(format!("expected `,` or `)` at byte {}", self.pos)),
                }
            }
            Ok(match name {
                Some(n) if n == "AnimGraphAssetDef" || n == "EventBlueprintAssetDef" => {
                    RonValue::NamedStruct { fields }
                }
                Some(n) => RonValue::EnumStruct { name: n, fields },
                None => RonValue::NamedStruct { fields },
            })
        } else {
            let mut items = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    break;
                }
                items.push(self.parse_value()?);
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b')') => {
                        self.pos += 1;
                        break;
                    }
                    _ => return Err(format!("expected `,` or `)` at byte {}", self.pos)),
                }
            }
            Ok(match name {
                Some(n) => RonValue::EnumTuple { name: n, items },
                None => RonValue::Tuple(items),
            })
        }
    }
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

// ---------------------------------------------------------------------------
// AnimGraph static validation
// ---------------------------------------------------------------------------

const ANIM_GRAPH_TOP_FIELDS: &[&str] = &[
    "schema_version",
    "graph_id",
    "skeleton_ref",
    "clips",
    "bone_masks",
    "parameters",
    "blackboard_bindings",
    "root_node",
    "nodes",
    "editor_layout",
];

fn check_anim_graph_source(text: &str, file: &str, diagnostics: &mut Vec<AnimCheckDiagnostic>) {
    let parsed = match RonParser::new(text).parse_root() {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_AG_SCHEMA_VERSION,
                "<parse_error>",
                file,
                "document",
                format!("RON parse error: {err}"),
            ));
            return;
        }
    };

    let Some(fields) = parsed.as_struct_fields() else {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_SCHEMA_VERSION,
            "<parse_error>",
            file,
            "document",
            "expected AnimGraphAssetDef struct at root",
        ));
        return;
    };

    let asset_id = fields
        .get("graph_id")
        .and_then(RonValue::as_str)
        .unwrap_or("<unnamed_graph>");

    // Unknown field check (strict deny_unknown_fields).
    for key in fields.keys() {
        if !ANIM_GRAPH_TOP_FIELDS.contains(&key.as_str()) {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_AG_SCHEMA_VERSION,
                asset_id,
                file,
                format!("field.{key}"),
                format!("unknown field `{key}` in AnimGraphAssetDef"),
            ));
        }
    }

    match fields.get("schema_version").and_then(RonValue::as_i64) {
        Some(ANIM_GRAPH_SCHEMA_VERSION) => {}
        Some(v) => diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_SCHEMA_VERSION,
            asset_id,
            file,
            "schema_version",
            format!("unsupported schema_version {v} (expected {ANIM_GRAPH_SCHEMA_VERSION})"),
        )),
        None => diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_SCHEMA_VERSION,
            asset_id,
            file,
            "schema_version",
            "missing or invalid schema_version",
        )),
    }

    let clips: BTreeSet<&str> = fields
        .get("clips")
        .and_then(RonValue::as_map)
        .map(|m| m.keys().map(String::as_str).collect())
        .unwrap_or_default();

    let mut bone_masks = BTreeSet::new();
    if let Some(masks) = fields.get("bone_masks").and_then(RonValue::as_map) {
        for (mask_key, mask_val) in masks {
            bone_masks.insert(mask_key.as_str());
            if let Some(mf) = mask_val.as_struct_fields()
                && let Some(w) = mf.get("default_weight").and_then(RonValue::as_f64)
                && (!w.is_finite() || !(0.0..=1.0).contains(&w))
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    file,
                    format!("bone_masks.{mask_key}.default_weight"),
                    format!("default_weight {w} must be finite and in [0.0, 1.0]"),
                ));
            }
        }
    }

    let mut param_kinds: BTreeMap<&str, &str> = BTreeMap::new();
    if let Some(params) = fields.get("parameters").and_then(RonValue::as_map) {
        for (pname, pval) in params {
            if let Some(pf) = pval.as_struct_fields() {
                let kind = pf.get("kind").and_then(RonValue::as_ident).unwrap_or("");
                param_kinds.insert(pname.as_str(), kind);
                if let Some(def) = pf.get("default") {
                    let (def_kind, def_finite) = inspect_param_literal(def);
                    if !kind.is_empty() && !def_kind.is_empty() && kind != def_kind {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_PARAM_TYPE_MISMATCH,
                            asset_id,
                            file,
                            format!("parameters.{pname}"),
                            format!(
                                "parameter `{pname}` kind {kind} mismatches default {def_kind}"
                            ),
                        ));
                    }
                    if !def_finite {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_NON_FINITE_FLOAT,
                            asset_id,
                            file,
                            format!("parameters.{pname}"),
                            format!("parameter `{pname}` default has non-finite float"),
                        ));
                    }
                }
            }
        }
    }

    let empty_nodes = BTreeMap::new();
    let nodes = fields
        .get("nodes")
        .and_then(RonValue::as_map)
        .unwrap_or(&empty_nodes);

    let root_node = fields
        .get("root_node")
        .and_then(RonValue::as_str)
        .unwrap_or("");
    if !nodes.contains_key(root_node) {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            file,
            "root_node",
            format!("root_node `{root_node}` does not exist in nodes"),
        ));
    }

    // Validate blackboard_bindings
    if let Some(bindings) = fields
        .get("blackboard_bindings")
        .and_then(RonValue::as_list)
    {
        for (idx, binding) in bindings.iter().enumerate() {
            let loc = format!("blackboard_bindings[{idx}]");
            if let Some(bf) = binding.as_struct_fields() {
                let target = bf
                    .get("target_param")
                    .and_then(RonValue::as_str)
                    .unwrap_or("");
                let conv = bf.get("conversion");
                let expected_kind = conv.and_then(|c| match c {
                    RonValue::Ident(n) if n == "ExactBool" => Some("Bool"),
                    RonValue::Ident(n) if n == "ExactI64" => Some("Int"),
                    RonValue::Ident(n) if n == "ExactVec2" => Some("Vec2"),
                    RonValue::EnumStruct { name, fields } if name == "F64ToF32Clamp" => {
                        let min = fields.get("min").and_then(RonValue::as_f64);
                        let max = fields.get("max").and_then(RonValue::as_f64);
                        if let (Some(lo), Some(hi)) = (min, max)
                            && (!lo.is_finite() || !hi.is_finite() || lo > hi)
                        {
                            diagnostics.push(AnimCheckDiagnostic::new(
                                AnimCheckSeverity::Error,
                                E_AG_NON_FINITE_FLOAT,
                                asset_id,
                                file,
                                &loc,
                                format!("invalid F64ToF32Clamp range [{lo}, {hi}]"),
                            ));
                        }
                        Some("Float")
                    }
                    _ => None,
                });
                match param_kinds.get(target) {
                    None => diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        file,
                        &loc,
                        format!("blackboard binding targets unknown param `{target}`"),
                    )),
                    Some(&actual_kind) => {
                        if let Some(exp) = expected_kind
                            && actual_kind != exp
                        {
                            diagnostics.push(AnimCheckDiagnostic::new(
                                AnimCheckSeverity::Error,
                                E_AG_PARAM_TYPE_MISMATCH,
                                asset_id,
                                file,
                                &loc,
                                format!(
                                    "blackboard binding yields {exp} but param `{target}` is {actual_kind}"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Validate each PoseNode and collect DAG edges.
    let mut node_children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut sm_nodes: BTreeSet<&str> = BTreeSet::new();

    for (node_id, node_val) in nodes {
        let loc = format!("nodes.{node_id}");
        let mut children = Vec::new();
        match node_val {
            RonValue::EnumStruct { name, fields: nf } => match name.as_str() {
                "ClipPlayer" => {
                    if let Some(ck) = nf.get("clip_key").and_then(RonValue::as_str)
                        && !clips.contains(ck)
                    {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_DANGLING_REF,
                            asset_id,
                            file,
                            &loc,
                            format!("ClipPlayer references unknown clip `{ck}`"),
                        ));
                    }
                    if let Some(sp) = nf.get("speed").and_then(RonValue::as_f64)
                        && (!sp.is_finite() || sp < 0.0)
                    {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_NON_FINITE_FLOAT,
                            asset_id,
                            file,
                            format!("{loc}.speed"),
                            format!("ClipPlayer speed {sp} must be finite and >= 0"),
                        ));
                    }
                }
                "Blend1D" | "Blend2D" => {
                    let expected = if name == "Blend1D" { "Float" } else { "Vec2" };
                    if let Some(p) = nf.get("param").and_then(RonValue::as_str) {
                        check_param_ref(
                            asset_id,
                            file,
                            &loc,
                            p,
                            expected,
                            &param_kinds,
                            diagnostics,
                        );
                    }
                    if let Some(samples) = nf.get("samples").and_then(RonValue::as_list) {
                        for (idx, s) in samples.iter().enumerate() {
                            if let Some(sf) = s.as_struct_fields() {
                                if let Some(ck) = sf.get("clip_key").and_then(RonValue::as_str)
                                    && !clips.contains(ck)
                                {
                                    diagnostics.push(AnimCheckDiagnostic::new(
                                        AnimCheckSeverity::Error,
                                        E_AG_DANGLING_REF,
                                        asset_id,
                                        file,
                                        format!("{loc}.samples[{idx}]"),
                                        format!("{name} sample references unknown clip `{ck}`"),
                                    ));
                                }
                                if let Some(sp) = sf.get("speed").and_then(RonValue::as_f64)
                                    && (!sp.is_finite() || sp < 0.0)
                                {
                                    diagnostics.push(AnimCheckDiagnostic::new(
                                        AnimCheckSeverity::Error,
                                        E_AG_NON_FINITE_FLOAT,
                                        asset_id,
                                        file,
                                        format!("{loc}.samples[{idx}]"),
                                        format!("{name} sample speed must be finite and >= 0"),
                                    ));
                                }
                                if let Some(th) = sf.get("threshold").and_then(RonValue::as_f64)
                                    && !th.is_finite()
                                {
                                    diagnostics.push(AnimCheckDiagnostic::new(
                                        AnimCheckSeverity::Error,
                                        E_AG_NON_FINITE_FLOAT,
                                        asset_id,
                                        file,
                                        format!("{loc}.samples[{idx}]"),
                                        "Blend1D threshold must be finite",
                                    ));
                                }
                            }
                        }
                    }
                }
                "SubStateMachine" => {
                    sm_nodes.insert(node_id.as_str());
                    if let Some(m) = nf.get("machine_node").and_then(RonValue::as_str) {
                        children.push(m);
                        if !nodes.contains_key(m) {
                            diagnostics.push(AnimCheckDiagnostic::new(
                                AnimCheckSeverity::Error,
                                E_AG_DANGLING_REF,
                                asset_id,
                                file,
                                &loc,
                                format!("SubStateMachine references unknown node `{m}`"),
                            ));
                        }
                    }
                }
                "LayeredBlendPerBone" => {
                    for f in ["base", "overlay"] {
                        if let Some(t) = nf.get(f).and_then(RonValue::as_str) {
                            children.push(t);
                            if !nodes.contains_key(t) {
                                diagnostics.push(AnimCheckDiagnostic::new(
                                    AnimCheckSeverity::Error,
                                    E_AG_DANGLING_REF,
                                    asset_id,
                                    file,
                                    format!("{loc}.{f}"),
                                    format!(
                                        "LayeredBlendPerBone {f} references unknown node `{t}`"
                                    ),
                                ));
                            }
                        }
                    }
                    if let Some(mk) = nf.get("mask_key").and_then(RonValue::as_str)
                        && !bone_masks.contains(mk)
                    {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_DANGLING_REF,
                            asset_id,
                            file,
                            format!("{loc}.mask_key"),
                            format!("LayeredBlendPerBone references unknown bone_mask `{mk}`"),
                        ));
                    }
                    if let Some(w) = nf.get("weight_literal").and_then(RonValue::as_f64)
                        && (!w.is_finite() || !(0.0..=1.0).contains(&w))
                    {
                        diagnostics.push(AnimCheckDiagnostic::new(
                            AnimCheckSeverity::Error,
                            E_AG_NON_FINITE_FLOAT,
                            asset_id,
                            file,
                            format!("{loc}.weight_literal"),
                            "weight_literal must be finite in [0.0, 1.0]",
                        ));
                    }
                }
                "AdditiveBlend" => {
                    for f in ["base", "additive"] {
                        if let Some(t) = nf.get(f).and_then(RonValue::as_str) {
                            children.push(t);
                            if !nodes.contains_key(t) {
                                diagnostics.push(AnimCheckDiagnostic::new(
                                    AnimCheckSeverity::Error,
                                    E_AG_DANGLING_REF,
                                    asset_id,
                                    file,
                                    format!("{loc}.{f}"),
                                    format!("AdditiveBlend {f} references unknown node `{t}`"),
                                ));
                            }
                        }
                    }
                }
                "TwoBoneIk" | "PoseCache" | "OutputPose" => {
                    if let Some(src) = nf.get("source").and_then(RonValue::as_str) {
                        children.push(src);
                        if !nodes.contains_key(src) {
                            diagnostics.push(AnimCheckDiagnostic::new(
                                AnimCheckSeverity::Error,
                                E_AG_DANGLING_REF,
                                asset_id,
                                file,
                                format!("{loc}.source"),
                                format!("{name} references unknown source node `{src}`"),
                            ));
                        }
                    }
                }
                _ => {}
            },
            RonValue::EnumTuple { name, items } if name == "StateMachine" => {
                sm_nodes.insert(node_id.as_str());
                if let Some(sm_fields) = items.first().and_then(RonValue::as_struct_fields) {
                    validate_hub_state_machine(
                        asset_id,
                        file,
                        node_id,
                        sm_fields,
                        nodes,
                        &param_kinds,
                        &mut children,
                        diagnostics,
                    );
                }
            }
            _ => {}
        }
        node_children.insert(node_id.as_str(), children);
    }

    // Kahn topological cycle check on Pose DAG.
    check_hub_pose_dag_cycle(asset_id, file, nodes, &node_children, diagnostics);

    // Sub-state-machine depth check.
    if nodes.contains_key(root_node) {
        let mut visiting = BTreeSet::new();
        let depth = measure_sm_depth(root_node, 0, &node_children, &sm_nodes, &mut visiting);
        if depth > MAX_SUB_STATE_MACHINE_DEPTH {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_AG_DEPTH_OR_BUDGET_EXCEEDED,
                asset_id,
                file,
                "nodes",
                format!(
                    "sub-state-machine depth {depth} exceeds maximum {MAX_SUB_STATE_MACHINE_DEPTH}"
                ),
            ));
        }
    }
}

fn inspect_param_literal(val: &RonValue) -> (&'static str, bool) {
    match val {
        RonValue::EnumTuple { name, items } => match name.as_str() {
            "Bool" => ("Bool", true),
            "Int" => ("Int", true),
            "Trigger" => ("Trigger", true),
            "Float" => (
                "Float",
                items
                    .first()
                    .and_then(RonValue::as_f64)
                    .is_some_and(f64::is_finite),
            ),
            "Vec2" => {
                let f0 = items
                    .first()
                    .and_then(RonValue::as_f64)
                    .is_some_and(f64::is_finite);
                let f1 = items
                    .get(1)
                    .and_then(RonValue::as_f64)
                    .is_some_and(f64::is_finite);
                ("Vec2", f0 && f1)
            }
            _ => ("", true),
        },
        _ => ("", true),
    }
}

fn check_param_ref(
    asset_id: &str,
    file: &str,
    loc: &str,
    param: &str,
    expected: &str,
    param_kinds: &BTreeMap<&str, &str>,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    match param_kinds.get(param) {
        None => diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            file,
            loc,
            format!("references unknown parameter `{param}`"),
        )),
        Some(&actual) if !expected.is_empty() && actual != expected => {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_AG_PARAM_TYPE_MISMATCH,
                asset_id,
                file,
                loc,
                format!("parameter `{param}` has kind {actual}, expected {expected}"),
            ));
        }
        Some(_) => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_hub_state_machine<'a>(
    asset_id: &str,
    file: &str,
    node_id: &str,
    sm_fields: &'a BTreeMap<String, RonValue>,
    nodes: &BTreeMap<String, RonValue>,
    param_kinds: &BTreeMap<&str, &str>,
    children_out: &mut Vec<&'a str>,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    let loc = format!("nodes.{node_id}");
    if let Some(iv) = sm_fields
        .get("min_transition_interval_sec")
        .and_then(RonValue::as_f64)
        && (!iv.is_finite() || iv < 0.0)
    {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_NON_FINITE_FLOAT,
            asset_id,
            file,
            format!("{loc}.min_transition_interval_sec"),
            "min_transition_interval_sec must be finite and >= 0",
        ));
    }

    static EMPTY_STATES: BTreeMap<String, RonValue> = BTreeMap::new();
    let states = sm_fields
        .get("states")
        .and_then(RonValue::as_map)
        .unwrap_or(&EMPTY_STATES);

    let entry_state = sm_fields
        .get("entry_state")
        .and_then(RonValue::as_str)
        .unwrap_or("");
    if !states.contains_key(entry_state) {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_DANGLING_REF,
            asset_id,
            file,
            format!("{loc}.entry_state"),
            format!("entry_state `{entry_state}` does not exist in states"),
        ));
    }

    for (sid, sval) in states {
        if let Some(sf) = sval.as_struct_fields() {
            if let Some(pn) = sf.get("pose_node").and_then(RonValue::as_str) {
                children_out.push(pn);
                if !nodes.contains_key(pn) {
                    diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_AG_DANGLING_REF,
                        asset_id,
                        file,
                        format!("{loc}.states.{sid}"),
                        format!("state `{sid}` references unknown pose_node `{pn}`"),
                    ));
                }
            }
            if let Some(sp) = sf.get("speed").and_then(RonValue::as_f64)
                && (!sp.is_finite() || sp < 0.0)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    file,
                    format!("{loc}.states.{sid}.speed"),
                    "state speed must be finite and >= 0",
                ));
            }
        }
    }

    let mut priority_buckets: BTreeMap<(Option<&str>, i64), Vec<&str>> = BTreeMap::new();
    let mut reachable_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut zero_time_adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    if let Some(transitions) = sm_fields.get("transitions").and_then(RonValue::as_list) {
        for tr in transitions {
            let Some(tf) = tr.as_struct_fields() else {
                continue;
            };
            let rule_id = tf
                .get("rule_id")
                .and_then(RonValue::as_str)
                .unwrap_or("<unnamed>");
            let t_loc = format!("{loc}.transitions.{rule_id}");
            let from_state = match tf.get("from") {
                Some(RonValue::EnumTuple { name, items }) if name == "Some" => {
                    items.first().and_then(RonValue::as_str)
                }
                _ => None,
            };
            let to_state = tf.get("to").and_then(RonValue::as_str).unwrap_or("");
            let priority = tf.get("priority").and_then(RonValue::as_i64).unwrap_or(0);
            let crossfade = tf
                .get("crossfade_sec")
                .and_then(RonValue::as_f64)
                .unwrap_or(0.0);
            let has_exit_time = matches!(
                tf.get("exit_time"),
                Some(RonValue::EnumTuple { name, .. }) if name == "Some"
            );

            if let Some(f) = from_state
                && !states.contains_key(f)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    file,
                    &t_loc,
                    format!("transition `{rule_id}` from unknown state `{f}`"),
                ));
            }
            if !states.contains_key(to_state) {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_AG_DANGLING_REF,
                    asset_id,
                    file,
                    &t_loc,
                    format!("transition `{rule_id}` to unknown state `{to_state}`"),
                ));
            }
            if !crossfade.is_finite() || crossfade < 0.0 {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_AG_NON_FINITE_FLOAT,
                    asset_id,
                    file,
                    format!("{t_loc}.crossfade_sec"),
                    "crossfade_sec must be finite and >= 0",
                ));
            }
            if let Some(cond) = tf.get("condition") {
                validate_hub_transition_cond(
                    asset_id,
                    file,
                    &t_loc,
                    cond,
                    1,
                    param_kinds,
                    diagnostics,
                );
            }

            let is_always = tf
                .get("condition")
                .and_then(RonValue::as_ident)
                .is_some_and(|id| id == "Always");
            priority_buckets
                .entry((from_state, priority))
                .or_default()
                .push(rule_id);

            if states.contains_key(to_state) {
                match from_state {
                    Some(f) if states.contains_key(f) => {
                        reachable_adj.entry(f).or_default().push(to_state);
                        if is_always && crossfade == 0.0 && !has_exit_time {
                            zero_time_adj.entry(f).or_default().push(to_state);
                        }
                    }
                    None => {
                        for f in states.keys() {
                            reachable_adj.entry(f.as_str()).or_default().push(to_state);
                            if is_always && crossfade == 0.0 && !has_exit_time {
                                zero_time_adj.entry(f.as_str()).or_default().push(to_state);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    for ((from, prio), mut rules) in priority_buckets {
        if rules.len() > 1 {
            rules.sort_unstable();
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Warning,
                W_AG_AMBIGUOUS_PRIORITY,
                asset_id,
                file,
                format!("{loc}.transitions"),
                format!(
                    "multiple transitions from `{}` share priority {prio}: {}",
                    from.unwrap_or("<any>"),
                    rules.join(", ")
                ),
            ));
        }
    }

    if states.contains_key(entry_state) {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        visited.insert(entry_state);
        q.push_back(entry_state);
        while let Some(curr) = q.pop_front() {
            if let Some(nexts) = reachable_adj.get(curr) {
                for &nxt in nexts {
                    if visited.insert(nxt) {
                        q.push_back(nxt);
                    }
                }
            }
        }
        for sid in states.keys() {
            if !visited.contains(sid.as_str()) {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Warning,
                    W_AG_UNREACHABLE_STATE,
                    asset_id,
                    file,
                    format!("{loc}.states.{sid}"),
                    format!("state `{sid}` is unreachable from entry_state `{entry_state}`"),
                ));
            }
        }
    }

    if hub_tarjan_has_cycle(states, &zero_time_adj) {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_ZERO_TIME_TRANSITION_CYCLE,
            asset_id,
            file,
            format!("{loc}.transitions"),
            format!("state machine `{node_id}` contains a zero-time Always transition cycle"),
        ));
    }
}

fn validate_hub_transition_cond(
    asset_id: &str,
    file: &str,
    loc: &str,
    cond: &RonValue,
    depth: usize,
    param_kinds: &BTreeMap<&str, &str>,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    if depth > MAX_COND_EXPR_DEPTH {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_DEPTH_OR_BUDGET_EXCEEDED,
            asset_id,
            file,
            loc,
            format!("condition AST exceeds maximum depth {MAX_COND_EXPR_DEPTH}"),
        ));
        return;
    }
    match cond {
        RonValue::EnumTuple { name, items } => match name.as_str() {
            "TriggerFired" => {
                if let Some(p) = items.first().and_then(RonValue::as_str) {
                    check_param_ref(asset_id, file, loc, p, "Trigger", param_kinds, diagnostics);
                }
            }
            "NormalizedTimeReached" => {
                if let Some(t) = items.first().and_then(RonValue::as_f64)
                    && (!t.is_finite() || !(0.0..=1.0).contains(&t))
                {
                    diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        file,
                        loc,
                        "NormalizedTimeReached must be finite in [0.0, 1.0]",
                    ));
                }
            }
            "Not" => {
                if let Some(inner) = items.first() {
                    validate_hub_transition_cond(
                        asset_id,
                        file,
                        loc,
                        inner,
                        depth + 1,
                        param_kinds,
                        diagnostics,
                    );
                }
            }
            "And" | "Or" => {
                if let Some(list) = items.first().and_then(RonValue::as_list) {
                    for sub in list {
                        validate_hub_transition_cond(
                            asset_id,
                            file,
                            loc,
                            sub,
                            depth + 1,
                            param_kinds,
                            diagnostics,
                        );
                    }
                }
            }
            _ => {}
        },
        RonValue::EnumStruct { name, fields } if name == "ParamCmp" => {
            let p = fields.get("param").and_then(RonValue::as_str).unwrap_or("");
            if let Some(rhs) = fields.get("rhs") {
                let (rhs_kind, finite) = inspect_param_literal(rhs);
                if !finite {
                    diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_AG_NON_FINITE_FLOAT,
                        asset_id,
                        file,
                        loc,
                        format!("ParamCmp rhs for `{p}` has non-finite float"),
                    ));
                }
                check_param_ref(asset_id, file, loc, p, rhs_kind, param_kinds, diagnostics);
            }
        }
        _ => {}
    }
}

fn check_hub_pose_dag_cycle(
    asset_id: &str,
    file: &str,
    nodes: &BTreeMap<String, RonValue>,
    node_children: &BTreeMap<&str, Vec<&str>>,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rev: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for nid in nodes.keys() {
        in_degree.insert(nid.as_str(), 0);
    }
    for (&parent, children) in node_children {
        for &child in children {
            if nodes.contains_key(child) {
                *in_degree.entry(parent).or_insert(0) += 1;
                rev.entry(child).or_default().push(parent);
            }
        }
    }
    let mut q: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&k, &d)| (d == 0).then_some(k))
        .collect();
    let mut visited = 0usize;
    while let Some(curr) = q.pop_front() {
        visited += 1;
        if let Some(parents) = rev.get(curr) {
            for &p in parents {
                if let Some(d) = in_degree.get_mut(p) {
                    *d = d.saturating_sub(1);
                    if *d == 0 {
                        q.push_back(p);
                    }
                }
            }
        }
    }
    if visited < nodes.len() {
        let cycle: Vec<&str> = in_degree
            .iter()
            .filter_map(|(&k, &d)| (d > 0).then_some(k))
            .collect();
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_AG_POSE_DAG_CYCLE,
            asset_id,
            file,
            "nodes",
            format!("Pose DAG contains a cycle involving: {}", cycle.join(", ")),
        ));
    }
}

fn measure_sm_depth<'a>(
    node_id: &'a str,
    depth: usize,
    children_map: &BTreeMap<&'a str, Vec<&'a str>>,
    sm_nodes: &BTreeSet<&'a str>,
    visiting: &mut BTreeSet<&'a str>,
) -> usize {
    if !visiting.insert(node_id) {
        return depth;
    }
    let next = if sm_nodes.contains(node_id) {
        depth + 1
    } else {
        depth
    };
    let mut max_d = next;
    if let Some(children) = children_map.get(node_id) {
        for &ch in children {
            let cd = measure_sm_depth(ch, next, children_map, sm_nodes, visiting);
            if cd > max_d {
                max_d = cd;
            }
        }
    }
    visiting.remove(node_id);
    max_d
}

fn hub_tarjan_has_cycle<'a>(
    states: &'a BTreeMap<String, RonValue>,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
) -> bool {
    struct State<'a> {
        index: usize,
        indices: BTreeMap<&'a str, usize>,
        lowlink: BTreeMap<&'a str, usize>,
        stack: Vec<&'a str>,
        on_stack: BTreeSet<&'a str>,
        has_cycle: bool,
    }
    fn dfs<'a>(v: &'a str, adj: &BTreeMap<&'a str, Vec<&'a str>>, st: &mut State<'a>) {
        let idx = st.index;
        st.index += 1;
        st.indices.insert(v, idx);
        st.lowlink.insert(v, idx);
        st.stack.push(v);
        st.on_stack.insert(v);
        if let Some(ns) = adj.get(v) {
            for &w in ns {
                if w == v {
                    st.has_cycle = true;
                }
                if !st.indices.contains_key(w) {
                    dfs(w, adj, st);
                    let lv = st.lowlink[v];
                    let lw = st.lowlink[w];
                    st.lowlink.insert(v, lv.min(lw));
                } else if st.on_stack.contains(w) {
                    let lv = st.lowlink[v];
                    let iw = st.indices[w];
                    st.lowlink.insert(v, lv.min(iw));
                }
            }
        }
        if st.lowlink[v] == st.indices[v] {
            let mut size = 0usize;
            while let Some(w) = st.stack.pop() {
                st.on_stack.remove(w);
                size += 1;
                if w == v {
                    break;
                }
            }
            if size > 1 {
                st.has_cycle = true;
            }
        }
    }
    let mut st = State {
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        has_cycle: false,
    };
    for sid in states.keys() {
        if !st.indices.contains_key(sid.as_str()) {
            dfs(sid.as_str(), adj, &mut st);
        }
    }
    st.has_cycle
}

// ---------------------------------------------------------------------------
// EventBlueprint static validation
// ---------------------------------------------------------------------------

const EVENT_BP_TOP_FIELDS: &[&str] = &["schema_version", "blueprint_id", "rules", "editor_layout"];

fn check_event_blueprint_source(
    text: &str,
    file: &str,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    let parsed = match RonParser::new(text).parse_root() {
        Ok(v) => v,
        Err(err) => {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_BP_SCHEMA_VERSION,
                "<parse_error>",
                file,
                "document",
                format!("RON parse error: {err}"),
            ));
            return;
        }
    };

    let Some(fields) = parsed.as_struct_fields() else {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_BP_SCHEMA_VERSION,
            "<parse_error>",
            file,
            "document",
            "expected EventBlueprintAssetDef struct at root",
        ));
        return;
    };

    let asset_id = fields
        .get("blueprint_id")
        .and_then(RonValue::as_str)
        .unwrap_or("<unnamed_bp>");

    for key in fields.keys() {
        if !EVENT_BP_TOP_FIELDS.contains(&key.as_str()) {
            diagnostics.push(AnimCheckDiagnostic::new(
                AnimCheckSeverity::Error,
                E_BP_SCHEMA_VERSION,
                asset_id,
                file,
                format!("field.{key}"),
                format!("unknown field `{key}` in EventBlueprintAssetDef"),
            ));
        }
    }

    match fields.get("schema_version").and_then(RonValue::as_i64) {
        Some(EVENT_BLUEPRINT_SCHEMA_VERSION) => {}
        Some(v) => diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_BP_SCHEMA_VERSION,
            asset_id,
            file,
            "schema_version",
            format!("unsupported schema_version {v} (expected {EVENT_BLUEPRINT_SCHEMA_VERSION})"),
        )),
        None => diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_BP_SCHEMA_VERSION,
            asset_id,
            file,
            "schema_version",
            "missing or invalid schema_version",
        )),
    }

    let mut seen_rules = BTreeSet::new();
    if let Some(rules) = fields.get("rules").and_then(RonValue::as_list) {
        for (idx, rule) in rules.iter().enumerate() {
            let Some(rf) = rule.as_struct_fields() else {
                continue;
            };
            let rule_id = rf.get("rule_id").and_then(RonValue::as_str).unwrap_or("");
            let loc = format!("rules[{idx}]({rule_id})");
            if rule_id.trim().is_empty() {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    file,
                    &loc,
                    "rule_id must not be empty",
                ));
            } else if !seen_rules.insert(rule_id) {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_DUPLICATE_RULE_ID,
                    asset_id,
                    file,
                    &loc,
                    format!("duplicate rule_id `{rule_id}`"),
                ));
            }

            if let Some(guard) = rf.get("guard") {
                validate_hub_bp_guard(asset_id, file, &loc, guard, 1, diagnostics);
            }

            let empty_actions = Vec::new();
            let actions = rf
                .get("actions")
                .and_then(RonValue::as_list)
                .unwrap_or(&empty_actions);
            if actions.len() > BP_MAX_ACTIONS_PER_RULE {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_DEPTH_OR_BUDGET_EXCEEDED,
                    asset_id,
                    file,
                    &loc,
                    format!(
                        "rule `{rule_id}` has {} actions (max {BP_MAX_ACTIONS_PER_RULE})",
                        actions.len()
                    ),
                ));
            }

            for (a_idx, action) in actions.iter().enumerate() {
                validate_hub_bp_action(
                    asset_id,
                    file,
                    &format!("{loc}.actions[{a_idx}]"),
                    action,
                    diagnostics,
                );
            }

            let cooldown = rf
                .get("cooldown_ticks")
                .and_then(RonValue::as_i64)
                .unwrap_or(0);
            let is_always_guard = rf
                .get("guard")
                .and_then(RonValue::as_ident)
                .is_some_and(|id| id == "Always");
            if cooldown == 0
                && is_always_guard
                && let Some(trigger) = rf.get("trigger")
                && hub_is_static_feedback_loop(trigger, actions)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_STATIC_FEEDBACK_LOOP,
                    asset_id,
                    file,
                    &loc,
                    format!("rule `{rule_id}` forms a zero-cooldown static feedback loop"),
                ));
            }
        }
    }
}

fn validate_hub_bp_guard(
    asset_id: &str,
    file: &str,
    loc: &str,
    guard: &RonValue,
    depth: usize,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    if depth > MAX_COND_EXPR_DEPTH {
        diagnostics.push(AnimCheckDiagnostic::new(
            AnimCheckSeverity::Error,
            E_BP_DEPTH_OR_BUDGET_EXCEEDED,
            asset_id,
            file,
            format!("{loc}.guard"),
            format!("blueprint guard exceeds max depth {MAX_COND_EXPR_DEPTH}"),
        ));
        return;
    }
    match guard {
        RonValue::EnumTuple { name, items } => match name.as_str() {
            "HasGameplayTag" => {
                if let Some(tag) = items.first().and_then(RonValue::as_str)
                    && !is_valid_gameplay_tag(tag)
                {
                    diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_BP_INVALID_ACTION_TARGET,
                        asset_id,
                        file,
                        format!("{loc}.guard"),
                        format!("invalid GameplayTag `{tag}`"),
                    ));
                }
            }
            "Not" => {
                if let Some(inner) = items.first() {
                    validate_hub_bp_guard(asset_id, file, loc, inner, depth + 1, diagnostics);
                }
            }
            "And" | "Or" => {
                if let Some(list) = items.first().and_then(RonValue::as_list) {
                    for sub in list {
                        validate_hub_bp_guard(asset_id, file, loc, sub, depth + 1, diagnostics);
                    }
                }
            }
            _ => {}
        },
        RonValue::EnumStruct { name, fields } if name == "BlackboardCmp" => {
            if let Some(k) = fields.get("key").and_then(RonValue::as_str)
                && k.trim().is_empty()
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    file,
                    format!("{loc}.guard"),
                    "BlackboardCmp key must not be empty",
                ));
            }
        }
        _ => {}
    }
}

fn validate_hub_bp_action(
    asset_id: &str,
    file: &str,
    loc: &str,
    action: &RonValue,
    diagnostics: &mut Vec<AnimCheckDiagnostic>,
) {
    let RonValue::EnumStruct { name, fields } = action else {
        return;
    };
    match name.as_str() {
        "PlayAudio" => {
            if fields
                .get("cue_id")
                .and_then(RonValue::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    file,
                    loc,
                    "PlayAudio cue_id must not be empty",
                ));
            }
            if let Some(v) = fields.get("volume_scale").and_then(RonValue::as_f64)
                && (!v.is_finite() || v < 0.0)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    file,
                    loc,
                    "PlayAudio volume_scale must be finite and >= 0",
                ));
            }
            if let Some(p) = fields.get("pitch").and_then(RonValue::as_f64)
                && (!p.is_finite() || p <= 0.0)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_NON_FINITE_FLOAT,
                    asset_id,
                    file,
                    loc,
                    "PlayAudio pitch must be finite and > 0",
                ));
            }
        }
        "TriggerHaptic" => {
            for f in ["low_frequency", "high_frequency"] {
                if let Some(v) = fields.get(f).and_then(RonValue::as_f64)
                    && (!v.is_finite() || !(0.0..=1.0).contains(&v))
                {
                    diagnostics.push(AnimCheckDiagnostic::new(
                        AnimCheckSeverity::Error,
                        E_BP_NON_FINITE_FLOAT,
                        asset_id,
                        file,
                        loc,
                        format!("TriggerHaptic {f} must be finite in [0.0, 1.0]"),
                    ));
                }
            }
        }
        "ModifyGameplayTag" => {
            if let Some(tag) = fields.get("tag").and_then(RonValue::as_str)
                && !is_valid_gameplay_tag(tag)
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    file,
                    loc,
                    format!("invalid GameplayTag `{tag}`"),
                ));
            }
        }
        "WriteBlackboard" => {
            if fields
                .get("key")
                .and_then(RonValue::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                diagnostics.push(AnimCheckDiagnostic::new(
                    AnimCheckSeverity::Error,
                    E_BP_INVALID_ACTION_TARGET,
                    asset_id,
                    file,
                    loc,
                    "WriteBlackboard key must not be empty",
                ));
            }
        }
        _ => {}
    }
}

fn hub_is_static_feedback_loop(trigger: &RonValue, actions: &[RonValue]) -> bool {
    let RonValue::EnumStruct { name, fields } = trigger else {
        return false;
    };
    match name.as_str() {
        "OnBlackboardChanged" => {
            let Some(key) = fields.get("key").and_then(RonValue::as_str) else {
                return false;
            };
            actions.iter().any(|a| {
                matches!(
                    a,
                    RonValue::EnumStruct { name: an, fields: af }
                        if an == "WriteBlackboard"
                        && af.get("key").and_then(RonValue::as_str) == Some(key)
                )
            })
        }
        "OnBtSignal" => {
            let Some(sig) = fields.get("signal_id").and_then(RonValue::as_str) else {
                return false;
            };
            actions.iter().any(|a| {
                matches!(
                    a,
                    RonValue::EnumStruct { name: an, fields: af }
                        if an == "EmitBtSignal"
                        && af.get("signal_id").and_then(RonValue::as_str) == Some(sig)
                )
            })
        }
        _ => false,
    }
}

fn is_valid_gameplay_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        })
}
