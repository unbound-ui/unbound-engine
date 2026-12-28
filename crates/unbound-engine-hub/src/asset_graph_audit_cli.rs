use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{
    EXIT_ASSET_GRAPH_AUDIT_IO_ERROR, EXIT_ASSET_GRAPH_AUDIT_MALFORMED,
    EXIT_ASSET_GRAPH_AUDIT_VIOLATION, EXIT_OK, HubError,
};

pub const ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION: u64 = 1;
pub const ASSET_GRAPH_AUDIT_GRAPH_DIGEST_DOMAIN: &str = "unbound.hub.asset_graph_audit.graph.v1";
pub const ASSET_GRAPH_AUDIT_REPORT_DIGEST_DOMAIN: &str = "unbound.hub.asset_graph_audit.report.v1";
pub const MAX_ASSET_GRAPH_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_ASSET_GRAPH_PARSE_DEPTH: usize = 32;
pub const MAX_ASSET_GRAPH_NODES: usize = 65_536;
pub const MAX_ASSET_GRAPH_CYCLES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssetGraphAuditOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl AssetGraphAuditOutputFormat {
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
pub enum AssetGraphAuditInputFormat {
    Json,
    Ron,
}

impl AssetGraphAuditInputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssetGraphAuditOptions {
    pub max_budget_bytes: Option<u64>,
    pub format: AssetGraphAuditOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DanglingReference {
    pub asset_id: String,
    pub missing_dependency: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DuplicateAssetKey {
    pub asset_id: String,
    pub occurrences: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootBudgetReport {
    pub root_id: String,
    pub reachable_asset_count: usize,
    pub total_bytes: u64,
    pub max_budget_bytes: Option<u64>,
    pub over_budget_bytes: u64,
    pub budget_exceeded: bool,
    pub reachable_assets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetGraphAuditReport {
    pub input_path: String,
    pub input_format: AssetGraphAuditInputFormat,
    pub manifest_schema_version: Option<u64>,
    pub asset_count: usize,
    pub edge_count: usize,
    pub root_count: usize,
    pub max_budget_bytes: Option<u64>,
    pub self_dependencies: Vec<String>,
    pub cycles: Vec<Vec<String>>,
    pub cycles_truncated: bool,
    pub dangling_references: Vec<DanglingReference>,
    pub duplicate_asset_keys: Vec<DuplicateAssetKey>,
    pub root_budgets: Vec<RootBudgetReport>,
    pub budget_violations: Vec<RootBudgetReport>,
    pub graph_digest_blake3: String,
    pub report_digest_blake3: String,
    pub passed: bool,
    pub exit_code: u8,
}

impl AssetGraphAuditReport {
    #[must_use]
    pub fn violation_count(&self) -> usize {
        self.self_dependencies.len()
            + self.cycles.len()
            + self.dangling_references.len()
            + self.duplicate_asset_keys.len()
            + self.budget_violations.len()
    }

    #[must_use]
    pub fn render(&self, format: AssetGraphAuditOutputFormat) -> String {
        match format {
            AssetGraphAuditOutputFormat::Text => self.render_text(),
            AssetGraphAuditOutputFormat::Markdown => self.render_markdown(),
            AssetGraphAuditOutputFormat::Json => self.to_json_value().to_pretty_string(),
        }
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::with_capacity(512);
        let status = if self.passed { "passed" } else { "violation" };
        let _ = writeln!(out, "asset-graph-audit: {status}");
        let _ = writeln!(out, "input: {}", self.input_path);
        let _ = writeln!(out, "input_format: {}", self.input_format.as_str());
        let _ = writeln!(
            out,
            "summary: assets={} edges={} roots={} self_deps={} cycles={} dangling={} duplicates={} budget_violations={}",
            self.asset_count,
            self.edge_count,
            self.root_count,
            self.self_dependencies.len(),
            self.cycles.len(),
            self.dangling_references.len(),
            self.duplicate_asset_keys.len(),
            self.budget_violations.len()
        );
        if let Some(limit) = self.max_budget_bytes {
            let _ = writeln!(out, "max_budget_bytes: {limit}");
        }
        let _ = writeln!(out, "graph_digest_blake3: {}", self.graph_digest_blake3);
        let _ = writeln!(out, "report_digest_blake3: {}", self.report_digest_blake3);
        if !self.self_dependencies.is_empty() {
            let _ = writeln!(out, "self_dependencies:");
            for id in &self.self_dependencies {
                let _ = writeln!(out, "  - {id} -> {id}");
            }
        }
        if !self.cycles.is_empty() {
            let _ = writeln!(out, "cycles:");
            for cycle in &self.cycles {
                let _ = writeln!(out, "  - {}", cycle.join(" -> "));
            }
            if self.cycles_truncated {
                let _ = writeln!(
                    out,
                    "  - (cycle enumeration capped at {MAX_ASSET_GRAPH_CYCLES})"
                );
            }
        }
        if !self.dangling_references.is_empty() {
            let _ = writeln!(out, "dangling_references:");
            for item in &self.dangling_references {
                let _ = writeln!(out, "  - {} -> {}", item.asset_id, item.missing_dependency);
            }
        }
        if !self.duplicate_asset_keys.is_empty() {
            let _ = writeln!(out, "duplicate_asset_keys:");
            for dup in &self.duplicate_asset_keys {
                let _ = writeln!(
                    out,
                    "  - {} (occurrences={})",
                    dup.asset_id, dup.occurrences
                );
            }
        }
        if !self.root_budgets.is_empty() {
            let _ = writeln!(out, "root_budgets:");
            for rb in &self.root_budgets {
                let flag = if rb.budget_exceeded {
                    format!(" [OVER BY {} BYTES]", rb.over_budget_bytes)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "  - {}: total_bytes={} reachable_assets={}{}",
                    rb.root_id, rb.total_bytes, rb.reachable_asset_count, flag
                );
            }
        }
        out.trim_end().to_string()
    }

    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::with_capacity(640);
        let status = if self.passed { "PASSED" } else { "VIOLATION" };
        let _ = writeln!(out, "# Asset Graph Audit Report ({status})");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "- **Input**: `{}` ({})",
            self.input_path,
            self.input_format.as_str()
        );
        let _ = writeln!(
            out,
            "- **Graph**: {} assets, {} edges, {} roots",
            self.asset_count, self.edge_count, self.root_count
        );
        if let Some(limit) = self.max_budget_bytes {
            let _ = writeln!(out, "- **Max Budget Bytes**: `{limit}`");
        }
        let _ = writeln!(
            out,
            "- **Graph Digest (BLAKE3)**: `{}`",
            self.graph_digest_blake3
        );
        let _ = writeln!(
            out,
            "- **Report Digest (BLAKE3)**: `{}`",
            self.report_digest_blake3
        );

        if !self.self_dependencies.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Self Dependencies");
            for id in &self.self_dependencies {
                let _ = writeln!(out, "- `{id}` -> `{id}`");
            }
        }
        if !self.cycles.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Directed Cycles");
            for cycle in &self.cycles {
                let _ = writeln!(out, "- `{}`", cycle.join(" -> "));
            }
            if self.cycles_truncated {
                let _ = writeln!(
                    out,
                    "- *(enumeration capped at {MAX_ASSET_GRAPH_CYCLES} cycles)*"
                );
            }
        }
        if !self.dangling_references.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Dangling References");
            for item in &self.dangling_references {
                let _ = writeln!(
                    out,
                    "- `{}` -> `{}`",
                    item.asset_id, item.missing_dependency
                );
            }
        }
        if !self.duplicate_asset_keys.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Duplicate Asset Keys");
            for dup in &self.duplicate_asset_keys {
                let _ = writeln!(
                    out,
                    "- `{}` (occurrences: {})",
                    dup.asset_id, dup.occurrences
                );
            }
        }
        if !self.root_budgets.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## Root Transitive Budgets");
            let _ = writeln!(
                out,
                "| Root | Reachable Assets | Total Bytes | Over Budget Bytes | Status |"
            );
            let _ = writeln!(out, "| --- | ---: | ---: | ---: | --- |");
            for rb in &self.root_budgets {
                let rb_status = if rb.budget_exceeded { "EXCEEDED" } else { "OK" };
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} | {} |",
                    rb.root_id,
                    rb.reachable_asset_count,
                    rb.total_bytes,
                    rb.over_budget_bytes,
                    rb_status
                );
            }
        }
        out.trim_end().to_string()
    }

    fn to_json_value(&self) -> JsonValue {
        let self_deps = self
            .self_dependencies
            .iter()
            .map(|id| JsonValue::string(id.clone()))
            .collect();
        let cycles = self
            .cycles
            .iter()
            .map(|cycle| {
                JsonValue::Array(
                    cycle
                        .iter()
                        .map(|node| JsonValue::string(node.clone()))
                        .collect(),
                )
            })
            .collect();
        let dangling = self
            .dangling_references
            .iter()
            .map(|item| {
                JsonValue::object([
                    ("asset_id", JsonValue::string(item.asset_id.clone())),
                    (
                        "missing_dependency",
                        JsonValue::string(item.missing_dependency.clone()),
                    ),
                ])
            })
            .collect();
        let duplicates = self
            .duplicate_asset_keys
            .iter()
            .map(|dup| {
                JsonValue::object([
                    ("asset_id", JsonValue::string(dup.asset_id.clone())),
                    ("occurrences", JsonValue::usize(dup.occurrences)),
                ])
            })
            .collect();
        let root_budgets = self.root_budgets.iter().map(root_budget_to_json).collect();
        let budget_violations = self
            .budget_violations
            .iter()
            .map(root_budget_to_json)
            .collect();

        JsonValue::object([
            ("command", JsonValue::string("asset-graph-audit")),
            (
                "schema_version",
                JsonValue::U64(ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION),
            ),
            (
                "status",
                JsonValue::string(if self.passed { "passed" } else { "violation" }),
            ),
            ("passed", JsonValue::Bool(self.passed)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("input_path", JsonValue::string(self.input_path.clone())),
            (
                "input_format",
                JsonValue::string(self.input_format.as_str()),
            ),
            (
                "manifest_schema_version",
                match self.manifest_schema_version {
                    Some(v) => JsonValue::U64(v),
                    None => JsonValue::Null,
                },
            ),
            ("asset_count", JsonValue::usize(self.asset_count)),
            ("edge_count", JsonValue::usize(self.edge_count)),
            ("root_count", JsonValue::usize(self.root_count)),
            (
                "max_budget_bytes",
                match self.max_budget_bytes {
                    Some(v) => JsonValue::U64(v),
                    None => JsonValue::Null,
                },
            ),
            ("self_dependencies", JsonValue::Array(self_deps)),
            ("cycles", JsonValue::Array(cycles)),
            ("cycles_truncated", JsonValue::Bool(self.cycles_truncated)),
            ("dangling_references", JsonValue::Array(dangling)),
            ("duplicate_asset_keys", JsonValue::Array(duplicates)),
            ("root_budgets", JsonValue::Array(root_budgets)),
            ("budget_violations", JsonValue::Array(budget_violations)),
            (
                "graph_digest_blake3",
                JsonValue::string(self.graph_digest_blake3.clone()),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_blake3.clone()),
            ),
        ])
    }
}

fn root_budget_to_json(rb: &RootBudgetReport) -> JsonValue {
    JsonValue::object([
        ("root_id", JsonValue::string(rb.root_id.clone())),
        (
            "reachable_asset_count",
            JsonValue::usize(rb.reachable_asset_count),
        ),
        ("total_bytes", JsonValue::U64(rb.total_bytes)),
        (
            "max_budget_bytes",
            match rb.max_budget_bytes {
                Some(v) => JsonValue::U64(v),
                None => JsonValue::Null,
            },
        ),
        ("over_budget_bytes", JsonValue::U64(rb.over_budget_bytes)),
        ("budget_exceeded", JsonValue::Bool(rb.budget_exceeded)),
        (
            "reachable_assets",
            JsonValue::Array(
                rb.reachable_assets
                    .iter()
                    .map(|id| JsonValue::string(id.clone()))
                    .collect(),
            ),
        ),
    ])
}

#[must_use]
pub fn asset_graph_audit_usage_text() -> String {
    [
        "usage:",
        "  unbound-engine-hub asset-graph-audit <manifest_path> [--max-budget-bytes <bytes>] [--format text|markdown|json] [--markdown] [--json]",
        "",
        "options:",
        "  --max-budget-bytes <bytes>  Maximum transitive closure byte budget per root asset",
        "  --format <fmt>              Output format: text (default), markdown, json",
        "  --markdown, --md            Shorthand for --format markdown",
        "  --json                      Shorthand for --format json",
        "  -h, --help                  Show this usage text",
        "",
        "exit codes:",
        &format!("  {EXIT_OK}    Asset dependency graph passed all diagnostics and budget checks"),
        &format!("  {EXIT_ASSET_GRAPH_AUDIT_VIOLATION}  Detected self-dependency, cycle, dangling reference, duplicate asset key, or budget violation"),
        &format!("  {EXIT_ASSET_GRAPH_AUDIT_IO_ERROR}  Invalid CLI arguments, unreadable file, or input exceeds size guardrail"),
        &format!("  {EXIT_ASSET_GRAPH_AUDIT_MALFORMED}  Malformed JSON/RON syntax, exceeded nesting depth, or invalid manifest schema"),
    ]
    .join("\n")
}

pub(crate) fn run_asset_graph_audit(args: &[String]) -> Result<String, HubError> {
    let mut format = AssetGraphAuditOutputFormat::Text;
    let mut max_budget_bytes: Option<u64> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(asset_graph_audit_usage_text()),
            "--json" => format = AssetGraphAuditOutputFormat::Json,
            "--markdown" | "--md" => format = AssetGraphAuditOutputFormat::Markdown,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_FORMAT_VALUE",
                        "`--format` requires a value (`text`, `markdown`, or `json`)",
                    ));
                };
                match AssetGraphAuditOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
                idx += 1;
            }
            other if other.starts_with("--format=") => {
                let raw = &other["--format=".len()..];
                match AssetGraphAuditOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
            }
            "--max-budget-bytes" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_MAX_BUDGET_BYTES",
                        "`--max-budget-bytes` requires a non-negative integer byte count",
                    ));
                };
                max_budget_bytes = Some(parse_u64_flag("--max-budget-bytes", raw, format)?);
                idx += 1;
            }
            other if other.starts_with("--max-budget-bytes=") => {
                let raw = &other["--max-budget-bytes=".len()..];
                max_budget_bytes = Some(parse_u64_flag("--max-budget-bytes", raw, format)?);
            }
            other if other.starts_with('-') => {
                return Err(io_error(
                    format,
                    "",
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{other}` for `asset-graph-audit`"),
                ));
            }
            other => positional.push(other.to_string()),
        }
        idx += 1;
    }

    if positional.is_empty() {
        return Err(io_error(
            format,
            "",
            "MISSING_MANIFEST_PATH",
            "missing required `<manifest_path>` argument for `asset-graph-audit`",
        ));
    }
    if positional.len() > 1 {
        return Err(io_error(
            format,
            &positional[0],
            "UNEXPECTED_POSITIONAL_ARGUMENT",
            &format!(
                "unexpected extra positional argument `{}` (expected single `<manifest_path>`)",
                positional[1]
            ),
        ));
    }

    let options = AssetGraphAuditOptions {
        max_budget_bytes,
        format,
    };
    let report = audit_asset_graph_path(Path::new(&positional[0]), options)?;
    let rendered = report.render(format);
    if report.passed {
        Ok(rendered)
    } else {
        Err(HubError::AssetGraphAuditViolation {
            code: "ASSET_GRAPH_AUDIT_VIOLATION",
            report: rendered,
        })
    }
}

pub fn audit_asset_graph_path(
    path: &Path,
    options: AssetGraphAuditOptions,
) -> Result<AssetGraphAuditReport, HubError> {
    let display_path = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        io_error(
            options.format,
            &display_path,
            "INPUT_IO_ERROR",
            &format!("failed to read metadata for `{display_path}`: {err}"),
        )
    })?;
    if !metadata.is_file() {
        return Err(io_error(
            options.format,
            &display_path,
            "INPUT_NOT_FILE",
            &format!("asset graph manifest path `{display_path}` is not a regular file"),
        ));
    }
    if metadata.len() > MAX_ASSET_GRAPH_FILE_BYTES {
        return Err(io_error(
            options.format,
            &display_path,
            "INPUT_TOO_LARGE",
            &format!(
                "asset graph manifest `{display_path}` is {} bytes, exceeding limit of {MAX_ASSET_GRAPH_FILE_BYTES} bytes",
                metadata.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        io_error(
            options.format,
            &display_path,
            "INPUT_IO_ERROR",
            &format!("failed to read `{display_path}`: {err}"),
        )
    })?;
    let format_hint = detect_format_from_path(path);
    audit_asset_graph_bytes(&display_path, &bytes, format_hint, options)
}

pub fn audit_asset_graph_bytes(
    input_label: &str,
    bytes: &[u8],
    format_hint: Option<AssetGraphAuditInputFormat>,
    options: AssetGraphAuditOptions,
) -> Result<AssetGraphAuditReport, HubError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ASSET_GRAPH_FILE_BYTES {
        return Err(io_error(
            options.format,
            input_label,
            "INPUT_TOO_LARGE",
            &format!(
                "asset graph manifest `{input_label}` is {} bytes, exceeding limit of {MAX_ASSET_GRAPH_FILE_BYTES} bytes",
                bytes.len()
            ),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        malformed_error(
            options.format,
            input_label,
            "INVALID_UTF8",
            &format!("manifest `{input_label}` is not valid UTF-8: {err}"),
        )
    })?;

    let (input_format, root_value) = parse_manifest_value(text, format_hint)
        .map_err(|msg| malformed_error(options.format, input_label, "PARSE_ERROR", &msg))?;

    let parsed = extract_manifest(&root_value)
        .map_err(|msg| malformed_error(options.format, input_label, "INVALID_SCHEMA", &msg))?;

    if parsed.assets.len() > MAX_ASSET_GRAPH_NODES {
        return Err(malformed_error(
            options.format,
            input_label,
            "NODE_LIMIT_EXCEEDED",
            &format!(
                "manifest defines {} assets, exceeding limit of {MAX_ASSET_GRAPH_NODES}",
                parsed.assets.len()
            ),
        ));
    }

    Ok(analyze_manifest(input_label, input_format, parsed, options))
}

fn detect_format_from_path(path: &Path) -> Option<AssetGraphAuditInputFormat> {
    let ext = path.extension()?.to_str()?;
    if ext.eq_ignore_ascii_case("json") {
        Some(AssetGraphAuditInputFormat::Json)
    } else if ext.eq_ignore_ascii_case("ron") {
        Some(AssetGraphAuditInputFormat::Ron)
    } else {
        None
    }
}

fn parse_u64_flag(
    flag: &str,
    raw: &str,
    format: AssetGraphAuditOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        io_error(
            format,
            "",
            "INVALID_INTEGER_FLAG",
            &format!("`{flag}` expects a non-negative integer, got `{raw}`"),
        )
    })
}

fn io_error(
    format: AssetGraphAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::AssetGraphAuditIoError {
        code,
        report: render_error_report(
            format,
            input_path,
            code,
            message,
            EXIT_ASSET_GRAPH_AUDIT_IO_ERROR,
        ),
    }
}

fn malformed_error(
    format: AssetGraphAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::AssetGraphAuditMalformed {
        code,
        report: render_error_report(
            format,
            input_path,
            code,
            message,
            EXIT_ASSET_GRAPH_AUDIT_MALFORMED,
        ),
    }
}

fn render_error_report(
    format: AssetGraphAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
    exit_code: u8,
) -> String {
    match format {
        AssetGraphAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("asset-graph-audit")),
            (
                "schema_version",
                JsonValue::U64(ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("error")),
            ("passed", JsonValue::Bool(false)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("error_code", JsonValue::string(code)),
            ("input_path", JsonValue::string(input_path)),
            ("message", JsonValue::string(message)),
        ])
        .to_pretty_string(),
        AssetGraphAuditOutputFormat::Markdown => {
            format!(
                "# Asset Graph Audit Error (`{code}`)\n\n- **Input**: `{input_path}`\n- **Exit Code**: `{exit_code}`\n- **Message**: {message}"
            )
        }
        AssetGraphAuditOutputFormat::Text => {
            format!("asset-graph-audit error [{code}]: {message}")
        }
    }
}

struct ParsedAssetNode {
    bytes: u64,
    deps: Vec<String>,
}

struct ParsedManifest {
    schema_version: Option<u64>,
    manifest_max_budget_bytes: Option<u64>,
    explicit_roots: BTreeSet<String>,
    assets: BTreeMap<String, ParsedAssetNode>,
    duplicate_asset_keys: Vec<DuplicateAssetKey>,
}

fn analyze_manifest(
    input_label: &str,
    input_format: AssetGraphAuditInputFormat,
    parsed: ParsedManifest,
    options: AssetGraphAuditOptions,
) -> AssetGraphAuditReport {
    let effective_max_budget = options
        .max_budget_bytes
        .or(parsed.manifest_max_budget_bytes);

    let mut self_dependencies = BTreeSet::new();
    let mut dangling_set = BTreeSet::new();
    let mut defined_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut edge_count = 0usize;

    for id in parsed.assets.keys() {
        defined_adj.insert(id.clone(), BTreeSet::new());
        in_degree.insert(id.clone(), 0);
    }

    for (id, node) in &parsed.assets {
        let mut unique_deps = BTreeSet::new();
        for dep in &node.deps {
            if !unique_deps.insert(dep.clone()) {
                continue;
            }
            edge_count += 1;
            if dep == id {
                self_dependencies.insert(id.clone());
            }
            if parsed.assets.contains_key(dep) {
                if let Some(adj) = defined_adj.get_mut(id) {
                    adj.insert(dep.clone());
                }
                if let Some(deg) = in_degree.get_mut(dep) {
                    *deg += 1;
                }
            } else {
                dangling_set.insert(DanglingReference {
                    asset_id: id.clone(),
                    missing_dependency: dep.clone(),
                });
            }
        }
    }

    for explicit_root in &parsed.explicit_roots {
        if !parsed.assets.contains_key(explicit_root) {
            dangling_set.insert(DanglingReference {
                asset_id: "<roots>".to_string(),
                missing_dependency: explicit_root.clone(),
            });
        }
    }

    let (cycles, cycles_truncated) = detect_canonical_cycles(&defined_adj);

    let roots = determine_roots(&parsed.explicit_roots, &parsed.assets, &in_degree);
    let mut root_budgets = Vec::with_capacity(roots.len());
    let mut budget_violations = Vec::new();
    for root_id in &roots {
        let reachable = compute_transitive_closure(root_id, &defined_adj);
        let mut total_bytes = 0u64;
        for asset_id in &reachable {
            if let Some(node) = parsed.assets.get(asset_id) {
                total_bytes = total_bytes.saturating_add(node.bytes);
            }
        }
        let (over_budget_bytes, budget_exceeded) = match effective_max_budget {
            Some(limit) if total_bytes > limit => (total_bytes.saturating_sub(limit), true),
            _ => (0, false),
        };
        let entry = RootBudgetReport {
            root_id: root_id.clone(),
            reachable_asset_count: reachable.len(),
            total_bytes,
            max_budget_bytes: effective_max_budget,
            over_budget_bytes,
            budget_exceeded,
            reachable_assets: reachable.into_iter().collect(),
        };
        if entry.budget_exceeded {
            budget_violations.push(entry.clone());
        }
        root_budgets.push(entry);
    }

    let self_dependencies: Vec<String> = self_dependencies.into_iter().collect();
    let dangling_references: Vec<DanglingReference> = dangling_set.into_iter().collect();
    let duplicate_asset_keys = parsed.duplicate_asset_keys;

    let passed = self_dependencies.is_empty()
        && cycles.is_empty()
        && dangling_references.is_empty()
        && duplicate_asset_keys.is_empty()
        && budget_violations.is_empty();
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_ASSET_GRAPH_AUDIT_VIOLATION
    };

    let graph_digest_blake3 =
        compute_graph_digest(&parsed.assets, &parsed.explicit_roots, effective_max_budget);
    let report_digest_blake3 = compute_report_digest(
        &graph_digest_blake3,
        passed,
        exit_code,
        &self_dependencies,
        &cycles,
        cycles_truncated,
        &dangling_references,
        &duplicate_asset_keys,
        &root_budgets,
    );

    AssetGraphAuditReport {
        input_path: input_label.to_string(),
        input_format,
        manifest_schema_version: parsed.schema_version,
        asset_count: parsed.assets.len(),
        edge_count,
        root_count: roots.len(),
        max_budget_bytes: effective_max_budget,
        self_dependencies,
        cycles,
        cycles_truncated,
        dangling_references,
        duplicate_asset_keys,
        root_budgets,
        budget_violations,
        graph_digest_blake3,
        report_digest_blake3,
        passed,
        exit_code,
    }
}

fn determine_roots(
    explicit_roots: &BTreeSet<String>,
    assets: &BTreeMap<String, ParsedAssetNode>,
    in_degree: &BTreeMap<String, usize>,
) -> Vec<String> {
    if !explicit_roots.is_empty() {
        return explicit_roots
            .iter()
            .filter(|id| assets.contains_key(*id))
            .cloned()
            .collect();
    }
    let zero_in: Vec<String> = in_degree
        .iter()
        .filter_map(|(id, deg)| if *deg == 0 { Some(id.clone()) } else { None })
        .collect();
    if !zero_in.is_empty() {
        return zero_in;
    }
    assets.keys().cloned().collect()
}

fn compute_transitive_closure(
    root_id: &str,
    adj: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_id.to_string());
    queue.push_back(root_id.to_string());
    while let Some(current) = queue.pop_front() {
        if let Some(neighbors) = adj.get(&current) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    queue.push_back(next.clone());
                }
            }
        }
    }
    visited
}

fn detect_canonical_cycles(adj: &BTreeMap<String, BTreeSet<String>>) -> (Vec<Vec<String>>, bool) {
    let nodes: Vec<String> = adj.keys().cloned().collect();
    let node_to_idx: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();

    let n = nodes.len();
    let mut idx_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut cycles: Vec<Vec<String>> = Vec::new();
    let mut truncated = false;

    for (u, id) in nodes.iter().enumerate() {
        if let Some(neighbors) = adj.get(id) {
            for dep in neighbors {
                if let Some(&v) = node_to_idx.get(dep.as_str()) {
                    if u == v {
                        if cycles.len() < MAX_ASSET_GRAPH_CYCLES {
                            cycles.push(vec![id.clone(), id.clone()]);
                        } else {
                            truncated = true;
                        }
                    } else {
                        idx_adj[u].push(v);
                    }
                }
            }
        }
    }

    for s in 0..n {
        if truncated {
            break;
        }
        let scc_nodes = scc_containing_start(s, &idx_adj);
        if scc_nodes.len() < 2 {
            continue;
        }
        let mut scc_adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &u in &scc_nodes {
            let neighbors: Vec<usize> = idx_adj[u]
                .iter()
                .copied()
                .filter(|v| scc_nodes.contains(v))
                .collect();
            scc_adj.insert(u, neighbors);
        }
        let mut state = JohnsonState {
            start: s,
            adj: &scc_adj,
            nodes: &nodes,
            blocked: BTreeSet::new(),
            block_map: BTreeMap::new(),
            stack: Vec::new(),
            cycles: &mut cycles,
            truncated: &mut truncated,
        };
        let _ = state.circuit(s);
    }

    cycles.sort();
    cycles.dedup();
    (cycles, truncated)
}

fn scc_containing_start(start: usize, adj: &[Vec<usize>]) -> BTreeSet<usize> {
    let mut forward = BTreeSet::new();
    let mut queue = VecDeque::new();
    forward.insert(start);
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                if v >= start && forward.insert(v) {
                    queue.push_back(v);
                }
            }
        }
    }

    let mut rev_adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &u in &forward {
        if let Some(neighbors) = adj.get(u) {
            for &v in neighbors {
                if forward.contains(&v) {
                    rev_adj.entry(v).or_default().push(u);
                }
            }
        }
    }

    let mut backward = BTreeSet::new();
    backward.insert(start);
    queue.push_back(start);
    while let Some(u) = queue.pop_front() {
        if let Some(preds) = rev_adj.get(&u) {
            for &p in preds {
                if backward.insert(p) {
                    queue.push_back(p);
                }
            }
        }
    }
    backward
}

struct JohnsonState<'a> {
    start: usize,
    adj: &'a BTreeMap<usize, Vec<usize>>,
    nodes: &'a [String],
    blocked: BTreeSet<usize>,
    block_map: BTreeMap<usize, BTreeSet<usize>>,
    stack: Vec<usize>,
    cycles: &'a mut Vec<Vec<String>>,
    truncated: &'a mut bool,
}

impl JohnsonState<'_> {
    fn unblock(&mut self, start_node: usize) {
        let mut work = VecDeque::new();
        work.push_back(start_node);
        while let Some(u) = work.pop_front() {
            if self.blocked.remove(&u)
                && let Some(deps) = self.block_map.remove(&u)
            {
                for w in deps {
                    if self.blocked.contains(&w) {
                        work.push_back(w);
                    }
                }
            }
        }
    }

    fn circuit(&mut self, v: usize) -> bool {
        if *self.truncated {
            return false;
        }
        let mut found_cycle = false;
        self.stack.push(v);
        self.blocked.insert(v);

        let neighbors = self.adj.get(&v).cloned().unwrap_or_default();
        for w in neighbors {
            if *self.truncated {
                break;
            }
            if w == self.start {
                if self.cycles.len() < MAX_ASSET_GRAPH_CYCLES {
                    let mut path = Vec::with_capacity(self.stack.len() + 1);
                    for &idx in &self.stack {
                        if let Some(name) = self.nodes.get(idx) {
                            path.push(name.clone());
                        }
                    }
                    if let Some(name) = self.nodes.get(self.start) {
                        path.push(name.clone());
                    }
                    self.cycles.push(path);
                } else {
                    *self.truncated = true;
                }
                found_cycle = true;
            } else if !self.blocked.contains(&w) && self.circuit(w) {
                found_cycle = true;
            }
        }

        if found_cycle {
            self.unblock(v);
        } else {
            let neighbors = self.adj.get(&v).cloned().unwrap_or_default();
            for w in neighbors {
                self.block_map.entry(w).or_default().insert(v);
            }
        }

        self.stack.pop();
        found_cycle
    }
}

fn compute_graph_digest(
    assets: &BTreeMap<String, ParsedAssetNode>,
    explicit_roots: &BTreeSet<String>,
    max_budget_bytes: Option<u64>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_GRAPH_AUDIT_GRAPH_DIGEST_DOMAIN);
    hasher.write_u64(assets.len() as u64);
    for (id, node) in assets {
        hasher.write_str(id);
        hasher.write_u64(node.bytes);
        let unique_deps: BTreeSet<&str> = node.deps.iter().map(String::as_str).collect();
        hasher.write_u64(unique_deps.len() as u64);
        for dep in unique_deps {
            hasher.write_str(dep);
        }
    }
    hasher.write_u64(explicit_roots.len() as u64);
    for root in explicit_roots {
        hasher.write_str(root);
    }
    match max_budget_bytes {
        Some(limit) => {
            hasher.write_u32(1);
            hasher.write_u64(limit);
        }
        None => hasher.write_u32(0),
    }
    hash_to_hex(&hasher.finalize())
}

#[expect(clippy::too_many_arguments)]
fn compute_report_digest(
    graph_digest_blake3: &str,
    passed: bool,
    exit_code: u8,
    self_dependencies: &[String],
    cycles: &[Vec<String>],
    cycles_truncated: bool,
    dangling_references: &[DanglingReference],
    duplicate_asset_keys: &[DuplicateAssetKey],
    root_budgets: &[RootBudgetReport],
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_GRAPH_AUDIT_REPORT_DIGEST_DOMAIN);
    hasher.write_u64(ASSET_GRAPH_AUDIT_JSON_SCHEMA_VERSION);
    hasher.write_str(graph_digest_blake3);
    hasher.write_u32(u32::from(passed));
    hasher.write_u32(u32::from(exit_code));
    hasher.write_u32(u32::from(cycles_truncated));

    hasher.write_u64(self_dependencies.len() as u64);
    for id in self_dependencies {
        hasher.write_str(id);
    }

    hasher.write_u64(cycles.len() as u64);
    for cycle in cycles {
        hasher.write_u64(cycle.len() as u64);
        for node in cycle {
            hasher.write_str(node);
        }
    }

    hasher.write_u64(dangling_references.len() as u64);
    for item in dangling_references {
        hasher.write_str(&item.asset_id);
        hasher.write_str(&item.missing_dependency);
    }

    hasher.write_u64(duplicate_asset_keys.len() as u64);
    for dup in duplicate_asset_keys {
        hasher.write_str(&dup.asset_id);
        hasher.write_u64(dup.occurrences as u64);
    }

    hasher.write_u64(root_budgets.len() as u64);
    for rb in root_budgets {
        hasher.write_str(&rb.root_id);
        hasher.write_u64(rb.reachable_asset_count as u64);
        hasher.write_u64(rb.total_bytes);
        hasher.write_u64(rb.over_budget_bytes);
        hasher.write_u32(u32::from(rb.budget_exceeded));
    }

    hash_to_hex(&hasher.finalize())
}

#[derive(Debug, Clone)]
enum RawValue {
    Null,
    Bool(bool),
    U64(u64),
    I64(i64),
    Float,
    String(String),
    List(Vec<RawValue>),
    Map(Vec<(String, RawValue)>),
}

fn parse_manifest_value(
    text: &str,
    hint: Option<AssetGraphAuditInputFormat>,
) -> Result<(AssetGraphAuditInputFormat, RawValue), String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("manifest input is empty".to_string());
    }

    match hint {
        Some(AssetGraphAuditInputFormat::Json) => {
            let val = parse_json_raw(trimmed)?;
            Ok((AssetGraphAuditInputFormat::Json, val))
        }
        Some(AssetGraphAuditInputFormat::Ron) => {
            let val = parse_ron_raw(trimmed)?;
            Ok((AssetGraphAuditInputFormat::Ron, val))
        }
        None => {
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(val) = parse_json_raw(trimmed) {
                    return Ok((AssetGraphAuditInputFormat::Json, val));
                }
                let val = parse_ron_raw(trimmed)?;
                Ok((AssetGraphAuditInputFormat::Ron, val))
            } else {
                let val = parse_ron_raw(trimmed)?;
                Ok((AssetGraphAuditInputFormat::Ron, val))
            }
        }
    }
}

fn extract_manifest(root: &RawValue) -> Result<ParsedManifest, String> {
    let RawValue::Map(entries) = root else {
        return Err("manifest root must be an object/struct".to_string());
    };

    let mut schema_version: Option<u64> = None;
    let mut manifest_max_budget_bytes: Option<u64> = None;
    let mut explicit_roots = BTreeSet::new();
    let mut assets_field: Option<&RawValue> = None;

    for (key, val) in entries {
        match key.as_str() {
            "schema_version" => {
                schema_version = Some(extract_u64(val, "schema_version")?);
            }
            "max_budget_bytes" => {
                if !matches!(val, RawValue::Null) {
                    manifest_max_budget_bytes = Some(extract_u64(val, "max_budget_bytes")?);
                }
            }
            "roots" => {
                for root_id in extract_string_list(val, "roots")? {
                    explicit_roots.insert(root_id);
                }
            }
            "assets" => {
                assets_field = Some(val);
            }
            _ => {}
        }
    }

    let Some(assets_val) = assets_field else {
        return Err("manifest is missing required `assets` field".to_string());
    };

    let mut assets: BTreeMap<String, ParsedAssetNode> = BTreeMap::new();
    let mut key_counts: BTreeMap<String, usize> = BTreeMap::new();

    match assets_val {
        RawValue::Map(asset_entries) => {
            for (asset_id, node_val) in asset_entries {
                validate_asset_id(asset_id)?;
                let count = key_counts.entry(asset_id.clone()).or_insert(0);
                *count += 1;
                let (node, is_root) = extract_asset_node(node_val, asset_id)?;
                if is_root {
                    explicit_roots.insert(asset_id.clone());
                }
                assets.entry(asset_id.clone()).or_insert(node);
            }
        }
        RawValue::List(asset_items) => {
            for (idx, item) in asset_items.iter().enumerate() {
                let (asset_id, node, is_root) = extract_asset_list_item(item, idx)?;
                let count = key_counts.entry(asset_id.clone()).or_insert(0);
                *count += 1;
                if is_root {
                    explicit_roots.insert(asset_id.clone());
                }
                assets.entry(asset_id).or_insert(node);
            }
        }
        _ => {
            return Err("`assets` must be a list or map of asset definitions".to_string());
        }
    }

    let duplicate_asset_keys = key_counts
        .into_iter()
        .filter(|(_, occurrences)| *occurrences > 1)
        .map(|(asset_id, occurrences)| DuplicateAssetKey {
            asset_id,
            occurrences,
        })
        .collect();

    Ok(ParsedManifest {
        schema_version,
        manifest_max_budget_bytes,
        explicit_roots,
        assets,
        duplicate_asset_keys,
    })
}

fn validate_asset_id(id: &str) -> Result<(), String> {
    if id.trim().is_empty() {
        return Err("asset id must not be empty or whitespace".to_string());
    }
    Ok(())
}

fn extract_asset_list_item(
    item: &RawValue,
    idx: usize,
) -> Result<(String, ParsedAssetNode, bool), String> {
    let RawValue::Map(fields) = item else {
        return Err(format!("`assets[{idx}]` must be an object/struct"));
    };
    let mut id_opt: Option<String> = None;
    for (k, v) in fields {
        if matches!(k.as_str(), "id" | "key" | "name") {
            let s = extract_string(v, &format!("assets[{idx}].{k}"))?;
            validate_asset_id(&s)?;
            id_opt = Some(s);
            break;
        }
    }
    let Some(asset_id) = id_opt else {
        return Err(format!(
            "`assets[{idx}]` is missing required string field `id`"
        ));
    };
    let (node, is_root) = extract_asset_node(item, &asset_id)?;
    Ok((asset_id, node, is_root))
}

fn extract_asset_node(val: &RawValue, asset_id: &str) -> Result<(ParsedAssetNode, bool), String> {
    let RawValue::Map(fields) = val else {
        return Err(format!(
            "asset `{asset_id}` definition must be an object/struct"
        ));
    };
    let mut bytes_opt: Option<u64> = None;
    let mut deps: Vec<String> = Vec::new();
    let mut is_root = false;

    for (k, v) in fields {
        match k.as_str() {
            "bytes" | "size_bytes" | "budget_bytes" => {
                bytes_opt = Some(extract_u64(v, &format!("assets[{asset_id}].{k}"))?);
            }
            "deps" | "dependencies" => {
                deps = extract_string_list(v, &format!("assets[{asset_id}].{k}"))?;
            }
            "root" | "is_root" => {
                is_root = extract_bool(v, &format!("assets[{asset_id}].{k}"))?;
            }
            _ => {}
        }
    }

    let bytes = bytes_opt.unwrap_or(0);
    Ok((ParsedAssetNode { bytes, deps }, is_root))
}

fn extract_u64(val: &RawValue, field: &str) -> Result<u64, String> {
    match val {
        RawValue::U64(n) => Ok(*n),
        RawValue::I64(n) if *n >= 0 => {
            u64::try_from(*n).map_err(|_| format!("`{field}` must be a non-negative integer"))
        }
        _ => Err(format!("`{field}` must be a non-negative integer")),
    }
}

fn extract_bool(val: &RawValue, field: &str) -> Result<bool, String> {
    match val {
        RawValue::Bool(b) => Ok(*b),
        _ => Err(format!("`{field}` must be a boolean")),
    }
}

fn extract_string(val: &RawValue, field: &str) -> Result<String, String> {
    match val {
        RawValue::String(s) => Ok(s.clone()),
        _ => Err(format!("`{field}` must be a string")),
    }
}

fn extract_string_list(val: &RawValue, field: &str) -> Result<Vec<String>, String> {
    let RawValue::List(items) = val else {
        return Err(format!("`{field}` must be an array of strings"));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let s = extract_string(item, &format!("{field}[{idx}]"))?;
        validate_asset_id(&s)?;
        out.push(s);
    }
    Ok(out)
}

fn parse_json_raw(input: &str) -> Result<RawValue, String> {
    let mut parser = JsonRawParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(format!(
            "unexpected trailing token at byte offset {}",
            parser.pos
        ));
    }
    Ok(value)
}

struct JsonRawParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl JsonRawParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<RawValue, String> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON input".to_string());
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(RawValue::String),
            b't' => self.consume_literal(b"true", RawValue::Bool(true)),
            b'f' => self.consume_literal(b"false", RawValue::Bool(false)),
            b'n' => self.consume_literal(b"null", RawValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(format!(
                "unexpected JSON byte `{}` at offset {}",
                char::from(other),
                self.pos
            )),
        }
    }

    fn consume_literal(&mut self, lit: &[u8], val: RawValue) -> Result<RawValue, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<RawValue, String> {
        self.depth += 1;
        if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
            ));
        }
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(RawValue::Map(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected JSON string key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after JSON key at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawValue::Map(entries));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in JSON object at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<RawValue, String> {
        self.depth += 1;
        if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
            ));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(RawValue::List(items));
        }
        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawValue::List(items));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `]` in JSON array at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err("unterminated JSON string escape".to_string());
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(
                                        "unpaired UTF-16 high surrogate in JSON string".to_string()
                                    );
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(
                                        "invalid UTF-16 low surrogate in JSON string".to_string()
                                    );
                                }
                                let scalar = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    "invalid Unicode scalar in JSON string".to_string()
                                })?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    "invalid Unicode escape in JSON string".to_string()
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(format!("invalid JSON escape at offset {}", self.pos));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "unescaped control character in JSON string at offset {}",
                        self.pos
                    ));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let Some(ch) = rest.chars().next() else {
                        return Err("unterminated JSON string".to_string());
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err("incomplete \\uXXXX escape in JSON string".to_string());
        };
        let s = std::str::from_utf8(slice)
            .map_err(|_| "invalid hex escape in JSON string".to_string())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| format!("invalid hex digits `{s}` in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<RawValue, String> {
        let start = self.pos;
        let is_neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut has_digits = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                has_digits = true;
                self.pos += 1;
            } else {
                break;
            }
        }
        if !has_digits {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let mut frac_digits = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    frac_digits = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !frac_digits {
                return Err(format!("invalid JSON fraction at offset {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exp_digits = false;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    exp_digits = true;
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if !exp_digits {
                return Err(format!("invalid JSON exponent at offset {start}"));
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number".to_string())?;
        if is_float {
            Ok(RawValue::Float)
        } else if is_neg {
            let n = raw
                .parse::<i64>()
                .map_err(|_| format!("JSON integer out of range: `{raw}`"))?;
            Ok(RawValue::I64(n))
        } else {
            let n = raw
                .parse::<u64>()
                .map_err(|_| format!("JSON integer out of range: `{raw}`"))?;
            Ok(RawValue::U64(n))
        }
    }
}

fn parse_ron_raw(input: &str) -> Result<RawValue, String> {
    let mut parser = RonRawParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.bytes.len() {
        return Err(format!(
            "unexpected trailing RON token at byte offset {}",
            parser.pos
        ));
    }
    Ok(value)
}

struct RonRawParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl RonRawParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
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
                let mut block_depth = 1usize;
                while block_depth > 0 {
                    if self.bytes.get(self.pos..self.pos + 2) == Some(b"/*") {
                        block_depth += 1;
                        self.pos += 2;
                    } else if self.bytes.get(self.pos..self.pos + 2) == Some(b"*/") {
                        block_depth -= 1;
                        self.pos += 2;
                    } else if self.pos < self.bytes.len() {
                        self.pos += 1;
                    } else {
                        return Err("unterminated RON block comment".to_string());
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self) -> Result<RawValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err("unexpected end of RON input".to_string());
        };
        match b {
            b'(' => self.parse_parens(),
            b'[' => self.parse_list(),
            b'{' => self.parse_brace_map(),
            b'"' => self.parse_string().map(RawValue::String),
            b'-' | b'+' | b'0'..=b'9' => self.parse_number(),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_value(),
            other => Err(format!(
                "unexpected RON byte `{}` at offset {}",
                char::from(other),
                self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {start}"));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in RON identifier".to_string())?;
        Ok(s.to_string())
    }

    fn parse_ident_value(&mut self) -> Result<RawValue, String> {
        if self.peek() == Some(b'r') && matches!(self.bytes.get(self.pos + 1), Some(b'"' | b'#')) {
            return self.parse_raw_string().map(RawValue::String);
        }
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(RawValue::Bool(true)),
            "false" => Ok(RawValue::Bool(false)),
            "None" => Ok(RawValue::Null),
            "Some" => {
                if self.peek() != Some(b'(') {
                    return Err(format!("expected `(` after `Some` at offset {}", self.pos));
                }
                self.depth += 1;
                if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
                    return Err(format!(
                        "RON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
                    ));
                }
                self.pos += 1;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                if self.peek() != Some(b')') {
                    return Err(format!(
                        "expected `)` closing `Some(...)` at offset {}",
                        self.pos
                    ));
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(inner)
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_parens()
                } else {
                    Ok(RawValue::String(ident))
                }
            }
        }
    }

    fn parse_parens(&mut self) -> Result<RawValue, String> {
        self.depth += 1;
        if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
            ));
        }
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(RawValue::Map(Vec::new()));
        }

        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RawValue::Map(entries));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after RON field `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawValue::Map(entries));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `)` in RON struct at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_brace_map(&mut self) -> Result<RawValue, String> {
        self.depth += 1;
        if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
            ));
        }
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RawValue::Map(entries));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after RON map key `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawValue::Map(entries));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in RON map at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_list(&mut self) -> Result<RawValue, String> {
        self.depth += 1;
        if self.depth > MAX_ASSET_GRAPH_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeded limit of {MAX_ASSET_GRAPH_PARSE_DEPTH}"
            ));
        }
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.depth -= 1;
                return Ok(RawValue::List(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(RawValue::List(items));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `]` in RON list at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn parse_raw_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut hashes = 0usize;
        while self.peek() == Some(b'#') {
            hashes += 1;
            self.pos += 1;
        }
        if self.peek() != Some(b'"') {
            return Err(format!(
                "expected `\"` in RON raw string at offset {}",
                self.pos
            ));
        }
        self.pos += 1;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'"' {
                let end_quote = self.pos;
                self.pos += 1;
                let mut matched = 0usize;
                while matched < hashes && self.peek() == Some(b'#') {
                    matched += 1;
                    self.pos += 1;
                }
                if matched == hashes {
                    let s = std::str::from_utf8(&self.bytes[start..end_quote])
                        .map_err(|_| "invalid UTF-8 in RON raw string".to_string())?;
                    return Ok(s.to_string());
                }
            } else {
                self.pos += 1;
            }
        }
        Err("unterminated RON raw string".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err("unterminated RON string escape".to_string());
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        _ => {
                            return Err(format!("invalid RON escape at offset {}", self.pos));
                        }
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in RON string".to_string())?;
                    let Some(ch) = rest.chars().next() else {
                        return Err("unterminated RON string".to_string());
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err("unterminated RON string".to_string())
    }

    fn parse_number(&mut self) -> Result<RawValue, String> {
        let start = self.pos;
        let is_neg = match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                true
            }
            Some(b'+') => {
                self.pos += 1;
                false
            }
            _ => false,
        };
        let mut digits = String::new();
        if is_neg {
            digits.push('-');
        }
        let mut has_digits = false;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                has_digits = true;
                digits.push(char::from(b));
                self.pos += 1;
            } else if b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if !has_digits {
            return Err(format!("invalid RON number at offset {start}"));
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() || b == b'_' {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if is_float {
            Ok(RawValue::Float)
        } else if is_neg {
            let n = digits
                .parse::<i64>()
                .map_err(|_| format!("RON integer out of range: `{digits}`"))?;
            Ok(RawValue::I64(n))
        } else {
            let n = digits
                .parse::<u64>()
                .map_err(|_| format!("RON integer out of range: `{digits}`"))?;
            Ok(RawValue::U64(n))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_dag_json_and_ron_produce_identical_digests() {
        let json_manifest = r#"{
  "schema_version": 1,
  "roots": ["scene/main"],
  "max_budget_bytes": 10000,
  "assets": [
    { "id": "scene/main", "bytes": 1000, "deps": ["mesh/hero", "tex/shared"] },
    { "id": "mesh/hero", "bytes": 2500, "deps": ["mat/hero"] },
    { "id": "mat/hero", "bytes": 500, "deps": ["tex/shared"] },
    { "id": "tex/shared", "bytes": 4000, "deps": [] }
  ]
}"#;
        let ron_manifest = r#"AssetManifest(
    schema_version: 1,
    roots: ["scene/main",],
    max_budget_bytes: Some(10000),
    assets: {
        "tex/shared": (bytes: 4_000, deps: []),
        "mat/hero": (bytes: 500, deps: ["tex/shared"]),
        "mesh/hero": (bytes: 2_500, deps: ["mat/hero"]),
        "scene/main": (bytes: 1_000, deps: ["tex/shared", "mesh/hero"]),
    },
)"#;

        let opts = AssetGraphAuditOptions::default();
        let r_json = audit_asset_graph_bytes(
            "manifest.json",
            json_manifest.as_bytes(),
            Some(AssetGraphAuditInputFormat::Json),
            opts,
        )
        .expect("json audit");
        let r_ron = audit_asset_graph_bytes(
            "manifest.ron",
            ron_manifest.as_bytes(),
            Some(AssetGraphAuditInputFormat::Ron),
            opts,
        )
        .expect("ron audit");

        assert!(r_json.passed);
        assert!(r_ron.passed);
        assert_eq!(r_json.exit_code, EXIT_OK);
        assert_eq!(r_json.root_budgets.len(), 1);
        assert_eq!(r_json.root_budgets[0].total_bytes, 8000);
        assert_eq!(r_json.root_budgets[0].reachable_asset_count, 4);
        assert_eq!(r_json.graph_digest_blake3, r_ron.graph_digest_blake3);
        assert_eq!(r_json.report_digest_blake3, r_ron.report_digest_blake3);
    }

    #[test]
    fn detects_self_dependency_and_canonicalizes_multihop_cycles() {
        let json_manifest = r#"{
  "assets": [
    { "id": "z_self", "bytes": 100, "deps": ["z_self"] },
    { "id": "c_node", "bytes": 200, "deps": ["a_node"] },
    { "id": "a_node", "bytes": 300, "deps": ["b_node"] },
    { "id": "b_node", "bytes": 400, "deps": ["c_node"] }
  ]
}"#;
        let report = audit_asset_graph_bytes(
            "cycles.json",
            json_manifest.as_bytes(),
            Some(AssetGraphAuditInputFormat::Json),
            AssetGraphAuditOptions::default(),
        )
        .expect("audit cycles");

        assert!(!report.passed);
        assert_eq!(report.exit_code, EXIT_ASSET_GRAPH_AUDIT_VIOLATION);
        assert_eq!(report.self_dependencies, vec!["z_self".to_string()]);
        assert_eq!(
            report.cycles,
            vec![
                vec![
                    "a_node".to_string(),
                    "b_node".to_string(),
                    "c_node".to_string(),
                    "a_node".to_string()
                ],
                vec!["z_self".to_string(), "z_self".to_string()],
            ]
        );
    }

    #[test]
    fn detects_dangling_refs_duplicate_keys_and_budget_overflow() {
        let json_manifest = r#"{
  "roots": ["root_a", "missing_root"],
  "assets": {
    "root_a": { "bytes": 500, "deps": ["dep_b", "ghost_tex"] },
    "dep_b": { "bytes": 900, "deps": [] },
    "dep_b": { "bytes": 100, "deps": [] }
  }
}"#;
        let opts = AssetGraphAuditOptions {
            max_budget_bytes: Some(1000),
            format: AssetGraphAuditOutputFormat::Json,
        };
        let report = audit_asset_graph_bytes(
            "violations.json",
            json_manifest.as_bytes(),
            Some(AssetGraphAuditInputFormat::Json),
            opts,
        )
        .expect("audit violations");

        assert!(!report.passed);
        assert_eq!(report.exit_code, EXIT_ASSET_GRAPH_AUDIT_VIOLATION);
        assert_eq!(
            report.duplicate_asset_keys,
            vec![DuplicateAssetKey {
                asset_id: "dep_b".to_string(),
                occurrences: 2,
            }]
        );
        assert_eq!(
            report.dangling_references,
            vec![
                DanglingReference {
                    asset_id: "<roots>".to_string(),
                    missing_dependency: "missing_root".to_string(),
                },
                DanglingReference {
                    asset_id: "root_a".to_string(),
                    missing_dependency: "ghost_tex".to_string(),
                },
            ]
        );
        assert_eq!(report.budget_violations.len(), 1);
        assert_eq!(report.budget_violations[0].root_id, "root_a");
        assert_eq!(report.budget_violations[0].total_bytes, 1400);
        assert_eq!(report.budget_violations[0].over_budget_bytes, 400);
    }

    #[test]
    fn malformed_and_deeply_nested_inputs_never_panic() {
        let deep_json = format!(
            "{}{}",
            "[".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 10),
            "]".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 10)
        );
        let deep_ron = format!(
            "{}{}",
            "(".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 10),
            ")".repeat(MAX_ASSET_GRAPH_PARSE_DEPTH + 10)
        );
        let cases: &[(&str, &[u8])] = &[
            ("empty.json", b""),
            ("bad_utf8.json", &[0xFF, 0xFE, 0x00]),
            ("truncated.json", br#"{"assets": [{"id": "a""#),
            ("deep.json", deep_json.as_bytes()),
            ("deep.ron", deep_ron.as_bytes()),
            ("bad_ron.ron", b"AssetManifest(assets: /* unterminated"),
            ("neg_bytes.json", br#"{"assets":[{"id":"a","bytes":-5}]}"#),
        ];

        for (name, payload) in cases {
            let err =
                audit_asset_graph_bytes(name, payload, None, AssetGraphAuditOptions::default())
                    .expect_err("malformed input must error");
            assert_eq!(
                err.exit_code(),
                EXIT_ASSET_GRAPH_AUDIT_MALFORMED,
                "case `{name}` should return EXIT_ASSET_GRAPH_AUDIT_MALFORMED"
            );
        }
    }
}
