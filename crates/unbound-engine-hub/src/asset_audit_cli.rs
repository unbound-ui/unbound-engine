use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};

use unbound_engine_assets::is_meta_path;
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::{PROJECT_MANIFEST_FILE, normalize_display_path};
use crate::json::JsonValue;
use crate::{
    EXIT_ASSET_AUDIT_IO_ERROR, EXIT_ASSET_AUDIT_MALFORMED, EXIT_ASSET_AUDIT_VIOLATION, EXIT_OK,
    HubError,
};

pub const ASSET_AUDIT_JSON_SCHEMA_VERSION: u64 = 1;
pub const ASSET_AUDIT_INVENTORY_DIGEST_DOMAIN: &str = "unbound.hub.asset_audit.inventory.v1";
pub const ASSET_AUDIT_REPORT_DIGEST_DOMAIN: &str = "unbound.hub.asset_audit.report.v1";
pub const MAX_ASSET_AUDIT_WALK_DEPTH: usize = 64;
pub const MAX_ASSET_AUDIT_FILES: usize = 65_536;
pub const MAX_ASSET_AUDIT_FILE_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_ASSET_AUDIT_PARSE_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AssetAuditOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl AssetAuditOutputFormat {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AssetAuditOptions {
    pub strict_orphans: bool,
    pub format: AssetAuditOutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssetAuditIssueKind {
    DanglingReference,
    OrphanAsset,
    DuplicateContentHash,
    CaseCollisionPath,
}

impl AssetAuditIssueKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DanglingReference => "DanglingReference",
            Self::OrphanAsset => "OrphanAsset",
            Self::DuplicateContentHash => "DuplicateContentHash",
            Self::CaseCollisionPath => "CaseCollisionPath",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssetAuditSeverity {
    Warning,
    Error,
}

impl AssetAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetAuditDanglingReference {
    pub source_path: String,
    pub target_path: String,
    pub reference_field: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetAuditOrphanAsset {
    pub asset_path: String,
    pub size_bytes: u64,
    pub content_hash_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetAuditDuplicateContentHash {
    pub content_hash_blake3: String,
    pub size_bytes: u64,
    pub wasted_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetAuditCaseCollisionPath {
    pub canonical_lowercase_path: String,
    pub colliding_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AssetAuditFinding {
    pub kind: AssetAuditIssueKind,
    pub severity: AssetAuditSeverity,
    pub path: String,
    pub detail: String,
    pub related_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetAuditReport {
    pub project_dir: String,
    pub assets_prefix: Option<String>,
    pub strict_orphans: bool,
    pub scanned_file_count: usize,
    pub asset_file_count: usize,
    pub root_count: usize,
    pub reachable_asset_count: usize,
    pub reference_edge_count: usize,
    pub roots: Vec<String>,
    pub reachable_assets: Vec<String>,
    pub dangling_references: Vec<AssetAuditDanglingReference>,
    pub orphan_assets: Vec<AssetAuditOrphanAsset>,
    pub duplicate_content_hashes: Vec<AssetAuditDuplicateContentHash>,
    pub case_collision_paths: Vec<AssetAuditCaseCollisionPath>,
    pub findings: Vec<AssetAuditFinding>,
    pub inventory_digest_blake3: String,
    pub report_digest_blake3: String,
    pub passed: bool,
    pub exit_code: u8,
}

impl AssetAuditReport {
    #[must_use]
    pub fn blocking_issue_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == AssetAuditSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_issue_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity == AssetAuditSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn render(&self, format: AssetAuditOutputFormat) -> String {
        match format {
            AssetAuditOutputFormat::Text => self.render_text(),
            AssetAuditOutputFormat::Markdown => self.render_markdown(),
            AssetAuditOutputFormat::Json => self.to_json_value().to_pretty_string(),
        }
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::with_capacity(512);
        let status = if self.passed { "passed" } else { "violation" };
        let _ = writeln!(out, "asset-audit: {status}");
        let _ = writeln!(out, "project_dir: {}", self.project_dir);
        if let Some(prefix) = &self.assets_prefix {
            let _ = writeln!(out, "assets_prefix: {prefix}");
        }
        let _ = writeln!(out, "strict_orphans: {}", self.strict_orphans);
        let _ = writeln!(
            out,
            "summary: files={} assets={} roots={} reachable={} edges={} dangling={} orphans={} duplicates={} case_collisions={} errors={} warnings={}",
            self.scanned_file_count,
            self.asset_file_count,
            self.root_count,
            self.reachable_asset_count,
            self.reference_edge_count,
            self.dangling_references.len(),
            self.orphan_assets.len(),
            self.duplicate_content_hashes.len(),
            self.case_collision_paths.len(),
            self.blocking_issue_count(),
            self.warning_issue_count()
        );
        if !self.dangling_references.is_empty() {
            let _ = writeln!(out, "dangling_references:");
            for item in &self.dangling_references {
                let _ = writeln!(
                    out,
                    "  - [DanglingReference] {} ({}) -> {}",
                    item.source_path, item.reference_field, item.target_path
                );
            }
        }
        if !self.orphan_assets.is_empty() {
            let _ = writeln!(out, "orphan_assets:");
            for item in &self.orphan_assets {
                let _ = writeln!(
                    out,
                    "  - [OrphanAsset] {} ({} bytes, blake3={})",
                    item.asset_path, item.size_bytes, item.content_hash_blake3
                );
            }
        }
        if !self.duplicate_content_hashes.is_empty() {
            let _ = writeln!(out, "duplicate_content_hashes:");
            for item in &self.duplicate_content_hashes {
                let _ = writeln!(
                    out,
                    "  - [DuplicateContentHash] blake3={} size={} wasted={} paths=[{}]",
                    item.content_hash_blake3,
                    item.size_bytes,
                    item.wasted_bytes,
                    item.paths.join(", ")
                );
            }
        }
        if !self.case_collision_paths.is_empty() {
            let _ = writeln!(out, "case_collision_paths:");
            for item in &self.case_collision_paths {
                let _ = writeln!(
                    out,
                    "  - [CaseCollisionPath] {} -> [{}]",
                    item.canonical_lowercase_path,
                    item.colliding_paths.join(", ")
                );
            }
        }
        let _ = writeln!(
            out,
            "inventory_digest_blake3: {}",
            self.inventory_digest_blake3
        );
        let _ = writeln!(out, "report_digest_blake3: {}", self.report_digest_blake3);
        let _ = write!(out, "exit_code: {}", self.exit_code);
        out
    }

    #[must_use]
    pub fn render_markdown(&self) -> String {
        let mut out = String::with_capacity(768);
        let status = if self.passed { "PASSED" } else { "VIOLATION" };
        let _ = writeln!(out, "# Asset Audit Report ({status})");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Project Dir**: `{}`", self.project_dir);
        if let Some(prefix) = &self.assets_prefix {
            let _ = writeln!(out, "- **Assets Prefix**: `{prefix}`");
        }
        let _ = writeln!(out, "- **Strict Orphans**: `{}`", self.strict_orphans);
        let _ = writeln!(out, "- **Scanned Files**: `{}`", self.scanned_file_count);
        let _ = writeln!(out, "- **Asset Files**: `{}`", self.asset_file_count);
        let _ = writeln!(out, "- **Roots**: `{}`", self.root_count);
        let _ = writeln!(
            out,
            "- **Reachable Assets**: `{}`",
            self.reachable_asset_count
        );
        let _ = writeln!(
            out,
            "- **Reference Edges**: `{}`",
            self.reference_edge_count
        );
        let _ = writeln!(
            out,
            "- **Blocking Errors / Warnings**: `{}` / `{}`",
            self.blocking_issue_count(),
            self.warning_issue_count()
        );
        let _ = writeln!(
            out,
            "- **Inventory Digest (BLAKE3)**: `{}`",
            self.inventory_digest_blake3
        );
        let _ = writeln!(
            out,
            "- **Report Digest (BLAKE3)**: `{}`",
            self.report_digest_blake3
        );
        let _ = writeln!(out, "- **Exit Code**: `{}`", self.exit_code);

        if !self.dangling_references.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## DanglingReference");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Source | Field | Missing Target |");
            let _ = writeln!(out, "| --- | --- | --- |");
            for item in &self.dangling_references {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` |",
                    item.source_path, item.reference_field, item.target_path
                );
            }
        }

        if !self.orphan_assets.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## OrphanAsset");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Asset Path | Bytes | BLAKE3 |");
            let _ = writeln!(out, "| --- | ---: | --- |");
            for item in &self.orphan_assets {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | `{}` |",
                    item.asset_path, item.size_bytes, item.content_hash_blake3
                );
            }
        }

        if !self.duplicate_content_hashes.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## DuplicateContentHash");
            let _ = writeln!(out);
            let _ = writeln!(out, "| BLAKE3 | Size | Wasted | Paths |");
            let _ = writeln!(out, "| --- | ---: | ---: | --- |");
            for item in &self.duplicate_content_hashes {
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | `{}` |",
                    item.content_hash_blake3,
                    item.size_bytes,
                    item.wasted_bytes,
                    item.paths.join("`, `")
                );
            }
        }

        if !self.case_collision_paths.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "## CaseCollisionPath");
            let _ = writeln!(out);
            let _ = writeln!(out, "| Canonical Lowercase Path | Colliding Paths |");
            let _ = writeln!(out, "| --- | --- |");
            for item in &self.case_collision_paths {
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` |",
                    item.canonical_lowercase_path,
                    item.colliding_paths.join("`, `")
                );
            }
        }

        out.trim_end().to_string()
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let status = if self.passed { "passed" } else { "violation" };
        let dangling_json = self
            .dangling_references
            .iter()
            .map(|item| {
                JsonValue::object([
                    (
                        "kind",
                        JsonValue::string(AssetAuditIssueKind::DanglingReference.as_str()),
                    ),
                    ("source_path", JsonValue::string(item.source_path.clone())),
                    ("target_path", JsonValue::string(item.target_path.clone())),
                    (
                        "reference_field",
                        JsonValue::string(item.reference_field.clone()),
                    ),
                ])
            })
            .collect();
        let orphans_json = self
            .orphan_assets
            .iter()
            .map(|item| {
                JsonValue::object([
                    (
                        "kind",
                        JsonValue::string(AssetAuditIssueKind::OrphanAsset.as_str()),
                    ),
                    ("asset_path", JsonValue::string(item.asset_path.clone())),
                    ("size_bytes", JsonValue::U64(item.size_bytes)),
                    (
                        "content_hash_blake3",
                        JsonValue::string(item.content_hash_blake3.clone()),
                    ),
                ])
            })
            .collect();
        let duplicates_json = self
            .duplicate_content_hashes
            .iter()
            .map(|item| {
                JsonValue::object([
                    (
                        "kind",
                        JsonValue::string(AssetAuditIssueKind::DuplicateContentHash.as_str()),
                    ),
                    (
                        "content_hash_blake3",
                        JsonValue::string(item.content_hash_blake3.clone()),
                    ),
                    ("size_bytes", JsonValue::U64(item.size_bytes)),
                    ("wasted_bytes", JsonValue::U64(item.wasted_bytes)),
                    (
                        "paths",
                        JsonValue::Array(
                            item.paths
                                .iter()
                                .map(|path| JsonValue::string(path.clone()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let case_collisions_json = self
            .case_collision_paths
            .iter()
            .map(|item| {
                JsonValue::object([
                    (
                        "kind",
                        JsonValue::string(AssetAuditIssueKind::CaseCollisionPath.as_str()),
                    ),
                    (
                        "canonical_lowercase_path",
                        JsonValue::string(item.canonical_lowercase_path.clone()),
                    ),
                    (
                        "colliding_paths",
                        JsonValue::Array(
                            item.colliding_paths
                                .iter()
                                .map(|path| JsonValue::string(path.clone()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        let findings_json = self
            .findings
            .iter()
            .map(|finding| {
                JsonValue::object([
                    ("kind", JsonValue::string(finding.kind.as_str())),
                    ("severity", JsonValue::string(finding.severity.as_str())),
                    ("path", JsonValue::string(finding.path.clone())),
                    ("detail", JsonValue::string(finding.detail.clone())),
                    (
                        "related_paths",
                        JsonValue::Array(
                            finding
                                .related_paths
                                .iter()
                                .map(|path| JsonValue::string(path.clone()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();

        JsonValue::object([
            ("command", JsonValue::string("asset-audit")),
            (
                "schema_version",
                JsonValue::U64(ASSET_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("passed", JsonValue::Bool(self.passed)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("project_dir", JsonValue::string(self.project_dir.clone())),
            (
                "assets_prefix",
                self.assets_prefix
                    .as_ref()
                    .map_or(JsonValue::Null, |prefix| JsonValue::string(prefix.clone())),
            ),
            ("strict_orphans", JsonValue::Bool(self.strict_orphans)),
            (
                "scanned_file_count",
                JsonValue::usize(self.scanned_file_count),
            ),
            ("asset_file_count", JsonValue::usize(self.asset_file_count)),
            ("root_count", JsonValue::usize(self.root_count)),
            (
                "reachable_asset_count",
                JsonValue::usize(self.reachable_asset_count),
            ),
            (
                "reference_edge_count",
                JsonValue::usize(self.reference_edge_count),
            ),
            (
                "blocking_issue_count",
                JsonValue::usize(self.blocking_issue_count()),
            ),
            (
                "warning_issue_count",
                JsonValue::usize(self.warning_issue_count()),
            ),
            (
                "roots",
                JsonValue::Array(
                    self.roots
                        .iter()
                        .map(|root| JsonValue::string(root.clone()))
                        .collect(),
                ),
            ),
            (
                "reachable_assets",
                JsonValue::Array(
                    self.reachable_assets
                        .iter()
                        .map(|path| JsonValue::string(path.clone()))
                        .collect(),
                ),
            ),
            ("dangling_references", JsonValue::Array(dangling_json)),
            ("orphan_assets", JsonValue::Array(orphans_json)),
            (
                "duplicate_content_hashes",
                JsonValue::Array(duplicates_json),
            ),
            (
                "case_collision_paths",
                JsonValue::Array(case_collisions_json),
            ),
            ("findings", JsonValue::Array(findings_json)),
            (
                "inventory_digest_blake3",
                JsonValue::string(self.inventory_digest_blake3.clone()),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_blake3.clone()),
            ),
        ])
    }
}

#[must_use]
pub fn asset_audit_usage_text() -> String {
    [
        "usage:",
        "  unbound-engine-hub asset-audit <project_dir> [--strict-orphans] [--format text|markdown|json] [--markdown] [--json]",
        "",
        "options:",
        "  --strict-orphans   Treat unreferenced OrphanAsset findings as blocking gate failures",
        "  --format <fmt>     Output format: text (default), markdown, json",
        "  --markdown, --md   Shorthand for --format markdown",
        "  --json             Shorthand for --format json",
        "  -h, --help         Show this usage text",
        "",
        "exit codes:",
        &format!("  {EXIT_OK}    Asset dependency closure passed all blocking audit gates"),
        &format!("  {EXIT_ASSET_AUDIT_VIOLATION}  Detected blocking DanglingReference, DuplicateContentHash, CaseCollisionPath, or strict OrphanAsset violation"),
        &format!("  {EXIT_ASSET_AUDIT_IO_ERROR}  Invalid CLI arguments, missing/unreadable project directory, or scan limit exceeded"),
        &format!("  {EXIT_ASSET_AUDIT_MALFORMED}  Malformed RON/JSON scene/prefab/manifest syntax, invalid UTF-8, or exceeded nesting depth"),
    ]
    .join("\n")
}

pub(crate) fn run_asset_audit(args: &[String]) -> Result<String, HubError> {
    let mut format = AssetAuditOutputFormat::Text;
    let mut strict_orphans = false;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(asset_audit_usage_text()),
            "--strict-orphans" => strict_orphans = true,
            "--json" => format = AssetAuditOutputFormat::Json,
            "--markdown" | "--md" => format = AssetAuditOutputFormat::Markdown,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_FORMAT_VALUE",
                        "`--format` requires a value (`text`, `markdown`, or `json`)",
                    ));
                };
                match AssetAuditOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
                idx += 1;
            }
            other if other.starts_with("--format=") => {
                let raw = &other["--format=".len()..];
                match AssetAuditOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
            }
            other if other.starts_with('-') => {
                return Err(io_error(
                    format,
                    "",
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{other}` for `asset-audit`"),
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
            "MISSING_PROJECT_DIR",
            "missing required `<project_dir>` argument for `asset-audit`",
        ));
    }
    if positional.len() > 1 {
        return Err(io_error(
            format,
            &positional[0],
            "UNEXPECTED_POSITIONAL_ARGUMENT",
            &format!(
                "unexpected extra positional argument `{}` (expected single `<project_dir>`)",
                positional[1]
            ),
        ));
    }

    let options = AssetAuditOptions {
        strict_orphans,
        format,
    };
    let report = audit_project_assets_path(Path::new(&positional[0]), options)?;
    let rendered = report.render(format);
    if report.passed {
        Ok(rendered)
    } else {
        Err(HubError::AssetAuditViolation {
            code: "ASSET_AUDIT_VIOLATION",
            report: rendered,
        })
    }
}

struct ScannedFile {
    full_path: PathBuf,
    size_bytes: u64,
    content_hash_blake3: String,
    is_meta: bool,
    is_project_manifest: bool,
}

struct ProjectManifestHints {
    assets_prefix: Option<String>,
    entry_scene: Option<String>,
}

pub fn audit_project_assets_path(
    project_dir: &Path,
    options: AssetAuditOptions,
) -> Result<AssetAuditReport, HubError> {
    let display_dir = normalize_display_path(project_dir);
    let metadata = fs::metadata(project_dir).map_err(|err| {
        io_error(
            options.format,
            &display_dir,
            "PROJECT_DIR_IO_ERROR",
            &format!("failed to read metadata for `{display_dir}`: {err}"),
        )
    })?;
    if !metadata.is_dir() {
        return Err(io_error(
            options.format,
            &display_dir,
            "PROJECT_PATH_NOT_DIRECTORY",
            &format!("asset audit target `{display_dir}` is not a directory"),
        ));
    }

    let mut files: BTreeMap<String, ScannedFile> = BTreeMap::new();
    walk_project_dir(
        project_dir,
        project_dir,
        0,
        &mut files,
        options.format,
        &display_dir,
    )?;

    let manifest_hints =
        parse_project_manifest_hints(project_dir, &files, options.format, &display_dir)?;

    let assets_prefix = manifest_hints.assets_prefix.or_else(|| {
        if files.keys().any(|path| path.starts_with("assets/")) {
            Some("assets".to_string())
        } else {
            None
        }
    });

    let mut lowercase_groups: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rel_path in files.keys() {
        lowercase_groups
            .entry(rel_path.to_ascii_lowercase())
            .or_default()
            .insert(rel_path.clone());
    }
    let mut case_collision_paths: Vec<AssetAuditCaseCollisionPath> = Vec::new();
    for (canonical_lowercase_path, group) in lowercase_groups {
        if group.len() > 1 {
            case_collision_paths.push(AssetAuditCaseCollisionPath {
                canonical_lowercase_path,
                colliding_paths: group.into_iter().collect(),
            });
        }
    }

    let mut root_set: BTreeSet<String> = BTreeSet::new();
    let mut dangling_set: BTreeSet<AssetAuditDanglingReference> = BTreeSet::new();

    if let Some(entry_scene) = &manifest_hints.entry_scene {
        match resolve_reference_path(
            PROJECT_MANIFEST_FILE,
            entry_scene,
            assets_prefix.as_deref(),
            &files,
        ) {
            Some(resolved) => {
                root_set.insert(resolved);
            }
            None => {
                dangling_set.insert(AssetAuditDanglingReference {
                    source_path: PROJECT_MANIFEST_FILE.to_string(),
                    target_path: normalize_display_reference(entry_scene),
                    reference_field: "entry_scene".to_string(),
                });
            }
        }
    }

    for (rel_path, entry) in &files {
        if entry.is_meta || entry.is_project_manifest {
            continue;
        }
        if is_root_asset_path(rel_path) {
            root_set.insert(rel_path.clone());
        }
    }

    let mut reachable_assets: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for root in &root_set {
        if reachable_assets.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }

    let mut reference_edges: BTreeSet<(String, String, String)> = BTreeSet::new();

    while let Some(current_path) = queue.pop_front() {
        let Some(scanned) = files.get(&current_path) else {
            continue;
        };
        let Some(structured_format) = detect_structured_format(&current_path) else {
            continue;
        };
        let raw_bytes = fs::read(&scanned.full_path).map_err(|err| {
            io_error(
                options.format,
                &current_path,
                "ASSET_FILE_IO_ERROR",
                &format!("failed to read `{current_path}`: {err}"),
            )
        })?;
        let text = std::str::from_utf8(&raw_bytes).map_err(|err| {
            malformed_error(
                options.format,
                &current_path,
                "INVALID_UTF8",
                &format!("structured asset `{current_path}` is not valid UTF-8: {err}"),
            )
        })?;
        let parsed = match structured_format {
            StructuredFormat::Json => parse_json_raw(text),
            StructuredFormat::Ron => parse_ron_raw(text),
        }
        .map_err(|msg| {
            malformed_error(
                options.format,
                &current_path,
                "PARSE_ERROR",
                &format!("failed to parse `{current_path}`: {msg}"),
            )
        })?;

        let mut extracted_refs: Vec<(String, String)> = Vec::new();
        extract_references_from_value(&parsed, None, &mut extracted_refs);
        let mut unique_refs: BTreeSet<(String, String)> = BTreeSet::new();
        for (field, target) in extracted_refs {
            let trimmed = target.trim();
            if !trimmed.is_empty() {
                unique_refs.insert((field, trimmed.to_string()));
            }
        }

        for (field, raw_target) in unique_refs {
            match resolve_reference_path(
                &current_path,
                &raw_target,
                assets_prefix.as_deref(),
                &files,
            ) {
                Some(resolved_target) => {
                    reference_edges.insert((current_path.clone(), field, resolved_target.clone()));
                    if reachable_assets.insert(resolved_target.clone()) {
                        queue.push_back(resolved_target);
                    }
                }
                None => {
                    dangling_set.insert(AssetAuditDanglingReference {
                        source_path: current_path.clone(),
                        target_path: normalize_display_reference(&raw_target),
                        reference_field: field,
                    });
                }
            }
        }
    }

    let mut asset_file_count = 0usize;
    let mut orphan_assets: Vec<AssetAuditOrphanAsset> = Vec::new();
    let mut hash_groups: BTreeMap<String, Vec<(String, u64)>> = BTreeMap::new();

    for (rel_path, entry) in &files {
        if entry.is_meta || entry.is_project_manifest {
            continue;
        }
        asset_file_count += 1;
        if !reachable_assets.contains(rel_path) {
            orphan_assets.push(AssetAuditOrphanAsset {
                asset_path: rel_path.clone(),
                size_bytes: entry.size_bytes,
                content_hash_blake3: entry.content_hash_blake3.clone(),
            });
        }
        hash_groups
            .entry(entry.content_hash_blake3.clone())
            .or_default()
            .push((rel_path.clone(), entry.size_bytes));
    }

    let mut duplicate_content_hashes: Vec<AssetAuditDuplicateContentHash> = Vec::new();
    for (content_hash_blake3, mut group) in hash_groups {
        if group.len() > 1 {
            group.sort_by(|a, b| a.0.cmp(&b.0));
            let size_bytes = group[0].1;
            let duplicate_copies = u64::try_from(group.len().saturating_sub(1)).unwrap_or(0);
            let wasted_bytes = size_bytes.saturating_mul(duplicate_copies);
            let paths = group.into_iter().map(|(path, _)| path).collect();
            duplicate_content_hashes.push(AssetAuditDuplicateContentHash {
                content_hash_blake3,
                size_bytes,
                wasted_bytes,
                paths,
            });
        }
    }

    let dangling_references: Vec<AssetAuditDanglingReference> = dangling_set.into_iter().collect();
    let roots: Vec<String> = root_set.into_iter().collect();
    let reachable_vec: Vec<String> = reachable_assets.into_iter().collect();

    let mut findings: Vec<AssetAuditFinding> = Vec::new();
    for item in &dangling_references {
        findings.push(AssetAuditFinding {
            kind: AssetAuditIssueKind::DanglingReference,
            severity: AssetAuditSeverity::Error,
            path: item.source_path.clone(),
            detail: format!(
                "field `{}` references missing asset `{}`",
                item.reference_field, item.target_path
            ),
            related_paths: vec![item.target_path.clone()],
        });
    }
    let orphan_severity = if options.strict_orphans {
        AssetAuditSeverity::Error
    } else {
        AssetAuditSeverity::Warning
    };
    for item in &orphan_assets {
        findings.push(AssetAuditFinding {
            kind: AssetAuditIssueKind::OrphanAsset,
            severity: orphan_severity,
            path: item.asset_path.clone(),
            detail: format!(
                "unreferenced asset ({} bytes, blake3={})",
                item.size_bytes, item.content_hash_blake3
            ),
            related_paths: Vec::new(),
        });
    }
    for item in &duplicate_content_hashes {
        let primary_path = item.paths.first().cloned().unwrap_or_default();
        findings.push(AssetAuditFinding {
            kind: AssetAuditIssueKind::DuplicateContentHash,
            severity: AssetAuditSeverity::Error,
            path: primary_path,
            detail: format!(
                "duplicate content hash `{}` across {} files ({} wasted bytes)",
                item.content_hash_blake3,
                item.paths.len(),
                item.wasted_bytes
            ),
            related_paths: item.paths.clone(),
        });
    }
    for item in &case_collision_paths {
        findings.push(AssetAuditFinding {
            kind: AssetAuditIssueKind::CaseCollisionPath,
            severity: AssetAuditSeverity::Error,
            path: item.canonical_lowercase_path.clone(),
            detail: format!(
                "case-insensitive path collision across {} files",
                item.colliding_paths.len()
            ),
            related_paths: item.colliding_paths.clone(),
        });
    }
    findings.sort();

    let has_blocking = findings
        .iter()
        .any(|finding| finding.severity == AssetAuditSeverity::Error);
    let passed = !has_blocking;
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_ASSET_AUDIT_VIOLATION
    };

    let inventory_digest_blake3 = compute_inventory_digest(&files, &reference_edges);
    let report_digest_blake3 = compute_report_digest(&ReportDigestInput {
        strict_orphans: options.strict_orphans,
        assets_prefix: assets_prefix.as_deref(),
        scanned_file_count: files.len(),
        asset_file_count,
        roots: &roots,
        reachable_assets: &reachable_vec,
        reference_edge_count: reference_edges.len(),
        dangling_references: &dangling_references,
        orphan_assets: &orphan_assets,
        duplicate_content_hashes: &duplicate_content_hashes,
        case_collision_paths: &case_collision_paths,
        inventory_digest_blake3: &inventory_digest_blake3,
        passed,
        exit_code,
    });

    Ok(AssetAuditReport {
        project_dir: display_dir,
        assets_prefix,
        strict_orphans: options.strict_orphans,
        scanned_file_count: files.len(),
        asset_file_count,
        root_count: roots.len(),
        reachable_asset_count: reachable_vec.len(),
        reference_edge_count: reference_edges.len(),
        roots,
        reachable_assets: reachable_vec,
        dangling_references,
        orphan_assets,
        duplicate_content_hashes,
        case_collision_paths,
        findings,
        inventory_digest_blake3,
        report_digest_blake3,
        passed,
        exit_code,
    })
}

fn walk_project_dir(
    root: &Path,
    dir: &Path,
    depth: usize,
    files: &mut BTreeMap<String, ScannedFile>,
    format: AssetAuditOutputFormat,
    display_root: &str,
) -> Result<(), HubError> {
    if depth > MAX_ASSET_AUDIT_WALK_DEPTH {
        return Err(io_error(
            format,
            display_root,
            "WALK_DEPTH_EXCEEDED",
            &format!("directory traversal exceeded maximum depth of {MAX_ASSET_AUDIT_WALK_DEPTH}"),
        ));
    }
    let read_dir = fs::read_dir(dir).map_err(|err| {
        io_error(
            format,
            &normalize_display_path(dir),
            "DIR_READ_ERROR",
            &format!(
                "failed to read directory `{}`: {err}",
                normalize_display_path(dir)
            ),
        )
    })?;

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            io_error(
                format,
                &normalize_display_path(dir),
                "DIR_ENTRY_ERROR",
                &format!("failed to read directory entry: {err}"),
            )
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        if should_skip_entry_name(&name) {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|err| {
            io_error(
                format,
                &normalize_display_path(&path),
                "METADATA_IO_ERROR",
                &format!(
                    "failed to inspect `{}`: {err}",
                    normalize_display_path(&path)
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_project_dir(root, &path, depth + 1, files, format, display_root)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if files.len() >= MAX_ASSET_AUDIT_FILES {
            return Err(io_error(
                format,
                display_root,
                "FILE_COUNT_LIMIT_EXCEEDED",
                &format!("project exceeds maximum scanned file limit of {MAX_ASSET_AUDIT_FILES}"),
            ));
        }
        if meta.len() > MAX_ASSET_AUDIT_FILE_BYTES {
            return Err(io_error(
                format,
                &normalize_display_path(&path),
                "FILE_TOO_LARGE",
                &format!(
                    "file `{}` is {} bytes, exceeding limit of {MAX_ASSET_AUDIT_FILE_BYTES} bytes",
                    normalize_display_path(&path),
                    meta.len()
                ),
            ));
        }
        let rel = path.strip_prefix(root).map_err(|err| {
            io_error(
                format,
                &normalize_display_path(&path),
                "RELATIVE_PATH_ERROR",
                &format!("failed to compute relative path: {err}"),
            )
        })?;
        let rel_norm = normalize_rel_path(rel);
        let bytes = fs::read(&path).map_err(|err| {
            io_error(
                format,
                &rel_norm,
                "FILE_READ_ERROR",
                &format!("failed to read `{rel_norm}`: {err}"),
            )
        })?;
        let mut hasher = Blake3Hasher::new();
        hasher.write_bytes(&bytes);
        let content_hash_blake3 = hash_to_hex(&hasher.finalize());
        let is_meta = is_meta_path(&rel_norm)
            || rel_norm.to_ascii_lowercase().ends_with(".meta.ron")
            || rel_norm.to_ascii_lowercase().ends_with(".meta.json");
        let is_project_manifest = rel_norm == PROJECT_MANIFEST_FILE;

        files.insert(
            rel_norm,
            ScannedFile {
                full_path: path,
                size_bytes: meta.len(),
                content_hash_blake3,
                is_meta,
                is_project_manifest,
            },
        );
    }

    Ok(())
}

fn should_skip_entry_name(name: &str) -> bool {
    matches!(name, ".git" | "target" | "node_modules" | ".DS_Store")
}

fn normalize_rel_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for component in path.components() {
        if let Component::Normal(segment) = component {
            parts.push(segment.to_string_lossy().into_owned());
        }
    }
    parts.join("/")
}

fn parse_project_manifest_hints(
    project_dir: &Path,
    files: &BTreeMap<String, ScannedFile>,
    format: AssetAuditOutputFormat,
    display_dir: &str,
) -> Result<ProjectManifestHints, HubError> {
    if !files.contains_key(PROJECT_MANIFEST_FILE) {
        return Ok(ProjectManifestHints {
            assets_prefix: None,
            entry_scene: None,
        });
    }
    let manifest_path = project_dir.join(PROJECT_MANIFEST_FILE);
    let raw = fs::read_to_string(&manifest_path).map_err(|err| {
        malformed_error(
            format,
            PROJECT_MANIFEST_FILE,
            "PROJECT_MANIFEST_INVALID_UTF8",
            &format!("failed to read `{PROJECT_MANIFEST_FILE}` as UTF-8: {err}"),
        )
    })?;

    let mut assets_prefix: Option<String> = None;
    let mut entry_scene: Option<String> = None;

    for (line_idx, raw_line) in raw.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        let Some((key_raw, val_raw)) = line.split_once('=') else {
            return Err(malformed_error(
                format,
                PROJECT_MANIFEST_FILE,
                "PROJECT_MANIFEST_SYNTAX_ERROR",
                &format!(
                    "malformed line {} in `{PROJECT_MANIFEST_FILE}` inside `{display_dir}`",
                    line_idx + 1
                ),
            ));
        };
        let key = key_raw.trim();
        let val = val_raw.trim();
        if key == "assets_dir" {
            let parsed = parse_toml_string_literal(val).ok_or_else(|| {
                malformed_error(
                    format,
                    PROJECT_MANIFEST_FILE,
                    "PROJECT_MANIFEST_INVALID_FIELD",
                    "`assets_dir` in `unbound-project.toml` must be a quoted string",
                )
            })?;
            let normalized = normalize_clean_relative(&parsed).ok_or_else(|| {
                malformed_error(
                    format,
                    PROJECT_MANIFEST_FILE,
                    "PROJECT_MANIFEST_INVALID_PATH",
                    &format!("invalid `assets_dir` path `{parsed}` in `unbound-project.toml`"),
                )
            })?;
            assets_prefix = if normalized.is_empty() {
                None
            } else {
                Some(normalized)
            };
        } else if key == "entry_scene" {
            let parsed = parse_toml_string_literal(val).ok_or_else(|| {
                malformed_error(
                    format,
                    PROJECT_MANIFEST_FILE,
                    "PROJECT_MANIFEST_INVALID_FIELD",
                    "`entry_scene` in `unbound-project.toml` must be a quoted string",
                )
            })?;
            entry_scene = Some(parsed);
        }
    }

    Ok(ProjectManifestHints {
        assets_prefix,
        entry_scene,
    })
}

fn parse_toml_string_literal(raw: &str) -> Option<String> {
    let stripped = raw.split('#').next()?.trim();
    let is_double_quoted =
        stripped.len() >= 2 && stripped.starts_with('"') && stripped.ends_with('"');
    let is_single_quoted =
        stripped.len() >= 2 && stripped.starts_with('\'') && stripped.ends_with('\'');
    if is_double_quoted || is_single_quoted {
        Some(stripped[1..stripped.len() - 1].to_string())
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StructuredFormat {
    Json,
    Ron,
}

fn detect_structured_format(rel_path: &str) -> Option<StructuredFormat> {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".json") {
        Some(StructuredFormat::Json)
    } else if lower.ends_with(".ron") {
        Some(StructuredFormat::Ron)
    } else {
        None
    }
}

fn is_root_asset_path(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    if !lower.ends_with(".ron") && !lower.ends_with(".json") {
        return false;
    }
    if lower.ends_with(".scene.ron")
        || lower.ends_with(".scene.json")
        || lower.ends_with(".prefab.ron")
        || lower.ends_with(".prefab.json")
        || lower.ends_with(".manifest.ron")
        || lower.ends_with(".manifest.json")
    {
        return true;
    }
    let file_name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    if matches!(
        file_name,
        "manifest.ron"
            | "manifest.json"
            | "asset_manifest.ron"
            | "asset_manifest.json"
            | "asset-manifest.ron"
            | "asset-manifest.json"
            | "assets.ron"
            | "assets.json"
    ) {
        return true;
    }
    lower
        .split('/')
        .any(|segment| matches!(segment, "scenes" | "prefabs" | "manifests"))
}

fn normalize_display_reference(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    replaced.strip_prefix("./").unwrap_or(&replaced).to_string()
}

fn normalize_clean_relative(raw: &str) -> Option<String> {
    let replaced = raw.trim().replace('\\', "/");
    if replaced.is_empty() || replaced.starts_with('/') || replaced.contains(':') {
        return None;
    }
    let mut stack: Vec<&str> = Vec::new();
    for segment in replaced.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            part => stack.push(part),
        }
    }
    Some(stack.join("/"))
}

fn resolve_reference_path(
    source_path: &str,
    raw_ref: &str,
    assets_prefix: Option<&str>,
    files: &BTreeMap<String, ScannedFile>,
) -> Option<String> {
    let clean = normalize_clean_relative(raw_ref)?;
    if clean.is_empty() {
        return None;
    }
    if files.contains_key(&clean) {
        return Some(clean);
    }
    if let Some(prefix) = assets_prefix {
        let with_prefix = format!("{prefix}/{clean}");
        if files.contains_key(&with_prefix) {
            return Some(with_prefix);
        }
    }
    if let Some((parent, _)) = source_path.rsplit_once('/') {
        let combined = format!("{parent}/{clean}");
        if let Some(norm_combined) = normalize_clean_relative(&combined)
            && files.contains_key(&norm_combined)
        {
            return Some(norm_combined);
        }
    }
    None
}

fn is_reference_scalar_key(key: &str) -> bool {
    matches!(
        key,
        "path"
            | "asset"
            | "asset_path"
            | "prefab"
            | "scene"
            | "entry_scene"
            | "mesh"
            | "texture"
            | "material"
            | "audio"
            | "sound"
            | "shader"
            | "script"
            | "font"
            | "icon"
            | "source"
            | "albedo"
            | "normal"
            | "normal_map"
            | "roughness"
            | "metallic"
            | "clip"
            | "model"
            | "sprite"
            | "tilemap"
            | "skeleton"
            | "animation"
            | "target"
            | "file"
            | "ref"
            | "uri"
            | "src"
    )
}

fn is_reference_list_key(key: &str) -> bool {
    matches!(
        key,
        "deps"
            | "dependencies"
            | "references"
            | "refs"
            | "roots"
            | "scenes"
            | "prefabs"
            | "includes"
            | "imports"
            | "assets"
            | "entries"
            | "files"
            | "textures"
            | "meshes"
            | "materials"
            | "audio_clips"
            | "sounds"
            | "shaders"
            | "scripts"
            | "fonts"
            | "children_prefabs"
    )
}

fn is_asset_ref_tag(tag: &str) -> bool {
    matches!(tag, "Path" | "AssetRef" | "ByPath" | "AssetPath")
}

fn extract_references_from_value(
    value: &RawValue,
    field_context: Option<&str>,
    out: &mut Vec<(String, String)>,
) {
    match value {
        RawValue::Tagged { tag, inner } => {
            if is_asset_ref_tag(tag) {
                match inner.as_ref() {
                    RawValue::String(path) => {
                        let field = field_context.unwrap_or(tag.as_str()).to_string();
                        out.push((field, path.clone()));
                        return;
                    }
                    RawValue::Array(items) if items.len() == 1 => {
                        if let RawValue::String(path) = &items[0] {
                            let field = field_context.unwrap_or(tag.as_str()).to_string();
                            out.push((field, path.clone()));
                            return;
                        }
                    }
                    _ => {}
                }
            }
            extract_references_from_value(inner, field_context, out);
        }
        RawValue::Object(entries) => {
            for (key, val) in entries {
                let lower_key = key.to_ascii_lowercase();
                if is_reference_scalar_key(&lower_key) {
                    if let RawValue::String(path) = val {
                        out.push((key.clone(), path.clone()));
                        continue;
                    }
                    extract_references_from_value(val, Some(key.as_str()), out);
                } else if is_reference_list_key(&lower_key) {
                    match val {
                        RawValue::Array(items) => {
                            for item in items {
                                if let RawValue::String(path) = item {
                                    out.push((key.clone(), path.clone()));
                                } else {
                                    extract_references_from_value(item, Some(key.as_str()), out);
                                }
                            }
                        }
                        RawValue::String(path) => {
                            out.push((key.clone(), path.clone()));
                        }
                        other => {
                            extract_references_from_value(other, Some(key.as_str()), out);
                        }
                    }
                } else {
                    extract_references_from_value(val, Some(key.as_str()), out);
                }
            }
        }
        RawValue::Array(items) => {
            for item in items {
                extract_references_from_value(item, field_context, out);
            }
        }
        RawValue::Null | RawValue::Bool(_) | RawValue::Number(_) | RawValue::String(_) => {}
    }
}

fn compute_inventory_digest(
    files: &BTreeMap<String, ScannedFile>,
    edges: &BTreeSet<(String, String, String)>,
) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_AUDIT_INVENTORY_DIGEST_DOMAIN);
    hasher.write_u64(files.len() as u64);
    for (rel_path, entry) in files {
        hasher.write_str(rel_path);
        hasher.write_u64(entry.size_bytes);
        hasher.write_str(&entry.content_hash_blake3);
        hasher.write_bool(entry.is_meta);
        hasher.write_bool(entry.is_project_manifest);
    }
    hasher.write_u64(edges.len() as u64);
    for (src, field, dst) in edges {
        hasher.write_str(src);
        hasher.write_str(field);
        hasher.write_str(dst);
    }
    hash_to_hex(&hasher.finalize())
}

struct ReportDigestInput<'a> {
    strict_orphans: bool,
    assets_prefix: Option<&'a str>,
    scanned_file_count: usize,
    asset_file_count: usize,
    roots: &'a [String],
    reachable_assets: &'a [String],
    reference_edge_count: usize,
    dangling_references: &'a [AssetAuditDanglingReference],
    orphan_assets: &'a [AssetAuditOrphanAsset],
    duplicate_content_hashes: &'a [AssetAuditDuplicateContentHash],
    case_collision_paths: &'a [AssetAuditCaseCollisionPath],
    inventory_digest_blake3: &'a str,
    passed: bool,
    exit_code: u8,
}

fn compute_report_digest(input: &ReportDigestInput<'_>) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(ASSET_AUDIT_REPORT_DIGEST_DOMAIN);
    hasher.write_bool(input.strict_orphans);
    hasher.write_bool(input.passed);
    hasher.write_u32(u32::from(input.exit_code));
    hasher.write_str(input.assets_prefix.unwrap_or(""));
    hasher.write_u64(input.scanned_file_count as u64);
    hasher.write_u64(input.asset_file_count as u64);
    hasher.write_u64(input.reference_edge_count as u64);
    hasher.write_str(input.inventory_digest_blake3);

    hasher.write_u64(input.roots.len() as u64);
    for root in input.roots {
        hasher.write_str(root);
    }
    hasher.write_u64(input.reachable_assets.len() as u64);
    for path in input.reachable_assets {
        hasher.write_str(path);
    }
    hasher.write_u64(input.dangling_references.len() as u64);
    for item in input.dangling_references {
        hasher.write_str(&item.source_path);
        hasher.write_str(&item.reference_field);
        hasher.write_str(&item.target_path);
    }
    hasher.write_u64(input.orphan_assets.len() as u64);
    for item in input.orphan_assets {
        hasher.write_str(&item.asset_path);
        hasher.write_u64(item.size_bytes);
        hasher.write_str(&item.content_hash_blake3);
    }
    hasher.write_u64(input.duplicate_content_hashes.len() as u64);
    for item in input.duplicate_content_hashes {
        hasher.write_str(&item.content_hash_blake3);
        hasher.write_u64(item.size_bytes);
        hasher.write_u64(item.wasted_bytes);
        hasher.write_u64(item.paths.len() as u64);
        for path in &item.paths {
            hasher.write_str(path);
        }
    }
    hasher.write_u64(input.case_collision_paths.len() as u64);
    for item in input.case_collision_paths {
        hasher.write_str(&item.canonical_lowercase_path);
        hasher.write_u64(item.colliding_paths.len() as u64);
        for path in &item.colliding_paths {
            hasher.write_str(path);
        }
    }
    hash_to_hex(&hasher.finalize())
}

fn io_error(
    format: AssetAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::AssetAuditIoError {
        code,
        report: render_error_report(format, input_path, code, message, EXIT_ASSET_AUDIT_IO_ERROR),
    }
}

fn malformed_error(
    format: AssetAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::AssetAuditMalformed {
        code,
        report: render_error_report(
            format,
            input_path,
            code,
            message,
            EXIT_ASSET_AUDIT_MALFORMED,
        ),
    }
}

fn render_error_report(
    format: AssetAuditOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
    exit_code: u8,
) -> String {
    match format {
        AssetAuditOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("asset-audit")),
            (
                "schema_version",
                JsonValue::U64(ASSET_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("error")),
            ("passed", JsonValue::Bool(false)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("error_code", JsonValue::string(code)),
            ("project_dir", JsonValue::string(input_path)),
            ("message", JsonValue::string(message)),
        ])
        .to_pretty_string(),
        AssetAuditOutputFormat::Markdown => {
            format!(
                "# Asset Audit Error (`{code}`)\n\n- **Project Dir**: `{input_path}`\n- **Exit Code**: `{exit_code}`\n- **Message**: {message}"
            )
        }
        AssetAuditOutputFormat::Text => {
            format!("asset-audit error [{code}]: {message}")
        }
    }
}

enum RawValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<RawValue>),
    Object(Vec<(String, RawValue)>),
    Tagged { tag: String, inner: Box<RawValue> },
}

fn parse_json_raw(input: &str) -> Result<RawValue, String> {
    let mut parser = JsonRawParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos < parser.bytes.len() {
        return Err(format!("trailing JSON token at byte {}", parser.pos));
    }
    Ok(val)
}

struct JsonRawParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonRawParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawValue, String> {
        if depth > MAX_ASSET_AUDIT_PARSE_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeds limit of {MAX_ASSET_AUDIT_PARSE_DEPTH}"
            ));
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON input".to_string());
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(RawValue::String),
            b't' => self.expect_literal(b"true").map(|()| RawValue::Bool(true)),
            b'f' => self
                .expect_literal(b"false")
                .map(|()| RawValue::Bool(false)),
            b'n' => self.expect_literal(b"null").map(|()| RawValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(RawValue::Number),
            other => Err(format!(
                "unexpected JSON byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<RawValue, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(RawValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(format!("expected JSON object key at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected `:` after JSON key `{key}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RawValue::Object(entries));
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

    fn parse_array(&mut self, depth: usize) -> Result<RawValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(RawValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RawValue::Array(items));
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
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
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
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated JSON \\u escape".to_string())?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| "invalid UTF-8 in \\u escape".to_string())?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            let ch = char::from_u32(code).ok_or_else(|| {
                                "invalid unicode scalar in \\u escape".to_string()
                            })?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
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
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && !matches!(self.bytes[self.pos], b'"' | b'\\' | 0x00..=0x1F)
                    {
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 inside JSON string".to_string())?;
                    out.push_str(chunk);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(format!("invalid JSON fractional number at offset {start}"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(format!("invalid JSON exponent at offset {start}"));
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number".to_string())?;
        Ok(raw.to_string())
    }
}

fn parse_ron_raw(input: &str) -> Result<RawValue, String> {
    let mut parser = RonRawParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws_and_comments()?;
    let val = parser.parse_value(0)?;
    parser.skip_ws_and_comments()?;
    if parser.pos < parser.bytes.len() {
        return Err(format!("trailing RON token at byte {}", parser.pos));
    }
    Ok(val)
}

struct RonRawParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl RonRawParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'*') {
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if self.pos + 1 >= self.bytes.len() {
                        return Err("unterminated RON block comment".to_string());
                    }
                    if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'*' {
                        depth += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn parse_value(&mut self, depth: usize) -> Result<RawValue, String> {
        if depth > MAX_ASSET_AUDIT_PARSE_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds limit of {MAX_ASSET_AUDIT_PARSE_DEPTH}"
            ));
        }
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err("unexpected end of RON input".to_string());
        };
        match b {
            b'(' => self.parse_paren_group(depth + 1),
            b'[' => self.parse_list(depth + 1),
            b'{' => self.parse_map(depth + 1),
            b'"' => self.parse_quoted_string().map(RawValue::String),
            b'\'' => self.parse_char_literal().map(RawValue::String),
            b'-' | b'+' | b'0'..=b'9' => self.parse_number().map(RawValue::Number),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.parse_ident_or_tagged(depth + 1),
            other => Err(format!(
                "unexpected RON byte `{}` at offset {}",
                other as char, self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        if let Some(b'r') = self.peek()
            && self.peek_next() == Some(b'#')
        {
            self.pos += 2;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in RON identifier".to_string())?;
        Ok(raw.strip_prefix("r#").unwrap_or(raw).to_string())
    }

    fn parse_ident_or_tagged(&mut self, depth: usize) -> Result<RawValue, String> {
        if self.peek() == Some(b'r')
            && matches!(self.peek_next(), Some(b'"' | b'#'))
            && self.looks_like_raw_string()
        {
            return self.parse_raw_string().map(RawValue::String);
        }
        let ident = self.parse_ident()?;
        match ident.as_str() {
            "true" => return Ok(RawValue::Bool(true)),
            "false" => return Ok(RawValue::Bool(false)),
            "None" => return Ok(RawValue::Null),
            _ => {}
        }
        self.skip_ws_and_comments()?;
        if ident == "Some" && self.peek() == Some(b'(') {
            self.pos += 1;
            let inner = self.parse_value(depth)?;
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
                self.skip_ws_and_comments()?;
            }
            if self.peek() != Some(b')') {
                return Err(format!(
                    "expected `)` closing Some(...) at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            return Ok(inner);
        }
        if self.peek() == Some(b'(') {
            let inner = self.parse_paren_group(depth)?;
            return Ok(RawValue::Tagged {
                tag: ident,
                inner: Box::new(inner),
            });
        }
        Ok(RawValue::String(ident))
    }

    fn looks_like_raw_string(&self) -> bool {
        let mut cursor = self.pos + 1;
        while self.bytes.get(cursor) == Some(&b'#') {
            cursor += 1;
        }
        self.bytes.get(cursor) == Some(&b'"')
    }

    fn parse_raw_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut hashes = 0usize;
        while self.peek() == Some(b'#') {
            hashes += 1;
            self.pos += 1;
        }
        if self.peek() != Some(b'"') {
            return Err("expected `\"` starting RON raw string".to_string());
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            if self.bytes[self.pos] == b'"' {
                let end = self.pos;
                let mut matched = 0usize;
                while matched < hashes && self.bytes.get(end + 1 + matched) == Some(&b'#') {
                    matched += 1;
                }
                if matched == hashes {
                    self.pos = end + 1 + hashes;
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| "invalid UTF-8 in RON raw string".to_string())?;
                    return Ok(text.to_string());
                }
            }
            self.pos += 1;
        }
        Err("unterminated RON raw string".to_string())
    }

    fn parse_paren_group(&mut self, depth: usize) -> Result<RawValue, String> {
        self.pos += 1;
        self.skip_ws_and_comments()?;
        if self.peek() == Some(b')') {
            self.pos += 1;
            return Ok(RawValue::Null);
        }

        let save = self.pos;
        let is_named_struct = self.peek_is_struct_field();
        self.pos = save;

        if is_named_struct {
            let mut entries = Vec::new();
            loop {
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b')') {
                    self.pos += 1;
                    return Ok(RawValue::Object(entries));
                }
                let key = if self.peek() == Some(b'"') {
                    self.parse_quoted_string()?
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
                let val = self.parse_value(depth)?;
                entries.push((key, val));
                self.skip_ws_and_comments()?;
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b')') => {
                        self.pos += 1;
                        return Ok(RawValue::Object(entries));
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

        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(RawValue::Array(items));
            }
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    return Ok(RawValue::Array(items));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `)` in RON tuple at offset {}",
                        self.pos
                    ));
                }
            }
        }
    }

    fn peek_is_struct_field(&mut self) -> bool {
        if self.peek() == Some(b'"') {
            if self.parse_quoted_string().is_err() {
                return false;
            }
        } else if matches!(self.peek(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')) {
            if self.parse_ident().is_err() {
                return false;
            }
        } else {
            return false;
        }
        if self.skip_ws_and_comments().is_err() {
            return false;
        }
        self.peek() == Some(b':')
    }

    fn parse_list(&mut self, depth: usize) -> Result<RawValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(RawValue::Array(items));
            }
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(RawValue::Array(items));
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

    fn parse_map(&mut self, depth: usize) -> Result<RawValue, String> {
        self.pos += 1;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(RawValue::Object(entries));
            }
            let key_val = self.parse_value(depth)?;
            let key = match key_val {
                RawValue::String(s) | RawValue::Number(s) => s,
                RawValue::Bool(b) => b.to_string(),
                _ => String::new(),
            };
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` in RON map at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(RawValue::Object(entries));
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

    fn parse_quoted_string(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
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
                        b'\'' => out.push('\''),
                        other => out.push(other as char),
                    }
                }
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && !matches!(self.bytes[self.pos], b'"' | b'\\')
                    {
                        self.pos += 1;
                    }
                    let chunk = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in RON string".to_string())?;
                    out.push_str(chunk);
                }
            }
        }
        Err("unterminated RON string".to_string())
    }

    fn parse_char_literal(&mut self) -> Result<String, String> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'\'' {
                return Ok(out);
            }
            if b == b'\\' {
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err("unterminated RON char escape".to_string());
                };
                self.pos += 1;
                out.push(esc as char);
            } else {
                out.push(b as char);
            }
        }
        Err("unterminated RON char literal".to_string())
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if matches!(self.peek(), Some(b'-' | b'+')) {
            self.pos += 1;
        }
        let body_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'+' | b'-') {
                if matches!(b, b'+' | b'-')
                    && !matches!(
                        self.bytes.get(self.pos.saturating_sub(1)),
                        Some(b'e' | b'E')
                    )
                {
                    break;
                }
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == body_start {
            return Err(format!("invalid RON number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in RON number".to_string())?;
        Ok(raw.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        AssetAuditOptions, AssetAuditOutputFormat, audit_project_assets_path, parse_json_raw,
        parse_ron_raw,
    };
    use crate::{
        EXIT_ASSET_AUDIT_IO_ERROR, EXIT_ASSET_AUDIT_MALFORMED, EXIT_ASSET_AUDIT_VIOLATION, EXIT_OK,
    };

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "unbound_hub_asset_audit_unit_{label}_{}_{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn clean_ron_and_json_project_passes_with_deterministic_digest() {
        let dir = TestDir::new("clean");
        fs::create_dir_all(dir.0.join("assets/scenes")).expect("mkdir scenes");
        fs::create_dir_all(dir.0.join("assets/prefabs")).expect("mkdir prefabs");
        fs::create_dir_all(dir.0.join("assets/textures")).expect("mkdir textures");
        fs::write(
            dir.0.join("unbound-project.toml"),
            "schema_version = 1\nassets_dir = \"assets\"\nentry_scene = \"scenes/main.scene.ron\"\n",
        )
        .expect("write project manifest");
        fs::write(
            dir.0.join("assets/scenes/main.scene.ron"),
            "SceneAsset(name: \"main\", prefabs: [Path(\"prefabs/hero.prefab.json\")])",
        )
        .expect("write scene");
        fs::write(
            dir.0.join("assets/prefabs/hero.prefab.json"),
            r#"{"name":"hero","texture":"textures/hero.png"}"#,
        )
        .expect("write prefab");
        fs::write(dir.0.join("assets/textures/hero.png"), b"PNG_HERO_UNIQUE").expect("write png");

        let opts = AssetAuditOptions {
            strict_orphans: true,
            format: AssetAuditOutputFormat::Json,
        };
        let r1 = audit_project_assets_path(&dir.0, opts).expect("audit 1");
        let r2 = audit_project_assets_path(&dir.0, opts).expect("audit 2");

        assert!(r1.passed);
        assert_eq!(r1.exit_code, EXIT_OK);
        assert_eq!(r1.dangling_references.len(), 0);
        assert_eq!(r1.orphan_assets.len(), 0);
        assert_eq!(r1.duplicate_content_hashes.len(), 0);
        assert_eq!(r1.case_collision_paths.len(), 0);
        assert_eq!(r1.report_digest_blake3, r2.report_digest_blake3);
        assert_eq!(r1.render(opts.format), r2.render(opts.format));
    }

    #[test]
    fn strict_orphans_toggles_gate_for_orphan_only_project() {
        let dir = TestDir::new("orphan_gate");
        fs::create_dir_all(dir.0.join("scenes")).expect("mkdir scenes");
        fs::create_dir_all(dir.0.join("textures")).expect("mkdir textures");
        fs::write(
            dir.0.join("scenes/main.scene.json"),
            r#"{"texture":"textures/used.png"}"#,
        )
        .expect("write scene");
        fs::write(dir.0.join("textures/used.png"), b"USED_DATA").expect("write used");
        fs::write(dir.0.join("textures/unused.png"), b"UNUSED_DATA").expect("write unused");

        let relaxed = audit_project_assets_path(
            &dir.0,
            AssetAuditOptions {
                strict_orphans: false,
                format: AssetAuditOutputFormat::Json,
            },
        )
        .expect("relaxed audit");
        assert!(relaxed.passed);
        assert_eq!(relaxed.exit_code, EXIT_OK);
        assert_eq!(relaxed.orphan_assets.len(), 1);
        assert_eq!(relaxed.orphan_assets[0].asset_path, "textures/unused.png");

        let strict = audit_project_assets_path(
            &dir.0,
            AssetAuditOptions {
                strict_orphans: true,
                format: AssetAuditOutputFormat::Json,
            },
        )
        .expect("strict audit");
        assert!(!strict.passed);
        assert_eq!(strict.exit_code, EXIT_ASSET_AUDIT_VIOLATION);
        assert_eq!(strict.orphan_assets.len(), 1);
    }

    #[test]
    fn missing_dir_and_malformed_inputs_never_panic() {
        let missing = std::env::temp_dir().join("unbound_hub_asset_audit_nonexistent_dir_695");
        let _ = fs::remove_dir_all(&missing);
        let io_err = audit_project_assets_path(&missing, AssetAuditOptions::default())
            .expect_err("missing dir must error");
        assert_eq!(io_err.exit_code(), EXIT_ASSET_AUDIT_IO_ERROR);

        let dir = TestDir::new("malformed");
        fs::create_dir_all(dir.0.join("scenes")).expect("mkdir scenes");
        fs::write(
            dir.0.join("scenes/broken.scene.ron"),
            "SceneAsset(a: /* unterminated",
        )
        .expect("write broken ron");
        let malformed_err = audit_project_assets_path(&dir.0, AssetAuditOptions::default())
            .expect_err("malformed ron must error");
        assert_eq!(malformed_err.exit_code(), EXIT_ASSET_AUDIT_MALFORMED);

        assert!(parse_json_raw("{\"a\": [").is_err());
        assert!(parse_ron_raw("Foo(a: \"unterminated").is_err());
    }
}
