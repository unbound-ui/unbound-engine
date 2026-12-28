use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    MAX_MOD_MANIFEST_BYTES, MOD_MANIFEST_FILE_NAME, ModCapability, ModDependency, ModGameCompat,
    ModId, ModIntegrityAlgorithm, ModIntegrityManifest, ModLoadOrder, ModManifest, ModSemVer,
    ModValidationOptions, ModVersionReq, ScriptBackendKind, ScriptEntrySpec, ScriptStage,
    normalize_virtual_path, sha256_hex, validate_mod_manifest,
};
use unbound_engine_core::{Blake3Hasher, PieParticipant, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_COMPAT_CONFLICT, EXIT_MOD_COMPAT_IO_ERROR, EXIT_MOD_COMPAT_MALFORMED, EXIT_OK,
    HubError,
};

pub const MOD_COMPAT_MATRIX_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_COMPAT_MATRIX_INVENTORY_DIGEST_DOMAIN: &str =
    "unbound.hub.mod_compat_matrix.inventory.v1";
pub const MOD_COMPAT_MATRIX_REPORT_DIGEST_DOMAIN: &str = "unbound.hub.mod_compat_matrix.report.v1";
pub const MOD_COMPAT_MATRIX_RUNNER_STATE_DOMAIN: &str =
    "unbound.hub.mod_compat_matrix.runner_state.v1";
pub const MAX_MOD_COMPAT_MODS: usize = 256;
pub const MAX_MOD_COMPAT_WALK_DEPTH: usize = 32;
pub const MAX_MOD_COMPAT_FILES_PER_MOD: usize = 16_384;
pub const MAX_MOD_COMPAT_NESTING_DEPTH: usize = 32;

const MOD_JSON_MANIFEST_FILE_NAME: &str = "mod.json";
const MAX_MOD_VFS_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModCompatOutputFormat {
    #[default]
    Text,
    Markdown,
    Json,
}

impl ModCompatOutputFormat {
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
pub struct ModCompatMatrixOptions {
    pub fail_on_overlap: bool,
    pub format: ModCompatOutputFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModCompatIssueKind {
    VersionRangeIncompatible,
    ExplicitConflictDeclared,
    VfsPathOverlapConflict,
    CapabilityEscalationRisk,
}

impl ModCompatIssueKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VersionRangeIncompatible => "VersionRangeIncompatible",
            Self::ExplicitConflictDeclared => "ExplicitConflictDeclared",
            Self::VfsPathOverlapConflict => "VfsPathOverlapConflict",
            Self::CapabilityEscalationRisk => "CapabilityEscalationRisk",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModPairCompatStatus {
    Compatible,
    OverlapWarning,
    HardConflict,
}

impl ModPairCompatStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "Compatible",
            Self::OverlapWarning => "OverlapWarning",
            Self::HardConflict => "HardConflict",
        }
    }

    #[must_use]
    pub const fn short_cell(self) -> &'static str {
        match self {
            Self::Compatible => "OK",
            Self::OverlapWarning => "WARN",
            Self::HardConflict => "CONFLICT",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCompatModSummary {
    pub mod_id: String,
    pub name: String,
    pub version: String,
    pub source_path: String,
    pub capabilities: Vec<String>,
    pub vfs_file_count: usize,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModCompatFinding {
    pub kind: ModCompatIssueKind,
    pub severity: ModPairCompatStatus,
    pub mod_a: String,
    pub mod_b: String,
    pub detail: String,
    pub related_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModPairCompatEntry {
    pub mod_a: String,
    pub mod_b: String,
    pub status: ModPairCompatStatus,
    pub issue_kinds: Vec<ModCompatIssueKind>,
    pub details: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModVfsOverlapHotspot {
    pub vfs_path: String,
    pub mod_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModDisableRecommendation {
    pub mod_id: String,
    pub resolved_hard_conflicts: usize,
    pub conflicting_peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCompatMatrixReport {
    pub mods_dir: String,
    pub fail_on_overlap: bool,
    pub mod_count: usize,
    pub pair_count: usize,
    pub compatible_pair_count: usize,
    pub overlap_warning_pair_count: usize,
    pub hard_conflict_pair_count: usize,
    pub mods: Vec<ModCompatModSummary>,
    pub matrix: Vec<ModPairCompatEntry>,
    pub vfs_overlap_hotspots: Vec<ModVfsOverlapHotspot>,
    pub findings: Vec<ModCompatFinding>,
    pub recommended_disable_set: Vec<String>,
    pub disable_plan: Vec<ModDisableRecommendation>,
    pub inventory_digest_blake3: String,
    pub report_digest_blake3: String,
    pub passed: bool,
    pub exit_code: u8,
}

impl ModCompatMatrixReport {
    #[must_use]
    pub fn render(&self, format: ModCompatOutputFormat) -> String {
        match format {
            ModCompatOutputFormat::Text => self.to_plain_text(),
            ModCompatOutputFormat::Markdown => self.to_markdown(),
            ModCompatOutputFormat::Json => self.to_json_string(),
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.passed { "ok" } else { "failed" };
        let mut out = String::with_capacity(
            512 + self.mods.len() * 96
                + self.matrix.len() * 96
                + self.findings.len() * 128
                + self.vfs_overlap_hotspots.len() * 96,
        );
        let _ = write!(
            out,
            "mod-compat-matrix: status={status} exit_code={} mods_dir={} fail_on_overlap={} mods={} pairs={} compatible={} overlap_warnings={} hard_conflicts={} disable_count={} inventory_digest_blake3={} report_digest_blake3={}",
            self.exit_code,
            self.mods_dir,
            self.fail_on_overlap,
            self.mod_count,
            self.pair_count,
            self.compatible_pair_count,
            self.overlap_warning_pair_count,
            self.hard_conflict_pair_count,
            self.recommended_disable_set.len(),
            self.inventory_digest_blake3,
            self.report_digest_blake3,
        );

        out.push_str("\nmods:");
        if self.mods.is_empty() {
            out.push_str("\n  (none)");
        } else {
            for item in &self.mods {
                let caps = if item.capabilities.is_empty() {
                    String::from("none")
                } else {
                    item.capabilities.join(",")
                };
                let _ = write!(
                    out,
                    "\n  - {} v{} caps=[{}] vfs_files={} source={}",
                    item.mod_id, item.version, caps, item.vfs_file_count, item.source_path
                );
            }
        }

        out.push_str("\nmatrix:");
        if self.matrix.is_empty() {
            out.push_str("\n  (none)");
        } else {
            for entry in &self.matrix {
                let kinds = if entry.issue_kinds.is_empty() {
                    String::from("none")
                } else {
                    entry
                        .issue_kinds
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let _ = write!(
                    out,
                    "\n  - {} <-> {} status={} issues=[{}]",
                    entry.mod_a,
                    entry.mod_b,
                    entry.status.as_str(),
                    kinds
                );
            }
        }

        out.push_str("\nvfs_overlap_hotspots:");
        if self.vfs_overlap_hotspots.is_empty() {
            out.push_str("\n  (none)");
        } else {
            for hotspot in &self.vfs_overlap_hotspots {
                let _ = write!(
                    out,
                    "\n  - {} mods=[{}]",
                    hotspot.vfs_path,
                    hotspot.mod_ids.join(", ")
                );
            }
        }

        out.push_str("\nfindings:");
        if self.findings.is_empty() {
            out.push_str("\n  (none)");
        } else {
            for finding in &self.findings {
                let _ = write!(
                    out,
                    "\n  - [{}] {} pair={} <-> {} detail={}",
                    finding.severity.as_str(),
                    finding.kind.as_str(),
                    finding.mod_a,
                    finding.mod_b,
                    finding.detail
                );
                if !finding.related_paths.is_empty() {
                    let _ = write!(out, " paths=[{}]", finding.related_paths.join(", "));
                }
            }
        }

        out.push_str("\nrecommended_disable_set:");
        if self.recommended_disable_set.is_empty() {
            out.push_str(" (none)");
        } else {
            let _ = write!(out, " [{}]", self.recommended_disable_set.join(", "));
            for step in &self.disable_plan {
                let _ = write!(
                    out,
                    "\n  - disable={} resolves={} peers=[{}]",
                    step.mod_id,
                    step.resolved_hard_conflicts,
                    step.conflicting_peers.join(", ")
                );
            }
        }

        out
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let status = if self.passed { "PASSED" } else { "FAILED" };
        let mut out = String::with_capacity(
            768 + self.mods.len() * 120
                + self.matrix.len() * 112
                + self.findings.len() * 140
                + self.vfs_overlap_hotspots.len() * 96,
        );
        let _ = writeln!(out, "# Mod Compatibility Matrix Report ({status})");
        let _ = writeln!(out);
        let _ = writeln!(out, "- **Mods Directory**: `{}`", self.mods_dir);
        let _ = writeln!(out, "- **Fail On Overlap**: `{}`", self.fail_on_overlap);
        let _ = writeln!(out, "- **Exit Code**: `{}`", self.exit_code);
        let _ = writeln!(out, "- **Mods Scanned**: `{}`", self.mod_count);
        let _ = writeln!(
            out,
            "- **Pairs**: `{}` (Compatible: `{}`, OverlapWarning: `{}`, HardConflict: `{}`)",
            self.pair_count,
            self.compatible_pair_count,
            self.overlap_warning_pair_count,
            self.hard_conflict_pair_count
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

        let _ = writeln!(out);
        let _ = writeln!(out, "## Pairwise Compatibility Matrix");
        if self.mods.is_empty() {
            let _ = writeln!(out, "_No mods discovered._");
        } else {
            let mut status_lookup: BTreeMap<(&str, &str), ModPairCompatStatus> = BTreeMap::new();
            for entry in &self.matrix {
                status_lookup.insert((entry.mod_a.as_str(), entry.mod_b.as_str()), entry.status);
                status_lookup.insert((entry.mod_b.as_str(), entry.mod_a.as_str()), entry.status);
            }
            out.push_str("| Mod |");
            for item in &self.mods {
                let _ = write!(out, " `{}` |", item.mod_id);
            }
            out.push('\n');
            out.push_str("| --- |");
            for _ in &self.mods {
                out.push_str(" --- |");
            }
            out.push('\n');
            for row in &self.mods {
                let _ = write!(out, "| `{}` |", row.mod_id);
                for col in &self.mods {
                    if row.mod_id == col.mod_id {
                        out.push_str(" `-` |");
                    } else {
                        let cell = status_lookup
                            .get(&(row.mod_id.as_str(), col.mod_id.as_str()))
                            .copied()
                            .unwrap_or(ModPairCompatStatus::Compatible)
                            .short_cell();
                        let _ = write!(out, " {cell} |");
                    }
                }
                out.push('\n');
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Recommended Minimum Disabling Set");
        if self.recommended_disable_set.is_empty() {
            let _ = writeln!(out, "_No mods need to be disabled (0 HardConflicts)._");
        } else {
            let _ = writeln!(
                out,
                "| Step | Disable Mod | Resolved Hard Conflicts | Conflicting Peers |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for (idx, step) in self.disable_plan.iter().enumerate() {
                let peers = step
                    .conflicting_peers
                    .iter()
                    .map(|p| format!("`{p}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(
                    out,
                    "| {} | `{}` | {} | {} |",
                    idx + 1,
                    step.mod_id,
                    step.resolved_hard_conflicts,
                    peers
                );
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## VFS Path Overlap Hotspots");
        if self.vfs_overlap_hotspots.is_empty() {
            let _ = writeln!(out, "_No overlapping VFS override paths detected._");
        } else {
            let _ = writeln!(out, "| VFS Path | Overlapping Mods |");
            let _ = writeln!(out, "| --- | --- |");
            for hotspot in &self.vfs_overlap_hotspots {
                let mods = hotspot
                    .mod_ids
                    .iter()
                    .map(|m| format!("`{m}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "| `{}` | {} |", hotspot.vfs_path, mods);
            }
        }

        let _ = writeln!(out);
        let _ = writeln!(out, "## Findings");
        if self.findings.is_empty() {
            let _ = writeln!(out, "_No compatibility issues detected._");
        } else {
            let _ = writeln!(out, "| Severity | Kind | Pair | Detail |");
            let _ = writeln!(out, "| --- | --- | --- | --- |");
            for finding in &self.findings {
                let escaped_detail = finding.detail.replace('|', "\\|");
                let _ = writeln!(
                    out,
                    "| `{}` | `{}` | `{}` <-> `{}` | {} |",
                    finding.severity.as_str(),
                    finding.kind.as_str(),
                    finding.mod_a,
                    finding.mod_b,
                    escaped_detail
                );
            }
        }

        out.trim_end().to_owned()
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        self.to_json_value().to_pretty_string()
    }

    #[must_use]
    pub(crate) fn to_json_value(&self) -> JsonValue {
        let status = if self.passed { "ok" } else { "failed" };

        let mods_json = self
            .mods
            .iter()
            .map(|item| {
                JsonValue::object([
                    (
                        "capabilities",
                        JsonValue::Array(
                            item.capabilities
                                .iter()
                                .map(|cap| JsonValue::string(cap.clone()))
                                .collect(),
                        ),
                    ),
                    (
                        "manifest_sha256",
                        JsonValue::string(item.manifest_sha256.clone()),
                    ),
                    ("mod_id", JsonValue::string(item.mod_id.clone())),
                    ("name", JsonValue::string(item.name.clone())),
                    ("source_path", JsonValue::string(item.source_path.clone())),
                    ("version", JsonValue::string(item.version.clone())),
                    ("vfs_file_count", JsonValue::usize(item.vfs_file_count)),
                ])
            })
            .collect();

        let matrix_json = self
            .matrix
            .iter()
            .map(|entry| {
                JsonValue::object([
                    (
                        "details",
                        JsonValue::Array(
                            entry
                                .details
                                .iter()
                                .map(|d| JsonValue::string(d.clone()))
                                .collect(),
                        ),
                    ),
                    (
                        "issue_kinds",
                        JsonValue::Array(
                            entry
                                .issue_kinds
                                .iter()
                                .map(|k| JsonValue::string(k.as_str()))
                                .collect(),
                        ),
                    ),
                    ("mod_a", JsonValue::string(entry.mod_a.clone())),
                    ("mod_b", JsonValue::string(entry.mod_b.clone())),
                    ("status", JsonValue::string(entry.status.as_str())),
                ])
            })
            .collect();

        let hotspots_json = self
            .vfs_overlap_hotspots
            .iter()
            .map(|hotspot| {
                JsonValue::object([
                    (
                        "mod_ids",
                        JsonValue::Array(
                            hotspot
                                .mod_ids
                                .iter()
                                .map(|id| JsonValue::string(id.clone()))
                                .collect(),
                        ),
                    ),
                    ("vfs_path", JsonValue::string(hotspot.vfs_path.clone())),
                ])
            })
            .collect();

        let findings_json = self
            .findings
            .iter()
            .map(|finding| {
                JsonValue::object([
                    ("detail", JsonValue::string(finding.detail.clone())),
                    ("kind", JsonValue::string(finding.kind.as_str())),
                    ("mod_a", JsonValue::string(finding.mod_a.clone())),
                    ("mod_b", JsonValue::string(finding.mod_b.clone())),
                    (
                        "related_paths",
                        JsonValue::Array(
                            finding
                                .related_paths
                                .iter()
                                .map(|p| JsonValue::string(p.clone()))
                                .collect(),
                        ),
                    ),
                    ("severity", JsonValue::string(finding.severity.as_str())),
                ])
            })
            .collect();

        let disable_plan_json = self
            .disable_plan
            .iter()
            .map(|step| {
                JsonValue::object([
                    (
                        "conflicting_peers",
                        JsonValue::Array(
                            step.conflicting_peers
                                .iter()
                                .map(|peer| JsonValue::string(peer.clone()))
                                .collect(),
                        ),
                    ),
                    ("mod_id", JsonValue::string(step.mod_id.clone())),
                    (
                        "resolved_hard_conflicts",
                        JsonValue::usize(step.resolved_hard_conflicts),
                    ),
                ])
            })
            .collect();

        JsonValue::object([
            ("command", JsonValue::string("mod-compat-matrix")),
            (
                "compatible_pair_count",
                JsonValue::usize(self.compatible_pair_count),
            ),
            ("disable_plan", JsonValue::Array(disable_plan_json)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("fail_on_overlap", JsonValue::Bool(self.fail_on_overlap)),
            ("findings", JsonValue::Array(findings_json)),
            (
                "hard_conflict_pair_count",
                JsonValue::usize(self.hard_conflict_pair_count),
            ),
            (
                "inventory_digest_blake3",
                JsonValue::string(self.inventory_digest_blake3.clone()),
            ),
            ("matrix", JsonValue::Array(matrix_json)),
            ("mod_count", JsonValue::usize(self.mod_count)),
            ("mods", JsonValue::Array(mods_json)),
            ("mods_dir", JsonValue::string(self.mods_dir.clone())),
            (
                "overlap_warning_pair_count",
                JsonValue::usize(self.overlap_warning_pair_count),
            ),
            ("pair_count", JsonValue::usize(self.pair_count)),
            ("passed", JsonValue::Bool(self.passed)),
            (
                "recommended_disable_set",
                JsonValue::Array(
                    self.recommended_disable_set
                        .iter()
                        .map(|id| JsonValue::string(id.clone()))
                        .collect(),
                ),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_blake3.clone()),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_COMPAT_MATRIX_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            ("vfs_overlap_hotspots", JsonValue::Array(hotspots_json)),
        ])
    }
}

/// Optional stateful runner that encapsulates repeated offline evaluations
/// with explicit `reset()` and `PieParticipant` zero-residual lifecycle hooks.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModCompatMatrixRunner {
    run_count: u64,
    last_report_digest: Option<String>,
    pie_snapshot: Option<(u64, Option<String>)>,
}

impl ModCompatMatrixRunner {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            run_count: 0,
            last_report_digest: None,
            pie_snapshot: None,
        }
    }

    pub fn run(
        &mut self,
        mods_dir: &Path,
        options: ModCompatMatrixOptions,
    ) -> Result<ModCompatMatrixReport, HubError> {
        let report = analyze_mod_compat_matrix_path(mods_dir, options)?;
        self.run_count = self.run_count.saturating_add(1);
        self.last_report_digest = Some(report.report_digest_blake3.clone());
        Ok(report)
    }

    #[must_use]
    pub const fn run_count(&self) -> u64 {
        self.run_count
    }

    #[must_use]
    pub fn last_report_digest(&self) -> Option<&str> {
        self.last_report_digest.as_deref()
    }

    pub fn reset(&mut self) {
        self.run_count = 0;
        self.last_report_digest = None;
    }
}

impl PieParticipant for ModCompatMatrixRunner {
    fn participant_name(&self) -> &'static str {
        "hub.mod_compat_matrix_runner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some((self.run_count, self.last_report_digest.clone()));
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some((saved_count, saved_digest)) = self.pie_snapshot.take() {
            self.run_count = saved_count;
            self.last_report_digest = saved_digest;
        } else {
            self.reset();
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        let mut hasher = Blake3Hasher::new();
        hasher.write_str(MOD_COMPAT_MATRIX_RUNNER_STATE_DOMAIN);
        hasher.write_u64(self.run_count);
        match &self.last_report_digest {
            Some(digest) => {
                hasher.write_u64(1);
                hasher.write_str(digest);
            }
            None => {
                hasher.write_u64(0);
            }
        }
        hasher.finalize()
    }
}

#[must_use]
pub fn mod_compat_matrix_usage_text() -> String {
    [
        "usage:",
        "  unbound-engine-hub mod-compat-matrix <mods_dir> [--fail-on-overlap] [--format text|markdown|json] [--markdown] [--json]",
        "",
        "options:",
        "  --fail-on-overlap  Treat VFS path overlap warnings as blocking gate failures",
        "  --format <fmt>     Output format: text (default), markdown, json",
        "  --markdown, --md   Shorthand for --format markdown",
        "  --json             Shorthand for --format json",
        "  -h, --help         Show this usage text",
        "",
        "exit codes:",
        &format!("  {EXIT_OK}    Mod compatibility matrix passed all blocking gates"),
        &format!("  {EXIT_MOD_COMPAT_CONFLICT}  Detected HardConflict (or OverlapWarning when --fail-on-overlap is set)"),
        &format!("  {EXIT_MOD_COMPAT_IO_ERROR}  Invalid CLI arguments, missing/unreadable mods directory, or scan limit exceeded"),
        &format!("  {EXIT_MOD_COMPAT_MALFORMED}  Malformed RON/JSON manifest, invalid UTF-8, exceeded nesting depth, or duplicate ModId"),
    ]
    .join("\n")
}

pub(crate) fn run_mod_compat_matrix(args: &[String]) -> Result<String, HubError> {
    let mut format = ModCompatOutputFormat::Text;
    let mut fail_on_overlap = false;
    let mut positional: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        match arg {
            "-h" | "--help" => return Ok(mod_compat_matrix_usage_text()),
            "--fail-on-overlap" => fail_on_overlap = true,
            "--json" => format = ModCompatOutputFormat::Json,
            "--markdown" | "--md" => format = ModCompatOutputFormat::Markdown,
            "--format" => {
                let Some(raw) = args.get(idx + 1) else {
                    return Err(io_error(
                        format,
                        "",
                        "MISSING_FORMAT_VALUE",
                        "`--format` requires a value (`text`, `markdown`, or `json`)",
                    ));
                };
                match ModCompatOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
                idx += 1;
            }
            other if other.starts_with("--format=") => {
                let raw = &other["--format=".len()..];
                match ModCompatOutputFormat::parse(raw) {
                    Ok(parsed) => format = parsed,
                    Err(msg) => return Err(io_error(format, "", "INVALID_FORMAT", &msg)),
                }
            }
            other if other.starts_with('-') => {
                return Err(io_error(
                    format,
                    "",
                    "UNKNOWN_FLAG",
                    &format!("unknown flag `{other}` for `mod-compat-matrix`"),
                ));
            }
            value => positional.push(value.to_owned()),
        }
        idx += 1;
    }

    if positional.is_empty() {
        return Err(io_error(
            format,
            "",
            "MISSING_MODS_DIR",
            "missing required `<mods_dir>` argument for `mod-compat-matrix`",
        ));
    }
    if positional.len() > 1 {
        return Err(io_error(
            format,
            &positional[1],
            "UNEXPECTED_ARGUMENT",
            &format!(
                "unexpected positional argument `{}` for `mod-compat-matrix`",
                positional[1]
            ),
        ));
    }

    let mods_dir = &positional[0];
    if mods_dir.trim().is_empty() || mods_dir.contains('\0') {
        return Err(io_error(
            format,
            mods_dir,
            "INVALID_PATH",
            "mods directory path must not be empty or contain NUL bytes",
        ));
    }

    let options = ModCompatMatrixOptions {
        fail_on_overlap,
        format,
    };
    let report = analyze_mod_compat_matrix_path(Path::new(mods_dir), options)?;
    let rendered = report.render(format);
    if report.passed {
        Ok(rendered)
    } else {
        let code = if report.hard_conflict_pair_count > 0 {
            "MOD_COMPAT_HARD_CONFLICT"
        } else {
            "MOD_COMPAT_OVERLAP_CONFLICT"
        };
        Err(HubError::ModCompatConflict {
            code,
            report: rendered,
        })
    }
}

#[derive(Debug, Clone)]
struct LoadedMod {
    manifest: ModManifest,
    source_path: String,
    manifest_sha256: String,
    vfs_files: BTreeMap<String, String>,
}

pub fn analyze_mod_compat_matrix_path(
    mods_dir: &Path,
    options: ModCompatMatrixOptions,
) -> Result<ModCompatMatrixReport, HubError> {
    let display_dir = normalize_display_path(mods_dir);
    let meta = fs::metadata(mods_dir).map_err(|err| {
        io_error(
            options.format,
            &display_dir,
            "MODS_DIR_UNREADABLE",
            &format!("failed to read mods directory `{display_dir}`: {err}"),
        )
    })?;
    if !meta.is_dir() {
        return Err(io_error(
            options.format,
            &display_dir,
            "MODS_DIR_NOT_DIRECTORY",
            &format!("path `{display_dir}` is not a directory"),
        ));
    }

    let candidates = discover_mod_candidates(mods_dir, &display_dir, options.format)?;
    if candidates.len() > MAX_MOD_COMPAT_MODS {
        return Err(io_error(
            options.format,
            &display_dir,
            "TOO_MANY_MODS",
            &format!(
                "discovered {} mod entries in `{display_dir}`, exceeding limit {MAX_MOD_COMPAT_MODS}",
                candidates.len()
            ),
        ));
    }

    let mut loaded_mods: BTreeMap<ModId, LoadedMod> = BTreeMap::new();
    for candidate in candidates {
        let loaded = load_mod_candidate(mods_dir, &candidate, options.format)?;
        if loaded_mods.contains_key(&loaded.manifest.id) {
            return Err(malformed_error(
                options.format,
                &loaded.source_path,
                "DUPLICATE_MOD_ID",
                &format!(
                    "duplicate mod id `{}` detected in `{}`",
                    loaded.manifest.id, loaded.source_path
                ),
            ));
        }
        loaded_mods.insert(loaded.manifest.id.clone(), loaded);
    }

    Ok(build_compat_matrix_report(
        display_dir,
        &loaded_mods,
        options,
    ))
}

#[derive(Debug, Clone)]
enum ModCandidate {
    Directory {
        dir_path: PathBuf,
        manifest_path: PathBuf,
        is_json: bool,
    },
    StandaloneFile {
        manifest_path: PathBuf,
        is_json: bool,
    },
}

fn discover_mod_candidates(
    mods_dir: &Path,
    display_dir: &str,
    format: ModCompatOutputFormat,
) -> Result<Vec<ModCandidate>, HubError> {
    let read_dir = fs::read_dir(mods_dir).map_err(|err| {
        io_error(
            format,
            display_dir,
            "MODS_DIR_READ_ERROR",
            &format!("failed to list mods directory `{display_dir}`: {err}"),
        )
    })?;

    let mut sorted_entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            io_error(
                format,
                display_dir,
                "MODS_DIR_ENTRY_ERROR",
                &format!("failed to read entry in `{display_dir}`: {err}"),
            )
        })?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        sorted_entries.push((file_name, entry.path()));
    }
    sorted_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut candidates = Vec::new();
    for (_, path) in sorted_entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let ron_path = path.join(MOD_MANIFEST_FILE_NAME);
            let json_path = path.join(MOD_JSON_MANIFEST_FILE_NAME);
            if ron_path.is_file() {
                candidates.push(ModCandidate::Directory {
                    dir_path: path,
                    manifest_path: ron_path,
                    is_json: false,
                });
            } else if json_path.is_file() {
                candidates.push(ModCandidate::Directory {
                    dir_path: path,
                    manifest_path: json_path,
                    is_json: true,
                });
            }
        } else if meta.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            match ext.as_deref() {
                Some("ron") => candidates.push(ModCandidate::StandaloneFile {
                    manifest_path: path,
                    is_json: false,
                }),
                Some("json") => candidates.push(ModCandidate::StandaloneFile {
                    manifest_path: path,
                    is_json: true,
                }),
                _ => {}
            }
        }
    }

    Ok(candidates)
}

fn load_mod_candidate(
    mods_root: &Path,
    candidate: &ModCandidate,
    format: ModCompatOutputFormat,
) -> Result<LoadedMod, HubError> {
    let (dir_opt, manifest_path, is_json) = match candidate {
        ModCandidate::Directory {
            dir_path,
            manifest_path,
            is_json,
        } => (Some(dir_path.as_path()), manifest_path.as_path(), *is_json),
        ModCandidate::StandaloneFile {
            manifest_path,
            is_json,
        } => (None, manifest_path.as_path(), *is_json),
    };

    let rel_source = manifest_path
        .strip_prefix(mods_root)
        .map(normalize_display_path)
        .unwrap_or_else(|_| normalize_display_path(manifest_path));

    let raw_bytes = fs::read(manifest_path).map_err(|err| {
        io_error(
            format,
            &rel_source,
            "MANIFEST_READ_ERROR",
            &format!("failed to read mod manifest `{rel_source}`: {err}"),
        )
    })?;
    if raw_bytes.len() > MAX_MOD_MANIFEST_BYTES {
        return Err(malformed_error(
            format,
            &rel_source,
            "MANIFEST_TOO_LARGE",
            &format!(
                "mod manifest `{rel_source}` size {} exceeds limit {MAX_MOD_MANIFEST_BYTES}",
                raw_bytes.len()
            ),
        ));
    }

    let manifest_sha256 = sha256_hex(&raw_bytes);
    let raw_text = String::from_utf8(raw_bytes).map_err(|err| {
        malformed_error(
            format,
            &rel_source,
            "INVALID_UTF8",
            &format!("mod manifest `{rel_source}` is not valid UTF-8: {err}"),
        )
    })?;

    check_nesting_depth(&raw_text, MAX_MOD_COMPAT_NESTING_DEPTH).map_err(|err| {
        malformed_error(
            format,
            &rel_source,
            "EXCESSIVE_NESTING_DEPTH",
            &format!("mod manifest `{rel_source}` {err}"),
        )
    })?;

    let manifest = if is_json {
        parse_mod_manifest_from_json(&raw_text, &rel_source, format)?
    } else {
        ModManifest::from_ron_str(&raw_text).map_err(|err| {
            malformed_error(
                format,
                &rel_source,
                "MALFORMED_RON",
                &format!("failed to parse RON manifest `{rel_source}`: {err}"),
            )
        })?
    };

    // Reuse unbound-engine-assets SSOT manifest validation contract.
    let validation = validate_mod_manifest(&manifest, &ModValidationOptions::default());
    if !validation.is_ok() {
        let first_err = validation
            .diagnostics
            .iter()
            .map(|d| format!("[{}] {}", d.code.as_str(), d.message))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(malformed_error(
            format,
            &rel_source,
            "INVALID_MOD_MANIFEST",
            &format!("mod manifest `{rel_source}` failed schema validation: {first_err}"),
        ));
    }

    // Validate all declared dependency version_req strings up front.
    for (dep_id, dep) in &manifest.dependencies {
        if let Err(err) = ModVersionReq::parse(&dep.version_req) {
            return Err(malformed_error(
                format,
                &rel_source,
                "INVALID_VERSION_REQ",
                &format!(
                    "mod `{}` dependency `{dep_id}` has invalid version requirement `{}`: {err}",
                    manifest.id, dep.version_req
                ),
            ));
        }
    }

    let mut vfs_files: BTreeMap<String, String> = BTreeMap::new();
    for (raw_path, digest) in &manifest.integrity.files {
        if let Ok(norm) = normalize_virtual_path(raw_path) {
            let file_digest = digest
                .blake3
                .clone()
                .unwrap_or_else(|| digest.sha256.clone());
            vfs_files.insert(norm, file_digest);
        }
    }

    if let Some(dir_path) = dir_opt {
        collect_mod_dir_vfs_files(dir_path, dir_path, 0, &mut vfs_files, format)?;
    }

    Ok(LoadedMod {
        manifest,
        source_path: rel_source,
        manifest_sha256,
        vfs_files,
    })
}

fn collect_mod_dir_vfs_files(
    mod_root: &Path,
    current_dir: &Path,
    depth: usize,
    vfs_files: &mut BTreeMap<String, String>,
    format: ModCompatOutputFormat,
) -> Result<(), HubError> {
    if depth > MAX_MOD_COMPAT_WALK_DEPTH {
        let display = normalize_display_path(current_dir);
        return Err(io_error(
            format,
            &display,
            "MAX_WALK_DEPTH_EXCEEDED",
            &format!(
                "directory walk depth exceeded limit {MAX_MOD_COMPAT_WALK_DEPTH} at `{display}`"
            ),
        ));
    }

    let read_dir = fs::read_dir(current_dir).map_err(|err| {
        let display = normalize_display_path(current_dir);
        io_error(
            format,
            &display,
            "MOD_DIR_READ_ERROR",
            &format!("failed to read mod directory `{display}`: {err}"),
        )
    })?;

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|err| {
            let display = normalize_display_path(current_dir);
            io_error(
                format,
                &display,
                "MOD_DIR_ENTRY_ERROR",
                &format!("failed to read entry in `{display}`: {err}"),
            )
        })?;
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_mod_dir_vfs_files(mod_root, &path, depth + 1, vfs_files, format)?;
        } else if meta.is_file() {
            if depth == 0 && (name == MOD_MANIFEST_FILE_NAME || name == MOD_JSON_MANIFEST_FILE_NAME)
            {
                continue;
            }
            if vfs_files.len() >= MAX_MOD_COMPAT_FILES_PER_MOD {
                let display = normalize_display_path(mod_root);
                return Err(io_error(
                    format,
                    &display,
                    "TOO_MANY_MOD_FILES",
                    &format!(
                        "mod `{display}` exceeded maximum file limit {MAX_MOD_COMPAT_FILES_PER_MOD}"
                    ),
                ));
            }
            if meta.len() > MAX_MOD_VFS_FILE_BYTES {
                let display = normalize_display_path(&path);
                return Err(io_error(
                    format,
                    &display,
                    "MOD_FILE_TOO_LARGE",
                    &format!(
                        "mod file `{display}` size {} exceeds limit {MAX_MOD_VFS_FILE_BYTES}",
                        meta.len()
                    ),
                ));
            }
            let rel = path.strip_prefix(mod_root).unwrap_or(path.as_path());
            let rel_str = normalize_display_path(rel);
            let Ok(norm) = normalize_virtual_path(&rel_str) else {
                continue;
            };
            let bytes = fs::read(&path).map_err(|err| {
                let display = normalize_display_path(&path);
                io_error(
                    format,
                    &display,
                    "MOD_FILE_READ_ERROR",
                    &format!("failed to read mod file `{display}`: {err}"),
                )
            })?;
            let mut hasher = Blake3Hasher::new();
            hasher.write_bytes(&bytes);
            vfs_files.insert(norm, hash_to_hex(&hasher.finalize()));
        }
    }

    Ok(())
}

fn check_nesting_depth(raw: &str, max_depth: usize) -> Result<(), String> {
    let bytes = raw.as_bytes();
    let mut idx = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_line_comment = false;
    let mut block_comment_depth = 0usize;

    while idx < bytes.len() {
        let ch = bytes[idx];
        if in_line_comment {
            if ch == b'\n' {
                in_line_comment = false;
            }
            idx += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if ch == b'/' && idx + 1 < bytes.len() && bytes[idx + 1] == b'*' {
                block_comment_depth += 1;
                idx += 2;
                continue;
            }
            if ch == b'*' && idx + 1 < bytes.len() && bytes[idx + 1] == b'/' {
                block_comment_depth -= 1;
                idx += 2;
                continue;
            }
            idx += 1;
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == b'"' {
                in_string = false;
            }
            idx += 1;
            continue;
        }
        if ch == b'/' && idx + 1 < bytes.len() {
            if bytes[idx + 1] == b'/' {
                in_line_comment = true;
                idx += 2;
                continue;
            }
            if bytes[idx + 1] == b'*' {
                block_comment_depth = 1;
                idx += 2;
                continue;
            }
        }
        match ch {
            b'"' => in_string = true,
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return Err(format!(
                        "nesting depth {depth} exceeds maximum allowed depth {max_depth}"
                    ));
                }
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        idx += 1;
    }

    Ok(())
}

fn parse_mod_manifest_from_json(
    raw: &str,
    rel_source: &str,
    format: ModCompatOutputFormat,
) -> Result<ModManifest, HubError> {
    let parsed = ParsedJson::parse(raw).map_err(|err| {
        malformed_error(
            format,
            rel_source,
            "MALFORMED_JSON",
            &format!("failed to parse JSON manifest `{rel_source}`: {err}"),
        )
    })?;
    let Ok(obj) = parsed.as_object() else {
        return Err(malformed_error(
            format,
            rel_source,
            "MALFORMED_JSON",
            &format!("JSON manifest `{rel_source}` must be a top-level object"),
        ));
    };

    let schema_version = obj
        .get("schema_version")
        .and_then(|v| v.as_u64().ok())
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "missing or invalid `schema_version` in JSON manifest",
            )
        })?;

    let id_str = obj.get("id").and_then(|v| v.as_str().ok()).ok_or_else(|| {
        malformed_error(
            format,
            rel_source,
            "MALFORMED_JSON",
            "missing or invalid `id` in JSON manifest",
        )
    })?;
    let id = ModId::parse(id_str)
        .map_err(|err| malformed_error(format, rel_source, "INVALID_MOD_ID", &err))?;

    let name = obj
        .get("name")
        .and_then(|v| v.as_str().ok())
        .ok_or_else(|| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "missing or invalid `name` in JSON manifest",
            )
        })?
        .to_owned();

    let version_str = obj
        .get("version")
        .and_then(|v| v.as_str().ok())
        .ok_or_else(|| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "missing or invalid `version` in JSON manifest",
            )
        })?;
    let version = ModSemVer::parse(version_str)
        .map_err(|err| malformed_error(format, rel_source, "INVALID_MOD_VERSION", &err))?;

    let engine_compat = obj
        .get("engine_compat")
        .and_then(|v| v.as_str().ok())
        .ok_or_else(|| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "missing or invalid `engine_compat` in JSON manifest",
            )
        })?
        .to_owned();

    let game_compat = match obj.get("game_compat") {
        None | Some(ParsedJson::Null) => None,
        Some(val) => {
            let gc_obj = val.as_object().map_err(|_| {
                malformed_error(
                    format,
                    rel_source,
                    "MALFORMED_JSON",
                    "`game_compat` must be an object or null",
                )
            })?;
            let game_id = gc_obj
                .get("game_id")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| {
                    malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        "missing `game_compat.game_id`",
                    )
                })?
                .to_owned();
            let version_req = gc_obj
                .get("version_req")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| {
                    malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        "missing `game_compat.version_req`",
                    )
                })?
                .to_owned();
            Some(ModGameCompat {
                game_id,
                version_req,
            })
        }
    };

    let mut dependencies = BTreeMap::new();
    if let Some(deps_val) = obj.get("dependencies") {
        let deps_obj = deps_val.as_object().map_err(|_| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "`dependencies` must be an object",
            )
        })?;
        for (dep_key, dep_val) in deps_obj {
            let dep_id = ModId::parse(dep_key.as_str())
                .map_err(|err| malformed_error(format, rel_source, "INVALID_MOD_ID", &err))?;
            let dep_obj = dep_val.as_object().map_err(|_| {
                malformed_error(
                    format,
                    rel_source,
                    "MALFORMED_JSON",
                    "dependency entry must be an object",
                )
            })?;
            let version_req = dep_obj
                .get("version_req")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| {
                    malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        "missing `dependencies.<id>.version_req`",
                    )
                })?
                .to_owned();
            let optional = dep_obj
                .get("optional")
                .and_then(|v| v.as_bool().ok())
                .unwrap_or(false);
            let order = match dep_obj.get("order").and_then(|v| v.as_str().ok()) {
                None | Some("LoadAfter") => ModLoadOrder::LoadAfter,
                Some("LoadBefore") => ModLoadOrder::LoadBefore,
                Some(other) => {
                    return Err(malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        &format!("invalid dependency load order `{other}`"),
                    ));
                }
            };
            dependencies.insert(
                dep_id,
                ModDependency {
                    version_req,
                    optional,
                    order,
                },
            );
        }
    }

    let mut conflicts = BTreeSet::new();
    if let Some(conflicts_val) = obj.get("conflicts") {
        let conflicts_arr = conflicts_val.as_array().map_err(|_| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "`conflicts` must be an array",
            )
        })?;
        for item in conflicts_arr {
            let raw_id = item.as_str().map_err(|_| {
                malformed_error(
                    format,
                    rel_source,
                    "MALFORMED_JSON",
                    "conflict entry must be a string",
                )
            })?;
            let cid = ModId::parse(raw_id)
                .map_err(|err| malformed_error(format, rel_source, "INVALID_MOD_ID", &err))?;
            conflicts.insert(cid);
        }
    }

    let mut capabilities = BTreeSet::new();
    if let Some(caps_val) = obj.get("capabilities") {
        let caps_arr = caps_val.as_array().map_err(|_| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "`capabilities` must be an array",
            )
        })?;
        for item in caps_arr {
            let cap_str = item.as_str().map_err(|_| {
                malformed_error(
                    format,
                    rel_source,
                    "MALFORMED_JSON",
                    "capability entry must be a string",
                )
            })?;
            let cap = match cap_str {
                "AssetsOverlay" => ModCapability::AssetsOverlay,
                "ConfigPatch" => ModCapability::ConfigPatch,
                "ScriptCha" => ModCapability::ScriptCha,
                "ScriptWasm" => ModCapability::ScriptWasm,
                "NativePlugin" => ModCapability::NativePlugin,
                other => {
                    return Err(malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        &format!("unknown capability `{other}` in JSON manifest"),
                    ));
                }
            };
            capabilities.insert(cap);
        }
    }

    let mut entry_scripts = Vec::new();
    if let Some(scripts_val) = obj.get("entry_scripts") {
        let scripts_arr = scripts_val.as_array().map_err(|_| {
            malformed_error(
                format,
                rel_source,
                "MALFORMED_JSON",
                "`entry_scripts` must be an array",
            )
        })?;
        for item in scripts_arr {
            let s_obj = item.as_object().map_err(|_| {
                malformed_error(
                    format,
                    rel_source,
                    "MALFORMED_JSON",
                    "entry script item must be an object",
                )
            })?;
            let path = s_obj
                .get("path")
                .and_then(|v| v.as_str().ok())
                .ok_or_else(|| {
                    malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        "missing `entry_scripts[].path`",
                    )
                })?
                .to_owned();
            let backend = match s_obj.get("backend").and_then(|v| v.as_str().ok()) {
                Some("ChaScript") => ScriptBackendKind::ChaScript,
                Some("Wasm") => ScriptBackendKind::Wasm,
                Some("Native") => ScriptBackendKind::Native,
                other => {
                    return Err(malformed_error(
                        format,
                        rel_source,
                        "MALFORMED_JSON",
                        &format!("invalid script backend `{other:?}`"),
                    ));
                }
            };
            let mut stages = Vec::new();
            if let Some(stages_arr) = s_obj.get("stages").and_then(|v| v.as_array().ok()) {
                for st in stages_arr {
                    let stage = match st.as_str().ok() {
                        Some("Init") => ScriptStage::Init,
                        Some("FixedUpdate") => ScriptStage::FixedUpdate,
                        Some("Update") => ScriptStage::Update,
                        Some("RenderExtract") => ScriptStage::RenderExtract,
                        other => {
                            return Err(malformed_error(
                                format,
                                rel_source,
                                "MALFORMED_JSON",
                                &format!("invalid script stage `{other:?}`"),
                            ));
                        }
                    };
                    stages.push(stage);
                }
            }
            let max_ops_per_tick = s_obj.get("max_ops_per_tick").and_then(|v| v.as_u64().ok());
            entry_scripts.push(ScriptEntrySpec {
                path,
                backend,
                stages,
                max_ops_per_tick,
            });
        }
    }

    Ok(ModManifest {
        schema_version,
        id,
        name,
        version,
        engine_compat,
        game_compat,
        dependencies,
        conflicts,
        capabilities,
        entry_scripts,
        integrity: ModIntegrityManifest {
            algorithm: ModIntegrityAlgorithm::Sha256,
            files: BTreeMap::new(),
            bundle_sha256: None,
        },
    })
}

fn capability_tier(caps: &BTreeSet<ModCapability>) -> u8 {
    if caps.contains(&ModCapability::NativePlugin) {
        2
    } else if caps.contains(&ModCapability::ScriptWasm) || caps.contains(&ModCapability::ScriptCha)
    {
        1
    } else {
        0
    }
}

fn build_compat_matrix_report(
    mods_dir: String,
    loaded_mods: &BTreeMap<ModId, LoadedMod>,
    options: ModCompatMatrixOptions,
) -> ModCompatMatrixReport {
    let mod_ids: Vec<&ModId> = loaded_mods.keys().collect();
    let mods_summary: Vec<ModCompatModSummary> = loaded_mods
        .values()
        .map(|item| ModCompatModSummary {
            mod_id: item.manifest.id.as_str().to_owned(),
            name: item.manifest.name.clone(),
            version: item.manifest.version.to_string(),
            source_path: item.source_path.clone(),
            capabilities: item
                .manifest
                .capabilities
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect(),
            vfs_file_count: item.vfs_files.len(),
            manifest_sha256: item.manifest_sha256.clone(),
        })
        .collect();

    // Build VFS overlap hotspots across all mods.
    let mut vfs_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, item) in loaded_mods {
        for vfs_path in item.vfs_files.keys() {
            vfs_owners
                .entry(vfs_path.clone())
                .or_default()
                .insert(id.as_str().to_owned());
        }
    }
    let vfs_overlap_hotspots: Vec<ModVfsOverlapHotspot> = vfs_owners
        .into_iter()
        .filter(|(_, owners)| owners.len() > 1)
        .map(|(vfs_path, owners)| ModVfsOverlapHotspot {
            vfs_path,
            mod_ids: owners.into_iter().collect(),
        })
        .collect();

    let mut matrix = Vec::new();
    let mut findings = Vec::new();
    let mut hard_conflict_edges: BTreeSet<(String, String)> = BTreeSet::new();

    for i in 0..mod_ids.len() {
        for j in (i + 1)..mod_ids.len() {
            let id_a = mod_ids[i];
            let id_b = mod_ids[j];
            let mod_a = &loaded_mods[id_a];
            let mod_b = &loaded_mods[id_b];
            let a_str = id_a.as_str().to_owned();
            let b_str = id_b.as_str().to_owned();

            let mut pair_status = ModPairCompatStatus::Compatible;
            let mut issue_kinds: BTreeSet<ModCompatIssueKind> = BTreeSet::new();
            let mut details: Vec<String> = Vec::new();

            // 1. ExplicitConflictDeclared
            let a_conflicts_b = mod_a.manifest.conflicts.contains(id_b);
            let b_conflicts_a = mod_b.manifest.conflicts.contains(id_a);
            if a_conflicts_b || b_conflicts_a {
                let detail = match (a_conflicts_b, b_conflicts_a) {
                    (true, true) => {
                        format!("mutual explicit conflict between `{a_str}` and `{b_str}`")
                    }
                    (true, false) => {
                        format!("`{a_str}` explicitly declares conflict with `{b_str}`")
                    }
                    (false, true) => {
                        format!("`{b_str}` explicitly declares conflict with `{a_str}`")
                    }
                    (false, false) => String::new(),
                };
                pair_status = pair_status.max(ModPairCompatStatus::HardConflict);
                issue_kinds.insert(ModCompatIssueKind::ExplicitConflictDeclared);
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::ExplicitConflictDeclared,
                    severity: ModPairCompatStatus::HardConflict,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: Vec::new(),
                });
            }

            // 2. VersionRangeIncompatible
            if let Some(dep) = mod_a.manifest.dependencies.get(id_b)
                && let Ok(req) = ModVersionReq::parse(&dep.version_req)
                && !req.matches(&mod_b.manifest.version)
            {
                let detail = format!(
                    "`{a_str}` requires `{b_str}` matching `{}`, found `{}`",
                    dep.version_req, mod_b.manifest.version
                );
                pair_status = pair_status.max(ModPairCompatStatus::HardConflict);
                issue_kinds.insert(ModCompatIssueKind::VersionRangeIncompatible);
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::VersionRangeIncompatible,
                    severity: ModPairCompatStatus::HardConflict,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: Vec::new(),
                });
            }
            if let Some(dep) = mod_b.manifest.dependencies.get(id_a)
                && let Ok(req) = ModVersionReq::parse(&dep.version_req)
                && !req.matches(&mod_a.manifest.version)
            {
                let detail = format!(
                    "`{b_str}` requires `{a_str}` matching `{}`, found `{}`",
                    dep.version_req, mod_a.manifest.version
                );
                pair_status = pair_status.max(ModPairCompatStatus::HardConflict);
                issue_kinds.insert(ModCompatIssueKind::VersionRangeIncompatible);
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::VersionRangeIncompatible,
                    severity: ModPairCompatStatus::HardConflict,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: Vec::new(),
                });
            }
            if let (Some(gc_a), Some(gc_b)) =
                (&mod_a.manifest.game_compat, &mod_b.manifest.game_compat)
                && gc_a.game_id != gc_b.game_id
            {
                let detail = format!(
                    "incompatible target game_id: `{a_str}` targets `{}` while `{b_str}` targets `{}`",
                    gc_a.game_id, gc_b.game_id
                );
                pair_status = pair_status.max(ModPairCompatStatus::HardConflict);
                issue_kinds.insert(ModCompatIssueKind::VersionRangeIncompatible);
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::VersionRangeIncompatible,
                    severity: ModPairCompatStatus::HardConflict,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: Vec::new(),
                });
            }

            // 3. VfsPathOverlapConflict
            let overlapping_paths: Vec<String> = mod_a
                .vfs_files
                .keys()
                .filter(|path| mod_b.vfs_files.contains_key(*path))
                .cloned()
                .collect();
            if !overlapping_paths.is_empty() {
                let detail = format!(
                    "{} overlapping VFS override path(s) between `{a_str}` and `{b_str}`",
                    overlapping_paths.len()
                );
                pair_status = pair_status.max(ModPairCompatStatus::OverlapWarning);
                issue_kinds.insert(ModCompatIssueKind::VfsPathOverlapConflict);
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::VfsPathOverlapConflict,
                    severity: ModPairCompatStatus::OverlapWarning,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: overlapping_paths.clone(),
                });
            }

            // 4. CapabilityEscalationRisk
            let tier_a = capability_tier(&mod_a.manifest.capabilities);
            let tier_b = capability_tier(&mod_b.manifest.capabilities);
            let mut escalation_reasons: Vec<String> = Vec::new();
            let mut escalation_hard = false;

            if tier_a == 2 && tier_b == 2 {
                escalation_hard = true;
                escalation_reasons.push(format!(
                    "co-resident unsandboxed NativePlugin mods `{a_str}` and `{b_str}` pose mutual ABI/memory escalation risk"
                ));
            }
            if mod_a.manifest.dependencies.contains_key(id_b) && tier_b > tier_a && tier_b == 2 {
                escalation_hard = true;
                escalation_reasons.push(format!(
                    "`{a_str}` (tier {tier_a}) depends on unsandboxed NativePlugin `{b_str}` (tier {tier_b})"
                ));
            }
            if mod_b.manifest.dependencies.contains_key(id_a) && tier_a > tier_b && tier_a == 2 {
                escalation_hard = true;
                escalation_reasons.push(format!(
                    "`{b_str}` (tier {tier_b}) depends on unsandboxed NativePlugin `{a_str}` (tier {tier_a})"
                ));
            }
            if !overlapping_paths.is_empty() && tier_a != tier_b && (tier_a >= 1 || tier_b >= 1) {
                if tier_a == 2 || tier_b == 2 {
                    escalation_hard = true;
                }
                escalation_reasons.push(format!(
                    "cross-privilege VFS override overlap between `{a_str}` (tier {tier_a}) and `{b_str}` (tier {tier_b})"
                ));
            }

            if !escalation_reasons.is_empty() {
                escalation_reasons.sort();
                let sev = if escalation_hard {
                    ModPairCompatStatus::HardConflict
                } else {
                    ModPairCompatStatus::OverlapWarning
                };
                pair_status = pair_status.max(sev);
                issue_kinds.insert(ModCompatIssueKind::CapabilityEscalationRisk);
                let detail = escalation_reasons.join("; ");
                details.push(detail.clone());
                findings.push(ModCompatFinding {
                    kind: ModCompatIssueKind::CapabilityEscalationRisk,
                    severity: sev,
                    mod_a: a_str.clone(),
                    mod_b: b_str.clone(),
                    detail,
                    related_paths: if overlapping_paths.is_empty() {
                        Vec::new()
                    } else {
                        overlapping_paths
                    },
                });
            }

            if pair_status == ModPairCompatStatus::HardConflict {
                hard_conflict_edges.insert((a_str.clone(), b_str.clone()));
            }

            details.sort();
            matrix.push(ModPairCompatEntry {
                mod_a: a_str,
                mod_b: b_str,
                status: pair_status,
                issue_kinds: issue_kinds.into_iter().collect(),
                details,
            });
        }
    }

    findings.sort();

    let disable_plan = compute_minimum_disabling_set(&hard_conflict_edges);
    let recommended_disable_set: Vec<String> = disable_plan
        .iter()
        .map(|step| step.mod_id.clone())
        .collect();

    let compatible_pair_count = matrix
        .iter()
        .filter(|e| e.status == ModPairCompatStatus::Compatible)
        .count();
    let overlap_warning_pair_count = matrix
        .iter()
        .filter(|e| e.status == ModPairCompatStatus::OverlapWarning)
        .count();
    let hard_conflict_pair_count = matrix
        .iter()
        .filter(|e| e.status == ModPairCompatStatus::HardConflict)
        .count();

    let passed = hard_conflict_pair_count == 0
        && (!options.fail_on_overlap || overlap_warning_pair_count == 0);
    let exit_code = if passed {
        EXIT_OK
    } else {
        EXIT_MOD_COMPAT_CONFLICT
    };

    let inventory_digest_blake3 = compute_inventory_digest(loaded_mods);
    let report_digest_blake3 = compute_report_digest(ReportDigestInput {
        fail_on_overlap: options.fail_on_overlap,
        inventory_digest_blake3: &inventory_digest_blake3,
        matrix: &matrix,
        vfs_overlap_hotspots: &vfs_overlap_hotspots,
        findings: &findings,
        recommended_disable_set: &recommended_disable_set,
        passed,
        exit_code,
    });

    ModCompatMatrixReport {
        mods_dir,
        fail_on_overlap: options.fail_on_overlap,
        mod_count: mods_summary.len(),
        pair_count: matrix.len(),
        compatible_pair_count,
        overlap_warning_pair_count,
        hard_conflict_pair_count,
        mods: mods_summary,
        matrix,
        vfs_overlap_hotspots,
        findings,
        recommended_disable_set,
        disable_plan,
        inventory_digest_blake3,
        report_digest_blake3,
        passed,
        exit_code,
    }
}

/// Deterministic greedy vertex cover with lexicographic tie-breaking.
/// Repeatedly picks the mod with highest remaining `HardConflict` degree,
/// breaking ties by lexicographically smallest `ModId`, until all hard
/// conflicts are eliminated.
fn compute_minimum_disabling_set(
    hard_edges: &BTreeSet<(String, String)>,
) -> Vec<ModDisableRecommendation> {
    let mut remaining = hard_edges.clone();
    let mut plan = Vec::new();

    while !remaining.is_empty() {
        let mut adjacency: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (a, b) in &remaining {
            adjacency.entry(a.clone()).or_default().insert(b.clone());
            adjacency.entry(b.clone()).or_default().insert(a.clone());
        }

        let Some((chosen_mod, peers)) =
            adjacency
                .into_iter()
                .min_by(|(id_a, peers_a), (id_b, peers_b)| {
                    peers_b
                        .len()
                        .cmp(&peers_a.len())
                        .then_with(|| id_a.cmp(id_b))
                })
        else {
            break;
        };

        remaining.retain(|(a, b)| a != &chosen_mod && b != &chosen_mod);
        plan.push(ModDisableRecommendation {
            mod_id: chosen_mod,
            resolved_hard_conflicts: peers.len(),
            conflicting_peers: peers.into_iter().collect(),
        });
    }

    plan
}

fn compute_inventory_digest(loaded_mods: &BTreeMap<ModId, LoadedMod>) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_COMPAT_MATRIX_INVENTORY_DIGEST_DOMAIN);
    hasher.write_u64(loaded_mods.len() as u64);
    for (id, item) in loaded_mods {
        hasher.write_str(id.as_str());
        hasher.write_str(&item.manifest.version.to_string());
        hasher.write_str(&item.manifest.engine_compat);
        hasher.write_str(&item.manifest_sha256);
        match &item.manifest.game_compat {
            Some(gc) => {
                hasher.write_u64(1);
                hasher.write_str(&gc.game_id);
                hasher.write_str(&gc.version_req);
            }
            None => hasher.write_u64(0),
        }
        hasher.write_u64(item.manifest.dependencies.len() as u64);
        for (dep_id, dep) in &item.manifest.dependencies {
            hasher.write_str(dep_id.as_str());
            hasher.write_str(&dep.version_req);
            hasher.write_u64(u64::from(dep.optional));
        }
        hasher.write_u64(item.manifest.conflicts.len() as u64);
        for conflict in &item.manifest.conflicts {
            hasher.write_str(conflict.as_str());
        }
        hasher.write_u64(item.manifest.capabilities.len() as u64);
        for cap in &item.manifest.capabilities {
            hasher.write_str(cap.as_str());
        }
        hasher.write_u64(item.vfs_files.len() as u64);
        for (path, digest) in &item.vfs_files {
            hasher.write_str(path);
            hasher.write_str(digest);
        }
    }
    hash_to_hex(&hasher.finalize())
}

struct ReportDigestInput<'a> {
    fail_on_overlap: bool,
    inventory_digest_blake3: &'a str,
    matrix: &'a [ModPairCompatEntry],
    vfs_overlap_hotspots: &'a [ModVfsOverlapHotspot],
    findings: &'a [ModCompatFinding],
    recommended_disable_set: &'a [String],
    passed: bool,
    exit_code: u8,
}

fn compute_report_digest(input: ReportDigestInput<'_>) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_str(MOD_COMPAT_MATRIX_REPORT_DIGEST_DOMAIN);
    hasher.write_u64(MOD_COMPAT_MATRIX_JSON_SCHEMA_VERSION);
    hasher.write_u64(u64::from(input.fail_on_overlap));
    hasher.write_str(input.inventory_digest_blake3);
    hasher.write_u64(u64::from(input.passed));
    hasher.write_u64(u64::from(input.exit_code));

    hasher.write_u64(input.matrix.len() as u64);
    for entry in input.matrix {
        hasher.write_str(&entry.mod_a);
        hasher.write_str(&entry.mod_b);
        hasher.write_str(entry.status.as_str());
        hasher.write_u64(entry.issue_kinds.len() as u64);
        for kind in &entry.issue_kinds {
            hasher.write_str(kind.as_str());
        }
    }

    hasher.write_u64(input.vfs_overlap_hotspots.len() as u64);
    for hotspot in input.vfs_overlap_hotspots {
        hasher.write_str(&hotspot.vfs_path);
        hasher.write_u64(hotspot.mod_ids.len() as u64);
        for id in &hotspot.mod_ids {
            hasher.write_str(id);
        }
    }

    hasher.write_u64(input.findings.len() as u64);
    for finding in input.findings {
        hasher.write_str(finding.kind.as_str());
        hasher.write_str(finding.severity.as_str());
        hasher.write_str(&finding.mod_a);
        hasher.write_str(&finding.mod_b);
        hasher.write_str(&finding.detail);
        hasher.write_u64(finding.related_paths.len() as u64);
        for path in &finding.related_paths {
            hasher.write_str(path);
        }
    }

    hasher.write_u64(input.recommended_disable_set.len() as u64);
    for id in input.recommended_disable_set {
        hasher.write_str(id);
    }

    hash_to_hex(&hasher.finalize())
}

fn io_error(
    format: ModCompatOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::ModCompatIoError {
        code,
        report: render_error_report(format, input_path, code, message, EXIT_MOD_COMPAT_IO_ERROR),
    }
}

fn malformed_error(
    format: ModCompatOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
) -> HubError {
    HubError::ModCompatMalformed {
        code,
        report: render_error_report(format, input_path, code, message, EXIT_MOD_COMPAT_MALFORMED),
    }
}

fn render_error_report(
    format: ModCompatOutputFormat,
    input_path: &str,
    code: &'static str,
    message: &str,
    exit_code: u8,
) -> String {
    match format {
        ModCompatOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string("mod-compat-matrix")),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("input_path", JsonValue::string(input_path)),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_COMPAT_MATRIX_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModCompatOutputFormat::Markdown => {
            format!(
                "# Mod Compatibility Matrix Error\n\n- **Code**: `{code}`\n- **Exit Code**: `{exit_code}`\n- **Path**: `{input_path}`\n- **Message**: {message}"
            )
        }
        ModCompatOutputFormat::Text => {
            format!(
                "mod-compat-matrix: status=failed code={code} exit_code={exit_code} path={input_path} message={message}"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use unbound_engine_core::PieParticipant;

    use super::{
        MAX_MOD_COMPAT_NESTING_DEPTH, ModCompatMatrixRunner, ModCompatOutputFormat,
        check_nesting_depth, compute_minimum_disabling_set,
    };

    #[test]
    fn greedy_minimum_disabling_set_breaks_ties_lexicographically() {
        // Star graph centered on "hub_mod" plus an equal-degree edge ("alpha", "beta")
        let mut edges = BTreeSet::new();
        edges.insert((String::from("hub_mod"), String::from("m1")));
        edges.insert((String::from("hub_mod"), String::from("m2")));
        edges.insert((String::from("hub_mod"), String::from("m3")));
        edges.insert((String::from("alpha"), String::from("beta")));

        let plan = compute_minimum_disabling_set(&edges);
        let disabled: Vec<&str> = plan.iter().map(|s| s.mod_id.as_str()).collect();
        // hub_mod has degree 3 (picked first), then alpha & beta both have degree 1 -> alpha wins lexicographically.
        assert_eq!(disabled, vec!["hub_mod", "alpha"]);

        // Verify all hard conflict edges are eliminated.
        let disabled_set: BTreeSet<&str> = disabled.into_iter().collect();
        for (a, b) in &edges {
            assert!(
                disabled_set.contains(a.as_str()) || disabled_set.contains(b.as_str()),
                "edge ({a}, {b}) must be covered by recommended disable set"
            );
        }
    }

    #[test]
    fn nesting_depth_guard_rejects_excessive_nesting_and_ignores_strings() {
        let deep_ron = format!(
            "{}{}",
            "(".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 2),
            ")".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 2)
        );
        assert!(check_nesting_depth(&deep_ron, MAX_MOD_COMPAT_NESTING_DEPTH).is_err());

        let deep_json = format!(
            "{}{}",
            "{".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 2),
            "}".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 2)
        );
        assert!(check_nesting_depth(&deep_json, MAX_MOD_COMPAT_NESTING_DEPTH).is_err());

        let string_with_parens = format!("(\"{}\")", "(".repeat(MAX_MOD_COMPAT_NESTING_DEPTH + 10));
        assert!(check_nesting_depth(&string_with_parens, MAX_MOD_COMPAT_NESTING_DEPTH).is_ok());
    }

    #[test]
    fn output_format_parser_accepts_expected_aliases() {
        assert_eq!(
            ModCompatOutputFormat::parse("text").expect("text"),
            ModCompatOutputFormat::Text
        );
        assert_eq!(
            ModCompatOutputFormat::parse("markdown").expect("markdown"),
            ModCompatOutputFormat::Markdown
        );
        assert_eq!(
            ModCompatOutputFormat::parse("md").expect("md"),
            ModCompatOutputFormat::Markdown
        );
        assert_eq!(
            ModCompatOutputFormat::parse("json").expect("json"),
            ModCompatOutputFormat::Json
        );
        assert!(ModCompatOutputFormat::parse("yaml").is_err());
    }

    #[test]
    fn runner_pie_participant_round_trip_is_zero_residual() {
        let mut runner = ModCompatMatrixRunner::new();
        let initial_hash = runner.state_hash();
        runner.capture_pie_snapshot();
        runner.run_count = 42;
        runner.last_report_digest = Some(String::from("deadbeef"));
        assert_ne!(runner.state_hash(), initial_hash);

        runner.restore_pie_snapshot();
        assert_eq!(runner.state_hash(), initial_hash);
        assert_eq!(runner.run_count(), 0);
        assert_eq!(runner.last_report_digest(), None);
    }
}
