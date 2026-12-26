//! Pure read-only filesystem static health and project preflight diagnostics for `unbound-engine`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use unbound_engine_assets::{
    AssetError, ValidationIssue, ValidationMode, ValidationSeverity, is_meta_path,
    validate_asset_directory,
};

use crate::json::JsonValue;
use crate::{EXIT_DOCTOR_FAILED, EXIT_OK};

/// Stable JSON schema version for machine-readable `doctor` / `preflight` reports.
pub const DOCTOR_JSON_SCHEMA_VERSION: u64 = 1;

/// Canonical project manifest filename created by `scaffold` and inspected by `doctor`/`preflight`.
pub const PROJECT_MANIFEST_FILE: &str = "unbound-project.toml";

/// Supported `schema_version` inside `unbound-project.toml`.
pub const PROJECT_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum directory recursion depth when walking workspace or asset trees.
const MAX_WALK_DEPTH: usize = 64;

/// Expected filesystem entry type for a static health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryKind {
    File,
    Directory,
}

impl EntryKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "dir",
        }
    }
}

struct CheckSpec {
    id: &'static str,
    path: &'static str,
    kind: EntryKind,
}

/// Canonical workspace integrity checks, ordered lexicographically by `path`.
const REQUIRED_CHECKS: &[CheckSpec] = &[
    CheckSpec {
        id: "visual_manifest",
        path: ".github/visual-manifest.toml",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "workspace_manifest",
        path: "Cargo.toml",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "glossary",
        path: "GLOSSARY.md",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "readme",
        path: "README.md",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "crates_dir",
        path: "crates",
        kind: EntryKind::Directory,
    },
    CheckSpec {
        id: "examples_dir",
        path: "crates/unbound-engine/examples",
        kind: EntryKind::Directory,
    },
    CheckSpec {
        id: "diorama_slice_example",
        path: "crates/unbound-engine/examples/diorama_slice.rs",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "swarm_slice_example",
        path: "crates/unbound-engine/examples/swarm_slice.rs",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "architecture_spec",
        path: "docs/architecture-spec.md",
        kind: EntryKind::File,
    },
];

/// Canonical project skeleton checks, ordered lexicographically by `path`.
const PROJECT_REQUIRED_CHECKS: &[CheckSpec] = &[
    CheckSpec {
        id: "assets_dir",
        path: "assets",
        kind: EntryKind::Directory,
    },
    CheckSpec {
        id: "game_config",
        path: "assets/config/game.ron",
        kind: EntryKind::File,
    },
    CheckSpec {
        id: "project_manifest",
        path: PROJECT_MANIFEST_FILE,
        kind: EntryKind::File,
    },
];

/// Diagnostic scope evaluated by `doctor` / `preflight`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorScope {
    /// Engine monorepo workspace root health check.
    Workspace,
    /// Standalone game project manifest, scene, and asset preflight check.
    Project,
}

impl DoctorScope {
    /// Returns the stable lowercase label used in plain-text and JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Workspace => "workspace",
            Self::Project => "project",
        }
    }
}

/// Diagnostic severity/outcome for a high-level `doctor` preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoctorStatus {
    /// Check passed with no issues detected.
    Pass,
    /// Non-blocking warning (for example, headless CI fallback or optional file missing).
    Warn,
    /// Blocking failure that causes `doctor` to exit with [`EXIT_DOCTOR_FAILED`].
    Fail,
}

impl DoctorStatus {
    /// Returns the stable lowercase label emitted in plain-text and JSON reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// High-level actionable preflight check covering real-device pitfalls and workspace health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorPreflightCheck {
    /// Stable machine-readable identifier (`audio_backend`, `graphics_window`, `assets_manifest`, `workspace_health`).
    pub id: &'static str,
    /// Diagnostic domain (`audio`, `graphics`, `assets`, `workspace`).
    pub category: &'static str,
    /// Check outcome (`pass`, `warn`, or `fail`).
    pub status: DoctorStatus,
    /// Concise human- and machine-readable status summary.
    pub summary: String,
    /// Optional actionable remediation command or step when `status` is `warn` or `fail`.
    pub fix_hint: Option<String>,
}

/// Snapshot of runtime environment variables inspected by `doctor` for real-device pitfalls.
///
/// Captured via [`Self::from_env`] in CLI invocations, or constructed explicitly in tests
/// for deterministic cross-platform verification without mutating process environment state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorEnvironmentSnapshot {
    /// Operating system identifier (`std::env::consts::OS`, e.g. `"linux"`, `"windows"`, `"macos"`).
    pub os: &'static str,
    /// Value of `UNBOUND_AUDIO_DRIVER`, if set.
    pub audio_driver: Option<String>,
    /// Whether `UNBOUND_AUDIO_HEADLESS` is set.
    pub audio_headless: bool,
    /// Whether `CI` or `GITHUB_ACTIONS` is set.
    pub ci: bool,
    /// Value of `DISPLAY` (X11), if set.
    pub display: Option<String>,
    /// Value of `WAYLAND_DISPLAY` (Wayland), if set.
    pub wayland_display: Option<String>,
    /// Value of `WGPU_BACKEND`, if set.
    pub wgpu_backend: Option<String>,
}

impl DoctorEnvironmentSnapshot {
    /// Captures the current process environment for `doctor` diagnostics.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            os: std::env::consts::OS,
            audio_driver: std::env::var("UNBOUND_AUDIO_DRIVER").ok(),
            audio_headless: std::env::var_os("UNBOUND_AUDIO_HEADLESS").is_some(),
            ci: std::env::var_os("CI").is_some() || std::env::var_os("GITHUB_ACTIONS").is_some(),
            display: std::env::var("DISPLAY").ok(),
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
            wgpu_backend: std::env::var("WGPU_BACKEND").ok(),
        }
    }

    /// Returns `true` when the environment matches headless/CI conditions where hardware
    /// audio or desktop display sessions are typically unavailable.
    #[must_use]
    pub fn is_headless_session(&self) -> bool {
        if self.ci || self.audio_headless {
            return true;
        }
        if self.os == "linux" {
            return !has_non_empty(&self.display) && !has_non_empty(&self.wayland_display);
        }
        false
    }
}

/// Options controlling `run_doctor_with_options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorOptions {
    /// Explicit diagnostic scope (`None` auto-detects project vs. workspace).
    pub scope: Option<DoctorScope>,
    /// Optional explicit asset directory override to scan.
    pub assets_dir: Option<PathBuf>,
    /// Asset validation strictness (`ShipCook` by default for preflight gating).
    pub validation_mode: ValidationMode,
    /// Invoked CLI command name emitted in JSON reports (`"doctor"` or `"preflight"`).
    pub command_name: &'static str,
    /// Optional explicit runtime environment snapshot (`None` reads live process env).
    pub environment: Option<DoctorEnvironmentSnapshot>,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            scope: None,
            assets_dir: None,
            validation_mode: ValidationMode::ShipCook,
            command_name: "doctor",
            environment: None,
        }
    }
}

/// Outcome of a single static filesystem check performed by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    /// Stable machine-readable identifier for this check.
    pub id: &'static str,
    /// Expected entry type (`"file"` or `"dir"`).
    pub kind: &'static str,
    /// Root-relative POSIX path checked on disk.
    pub path: &'static str,
    /// Whether the target exists with the expected entry type.
    pub ok: bool,
    /// Human- and machine-readable diagnostic detail.
    pub detail: String,
}

/// Structured machine-readable diagnostic emitted by `doctor` / `preflight`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorDiagnostic {
    /// High-level diagnostic domain (`"workspace"`, `"config"`, `"meta"`, `"reference"`, `"asset"`).
    pub category: &'static str,
    /// Stable uppercase error/warning code for AI agent automation.
    pub code: &'static str,
    /// Severity level (`"error"` or `"warning"`).
    pub severity: &'static str,
    /// Normalized POSIX relative path associated with this finding.
    pub path: String,
    /// Optional hex `AssetUid` when associated with an indexed asset.
    pub uid: Option<String>,
    /// Concise deterministic diagnostic description.
    pub message: String,
}

/// Deterministic inventory of discovered project/workspace assets and scenes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AssetInventory {
    /// Normalized display path of the scanned asset directory, if any.
    pub assets_dir: Option<String>,
    /// Sorted list of all non-`.meta` source asset paths relative to `assets_dir`.
    pub assets: Vec<String>,
    /// Sorted list of `.scene.ron` paths relative to `assets_dir`.
    pub scenes: Vec<String>,
    /// Sorted list of `.prefab.ron` paths relative to `assets_dir`.
    pub prefabs: Vec<String>,
    /// Sorted list of non-scene/non-prefab `.ron` config paths relative to `assets_dir`.
    pub configs: Vec<String>,
    /// Sorted list of `.meta` sidecar paths relative to `assets_dir`.
    pub meta_files: Vec<String>,
    /// Sorted list of `.meta` sidecar paths whose source asset file does not exist.
    pub orphan_meta_files: Vec<String>,
}

/// Deterministic summary of workspace-level architecture and dependency invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceInvariantsReport {
    /// Whether `Cargo.toml` and `Cargo.lock` satisfy the single workspace `glam` constraint.
    pub glam_single_version_ok: bool,
    /// Optional `glam` version requirement pinned under `[workspace.dependencies]`.
    pub workspace_glam_manifest_version: Option<String>,
    /// Sorted list of distinct `glam` versions resolved for workspace/engine crates in `Cargo.lock`.
    pub workspace_glam_lock_versions: Vec<String>,
    /// Whether engine library crate sources are free of forbidden gameplay-coupled symbols/deps.
    pub zero_gameplay_coupling_ok: bool,
    /// Sorted list of engine crate directories scanned for gameplay-coupling violations.
    pub scanned_engine_crates: Vec<String>,
    /// Total number of Rust source files scanned under `crates/*/src/`.
    pub scanned_source_files: usize,
}

impl Default for WorkspaceInvariantsReport {
    fn default() -> Self {
        Self {
            glam_single_version_ok: true,
            workspace_glam_manifest_version: None,
            workspace_glam_lock_versions: Vec::new(),
            zero_gameplay_coupling_ok: true,
            scanned_engine_crates: Vec::new(),
            scanned_source_files: 0,
        }
    }
}

/// Complete deterministic report produced by `run_workspace_doctor` and `run_project_doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Invoked CLI command label (`"doctor"` or `"preflight"`).
    pub command: &'static str,
    /// Evaluated diagnostic scope (`"workspace"` or `"project"`).
    pub scope: &'static str,
    /// Normalized display string of the inspected root directory.
    pub root: String,
    /// `true` when every required check passed and no error diagnostics were emitted.
    pub healthy: bool,
    /// Standardized process exit code (`0` when healthy, non-zero otherwise).
    pub exit_code: u8,
    /// All evaluated static checks in deterministic path order.
    pub checks: Vec<DoctorCheck>,
    /// Root-relative paths that failed static checks, in deterministic order.
    pub missing_paths: Vec<String>,
    /// Sorted structured diagnostics covering workspace, invariants, config, `.meta`, and asset references.
    pub diagnostics: Vec<DoctorDiagnostic>,
    /// Actionable high-level preflight checks (`pass`/`warn`/`fail`) covering audio, graphics, assets, and workspace health.
    pub preflight_checks: Vec<DoctorPreflightCheck>,
    /// Deterministic inventory of scanned assets, scenes, prefabs, and configs.
    pub inventory: AssetInventory,
    /// Deterministic summary of workspace dependency and zero-gameplay-coupling invariants.
    pub invariants: WorkspaceInvariantsReport,
    /// Sorted list of crate directories discovered under `crates/`.
    pub discovered_crates: Vec<String>,
    /// Sorted list of `.rs` example stems discovered under `crates/unbound-engine/examples/`.
    pub discovered_examples: Vec<String>,
}

impl DoctorReport {
    /// Formats this report as deterministic plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.healthy { "ok" } else { "failed" };
        let passed = self.checks.iter().filter(|check| check.ok).count();
        let failed = self.checks.len().saturating_sub(passed);
        let error_count = self
            .diagnostics
            .iter()
            .filter(|diag| diag.severity == "error")
            .count();
        let warning_count = self
            .diagnostics
            .iter()
            .filter(|diag| diag.severity == "warning")
            .count();

        let mut lines = Vec::with_capacity(self.checks.len() + self.diagnostics.len() + 8);
        lines.push(format!(
            "{}: status={status} scope={} root={} checks={} passed={passed} failed={failed} errors={error_count} warnings={warning_count}",
            self.command,
            self.scope,
            self.root,
            self.checks.len()
        ));
        lines.push(format!(
            "discovered_crates: {}",
            self.discovered_crates.len()
        ));
        lines.push(format!(
            "discovered_examples: {}",
            self.discovered_examples.len()
        ));
        if self.scope == DoctorScope::Workspace.as_str() {
            lines.push(format!(
                "invariants: glam_single_version={} zero_gameplay_coupling={} scanned_crates={} scanned_files={}",
                self.invariants.glam_single_version_ok,
                self.invariants.zero_gameplay_coupling_ok,
                self.invariants.scanned_engine_crates.len(),
                self.invariants.scanned_source_files,
            ));
        }
        if self.inventory.assets_dir.is_some() {
            lines.push(format!(
                "asset_inventory: assets={} scenes={} prefabs={} configs={} orphan_meta={}",
                self.inventory.assets.len(),
                self.inventory.scenes.len(),
                self.inventory.prefabs.len(),
                self.inventory.configs.len(),
                self.inventory.orphan_meta_files.len(),
            ));
        }
        for check in &self.checks {
            let marker = if check.ok { "ok" } else { "missing" };
            lines.push(format!(
                "  - [{marker}] id={} kind={} path={} detail={}",
                check.id, check.kind, check.path, check.detail
            ));
        }
        for diag in &self.diagnostics {
            if diag.category == "workspace" {
                continue;
            }
            lines.push(format!(
                "  - [{}] code={} category={} path={} message={}",
                diag.severity, diag.code, diag.category, diag.path, diag.message
            ));
        }
        if !self.preflight_checks.is_empty() {
            let pf_pass = self
                .preflight_checks
                .iter()
                .filter(|c| c.status == DoctorStatus::Pass)
                .count();
            let pf_warn = self
                .preflight_checks
                .iter()
                .filter(|c| c.status == DoctorStatus::Warn)
                .count();
            let pf_fail = self
                .preflight_checks
                .iter()
                .filter(|c| c.status == DoctorStatus::Fail)
                .count();
            lines.push(format!(
                "preflight_checks: pass={pf_pass} warn={pf_warn} fail={pf_fail}"
            ));
            for check in &self.preflight_checks {
                match &check.fix_hint {
                    Some(hint) => lines.push(format!(
                        "  - [{}] id={} category={} summary={} fix={hint}",
                        check.status.as_str(),
                        check.id,
                        check.category,
                        check.summary
                    )),
                    None => lines.push(format!(
                        "  - [{}] id={} category={} summary={}",
                        check.status.as_str(),
                        check.id,
                        check.category,
                        check.summary
                    )),
                }
            }
        }
        lines.join("\n")
    }

    /// Formats this report as deterministic, pretty-printed JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let passed = self.checks.iter().filter(|check| check.ok).count();
        let failed = self.checks.len().saturating_sub(passed);
        let error_count = self
            .diagnostics
            .iter()
            .filter(|diag| diag.severity == "error")
            .count();
        let warning_count = self
            .diagnostics
            .iter()
            .filter(|diag| diag.severity == "warning")
            .count();

        let checks_json = self
            .checks
            .iter()
            .map(|check| {
                JsonValue::object([
                    ("detail", JsonValue::string(&check.detail)),
                    ("id", JsonValue::string(check.id)),
                    ("kind", JsonValue::string(check.kind)),
                    ("ok", JsonValue::Bool(check.ok)),
                    ("path", JsonValue::string(check.path)),
                ])
            })
            .collect();

        let diagnostics_json = self
            .diagnostics
            .iter()
            .map(|diag| {
                let uid_val = match &diag.uid {
                    Some(uid) => JsonValue::string(uid),
                    None => JsonValue::Null,
                };
                JsonValue::object([
                    ("category", JsonValue::string(diag.category)),
                    ("code", JsonValue::string(diag.code)),
                    ("message", JsonValue::string(&diag.message)),
                    ("path", JsonValue::string(&diag.path)),
                    ("severity", JsonValue::string(diag.severity)),
                    ("uid", uid_val),
                ])
            })
            .collect();

        let missing_json = self.missing_paths.iter().map(JsonValue::string).collect();
        let crates_json = self
            .discovered_crates
            .iter()
            .map(JsonValue::string)
            .collect();
        let examples_json = self
            .discovered_examples
            .iter()
            .map(JsonValue::string)
            .collect();

        let inventory_json = JsonValue::object([
            (
                "assets",
                JsonValue::Array(
                    self.inventory
                        .assets
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "assets_dir",
                match &self.inventory.assets_dir {
                    Some(dir) => JsonValue::string(dir),
                    None => JsonValue::Null,
                },
            ),
            (
                "configs",
                JsonValue::Array(
                    self.inventory
                        .configs
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "meta_files",
                JsonValue::Array(
                    self.inventory
                        .meta_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "orphan_meta_files",
                JsonValue::Array(
                    self.inventory
                        .orphan_meta_files
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "prefabs",
                JsonValue::Array(
                    self.inventory
                        .prefabs
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "scenes",
                JsonValue::Array(
                    self.inventory
                        .scenes
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
        ]);

        let invariants_json = JsonValue::object([
            (
                "glam_single_version_ok",
                JsonValue::Bool(self.invariants.glam_single_version_ok),
            ),
            (
                "scanned_engine_crates",
                JsonValue::Array(
                    self.invariants
                        .scanned_engine_crates
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "scanned_source_files",
                JsonValue::usize(self.invariants.scanned_source_files),
            ),
            (
                "workspace_glam_lock_versions",
                JsonValue::Array(
                    self.invariants
                        .workspace_glam_lock_versions
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "workspace_glam_manifest_version",
                match &self.invariants.workspace_glam_manifest_version {
                    Some(ver) => JsonValue::string(ver),
                    None => JsonValue::Null,
                },
            ),
            (
                "zero_gameplay_coupling_ok",
                JsonValue::Bool(self.invariants.zero_gameplay_coupling_ok),
            ),
        ]);

        let preflight_checks_json = self
            .preflight_checks
            .iter()
            .map(|check| {
                let fix_val = match &check.fix_hint {
                    Some(hint) => JsonValue::string(hint),
                    None => JsonValue::Null,
                };
                JsonValue::object([
                    ("category", JsonValue::string(check.category)),
                    ("fix_hint", fix_val),
                    ("id", JsonValue::string(check.id)),
                    ("status", JsonValue::string(check.status.as_str())),
                    ("summary", JsonValue::string(&check.summary)),
                ])
            })
            .collect();

        let root_obj = JsonValue::object([
            ("checks", JsonValue::Array(checks_json)),
            ("command", JsonValue::string(self.command)),
            ("diagnostics", JsonValue::Array(diagnostics_json)),
            ("discovered_crates", JsonValue::Array(crates_json)),
            ("discovered_examples", JsonValue::Array(examples_json)),
            ("error_count", JsonValue::usize(error_count)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            ("failed_count", JsonValue::usize(failed)),
            ("healthy", JsonValue::Bool(self.healthy)),
            ("invariants", invariants_json),
            ("inventory", inventory_json),
            ("missing_paths", JsonValue::Array(missing_json)),
            ("passed_count", JsonValue::usize(passed)),
            ("preflight_checks", JsonValue::Array(preflight_checks_json)),
            ("root", JsonValue::string(&self.root)),
            ("schema_version", JsonValue::U64(DOCTOR_JSON_SCHEMA_VERSION)),
            ("scope", JsonValue::string(self.scope)),
            (
                "status",
                JsonValue::string(if self.healthy { "ok" } else { "failed" }),
            ),
            ("total_checks", JsonValue::usize(self.checks.len())),
            ("warning_count", JsonValue::usize(warning_count)),
        ]);

        root_obj.to_pretty_string()
    }
}

/// Runs pure read-only static workspace health checks against `root`.
#[must_use]
pub fn run_workspace_doctor(root: &Path) -> DoctorReport {
    run_doctor_with_options(
        root,
        &DoctorOptions {
            scope: Some(DoctorScope::Workspace),
            assets_dir: None,
            validation_mode: ValidationMode::ShipCook,
            command_name: "doctor",
            environment: None,
        },
    )
}

/// Runs pure read-only project manifest, scene, and asset preflight checks against `root`.
#[must_use]
pub fn run_project_doctor(root: &Path, validation_mode: ValidationMode) -> DoctorReport {
    run_doctor_with_options(
        root,
        &DoctorOptions {
            scope: Some(DoctorScope::Project),
            assets_dir: None,
            validation_mode,
            command_name: "preflight",
            environment: None,
        },
    )
}

/// Runs read-only `doctor` or `preflight` diagnostics according to `options`.
#[must_use]
pub fn run_doctor_with_options(root: &Path, options: &DoctorOptions) -> DoctorReport {
    let scope = options.scope.unwrap_or_else(|| detect_scope(root));
    match scope {
        DoctorScope::Workspace => run_workspace_scope(root, options),
        DoctorScope::Project => run_project_scope(root, options),
    }
}

fn detect_scope(root: &Path) -> DoctorScope {
    if root.join(PROJECT_MANIFEST_FILE).is_file() && !root.join("crates/unbound-engine").is_dir() {
        DoctorScope::Project
    } else {
        DoctorScope::Workspace
    }
}

fn run_workspace_scope(root: &Path, options: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::with_capacity(REQUIRED_CHECKS.len());
    let mut missing_paths = Vec::new();
    let mut diagnostics = Vec::new();

    check_root_directory(root, "workspace", &mut diagnostics);

    evaluate_check_specs(
        root,
        REQUIRED_CHECKS,
        "workspace",
        &mut checks,
        &mut missing_paths,
        &mut diagnostics,
    );

    let discovered_crates = list_sorted_subdirs(&root.join("crates"));
    let discovered_examples = list_sorted_rs_stems(&root.join("crates/unbound-engine/examples"));
    let invariants = evaluate_workspace_invariants(root, &discovered_crates, &mut diagnostics);

    let mut inventory = AssetInventory::default();
    if let Some(explicit_assets) = &options.assets_dir {
        scan_and_validate_assets(
            explicit_assets,
            options.validation_mode,
            &mut inventory,
            &mut diagnostics,
        );
    } else {
        let default_assets = root.join("assets");
        if default_assets.is_dir() {
            scan_and_validate_assets(
                &default_assets,
                options.validation_mode,
                &mut inventory,
                &mut diagnostics,
            );
        }
    }

    let env_snapshot = options
        .environment
        .clone()
        .unwrap_or_else(DoctorEnvironmentSnapshot::from_env);

    finalize_report(
        options.command_name,
        DoctorScope::Workspace,
        root,
        checks,
        missing_paths,
        diagnostics,
        inventory,
        invariants,
        discovered_crates,
        discovered_examples,
        &env_snapshot,
    )
}

fn run_project_scope(root: &Path, options: &DoctorOptions) -> DoctorReport {
    let mut checks = Vec::with_capacity(PROJECT_REQUIRED_CHECKS.len());
    let mut missing_paths = Vec::new();
    let mut diagnostics = Vec::new();

    check_root_directory(root, "config", &mut diagnostics);

    evaluate_check_specs(
        root,
        PROJECT_REQUIRED_CHECKS,
        "config",
        &mut checks,
        &mut missing_paths,
        &mut diagnostics,
    );

    let manifest_path = root.join(PROJECT_MANIFEST_FILE);
    let parsed_manifest = if manifest_path.is_file() {
        parse_and_validate_manifest(&manifest_path, &mut diagnostics)
    } else {
        None
    };

    let resolved_assets_dir = if let Some(explicit) = &options.assets_dir {
        Some(explicit.clone())
    } else if let Some(manifest) = &parsed_manifest {
        Some(root.join(&manifest.assets_dir))
    } else {
        let fallback = root.join("assets");
        fallback.is_dir().then_some(fallback)
    };

    let mut inventory = AssetInventory::default();
    if let Some(assets_dir) = &resolved_assets_dir {
        scan_and_validate_assets(
            assets_dir,
            options.validation_mode,
            &mut inventory,
            &mut diagnostics,
        );
    }

    if let (Some(manifest), Some(assets_dir)) = (&parsed_manifest, &resolved_assets_dir) {
        validate_manifest_entry_scene(manifest, assets_dir, &inventory, &mut diagnostics);
    }

    let env_snapshot = options
        .environment
        .clone()
        .unwrap_or_else(DoctorEnvironmentSnapshot::from_env);

    finalize_report(
        options.command_name,
        DoctorScope::Project,
        root,
        checks,
        missing_paths,
        diagnostics,
        inventory,
        WorkspaceInvariantsReport::default(),
        Vec::new(),
        Vec::new(),
        &env_snapshot,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    command: &'static str,
    scope: DoctorScope,
    root: &Path,
    checks: Vec<DoctorCheck>,
    missing_paths: Vec<String>,
    mut diagnostics: Vec<DoctorDiagnostic>,
    inventory: AssetInventory,
    invariants: WorkspaceInvariantsReport,
    discovered_crates: Vec<String>,
    discovered_examples: Vec<String>,
    env: &DoctorEnvironmentSnapshot,
) -> DoctorReport {
    sort_diagnostics(&mut diagnostics);
    let preflight_checks = build_preflight_checks(
        scope,
        root,
        &checks,
        &missing_paths,
        &diagnostics,
        &inventory,
        &invariants,
        env,
    );
    let has_errors = diagnostics.iter().any(|diag| diag.severity == "error");
    let has_failed_preflight = preflight_checks
        .iter()
        .any(|check| check.status == DoctorStatus::Fail);
    let healthy = missing_paths.is_empty() && !has_errors && !has_failed_preflight;
    let exit_code = if healthy { EXIT_OK } else { EXIT_DOCTOR_FAILED };

    DoctorReport {
        command,
        scope: scope.as_str(),
        root: normalize_display_path(root),
        healthy,
        exit_code,
        checks,
        missing_paths,
        diagnostics,
        preflight_checks,
        inventory,
        invariants,
        discovered_crates,
        discovered_examples,
    }
}

fn has_non_empty(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|text| !text.trim().is_empty())
}

#[allow(clippy::too_many_arguments)]
fn build_preflight_checks(
    scope: DoctorScope,
    root: &Path,
    checks: &[DoctorCheck],
    missing_paths: &[String],
    diagnostics: &[DoctorDiagnostic],
    inventory: &AssetInventory,
    invariants: &WorkspaceInvariantsReport,
    env: &DoctorEnvironmentSnapshot,
) -> Vec<DoctorPreflightCheck> {
    vec![
        evaluate_assets_manifest_preflight(scope, diagnostics, inventory),
        evaluate_audio_backend_preflight(env),
        evaluate_graphics_window_preflight(env),
        evaluate_workspace_health_preflight(
            scope,
            root,
            checks,
            missing_paths,
            diagnostics,
            invariants,
        ),
    ]
}

fn evaluate_audio_backend_preflight(env: &DoctorEnvironmentSnapshot) -> DoctorPreflightCheck {
    let headless = env.is_headless_session();
    if let Some(raw_driver) = env.audio_driver.as_deref() {
        let normalized = raw_driver.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "" | "auto" => {
                if headless {
                    return DoctorPreflightCheck {
                        id: "audio_backend",
                        category: "audio",
                        status: DoctorStatus::Warn,
                        summary: String::from(
                            "UNBOUND_AUDIO_DRIVER is `auto` in a headless/CI session; audio will silently degrade to NullAudioBackend",
                        ),
                        fix_hint: Some(String::from(
                            "set UNBOUND_AUDIO_DRIVER=null for explicit silent runs or UNBOUND_AUDIO_DRIVER=kira-mock to test the mixer headless",
                        )),
                    };
                }
                DoctorPreflightCheck {
                    id: "audio_backend",
                    category: "audio",
                    status: DoctorStatus::Pass,
                    summary: String::from(
                        "UNBOUND_AUDIO_DRIVER=auto ready for desktop kira hardware output",
                    ),
                    fix_hint: None,
                }
            }
            "null" | "none" | "headless" => DoctorPreflightCheck {
                id: "audio_backend",
                category: "audio",
                status: DoctorStatus::Pass,
                summary: format!(
                    "UNBOUND_AUDIO_DRIVER={normalized} explicitly selects NullAudioBackend (zero hardware audio)"
                ),
                fix_hint: None,
            },
            "kira-mock" | "mock" => DoctorPreflightCheck {
                id: "audio_backend",
                category: "audio",
                status: DoctorStatus::Pass,
                summary: format!(
                    "UNBOUND_AUDIO_DRIVER={normalized} selects deterministic CPU KiraMock mixer"
                ),
                fix_hint: None,
            },
            "kira" => {
                if headless {
                    return DoctorPreflightCheck {
                        id: "audio_backend",
                        category: "audio",
                        status: DoctorStatus::Warn,
                        summary: String::from(
                            "UNBOUND_AUDIO_DRIVER=kira is forced in a headless/CI session where hardware audio output may be absent",
                        ),
                        fix_hint: Some(String::from(
                            "use UNBOUND_AUDIO_DRIVER=kira-mock (CPU mixer) or UNBOUND_AUDIO_DRIVER=null in headless environments",
                        )),
                    };
                }
                DoctorPreflightCheck {
                    id: "audio_backend",
                    category: "audio",
                    status: DoctorStatus::Pass,
                    summary: String::from(
                        "UNBOUND_AUDIO_DRIVER=kira configured for hardware audio output",
                    ),
                    fix_hint: None,
                }
            }
            other => DoctorPreflightCheck {
                id: "audio_backend",
                category: "audio",
                status: DoctorStatus::Fail,
                summary: format!(
                    "unrecognized UNBOUND_AUDIO_DRIVER value `{other}`; runtime would silently fall back to `auto`"
                ),
                fix_hint: Some(String::from(
                    "set UNBOUND_AUDIO_DRIVER to one of: auto, kira, kira-mock, null (or unset it)",
                )),
            },
        }
    } else if headless {
        DoctorPreflightCheck {
            id: "audio_backend",
            category: "audio",
            status: DoctorStatus::Warn,
            summary: String::from(
                "headless/CI environment detected with UNBOUND_AUDIO_DRIVER unset; audio will silently degrade to NullAudioBackend",
            ),
            fix_hint: Some(String::from(
                "set UNBOUND_AUDIO_DRIVER=null to acknowledge silent headless mode, or UNBOUND_AUDIO_DRIVER=kira-mock to validate mixing",
            )),
        }
    } else {
        DoctorPreflightCheck {
            id: "audio_backend",
            category: "audio",
            status: DoctorStatus::Pass,
            summary: String::from(
                "desktop audio environment ready (UNBOUND_AUDIO_DRIVER defaults to auto/kira)",
            ),
            fix_hint: None,
        }
    }
}

fn evaluate_graphics_window_preflight(env: &DoctorEnvironmentSnapshot) -> DoctorPreflightCheck {
    if let Some(raw_backend) = env.wgpu_backend.as_deref() {
        let trimmed = raw_backend.trim();
        if !trimmed.is_empty() {
            let invalid_tokens: Vec<&str> = trimmed
                .split(',')
                .map(str::trim)
                .filter(|token| {
                    !token.is_empty()
                        && !matches!(
                            token.to_ascii_lowercase().as_str(),
                            "vulkan" | "dx12" | "metal" | "gl" | "primary" | "secondary" | "all"
                        )
                })
                .collect();
            if !invalid_tokens.is_empty() {
                return DoctorPreflightCheck {
                    id: "graphics_window",
                    category: "graphics",
                    status: DoctorStatus::Fail,
                    summary: format!(
                        "invalid WGPU_BACKEND value `{trimmed}` (unsupported token(s): {})",
                        invalid_tokens.join(", ")
                    ),
                    fix_hint: Some(String::from(
                        "set WGPU_BACKEND to a valid backend (vulkan, dx12, metal, gl, primary) or unset it",
                    )),
                };
            }
        }
    }

    if env.os == "linux" {
        let has_x11 = has_non_empty(&env.display);
        let has_wayland = has_non_empty(&env.wayland_display);
        if !has_x11 && !has_wayland {
            return DoctorPreflightCheck {
                id: "graphics_window",
                category: "graphics",
                status: DoctorStatus::Warn,
                summary: String::from(
                    "no DISPLAY or WAYLAND_DISPLAY set on linux; desktop run_game window creation requires an active display server",
                ),
                fix_hint: Some(String::from(
                    "launch from an X11/Wayland desktop session, wrap with `xvfb-run -a`, or run headless `.replay` tests",
                )),
            };
        }
        let server = match (has_wayland, has_x11) {
            (true, true) => "Wayland + X11",
            (true, false) => "Wayland",
            (false, true) => "X11",
            (false, false) => "none",
        };
        return DoctorPreflightCheck {
            id: "graphics_window",
            category: "graphics",
            status: DoctorStatus::Pass,
            summary: format!("desktop display server detected on linux ({server})"),
            fix_hint: None,
        };
    }

    if env.ci {
        return DoctorPreflightCheck {
            id: "graphics_window",
            category: "graphics",
            status: DoctorStatus::Warn,
            summary: format!(
                "CI runner detected on {}; interactive run_game windowing may lack a hardware GPU adapter",
                env.os
            ),
            fix_hint: Some(String::from(
                "run headless `.replay` tests in CI or use a desktop/software-rasterizer runner for windowed smoke checks",
            )),
        };
    }

    DoctorPreflightCheck {
        id: "graphics_window",
        category: "graphics",
        status: DoctorStatus::Pass,
        summary: format!("desktop graphics/windowing environment ready on {}", env.os),
        fix_hint: None,
    }
}

fn evaluate_assets_manifest_preflight(
    scope: DoctorScope,
    diagnostics: &[DoctorDiagnostic],
    inventory: &AssetInventory,
) -> DoctorPreflightCheck {
    let asset_errors = diagnostics
        .iter()
        .filter(|d| {
            d.severity == "error" && matches!(d.category, "asset" | "meta" | "reference" | "config")
        })
        .count();
    let asset_warnings = diagnostics
        .iter()
        .filter(|d| {
            d.severity == "warning"
                && matches!(d.category, "asset" | "meta" | "reference" | "config")
        })
        .count();

    if asset_errors > 0 {
        let dir_hint = inventory.assets_dir.as_deref().unwrap_or("assets");
        return DoctorPreflightCheck {
            id: "assets_manifest",
            category: "assets",
            status: DoctorStatus::Fail,
            summary: format!(
                "asset directory or manifest validation failed with {asset_errors} error(s) and {asset_warnings} warning(s)"
            ),
            fix_hint: Some(format!(
                "run `unbound-engine-hub validate {dir_hint} --mode ship-cook` and fix missing .meta sidecars, manifest keys, or broken scene/prefab refs"
            )),
        };
    }

    if asset_warnings > 0 {
        let dir_hint = inventory.assets_dir.as_deref().unwrap_or("assets");
        return DoctorPreflightCheck {
            id: "assets_manifest",
            category: "assets",
            status: DoctorStatus::Warn,
            summary: format!(
                "asset directory has {asset_warnings} non-blocking warning(s) (assets={}, orphan_meta={})",
                inventory.assets.len(),
                inventory.orphan_meta_files.len()
            ),
            fix_hint: Some(format!(
                "run `unbound-engine-hub validate {dir_hint} --mode ship-cook` before packaging to resolve .meta warnings"
            )),
        };
    }

    match (&inventory.assets_dir, scope) {
        (Some(_), _) => DoctorPreflightCheck {
            id: "assets_manifest",
            category: "assets",
            status: DoctorStatus::Pass,
            summary: format!(
                "assets directory and manifest integrity verified (assets={}, scenes={}, prefabs={})",
                inventory.assets.len(),
                inventory.scenes.len(),
                inventory.prefabs.len()
            ),
            fix_hint: None,
        },
        (None, DoctorScope::Workspace) => DoctorPreflightCheck {
            id: "assets_manifest",
            category: "assets",
            status: DoctorStatus::Pass,
            summary: String::from(
                "workspace root has no top-level assets/ directory configured (pass `--assets <dir>` to inspect a specific asset tree)",
            ),
            fix_hint: None,
        },
        (None, DoctorScope::Project) => DoctorPreflightCheck {
            id: "assets_manifest",
            category: "assets",
            status: DoctorStatus::Fail,
            summary: String::from("project assets directory could not be resolved"),
            fix_hint: Some(String::from(
                "create an `assets/` directory and verify `assets_dir` in unbound-project.toml",
            )),
        },
    }
}

fn evaluate_workspace_health_preflight(
    scope: DoctorScope,
    root: &Path,
    checks: &[DoctorCheck],
    missing_paths: &[String],
    diagnostics: &[DoctorDiagnostic],
    invariants: &WorkspaceInvariantsReport,
) -> DoctorPreflightCheck {
    let passed = checks.iter().filter(|c| c.ok).count();
    let total = checks.len();

    match scope {
        DoctorScope::Workspace => {
            let invariant_errors = diagnostics
                .iter()
                .filter(|d| d.severity == "error" && d.category == "invariant")
                .count();
            if !missing_paths.is_empty()
                || !invariants.glam_single_version_ok
                || !invariants.zero_gameplay_coupling_ok
                || invariant_errors > 0
            {
                return DoctorPreflightCheck {
                    id: "workspace_health",
                    category: "workspace",
                    status: DoctorStatus::Fail,
                    summary: format!(
                        "workspace health failed ({passed}/{total} static checks passed, glam_single_version={}, zero_gameplay_coupling={})",
                        invariants.glam_single_version_ok, invariants.zero_gameplay_coupling_ok
                    ),
                    fix_hint: Some(String::from(
                        "restore missing workspace files, keep `glam = { workspace = true }` across crates, and remove gameplay symbols from engine crate `src/`",
                    )),
                };
            }
            DoctorPreflightCheck {
                id: "workspace_health",
                category: "workspace",
                status: DoctorStatus::Pass,
                summary: format!(
                    "workspace baseline healthy ({passed}/{total} checks passed, invariants verified)"
                ),
                fix_hint: None,
            }
        }
        DoctorScope::Project => {
            if !missing_paths.is_empty() {
                return DoctorPreflightCheck {
                    id: "workspace_health",
                    category: "workspace",
                    status: DoctorStatus::Fail,
                    summary: format!(
                        "project skeleton incomplete ({passed}/{total} required entries present; missing: {})",
                        missing_paths.join(", ")
                    ),
                    fix_hint: Some(String::from(
                        "restore missing project files or scaffold a clean starter with `unbound-engine-hub new <target_dir>`",
                    )),
                };
            }

            let mut missing_starter = Vec::new();
            for rel in ["Cargo.toml", "src/main.rs", "tests/replay_determinism.rs"] {
                if !root.join(rel).is_file() {
                    missing_starter.push(rel);
                }
            }
            if !missing_starter.is_empty() {
                return DoctorPreflightCheck {
                    id: "workspace_health",
                    category: "workspace",
                    status: DoctorStatus::Warn,
                    summary: format!(
                        "project manifest/assets healthy ({passed}/{total}), but starter Rust entry/test files are absent ({})",
                        missing_starter.join(", ")
                    ),
                    fix_hint: Some(String::from(
                        "generate a complete runnable starter with `unbound-engine-hub new <target_dir>` or add Cargo.toml, src/main.rs (`run_game`), and tests/replay_determinism.rs",
                    )),
                };
            }

            DoctorPreflightCheck {
                id: "workspace_health",
                category: "workspace",
                status: DoctorStatus::Pass,
                summary: format!(
                    "project workspace healthy ({passed}/{total} required entries + Cargo.toml, src/main.rs, and replay test present)"
                ),
                fix_hint: None,
            }
        }
    }
}

fn check_root_directory(
    root: &Path,
    category: &'static str,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    match fs::metadata(root) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => diagnostics.push(DoctorDiagnostic {
            category,
            code: "ROOT_NOT_DIRECTORY",
            severity: "error",
            path: normalize_display_path(root),
            uid: None,
            message: String::from("target root path exists but is not a directory"),
        }),
        Err(_) => diagnostics.push(DoctorDiagnostic {
            category,
            code: "ROOT_NOT_FOUND",
            severity: "error",
            path: normalize_display_path(root),
            uid: None,
            message: String::from("target root directory does not exist"),
        }),
    }
}

fn evaluate_check_specs(
    root: &Path,
    specs: &[CheckSpec],
    category: &'static str,
    checks: &mut Vec<DoctorCheck>,
    missing_paths: &mut Vec<String>,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    for spec in specs {
        let target = root.join(spec.path);
        let (ok, code, detail) = match fs::metadata(&target) {
            Ok(meta) => match spec.kind {
                EntryKind::File if meta.is_file() => (true, "", String::from("present")),
                EntryKind::File => (
                    false,
                    "WRONG_ENTRY_KIND",
                    String::from("expected file, found directory"),
                ),
                EntryKind::Directory if meta.is_dir() => (true, "", String::from("present")),
                EntryKind::Directory => (
                    false,
                    "WRONG_ENTRY_KIND",
                    String::from("expected directory, found file"),
                ),
            },
            Err(_) => {
                let (code, message) = match spec.kind {
                    EntryKind::File => ("MISSING_REQUIRED_FILE", "missing required file"),
                    EntryKind::Directory => ("MISSING_REQUIRED_DIR", "missing required directory"),
                };
                (false, code, String::from(message))
            }
        };

        if !ok {
            missing_paths.push(String::from(spec.path));
            diagnostics.push(DoctorDiagnostic {
                category,
                code,
                severity: "error",
                path: String::from(spec.path),
                uid: None,
                message: detail.clone(),
            });
        }

        checks.push(DoctorCheck {
            id: spec.id,
            kind: spec.kind.as_str(),
            path: spec.path,
            ok,
            detail,
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedProjectManifest {
    name: String,
    assets_dir: String,
    entry_scene: String,
}

fn parse_and_validate_manifest(
    manifest_path: &Path,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) -> Option<ParsedProjectManifest> {
    let raw = match fs::read_to_string(manifest_path) {
        Ok(text) => text,
        Err(err) => {
            diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_MANIFEST",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("failed to read project manifest: {err}"),
            });
            return None;
        }
    };

    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_MANIFEST",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("malformed manifest line {line_no}: expected `key = value`"),
            });
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() {
            diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_MANIFEST",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("empty key or value at manifest line {line_no}"),
            });
            continue;
        }
        if kv.insert(key.to_owned(), val.to_owned()).is_some() {
            diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_MANIFEST",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("duplicate key `{key}` at manifest line {line_no}"),
            });
        }
    }

    for key in kv.keys() {
        if !matches!(
            key.as_str(),
            "schema_version" | "name" | "template" | "assets_dir" | "entry_scene"
        ) {
            diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_PROJECT_CONFIG",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("unknown project manifest key `{key}`"),
            });
        }
    }

    match kv.get("schema_version") {
        Some(raw_ver) => match raw_ver.parse::<u32>() {
            Ok(ver) if ver == PROJECT_MANIFEST_SCHEMA_VERSION => {}
            Ok(ver) => diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_PROJECT_CONFIG",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!(
                    "unsupported manifest schema_version {ver} (expected {PROJECT_MANIFEST_SCHEMA_VERSION})"
                ),
            }),
            Err(_) => diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_PROJECT_CONFIG",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("invalid integer for `schema_version`: `{raw_ver}`"),
            }),
        },
        None => diagnostics.push(DoctorDiagnostic {
            category: "config",
            code: "INVALID_PROJECT_CONFIG",
            severity: "error",
            path: String::from(PROJECT_MANIFEST_FILE),
            uid: None,
            message: String::from("missing required key `schema_version`"),
        }),
    }

    if let Some(raw_template) = kv.get("template") {
        match parse_toml_string(raw_template) {
            Some("minimal" | "diorama" | "swarm") => {}
            Some(tpl) => diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_PROJECT_CONFIG",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!(
                    "unknown template `{tpl}` (expected `minimal`, `diorama`, or `swarm`)"
                ),
            }),
            None => diagnostics.push(DoctorDiagnostic {
                category: "config",
                code: "INVALID_PROJECT_CONFIG",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: String::from("`template` must be a quoted string"),
            }),
        }
    }

    let name = parse_required_string(&kv, "name", diagnostics);
    if let Some(ref project_name) = name
        && !is_valid_project_name(project_name)
    {
        diagnostics.push(DoctorDiagnostic {
            category: "config",
            code: "INVALID_PROJECT_CONFIG",
            severity: "error",
            path: String::from(PROJECT_MANIFEST_FILE),
            uid: None,
            message: format!("invalid project name `{project_name}`"),
        });
    }

    let assets_dir = parse_required_string(&kv, "assets_dir", diagnostics);
    if let Some(ref dir) = assets_dir
        && !is_safe_relative_posix_path(dir)
    {
        diagnostics.push(DoctorDiagnostic {
            category: "config",
            code: "INVALID_PROJECT_CONFIG",
            severity: "error",
            path: String::from(PROJECT_MANIFEST_FILE),
            uid: None,
            message: format!("illegal `assets_dir` path `{dir}`"),
        });
    }

    let entry_scene = parse_required_string(&kv, "entry_scene", diagnostics);
    if let Some(ref scene) = entry_scene {
        if !is_safe_relative_posix_path(scene) {
            diagnostics.push(DoctorDiagnostic {
                category: "reference",
                code: "INVALID_REFERENCE",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("illegal `entry_scene` path `{scene}`"),
            });
        } else if !scene.ends_with(".scene.ron") {
            diagnostics.push(DoctorDiagnostic {
                category: "reference",
                code: "INVALID_REFERENCE",
                severity: "error",
                path: String::from(PROJECT_MANIFEST_FILE),
                uid: None,
                message: format!("`entry_scene` must end with `.scene.ron`, got `{scene}`"),
            });
        }
    }

    Some(ParsedProjectManifest {
        name: name?,
        assets_dir: assets_dir?,
        entry_scene: entry_scene?,
    })
}

fn parse_required_string(
    kv: &BTreeMap<String, String>,
    key: &str,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) -> Option<String> {
    let Some(raw) = kv.get(key) else {
        diagnostics.push(DoctorDiagnostic {
            category: "config",
            code: "INVALID_PROJECT_CONFIG",
            severity: "error",
            path: String::from(PROJECT_MANIFEST_FILE),
            uid: None,
            message: format!("missing required key `{key}`"),
        });
        return None;
    };
    let Some(value) = parse_toml_string(raw) else {
        diagnostics.push(DoctorDiagnostic {
            category: "config",
            code: "INVALID_PROJECT_CONFIG",
            severity: "error",
            path: String::from(PROJECT_MANIFEST_FILE),
            uid: None,
            message: format!("key `{key}` must be a double-quoted string"),
        });
        return None;
    };
    Some(value.to_owned())
}

fn parse_toml_string(raw: &str) -> Option<&str> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') || inner.contains('\\') {
        return None;
    }
    Some(inner)
}

fn validate_manifest_entry_scene(
    manifest: &ParsedProjectManifest,
    assets_dir: &Path,
    inventory: &AssetInventory,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    if !is_safe_relative_posix_path(&manifest.entry_scene)
        || !manifest.entry_scene.ends_with(".scene.ron")
    {
        return;
    }

    let scene_disk_path = assets_dir.join(&manifest.entry_scene);
    if !scene_disk_path.is_file() {
        diagnostics.push(DoctorDiagnostic {
            category: "reference",
            code: "MISSING_ENTRY_SCENE",
            severity: "error",
            path: manifest.entry_scene.clone(),
            uid: None,
            message: format!(
                "manifest `entry_scene` target `{}` does not exist under `{}`",
                manifest.entry_scene, manifest.assets_dir
            ),
        });
        return;
    }

    if !inventory
        .scenes
        .iter()
        .any(|scene| scene == &manifest.entry_scene)
    {
        diagnostics.push(DoctorDiagnostic {
            category: "reference",
            code: "MISSING_ENTRY_SCENE",
            severity: "error",
            path: manifest.entry_scene.clone(),
            uid: None,
            message: format!(
                "manifest `entry_scene` target `{}` was not indexed as a scene",
                manifest.entry_scene
            ),
        });
    }
}

fn scan_and_validate_assets(
    assets_dir: &Path,
    validation_mode: ValidationMode,
    inventory: &mut AssetInventory,
    diagnostics: &mut Vec<DoctorDiagnostic>,
) {
    inventory.assets_dir = Some(normalize_display_path(assets_dir));
    if !assets_dir.is_dir() {
        diagnostics.push(DoctorDiagnostic {
            category: "asset",
            code: "ASSET_DIR_MISSING",
            severity: "error",
            path: normalize_display_path(assets_dir),
            uid: None,
            message: String::from(
                "configured asset directory does not exist or is not a directory",
            ),
        });
        return;
    }

    let mut all_files = BTreeSet::new();
    collect_files_deterministic(assets_dir, assets_dir, &mut all_files);

    let mut asset_set = BTreeSet::new();
    let mut meta_set = BTreeSet::new();
    for rel in all_files {
        if is_meta_path(&rel) {
            meta_set.insert(rel);
        } else {
            asset_set.insert(rel);
        }
    }

    for rel in &asset_set {
        inventory.assets.push(rel.clone());
        if rel.ends_with(".scene.ron") {
            inventory.scenes.push(rel.clone());
        } else if rel.ends_with(".prefab.ron") {
            inventory.prefabs.push(rel.clone());
        } else if rel.ends_with(".ron") {
            inventory.configs.push(rel.clone());
        }
    }

    let orphan_severity = match validation_mode {
        ValidationMode::ShipCook => "error",
        ValidationMode::Dev => "warning",
    };

    for meta_rel in meta_set {
        inventory.meta_files.push(meta_rel.clone());
        let source_rel = meta_rel.strip_suffix(".meta").unwrap_or("");
        if !asset_set.contains(source_rel) {
            let message = format!("orphan .meta sidecar has no source asset `{source_rel}`");
            inventory.orphan_meta_files.push(meta_rel.clone());
            diagnostics.push(DoctorDiagnostic {
                category: "meta",
                code: "ORPHAN_META",
                severity: orphan_severity,
                path: meta_rel,
                uid: None,
                message,
            });
        }
    }

    match validate_asset_directory(assets_dir, validation_mode) {
        Ok(issues) => {
            for issue in issues {
                diagnostics.push(classify_validation_issue(&issue));
            }
        }
        Err(AssetError::ValidationFailed { issues }) => {
            for issue in issues {
                diagnostics.push(classify_validation_issue(&issue));
            }
        }
        Err(other) => {
            diagnostics.push(DoctorDiagnostic {
                category: "asset",
                code: "ASSET_SCAN_ERROR",
                severity: "error",
                path: normalize_display_path(assets_dir),
                uid: None,
                message: other.to_string(),
            });
        }
    }
}

fn classify_validation_issue(issue: &ValidationIssue) -> DoctorDiagnostic {
    let lower = issue.message.to_ascii_lowercase();
    let (category, code) = if lower.contains("missing .meta") || lower.contains("missing meta") {
        ("meta", "MISSING_META")
    } else if lower.contains("duplicate") {
        ("meta", "DUPLICATE_UID")
    } else if lower.contains("invalid meta")
        || lower.contains("meta uid")
        || lower.contains("unsupported schema version for meta")
    {
        ("meta", "INVALID_META")
    } else if lower.contains("cycle") || lower.contains("cyclic") {
        ("reference", "CYCLIC_PREFAB")
    } else if lower.contains("not found")
        || lower.contains("unresolved")
        || lower.contains("missing prefab")
        || lower.contains("reference")
    {
        ("reference", "INVALID_REFERENCE")
    } else if lower.contains("orphan") {
        ("reference", "ORPHAN_OVERRIDE")
    } else if issue.path.ends_with(".ron")
        && !issue.path.ends_with(".scene.ron")
        && !issue.path.ends_with(".prefab.ron")
    {
        ("config", "INVALID_CONFIG")
    } else {
        ("asset", "INVALID_ASSET")
    };

    let severity = match issue.severity {
        ValidationSeverity::Error => "error",
        ValidationSeverity::Warning => "warning",
    };

    DoctorDiagnostic {
        category,
        code,
        severity,
        path: issue.path.clone(),
        uid: issue.uid.map(|id| id.to_hex()),
        message: issue.message.clone(),
    }
}

fn collect_files_deterministic(root: &Path, current: &Path, out: &mut BTreeSet<String>) {
    collect_files_deterministic_bounded(root, current, 0, out);
}

fn collect_files_deterministic_bounded(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut BTreeSet<String>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(read_dir) = fs::read_dir(current) else {
        return;
    };
    let mut entries: Vec<PathBuf> = read_dir.flatten().map(|entry| entry.path()).collect();
    entries.sort();

    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_files_deterministic_bounded(root, &path, depth + 1, out);
        } else if meta.is_file()
            && let Ok(rel) = path.strip_prefix(root)
        {
            out.insert(normalize_display_path(rel));
        }
    }
}

fn sort_diagnostics(diagnostics: &mut Vec<DoctorDiagnostic>) {
    diagnostics.sort_by(|a, b| {
        let sev_a = diag_severity_rank(a.severity);
        let sev_b = diag_severity_rank(b.severity);
        (
            sev_a,
            a.category,
            a.code,
            a.path.as_str(),
            a.uid.as_deref(),
            a.message.as_str(),
        )
            .cmp(&(
                sev_b,
                b.category,
                b.code,
                b.path.as_str(),
                b.uid.as_deref(),
                b.message.as_str(),
            ))
    });
    diagnostics.dedup();
}

const fn diag_severity_rank(severity: &str) -> u8 {
    if matches!(severity.as_bytes(), b"error") {
        0
    } else {
        1
    }
}

pub(crate) fn is_valid_project_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
}

pub(crate) fn is_safe_relative_posix_path(raw: &str) -> bool {
    if raw.is_empty() || raw.contains('\\') || raw.contains('\0') || raw.starts_with('/') {
        return false;
    }
    let path = Path::new(raw);
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_)
            | Component::CurDir => {
                return false;
            }
        }
    }
    has_normal
}

fn list_sorted_subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir()
            && let Some(name) = entry.file_name().to_str()
            && !name.starts_with('.')
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    names
}

fn list_sorted_rs_stems(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path.extension().and_then(|ext| ext.to_str()) == Some("rs")
            && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
        {
            names.push(stem.to_owned());
        }
    }
    names.sort();
    names
}

pub(crate) fn normalize_display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Forbidden gameplay-coupled symbols that must never leak into engine library crate sources.
/// Constructed with `concat!` so this diagnostic module never triggers on itself.
const FORBIDDEN_GAMEPLAY_SYMBOLS: &[&str] = &[
    concat!("select_card_", "hotkey"),
    concat!("DashCooldown", "Hud"),
    concat!("DashCooldown", "Tracker"),
    concat!("DEFAULT_DASH_", "COOLDOWN_SECS"),
    concat!("pending_", "dash"),
    concat!("pending_card_", "hotkey"),
    concat!("dash_edge_", "pending"),
    concat!("Swarm", "Unit"),
    concat!("HeroCombat", "State"),
    concat!("DioramaPuzzle", "State"),
    concat!("DioramaProp", "Marker"),
];

/// Forbidden gameplay-demo crate names that engine library manifests must never depend on.
const FORBIDDEN_GAMEPLAY_CRATE_DEPS: &[&str] = &[
    concat!("survivor", "-demo"),
    concat!("unbound-", "survivor"),
    concat!("diorama", "-demo"),
];

fn evaluate_workspace_invariants(
    root: &Path,
    discovered_crates: &[String],
    diagnostics: &mut Vec<DoctorDiagnostic>,
) -> WorkspaceInvariantsReport {
    let (glam_single_version_ok, workspace_glam_manifest_version, workspace_glam_lock_versions) =
        check_glam_single_version_invariant(root, discovered_crates, diagnostics);
    let (zero_gameplay_coupling_ok, scanned_engine_crates, scanned_source_files) =
        check_zero_gameplay_coupling_boundary(root, discovered_crates, diagnostics);

    WorkspaceInvariantsReport {
        glam_single_version_ok,
        workspace_glam_manifest_version,
        workspace_glam_lock_versions,
        zero_gameplay_coupling_ok,
        scanned_engine_crates,
        scanned_source_files,
    }
}

fn check_glam_single_version_invariant(
    root: &Path,
    discovered_crates: &[String],
    diagnostics: &mut Vec<DoctorDiagnostic>,
) -> (bool, Option<String>, Vec<String>) {
    let mut glam_ok = true;
    let mut manifest_glam_version: Option<String> = None;

    let root_manifest_path = root.join("Cargo.toml");
    if let Ok(root_manifest) = fs::read_to_string(&root_manifest_path) {
        manifest_glam_version = parse_workspace_glam_version(&root_manifest);
    }

    let expected_series = manifest_glam_version
        .as_deref()
        .and_then(extract_major_minor_series);

    // Check member crate manifests for direct non-workspace `glam` version overrides.
    let mut explicit_member_versions: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for crate_dir in discovered_crates {
        let member_manifest_path = root.join("crates").join(crate_dir).join("Cargo.toml");
        let Ok(content) = fs::read_to_string(&member_manifest_path) else {
            continue;
        };
        let rel_path = format!("crates/{crate_dir}/Cargo.toml");
        for decl in parse_member_glam_declarations(&content) {
            if decl.uses_workspace {
                continue;
            }
            if let Some(ref version) = decl.explicit_version {
                explicit_member_versions
                    .entry(version.clone())
                    .or_default()
                    .push(rel_path.clone());

                if let Some(ref root_ver) = manifest_glam_version {
                    glam_ok = false;
                    diagnostics.push(DoctorDiagnostic {
                        category: "invariant",
                        code: "GLAM_VERSION_CONFLICT",
                        severity: "error",
                        path: rel_path.clone(),
                        uid: None,
                        message: format!(
                            "member crate `{crate_dir}` pins `glam = \"{version}\"` directly instead of inheriting workspace `glam = \"{root_ver}\"` via `workspace = true`"
                        ),
                    });
                }
            }
        }
    }

    if manifest_glam_version.is_none() && explicit_member_versions.len() > 1 {
        glam_ok = false;
        let versions: Vec<&str> = explicit_member_versions
            .keys()
            .map(String::as_str)
            .collect();
        diagnostics.push(DoctorDiagnostic {
            category: "invariant",
            code: "GLAM_VERSION_CONFLICT",
            severity: "error",
            path: String::from("Cargo.toml"),
            uid: None,
            message: format!(
                "workspace member crates pin conflicting `glam` versions: {}",
                versions.join(", ")
            ),
        });
    }

    // Check `Cargo.lock` when present to verify all workspace/engine crates share one `glam` version.
    let mut workspace_glam_versions: BTreeSet<String> = BTreeSet::new();
    let lockfile_path = root.join("Cargo.lock");
    if lockfile_path.is_file()
        && let Ok(lockfile) = fs::read_to_string(&lockfile_path)
    {
        let discovered_set: BTreeSet<&str> = discovered_crates.iter().map(String::as_str).collect();
        let mut all_glam_versions: BTreeSet<String> = BTreeSet::new();
        let mut unversioned_crates: BTreeSet<String> = BTreeSet::new();
        let mut version_to_crates: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for block in lockfile.split("[[package]]").skip(1) {
            let mut pkg_name: Option<&str> = None;
            let mut pkg_version: Option<&str> = None;
            let mut in_deps = false;
            let mut direct_glam_deps: Vec<Option<String>> = Vec::new();

            for raw_line in block.lines() {
                let line = raw_line.trim();
                if let Some(rest) = line.strip_prefix("name = \"")
                    && let Some(name) = rest.strip_suffix('"')
                {
                    pkg_name = Some(name);
                } else if let Some(rest) = line.strip_prefix("version = \"")
                    && let Some(ver) = rest.strip_suffix('"')
                {
                    pkg_version = Some(ver);
                } else if line == "dependencies = [" {
                    in_deps = true;
                } else if in_deps {
                    if line == "]" {
                        in_deps = false;
                    } else {
                        let dep = line.trim_end_matches(',').trim_matches('"');
                        if dep == "glam" {
                            direct_glam_deps.push(None);
                        } else if let Some(ver_part) = dep.strip_prefix("glam ") {
                            let ver = ver_part.split_whitespace().next().unwrap_or(ver_part);
                            direct_glam_deps.push(Some(ver.to_owned()));
                        }
                    }
                }
            }

            if pkg_name == Some("glam")
                && let Some(ver) = pkg_version
            {
                all_glam_versions.insert(ver.to_owned());
            }

            if let Some(name) = pkg_name
                && (name.starts_with("unbound-engine")
                    || name.starts_with("unbound-3d")
                    || discovered_set.contains(name))
            {
                for dep_ver in direct_glam_deps {
                    match dep_ver {
                        Some(ver) => {
                            workspace_glam_versions.insert(ver.clone());
                            version_to_crates
                                .entry(ver)
                                .or_default()
                                .insert(name.to_owned());
                        }
                        None => {
                            unversioned_crates.insert(name.to_owned());
                        }
                    }
                }
            }
        }

        if !unversioned_crates.is_empty() {
            if all_glam_versions.len() == 1
                && let Some(only_ver) = all_glam_versions.iter().next()
            {
                workspace_glam_versions.insert(only_ver.clone());
                let entry = version_to_crates.entry(only_ver.clone()).or_default();
                for crate_name in &unversioned_crates {
                    entry.insert(crate_name.clone());
                }
            } else if all_glam_versions.len() > 1 {
                glam_ok = false;
                let crates_list: Vec<&str> =
                    unversioned_crates.iter().map(String::as_str).collect();
                let versions_list: Vec<&str> =
                    all_glam_versions.iter().map(String::as_str).collect();
                diagnostics.push(DoctorDiagnostic {
                    category: "invariant",
                    code: "GLAM_VERSION_CONFLICT",
                    severity: "error",
                    path: String::from("Cargo.lock"),
                    uid: None,
                    message: format!(
                        "unversioned `glam` dependency in [{}] is ambiguous across multiple lockfile versions: {}",
                        crates_list.join(", "),
                        versions_list.join(", ")
                    ),
                });
            }
        }

        if workspace_glam_versions.len() > 1 {
            glam_ok = false;
            let details: Vec<String> = version_to_crates
                .iter()
                .map(|(ver, crates)| {
                    let names: Vec<&str> = crates.iter().map(String::as_str).collect();
                    format!("{ver} ({})", names.join(", "))
                })
                .collect();
            diagnostics.push(DoctorDiagnostic {
                category: "invariant",
                code: "GLAM_VERSION_CONFLICT",
                severity: "error",
                path: String::from("Cargo.lock"),
                uid: None,
                message: format!(
                    "workspace engine crates resolve multiple `glam` versions in Cargo.lock: {}",
                    details.join("; ")
                ),
            });
        }

        if let Some(ref series) = expected_series {
            for ver in &workspace_glam_versions {
                let matches_series = ver == series || ver.starts_with(&format!("{series}."));
                if !matches_series {
                    glam_ok = false;
                    let crates: Vec<&str> = version_to_crates
                        .get(ver)
                        .map(|set| set.iter().map(String::as_str).collect())
                        .unwrap_or_default();
                    diagnostics.push(DoctorDiagnostic {
                        category: "invariant",
                        code: "GLAM_VERSION_MISMATCH",
                        severity: "error",
                        path: String::from("Cargo.lock"),
                        uid: None,
                        message: format!(
                            "workspace crate(s) [{}] resolved `glam {ver}`, violating root Cargo.toml `{series}.x` constraint",
                            crates.join(", ")
                        ),
                    });
                }
            }
        }
    }

    (
        glam_ok,
        manifest_glam_version,
        workspace_glam_versions.into_iter().collect(),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MemberGlamDecl {
    uses_workspace: bool,
    explicit_version: Option<String>,
}

fn parse_workspace_glam_version(manifest: &str) -> Option<String> {
    let mut in_workspace_deps = false;
    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_workspace_deps = line == "[workspace.dependencies]";
            continue;
        }
        if !in_workspace_deps {
            continue;
        }
        if let Some((raw_key, raw_val)) = line.split_once('=')
            && raw_key.trim() == "glam"
        {
            return extract_version_from_dep_value(raw_val.trim());
        }
    }
    None
}

fn parse_member_glam_declarations(manifest: &str) -> Vec<MemberGlamDecl> {
    let mut results = Vec::new();
    let mut in_dep_section = false;
    for raw_line in manifest.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_dep_section = matches!(
                line,
                "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
            ) || line.ends_with(".dependencies]")
                || line.ends_with(".dev-dependencies]")
                || line.ends_with(".build-dependencies]");
            continue;
        }
        if !in_dep_section {
            continue;
        }
        if let Some((raw_key, raw_val)) = line.split_once('=')
            && raw_key.trim() == "glam"
        {
            let val = raw_val.trim();
            let uses_workspace = val.contains("workspace") && val.contains("true");
            let explicit_version = extract_version_from_dep_value(val);
            results.push(MemberGlamDecl {
                uses_workspace,
                explicit_version,
            });
        }
    }
    results
}

fn extract_version_from_dep_value(val: &str) -> Option<String> {
    if let Some(quoted) = parse_toml_string(val) {
        return Some(quoted.to_owned());
    }
    if let Some(inner) = val.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for segment in inner.split(',') {
            if let Some((k, v)) = segment.split_once('=')
                && k.trim() == "version"
                && let Some(ver) = parse_toml_string(v.trim())
            {
                return Some(ver.to_owned());
            }
        }
    }
    None
}

fn extract_major_minor_series(req: &str) -> Option<String> {
    let cleaned = req
        .trim()
        .trim_start_matches(['=', '^', '~', '>', '<', ' ']);
    let mut parts = cleaned.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    if major.bytes().all(|b| b.is_ascii_digit()) && minor.bytes().all(|b| b.is_ascii_digit()) {
        Some(format!("{major}.{minor}"))
    } else {
        None
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn check_zero_gameplay_coupling_boundary(
    root: &Path,
    discovered_crates: &[String],
    diagnostics: &mut Vec<DoctorDiagnostic>,
) -> (bool, Vec<String>, usize) {
    let mut boundary_ok = true;
    let mut scanned_crates = Vec::new();
    let mut scanned_files = 0_usize;

    for crate_dir in discovered_crates {
        scanned_crates.push(crate_dir.clone());

        // 1. Check crate manifest for forbidden gameplay-demo crate dependencies.
        let manifest_path = root.join("crates").join(crate_dir).join("Cargo.toml");
        if let Ok(manifest_content) = fs::read_to_string(&manifest_path) {
            let mut in_dep_section = false;
            for (idx, raw_line) in manifest_content.lines().enumerate() {
                let line_no = idx + 1;
                let line = strip_toml_comment(raw_line).trim();
                if line.starts_with('[') && line.ends_with(']') {
                    in_dep_section = matches!(
                        line,
                        "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
                    ) || line.ends_with(".dependencies]");
                    continue;
                }
                if !in_dep_section {
                    continue;
                }
                if let Some((raw_key, _)) = line.split_once('=') {
                    let dep_name = raw_key.trim();
                    if FORBIDDEN_GAMEPLAY_CRATE_DEPS.contains(&dep_name) {
                        boundary_ok = false;
                        diagnostics.push(DoctorDiagnostic {
                            category: "invariant",
                            code: "GAMEPLAY_COUPLING_VIOLATION",
                            severity: "error",
                            path: format!("crates/{crate_dir}/Cargo.toml"),
                            uid: None,
                            message: format!(
                                "forbidden gameplay dependency `{dep_name}` found at line {line_no}"
                            ),
                        });
                    }
                }
            }
        }

        // 2. Scan `crates/<crate>/src/**/*.rs` (intentionally excluding `examples/`).
        let src_dir = root.join("crates").join(crate_dir).join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut src_files = BTreeSet::new();
        collect_files_deterministic(&src_dir, &src_dir, &mut src_files);

        for rel_src in src_files {
            if !rel_src.ends_with(".rs") {
                continue;
            }
            scanned_files += 1;
            let full_path = src_dir.join(&rel_src);
            let Ok(content) = fs::read_to_string(&full_path) else {
                continue;
            };
            let display_rel = format!("crates/{crate_dir}/src/{rel_src}");
            for (idx, line) in content.lines().enumerate() {
                let line_no = idx + 1;
                for &symbol in FORBIDDEN_GAMEPLAY_SYMBOLS {
                    if line.contains(symbol) {
                        boundary_ok = false;
                        diagnostics.push(DoctorDiagnostic {
                            category: "invariant",
                            code: "GAMEPLAY_COUPLING_VIOLATION",
                            severity: "error",
                            path: display_rel.clone(),
                            uid: None,
                            message: format!(
                                "forbidden gameplay-coupled symbol `{symbol}` found at line {line_no}"
                            ),
                        });
                    }
                }
            }
        }
    }

    (boundary_ok, scanned_crates, scanned_files)
}

#[cfg(test)]
mod tests {
    use super::{
        DoctorEnvironmentSnapshot, DoctorStatus, evaluate_audio_backend_preflight,
        evaluate_graphics_window_preflight,
    };

    fn desktop_linux_env() -> DoctorEnvironmentSnapshot {
        DoctorEnvironmentSnapshot {
            os: "linux",
            audio_driver: None,
            audio_headless: false,
            ci: false,
            display: Some(String::from(":0")),
            wayland_display: None,
            wgpu_backend: None,
        }
    }

    #[test]
    fn audio_preflight_covers_desktop_headless_explicit_and_invalid_drivers() {
        let desktop = evaluate_audio_backend_preflight(&desktop_linux_env());
        assert_eq!(desktop.status, DoctorStatus::Pass);
        assert!(desktop.fix_hint.is_none());

        let mut headless = desktop_linux_env();
        headless.display = None;
        let headless_warn = evaluate_audio_backend_preflight(&headless);
        assert_eq!(headless_warn.status, DoctorStatus::Warn);
        assert!(
            headless_warn
                .fix_hint
                .as_deref()
                .is_some_and(|h| h.contains("UNBOUND_AUDIO_DRIVER"))
        );

        let mut forced_kira_headless = headless.clone();
        forced_kira_headless.audio_driver = Some(String::from("kira"));
        let kira_warn = evaluate_audio_backend_preflight(&forced_kira_headless);
        assert_eq!(kira_warn.status, DoctorStatus::Warn);
        assert!(
            kira_warn
                .fix_hint
                .as_deref()
                .is_some_and(|h| h.contains("kira-mock"))
        );

        let mut explicit_null = headless.clone();
        explicit_null.audio_driver = Some(String::from("null"));
        assert_eq!(
            evaluate_audio_backend_preflight(&explicit_null).status,
            DoctorStatus::Pass
        );

        let mut explicit_mock = headless;
        explicit_mock.audio_driver = Some(String::from("kira-mock"));
        assert_eq!(
            evaluate_audio_backend_preflight(&explicit_mock).status,
            DoctorStatus::Pass
        );

        let mut invalid = desktop_linux_env();
        invalid.audio_driver = Some(String::from("kria"));
        let invalid_res = evaluate_audio_backend_preflight(&invalid);
        assert_eq!(invalid_res.status, DoctorStatus::Fail);
        assert!(
            invalid_res
                .fix_hint
                .as_deref()
                .is_some_and(|h| h.contains("auto, kira, kira-mock, null"))
        );
    }

    #[test]
    fn graphics_preflight_covers_linux_display_ci_and_wgpu_backend() {
        let ok_linux = evaluate_graphics_window_preflight(&desktop_linux_env());
        assert_eq!(ok_linux.status, DoctorStatus::Pass);

        let mut headless_linux = desktop_linux_env();
        headless_linux.display = None;
        let warn_linux = evaluate_graphics_window_preflight(&headless_linux);
        assert_eq!(warn_linux.status, DoctorStatus::Warn);
        assert!(
            warn_linux
                .fix_hint
                .as_deref()
                .is_some_and(|h| h.contains("xvfb-run"))
        );

        let mut bad_backend = desktop_linux_env();
        bad_backend.wgpu_backend = Some(String::from("directx"));
        let fail_backend = evaluate_graphics_window_preflight(&bad_backend);
        assert_eq!(fail_backend.status, DoctorStatus::Fail);
        assert!(
            fail_backend
                .fix_hint
                .as_deref()
                .is_some_and(|h| h.contains("WGPU_BACKEND"))
        );

        let mut valid_backend = desktop_linux_env();
        valid_backend.wgpu_backend = Some(String::from("vulkan,gl"));
        assert_eq!(
            evaluate_graphics_window_preflight(&valid_backend).status,
            DoctorStatus::Pass
        );

        let win_ci = DoctorEnvironmentSnapshot {
            os: "windows",
            audio_driver: None,
            audio_headless: false,
            ci: true,
            display: None,
            wayland_display: None,
            wgpu_backend: None,
        };
        assert_eq!(
            evaluate_graphics_window_preflight(&win_ci).status,
            DoctorStatus::Warn
        );
    }
}
