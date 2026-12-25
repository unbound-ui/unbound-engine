//! Pure read-only filesystem static health diagnostics for `unbound-engine` workspaces.

use std::fs;
use std::path::Path;

use crate::json::JsonValue;

/// Expected filesystem entry type for a static workspace health check.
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

/// Outcome of a single static workspace check performed by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    /// Stable machine-readable identifier for this check.
    pub id: &'static str,
    /// Expected entry type (`"file"` or `"dir"`).
    pub kind: &'static str,
    /// Workspace-relative POSIX path checked on disk.
    pub path: &'static str,
    /// Whether the target exists with the expected entry type.
    pub ok: bool,
    /// Human- and machine-readable diagnostic detail.
    pub detail: String,
}

/// Complete deterministic report produced by `run_workspace_doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    /// Normalized display string of the inspected workspace root.
    pub root: String,
    /// `true` when every required check passed.
    pub healthy: bool,
    /// All evaluated static checks in deterministic path order.
    pub checks: Vec<DoctorCheck>,
    /// Workspace-relative paths that failed validation, in deterministic order.
    pub missing_paths: Vec<String>,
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

        let mut lines = Vec::with_capacity(self.checks.len() + 6);
        lines.push(format!(
            "doctor: status={status} root={} checks={} passed={passed} failed={failed}",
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
        for check in &self.checks {
            let marker = if check.ok { "ok" } else { "missing" };
            lines.push(format!(
                "  - [{marker}] id={} kind={} path={} detail={}",
                check.id, check.kind, check.path, check.detail
            ));
        }
        lines.join("\n")
    }

    /// Formats this report as deterministic, pretty-printed JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        let passed = self.checks.iter().filter(|check| check.ok).count();
        let failed = self.checks.len().saturating_sub(passed);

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

        let missing_json = self
            .missing_paths
            .iter()
            .map(|path| JsonValue::string(path))
            .collect();

        let crates_json = self
            .discovered_crates
            .iter()
            .map(|name| JsonValue::string(name))
            .collect();

        let examples_json = self
            .discovered_examples
            .iter()
            .map(|name| JsonValue::string(name))
            .collect();

        let root_obj = JsonValue::object([
            ("checks", JsonValue::Array(checks_json)),
            ("command", JsonValue::string("doctor")),
            ("discovered_crates", JsonValue::Array(crates_json)),
            ("discovered_examples", JsonValue::Array(examples_json)),
            ("failed_count", JsonValue::usize(failed)),
            ("healthy", JsonValue::Bool(self.healthy)),
            ("missing_paths", JsonValue::Array(missing_json)),
            ("passed_count", JsonValue::usize(passed)),
            ("root", JsonValue::string(&self.root)),
            (
                "status",
                JsonValue::string(if self.healthy { "ok" } else { "failed" }),
            ),
            ("total_checks", JsonValue::usize(self.checks.len())),
        ]);

        root_obj.to_pretty_string()
    }
}

/// Runs pure read-only static workspace health checks against `root`.
#[must_use]
pub fn run_workspace_doctor(root: &Path) -> DoctorReport {
    let mut checks = Vec::with_capacity(REQUIRED_CHECKS.len());
    let mut missing_paths = Vec::new();

    for spec in REQUIRED_CHECKS {
        let target = root.join(spec.path);
        let (ok, detail) = match fs::metadata(&target) {
            Ok(meta) => match spec.kind {
                EntryKind::File if meta.is_file() => (true, String::from("present")),
                EntryKind::File => (false, String::from("expected file, found directory")),
                EntryKind::Directory if meta.is_dir() => (true, String::from("present")),
                EntryKind::Directory => (false, String::from("expected directory, found file")),
            },
            Err(_) => {
                let message = match spec.kind {
                    EntryKind::File => "missing required file",
                    EntryKind::Directory => "missing required directory",
                };
                (false, String::from(message))
            }
        };

        if !ok {
            missing_paths.push(String::from(spec.path));
        }

        checks.push(DoctorCheck {
            id: spec.id,
            kind: spec.kind.as_str(),
            path: spec.path,
            ok,
            detail,
        });
    }

    let discovered_crates = list_sorted_subdirs(&root.join("crates"));
    let discovered_examples = list_sorted_rs_stems(&root.join("crates/unbound-engine/examples"));
    let healthy = missing_paths.is_empty();

    DoctorReport {
        root: normalize_display_path(root),
        healthy,
        checks,
        missing_paths,
        discovered_crates,
        discovered_examples,
    }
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

fn normalize_display_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
