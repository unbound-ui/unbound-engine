use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::dep_graph::AssetDependencyGraph;
use crate::error::{AssetError, ValidationIssue, ValidationMode, ValidationSeverity};
use crate::loader::AssetLoader;
use crate::meta::{AssetIndex, ScanOptions};
use crate::reload::{AssetReloadFailed, ReloadReport};
use crate::scene::{PrefabAssetLoader, SceneAssetLoader};
use crate::uid::{AssetKind, AssetRef, AssetUid, normalize_asset_path};

pub const ASSET_MANIFEST_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetManifestEntry {
    pub uid: AssetUid,
    pub path: String,
    pub kind: AssetKind,
    #[serde(default)]
    pub dependencies: Vec<AssetRef>,
    #[serde(default)]
    pub entry_point: bool,
    #[serde(default)]
    pub tags: BTreeSet<String>,
}

impl AssetManifestEntry {
    #[must_use]
    pub fn new(uid: AssetUid, path: impl Into<String>, kind: AssetKind) -> Self {
        Self {
            uid,
            path: path.into(),
            kind,
            dependencies: Vec::new(),
            entry_point: false,
            tags: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_dependencies(mut self, dependencies: Vec<AssetRef>) -> Self {
        self.dependencies = dependencies;
        self
    }

    #[must_use]
    pub const fn as_entry_point(mut self, entry_point: bool) -> Self {
        self.entry_point = entry_point;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetManifest {
    pub version: u32,
    #[serde(default)]
    pub entries: Vec<AssetManifestEntry>,
}

impl Default for AssetManifest {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetManifest {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: ASSET_MANIFEST_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }

    pub fn push_entry(&mut self, entry: AssetManifestEntry) {
        self.entries.push(entry);
    }

    pub fn to_ron_pretty(&self) -> Result<String, AssetError> {
        let mut canonical = self.clone();
        canonical
            .entries
            .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
        for entry in &mut canonical.entries {
            entry.dependencies.sort();
        }
        let config = PrettyConfig::new()
            .struct_names(true)
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        ron::ser::to_string_pretty(&canonical, config).map_err(|err| AssetError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron_str(path: &str, text: &str) -> Result<Self, AssetError> {
        let parsed: Self = ron::from_str(text).map_err(|err| AssetError::Deserialize {
            path: path.to_owned(),
            message: err.to_string(),
        })?;
        if parsed.version != ASSET_MANIFEST_SCHEMA_VERSION {
            return Err(AssetError::UnsupportedSchemaVersion {
                kind: "asset_manifest",
                expected: ASSET_MANIFEST_SCHEMA_VERSION,
                found: parsed.version,
            });
        }
        Ok(parsed)
    }

    #[must_use]
    pub fn from_asset_index(
        index: &AssetIndex,
        dependencies_by_uid: &BTreeMap<AssetUid, Vec<AssetRef>>,
        entry_points: &BTreeSet<AssetUid>,
    ) -> Self {
        let mut entries: Vec<AssetManifestEntry> = index
            .iter()
            .map(|record| {
                let mut deps = dependencies_by_uid
                    .get(&record.uid)
                    .cloned()
                    .unwrap_or_default();
                deps.sort();
                deps.dedup();
                AssetManifestEntry {
                    uid: record.uid,
                    path: record.path.clone(),
                    kind: record.kind,
                    dependencies: deps,
                    entry_point: entry_points.contains(&record.uid),
                    tags: BTreeSet::new(),
                }
            })
            .collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.uid.cmp(&b.uid)));
        Self {
            version: ASSET_MANIFEST_SCHEMA_VERSION,
            entries,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
        }
    }
}

impl From<ValidationSeverity> for DiagnosticSeverity {
    fn from(severity: ValidationSeverity) -> Self {
        match severity {
            ValidationSeverity::Error => Self::Error,
            ValidationSeverity::Warning => Self::Warning,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DiagnosticCategory {
    ManifestSchema,
    MetaIntegrity,
    MissingReference,
    DependencyCycle,
    OrphanAsset,
    AssetLoad,
    HotReload,
}

impl DiagnosticCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManifestSchema => "manifest_schema",
            Self::MetaIntegrity => "meta_integrity",
            Self::MissingReference => "missing_reference",
            Self::DependencyCycle => "dependency_cycle",
            Self::OrphanAsset => "orphan_asset",
            Self::AssetLoad => "asset_load",
            Self::HotReload => "hot_reload",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetDiagnostic {
    pub code: String,
    pub severity: DiagnosticSeverity,
    pub category: DiagnosticCategory,
    pub asset_uid: Option<AssetUid>,
    pub asset_path: Option<String>,
    pub field: Option<String>,
    pub message: String,
    pub hint: String,
    pub related_assets: Vec<String>,
}

impl AssetDiagnostic {
    #[must_use]
    pub fn manifest_field_error(
        path: impl Into<String>,
        field: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            code: String::from("E_MANIFEST_FIELD"),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::ManifestSchema,
            asset_uid: None,
            asset_path: Some(path.into()),
            field: Some(field.into()),
            message: message.into(),
            hint: hint.into(),
            related_assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_validation_issue(issue: &ValidationIssue) -> Self {
        let lower = issue.message.to_ascii_lowercase();
        let (code, category, hint) = if lower.contains("duplicate asset uid") {
            (
                "E_META_DUPLICATE_UID",
                DiagnosticCategory::MetaIntegrity,
                "Regenerate one of the colliding .meta sidecars so each asset owns a unique 128-bit AssetUid.",
            )
        } else if lower.contains("missing") && lower.contains(".meta") {
            (
                "W_META_MISSING",
                DiagnosticCategory::MetaIntegrity,
                "Run directory scan with generate_missing_meta enabled to materialize deterministic .meta sidecars.",
            )
        } else if lower.contains("corrupt meta") || lower.contains("invalid asset meta") {
            (
                "E_META_CORRUPT",
                DiagnosticCategory::MetaIntegrity,
                "Fix the .meta RON syntax or regenerate the sidecar with valid version, uid, kind, and source_path fields.",
            )
        } else if lower.contains("cycle") {
            (
                "E_DEP_CYCLE",
                DiagnosticCategory::DependencyCycle,
                "Break the circular reference chain by extracting shared state into a leaf prefab or removing the back-edge.",
            )
        } else if lower.contains("not found") || lower.contains("missing") {
            (
                "E_MISSING_REF",
                DiagnosticCategory::MissingReference,
                "Restore the referenced asset file or update the AssetRef uid/path to point at an existing asset.",
            )
        } else {
            (
                "E_ASSET_VALIDATION",
                DiagnosticCategory::AssetLoad,
                "Inspect the reported asset file and repair schema or content violations before re-validating.",
            )
        };

        Self {
            code: String::from(code),
            severity: DiagnosticSeverity::from(issue.severity),
            category,
            asset_uid: issue.uid,
            asset_path: (!issue.path.is_empty()).then(|| issue.path.clone()),
            field: None,
            message: issue.message.clone(),
            hint: String::from(hint),
            related_assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn from_asset_error(
        error: &AssetError,
        asset_uid: Option<AssetUid>,
        asset_path: Option<&str>,
    ) -> Self {
        match error {
            AssetError::Io { path, message } => Self {
                code: String::from("E_ASSET_IO"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: Some(path.clone()),
                field: None,
                message: format!("asset io error: {message}"),
                hint: String::from(
                    "Verify the file exists on disk, permissions allow reading, and no external tool holds an exclusive lock.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::NotFound { reference } => Self {
                code: String::from("E_ASSET_NOT_FOUND"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::MissingReference,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("asset not found: `{reference}`"),
                hint: String::from(
                    "Check that the target asset is indexed under the asset root and that its UID or normalized relative path matches.",
                ),
                related_assets: vec![reference.clone()],
            },
            AssetError::InvalidMeta { path, message } => Self {
                code: String::from("E_META_INVALID"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::MetaIntegrity,
                asset_uid,
                asset_path: Some(path.clone()),
                field: extract_field_name(message),
                message: format!("invalid asset meta: {message}"),
                hint: String::from(
                    "Ensure the .meta file uses schema version 1, a non-nil 32-hex UID, and no unknown RON fields.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::DuplicateUid {
                uid,
                first_path,
                second_path,
            } => Self {
                code: String::from("E_META_DUPLICATE_UID"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::MetaIntegrity,
                asset_uid: Some(*uid),
                asset_path: Some(second_path.clone()),
                field: Some(String::from("uid")),
                message: format!(
                    "duplicate asset uid `{uid}` shared by `{first_path}` and `{second_path}`"
                ),
                hint: String::from(
                    "Assign a distinct AssetUid to one of the two .meta files so UID resolution remains unambiguous.",
                ),
                related_assets: vec![first_path.clone(), second_path.clone()],
            },
            AssetError::InvalidPath { path, message } => Self {
                code: String::from("E_INVALID_PATH"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::ManifestSchema,
                asset_uid,
                asset_path: Some(path.clone()),
                field: Some(String::from("path")),
                message: format!("invalid asset path: {message}"),
                hint: String::from(
                    "Use a non-empty relative path with forward slashes and no `..` parent traversal segments.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::TypeMismatch {
                uid,
                expected,
                actual,
            } => Self {
                code: String::from("E_TYPE_MISMATCH"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid: Some(*uid),
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("asset type mismatch: expected `{expected}`, got `{actual}`"),
                hint: format!(
                    "Load the handle using `{actual}` or point the reference at an asset compatible with `{expected}`."
                ),
                related_assets: Vec::new(),
            },
            AssetError::MissingLoader { type_name } => Self {
                code: String::from("E_MISSING_LOADER"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("no asset loader registered for `{type_name}`"),
                hint: format!(
                    "Register an AssetLoader<{type_name}> via AssetServer::register_loader before requesting this asset."
                ),
                related_assets: Vec::new(),
            },
            AssetError::Deserialize { path, message } => Self {
                code: String::from("E_ASSET_DESERIALIZE"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: Some(path.clone()),
                field: extract_field_name(message),
                message: format!("failed to deserialize asset: {message}"),
                hint: String::from(
                    "Check file syntax, required schema fields, and remove any unknown fields rejected by strict deserialization.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::Serialize { message } => Self {
                code: String::from("E_ASSET_SERIALIZE"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("failed to serialize asset: {message}"),
                hint: String::from(
                    "Verify all fields contain valid serializable values and finite numeric data before writing.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::UnsupportedSchemaVersion {
                kind,
                expected,
                found,
            } => Self {
                code: String::from("E_UNSUPPORTED_SCHEMA_VERSION"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::ManifestSchema,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: Some(String::from("version")),
                message: format!(
                    "unsupported {kind} schema version: expected {expected}, found {found}"
                ),
                hint: format!(
                    "Migrate the {kind} file to schema version {expected} before loading or cooking."
                ),
                related_assets: Vec::new(),
            },
            AssetError::InvalidCookArchive { message } => Self {
                code: String::from("E_INVALID_COOK_ARCHIVE"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("invalid ship cook archive: {message}"),
                hint: String::from(
                    "Re-cook the .ubpk bundle from source assets and verify archive integrity with verify_ubpk_bundle.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::ChecksumMismatch {
                path,
                expected,
                actual,
            } => Self {
                code: String::from("E_CHECKSUM_MISMATCH"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: Some(path.clone()),
                field: None,
                message: format!(
                    "checksum mismatch: expected {expected:#010x}, got {actual:#010x}"
                ),
                hint: String::from(
                    "The packed asset payload is corrupted or truncated; rebuild the ship bundle and re-verify.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::PrefabCycle { chain } => Self {
                code: String::from("E_PREFAB_CYCLE"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::DependencyCycle,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: Some(String::from("nested_prefabs")),
                message: format!("cyclic prefab reference detected: {}", chain.join(" -> ")),
                hint: String::from(
                    "Remove one nested_prefabs reference along the cycle so prefab inheritance forms a DAG.",
                ),
                related_assets: chain.clone(),
            },
            AssetError::DependencyCycle { chain } => {
                let rendered: Vec<String> = chain.iter().map(ToString::to_string).collect();
                Self {
                    code: String::from("E_DEP_CYCLE"),
                    severity: DiagnosticSeverity::Error,
                    category: DiagnosticCategory::DependencyCycle,
                    asset_uid: asset_uid.or_else(|| chain.first().copied()),
                    asset_path: asset_path.map(ToOwned::to_owned),
                    field: Some(String::from("dependencies")),
                    message: format!(
                        "cyclic asset dependency detected: {}",
                        rendered.join(" -> ")
                    ),
                    hint: String::from(
                        "Break the circular dependency chain so topological load and reload ordering can converge.",
                    ),
                    related_assets: rendered,
                }
            }
            AssetError::UnknownOverrideTarget {
                local_id,
                component,
            } => Self {
                code: String::from("E_UNKNOWN_OVERRIDE_TARGET"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: Some(format!("overrides[{local_id}].{component}")),
                message: format!(
                    "override target local_id `{local_id}` component `{component}` not found"
                ),
                hint: String::from(
                    "Update the prefab override to reference an existing local_id and component present on the target prefab.",
                ),
                related_assets: Vec::new(),
            },
            AssetError::Inspect { field, message } => Self {
                code: String::from("E_INSPECT_FIELD"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: Some(field.clone()),
                message: format!("inspectable field error: {message}"),
                hint: format!(
                    "Adjust field `{field}` to satisfy component type and range constraints."
                ),
                related_assets: Vec::new(),
            },
            AssetError::ValidationFailed { issues } => Self {
                code: String::from("E_VALIDATION_FAILED"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::AssetLoad,
                asset_uid,
                asset_path: asset_path.map(ToOwned::to_owned),
                field: None,
                message: format!("asset validation failed with {} issue(s)", issues.len()),
                hint: String::from(
                    "Review each reported validation diagnostic and resolve all error-severity issues.",
                ),
                related_assets: issues.iter().map(|i| i.path.clone()).collect(),
            },
        }
    }

    #[must_use]
    pub fn from_reload_failed(failed: &AssetReloadFailed) -> Self {
        let base = Self::from_asset_error(&failed.error, Some(failed.uid), Some(&failed.path));
        Self {
            code: format!("E_HOT_RELOAD_{}", base.code.trim_start_matches("E_")),
            severity: DiagnosticSeverity::Error,
            category: DiagnosticCategory::HotReload,
            asset_uid: Some(failed.uid),
            asset_path: Some(failed.path.clone()),
            field: base.field,
            message: format!(
                "hot reload failed (kept version {}): {}",
                failed.kept_version, base.message
            ),
            hint: format!(
                "{} Previous valid version {} remains active until the next clean save.",
                base.hint, failed.kept_version
            ),
            related_assets: base.related_assets,
        }
    }

    #[must_use]
    pub fn from_reload_report(report: &ReloadReport) -> Vec<Self> {
        let mut diagnostics: Vec<Self> =
            report.failed.iter().map(Self::from_reload_failed).collect();
        sort_diagnostics(&mut diagnostics);
        diagnostics
    }

    #[must_use]
    pub fn format_terminal(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "[{}] {} ({})",
            self.severity.as_str().to_ascii_uppercase(),
            self.code,
            self.category.as_str()
        );
        match (&self.asset_path, self.asset_uid) {
            (Some(path), Some(uid)) => {
                let _ = write!(out, " {path} [{uid}]");
            }
            (Some(path), None) => {
                let _ = write!(out, " {path}");
            }
            (None, Some(uid)) => {
                let _ = write!(out, " [{uid}]");
            }
            (None, None) => {}
        }
        if let Some(field) = &self.field {
            let _ = write!(out, " field={field}");
        }
        let _ = write!(out, ": {}", self.message);
        if !self.related_assets.is_empty() {
            let _ = write!(out, "\n  related: {}", self.related_assets.join(" -> "));
        }
        if !self.hint.is_empty() {
            let _ = write!(out, "\n  hint: {}", self.hint);
        }
        out
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let mut writer = JsonWriter::compact();
        write_diagnostic_json(&mut writer, self);
        writer.finish()
    }

    #[must_use]
    pub fn to_pretty_json(&self) -> String {
        let mut writer = JsonWriter::pretty();
        write_diagnostic_json(&mut writer, self);
        writer.finish()
    }
}

impl fmt::Display for AssetDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_terminal())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MissingReferenceRecord {
    pub source_path: String,
    pub source_uid: AssetUid,
    pub target: AssetRef,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DependencyCycleRecord {
    pub paths: Vec<String>,
    pub uids: Vec<AssetUid>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OrphanAssetRecord {
    pub path: String,
    pub uid: AssetUid,
    pub kind: AssetKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetValidationOptions {
    pub mode: ValidationMode,
    pub explicit_entry_points: BTreeSet<AssetUid>,
    pub treat_scenes_as_entry_points: bool,
    pub orphan_severity: ValidationSeverity,
}

impl Default for AssetValidationOptions {
    fn default() -> Self {
        Self {
            mode: ValidationMode::Dev,
            explicit_entry_points: BTreeSet::new(),
            treat_scenes_as_entry_points: true,
            orphan_severity: ValidationSeverity::Warning,
        }
    }
}

impl AssetValidationOptions {
    #[must_use]
    pub fn strict_ship() -> Self {
        Self {
            mode: ValidationMode::ShipCook,
            explicit_entry_points: BTreeSet::new(),
            treat_scenes_as_entry_points: true,
            orphan_severity: ValidationSeverity::Error,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetValidationReport {
    pub mode: ValidationMode,
    pub total_assets: usize,
    pub total_dependencies: usize,
    pub entry_points: Vec<AssetUid>,
    pub missing_references: Vec<MissingReferenceRecord>,
    pub dependency_cycles: Vec<DependencyCycleRecord>,
    pub orphan_assets: Vec<OrphanAssetRecord>,
    pub diagnostics: Vec<AssetDiagnostic>,
}

impl AssetValidationReport {
    #[must_use]
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count()
    }

    #[must_use]
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .count()
    }

    #[must_use]
    pub fn info_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Info)
            .count()
    }

    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.diagnostics.is_empty()
    }

    #[must_use]
    pub fn format_terminal(&self) -> String {
        let mode_str = match self.mode {
            ValidationMode::Dev => "Dev",
            ValidationMode::ShipCook => "ShipCook",
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Asset Validation Report (mode={mode_str}, assets={}, edges={}, errors={}, warnings={})",
            self.total_assets,
            self.total_dependencies,
            self.error_count(),
            self.warning_count()
        );
        let _ = writeln!(
            out,
            "  missing_references={} dependency_cycles={} orphan_assets={}",
            self.missing_references.len(),
            self.dependency_cycles.len(),
            self.orphan_assets.len()
        );
        if self.diagnostics.is_empty() {
            out.push_str("  status: CLEAN");
        } else {
            for diag in &self.diagnostics {
                let _ = writeln!(out, "  {}", diag.format_terminal().replace('\n', "\n  "));
            }
            if out.ends_with('\n') {
                out.pop();
            }
        }
        out
    }

    #[must_use]
    pub fn to_json(&self) -> String {
        let mut writer = JsonWriter::compact();
        write_report_json(&mut writer, self);
        writer.finish()
    }

    #[must_use]
    pub fn to_pretty_json(&self) -> String {
        let mut writer = JsonWriter::pretty();
        write_report_json(&mut writer, self);
        writer.finish()
    }
}

impl fmt::Display for AssetValidationReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_terminal())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AssetBundleValidator;

impl AssetBundleValidator {
    #[must_use]
    pub fn validate_manifest(
        manifest: &AssetManifest,
        options: &AssetValidationOptions,
    ) -> (AssetDependencyGraph, AssetValidationReport) {
        let mut diagnostics = Vec::new();
        if manifest.version != ASSET_MANIFEST_SCHEMA_VERSION {
            diagnostics.push(AssetDiagnostic::manifest_field_error(
                "<manifest>",
                "version",
                format!(
                    "unsupported asset manifest schema version: expected {}, found {}",
                    ASSET_MANIFEST_SCHEMA_VERSION, manifest.version
                ),
                format!(
                    "Update manifest `version` to {ASSET_MANIFEST_SCHEMA_VERSION} and re-run validation."
                ),
            ));
        }

        let mut canonical_entries: Vec<(usize, AssetManifestEntry)> =
            manifest.entries.iter().cloned().enumerate().collect();
        canonical_entries.sort_by(|(_, a), (_, b)| {
            a.path
                .cmp(&b.path)
                .then_with(|| a.uid.cmp(&b.uid))
                .then_with(|| a.kind.cmp(&b.kind))
        });

        let mut by_uid: BTreeMap<AssetUid, AssetManifestEntry> = BTreeMap::new();
        let mut by_path: BTreeMap<String, AssetUid> = BTreeMap::new();
        let mut graph = AssetDependencyGraph::new();

        for (raw_idx, mut entry) in canonical_entries {
            let normalized_path = match normalize_asset_path(&entry.path) {
                Ok(p) => p,
                Err(err) => {
                    diagnostics.push(AssetDiagnostic::manifest_field_error(
                        entry.path.clone(),
                        format!("entries[{raw_idx}].path"),
                        err.to_string(),
                        "Use a non-empty normalized relative path with forward slashes and no `..` segments.",
                    ));
                    continue;
                }
            };
            entry.path = normalized_path.clone();

            if entry.uid.is_nil() {
                diagnostics.push(AssetDiagnostic::manifest_field_error(
                    normalized_path,
                    format!("entries[{raw_idx}].uid"),
                    "manifest entry uid must not be nil (00000000000000000000000000000000)",
                    "Generate a deterministic non-nil AssetUid via AssetUid::from_path or .meta sidecar.",
                ));
                continue;
            }

            if let Some(existing) = by_uid.get(&entry.uid) {
                diagnostics.push(AssetDiagnostic {
                    code: String::from("E_MANIFEST_DUPLICATE_UID"),
                    severity: DiagnosticSeverity::Error,
                    category: DiagnosticCategory::ManifestSchema,
                    asset_uid: Some(entry.uid),
                    asset_path: Some(normalized_path.clone()),
                    field: Some(String::from("uid")),
                    message: format!(
                        "duplicate manifest uid `{}` shared by `{}` and `{}`",
                        entry.uid, existing.path, normalized_path
                    ),
                    hint: String::from(
                        "Ensure every asset entry in the manifest has a globally unique AssetUid.",
                    ),
                    related_assets: vec![existing.path.clone(), normalized_path],
                });
                continue;
            }

            if let Some(&existing_uid) = by_path.get(&normalized_path) {
                diagnostics.push(AssetDiagnostic {
                    code: String::from("E_MANIFEST_DUPLICATE_PATH"),
                    severity: DiagnosticSeverity::Error,
                    category: DiagnosticCategory::ManifestSchema,
                    asset_uid: Some(entry.uid),
                    asset_path: Some(normalized_path.clone()),
                    field: Some(String::from("path")),
                    message: format!(
                        "duplicate manifest path `{normalized_path}` mapped to both `{existing_uid}` and `{}`",
                        entry.uid
                    ),
                    hint: String::from(
                        "Deduplicate manifest entries so each normalized asset path appears exactly once.",
                    ),
                    related_assets: vec![existing_uid.to_string(), entry.uid.to_string()],
                });
                continue;
            }

            entry.dependencies.sort();
            entry.dependencies.dedup();
            graph.register_node(entry.uid);
            by_path.insert(normalized_path, entry.uid);
            by_uid.insert(entry.uid, entry);
        }

        let mut missing_references = Vec::new();
        for entry in by_uid.values() {
            for dep_ref in &entry.dependencies {
                if dep_ref.uid.is_none() && dep_ref.path.is_none() {
                    diagnostics.push(AssetDiagnostic {
                        code: String::from("E_MANIFEST_EMPTY_REF"),
                        severity: DiagnosticSeverity::Error,
                        category: DiagnosticCategory::ManifestSchema,
                        asset_uid: Some(entry.uid),
                        asset_path: Some(entry.path.clone()),
                        field: Some(String::from("dependencies")),
                        message: String::from(
                            "dependency reference has neither uid nor path specified",
                        ),
                        hint: String::from(
                            "Populate at least `uid` or `path` on every AssetRef in `dependencies`.",
                        ),
                        related_assets: Vec::new(),
                    });
                    continue;
                }

                let resolved_uid = resolve_manifest_ref(&by_uid, &by_path, dep_ref);
                match resolved_uid {
                    Some(target_uid) => {
                        graph.add_dependency(entry.uid, target_uid);
                    }
                    None => {
                        missing_references.push(MissingReferenceRecord {
                            source_path: entry.path.clone(),
                            source_uid: entry.uid,
                            target: dep_ref.clone(),
                        });
                        diagnostics.push(AssetDiagnostic {
                            code: String::from("E_MISSING_REF"),
                            severity: DiagnosticSeverity::Error,
                            category: DiagnosticCategory::MissingReference,
                            asset_uid: Some(entry.uid),
                            asset_path: Some(entry.path.clone()),
                            field: Some(String::from("dependencies")),
                            message: format!(
                                "asset `{}` references missing dependency `{}`",
                                entry.path,
                                dep_ref.describe()
                            ),
                            hint: String::from(
                                "Restore the missing asset or update the AssetRef to match an indexed asset UID or normalized path.",
                            ),
                            related_assets: vec![dep_ref.describe()],
                        });
                    }
                }
            }
        }
        missing_references.sort();
        missing_references.dedup();

        let mut dependency_cycles = Vec::new();
        for cycle_uids in graph.detect_all_cycles() {
            let paths: Vec<String> = cycle_uids
                .iter()
                .map(|uid| {
                    by_uid
                        .get(uid)
                        .map_or_else(|| uid.to_string(), |entry| entry.path.clone())
                })
                .collect();
            let first_uid = cycle_uids.first().copied();
            let first_path = paths.first().cloned();
            diagnostics.push(AssetDiagnostic {
                code: String::from("E_DEP_CYCLE"),
                severity: DiagnosticSeverity::Error,
                category: DiagnosticCategory::DependencyCycle,
                asset_uid: first_uid,
                asset_path: first_path,
                field: Some(String::from("dependencies")),
                message: format!("circular asset dependency detected: {}", paths.join(" -> ")),
                hint: String::from(
                    "Break the dependency cycle by removing the back-edge or factoring shared data into an independent leaf asset.",
                ),
                related_assets: paths.clone(),
            });
            dependency_cycles.push(DependencyCycleRecord {
                paths,
                uids: cycle_uids,
            });
        }
        dependency_cycles.sort();
        dependency_cycles.dedup();

        let mut entry_points_set: BTreeSet<AssetUid> = options
            .explicit_entry_points
            .iter()
            .copied()
            .filter(|uid| by_uid.contains_key(uid))
            .collect();
        for entry in by_uid.values() {
            if entry.entry_point
                || (options.treat_scenes_as_entry_points && entry.kind == AssetKind::Scene)
            {
                entry_points_set.insert(entry.uid);
            }
        }
        let entry_points: Vec<AssetUid> = entry_points_set.iter().copied().collect();

        let mut orphan_assets = Vec::new();
        if !by_uid.is_empty() {
            let orphan_uids = graph.find_orphan_assets(&entry_points);
            let orphan_diag_severity = DiagnosticSeverity::from(options.orphan_severity);
            let orphan_code = match orphan_diag_severity {
                DiagnosticSeverity::Error => "E_ORPHAN_ASSET",
                DiagnosticSeverity::Warning | DiagnosticSeverity::Info => "W_ORPHAN_ASSET",
            };
            for uid in orphan_uids {
                if let Some(entry) = by_uid.get(&uid) {
                    orphan_assets.push(OrphanAssetRecord {
                        path: entry.path.clone(),
                        uid: entry.uid,
                        kind: entry.kind,
                    });
                    diagnostics.push(AssetDiagnostic {
                        code: String::from(orphan_code),
                        severity: orphan_diag_severity,
                        category: DiagnosticCategory::OrphanAsset,
                        asset_uid: Some(entry.uid),
                        asset_path: Some(entry.path.clone()),
                        field: None,
                        message: format!(
                            "orphan asset `{}` ({:?}) is unreachable from any entry point",
                            entry.path, entry.kind
                        ),
                        hint: String::from(
                            "Reference this asset from a scene/prefab, mark it as an entry point, or remove it if unused.",
                        ),
                        related_assets: Vec::new(),
                    });
                }
            }
        }
        orphan_assets.sort();
        orphan_assets.dedup();

        sort_diagnostics(&mut diagnostics);

        let report = AssetValidationReport {
            mode: options.mode,
            total_assets: graph.node_count(),
            total_dependencies: graph.edge_count(),
            entry_points,
            missing_references,
            dependency_cycles,
            orphan_assets,
            diagnostics,
        };
        (graph, report)
    }

    #[must_use]
    pub fn validate_manifest_ron(
        path: &str,
        ron_text: &str,
        options: &AssetValidationOptions,
    ) -> AssetValidationReport {
        match ron::from_str::<AssetManifest>(ron_text) {
            Ok(manifest) => Self::validate_manifest(&manifest, options).1,
            Err(err) => {
                let err_text = err.to_string();
                let diag = AssetDiagnostic {
                    code: String::from("E_MANIFEST_PARSE"),
                    severity: DiagnosticSeverity::Error,
                    category: DiagnosticCategory::ManifestSchema,
                    asset_uid: None,
                    asset_path: Some(path.to_owned()),
                    field: extract_field_name(&err_text),
                    message: format!("failed to parse asset manifest RON: {err_text}"),
                    hint: String::from(
                        "Fix the RON syntax or unknown field name; expected `AssetManifest(version: 1, entries: [...])`.",
                    ),
                    related_assets: Vec::new(),
                };
                AssetValidationReport {
                    mode: options.mode,
                    total_assets: 0,
                    total_dependencies: 0,
                    entry_points: Vec::new(),
                    missing_references: Vec::new(),
                    dependency_cycles: Vec::new(),
                    orphan_assets: Vec::new(),
                    diagnostics: vec![diag],
                }
            }
        }
    }

    pub fn validate_directory(
        root: &Path,
        options: &AssetValidationOptions,
    ) -> Result<(AssetDependencyGraph, AssetValidationReport), AssetError> {
        let index = AssetIndex::scan_directory(
            root,
            ScanOptions {
                generate_missing_meta: false,
                validation_mode: ValidationMode::Dev,
            },
        )?;

        let mut extra_diagnostics: Vec<AssetDiagnostic> = index
            .diagnostics()
            .iter()
            .map(|issue| {
                let mut adjusted = issue.clone();
                if options.mode == ValidationMode::ShipCook {
                    adjusted.severity = ValidationSeverity::Error;
                }
                AssetDiagnostic::from_validation_issue(&adjusted)
            })
            .collect();

        let mut deps_by_uid: BTreeMap<AssetUid, Vec<AssetRef>> = BTreeMap::new();
        for record in index.iter() {
            match record.kind {
                AssetKind::Scene => {
                    let full = root.join(&record.path);
                    match fs::read(&full) {
                        Ok(bytes) => match SceneAssetLoader.load(&bytes, &record.meta) {
                            Ok(scene) => {
                                let refs: Vec<AssetRef> = scene
                                    .prefab_instances
                                    .iter()
                                    .map(|inst| inst.prefab.clone())
                                    .collect();
                                deps_by_uid.insert(record.uid, refs);
                            }
                            Err(err) => {
                                extra_diagnostics.push(AssetDiagnostic::from_asset_error(
                                    &err,
                                    Some(record.uid),
                                    Some(&record.path),
                                ));
                            }
                        },
                        Err(err) => {
                            let asset_err = AssetError::io(&record.path, &err);
                            extra_diagnostics.push(AssetDiagnostic::from_asset_error(
                                &asset_err,
                                Some(record.uid),
                                Some(&record.path),
                            ));
                        }
                    }
                }
                AssetKind::Prefab => {
                    let full = root.join(&record.path);
                    match fs::read(&full) {
                        Ok(bytes) => match PrefabAssetLoader.load(&bytes, &record.meta) {
                            Ok(prefab) => {
                                let refs: Vec<AssetRef> = prefab
                                    .nested_prefabs
                                    .iter()
                                    .map(|nested| nested.prefab.clone())
                                    .collect();
                                deps_by_uid.insert(record.uid, refs);
                            }
                            Err(err) => {
                                extra_diagnostics.push(AssetDiagnostic::from_asset_error(
                                    &err,
                                    Some(record.uid),
                                    Some(&record.path),
                                ));
                            }
                        },
                        Err(err) => {
                            let asset_err = AssetError::io(&record.path, &err);
                            extra_diagnostics.push(AssetDiagnostic::from_asset_error(
                                &asset_err,
                                Some(record.uid),
                                Some(&record.path),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }

        let manifest =
            AssetManifest::from_asset_index(&index, &deps_by_uid, &options.explicit_entry_points);
        let (graph, mut report) = Self::validate_manifest(&manifest, options);
        report.diagnostics.extend(extra_diagnostics);
        sort_diagnostics(&mut report.diagnostics);
        Ok((graph, report))
    }
}

fn resolve_manifest_ref(
    by_uid: &BTreeMap<AssetUid, AssetManifestEntry>,
    by_path: &BTreeMap<String, AssetUid>,
    reference: &AssetRef,
) -> Option<AssetUid> {
    if let Some(uid) = reference.uid
        && by_uid.contains_key(&uid)
    {
        return Some(uid);
    }
    if let Some(raw_path) = &reference.path
        && let Ok(norm) = normalize_asset_path(raw_path)
        && let Some(&uid) = by_path.get(&norm)
    {
        return Some(uid);
    }
    None
}

fn sort_diagnostics(diagnostics: &mut [AssetDiagnostic]) {
    diagnostics.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.asset_path.cmp(&b.asset_path))
            .then_with(|| a.asset_uid.cmp(&b.asset_uid))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.field.cmp(&b.field))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn extract_field_name(message: &str) -> Option<String> {
    for marker in [
        "unknown field `",
        "missing field `",
        "Unexpected field named `",
    ] {
        if let Some(rest) = message.split(marker).nth(1)
            && let Some(field) = rest.split('`').next()
            && !field.is_empty()
        {
            return Some(field.to_owned());
        }
    }
    None
}

struct JsonWriter {
    buf: String,
    pretty: bool,
    indent: usize,
}

impl JsonWriter {
    fn compact() -> Self {
        Self {
            buf: String::new(),
            pretty: false,
            indent: 0,
        }
    }

    fn pretty() -> Self {
        Self {
            buf: String::new(),
            pretty: true,
            indent: 0,
        }
    }

    fn finish(self) -> String {
        self.buf
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.indent {
                self.buf.push_str("  ");
            }
        }
    }

    fn write_str(&mut self, value: &str) {
        self.buf.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\u{08}' => self.buf.push_str("\\b"),
                '\u{0C}' => self.buf.push_str("\\f"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(s) => self.write_str(s),
            None => self.buf.push_str("null"),
        }
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_key(&mut self, key: &str, first: &mut bool) {
        if !*first {
            self.buf.push(',');
        }
        *first = false;
        self.push_newline_indent();
        self.write_str(key);
        if self.pretty {
            self.buf.push_str(": ");
        } else {
            self.buf.push(':');
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.indent += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.indent += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.indent -= 1;
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn write_string_array(&mut self, items: &[String]) {
        self.begin_array();
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                self.buf.push(',');
            }
            self.push_newline_indent();
            self.write_str(item);
        }
        self.end_array(items.is_empty());
    }
}

fn write_diagnostic_json(w: &mut JsonWriter, diag: &AssetDiagnostic) {
    w.begin_object();
    let mut first = true;
    w.write_key("code", &mut first);
    w.write_str(&diag.code);
    w.write_key("severity", &mut first);
    w.write_str(diag.severity.as_str());
    w.write_key("category", &mut first);
    w.write_str(diag.category.as_str());
    w.write_key("asset_uid", &mut first);
    let uid_hex = diag.asset_uid.map(AssetUid::to_hex);
    w.write_opt_str(uid_hex.as_deref());
    w.write_key("asset_path", &mut first);
    w.write_opt_str(diag.asset_path.as_deref());
    w.write_key("field", &mut first);
    w.write_opt_str(diag.field.as_deref());
    w.write_key("message", &mut first);
    w.write_str(&diag.message);
    w.write_key("hint", &mut first);
    w.write_str(&diag.hint);
    w.write_key("related_assets", &mut first);
    w.write_string_array(&diag.related_assets);
    w.end_object(false);
}

fn write_report_json(w: &mut JsonWriter, report: &AssetValidationReport) {
    let mode_str = match report.mode {
        ValidationMode::Dev => "Dev",
        ValidationMode::ShipCook => "ShipCook",
    };
    w.begin_object();
    let mut first = true;
    w.write_key("mode", &mut first);
    w.write_str(mode_str);
    w.write_key("total_assets", &mut first);
    w.write_usize(report.total_assets);
    w.write_key("total_dependencies", &mut first);
    w.write_usize(report.total_dependencies);
    w.write_key("error_count", &mut first);
    w.write_usize(report.error_count());
    w.write_key("warning_count", &mut first);
    w.write_usize(report.warning_count());
    w.write_key("entry_points", &mut first);
    let entry_hexes: Vec<String> = report
        .entry_points
        .iter()
        .copied()
        .map(AssetUid::to_hex)
        .collect();
    w.write_string_array(&entry_hexes);

    w.write_key("missing_references", &mut first);
    w.begin_array();
    for (idx, item) in report.missing_references.iter().enumerate() {
        if idx > 0 {
            w.buf.push(',');
        }
        w.push_newline_indent();
        w.begin_object();
        let mut f = true;
        w.write_key("source_uid", &mut f);
        w.write_str(&item.source_uid.to_hex());
        w.write_key("source_path", &mut f);
        w.write_str(&item.source_path);
        w.write_key("target", &mut f);
        w.write_str(&item.target.describe());
        w.end_object(false);
    }
    w.end_array(report.missing_references.is_empty());

    w.write_key("dependency_cycles", &mut first);
    w.begin_array();
    for (idx, cycle) in report.dependency_cycles.iter().enumerate() {
        if idx > 0 {
            w.buf.push(',');
        }
        w.push_newline_indent();
        w.begin_object();
        let mut f = true;
        w.write_key("uids", &mut f);
        let uid_strs: Vec<String> = cycle.uids.iter().copied().map(AssetUid::to_hex).collect();
        w.write_string_array(&uid_strs);
        w.write_key("paths", &mut f);
        w.write_string_array(&cycle.paths);
        w.end_object(false);
    }
    w.end_array(report.dependency_cycles.is_empty());

    w.write_key("orphan_assets", &mut first);
    w.begin_array();
    for (idx, orphan) in report.orphan_assets.iter().enumerate() {
        if idx > 0 {
            w.buf.push(',');
        }
        w.push_newline_indent();
        w.begin_object();
        let mut f = true;
        w.write_key("uid", &mut f);
        w.write_str(&orphan.uid.to_hex());
        w.write_key("path", &mut f);
        w.write_str(&orphan.path);
        w.write_key("kind", &mut f);
        w.write_str(&format!("{:?}", orphan.kind));
        w.end_object(false);
    }
    w.end_array(report.orphan_assets.is_empty());

    w.write_key("diagnostics", &mut first);
    w.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        if idx > 0 {
            w.buf.push(',');
        }
        w.push_newline_indent();
        write_diagnostic_json(w, diag);
    }
    w.end_array(report.diagnostics.is_empty());
    w.end_object(false);
}

#[must_use]
pub fn format_diagnostics_json(diagnostics: &[AssetDiagnostic], pretty: bool) -> String {
    let mut writer = if pretty {
        JsonWriter::pretty()
    } else {
        JsonWriter::compact()
    };
    writer.begin_array();
    for (idx, diag) in diagnostics.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_diagnostic_json(&mut writer, diag);
    }
    writer.end_array(diagnostics.is_empty());
    writer.finish()
}

#[cfg(test)]
mod tests {
    use super::{
        AssetBundleValidator, AssetDiagnostic, AssetManifest, AssetManifestEntry,
        AssetValidationOptions, DiagnosticCategory, DiagnosticSeverity,
    };
    use crate::error::AssetError;
    use crate::uid::{AssetKind, AssetRef, AssetUid};

    #[test]
    fn manifest_validation_detects_missing_cycles_and_orphans_deterministically() {
        let uid_scene = AssetUid::from_path("scenes/main.scene.ron");
        let uid_a = AssetUid::from_path("prefabs/a.prefab.ron");
        let uid_b = AssetUid::from_path("prefabs/b.prefab.ron");
        let uid_orphan = AssetUid::from_path("textures/unused.png");

        let mut manifest_fwd = AssetManifest::new();
        manifest_fwd.push_entry(
            AssetManifestEntry::new(uid_scene, "scenes/main.scene.ron", AssetKind::Scene)
                .with_dependencies(vec![
                    AssetRef::by_uid(uid_a),
                    AssetRef::by_path("prefabs/missing.prefab.ron"),
                ]),
        );
        manifest_fwd.push_entry(
            AssetManifestEntry::new(uid_a, "prefabs/a.prefab.ron", AssetKind::Prefab)
                .with_dependencies(vec![AssetRef::by_uid(uid_b)]),
        );
        manifest_fwd.push_entry(
            AssetManifestEntry::new(uid_b, "prefabs/b.prefab.ron", AssetKind::Prefab)
                .with_dependencies(vec![AssetRef::by_uid(uid_a)]),
        );
        manifest_fwd.push_entry(AssetManifestEntry::new(
            uid_orphan,
            "textures/unused.png",
            AssetKind::Texture,
        ));

        let mut manifest_rev = AssetManifest::new();
        for entry in manifest_fwd.entries.iter().rev().cloned() {
            manifest_rev.push_entry(entry);
        }

        let opts = AssetValidationOptions::default();
        let (_, report_fwd) = AssetBundleValidator::validate_manifest(&manifest_fwd, &opts);
        let (_, report_rev) = AssetBundleValidator::validate_manifest(&manifest_rev, &opts);

        assert_eq!(report_fwd, report_rev);
        assert_eq!(report_fwd.to_json(), report_rev.to_json());
        assert_eq!(report_fwd.format_terminal(), report_rev.format_terminal());
        assert_eq!(report_fwd.missing_references.len(), 1);
        assert_eq!(report_fwd.dependency_cycles.len(), 1);
        assert_eq!(report_fwd.orphan_assets.len(), 1);
        assert_eq!(report_fwd.orphan_assets[0].uid, uid_orphan);
        assert!(report_fwd.has_errors());
        assert_eq!(report_fwd.warning_count(), 1);
    }

    #[test]
    fn json_serialization_escapes_control_and_quote_characters() {
        let diag = AssetDiagnostic::from_asset_error(
            &AssetError::Deserialize {
                path: String::from("prefabs/\"bad\"\\item.ron"),
                message: String::from("line 1\nunknown field `bogus`\tvalue"),
            },
            None,
            None,
        );
        assert_eq!(diag.severity, DiagnosticSeverity::Error);
        assert_eq!(diag.category, DiagnosticCategory::AssetLoad);
        assert_eq!(diag.field.as_deref(), Some("bogus"));

        let json = diag.to_json();
        assert!(json.contains("\\\"bad\\\"\\\\item.ron"));
        assert!(json.contains("line 1\\nunknown field `bogus`\\tvalue"));
        assert!(json.contains("\"field\":\"bogus\""));
        assert!(json.contains("\"hint\":\""));
    }
}
