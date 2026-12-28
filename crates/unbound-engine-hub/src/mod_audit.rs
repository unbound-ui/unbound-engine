use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    ConfigPatchConflict, ConfigPatchConflictKind, ConfigPatchError, ConfigPatchMergeReport,
    ConfigPatchOrigin, ConfigPatchValue, DirectoryMount, MOUNT_PRIORITY_BASE, ModConfigPatch,
    ModDiagnostic, ModId, ModManifest, ModSemVer, ModStackController, ModStackError,
    ModValidationOptions, VirtualMountStack, merge_mod_config_patches_for_active_mods,
    normalize_virtual_path,
};
use unbound_engine_input::{ReplayModEntryFingerprint, ReplayModStackFingerprint};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::replay_mod_audit::ReplayModFingerprintSummary;
use crate::{EXIT_MOD_AUDIT_CONFLICT, EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, EXIT_OK, HubError};

pub const MOD_AUDIT_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_MOD_CONFIG_PATCH_BYTES: u64 = 1024 * 1024;
pub const MAX_BASE_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModAuditOptions {
    pub base_dir: Option<PathBuf>,
    pub mod_dirs: Vec<PathBuf>,
    pub validation: ModValidationOptions,
    pub strict: bool,
    pub export_fingerprint_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditActiveMod {
    pub rank: usize,
    pub mod_id: String,
    pub version: String,
    pub priority: i32,
    pub mount_id: String,
    pub manifest_sha256: String,
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditFingerprintSummary {
    pub schema_version: u32,
    pub is_vanilla: bool,
    pub active_mod_count: usize,
    pub vfs_snapshot_blake3: String,
    pub stack_digest_blake3: String,
    pub replay_stack_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditOriginRecord {
    pub kind: &'static str,
    pub mod_id: Option<String>,
    pub patch_id: Option<String>,
    pub priority: Option<i32>,
}

impl ModAuditOriginRecord {
    #[must_use]
    pub fn from_origin(origin: &ConfigPatchOrigin) -> Self {
        match origin {
            ConfigPatchOrigin::Base => Self {
                kind: "base",
                mod_id: None,
                patch_id: None,
                priority: None,
            },
            ConfigPatchOrigin::Mod {
                mod_id,
                patch_id,
                priority,
            } => Self {
                kind: "mod",
                mod_id: Some(mod_id.as_str().to_owned()),
                patch_id: Some(patch_id.clone()),
                priority: Some(*priority),
            },
        }
    }

    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("kind", JsonValue::string(self.kind)),
            (
                "mod_id",
                match &self.mod_id {
                    Some(id) => JsonValue::string(id),
                    None => JsonValue::Null,
                },
            ),
            (
                "patch_id",
                match &self.patch_id {
                    Some(id) => JsonValue::string(id),
                    None => JsonValue::Null,
                },
            ),
            (
                "priority",
                match self.priority {
                    Some(prio) => JsonValue::I64(i64::from(prio)),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    #[must_use]
    fn to_compact_label(&self) -> String {
        match (&self.mod_id, &self.patch_id) {
            (Some(mod_id), Some(patch_id)) => format!("{mod_id}:{patch_id}"),
            (Some(mod_id), None) => mod_id.clone(),
            _ => String::from(self.kind),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditConflictRecord {
    pub target_config: String,
    pub path: String,
    pub kind: &'static str,
    pub previous_origin: ModAuditOriginRecord,
    pub previous_value: Option<String>,
    pub winning_mod_id: String,
    pub winning_patch_id: String,
    pub winning_priority: i32,
    pub winning_value: Option<String>,
}

impl ModAuditConflictRecord {
    #[must_use]
    fn from_conflict(conflict: &ConfigPatchConflict) -> Self {
        Self {
            target_config: conflict.target_config.clone(),
            path: conflict.path.clone(),
            kind: conflict_kind_name(conflict.kind),
            previous_origin: ModAuditOriginRecord::from_origin(&conflict.previous_origin),
            previous_value: conflict
                .previous_value
                .as_ref()
                .map(format_config_patch_value),
            winning_mod_id: conflict.winning_mod_id.as_str().to_owned(),
            winning_patch_id: conflict.winning_patch_id.clone(),
            winning_priority: conflict.winning_priority,
            winning_value: conflict
                .winning_value
                .as_ref()
                .map(format_config_patch_value),
        }
    }

    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("kind", JsonValue::string(self.kind)),
            ("path", JsonValue::string(&self.path)),
            ("previous_origin", self.previous_origin.to_json_value()),
            (
                "previous_value",
                match &self.previous_value {
                    Some(val) => JsonValue::string(val),
                    None => JsonValue::Null,
                },
            ),
            ("target_config", JsonValue::string(&self.target_config)),
            ("winning_mod_id", JsonValue::string(&self.winning_mod_id)),
            (
                "winning_patch_id",
                JsonValue::string(&self.winning_patch_id),
            ),
            (
                "winning_priority",
                JsonValue::I64(i64::from(self.winning_priority)),
            ),
            (
                "winning_value",
                match &self.winning_value {
                    Some(val) => JsonValue::string(val),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditAppliedPatch {
    pub mod_id: String,
    pub patch_id: String,
    pub priority: i32,
    pub op_count: usize,
}

impl ModAuditAppliedPatch {
    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("mod_id", JsonValue::string(&self.mod_id)),
            ("op_count", JsonValue::usize(self.op_count)),
            ("patch_id", JsonValue::string(&self.patch_id)),
            ("priority", JsonValue::I64(i64::from(self.priority))),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditConfigTargetReport {
    pub target_config: String,
    pub merged_digest_blake3: String,
    pub applied_order: Vec<ModAuditAppliedPatch>,
    pub key_origins: BTreeMap<String, ModAuditOriginRecord>,
    pub key_override_chains: BTreeMap<String, Vec<ModAuditOriginRecord>>,
    pub conflicts: Vec<ModAuditConflictRecord>,
}

impl ModAuditConfigTargetReport {
    #[must_use]
    fn from_merge_report(report: &ConfigPatchMergeReport) -> Self {
        let applied_order = report
            .applied_order
            .iter()
            .map(|rec| ModAuditAppliedPatch {
                mod_id: rec.mod_id.as_str().to_owned(),
                patch_id: rec.patch_id.clone(),
                priority: rec.priority,
                op_count: rec.op_count,
            })
            .collect();

        let key_origins: BTreeMap<String, ModAuditOriginRecord> = report
            .key_origins
            .iter()
            .map(|(k, origin)| (k.clone(), ModAuditOriginRecord::from_origin(origin)))
            .collect();

        let mut key_override_chains: BTreeMap<String, Vec<ModAuditOriginRecord>> = BTreeMap::new();
        for conflict in &report.conflicts {
            let chain = key_override_chains
                .entry(conflict.path.clone())
                .or_default();
            let prev = ModAuditOriginRecord::from_origin(&conflict.previous_origin);
            if chain.last() != Some(&prev) {
                chain.push(prev);
            }
            let winner = ModAuditOriginRecord {
                kind: "mod",
                mod_id: Some(conflict.winning_mod_id.as_str().to_owned()),
                patch_id: Some(conflict.winning_patch_id.clone()),
                priority: Some(conflict.winning_priority),
            };
            if chain.last() != Some(&winner) {
                chain.push(winner);
            }
        }
        for (key, origin) in &key_origins {
            key_override_chains
                .entry(key.clone())
                .or_insert_with(|| vec![origin.clone()]);
        }

        let conflicts = report
            .conflicts
            .iter()
            .map(ModAuditConflictRecord::from_conflict)
            .collect();

        Self {
            target_config: report.target_config.clone(),
            merged_digest_blake3: report.merged_digest_hex(),
            applied_order,
            key_origins,
            key_override_chains,
            conflicts,
        }
    }

    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        let applied = self
            .applied_order
            .iter()
            .map(ModAuditAppliedPatch::to_json_value)
            .collect();
        let origins = JsonValue::Object(
            self.key_origins
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json_value()))
                .collect(),
        );
        let chains = JsonValue::Object(
            self.key_override_chains
                .iter()
                .map(|(k, entries)| {
                    (
                        k.clone(),
                        JsonValue::Array(
                            entries
                                .iter()
                                .map(ModAuditOriginRecord::to_json_value)
                                .collect(),
                        ),
                    )
                })
                .collect(),
        );
        let conflicts = self
            .conflicts
            .iter()
            .map(ModAuditConflictRecord::to_json_value)
            .collect();
        JsonValue::object([
            ("applied_order", JsonValue::Array(applied)),
            ("conflict_count", JsonValue::usize(self.conflicts.len())),
            ("conflicts", JsonValue::Array(conflicts)),
            ("key_origins", origins),
            ("key_override_chains", chains),
            (
                "merged_digest_blake3",
                JsonValue::string(&self.merged_digest_blake3),
            ),
            ("target_config", JsonValue::string(&self.target_config)),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModAuditDiagnostic {
    pub code: String,
    pub mod_id: Option<String>,
    pub patch_id: Option<String>,
    pub target_config: Option<String>,
    pub path: Option<String>,
    pub message: String,
}

impl ModAuditDiagnostic {
    #[must_use]
    fn to_json_value(&self) -> JsonValue {
        JsonValue::object([
            ("code", JsonValue::string(&self.code)),
            ("message", JsonValue::string(&self.message)),
            (
                "mod_id",
                match &self.mod_id {
                    Some(id) => JsonValue::string(id),
                    None => JsonValue::Null,
                },
            ),
            (
                "patch_id",
                match &self.patch_id {
                    Some(id) => JsonValue::string(id),
                    None => JsonValue::Null,
                },
            ),
            (
                "path",
                match &self.path {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            (
                "target_config",
                match &self.target_config {
                    Some(target) => JsonValue::string(target),
                    None => JsonValue::Null,
                },
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModAuditCliReport {
    pub status: &'static str,
    pub strict: bool,
    pub exit_code: u8,
    pub base_dir: Option<String>,
    pub mod_dirs: Vec<String>,
    pub exported_fingerprint_path: Option<String>,
    pub active_mods: Vec<ModAuditActiveMod>,
    pub fingerprint: ModAuditFingerprintSummary,
    pub config_targets: Vec<ModAuditConfigTargetReport>,
    pub total_conflicts: usize,
    pub diagnostics: Vec<ModAuditDiagnostic>,
    replay_baseline_json: String,
}

impl ModAuditCliReport {
    #[must_use]
    pub fn to_replay_baseline_json(&self) -> &str {
        &self.replay_baseline_json
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "mod-audit: status={} strict={} active_mods={} config_targets={} conflicts={} diagnostics={}",
            self.status,
            self.strict,
            self.active_mods.len(),
            self.config_targets.len(),
            self.total_conflicts,
            self.diagnostics.len()
        ));
        if let Some(base) = &self.base_dir {
            lines.push(format!("base_dir: {base}"));
        }
        lines.push(format!(
            "vfs_snapshot_blake3: {}",
            self.fingerprint.vfs_snapshot_blake3
        ));
        lines.push(format!(
            "stack_digest_blake3: {}",
            self.fingerprint.stack_digest_blake3
        ));
        lines.push(format!(
            "replay_stack_digest: {}",
            self.fingerprint.replay_stack_digest
        ));
        if let Some(export_path) = &self.exported_fingerprint_path {
            lines.push(format!("exported_fingerprint: {export_path}"));
        }
        for entry in &self.active_mods {
            lines.push(format!(
                "  - mod[{}]: {}@{} priority={} sha256={}",
                entry.rank, entry.mod_id, entry.version, entry.priority, entry.manifest_sha256
            ));
        }
        for target in &self.config_targets {
            lines.push(format!(
                "config_target: {} digest={} patches={} conflicts={}",
                target.target_config,
                target.merged_digest_blake3,
                target.applied_order.len(),
                target.conflicts.len()
            ));
            for conflict in &target.conflicts {
                lines.push(format!(
                    "  - conflict[{}]: {} ({} -> {}:{})",
                    conflict.kind,
                    conflict.path,
                    conflict.previous_origin.to_compact_label(),
                    conflict.winning_mod_id,
                    conflict.winning_patch_id
                ));
            }
        }
        for diag in &self.diagnostics {
            lines.push(format!("  - diagnostic[{}]: {}", diag.code, diag.message));
        }
        lines.join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let active_mods = self
            .active_mods
            .iter()
            .map(|entry| {
                JsonValue::object([
                    (
                        "capabilities",
                        JsonValue::Array(
                            entry.capabilities.iter().map(JsonValue::string).collect(),
                        ),
                    ),
                    ("manifest_sha256", JsonValue::string(&entry.manifest_sha256)),
                    ("mod_id", JsonValue::string(&entry.mod_id)),
                    ("mount_id", JsonValue::string(&entry.mount_id)),
                    ("priority", JsonValue::I64(i64::from(entry.priority))),
                    ("rank", JsonValue::usize(entry.rank)),
                    ("version", JsonValue::string(&entry.version)),
                ])
            })
            .collect();

        let fingerprint_json = JsonValue::object([
            (
                "active_mod_count",
                JsonValue::usize(self.fingerprint.active_mod_count),
            ),
            ("is_vanilla", JsonValue::Bool(self.fingerprint.is_vanilla)),
            (
                "replay_stack_digest",
                JsonValue::string(&self.fingerprint.replay_stack_digest),
            ),
            (
                "schema_version",
                JsonValue::U64(u64::from(self.fingerprint.schema_version)),
            ),
            (
                "stack_digest_blake3",
                JsonValue::string(&self.fingerprint.stack_digest_blake3),
            ),
            (
                "vfs_snapshot_blake3",
                JsonValue::string(&self.fingerprint.vfs_snapshot_blake3),
            ),
        ]);

        let config_targets = self
            .config_targets
            .iter()
            .map(ModAuditConfigTargetReport::to_json_value)
            .collect();

        let diagnostics = self
            .diagnostics
            .iter()
            .map(ModAuditDiagnostic::to_json_value)
            .collect();

        JsonValue::object([
            ("active_mods", JsonValue::Array(active_mods)),
            (
                "base_dir",
                match &self.base_dir {
                    Some(dir) => JsonValue::string(dir),
                    None => JsonValue::Null,
                },
            ),
            ("command", JsonValue::string("mod-audit")),
            ("config_targets", JsonValue::Array(config_targets)),
            ("diagnostics", JsonValue::Array(diagnostics)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code))),
            (
                "exported_fingerprint_path",
                match &self.exported_fingerprint_path {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            ("fingerprint", fingerprint_json),
            (
                "mod_dirs",
                JsonValue::Array(self.mod_dirs.iter().map(JsonValue::string).collect()),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(self.status)),
            ("strict", JsonValue::Bool(self.strict)),
            ("total_conflicts", JsonValue::usize(self.total_conflicts)),
        ])
        .to_pretty_string()
    }
}

pub fn audit_mod_stack_cli(options: &ModAuditOptions) -> Result<ModAuditCliReport, HubError> {
    audit_mod_stack_internal(options, false)
}

pub(crate) fn run_mod_audit(args: &[String]) -> Result<String, HubError> {
    let mut options = ModAuditOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--base" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--base`",
                )));
            };
            options.base_dir = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            options.base_dir = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--mod" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--mod`",
                )));
            };
            options.mod_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--mod=") {
            options.mod_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--engine-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--engine-version`",
                )));
            };
            options.validation.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--engine-version=") {
            options.validation.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 1;
        } else if arg == "--game-id" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-id`",
                )));
            };
            options.validation.game_id = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-id=") {
            options.validation.game_id = Some(value.to_owned());
            idx += 1;
        } else if arg == "--game-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-version`",
                )));
            };
            options.validation.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-version=") {
            options.validation.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 1;
        } else if arg == "--export-fingerprint" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--export-fingerprint`",
                )));
            };
            options.export_fingerprint_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--export-fingerprint=") {
            options.export_fingerprint_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--strict" {
            options.strict = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-audit`"
            )));
        } else {
            options.mod_dirs.push(PathBuf::from(arg));
            idx += 1;
        }
    }

    if options.base_dir.is_none() && options.mod_dirs.is_empty() {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-audit [--base <base_dir>] [--mod <mod_dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--strict] [--export-fingerprint <out.json>] [--json]",
        )));
    }

    let report = audit_mod_stack_internal(&options, json_output)?;
    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

fn audit_mod_stack_internal(
    options: &ModAuditOptions,
    json_output: bool,
) -> Result<ModAuditCliReport, HubError> {
    let base_dir_display = options.base_dir.as_deref().map(normalize_display_path);
    let mod_dirs_display: Vec<String> = options
        .mod_dirs
        .iter()
        .map(|p| normalize_display_path(p))
        .collect();
    let export_path_display = options
        .export_fingerprint_path
        .as_deref()
        .map(normalize_display_path);

    let mut stack = VirtualMountStack::new();
    if let Some(base_dir) = &options.base_dir {
        let base_display = normalize_display_path(base_dir);
        let mount = DirectoryMount::open(base_dir).map_err(|err| HubError::Io {
            path: base_display.clone(),
            message: format!("failed to open base directory: {err}"),
        })?;
        stack
            .mount("base", MOUNT_PRIORITY_BASE, Box::new(mount))
            .map_err(|err| HubError::Io {
                path: base_display,
                message: format!("failed to mount base directory: {err}"),
            })?;
    }

    let mut controller = ModStackController::new();
    let snapshot = match controller.mount_mod_directories(
        &mut stack,
        &options.mod_dirs,
        &options.validation,
    ) {
        Ok(snap) => snap,
        Err(err) => {
            return Err(format_mod_stack_error(
                &err,
                base_dir_display.as_deref(),
                &mod_dirs_display,
                options.strict,
                json_output,
            ));
        }
    };

    let fingerprint = snapshot
        .to_fingerprint()
        .map_err(|err| HubError::ModInvalid {
            code: "MOD_STACK_FINGERPRINT_INVALID",
            report: format!("mod-audit: status=failed\nerror: {err}"),
        })?;

    let replay_entries: Vec<ReplayModEntryFingerprint> = snapshot
        .active_mods
        .iter()
        .map(|record| {
            ReplayModEntryFingerprint::from_hex(
                record.id.as_str(),
                record.version.to_string(),
                &record.manifest_sha256,
            )
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| HubError::ModInvalid {
            code: "MOD_STACK_FINGERPRINT_INVALID",
            report: format!("mod-audit: status=failed\nerror: {err}"),
        })?;
    let vfs_hex = fingerprint.vfs_snapshot_blake3_hex();
    let replay_fp =
        ReplayModStackFingerprint::from_hex(replay_entries, &vfs_hex).map_err(|err| {
            HubError::ModInvalid {
                code: "MOD_STACK_FINGERPRINT_INVALID",
                report: format!("mod-audit: status=failed\nerror: {err}"),
            }
        })?;
    let replay_summary =
        ReplayModFingerprintSummary::from_fingerprint(&replay_fp).map_err(|err| {
            HubError::ModInvalid {
                code: "MOD_STACK_FINGERPRINT_INVALID",
                report: format!("mod-audit: status=failed\nerror: {err}"),
            }
        })?;
    let mut replay_baseline_json = replay_summary.to_json_value().to_pretty_string();
    replay_baseline_json.push('\n');

    let active_mods: Vec<ModAuditActiveMod> = snapshot
        .active_mods
        .iter()
        .enumerate()
        .map(|(rank, record)| ModAuditActiveMod {
            rank,
            mod_id: record.id.as_str().to_owned(),
            version: record.version.to_string(),
            priority: record.priority,
            mount_id: record.mount_id.clone(),
            manifest_sha256: record.manifest_sha256.clone(),
            capabilities: record
                .capabilities
                .iter()
                .map(|cap| cap.as_str().to_owned())
                .collect(),
        })
        .collect();

    let fingerprint_summary = ModAuditFingerprintSummary {
        schema_version: fingerprint.schema_version,
        is_vanilla: fingerprint.is_vanilla(),
        active_mod_count: fingerprint.active_mods.len(),
        vfs_snapshot_blake3: vfs_hex,
        stack_digest_blake3: fingerprint.stack_digest_hex(),
        replay_stack_digest: replay_summary.stack_digest,
    };

    let mut dir_by_mod_id: BTreeMap<ModId, PathBuf> = BTreeMap::new();
    for dir in &options.mod_dirs {
        if let Ok((manifest, _)) = ModManifest::load_from_dir(dir) {
            dir_by_mod_id.insert(manifest.id, dir.clone());
        }
    }

    let mut diagnostics: Vec<ModAuditDiagnostic> = Vec::new();
    let mut patches_by_target: BTreeMap<String, Vec<ModConfigPatch>> = BTreeMap::new();

    for active in &snapshot.active_mods {
        let Some(mod_dir) = dir_by_mod_id.get(&active.id) else {
            continue;
        };
        let patch_files = discover_mod_patch_files(mod_dir).map_err(|err| HubError::Io {
            path: normalize_display_path(mod_dir),
            message: err,
        })?;
        for rel_path in patch_files {
            let full_path = mod_dir.join(&rel_path);
            let meta = fs::metadata(&full_path).map_err(|err| HubError::Io {
                path: normalize_display_path(&full_path),
                message: err.to_string(),
            })?;
            if meta.len() > MAX_MOD_CONFIG_PATCH_BYTES {
                diagnostics.push(ModAuditDiagnostic {
                    code: String::from("CONFIG_PATCH_TOO_LARGE"),
                    mod_id: Some(active.id.as_str().to_owned()),
                    patch_id: None,
                    target_config: None,
                    path: Some(rel_path),
                    message: format!(
                        "config patch exceeds max size of {MAX_MOD_CONFIG_PATCH_BYTES} bytes"
                    ),
                });
                continue;
            }
            let raw_text = match fs::read_to_string(&full_path) {
                Ok(text) => text,
                Err(err) => {
                    diagnostics.push(ModAuditDiagnostic {
                        code: String::from("CONFIG_PATCH_READ_FAILED"),
                        mod_id: Some(active.id.as_str().to_owned()),
                        patch_id: None,
                        target_config: None,
                        path: Some(rel_path),
                        message: format!("failed to read config patch as UTF-8: {err}"),
                    });
                    continue;
                }
            };
            let patch = match ModConfigPatch::from_ron_str(&raw_text) {
                Ok(parsed) => parsed,
                Err(err) => {
                    diagnostics.push(ModAuditDiagnostic {
                        code: String::from("CONFIG_PATCH_PARSE_ERROR"),
                        mod_id: Some(active.id.as_str().to_owned()),
                        patch_id: None,
                        target_config: None,
                        path: Some(rel_path),
                        message: err.to_string(),
                    });
                    continue;
                }
            };
            if patch.mod_id != active.id {
                diagnostics.push(ModAuditDiagnostic {
                    code: String::from("CONFIG_PATCH_MOD_ID_MISMATCH"),
                    mod_id: Some(active.id.as_str().to_owned()),
                    patch_id: Some(patch.patch_id.clone()),
                    target_config: Some(patch.target_config.clone()),
                    path: Some(rel_path),
                    message: format!(
                        "config patch `{}` declares mod_id `{}` but resides in mod `{}`",
                        patch.patch_id, patch.mod_id, active.id
                    ),
                });
                continue;
            }
            let canonical_target = match normalize_virtual_path(&patch.target_config) {
                Ok(path) => path,
                Err(err) => {
                    diagnostics.push(ModAuditDiagnostic {
                        code: String::from("CONFIG_PATCH_INVALID_TARGET_CONFIG"),
                        mod_id: Some(active.id.as_str().to_owned()),
                        patch_id: Some(patch.patch_id.clone()),
                        target_config: Some(patch.target_config.clone()),
                        path: Some(rel_path),
                        message: format!(
                            "config patch `{}` has invalid target_config `{}`: {err}",
                            patch.patch_id, patch.target_config
                        ),
                    });
                    continue;
                }
            };
            patches_by_target
                .entry(canonical_target)
                .or_default()
                .push(patch);
        }
    }

    let mut config_targets: Vec<ModAuditConfigTargetReport> = Vec::new();
    for (target_config, target_patches) in &patches_by_target {
        let base_map = match load_base_config_map(options.base_dir.as_deref(), target_config) {
            Ok(map) => map,
            Err(diag) => {
                diagnostics.push(diag);
                continue;
            }
        };
        match merge_mod_config_patches_for_active_mods(
            target_config,
            &base_map,
            &snapshot.active_mods,
            target_patches,
        ) {
            Ok(merge_report) => {
                config_targets.push(ModAuditConfigTargetReport::from_merge_report(&merge_report));
            }
            Err(err) => {
                diagnostics.push(config_patch_error_to_diagnostic(target_config, &err));
            }
        }
    }

    diagnostics.sort();
    diagnostics.dedup();

    let total_conflicts: usize = config_targets.iter().map(|t| t.conflicts.len()).sum();

    if diagnostics.is_empty()
        && let Some(export_path) = &options.export_fingerprint_path
    {
        write_canonical_lf_file(export_path, &replay_baseline_json)?;
    }

    if !diagnostics.is_empty() {
        let report = ModAuditCliReport {
            status: "failed",
            strict: options.strict,
            exit_code: EXIT_MOD_INVALID,
            base_dir: base_dir_display,
            mod_dirs: mod_dirs_display,
            exported_fingerprint_path: None,
            active_mods,
            fingerprint: fingerprint_summary,
            config_targets,
            total_conflicts,
            diagnostics,
            replay_baseline_json,
        };
        let rendered = if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        };
        return Err(HubError::ModInvalid {
            code: "MOD_CONFIG_PATCH_INVALID",
            report: rendered,
        });
    }

    if options.strict && total_conflicts > 0 {
        let report = ModAuditCliReport {
            status: "failed",
            strict: true,
            exit_code: EXIT_MOD_AUDIT_CONFLICT,
            base_dir: base_dir_display,
            mod_dirs: mod_dirs_display,
            exported_fingerprint_path: export_path_display,
            active_mods,
            fingerprint: fingerprint_summary,
            config_targets,
            total_conflicts,
            diagnostics,
            replay_baseline_json,
        };
        let rendered = if json_output {
            report.to_json_string()
        } else {
            report.to_plain_text()
        };
        return Err(HubError::ModAuditConflict {
            code: "MOD_CONFIG_PATCH_CONFLICT",
            report: rendered,
        });
    }

    let status = if total_conflicts > 0 { "warn" } else { "ok" };
    Ok(ModAuditCliReport {
        status,
        strict: options.strict,
        exit_code: EXIT_OK,
        base_dir: base_dir_display,
        mod_dirs: mod_dirs_display,
        exported_fingerprint_path: export_path_display,
        active_mods,
        fingerprint: fingerprint_summary,
        config_targets,
        total_conflicts,
        diagnostics,
        replay_baseline_json,
    })
}

fn parse_semver_flag(flag: &str, value: &str) -> Result<ModSemVer, HubError> {
    ModSemVer::parse(value)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` `{value}`: {err}")))
}

fn conflict_kind_name(kind: ConfigPatchConflictKind) -> &'static str {
    match kind {
        ConfigPatchConflictKind::ValueOverridden => "value_overridden",
        ConfigPatchConflictKind::KeyRemoved => "key_removed",
        ConfigPatchConflictKind::TypeReplaced => "type_replaced",
    }
}

fn format_config_patch_value(value: &ConfigPatchValue) -> String {
    match value {
        ConfigPatchValue::Null => String::from("null"),
        ConfigPatchValue::Bool(v) => v.to_string(),
        ConfigPatchValue::Int(v) => v.to_string(),
        ConfigPatchValue::Uint(v) => v.to_string(),
        ConfigPatchValue::FloatBits(bits) => {
            let num = f64::from_bits(*bits);
            if num == 0.0 {
                String::from("0.0")
            } else {
                format!("{num}")
            }
        }
        ConfigPatchValue::String(s) => JsonValue::string(s).to_pretty_string(),
        ConfigPatchValue::List(items) => {
            let rendered: Vec<String> = items.iter().map(format_config_patch_value).collect();
            format!("[{}]", rendered.join(", "))
        }
        ConfigPatchValue::Map(entries) => {
            let rendered: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{k}: {}", format_config_patch_value(v)))
                .collect();
            format!("{{{}}}", rendered.join(", "))
        }
    }
}

fn discover_mod_patch_files(mod_dir: &Path) -> Result<Vec<String>, String> {
    let mut collected: BTreeSet<String> = BTreeSet::new();
    collect_patch_files_recursive(mod_dir, mod_dir, &mut collected)?;
    Ok(collected.into_iter().collect())
}

fn collect_patch_files_recursive(
    root: &Path,
    current: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), String> {
    let entries = fs::read_dir(current).map_err(|err| {
        format!(
            "failed to read directory `{}`: {err}",
            normalize_display_path(current)
        )
    })?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed to iterate directory entry: {err}"))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path)
            .map_err(|err| format!("failed to stat `{}`: {err}", normalize_display_path(&path)))?;
        if meta.is_dir() {
            collect_patch_files_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|err| format!("failed to compute relative path: {err}"))?;
            let normalized = normalize_display_path(rel);
            let lower = normalized.to_ascii_lowercase();
            if (lower.starts_with("patches/") && lower.ends_with(".ron"))
                || lower.ends_with(".patch.ron")
            {
                out.insert(normalized);
            }
        }
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
fn load_base_config_map(
    base_dir: Option<&Path>,
    target_config: &str,
) -> Result<BTreeMap<String, ConfigPatchValue>, ModAuditDiagnostic> {
    let Some(base_root) = base_dir else {
        return Ok(BTreeMap::new());
    };
    let full_path = base_root.join(target_config);
    if !full_path.is_file() {
        return Ok(BTreeMap::new());
    }
    let is_json = target_config.to_ascii_lowercase().ends_with(".json");
    if !is_json {
        return Ok(BTreeMap::new());
    }
    let meta = fs::metadata(&full_path).map_err(|err| ModAuditDiagnostic {
        code: String::from("BASE_CONFIG_READ_FAILED"),
        mod_id: None,
        patch_id: None,
        target_config: Some(target_config.to_owned()),
        path: Some(target_config.to_owned()),
        message: format!("failed to stat base config `{target_config}`: {err}"),
    })?;
    if meta.len() > MAX_BASE_CONFIG_BYTES {
        return Err(ModAuditDiagnostic {
            code: String::from("BASE_CONFIG_TOO_LARGE"),
            mod_id: None,
            patch_id: None,
            target_config: Some(target_config.to_owned()),
            path: Some(target_config.to_owned()),
            message: format!(
                "base config `{target_config}` exceeds max size of {MAX_BASE_CONFIG_BYTES} bytes"
            ),
        });
    }
    let raw = fs::read_to_string(&full_path).map_err(|err| ModAuditDiagnostic {
        code: String::from("BASE_CONFIG_READ_FAILED"),
        mod_id: None,
        patch_id: None,
        target_config: Some(target_config.to_owned()),
        path: Some(target_config.to_owned()),
        message: format!("failed to read base config `{target_config}`: {err}"),
    })?;
    let parsed = ParsedJson::parse(&raw).map_err(|err| ModAuditDiagnostic {
        code: String::from("BASE_CONFIG_PARSE_ERROR"),
        mod_id: None,
        patch_id: None,
        target_config: Some(target_config.to_owned()),
        path: Some(target_config.to_owned()),
        message: format!("failed to parse base config JSON `{target_config}`: {err}"),
    })?;
    let obj = parsed.as_object().map_err(|_| ModAuditDiagnostic {
        code: String::from("BASE_CONFIG_PARSE_ERROR"),
        mod_id: None,
        patch_id: None,
        target_config: Some(target_config.to_owned()),
        path: Some(target_config.to_owned()),
        message: format!("base config JSON `{target_config}` root must be an object"),
    })?;
    let mut out = BTreeMap::new();
    for (key, value) in obj {
        let converted = parsed_json_to_patch_value(value).map_err(|err| ModAuditDiagnostic {
            code: String::from("BASE_CONFIG_PARSE_ERROR"),
            mod_id: None,
            patch_id: None,
            target_config: Some(target_config.to_owned()),
            path: Some(target_config.to_owned()),
            message: format!("invalid value in base config `{target_config}` at `{key}`: {err}"),
        })?;
        out.insert(key.clone(), converted);
    }
    Ok(out)
}

fn parsed_json_to_patch_value(value: &ParsedJson) -> Result<ConfigPatchValue, String> {
    match value {
        ParsedJson::Null => Ok(ConfigPatchValue::Null),
        ParsedJson::Bool(b) => Ok(ConfigPatchValue::Bool(*b)),
        ParsedJson::Number(raw) => {
            if let Ok(int_val) = raw.parse::<i64>() {
                Ok(ConfigPatchValue::Int(int_val))
            } else if let Ok(uint_val) = raw.parse::<u64>() {
                Ok(ConfigPatchValue::Uint(uint_val))
            } else {
                let float_val = raw
                    .parse::<f64>()
                    .map_err(|err| format!("invalid number `{raw}`: {err}"))?;
                ConfigPatchValue::from_f64(float_val).map_err(|err| err.to_string())
            }
        }
        ParsedJson::String(s) => Ok(ConfigPatchValue::String(s.clone())),
        ParsedJson::Array(items) => {
            let mut converted = Vec::with_capacity(items.len());
            for item in items {
                converted.push(parsed_json_to_patch_value(item)?);
            }
            Ok(ConfigPatchValue::List(converted))
        }
        ParsedJson::Object(map) => {
            let mut converted = BTreeMap::new();
            for (k, v) in map {
                converted.insert(k.clone(), parsed_json_to_patch_value(v)?);
            }
            Ok(ConfigPatchValue::Map(converted))
        }
    }
}

fn config_patch_error_to_diagnostic(
    target_config: &str,
    err: &ConfigPatchError,
) -> ModAuditDiagnostic {
    let (code, mod_id, patch_id, path) = match err {
        ConfigPatchError::UnsupportedSchemaVersion { patch_id, .. } => (
            "CONFIG_PATCH_UNSUPPORTED_SCHEMA",
            None,
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::InvalidModId { patch_id, mod_id } => (
            "CONFIG_PATCH_INVALID_MOD_ID",
            Some(mod_id.clone()),
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::InvalidPatchId { patch_id, .. } => (
            "CONFIG_PATCH_INVALID_ID",
            None,
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::DuplicatePatchId { patch_id } => (
            "CONFIG_PATCH_DUPLICATE_ID",
            None,
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::MalformedTargetConfig {
            patch_id,
            target_config: bad,
            ..
        } => (
            "CONFIG_PATCH_INVALID_TARGET_CONFIG",
            None,
            Some(patch_id.clone()),
            Some(bad.clone()),
        ),
        ConfigPatchError::TargetConfigMismatch { patch_id, .. } => (
            "CONFIG_PATCH_TARGET_MISMATCH",
            None,
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::ReservedConfigPath { patch_id, path } => (
            "CONFIG_PATCH_RESERVED_PATH",
            None,
            Some(patch_id.clone()),
            Some(path.clone()),
        ),
        ConfigPatchError::MalformedPath { patch_id, path, .. } => (
            "CONFIG_PATCH_MALFORMED_PATH",
            None,
            Some(patch_id.clone()),
            Some(path.clone()),
        ),
        ConfigPatchError::MissingCapability { mod_id, patch_id } => (
            "CONFIG_PATCH_MISSING_CAPABILITY",
            Some(mod_id.as_str().to_owned()),
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::InactiveMod { mod_id, patch_id } => (
            "CONFIG_PATCH_INACTIVE_MOD",
            Some(mod_id.as_str().to_owned()),
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::UnknownParentPatch { patch_id, .. } => (
            "CONFIG_PATCH_UNKNOWN_PARENT",
            None,
            Some(patch_id.clone()),
            None,
        ),
        ConfigPatchError::CyclicPatch { .. } => ("CONFIG_PATCH_CYCLIC", None, None, None),
        ConfigPatchError::MaxDepthExceeded { patch_id, path, .. } => (
            "CONFIG_PATCH_MAX_DEPTH_EXCEEDED",
            None,
            Some(patch_id.clone()),
            Some(path.clone()),
        ),
        ConfigPatchError::NonFiniteFloat { path } => (
            "CONFIG_PATCH_NON_FINITE_FLOAT",
            None,
            None,
            Some(path.clone()),
        ),
        ConfigPatchError::CopySourceNotFound {
            patch_id,
            target_path,
            ..
        } => (
            "CONFIG_PATCH_COPY_SOURCE_NOT_FOUND",
            None,
            Some(patch_id.clone()),
            Some(target_path.clone()),
        ),
        ConfigPatchError::Deserialize { .. } => ("CONFIG_PATCH_PARSE_ERROR", None, None, None),
        ConfigPatchError::Serialize { .. } => ("CONFIG_PATCH_SERIALIZE_ERROR", None, None, None),
    };

    ModAuditDiagnostic {
        code: String::from(code),
        mod_id,
        patch_id,
        target_config: Some(target_config.to_owned()),
        path,
        message: err.to_string(),
    }
}

fn write_canonical_lf_file(path: &Path, content: &str) -> Result<(), HubError> {
    let display = normalize_display_path(path);
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HubError::Io {
            path: normalize_display_path(parent),
            message: format!("failed to create fingerprint output directory: {err}"),
        })?;
    }
    let normalized = if content.contains('\r') {
        content.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        content.to_owned()
    };
    fs::write(path, normalized.as_bytes()).map_err(|err| HubError::Io {
        path: display,
        message: format!("failed to write exported fingerprint: {err}"),
    })
}

fn format_mod_stack_error(
    err: &ModStackError,
    base_dir: Option<&str>,
    mod_dirs: &[String],
    strict: bool,
    json_output: bool,
) -> HubError {
    let is_tampered = err.has_tamper_error();
    let exit_code = if is_tampered {
        EXIT_MOD_TAMPERED
    } else {
        EXIT_MOD_INVALID
    };
    let error_code = if is_tampered {
        "MOD_STACK_TAMPERED"
    } else {
        "MOD_STACK_INVALID"
    };

    let report = if json_output {
        let items = err
            .diagnostics
            .iter()
            .map(normalized_mod_diagnostic_to_json)
            .collect();
        JsonValue::object([
            (
                "base_dir",
                match base_dir {
                    Some(dir) => JsonValue::string(dir),
                    None => JsonValue::Null,
                },
            ),
            ("command", JsonValue::string("mod-audit")),
            ("diagnostics", JsonValue::Array(items)),
            ("error_code", JsonValue::string(error_code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            (
                "mod_dirs",
                JsonValue::Array(mod_dirs.iter().map(JsonValue::string).collect()),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_AUDIT_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
            ("strict", JsonValue::Bool(strict)),
        ])
        .to_pretty_string()
    } else {
        let mut lines = Vec::with_capacity(err.diagnostics.len() + 2);
        lines.push(format!(
            "mod-audit: status=failed error_code={error_code} diagnostics={}",
            err.diagnostics.len()
        ));
        for diag in &err.diagnostics {
            lines.push(format!("  - {}", normalize_text_paths(&diag.to_string())));
        }
        lines.join("\n")
    };

    if is_tampered {
        HubError::ModTampered {
            code: error_code,
            report,
        }
    } else {
        HubError::ModInvalid {
            code: error_code,
            report,
        }
    }
}

fn normalized_mod_diagnostic_to_json(diag: &ModDiagnostic) -> JsonValue {
    JsonValue::object([
        ("code", JsonValue::string(diag.code.as_str())),
        (
            "message",
            JsonValue::string(normalize_text_paths(&diag.message)),
        ),
        (
            "mod_id",
            match &diag.mod_id {
                Some(id) => JsonValue::string(id),
                None => JsonValue::Null,
            },
        ),
        (
            "path",
            match &diag.path {
                Some(path) => JsonValue::string(normalize_text_paths(path)),
                None => JsonValue::Null,
            },
        ),
    ])
}

fn normalize_text_paths(raw: &str) -> String {
    if raw.contains('\\') {
        raw.replace('\\', "/")
    } else {
        raw.to_owned()
    }
}
