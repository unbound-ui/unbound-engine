use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use unbound_engine_assets::{
    AssetOverlayOwnership, AssetShadowConflict, AssetShadowKind, DirectoryMount,
    MOD_MANIFEST_FILE_NAME, MOD_OVERLAY_AUDIT_SCHEMA_VERSION, MOUNT_PRIORITY_BASE,
    MOUNT_PRIORITY_DLC, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, ModId, ModLayerDelta,
    ModLayerDeltaKind, ModOverlayDiffReport, ModOverlaySnapshot, ModOverlayStats, ModSemVer,
    ModStackController, ModStackError, ModValidationOptions, MountLayerTier, OverlayAssetChange,
    OverlayLayerKind, OverlayLayerRef, VirtualMountStack,
    audit_mod_stack_snapshot, audit_virtual_mount_stack, diff_mod_stacks,
};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_IO, EXIT_MOD_OVERLAY_CONFLICT, EXIT_MOD_OVERLAY_FAILED, EXIT_MOD_OVERLAY_OWNER_FLIP,
    EXIT_OK, HubError,
};

pub const MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MAX_OVERLAY_SNAPSHOT_JSON_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModOverlayAuditOptions {
    pub base_dir: Option<PathBuf>,
    pub mod_dirs: Vec<PathBuf>,
    pub dlc_dirs: Vec<PathBuf>,
    pub patch_dirs: Vec<PathBuf>,
    pub validation: ModValidationOptions,
    pub fail_on_conflict: bool,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayAuditCliReport {
    pub snapshot: ModOverlaySnapshot,
    pub fail_on_conflict: bool,
    pub out_path: Option<String>,
}

impl ModOverlayAuditCliReport {
    #[must_use]
    pub fn has_conflicts(&self) -> bool {
        self.snapshot.has_mod_conflicts()
    }

    #[must_use]
    pub fn gate_passed(&self) -> bool {
        !self.fail_on_conflict || !self.has_conflicts()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.gate_passed() {
            EXIT_OK
        } else {
            EXIT_MOD_OVERLAY_CONFLICT
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let digest = self.snapshot.audit_digest_hex();
        let mut out = String::with_capacity(256 + self.snapshot.conflicts.len() * 96);
        let _ = write!(
            out,
            "mod-overlay-audit: status={status} layers={} assets={} conflicts={} mod_overrides_base={} mod_vs_mod={} same_priority={} patch_overrides_mod={} audit_digest_blake3={digest}",
            self.snapshot.layers.len(),
            self.snapshot.asset_count(),
            self.snapshot.conflicts.len(),
            self.snapshot.mod_overrides_base_count,
            self.snapshot.mod_vs_mod_conflict_count,
            self.snapshot.same_priority_mod_conflict_count,
            self.snapshot.patch_overrides_mod_count
        );
        if let Some(out_path) = &self.out_path {
            let _ = write!(out, "\nsnapshot_out: {out_path}");
        }
        for conflict in &self.snapshot.conflicts {
            let contenders: Vec<&str> = conflict
                .contending_mods
                .iter()
                .map(|layer| layer.mount_id.as_str())
                .collect();
            let _ = write!(
                out,
                "\n  - conflict[{}]: path={} winner={} contenders=[{}] shadowed_by_patch={}",
                conflict.kind.as_str(),
                conflict.path,
                conflict.winner.mount_id,
                contenders.join(","),
                conflict.shadowed_by_patch
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let digest = self.snapshot.audit_digest_hex();
        JsonValue::object([
            ("asset_count", JsonValue::usize(self.snapshot.asset_count())),
            ("audit_digest_blake3", JsonValue::string(digest)),
            ("command", JsonValue::string("mod-overlay-audit")),
            (
                "conflict_count",
                JsonValue::usize(self.snapshot.conflicts.len()),
            ),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_conflict", JsonValue::Bool(self.fail_on_conflict)),
            ("has_conflicts", JsonValue::Bool(self.has_conflicts())),
            ("layer_count", JsonValue::usize(self.snapshot.layers.len())),
            (
                "mod_overrides_base_count",
                JsonValue::usize(self.snapshot.mod_overrides_base_count),
            ),
            (
                "mod_vs_mod_conflict_count",
                JsonValue::usize(self.snapshot.mod_vs_mod_conflict_count),
            ),
            (
                "out_path",
                match &self.out_path {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            (
                "patch_overrides_mod_count",
                JsonValue::usize(self.snapshot.patch_overrides_mod_count),
            ),
            (
                "same_priority_mod_conflict_count",
                JsonValue::usize(self.snapshot.same_priority_mod_conflict_count),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION),
            ),
            ("snapshot", snapshot_to_json_value(&self.snapshot)),
            ("status", JsonValue::string(status)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffOptions {
    pub before_snapshot: Option<PathBuf>,
    pub after_snapshot: Option<PathBuf>,
    pub before_stack: Option<ModOverlayAuditOptions>,
    pub after_stack: Option<ModOverlayAuditOptions>,
    pub fail_on_owner_flip: bool,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffCliReport {
    pub diff: ModOverlayDiffReport,
    pub fail_on_owner_flip: bool,
    pub out_path: Option<String>,
}

impl ModOverlayDiffCliReport {
    #[must_use]
    pub fn has_owner_flips(&self) -> bool {
        !self.diff.owner_flips.is_empty()
    }

    #[must_use]
    pub fn gate_passed(&self) -> bool {
        !self.fail_on_owner_flip || !self.has_owner_flips()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        if self.gate_passed() {
            EXIT_OK
        } else {
            EXIT_MOD_OVERLAY_OWNER_FLIP
        }
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let diff_digest = self.diff.diff_digest_hex();
        let mut out = String::with_capacity(256 + self.diff.total_changed_paths() * 72);
        let _ = write!(
            out,
            "mod-overlay-diff: status={status} added={} removed={} owner_flips={} content_changes={} unchanged={} new_conflicts={} resolved_conflicts={} diff_digest_blake3={diff_digest}",
            self.diff.added_paths.len(),
            self.diff.removed_paths.len(),
            self.diff.owner_flips.len(),
            self.diff.content_changes.len(),
            self.diff.unchanged_path_count,
            self.diff.newly_introduced_conflicts.len(),
            self.diff.resolved_conflicts.len()
        );
        if let Some(out_path) = &self.out_path {
            let _ = write!(out, "\ndiff_out: {out_path}");
        }
        for change in &self.diff.owner_flips {
            let before_id = change
                .before_winner
                .as_ref()
                .map_or("<none>", |layer| layer.mount_id.as_str());
            let after_id = change
                .after_winner
                .as_ref()
                .map_or("<none>", |layer| layer.mount_id.as_str());
            let _ = write!(
                out,
                "\n  ! owner_flip[{}]: path={} {} -> {}",
                change.kind.as_str(),
                change.path,
                before_id,
                after_id
            );
        }
        for change in &self.diff.added_paths {
            let after_id = change
                .after_winner
                .as_ref()
                .map_or("<none>", |layer| layer.mount_id.as_str());
            let _ = write!(out, "\n  + added: path={} winner={after_id}", change.path);
        }
        for change in &self.diff.removed_paths {
            let before_id = change
                .before_winner
                .as_ref()
                .map_or("<none>", |layer| layer.mount_id.as_str());
            let _ = write!(
                out,
                "\n  - removed: path={} previous_winner={before_id}",
                change.path
            );
        }
        for change in &self.diff.content_changes {
            let after_id = change
                .after_winner
                .as_ref()
                .map_or("<none>", |layer| layer.mount_id.as_str());
            let _ = write!(
                out,
                "\n  ~ content_changed: path={} winner={after_id}",
                change.path
            );
        }
        out
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let status = if self.gate_passed() { "ok" } else { "failed" };
        let before_digest = encode_hex_32(&self.diff.before_audit_digest_blake3);
        let after_digest = encode_hex_32(&self.diff.after_audit_digest_blake3);
        let diff_digest = self.diff.diff_digest_hex();
        JsonValue::object([
            ("added_count", JsonValue::usize(self.diff.added_paths.len())),
            ("after_audit_digest_blake3", JsonValue::string(after_digest)),
            (
                "before_audit_digest_blake3",
                JsonValue::string(before_digest),
            ),
            ("command", JsonValue::string("mod-overlay-diff")),
            (
                "content_change_count",
                JsonValue::usize(self.diff.content_changes.len()),
            ),
            ("diff", diff_report_to_json_value(&self.diff)),
            ("diff_digest_blake3", JsonValue::string(diff_digest)),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "fail_on_owner_flip",
                JsonValue::Bool(self.fail_on_owner_flip),
            ),
            ("has_owner_flips", JsonValue::Bool(self.has_owner_flips())),
            (
                "layer_delta_count",
                JsonValue::usize(self.diff.layer_deltas.len()),
            ),
            (
                "newly_introduced_conflict_count",
                JsonValue::usize(self.diff.newly_introduced_conflicts.len()),
            ),
            (
                "out_path",
                match &self.out_path {
                    Some(path) => JsonValue::string(path),
                    None => JsonValue::Null,
                },
            ),
            (
                "owner_flip_count",
                JsonValue::usize(self.diff.owner_flips.len()),
            ),
            (
                "removed_count",
                JsonValue::usize(self.diff.removed_paths.len()),
            ),
            (
                "resolved_conflict_count",
                JsonValue::usize(self.diff.resolved_conflicts.len()),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string(status)),
            (
                "unchanged_path_count",
                JsonValue::usize(self.diff.unchanged_path_count),
            ),
        ])
        .to_pretty_string()
    }
}

#[must_use]
pub fn mod_overlay_audit_usage_text() -> &'static str {
    "usage: unbound-engine-hub mod-overlay-audit [--base <base_dir>] [--mod <mod_dir>]... [--dlc <dlc_dir>]... [--patch <patch_dir>]... [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--out <snapshot.json>] [--fail-on-conflict] [--json]"
}

#[must_use]
pub fn mod_overlay_diff_usage_text() -> &'static str {
    "usage: unbound-engine-hub mod-overlay-diff (<before.json> <after.json> | --before <before.json> --after <after.json> | --before-base <dir> [--before-mod <dir>]... --after-base <dir> [--after-mod <dir>]...) [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--out <diff.json>] [--fail-on-owner-flip] [--json]"
}

pub fn audit_mod_overlay_cli(
    options: &ModOverlayAuditOptions,
) -> Result<ModOverlayAuditCliReport, HubError> {
    audit_mod_overlay_internal(options, false)
}

pub fn diff_mod_overlay_snapshots_cli(
    before_path: &Path,
    after_path: &Path,
    fail_on_owner_flip: bool,
) -> Result<ModOverlayDiffCliReport, HubError> {
    let options = ModOverlayDiffOptions {
        before_snapshot: Some(before_path.to_path_buf()),
        after_snapshot: Some(after_path.to_path_buf()),
        before_stack: None,
        after_stack: None,
        fail_on_owner_flip,
        out_path: None,
    };
    diff_mod_overlay_internal(&options, false)
}

pub fn diff_mod_overlay_cli(
    options: &ModOverlayDiffOptions,
) -> Result<ModOverlayDiffCliReport, HubError> {
    diff_mod_overlay_internal(options, false)
}

pub(crate) fn run_mod_overlay_audit(args: &[String]) -> Result<String, HubError> {
    let mut options = ModOverlayAuditOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_overlay_audit_usage_text().to_owned());
        } else if arg == "--base" {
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
        } else if arg == "--dlc" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--dlc`",
                )));
            };
            options.dlc_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--dlc=") {
            options.dlc_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--patch" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--patch`",
                )));
            };
            options.patch_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--patch=") {
            options.patch_dirs.push(PathBuf::from(value));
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
        } else if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-conflict" {
            options.fail_on_conflict = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-overlay-audit`\n{}",
                mod_overlay_audit_usage_text()
            )));
        } else {
            options.mod_dirs.push(PathBuf::from(arg));
            idx += 1;
        }
    }

    if options.base_dir.is_none()
        && options.mod_dirs.is_empty()
        && options.dlc_dirs.is_empty()
        && options.patch_dirs.is_empty()
    {
        return Err(HubError::InvalidArguments(
            mod_overlay_audit_usage_text().to_owned(),
        ));
    }

    let report = audit_mod_overlay_internal(&options, json_output)?;
    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };
    if !report.gate_passed() {
        return Err(HubError::ModOverlayConflict {
            code: "MOD_OVERLAY_CONFLICT_GATE_FAILED",
            report: rendered,
        });
    }
    Ok(rendered)
}

pub(crate) fn run_mod_overlay_diff(args: &[String]) -> Result<String, HubError> {
    let mut before_snapshot: Option<PathBuf> = None;
    let mut after_snapshot: Option<PathBuf> = None;
    let mut positional: Vec<&str> = Vec::new();
    let mut before_stack = ModOverlayAuditOptions::default();
    let mut after_stack = ModOverlayAuditOptions::default();
    let mut has_dir_flags = false;
    let mut fail_on_owner_flip = false;
    let mut out_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_overlay_diff_usage_text().to_owned());
        } else if arg == "--before" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--before`",
                )));
            };
            before_snapshot = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before=") {
            before_snapshot = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--after" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--after`",
                )));
            };
            after_snapshot = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after=") {
            after_snapshot = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--before-base" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--before-base`",
                )));
            };
            before_stack.base_dir = Some(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before-base=") {
            before_stack.base_dir = Some(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--before-mod" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--before-mod`",
                )));
            };
            before_stack.mod_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before-mod=") {
            before_stack.mod_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--before-dlc" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--before-dlc`",
                )));
            };
            before_stack.dlc_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before-dlc=") {
            before_stack.dlc_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--before-patch" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--before-patch`",
                )));
            };
            before_stack.patch_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before-patch=") {
            before_stack.patch_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--after-base" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--after-base`",
                )));
            };
            after_stack.base_dir = Some(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after-base=") {
            after_stack.base_dir = Some(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--after-mod" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--after-mod`",
                )));
            };
            after_stack.mod_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after-mod=") {
            after_stack.mod_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--after-dlc" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--after-dlc`",
                )));
            };
            after_stack.dlc_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after-dlc=") {
            after_stack.dlc_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--after-patch" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--after-patch`",
                )));
            };
            after_stack.patch_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after-patch=") {
            after_stack.patch_dirs.push(PathBuf::from(value));
            has_dir_flags = true;
            idx += 1;
        } else if arg == "--engine-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--engine-version`",
                )));
            };
            let ver = parse_semver_flag("--engine-version", value)?;
            before_stack.validation.engine_version = Some(ver.clone());
            after_stack.validation.engine_version = Some(ver);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--engine-version=") {
            let ver = parse_semver_flag("--engine-version", value)?;
            before_stack.validation.engine_version = Some(ver.clone());
            after_stack.validation.engine_version = Some(ver);
            idx += 1;
        } else if arg == "--game-id" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-id`",
                )));
            };
            before_stack.validation.game_id = Some(value.to_owned());
            after_stack.validation.game_id = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-id=") {
            before_stack.validation.game_id = Some(value.to_owned());
            after_stack.validation.game_id = Some(value.to_owned());
            idx += 1;
        } else if arg == "--game-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-version`",
                )));
            };
            let ver = parse_semver_flag("--game-version", value)?;
            before_stack.validation.game_version = Some(ver.clone());
            after_stack.validation.game_version = Some(ver);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-version=") {
            let ver = parse_semver_flag("--game-version", value)?;
            before_stack.validation.game_version = Some(ver.clone());
            after_stack.validation.game_version = Some(ver);
            idx += 1;
        } else if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-owner-flip" {
            fail_on_owner_flip = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-overlay-diff`\n{}",
                mod_overlay_diff_usage_text()
            )));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if before_snapshot.is_none() {
            before_snapshot = Some(PathBuf::from(pos));
        } else if after_snapshot.is_none() {
            after_snapshot = Some(PathBuf::from(pos));
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{pos}` for `mod-overlay-diff`\n{}",
                mod_overlay_diff_usage_text()
            )));
        }
    }

    let has_snapshot_files = before_snapshot.is_some() || after_snapshot.is_some();
    if has_snapshot_files && has_dir_flags {
        return Err(HubError::InvalidArguments(format!(
            "cannot mix snapshot JSON arguments with directory stack flags\n{}",
            mod_overlay_diff_usage_text()
        )));
    }

    let options = if has_dir_flags {
        let before_has_layers = before_stack.base_dir.is_some()
            || !before_stack.mod_dirs.is_empty()
            || !before_stack.dlc_dirs.is_empty()
            || !before_stack.patch_dirs.is_empty();
        let after_has_layers = after_stack.base_dir.is_some()
            || !after_stack.mod_dirs.is_empty()
            || !after_stack.dlc_dirs.is_empty()
            || !after_stack.patch_dirs.is_empty();
        if !before_has_layers || !after_has_layers {
            return Err(HubError::InvalidArguments(format!(
                "both `--before-*` and `--after-*` layer sets must specify at least one directory\n{}",
                mod_overlay_diff_usage_text()
            )));
        }
        ModOverlayDiffOptions {
            before_snapshot: None,
            after_snapshot: None,
            before_stack: Some(before_stack),
            after_stack: Some(after_stack),
            fail_on_owner_flip,
            out_path,
        }
    } else {
        if before_snapshot.is_none() || after_snapshot.is_none() {
            return Err(HubError::InvalidArguments(
                mod_overlay_diff_usage_text().to_owned(),
            ));
        }
        ModOverlayDiffOptions {
            before_snapshot,
            after_snapshot,
            before_stack: None,
            after_stack: None,
            fail_on_owner_flip,
            out_path,
        }
    };

    let report = diff_mod_overlay_internal(&options, json_output)?;
    let rendered = if json_output {
        report.to_json_string()
    } else {
        report.to_plain_text()
    };
    if !report.gate_passed() {
        return Err(HubError::ModOverlayOwnerFlip {
            code: "MOD_OVERLAY_OWNER_FLIP_GATE_FAILED",
            report: rendered,
        });
    }
    Ok(rendered)
}

fn audit_mod_overlay_internal(
    options: &ModOverlayAuditOptions,
    json_output: bool,
) -> Result<ModOverlayAuditCliReport, HubError> {
    let snapshot = build_overlay_snapshot(options, "mod-overlay-audit", json_output)?;

    let out_path_display = if let Some(out_path) = &options.out_path {
        let display = normalize_display_path(out_path);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                format_overlay_failure(
                    "mod-overlay-audit",
                    MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION,
                    "MOD_OVERLAY_IO_ERROR",
                    &format!("failed to create output directory for `{display}`: {err}"),
                    true,
                    json_output,
                )
            })?;
        }
        let json_payload = snapshot.to_deterministic_json(true);
        fs::write(out_path, json_payload.as_bytes()).map_err(|err| {
            format_overlay_failure(
                "mod-overlay-audit",
                MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION,
                "MOD_OVERLAY_IO_ERROR",
                &format!("failed to write overlay snapshot `{display}`: {err}"),
                true,
                json_output,
            )
        })?;
        Some(display)
    } else {
        None
    };

    Ok(ModOverlayAuditCliReport {
        snapshot,
        fail_on_conflict: options.fail_on_conflict,
        out_path: out_path_display,
    })
}

fn diff_mod_overlay_internal(
    options: &ModOverlayDiffOptions,
    json_output: bool,
) -> Result<ModOverlayDiffCliReport, HubError> {
    let (before_snapshot, after_snapshot) =
        if let (Some(before_path), Some(after_path)) =
            (&options.before_snapshot, &options.after_snapshot)
        {
            let before = load_snapshot_from_file(before_path, json_output)?;
            let after = load_snapshot_from_file(after_path, json_output)?;
            (before, after)
        } else if let (Some(before_opts), Some(after_opts)) =
            (&options.before_stack, &options.after_stack)
        {
            let before = build_overlay_snapshot(before_opts, "mod-overlay-diff", json_output)?;
            let after = build_overlay_snapshot(after_opts, "mod-overlay-diff", json_output)?;
            (before, after)
        } else {
            return Err(HubError::InvalidArguments(
                mod_overlay_diff_usage_text().to_owned(),
            ));
        };

    let diff = diff_mod_stacks(&before_snapshot, &after_snapshot);

    let out_path_display = if let Some(out_path) = &options.out_path {
        let display = normalize_display_path(out_path);
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                format_overlay_failure(
                    "mod-overlay-diff",
                    MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
                    "MOD_OVERLAY_IO_ERROR",
                    &format!("failed to create output directory for `{display}`: {err}"),
                    true,
                    json_output,
                )
            })?;
        }
        let json_payload = diff.to_deterministic_json(true);
        fs::write(out_path, json_payload.as_bytes()).map_err(|err| {
            format_overlay_failure(
                "mod-overlay-diff",
                MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
                "MOD_OVERLAY_IO_ERROR",
                &format!("failed to write overlay diff `{display}`: {err}"),
                true,
                json_output,
            )
        })?;
        Some(display)
    } else {
        None
    };

    Ok(ModOverlayDiffCliReport {
        diff,
        fail_on_owner_flip: options.fail_on_owner_flip,
        out_path: out_path_display,
    })
}

fn build_overlay_snapshot(
    options: &ModOverlayAuditOptions,
    command: &'static str,
    json_output: bool,
) -> Result<ModOverlaySnapshot, HubError> {
    let schema_version = if command == "mod-overlay-audit" {
        MOD_OVERLAY_AUDIT_CLI_JSON_SCHEMA_VERSION
    } else {
        MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION
    };
    let mut stack = VirtualMountStack::new();

    if let Some(base_dir) = &options.base_dir {
        let base_display = normalize_display_path(base_dir);
        let mount = DirectoryMount::open(base_dir).map_err(|err| {
            format_overlay_failure(
                command,
                schema_version,
                "MOD_OVERLAY_IO_ERROR",
                &format!("failed to open base directory `{base_display}`: {err}"),
                true,
                json_output,
            )
        })?;
        stack
            .mount("base", MOUNT_PRIORITY_BASE, Box::new(mount))
            .map_err(|err| {
                format_overlay_failure(
                    command,
                    schema_version,
                    "MOD_OVERLAY_MOUNT_FAILED",
                    &format!("failed to mount base directory `{base_display}`: {err}"),
                    false,
                    json_output,
                )
            })?;
    }

    for (idx, dlc_dir) in options.dlc_dirs.iter().enumerate() {
        let display = normalize_display_path(dlc_dir);
        let mount_id = derive_layer_mount_id("dlc", dlc_dir, idx);
        let mount = DirectoryMount::open(dlc_dir).map_err(|err| {
            format_overlay_failure(
                command,
                schema_version,
                "MOD_OVERLAY_IO_ERROR",
                &format!("failed to open dlc directory `{display}`: {err}"),
                true,
                json_output,
            )
        })?;
        let sub_prio = i32::try_from(idx).unwrap_or(i32::MAX);
        stack
            .mount_tier(mount_id, MountLayerTier::Dlc(sub_prio), Box::new(mount))
            .map_err(|err| {
                format_overlay_failure(
                    command,
                    schema_version,
                    "MOD_OVERLAY_MOUNT_FAILED",
                    &format!("failed to mount dlc directory `{display}`: {err}"),
                    false,
                    json_output,
                )
            })?;
    }

    for (idx, patch_dir) in options.patch_dirs.iter().enumerate() {
        let display = normalize_display_path(patch_dir);
        let mount_id = derive_layer_mount_id("patch", patch_dir, idx);
        let mount = DirectoryMount::open(patch_dir).map_err(|err| {
            format_overlay_failure(
                command,
                schema_version,
                "MOD_OVERLAY_IO_ERROR",
                &format!("failed to open patch directory `{display}`: {err}"),
                true,
                json_output,
            )
        })?;
        let sub_prio = i32::try_from(idx).unwrap_or(i32::MAX);
        stack
            .mount_tier(mount_id, MountLayerTier::Patch(sub_prio), Box::new(mount))
            .map_err(|err| {
                format_overlay_failure(
                    command,
                    schema_version,
                    "MOD_OVERLAY_MOUNT_FAILED",
                    &format!("failed to mount patch directory `{display}`: {err}"),
                    false,
                    json_output,
                )
            })?;
    }

    let all_manifest_mods = !options.mod_dirs.is_empty()
        && options
            .mod_dirs
            .iter()
            .all(|dir| dir.join(MOD_MANIFEST_FILE_NAME).is_file());

    if all_manifest_mods {
        let mut controller = ModStackController::new();
        let mod_stack_snapshot = controller
            .mount_mod_directories(&mut stack, &options.mod_dirs, &options.validation)
            .map_err(|err| map_mod_stack_error(command, schema_version, &err, json_output))?;
        audit_mod_stack_snapshot(&stack, &mod_stack_snapshot).map_err(|err| {
            format_overlay_failure(
                command,
                schema_version,
                "MOD_OVERLAY_AUDIT_FAILED",
                &format!("failed to audit mod overlay stack: {err}"),
                false,
                json_output,
            )
        })
    } else {
        for (idx, mod_dir) in options.mod_dirs.iter().enumerate() {
            let display = normalize_display_path(mod_dir);
            let mount_id = derive_layer_mount_id("mod", mod_dir, idx);
            let mount = DirectoryMount::open(mod_dir).map_err(|err| {
                format_overlay_failure(
                    command,
                    schema_version,
                    "MOD_OVERLAY_IO_ERROR",
                    &format!("failed to open mod directory `{display}`: {err}"),
                    true,
                    json_output,
                )
            })?;
            let sub_prio = i32::try_from(idx).unwrap_or(i32::MAX);
            stack
                .mount_tier(mount_id, MountLayerTier::Mod(sub_prio), Box::new(mount))
                .map_err(|err| {
                    format_overlay_failure(
                        command,
                        schema_version,
                        "MOD_OVERLAY_MOUNT_FAILED",
                        &format!("failed to mount mod directory `{display}`: {err}"),
                        false,
                        json_output,
                    )
                })?;
        }
        audit_virtual_mount_stack(&stack).map_err(|err| {
            format_overlay_failure(
                command,
                schema_version,
                "MOD_OVERLAY_AUDIT_FAILED",
                &format!("failed to audit virtual mount stack: {err}"),
                false,
                json_output,
            )
        })
    }
}

fn derive_layer_mount_id(prefix: &str, dir: &Path, idx: usize) -> String {
    let raw_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match raw_name {
        Some(name) => format!("{prefix}:{name}"),
        None => format!("{prefix}:layer_{idx}"),
    }
}

fn load_snapshot_from_file(path: &Path, json_output: bool) -> Result<ModOverlaySnapshot, HubError> {
    let display = normalize_display_path(path);
    let meta = fs::metadata(path).map_err(|err| {
        format_overlay_failure(
            "mod-overlay-diff",
            MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
            "MOD_OVERLAY_IO_ERROR",
            &format!("failed to stat snapshot `{display}`: {err}"),
            true,
            json_output,
        )
    })?;
    if meta.len() > MAX_OVERLAY_SNAPSHOT_JSON_BYTES {
        return Err(format_overlay_failure(
            "mod-overlay-diff",
            MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
            "MOD_OVERLAY_SNAPSHOT_TOO_LARGE",
            &format!(
                "snapshot `{display}` exceeds maximum size of {MAX_OVERLAY_SNAPSHOT_JSON_BYTES} bytes"
            ),
            false,
            json_output,
        ));
    }
    let raw = fs::read_to_string(path).map_err(|err| {
        format_overlay_failure(
            "mod-overlay-diff",
            MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
            "MOD_OVERLAY_IO_ERROR",
            &format!("failed to read snapshot `{display}`: {err}"),
            true,
            json_output,
        )
    })?;
    parse_mod_overlay_snapshot_json(&raw).map_err(|err| {
        format_overlay_failure(
            "mod-overlay-diff",
            MOD_OVERLAY_DIFF_CLI_JSON_SCHEMA_VERSION,
            "MOD_OVERLAY_SNAPSHOT_INVALID",
            &format!("invalid overlay snapshot `{display}`: {err}"),
            false,
            json_output,
        )
    })
}

pub fn parse_mod_overlay_snapshot_json(raw: &str) -> Result<ModOverlaySnapshot, String> {
    let parsed = ParsedJson::parse(raw)?;
    let root = parsed.as_object()?;
    let snap_obj = match root.get("snapshot") {
        Some(inner) => inner.as_object()?,
        None => root,
    };

    let schema_version_u64 = required_u64(snap_obj, "schema_version")?;
    let schema_version = u32::try_from(schema_version_u64)
        .map_err(|_| format!("schema_version out of u32 range: {schema_version_u64}"))?;
    if schema_version != MOD_OVERLAY_AUDIT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported mod overlay snapshot schema_version {schema_version} (expected {MOD_OVERLAY_AUDIT_SCHEMA_VERSION})"
        ));
    }

    let digest_hex = required_str(snap_obj, "audit_digest_blake3")?;
    let expected_digest = decode_hex_32(digest_hex)?;

    let layers_raw = required_array(snap_obj, "layers")?;
    let mut layers = Vec::with_capacity(layers_raw.len());
    for entry in layers_raw {
        layers.push(parse_layer_ref(entry)?);
    }

    let assets_raw = required_array(snap_obj, "assets")?;
    let mut assets = BTreeMap::new();
    for entry in assets_raw {
        let ownership = parse_asset_ownership(entry)?;
        if assets.insert(ownership.path.clone(), ownership).is_some() {
            return Err(String::from(
                "duplicate asset path in overlay snapshot `assets`",
            ));
        }
    }

    let conflicts_raw = required_array(snap_obj, "conflicts")?;
    let mut conflicts = Vec::with_capacity(conflicts_raw.len());
    for entry in conflicts_raw {
        conflicts.push(parse_shadow_conflict(entry)?);
    }

    let stats_raw = required_array(snap_obj, "mod_stats")?;
    let mut mod_stats = BTreeMap::new();
    for entry in stats_raw {
        let stats = parse_mod_stats(entry)?;
        if mod_stats.insert(stats.mount_id.clone(), stats).is_some() {
            return Err(String::from(
                "duplicate mount_id in overlay snapshot `mod_stats`",
            ));
        }
    }

    let mod_overrides_base_count = required_usize(snap_obj, "mod_overrides_base_count")?;
    let mod_vs_mod_conflict_count = required_usize(snap_obj, "mod_vs_mod_conflict_count")?;
    let same_priority_mod_conflict_count =
        required_usize(snap_obj, "same_priority_mod_conflict_count")?;
    let patch_overrides_mod_count = required_usize(snap_obj, "patch_overrides_mod_count")?;

    let snapshot = ModOverlaySnapshot {
        schema_version,
        layers,
        assets,
        conflicts,
        mod_stats,
        mod_overrides_base_count,
        mod_vs_mod_conflict_count,
        same_priority_mod_conflict_count,
        patch_overrides_mod_count,
        audit_digest_blake3: expected_digest,
    };

    let mut scratch = Vec::with_capacity(512);
    let computed_digest = snapshot.compute_digest_blake3_into(&mut scratch);
    if computed_digest != expected_digest {
        return Err(format!(
            "audit_digest_blake3 mismatch: expected `{digest_hex}`, computed `{}`",
            encode_hex_32(&computed_digest)
        ));
    }

    Ok(snapshot)
}

fn parse_layer_ref(value: &ParsedJson) -> Result<OverlayLayerRef, String> {
    let obj = value.as_object()?;
    let mount_id = required_str(obj, "mount_id")?.to_owned();
    let kind_str = required_str(obj, "kind")?;
    let kind = parse_layer_kind(kind_str)?;
    let priority_i64 = required_i64(obj, "priority")?;
    let priority = i32::try_from(priority_i64)
        .map_err(|_| format!("layer priority out of i32 range: {priority_i64}"))?;
    let tier = match kind {
        OverlayLayerKind::Base => MountLayerTier::Base,
        OverlayLayerKind::Dlc => MountLayerTier::Dlc(priority.saturating_sub(MOUNT_PRIORITY_DLC)),
        OverlayLayerKind::Mod => MountLayerTier::Mod(priority.saturating_sub(MOUNT_PRIORITY_MOD)),
        OverlayLayerKind::Patch => {
            MountLayerTier::Patch(priority.saturating_sub(MOUNT_PRIORITY_PATCH))
        }
    };
    let mod_id = match optional_str(obj, "mod_id")? {
        Some(raw) => Some(ModId::parse(raw)?),
        None => None,
    };
    let version = match optional_str(obj, "version")? {
        Some(raw) => Some(ModSemVer::parse(raw)?),
        None => None,
    };
    Ok(OverlayLayerRef {
        mount_id,
        kind,
        tier,
        priority,
        mod_id,
        version,
    })
}

fn parse_asset_ownership(value: &ParsedJson) -> Result<AssetOverlayOwnership, String> {
    let obj = value.as_object()?;
    let path = required_str(obj, "path")?.to_owned();
    let kind = parse_shadow_kind(required_str(obj, "kind")?)?;
    let winner_val = obj
        .get("winner")
        .ok_or_else(|| String::from("missing field `winner`"))?;
    let winner = parse_layer_ref(winner_val)?;
    let shadowed_raw = required_array(obj, "shadowed")?;
    let mut shadowed = Vec::with_capacity(shadowed_raw.len());
    for entry in shadowed_raw {
        shadowed.push(parse_layer_ref(entry)?);
    }
    let winning_content_blake3 = required_str(obj, "winning_content_blake3")?.to_owned();
    let winning_byte_len = required_u64(obj, "winning_byte_len")?;
    Ok(AssetOverlayOwnership {
        path,
        winner,
        shadowed,
        kind,
        winning_content_blake3,
        winning_byte_len,
    })
}

fn parse_shadow_conflict(value: &ParsedJson) -> Result<AssetShadowConflict, String> {
    let obj = value.as_object()?;
    let path = required_str(obj, "path")?.to_owned();
    let kind = parse_shadow_kind(required_str(obj, "kind")?)?;
    let winner_val = obj
        .get("winner")
        .ok_or_else(|| String::from("missing field `winner`"))?;
    let winner = parse_layer_ref(winner_val)?;
    let contending_raw = required_array(obj, "contending_mods")?;
    let mut contending_mods = Vec::with_capacity(contending_raw.len());
    for entry in contending_raw {
        contending_mods.push(parse_layer_ref(entry)?);
    }
    let same_prio_raw = required_array(obj, "same_priority_contenders")?;
    let mut same_priority_contenders = Vec::with_capacity(same_prio_raw.len());
    for entry in same_prio_raw {
        same_priority_contenders.push(entry.as_str()?.to_owned());
    }
    let shadowed_by_patch = required_bool(obj, "shadowed_by_patch")?;
    Ok(AssetShadowConflict {
        path,
        kind,
        winner,
        contending_mods,
        same_priority_contenders,
        shadowed_by_patch,
    })
}

fn parse_mod_stats(value: &ParsedJson) -> Result<ModOverlayStats, String> {
    let obj = value.as_object()?;
    let mount_id = required_str(obj, "mount_id")?.to_owned();
    let mod_id = match optional_str(obj, "mod_id")? {
        Some(raw) => Some(ModId::parse(raw)?),
        None => None,
    };
    let version = match optional_str(obj, "version")? {
        Some(raw) => Some(ModSemVer::parse(raw)?),
        None => None,
    };
    let priority_i64 = required_i64(obj, "priority")?;
    let priority = i32::try_from(priority_i64)
        .map_err(|_| format!("mod stats priority out of i32 range: {priority_i64}"))?;
    Ok(ModOverlayStats {
        mount_id,
        mod_id,
        version,
        priority,
        total_asset_count: required_usize(obj, "total_asset_count")?,
        effective_asset_count: required_usize(obj, "effective_asset_count")?,
        fully_shadowed_asset_count: required_usize(obj, "fully_shadowed_asset_count")?,
        base_override_count: required_usize(obj, "base_override_count")?,
        conflict_hotspot_count: required_usize(obj, "conflict_hotspot_count")?,
        shadowed_by_patch_count: required_usize(obj, "shadowed_by_patch_count")?,
        shadowed_by_mod_count: required_usize(obj, "shadowed_by_mod_count")?,
    })
}

fn parse_layer_kind(raw: &str) -> Result<OverlayLayerKind, String> {
    match raw {
        "base" => Ok(OverlayLayerKind::Base),
        "dlc" => Ok(OverlayLayerKind::Dlc),
        "mod" => Ok(OverlayLayerKind::Mod),
        "patch" => Ok(OverlayLayerKind::Patch),
        other => Err(format!("unknown overlay layer kind `{other}`")),
    }
}

fn parse_shadow_kind(raw: &str) -> Result<AssetShadowKind, String> {
    match raw {
        "uncontested" => Ok(AssetShadowKind::Uncontested),
        "dlc_overrides_base" => Ok(AssetShadowKind::DlcOverridesBase),
        "mod_overrides_base" => Ok(AssetShadowKind::ModOverridesBase),
        "mod_vs_mod_conflict" => Ok(AssetShadowKind::ModVsModConflict),
        "same_priority_mod_conflict" => Ok(AssetShadowKind::SamePriorityModConflict),
        "patch_overrides_mod" => Ok(AssetShadowKind::PatchOverridesMod),
        "patch_overrides_base" => Ok(AssetShadowKind::PatchOverridesBase),
        "layer_override" => Ok(AssetShadowKind::LayerOverride),
        other => Err(format!("unknown asset shadow kind `{other}`")),
    }
}

fn required_str<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<&'a str, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing field `{field}`"))?
        .as_str()
        .map_err(|err| format!("field `{field}`: {err}"))
}

fn optional_str<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<Option<&'a str>, String> {
    match obj.get(field) {
        None | Some(ParsedJson::Null) => Ok(None),
        Some(val) => val
            .as_str()
            .map(Some)
            .map_err(|err| format!("field `{field}`: {err}")),
    }
}

fn required_array<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    field: &str,
) -> Result<&'a [ParsedJson], String> {
    obj.get(field)
        .ok_or_else(|| format!("missing field `{field}`"))?
        .as_array()
        .map_err(|err| format!("field `{field}`: {err}"))
}

fn required_u64(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<u64, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing field `{field}`"))?
        .as_u64()
        .map_err(|err| format!("field `{field}`: {err}"))
}

fn required_i64(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<i64, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing field `{field}`"))?
        .as_i64()
        .map_err(|err| format!("field `{field}`: {err}"))
}

fn required_usize(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<usize, String> {
    let raw = required_u64(obj, field)?;
    usize::try_from(raw).map_err(|_| format!("field `{field}` out of usize range: {raw}"))
}

fn required_bool(obj: &BTreeMap<String, ParsedJson>, field: &str) -> Result<bool, String> {
    obj.get(field)
        .ok_or_else(|| format!("missing field `{field}`"))?
        .as_bool()
        .map_err(|err| format!("field `{field}`: {err}"))
}

fn snapshot_to_json_value(snapshot: &ModOverlaySnapshot) -> JsonValue {
    let layers = snapshot.layers.iter().map(layer_ref_to_json_value).collect();
    let assets = snapshot
        .assets
        .values()
        .map(|ownership| {
            JsonValue::object([
                ("kind", JsonValue::string(ownership.kind.as_str())),
                ("path", JsonValue::string(&ownership.path)),
                (
                    "shadowed",
                    JsonValue::Array(
                        ownership
                            .shadowed
                            .iter()
                            .map(layer_ref_to_json_value)
                            .collect(),
                    ),
                ),
                ("winner", layer_ref_to_json_value(&ownership.winner)),
                ("winning_byte_len", JsonValue::U64(ownership.winning_byte_len)),
                (
                    "winning_content_blake3",
                    JsonValue::string(&ownership.winning_content_blake3),
                ),
            ])
        })
        .collect();
    let conflicts = snapshot
        .conflicts
        .iter()
        .map(shadow_conflict_to_json_value)
        .collect();
    let mod_stats = snapshot
        .mod_stats
        .values()
        .map(|stats| {
            JsonValue::object([
                (
                    "base_override_count",
                    JsonValue::usize(stats.base_override_count),
                ),
                (
                    "conflict_hotspot_count",
                    JsonValue::usize(stats.conflict_hotspot_count),
                ),
                (
                    "effective_asset_count",
                    JsonValue::usize(stats.effective_asset_count),
                ),
                (
                    "fully_shadowed_asset_count",
                    JsonValue::usize(stats.fully_shadowed_asset_count),
                ),
                (
                    "mod_id",
                    match &stats.mod_id {
                        Some(id) => JsonValue::string(id.as_str()),
                        None => JsonValue::Null,
                    },
                ),
                ("mount_id", JsonValue::string(&stats.mount_id)),
                ("priority", JsonValue::I64(i64::from(stats.priority))),
                (
                    "shadowed_by_mod_count",
                    JsonValue::usize(stats.shadowed_by_mod_count),
                ),
                (
                    "shadowed_by_patch_count",
                    JsonValue::usize(stats.shadowed_by_patch_count),
                ),
                (
                    "total_asset_count",
                    JsonValue::usize(stats.total_asset_count),
                ),
                (
                    "version",
                    match &stats.version {
                        Some(ver) => JsonValue::string(ver.to_string()),
                        None => JsonValue::Null,
                    },
                ),
            ])
        })
        .collect();

    JsonValue::object([
        ("assets", JsonValue::Array(assets)),
        (
            "audit_digest_blake3",
            JsonValue::string(snapshot.audit_digest_hex()),
        ),
        ("conflicts", JsonValue::Array(conflicts)),
        ("layers", JsonValue::Array(layers)),
        (
            "mod_overrides_base_count",
            JsonValue::usize(snapshot.mod_overrides_base_count),
        ),
        ("mod_stats", JsonValue::Array(mod_stats)),
        (
            "mod_vs_mod_conflict_count",
            JsonValue::usize(snapshot.mod_vs_mod_conflict_count),
        ),
        (
            "patch_overrides_mod_count",
            JsonValue::usize(snapshot.patch_overrides_mod_count),
        ),
        (
            "same_priority_mod_conflict_count",
            JsonValue::usize(snapshot.same_priority_mod_conflict_count),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(snapshot.schema_version)),
        ),
    ])
}

fn diff_report_to_json_value(report: &ModOverlayDiffReport) -> JsonValue {
    JsonValue::object([
        (
            "added_paths",
            JsonValue::Array(
                report
                    .added_paths
                    .iter()
                    .map(asset_change_to_json_value)
                    .collect(),
            ),
        ),
        (
            "after_audit_digest_blake3",
            JsonValue::string(encode_hex_32(&report.after_audit_digest_blake3)),
        ),
        (
            "before_audit_digest_blake3",
            JsonValue::string(encode_hex_32(&report.before_audit_digest_blake3)),
        ),
        (
            "content_changes",
            JsonValue::Array(
                report
                    .content_changes
                    .iter()
                    .map(asset_change_to_json_value)
                    .collect(),
            ),
        ),
        (
            "diff_digest_blake3",
            JsonValue::string(report.diff_digest_hex()),
        ),
        (
            "layer_deltas",
            JsonValue::Array(
                report
                    .layer_deltas
                    .iter()
                    .map(layer_delta_to_json_value)
                    .collect(),
            ),
        ),
        (
            "newly_introduced_conflicts",
            JsonValue::Array(
                report
                    .newly_introduced_conflicts
                    .iter()
                    .map(shadow_conflict_to_json_value)
                    .collect(),
            ),
        ),
        (
            "owner_flips",
            JsonValue::Array(
                report
                    .owner_flips
                    .iter()
                    .map(asset_change_to_json_value)
                    .collect(),
            ),
        ),
        (
            "removed_paths",
            JsonValue::Array(
                report
                    .removed_paths
                    .iter()
                    .map(asset_change_to_json_value)
                    .collect(),
            ),
        ),
        (
            "resolved_conflicts",
            JsonValue::Array(
                report
                    .resolved_conflicts
                    .iter()
                    .map(shadow_conflict_to_json_value)
                    .collect(),
            ),
        ),
        (
            "schema_version",
            JsonValue::U64(u64::from(report.schema_version)),
        ),
        (
            "unchanged_path_count",
            JsonValue::usize(report.unchanged_path_count),
        ),
    ])
}

fn layer_ref_to_json_value(layer: &OverlayLayerRef) -> JsonValue {
    JsonValue::object([
        ("kind", JsonValue::string(layer.kind.as_str())),
        (
            "mod_id",
            match &layer.mod_id {
                Some(id) => JsonValue::string(id.as_str()),
                None => JsonValue::Null,
            },
        ),
        ("mount_id", JsonValue::string(&layer.mount_id)),
        ("priority", JsonValue::I64(i64::from(layer.priority))),
        (
            "version",
            match &layer.version {
                Some(ver) => JsonValue::string(ver.to_string()),
                None => JsonValue::Null,
            },
        ),
    ])
}

fn shadow_conflict_to_json_value(conflict: &AssetShadowConflict) -> JsonValue {
    JsonValue::object([
        (
            "contending_mods",
            JsonValue::Array(
                conflict
                    .contending_mods
                    .iter()
                    .map(layer_ref_to_json_value)
                    .collect(),
            ),
        ),
        ("kind", JsonValue::string(conflict.kind.as_str())),
        ("path", JsonValue::string(&conflict.path)),
        (
            "same_priority_contenders",
            JsonValue::Array(
                conflict
                    .same_priority_contenders
                    .iter()
                    .map(JsonValue::string)
                    .collect(),
            ),
        ),
        (
            "shadowed_by_patch",
            JsonValue::Bool(conflict.shadowed_by_patch),
        ),
        ("winner", layer_ref_to_json_value(&conflict.winner)),
    ])
}

fn asset_change_to_json_value(change: &OverlayAssetChange) -> JsonValue {
    JsonValue::object([
        (
            "after_byte_len",
            match change.after_byte_len {
                Some(v) => JsonValue::U64(v),
                None => JsonValue::Null,
            },
        ),
        (
            "after_content_blake3",
            match &change.after_content_blake3 {
                Some(v) => JsonValue::string(v),
                None => JsonValue::Null,
            },
        ),
        (
            "after_winner",
            match &change.after_winner {
                Some(layer) => layer_ref_to_json_value(layer),
                None => JsonValue::Null,
            },
        ),
        (
            "before_byte_len",
            match change.before_byte_len {
                Some(v) => JsonValue::U64(v),
                None => JsonValue::Null,
            },
        ),
        (
            "before_content_blake3",
            match &change.before_content_blake3 {
                Some(v) => JsonValue::string(v),
                None => JsonValue::Null,
            },
        ),
        (
            "before_winner",
            match &change.before_winner {
                Some(layer) => layer_ref_to_json_value(layer),
                None => JsonValue::Null,
            },
        ),
        ("kind", JsonValue::string(change.kind.as_str())),
        ("path", JsonValue::string(&change.path)),
    ])
}

fn layer_delta_to_json_value(delta: &ModLayerDelta) -> JsonValue {
    JsonValue::object([
        (
            "after_priority",
            match delta.after_priority {
                Some(v) => JsonValue::I64(i64::from(v)),
                None => JsonValue::Null,
            },
        ),
        (
            "after_version",
            match &delta.after_version {
                Some(ver) => JsonValue::string(ver.to_string()),
                None => JsonValue::Null,
            },
        ),
        (
            "before_priority",
            match delta.before_priority {
                Some(v) => JsonValue::I64(i64::from(v)),
                None => JsonValue::Null,
            },
        ),
        (
            "before_version",
            match &delta.before_version {
                Some(ver) => JsonValue::string(ver.to_string()),
                None => JsonValue::Null,
            },
        ),
        ("kind", JsonValue::string(layer_delta_kind_str(delta.kind))),
        (
            "mod_id",
            match &delta.mod_id {
                Some(id) => JsonValue::string(id.as_str()),
                None => JsonValue::Null,
            },
        ),
        ("mount_id", JsonValue::string(&delta.mount_id)),
    ])
}

const fn layer_delta_kind_str(kind: ModLayerDeltaKind) -> &'static str {
    kind.as_str()
}

fn map_mod_stack_error(
    command: &'static str,
    schema_version: u64,
    err: &ModStackError,
    json_output: bool,
) -> HubError {
    let (code, is_io) = match err {
        ModStackError::Io { .. } => ("MOD_OVERLAY_IO_ERROR", true),
        _ => ("MOD_OVERLAY_STACK_INVALID", false),
    };
    format_overlay_failure(
        command,
        schema_version,
        code,
        &err.to_string(),
        is_io,
        json_output,
    )
}

fn format_overlay_failure(
    command: &'static str,
    schema_version: u64,
    code: &'static str,
    message: &str,
    is_io: bool,
    json_output: bool,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_MOD_OVERLAY_FAILED
    };
    let report = if json_output {
        JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            ("schema_version", JsonValue::U64(schema_version)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string()
    } else {
        format!("{command}: status=failed error_code={code}\n{message}")
    };
    HubError::ModOverlayFailed {
        code,
        report,
        is_io,
    }
}

fn parse_semver_flag(flag: &str, raw: &str) -> Result<ModSemVer, HubError> {
    ModSemVer::parse(raw).map_err(|err| {
        HubError::InvalidArguments(format!("invalid semver `{raw}` for `{flag}`: {err}"))
    })
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = decode_hex_nibble(chunk[0])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2))?;
        let lo = decode_hex_nibble(chunk[1])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2 + 1))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{MemoryMount, OverlayAssetChangeKind};

    #[test]
    fn snapshot_json_roundtrips_from_raw_and_cli_wrapper_and_detects_tamper() {
        let mut stack = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert_file("textures/hero.png", b"base-hero".to_vec())
            .expect("insert base file");
        let mut mod_a = MemoryMount::new();
        mod_a
            .insert_file("textures/hero.png", b"mod-a-hero".to_vec())
            .expect("insert mod_a file");
        let mut mod_b = MemoryMount::new();
        mod_b
            .insert_file("textures/hero.png", b"mod-b-hero".to_vec())
            .expect("insert mod_b file");

        stack
            .mount("base", MOUNT_PRIORITY_BASE, Box::new(base))
            .expect("mount base");
        stack
            .mount_tier("mod:alpha", MountLayerTier::Mod(0), Box::new(mod_a))
            .expect("mount alpha");
        stack
            .mount_tier("mod:beta", MountLayerTier::Mod(1), Box::new(mod_b))
            .expect("mount beta");

        let snapshot = audit_virtual_mount_stack(&stack).expect("audit stack");
        let raw_json = snapshot.to_deterministic_json(true);
        assert!(raw_json.ends_with('\n'));
        assert!(!raw_json.contains('\r'));

        let parsed_raw =
            parse_mod_overlay_snapshot_json(&raw_json).expect("parse raw deterministic json");
        assert_eq!(parsed_raw, snapshot);

        let cli_report = ModOverlayAuditCliReport {
            snapshot: snapshot.clone(),
            fail_on_conflict: false,
            out_path: None,
        };
        let cli_json = cli_report.to_json_string();
        let parsed_cli =
            parse_mod_overlay_snapshot_json(&cli_json).expect("parse cli wrapper json");
        assert_eq!(parsed_cli, snapshot);

        let tampered = raw_json.replace("mod-b-hero", "tampered");
        let tampered_digest = raw_json.replace(
            &snapshot.audit_digest_hex(),
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert_eq!(tampered, raw_json);
        let err = parse_mod_overlay_snapshot_json(&tampered_digest)
            .expect_err("tampered audit digest must be rejected");
        assert!(err.contains("audit_digest_blake3 mismatch"), "err={err}");
    }

    #[test]
    fn overlay_asset_change_kind_owner_flip_gate_matches_contract() {
        let mut stack_before = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert_file("config/ui.ron", b"v1".to_vec())
            .expect("insert base");
        let mut mod_a = MemoryMount::new();
        mod_a
            .insert_file("config/ui.ron", b"alpha".to_vec())
            .expect("insert mod_a");
        stack_before
            .mount("base", MOUNT_PRIORITY_BASE, Box::new(base))
            .expect("mount base");
        stack_before
            .mount_tier("mod:alpha", MountLayerTier::Mod(0), Box::new(mod_a))
            .expect("mount alpha");

        let mut stack_after = VirtualMountStack::new();
        let mut base2 = MemoryMount::new();
        base2
            .insert_file("config/ui.ron", b"v1".to_vec())
            .expect("insert base2");
        let mut mod_b = MemoryMount::new();
        mod_b
            .insert_file("config/ui.ron", b"beta".to_vec())
            .expect("insert mod_b");
        stack_after
            .mount("base", MOUNT_PRIORITY_BASE, Box::new(base2))
            .expect("mount base2");
        stack_after
            .mount_tier("mod:beta", MountLayerTier::Mod(1), Box::new(mod_b))
            .expect("mount beta");

        let snap_before = audit_virtual_mount_stack(&stack_before).expect("before snap");
        let snap_after = audit_virtual_mount_stack(&stack_after).expect("after snap");
        let diff = diff_mod_stacks(&snap_before, &snap_after);
        assert_eq!(diff.owner_flips.len(), 1);
        assert_eq!(
            diff.owner_flips[0].kind,
            OverlayAssetChangeKind::OwnerFlippedAndContentChanged
        );

        let report_gated = ModOverlayDiffCliReport {
            diff: diff.clone(),
            fail_on_owner_flip: true,
            out_path: None,
        };
        assert!(!report_gated.gate_passed());
        assert_eq!(report_gated.exit_code(), EXIT_MOD_OVERLAY_OWNER_FLIP);

        let report_ungated = ModOverlayDiffCliReport {
            diff,
            fail_on_owner_flip: false,
            out_path: None,
        };
        assert!(report_ungated.gate_passed());
        assert_eq!(report_ungated.exit_code(), EXIT_OK);
    }
}
