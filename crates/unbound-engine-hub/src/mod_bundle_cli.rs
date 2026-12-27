use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    MOD_BUNDLE_VERSION, ModBundleError, ModBundlePackOptions, ModBundleUnpackOptions,
    ModBundleVerificationReport, ModDiagnostic, ModManifest, ModSemVer, ModValidationOptions,
    pack_mod_bundle_from_dir, unpack_mod_bundle_to_dir, verify_mod_bundle, verify_mod_directory,
};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, EXIT_OK, HubError};

pub const MOD_PACK_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_BUNDLE_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_UNPACK_JSON_SCHEMA_VERSION: u64 = 1;

static UNPACK_STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModPackCliReport {
    pub mod_dir: String,
    pub bundle_file: String,
    pub bundle_version: u32,
    pub mod_id: String,
    pub mod_name: String,
    pub version: String,
    pub file_count: usize,
    pub total_payload_bytes: u64,
    pub total_bundle_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub content_sha256: String,
    pub content_blake3: String,
    pub bundle_sha256: String,
    pub bundle_blake3: String,
}

impl ModPackCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!(
                "mod-pack: status=ok dir={} out={}",
                self.mod_dir, self.bundle_file
            ),
            format!("bundle_version: {}", self.bundle_version),
            format!("mod_id: {}", self.mod_id),
            format!("mod_name: {}", self.mod_name),
            format!("version: {}", self.version),
            format!("file_count: {}", self.file_count),
            format!("total_payload_bytes: {}", self.total_payload_bytes),
            format!("total_bundle_bytes: {}", self.total_bundle_bytes),
            format!("manifest_sha256: {}", self.manifest_sha256),
            format!("manifest_blake3: {}", self.manifest_blake3),
            format!("content_sha256: {}", self.content_sha256),
            format!("content_blake3: {}", self.content_blake3),
            format!("bundle_sha256: {}", self.bundle_sha256),
            format!("bundle_blake3: {}", self.bundle_blake3),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("bundle_blake3", JsonValue::string(&self.bundle_blake3)),
            ("bundle_file", JsonValue::string(&self.bundle_file)),
            ("bundle_sha256", JsonValue::string(&self.bundle_sha256)),
            (
                "bundle_version",
                JsonValue::U64(u64::from(self.bundle_version)),
            ),
            ("command", JsonValue::string("mod-pack")),
            ("content_blake3", JsonValue::string(&self.content_blake3)),
            ("content_sha256", JsonValue::string(&self.content_sha256)),
            ("diagnostics", JsonValue::Array(Vec::new())),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("file_count", JsonValue::usize(self.file_count)),
            ("manifest_blake3", JsonValue::string(&self.manifest_blake3)),
            ("manifest_sha256", JsonValue::string(&self.manifest_sha256)),
            ("mod_dir", JsonValue::string(&self.mod_dir)),
            ("mod_id", JsonValue::string(&self.mod_id)),
            ("mod_name", JsonValue::string(&self.mod_name)),
            (
                "schema_version",
                JsonValue::U64(MOD_PACK_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            (
                "total_bundle_bytes",
                JsonValue::U64(self.total_bundle_bytes),
            ),
            (
                "total_payload_bytes",
                JsonValue::U64(self.total_payload_bytes),
            ),
            ("version", JsonValue::string(&self.version)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModBundleVerifyCliReport {
    pub bundle_file: String,
    pub bundle_version: u32,
    pub mod_id: String,
    pub version: String,
    pub verified_files: usize,
    pub total_payload_bytes: u64,
    pub total_bundle_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub content_sha256: String,
    pub content_blake3: String,
    pub bundle_sha256: String,
    pub bundle_blake3: String,
}

impl ModBundleVerifyCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!("mod-bundle-verify: status=ok bundle={}", self.bundle_file),
            format!("bundle_version: {}", self.bundle_version),
            format!("mod_id: {}", self.mod_id),
            format!("version: {}", self.version),
            format!("verified_files: {}", self.verified_files),
            format!("total_payload_bytes: {}", self.total_payload_bytes),
            format!("total_bundle_bytes: {}", self.total_bundle_bytes),
            format!("manifest_sha256: {}", self.manifest_sha256),
            format!("manifest_blake3: {}", self.manifest_blake3),
            format!("content_sha256: {}", self.content_sha256),
            format!("content_blake3: {}", self.content_blake3),
            format!("bundle_sha256: {}", self.bundle_sha256),
            format!("bundle_blake3: {}", self.bundle_blake3),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("bundle_blake3", JsonValue::string(&self.bundle_blake3)),
            ("bundle_file", JsonValue::string(&self.bundle_file)),
            ("bundle_sha256", JsonValue::string(&self.bundle_sha256)),
            (
                "bundle_version",
                JsonValue::U64(u64::from(self.bundle_version)),
            ),
            ("command", JsonValue::string("mod-bundle-verify")),
            ("content_blake3", JsonValue::string(&self.content_blake3)),
            ("content_sha256", JsonValue::string(&self.content_sha256)),
            ("diagnostics", JsonValue::Array(Vec::new())),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("manifest_blake3", JsonValue::string(&self.manifest_blake3)),
            ("manifest_sha256", JsonValue::string(&self.manifest_sha256)),
            ("mod_id", JsonValue::string(&self.mod_id)),
            (
                "schema_version",
                JsonValue::U64(MOD_BUNDLE_VERIFY_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            (
                "total_bundle_bytes",
                JsonValue::U64(self.total_bundle_bytes),
            ),
            (
                "total_payload_bytes",
                JsonValue::U64(self.total_payload_bytes),
            ),
            ("verified_files", JsonValue::usize(self.verified_files)),
            ("version", JsonValue::string(&self.version)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModUnpackCliReport {
    pub bundle_file: String,
    pub target_dir: String,
    pub bundle_version: u32,
    pub mod_id: String,
    pub version: String,
    pub verified_files: usize,
    pub total_payload_bytes: u64,
    pub total_bundle_bytes: u64,
    pub manifest_sha256: String,
    pub manifest_blake3: String,
    pub content_sha256: String,
    pub content_blake3: String,
    pub bundle_sha256: String,
    pub bundle_blake3: String,
    pub post_unpack_verified: bool,
}

impl ModUnpackCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!(
                "mod-unpack: status=ok bundle={} out={}",
                self.bundle_file, self.target_dir
            ),
            format!("bundle_version: {}", self.bundle_version),
            format!("mod_id: {}", self.mod_id),
            format!("version: {}", self.version),
            format!("verified_files: {}", self.verified_files),
            format!("total_payload_bytes: {}", self.total_payload_bytes),
            format!("total_bundle_bytes: {}", self.total_bundle_bytes),
            format!("manifest_sha256: {}", self.manifest_sha256),
            format!("manifest_blake3: {}", self.manifest_blake3),
            format!("content_sha256: {}", self.content_sha256),
            format!("content_blake3: {}", self.content_blake3),
            format!("bundle_sha256: {}", self.bundle_sha256),
            format!("bundle_blake3: {}", self.bundle_blake3),
            format!("post_unpack_verified: {}", self.post_unpack_verified),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("bundle_blake3", JsonValue::string(&self.bundle_blake3)),
            ("bundle_file", JsonValue::string(&self.bundle_file)),
            ("bundle_sha256", JsonValue::string(&self.bundle_sha256)),
            (
                "bundle_version",
                JsonValue::U64(u64::from(self.bundle_version)),
            ),
            ("command", JsonValue::string("mod-unpack")),
            ("content_blake3", JsonValue::string(&self.content_blake3)),
            ("content_sha256", JsonValue::string(&self.content_sha256)),
            ("diagnostics", JsonValue::Array(Vec::new())),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("manifest_blake3", JsonValue::string(&self.manifest_blake3)),
            ("manifest_sha256", JsonValue::string(&self.manifest_sha256)),
            ("mod_id", JsonValue::string(&self.mod_id)),
            (
                "post_unpack_verified",
                JsonValue::Bool(self.post_unpack_verified),
            ),
            (
                "schema_version",
                JsonValue::U64(MOD_UNPACK_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("target_dir", JsonValue::string(&self.target_dir)),
            (
                "total_bundle_bytes",
                JsonValue::U64(self.total_bundle_bytes),
            ),
            (
                "total_payload_bytes",
                JsonValue::U64(self.total_payload_bytes),
            ),
            ("verified_files", JsonValue::usize(self.verified_files)),
            ("version", JsonValue::string(&self.version)),
        ])
        .to_pretty_string()
    }
}

pub fn pack_mod_bundle_cli(
    mod_dir: &Path,
    out_file: &Path,
    options: &ModBundlePackOptions,
) -> Result<ModPackCliReport, HubError> {
    pack_mod_bundle_inner(mod_dir, out_file, options, false)
}

pub fn verify_mod_bundle_cli(
    bundle_file: &Path,
    options: &ModValidationOptions,
) -> Result<ModBundleVerifyCliReport, HubError> {
    verify_mod_bundle_inner(bundle_file, options, false)
}

pub fn unpack_mod_bundle_cli(
    bundle_file: &Path,
    target_dir: &Path,
    options: &ModBundleUnpackOptions,
) -> Result<ModUnpackCliReport, HubError> {
    unpack_mod_bundle_inner(bundle_file, target_dir, options, false)
}

pub(crate) fn run_mod_pack(args: &[String]) -> Result<String, HubError> {
    let mut mod_dir: Option<&str> = None;
    let mut out_file: Option<&str> = None;
    let mut options = ModBundlePackOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            out_file = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_file = Some(value);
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
        } else if arg == "--require-blake3" {
            options.require_manifest_blake3 = true;
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-pack`"
            )));
        } else if mod_dir.is_none() {
            mod_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-pack`"
            )));
        }
    }

    let (Some(dir), Some(out)) = (mod_dir, out_file) else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-pack <mod_dir> --out <bundle_file> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--require-blake3] [--json]",
        )));
    };

    let report = pack_mod_bundle_inner(Path::new(dir), Path::new(out), &options, json_output)?;
    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

pub(crate) fn run_mod_bundle_verify(args: &[String]) -> Result<String, HubError> {
    let mut bundle_file: Option<&str> = None;
    let mut options = ModValidationOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--engine-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--engine-version`",
                )));
            };
            options.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--engine-version=") {
            options.engine_version = Some(parse_semver_flag("--engine-version", value)?);
            idx += 1;
        } else if arg == "--game-id" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-id`",
                )));
            };
            options.game_id = Some(value.to_owned());
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-id=") {
            options.game_id = Some(value.to_owned());
            idx += 1;
        } else if arg == "--game-version" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--game-version`",
                )));
            };
            options.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--game-version=") {
            options.game_version = Some(parse_semver_flag("--game-version", value)?);
            idx += 1;
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-bundle-verify`"
            )));
        } else if bundle_file.is_none() {
            bundle_file = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-bundle-verify`"
            )));
        }
    }

    let Some(bundle) = bundle_file else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-bundle-verify <bundle_file> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        )));
    };

    let report = verify_mod_bundle_inner(Path::new(bundle), &options, json_output)?;
    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

pub(crate) fn run_mod_unpack(args: &[String]) -> Result<String, HubError> {
    let mut bundle_file: Option<&str> = None;
    let mut target_dir: Option<&str> = None;
    let mut options = ModBundleUnpackOptions::default();
    let mut json_output = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--out" {
            let Some(value) = args.get(idx + 1).map(String::as_str) else {
                return Err(HubError::InvalidArguments(String::from(
                    "missing value for `--out`",
                )));
            };
            target_dir = Some(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            target_dir = Some(value);
            idx += 1;
        } else if arg == "--overwrite" {
            options.allow_overwrite = true;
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
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-unpack`"
            )));
        } else if bundle_file.is_none() {
            bundle_file = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-unpack`"
            )));
        }
    }

    let (Some(bundle), Some(out)) = (bundle_file, target_dir) else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-unpack <bundle_file> --out <target_dir> [--overwrite] [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        )));
    };

    let report = unpack_mod_bundle_inner(Path::new(bundle), Path::new(out), &options, json_output)?;
    if json_output {
        Ok(report.to_json_string())
    } else {
        Ok(report.to_plain_text())
    }
}

fn pack_mod_bundle_inner(
    mod_dir: &Path,
    out_file: &Path,
    options: &ModBundlePackOptions,
    json_output: bool,
) -> Result<ModPackCliReport, HubError> {
    let display_dir = normalize_display_path(mod_dir);
    let display_out = normalize_display_path(out_file);

    let bundle = pack_mod_bundle_from_dir(mod_dir, options).map_err(|err| {
        map_bundle_error(
            "mod-pack",
            MOD_PACK_JSON_SCHEMA_VERSION,
            &display_dir,
            Some(&display_out),
            &err,
            json_output,
        )
    })?;

    bundle.write_to_file(out_file).map_err(|err| {
        map_bundle_error(
            "mod-pack",
            MOD_PACK_JSON_SCHEMA_VERSION,
            &display_dir,
            Some(&display_out),
            &err,
            json_output,
        )
    })?;

    let manifest = ModManifest::from_ron_str(&bundle.index.manifest_ron).map_err(|err| {
        let bundle_err = ModBundleError::Asset(err);
        map_bundle_error(
            "mod-pack",
            MOD_PACK_JSON_SCHEMA_VERSION,
            &display_dir,
            Some(&display_out),
            &bundle_err,
            json_output,
        )
    })?;

    Ok(ModPackCliReport {
        mod_dir: display_dir,
        bundle_file: display_out,
        bundle_version: bundle.index.bundle_version,
        mod_id: manifest.id.as_str().to_owned(),
        mod_name: manifest.name,
        version: manifest.version.to_string(),
        file_count: bundle.index.entries.len(),
        total_payload_bytes: bundle.payload_section.len() as u64,
        total_bundle_bytes: bundle.len() as u64,
        manifest_sha256: bundle.index.manifest_sha256,
        manifest_blake3: bundle.index.manifest_blake3,
        content_sha256: bundle.index.content_sha256,
        content_blake3: bundle.index.content_blake3,
        bundle_sha256: bundle.bundle_sha256,
        bundle_blake3: bundle.bundle_blake3,
    })
}

fn verify_mod_bundle_inner(
    bundle_file: &Path,
    options: &ModValidationOptions,
    json_output: bool,
) -> Result<ModBundleVerifyCliReport, HubError> {
    let display_bundle = normalize_display_path(bundle_file);
    let bytes = read_bundle_bytes(bundle_file).map_err(|err| {
        map_bundle_error(
            "mod-bundle-verify",
            MOD_BUNDLE_VERIFY_JSON_SCHEMA_VERSION,
            &display_bundle,
            None,
            &err,
            json_output,
        )
    })?;

    let verified = verify_mod_bundle(&bytes, options).map_err(|err| {
        map_bundle_error(
            "mod-bundle-verify",
            MOD_BUNDLE_VERIFY_JSON_SCHEMA_VERSION,
            &display_bundle,
            None,
            &err,
            json_output,
        )
    })?;

    Ok(ModBundleVerifyCliReport {
        bundle_file: display_bundle,
        bundle_version: MOD_BUNDLE_VERSION,
        mod_id: verified.mod_id.as_str().to_owned(),
        version: verified.mod_version.to_string(),
        verified_files: verified.verified_files,
        total_payload_bytes: verified.total_payload_bytes,
        total_bundle_bytes: bytes.len() as u64,
        manifest_sha256: verified.manifest_sha256,
        manifest_blake3: verified.manifest_blake3,
        content_sha256: verified.content_sha256,
        content_blake3: verified.content_blake3,
        bundle_sha256: verified.bundle_sha256,
        bundle_blake3: verified.bundle_blake3,
    })
}

fn unpack_mod_bundle_inner(
    bundle_file: &Path,
    target_dir: &Path,
    options: &ModBundleUnpackOptions,
    json_output: bool,
) -> Result<ModUnpackCliReport, HubError> {
    let display_bundle = normalize_display_path(bundle_file);
    let display_target = normalize_display_path(target_dir);

    let bytes = read_bundle_bytes(bundle_file).map_err(|err| {
        map_bundle_error(
            "mod-unpack",
            MOD_UNPACK_JSON_SCHEMA_VERSION,
            &display_bundle,
            Some(&display_target),
            &err,
            json_output,
        )
    })?;

    // Full verification in memory BEFORE inspecting or touching target_dir.
    let verified = verify_mod_bundle(&bytes, &options.validation).map_err(|err| {
        map_bundle_error(
            "mod-unpack",
            MOD_UNPACK_JSON_SCHEMA_VERSION,
            &display_bundle,
            Some(&display_target),
            &err,
            json_output,
        )
    })?;

    let target_exists = match fs::symlink_metadata(target_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                let err = ModBundleError::SymlinkRejected {
                    path: target_dir.display().to_string(),
                };
                return Err(map_bundle_error(
                    "mod-unpack",
                    MOD_UNPACK_JSON_SCHEMA_VERSION,
                    &display_bundle,
                    Some(&display_target),
                    &err,
                    json_output,
                ));
            }
            if !meta.is_dir() {
                let err = ModBundleError::Io {
                    path: target_dir.display().to_string(),
                    message: String::from("unpack target path exists and is not a directory"),
                };
                return Err(map_bundle_error(
                    "mod-unpack",
                    MOD_UNPACK_JSON_SCHEMA_VERSION,
                    &display_bundle,
                    Some(&display_target),
                    &err,
                    json_output,
                ));
            }
            if !options.allow_overwrite {
                let mut entries = fs::read_dir(target_dir).map_err(|io_err| {
                    let err = ModBundleError::Io {
                        path: target_dir.display().to_string(),
                        message: io_err.to_string(),
                    };
                    map_bundle_error(
                        "mod-unpack",
                        MOD_UNPACK_JSON_SCHEMA_VERSION,
                        &display_bundle,
                        Some(&display_target),
                        &err,
                        json_output,
                    )
                })?;
                if entries.next().is_some() {
                    let err = ModBundleError::TargetDirectoryNotEmpty {
                        path: target_dir.display().to_string(),
                    };
                    return Err(map_bundle_error(
                        "mod-unpack",
                        MOD_UNPACK_JSON_SCHEMA_VERSION,
                        &display_bundle,
                        Some(&display_target),
                        &err,
                        json_output,
                    ));
                }
            }
            true
        }
        Err(_) => false,
    };

    if target_exists {
        unpack_mod_bundle_to_dir(&bytes, target_dir, options).map_err(|err| {
            map_bundle_error(
                "mod-unpack",
                MOD_UNPACK_JSON_SCHEMA_VERSION,
                &display_bundle,
                Some(&display_target),
                &err,
                json_output,
            )
        })?;
        post_verify_unpacked_directory(
            target_dir,
            &verified,
            &display_bundle,
            &display_target,
            json_output,
        )?;
    } else {
        let staging_dir = create_sibling_staging_dir(target_dir).map_err(|err| {
            map_bundle_error(
                "mod-unpack",
                MOD_UNPACK_JSON_SCHEMA_VERSION,
                &display_bundle,
                Some(&display_target),
                &err,
                json_output,
            )
        })?;

        let staging_opts = ModBundleUnpackOptions {
            validation: options.validation.clone(),
            allow_overwrite: false,
        };
        if let Err(err) = unpack_mod_bundle_to_dir(&bytes, &staging_dir, &staging_opts) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(map_bundle_error(
                "mod-unpack",
                MOD_UNPACK_JSON_SCHEMA_VERSION,
                &display_bundle,
                Some(&display_target),
                &err,
                json_output,
            ));
        }

        if let Err(err) = post_verify_unpacked_directory(
            &staging_dir,
            &verified,
            &display_bundle,
            &display_target,
            json_output,
        ) {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        if let Err(io_err) = fs::rename(&staging_dir, target_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            let err = ModBundleError::Io {
                path: target_dir.display().to_string(),
                message: format!("failed to atomically move unpacked mod into place: {io_err}"),
            };
            return Err(map_bundle_error(
                "mod-unpack",
                MOD_UNPACK_JSON_SCHEMA_VERSION,
                &display_bundle,
                Some(&display_target),
                &err,
                json_output,
            ));
        }
    }

    Ok(ModUnpackCliReport {
        bundle_file: display_bundle,
        target_dir: display_target,
        bundle_version: MOD_BUNDLE_VERSION,
        mod_id: verified.mod_id.as_str().to_owned(),
        version: verified.mod_version.to_string(),
        verified_files: verified.verified_files,
        total_payload_bytes: verified.total_payload_bytes,
        total_bundle_bytes: bytes.len() as u64,
        manifest_sha256: verified.manifest_sha256,
        manifest_blake3: verified.manifest_blake3,
        content_sha256: verified.content_sha256,
        content_blake3: verified.content_blake3,
        bundle_sha256: verified.bundle_sha256,
        bundle_blake3: verified.bundle_blake3,
        post_unpack_verified: true,
    })
}

fn create_sibling_staging_dir(target_dir: &Path) -> Result<PathBuf, ModBundleError> {
    let parent = match target_dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => {
            fs::create_dir_all(p).map_err(|err| ModBundleError::Io {
                path: p.display().to_string(),
                message: err.to_string(),
            })?;
            p
        }
        _ => Path::new("."),
    };
    let seq = UNPACK_STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let staging = parent.join(format!(".unbound_mod_unpack_tmp_{pid}_{seq}"));
    if staging.exists() {
        let _ = fs::remove_dir_all(&staging);
    }
    Ok(staging)
}

fn post_verify_unpacked_directory(
    dir: &Path,
    expected: &ModBundleVerificationReport,
    display_bundle: &str,
    display_target: &str,
    json_output: bool,
) -> Result<(), HubError> {
    let (manifest, manifest_sha256) = ModManifest::load_from_dir(dir).map_err(|err| {
        format_post_unpack_tampered_error(
            display_bundle,
            display_target,
            &format!("post-unpack manifest load failed: {err}"),
            &[],
            json_output,
        )
    })?;

    if manifest_sha256 != expected.manifest_sha256 {
        return Err(format_post_unpack_tampered_error(
            display_bundle,
            display_target,
            &format!(
                "post-unpack manifest SHA-256 mismatch: expected `{}`, actual `{manifest_sha256}`",
                expected.manifest_sha256
            ),
            &[],
            json_output,
        ));
    }

    let integrity = verify_mod_directory(dir, &manifest, manifest_sha256).map_err(|err| {
        format_post_unpack_tampered_error(
            display_bundle,
            display_target,
            &format!("post-unpack directory verification I/O error: {err}"),
            &[],
            json_output,
        )
    })?;

    if !integrity.is_ok() {
        return Err(format_post_unpack_tampered_error(
            display_bundle,
            display_target,
            "post-unpack directory integrity verification failed",
            &integrity.diagnostics,
            json_output,
        ));
    }

    if integrity.verified_files != expected.verified_files
        || integrity.total_bytes != expected.total_payload_bytes
    {
        return Err(format_post_unpack_tampered_error(
            display_bundle,
            display_target,
            &format!(
                "post-unpack summary mismatch: expected {} files / {} bytes, found {} files / {} bytes",
                expected.verified_files,
                expected.total_payload_bytes,
                integrity.verified_files,
                integrity.total_bytes
            ),
            &[],
            json_output,
        ));
    }

    Ok(())
}

fn format_post_unpack_tampered_error(
    display_bundle: &str,
    display_target: &str,
    message: &str,
    diagnostics: &[ModDiagnostic],
    json_output: bool,
) -> HubError {
    let code = "MOD_UNPACK_POST_VERIFY_FAILED";
    let report = if json_output {
        let items = diagnostics.iter().map(diagnostic_to_json).collect();
        JsonValue::object([
            ("bundle_file", JsonValue::string(display_bundle)),
            ("command", JsonValue::string("mod-unpack")),
            ("diagnostics", JsonValue::Array(items)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_MOD_TAMPERED))),
            ("message", JsonValue::string(message)),
            (
                "schema_version",
                JsonValue::U64(MOD_UNPACK_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("failed")),
            ("target_dir", JsonValue::string(display_target)),
        ])
        .to_pretty_string()
    } else {
        let mut lines = vec![
            format!("mod-unpack: status=failed bundle={display_bundle} out={display_target}"),
            format!("error_code: {code}"),
            format!("error: {message}"),
        ];
        for diag in diagnostics {
            lines.push(format!("  - {diag}"));
        }
        lines.join("\n")
    };
    HubError::ModTampered { code, report }
}

fn read_bundle_bytes(path: &Path) -> Result<Vec<u8>, ModBundleError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(ModBundleError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    fs::read(path).map_err(|err| ModBundleError::Io {
        path: path.display().to_string(),
        message: err.to_string(),
    })
}

fn classify_mod_bundle_error(err: &ModBundleError) -> (bool, &'static str) {
    match err {
        ModBundleError::InvalidMagic { .. } => (true, "MOD_BUNDLE_INVALID_MAGIC"),
        ModBundleError::TruncatedBundle { .. } => (true, "MOD_BUNDLE_TRUNCATED"),
        ModBundleError::LengthMismatch { .. } => (true, "MOD_BUNDLE_LENGTH_MISMATCH"),
        ModBundleError::IndexCrcMismatch { .. } => (true, "MOD_BUNDLE_INDEX_CRC_MISMATCH"),
        ModBundleError::BundleChecksumMismatch { .. } => (true, "MOD_BUNDLE_CHECKSUM_MISMATCH"),
        ModBundleError::ManifestDigestMismatch { .. } => {
            (true, "MOD_BUNDLE_MANIFEST_DIGEST_MISMATCH")
        }
        ModBundleError::NonCanonicalEntryOrder { .. } => (true, "MOD_BUNDLE_NON_CANONICAL_ORDER"),
        ModBundleError::EntryOutOfBounds { .. } => (true, "MOD_BUNDLE_ENTRY_OUT_OF_BOUNDS"),
        ModBundleError::NonContiguousPayload { .. } => (true, "MOD_BUNDLE_NON_CONTIGUOUS_PAYLOAD"),
        ModBundleError::MissingDeclaredFile { .. } => (true, "MOD_BUNDLE_MISSING_DECLARED_FILE"),
        ModBundleError::UndeclaredFile { .. } => (true, "MOD_BUNDLE_UNDECLARED_FILE"),
        ModBundleError::FileSizeMismatch { .. } => (true, "MOD_BUNDLE_FILE_SIZE_MISMATCH"),
        ModBundleError::FileCrcMismatch { .. } => (true, "MOD_BUNDLE_FILE_CRC_MISMATCH"),
        ModBundleError::FileSha256Mismatch { .. } => (true, "MOD_BUNDLE_FILE_SHA256_MISMATCH"),
        ModBundleError::FileBlake3Mismatch { .. } => (true, "MOD_BUNDLE_FILE_BLAKE3_MISMATCH"),
        ModBundleError::ContentDigestMismatch { .. } => {
            (true, "MOD_BUNDLE_CONTENT_DIGEST_MISMATCH")
        }
        ModBundleError::BundleSha256Mismatch { .. } => (true, "MOD_BUNDLE_SHA256_MISMATCH"),
        ModBundleError::Io { .. } => (false, "MOD_BUNDLE_IO_FAILED"),
        ModBundleError::UnsupportedVersion { .. } => (false, "MOD_BUNDLE_UNSUPPORTED_VERSION"),
        ModBundleError::UnsupportedFlags { .. } => (false, "MOD_BUNDLE_UNSUPPORTED_FLAGS"),
        ModBundleError::IndexTooLarge { .. } => (false, "MOD_BUNDLE_INDEX_TOO_LARGE"),
        ModBundleError::TooManyEntries { .. } => (false, "MOD_BUNDLE_TOO_MANY_ENTRIES"),
        ModBundleError::IndexSerialize { .. } => (false, "MOD_BUNDLE_INDEX_SERIALIZE_FAILED"),
        ModBundleError::IndexDeserialize { .. } => (false, "MOD_BUNDLE_INDEX_DESERIALIZE_FAILED"),
        ModBundleError::InvalidManifest { .. } => (false, "MOD_MANIFEST_INVALID"),
        ModBundleError::InvalidPath { .. } => (false, "MOD_BUNDLE_INVALID_PATH"),
        ModBundleError::DuplicatePath { .. } => (false, "MOD_BUNDLE_DUPLICATE_PATH"),
        ModBundleError::SelfReferencingManifest { .. } => {
            (false, "MOD_BUNDLE_SELF_REFERENCING_MANIFEST")
        }
        ModBundleError::ReservedNamespaceViolation { .. } => {
            (false, "MOD_BUNDLE_RESERVED_NAMESPACE")
        }
        ModBundleError::TargetDirectoryNotEmpty { .. } => (false, "MOD_BUNDLE_TARGET_NOT_EMPTY"),
        ModBundleError::SymlinkRejected { .. } => (false, "MOD_BUNDLE_SYMLINK_REJECTED"),
        ModBundleError::Asset(_) => (false, "MOD_MANIFEST_LOAD_FAILED"),
    }
}

fn map_bundle_error(
    command: &str,
    schema_version: u64,
    primary_path: &str,
    secondary_path: Option<&str>,
    err: &ModBundleError,
    json_output: bool,
) -> HubError {
    let (is_tampered, code) = classify_mod_bundle_error(err);
    let exit_code = if is_tampered {
        EXIT_MOD_TAMPERED
    } else {
        EXIT_MOD_INVALID
    };
    let message = err.to_string();

    let (mod_id, diagnostics): (Option<&str>, &[ModDiagnostic]) = match err {
        ModBundleError::InvalidManifest {
            mod_id,
            diagnostics,
        } => (Some(mod_id.as_str()), diagnostics.as_slice()),
        _ => (None, &[]),
    };

    let report = if json_output {
        let diag_items = diagnostics.iter().map(diagnostic_to_json).collect();
        let mut entries: Vec<(&str, JsonValue)> = vec![
            ("command", JsonValue::string(command)),
            ("diagnostics", JsonValue::Array(diag_items)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(&message)),
            (
                "mod_id",
                match mod_id {
                    Some(id) => JsonValue::string(id),
                    None => JsonValue::Null,
                },
            ),
            ("schema_version", JsonValue::U64(schema_version)),
            ("status", JsonValue::string("failed")),
        ];
        match command {
            "mod-pack" => {
                entries.push(("mod_dir", JsonValue::string(primary_path)));
                if let Some(out) = secondary_path {
                    entries.push(("bundle_file", JsonValue::string(out)));
                }
            }
            "mod-unpack" => {
                entries.push(("bundle_file", JsonValue::string(primary_path)));
                if let Some(out) = secondary_path {
                    entries.push(("target_dir", JsonValue::string(out)));
                }
            }
            _ => {
                entries.push(("bundle_file", JsonValue::string(primary_path)));
            }
        }
        JsonValue::object(entries).to_pretty_string()
    } else {
        let header = match (command, secondary_path) {
            ("mod-pack", Some(out)) => {
                format!("mod-pack: status=failed dir={primary_path} out={out}")
            }
            ("mod-unpack", Some(out)) => {
                format!("mod-unpack: status=failed bundle={primary_path} out={out}")
            }
            _ => format!("{command}: status=failed bundle={primary_path}"),
        };
        let mut lines = vec![
            header,
            format!("error_code: {code}"),
            format!("error: {message}"),
        ];
        if !diagnostics.is_empty() {
            lines.push(format!("diagnostics: {}", diagnostics.len()));
            for diag in diagnostics {
                lines.push(format!("  - {diag}"));
            }
        }
        lines.join("\n")
    };

    if is_tampered {
        HubError::ModTampered { code, report }
    } else {
        HubError::ModInvalid { code, report }
    }
}

fn parse_semver_flag(flag: &str, value: &str) -> Result<ModSemVer, HubError> {
    ModSemVer::parse(value)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` `{value}`: {err}")))
}

fn diagnostic_to_json(diag: &ModDiagnostic) -> JsonValue {
    JsonValue::object([
        ("code", JsonValue::string(diag.code.as_str())),
        ("message", JsonValue::string(&diag.message)),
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
                Some(path) => JsonValue::string(path),
                None => JsonValue::Null,
            },
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_classification_maps_tampering_and_invalid_without_overlap() {
        let tampered = ModBundleError::BundleChecksumMismatch {
            expected: String::from("aa"),
            actual: String::from("bb"),
        };
        let (is_tampered, code) = classify_mod_bundle_error(&tampered);
        assert!(is_tampered);
        assert_eq!(code, "MOD_BUNDLE_CHECKSUM_MISMATCH");

        let non_canonical = ModBundleError::NonCanonicalEntryOrder {
            previous: String::from("z.ron"),
            current: String::from("a.ron"),
        };
        let (is_tampered, code) = classify_mod_bundle_error(&non_canonical);
        assert!(is_tampered);
        assert_eq!(code, "MOD_BUNDLE_NON_CANONICAL_ORDER");

        let invalid_path = ModBundleError::InvalidPath {
            path: String::from("../escape"),
            message: String::from("parent traversal"),
        };
        let (is_tampered, code) = classify_mod_bundle_error(&invalid_path);
        assert!(!is_tampered);
        assert_eq!(code, "MOD_BUNDLE_INVALID_PATH");

        let invalid_manifest = ModBundleError::InvalidManifest {
            mod_id: String::from("bad.mod"),
            diagnostics: Vec::new(),
        };
        let (is_tampered, code) = classify_mod_bundle_error(&invalid_manifest);
        assert!(!is_tampered);
        assert_eq!(code, "MOD_MANIFEST_INVALID");
    }

    #[test]
    fn cli_arg_validation_rejects_missing_required_flags() {
        let pack_err = run_mod_pack(&[String::from("some_dir")])
            .expect_err("mod-pack without --out must fail");
        assert!(matches!(pack_err, HubError::InvalidArguments(_)));

        let verify_err =
            run_mod_bundle_verify(&[]).expect_err("mod-bundle-verify without path must fail");
        assert!(matches!(verify_err, HubError::InvalidArguments(_)));

        let unpack_err = run_mod_unpack(&[String::from("mod.ubmb")])
            .expect_err("mod-unpack without --out must fail");
        assert!(matches!(unpack_err, HubError::InvalidArguments(_)));
    }
}
