use std::path::Path;

use unbound_engine_assets::{
    ModDiagnostic, ModIntegrityReport, ModManifest, ModSemVer, ModValidationOptions,
    validate_mod_manifest, verify_mod_directory,
};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{EXIT_MOD_INVALID, EXIT_MOD_TAMPERED, EXIT_OK, HubError};

pub const MOD_VALIDATE_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_VERIFY_JSON_SCHEMA_VERSION: u64 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModValidateCliReport {
    pub mod_dir: String,
    pub mod_id: String,
    pub name: String,
    pub version: String,
    pub manifest_sha256: String,
    pub capabilities: Vec<String>,
    pub declared_files: usize,
    pub entry_scripts: usize,
}

impl ModValidateCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let caps = if self.capabilities.is_empty() {
            String::from("(none)")
        } else {
            self.capabilities.join(",")
        };
        [
            format!("mod-validate: status=ok dir={}", self.mod_dir),
            format!("mod_id: {}", self.mod_id),
            format!("name: {}", self.name),
            format!("version: {}", self.version),
            format!("manifest_sha256: {}", self.manifest_sha256),
            format!("capabilities: {caps}"),
            format!("declared_files: {}", self.declared_files),
            format!("entry_scripts: {}", self.entry_scripts),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        let caps = self.capabilities.iter().map(JsonValue::string).collect();
        JsonValue::object([
            ("capabilities", JsonValue::Array(caps)),
            ("command", JsonValue::string("mod-validate")),
            ("declared_files", JsonValue::usize(self.declared_files)),
            ("diagnostics", JsonValue::Array(Vec::new())),
            ("entry_scripts", JsonValue::usize(self.entry_scripts)),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            ("manifest_sha256", JsonValue::string(&self.manifest_sha256)),
            ("mod_dir", JsonValue::string(&self.mod_dir)),
            ("mod_id", JsonValue::string(&self.mod_id)),
            ("name", JsonValue::string(&self.name)),
            (
                "schema_version",
                JsonValue::U64(MOD_VALIDATE_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("version", JsonValue::string(&self.version)),
        ])
        .to_pretty_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModVerifyCliReport {
    pub mod_dir: String,
    pub mod_id: String,
    pub version: String,
    pub integrity: ModIntegrityReport,
}

impl ModVerifyCliReport {
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        [
            format!("mod-verify: status=ok dir={}", self.mod_dir),
            format!("mod_id: {}", self.mod_id),
            format!("version: {}", self.version),
            format!("manifest_sha256: {}", self.integrity.manifest_sha256),
            format!("verified_files: {}", self.integrity.verified_files),
            format!("total_bytes: {}", self.integrity.total_bytes),
        ]
        .join("\n")
    }

    #[must_use]
    pub fn to_json_string(&self) -> String {
        JsonValue::object([
            ("command", JsonValue::string("mod-verify")),
            ("diagnostics", JsonValue::Array(Vec::new())),
            ("exit_code", JsonValue::U64(u64::from(EXIT_OK))),
            (
                "manifest_sha256",
                JsonValue::string(&self.integrity.manifest_sha256),
            ),
            ("mod_dir", JsonValue::string(&self.mod_dir)),
            ("mod_id", JsonValue::string(&self.mod_id)),
            (
                "schema_version",
                JsonValue::U64(MOD_VERIFY_JSON_SCHEMA_VERSION),
            ),
            ("status", JsonValue::string("ok")),
            ("total_bytes", JsonValue::U64(self.integrity.total_bytes)),
            (
                "verified_files",
                JsonValue::usize(self.integrity.verified_files),
            ),
            ("version", JsonValue::string(&self.version)),
        ])
        .to_pretty_string()
    }
}

pub fn validate_mod_dir_cli(
    mod_dir: &Path,
    options: &ModValidationOptions,
) -> Result<ModValidateCliReport, HubError> {
    let display_dir = normalize_display_path(mod_dir);
    let (manifest, manifest_sha256) = ModManifest::load_from_dir(mod_dir).map_err(|err| {
        HubError::ModInvalid {
            code: "MOD_MANIFEST_LOAD_FAILED",
            report: format!("mod-validate: status=failed dir={display_dir}\nerror: {err}"),
        }
    })?;
    let report = validate_mod_manifest(&manifest, options);
    if !report.is_ok() {
        return Err(HubError::ModInvalid {
            code: "MOD_MANIFEST_INVALID",
            report: format_plain_failure("mod-validate", &display_dir, &report.diagnostics),
        });
    }
    let capabilities = manifest
        .capabilities
        .iter()
        .map(|cap| cap.as_str().to_owned())
        .collect();
    Ok(ModValidateCliReport {
        mod_dir: display_dir,
        mod_id: manifest.id.as_str().to_owned(),
        name: manifest.name,
        version: manifest.version.to_string(),
        manifest_sha256,
        capabilities,
        declared_files: manifest.integrity.files.len(),
        entry_scripts: manifest.entry_scripts.len(),
    })
}

pub fn verify_mod_dir_cli(
    mod_dir: &Path,
    options: &ModValidationOptions,
) -> Result<ModVerifyCliReport, HubError> {
    let display_dir = normalize_display_path(mod_dir);
    let (manifest, manifest_sha256) = ModManifest::load_from_dir(mod_dir).map_err(|err| {
        HubError::ModInvalid {
            code: "MOD_MANIFEST_LOAD_FAILED",
            report: format!("mod-verify: status=failed dir={display_dir}\nerror: {err}"),
        }
    })?;
    let validation = validate_mod_manifest(&manifest, options);
    if !validation.is_ok() {
        return Err(HubError::ModInvalid {
            code: "MOD_MANIFEST_INVALID",
            report: format_plain_failure("mod-verify", &display_dir, &validation.diagnostics),
        });
    }
    let integrity = verify_mod_directory(mod_dir, &manifest, manifest_sha256).map_err(|err| {
        HubError::ModTampered {
            code: "MOD_VERIFY_IO_FAILED",
            report: format!("mod-verify: status=tampered dir={display_dir}\nerror: {err}"),
        }
    })?;
    if !integrity.is_ok() {
        return Err(HubError::ModTampered {
            code: "MOD_INTEGRITY_TAMPERED",
            report: format_plain_failure("mod-verify", &display_dir, &integrity.diagnostics),
        });
    }
    Ok(ModVerifyCliReport {
        mod_dir: display_dir,
        mod_id: manifest.id.as_str().to_owned(),
        version: manifest.version.to_string(),
        integrity,
    })
}

pub(crate) fn run_mod_validate(args: &[String]) -> Result<String, HubError> {
    let mut mod_dir: Option<&str> = None;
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
                "unknown flag `{arg}` for `mod-validate`"
            )));
        } else if mod_dir.is_none() {
            mod_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-validate`"
            )));
        }
    }

    let Some(dir) = mod_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-validate <mod_dir> [--engine-version <semver>] [--game-id <id>] [--game-version <semver>] [--json]",
        )));
    };

    let path = Path::new(dir);
    let display_dir = normalize_display_path(path);
    let (manifest, manifest_sha256) = match ModManifest::load_from_dir(path) {
        Ok(loaded) => loaded,
        Err(err) => {
            let report = if json_output {
                format_json_error_message(
                    "mod-validate",
                    MOD_VALIDATE_JSON_SCHEMA_VERSION,
                    EXIT_MOD_INVALID,
                    "MOD_MANIFEST_LOAD_FAILED",
                    &display_dir,
                    &err.to_string(),
                )
            } else {
                format!("mod-validate: status=failed dir={display_dir}\nerror: {err}")
            };
            return Err(HubError::ModInvalid {
                code: "MOD_MANIFEST_LOAD_FAILED",
                report,
            });
        }
    };

    let validation = validate_mod_manifest(&manifest, &options);
    if !validation.is_ok() {
        let report = if json_output {
            format_json_diagnostics_failure(
                "mod-validate",
                MOD_VALIDATE_JSON_SCHEMA_VERSION,
                EXIT_MOD_INVALID,
                "MOD_MANIFEST_INVALID",
                &display_dir,
                Some(manifest.id.as_str()),
                &validation.diagnostics,
            )
        } else {
            format_plain_failure("mod-validate", &display_dir, &validation.diagnostics)
        };
        return Err(HubError::ModInvalid {
            code: "MOD_MANIFEST_INVALID",
            report,
        });
    }

    let cli_report = ModValidateCliReport {
        mod_dir: display_dir,
        mod_id: manifest.id.as_str().to_owned(),
        name: manifest.name,
        version: manifest.version.to_string(),
        manifest_sha256,
        capabilities: manifest
            .capabilities
            .iter()
            .map(|cap| cap.as_str().to_owned())
            .collect(),
        declared_files: manifest.integrity.files.len(),
        entry_scripts: manifest.entry_scripts.len(),
    };

    if json_output {
        Ok(cli_report.to_json_string())
    } else {
        Ok(cli_report.to_plain_text())
    }
}

pub(crate) fn run_mod_verify(args: &[String]) -> Result<String, HubError> {
    let mut mod_dir: Option<&str> = None;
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
        } else if arg == "--json" {
            json_output = true;
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(HubError::InvalidArguments(format!(
                "unknown flag `{arg}` for `mod-verify`"
            )));
        } else if mod_dir.is_none() {
            mod_dir = Some(arg);
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unexpected positional argument `{arg}` for `mod-verify`"
            )));
        }
    }

    let Some(dir) = mod_dir else {
        return Err(HubError::InvalidArguments(String::from(
            "usage: unbound-engine-hub mod-verify <mod_dir> [--engine-version <semver>] [--json]",
        )));
    };

    let path = Path::new(dir);
    let display_dir = normalize_display_path(path);
    let (manifest, manifest_sha256) = match ModManifest::load_from_dir(path) {
        Ok(loaded) => loaded,
        Err(err) => {
            let report = if json_output {
                format_json_error_message(
                    "mod-verify",
                    MOD_VERIFY_JSON_SCHEMA_VERSION,
                    EXIT_MOD_INVALID,
                    "MOD_MANIFEST_LOAD_FAILED",
                    &display_dir,
                    &err.to_string(),
                )
            } else {
                format!("mod-verify: status=failed dir={display_dir}\nerror: {err}")
            };
            return Err(HubError::ModInvalid {
                code: "MOD_MANIFEST_LOAD_FAILED",
                report,
            });
        }
    };

    let validation = validate_mod_manifest(&manifest, &options);
    if !validation.is_ok() {
        let report = if json_output {
            format_json_diagnostics_failure(
                "mod-verify",
                MOD_VERIFY_JSON_SCHEMA_VERSION,
                EXIT_MOD_INVALID,
                "MOD_MANIFEST_INVALID",
                &display_dir,
                Some(manifest.id.as_str()),
                &validation.diagnostics,
            )
        } else {
            format_plain_failure("mod-verify", &display_dir, &validation.diagnostics)
        };
        return Err(HubError::ModInvalid {
            code: "MOD_MANIFEST_INVALID",
            report,
        });
    }

    let integrity = match verify_mod_directory(path, &manifest, manifest_sha256) {
        Ok(report) => report,
        Err(err) => {
            let report = if json_output {
                format_json_error_message(
                    "mod-verify",
                    MOD_VERIFY_JSON_SCHEMA_VERSION,
                    EXIT_MOD_TAMPERED,
                    "MOD_VERIFY_IO_FAILED",
                    &display_dir,
                    &err.to_string(),
                )
            } else {
                format!("mod-verify: status=tampered dir={display_dir}\nerror: {err}")
            };
            return Err(HubError::ModTampered {
                code: "MOD_VERIFY_IO_FAILED",
                report,
            });
        }
    };

    if !integrity.is_ok() {
        let report = if json_output {
            format_json_diagnostics_failure(
                "mod-verify",
                MOD_VERIFY_JSON_SCHEMA_VERSION,
                EXIT_MOD_TAMPERED,
                "MOD_INTEGRITY_TAMPERED",
                &display_dir,
                Some(manifest.id.as_str()),
                &integrity.diagnostics,
            )
        } else {
            format_plain_failure("mod-verify", &display_dir, &integrity.diagnostics)
        };
        return Err(HubError::ModTampered {
            code: "MOD_INTEGRITY_TAMPERED",
            report,
        });
    }

    let cli_report = ModVerifyCliReport {
        mod_dir: display_dir,
        mod_id: manifest.id.as_str().to_owned(),
        version: manifest.version.to_string(),
        integrity,
    };

    if json_output {
        Ok(cli_report.to_json_string())
    } else {
        Ok(cli_report.to_plain_text())
    }
}

fn parse_semver_flag(flag: &str, value: &str) -> Result<ModSemVer, HubError> {
    ModSemVer::parse(value)
        .map_err(|err| HubError::InvalidArguments(format!("invalid `{flag}` `{value}`: {err}")))
}

fn format_plain_failure(command: &str, mod_dir: &str, diagnostics: &[ModDiagnostic]) -> String {
    let mut lines = Vec::with_capacity(diagnostics.len() + 2);
    lines.push(format!("{command}: status=failed dir={mod_dir}"));
    lines.push(format!("diagnostics: {}", diagnostics.len()));
    for diag in diagnostics {
        lines.push(format!("  - {diag}"));
    }
    lines.join("\n")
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

fn format_json_diagnostics_failure(
    command: &str,
    schema_version: u64,
    exit_code: u8,
    error_code: &str,
    mod_dir: &str,
    mod_id: Option<&str>,
    diagnostics: &[ModDiagnostic],
) -> String {
    let items = diagnostics.iter().map(diagnostic_to_json).collect();
    JsonValue::object([
        ("command", JsonValue::string(command)),
        ("diagnostics", JsonValue::Array(items)),
        ("error_code", JsonValue::string(error_code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("mod_dir", JsonValue::string(mod_dir)),
        (
            "mod_id",
            match mod_id {
                Some(id) => JsonValue::string(id),
                None => JsonValue::Null,
            },
        ),
        ("schema_version", JsonValue::U64(schema_version)),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}

fn format_json_error_message(
    command: &str,
    schema_version: u64,
    exit_code: u8,
    error_code: &str,
    mod_dir: &str,
    message: &str,
) -> String {
    JsonValue::object([
        ("command", JsonValue::string(command)),
        ("error_code", JsonValue::string(error_code)),
        ("exit_code", JsonValue::U64(u64::from(exit_code))),
        ("message", JsonValue::string(message)),
        ("mod_dir", JsonValue::string(mod_dir)),
        ("schema_version", JsonValue::U64(schema_version)),
        ("status", JsonValue::string("failed")),
    ])
    .to_pretty_string()
}
