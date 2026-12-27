use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    MAX_MOD_DELTA_BYTES, ModDeltaEntry, ModDeltaError, ModDeltaManifest, ModDeltaPlan,
    ModDeltaStats, ModDeltaVerificationReport, ModSemVer, apply_mod_delta_cloned, plan_mod_delta,
    verify_mod_delta,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::JsonValue;
use crate::{
    EXIT_IO, EXIT_MOD_DELTA_BUNDLE_CHANGES, EXIT_MOD_DELTA_BUNDLE_FAILED,
    EXIT_MOD_DELTA_BUNDLE_REJECTED, EXIT_OK, HubError,
};

pub const MOD_DELTA_BUNDLE_PLAN_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_DELTA_BUNDLE_VERIFY_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_DELTA_BUNDLE_APPLY_CLI_JSON_SCHEMA_VERSION: u64 = 1;

pub const MOD_DELTA_BUNDLE_PLAN_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-delta-bundle-plan-cli:v1\0";
pub const MOD_DELTA_BUNDLE_VERIFY_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-delta-bundle-verify-cli:v1\0";
pub const MOD_DELTA_BUNDLE_APPLY_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-delta-bundle-apply-cli:v1\0";

pub const MAX_MOD_DELTA_BUNDLE_CLI_FILE_BYTES: u64 = MAX_MOD_DELTA_BYTES as u64;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModDeltaBundleOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModDeltaBundleOutputFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "invalid output format `{other}` (expected `text`, `json`, or `ron`)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModDeltaBundleArtifactFormat {
    #[default]
    Auto,
    Ron,
    Json,
}

impl ModDeltaBundleArtifactFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Ron => "ron",
            Self::Json => "json",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "auto" => Ok(Self::Auto),
            "ron" => Ok(Self::Ron),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid artifact format `{other}` (expected `auto`, `ron`, or `json`)"
            )),
        }
    }

    #[must_use]
    pub fn resolve_for_path(self, path: &Path) -> Self {
        match self {
            Self::Auto => {
                let is_json = path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));
                if is_json { Self::Json } else { Self::Ron }
            }
            other => other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModDeltaBundlePlanCliOptions {
    pub base_manifest_path: PathBuf,
    pub target_manifest_path: PathBuf,
    pub bundle_out_path: Option<PathBuf>,
    pub bundle_format: ModDeltaBundleArtifactFormat,
    pub format: ModDeltaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_changes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModDeltaBundleVerifyCliOptions {
    pub base_manifest_path: PathBuf,
    pub bundle_path: PathBuf,
    pub format: ModDeltaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModDeltaBundleApplyCliOptions {
    pub base_manifest_path: PathBuf,
    pub bundle_path: PathBuf,
    pub manifest_out_path: Option<PathBuf>,
    pub manifest_format: ModDeltaBundleArtifactFormat,
    pub format: ModDeltaBundleOutputFormat,
    pub out_path: Option<PathBuf>,
    pub fail_on_changes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDeltaBundlePlanCliReport {
    pub schema_version: u64,
    pub plan: ModDeltaPlan,
    pub has_changes: bool,
    pub fail_on_changes: bool,
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModDeltaBundlePlanCliReport {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        !self.has_changes
    }

    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.fail_on_changes && self.has_changes {
            EXIT_MOD_DELTA_BUNDLE_CHANGES
        } else {
            EXIT_OK
        }
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        let mut out = String::with_capacity(256 + self.plan.entries.len() * 128);
        let _ = write!(
            out,
            "mod-delta-bundle plan: status={status} exit_code={} mod_id={} base_version={} target_version={} has_changes={} added={} modified={} removed={} unchanged={} patch_payload_bytes={} net_byte_delta={} base_digest_blake3={} target_digest_blake3={} plan_digest_blake3={} report_digest_blake3={}",
            self.exit_code(),
            self.plan.mod_id,
            self.plan.base_version,
            self.plan.target_version,
            self.has_changes,
            self.plan.stats.added_count,
            self.plan.stats.modified_count,
            self.plan.stats.removed_count,
            self.plan.stats.unchanged_count,
            self.plan.stats.patch_payload_bytes,
            self.plan.stats.net_byte_delta,
            self.plan.base_manifest_digest_hex(),
            self.plan.target_manifest_digest_hex(),
            self.plan.plan_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for entry in &self.plan.entries {
            let base_hex = entry
                .base_blake3
                .as_ref()
                .map_or_else(|| String::from("-"), hash_to_hex);
            let target_hex = entry
                .target_blake3
                .as_ref()
                .map_or_else(|| String::from("-"), hash_to_hex);
            let _ = write!(
                out,
                "\n  - [{}] path={} base_len={} target_len={} base_blake3={base_hex} target_blake3={target_hex}",
                entry.op.as_str(),
                entry.virtual_path,
                format_opt_u64_dash(entry.base_byte_len),
                format_opt_u64_dash(entry.target_byte_len),
            );
        }
        out
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        let error_code = if self.exit_code() == EXIT_OK {
            JsonValue::Null
        } else {
            JsonValue::string("MOD_DELTA_BUNDLE_CHANGES_DETECTED")
        };
        let entries_json: Vec<JsonValue> =
            self.plan.entries.iter().map(delta_entry_to_json).collect();

        JsonValue::object([
            (
                "base_manifest_digest_blake3",
                JsonValue::string(self.plan.base_manifest_digest_hex()),
            ),
            (
                "base_version",
                JsonValue::string(self.plan.base_version.to_string()),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-delta-bundle plan")),
            ("entries", JsonValue::Array(entries_json)),
            ("entry_count", JsonValue::usize(self.plan.entries.len())),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("has_changes", JsonValue::Bool(self.has_changes)),
            ("is_no_op", JsonValue::Bool(self.is_no_op())),
            ("mod_id", JsonValue::string(self.plan.mod_id.as_str())),
            (
                "plan_digest_blake3",
                JsonValue::string(self.plan.plan_digest_hex()),
            ),
            (
                "plan_schema_version",
                JsonValue::U64(u64::from(self.plan.schema_version)),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("stats", delta_stats_to_json(&self.plan.stats)),
            ("status", JsonValue::string(status)),
            (
                "target_manifest_digest_blake3",
                JsonValue::string(self.plan.target_manifest_digest_hex()),
            ),
            (
                "target_version",
                JsonValue::string(self.plan.target_version.to_string()),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let plan_ron = self.plan.to_canonical_ron().map_err(|err| {
            mod_delta_failed_error(
                "mod-delta-bundle plan",
                ModDeltaBundleOutputFormat::Ron,
                false,
                "MOD_DELTA_RON_SERIALIZE_FAILED",
                format!("failed to serialize mod delta plan to RON: {err}"),
            )
        })?;
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        let mut out = String::with_capacity(plan_ron.len() + 384);
        let _ = writeln!(out, "ModDeltaBundlePlanCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    status: \"{status}\",");
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(out, "    has_changes: {},", self.has_changes);
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        let _ = writeln!(out, "    plan:");
        for line in plan_ron.trim_end_matches('\n').lines() {
            let _ = writeln!(out, "        {line}");
        }
        if let Some(last) = out.pop()
            && last == '\n'
        {
            out.push_str(",\n");
        }
        let _ = writeln!(out, ")");
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDeltaBundleVerifyCliReport {
    pub schema_version: u64,
    pub base_version: ModSemVer,
    pub target_version: ModSemVer,
    pub verification: ModDeltaVerificationReport,
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModDeltaBundleVerifyCliReport {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        EXIT_OK
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        format!(
            "mod-delta-bundle verify: status=ok exit_code={} mod_id={} base_version={} target_version={} entries_verified={} added={} modified={} removed={} unchanged={} patch_payload_bytes={} net_byte_delta={} plan_digest_blake3={} actual_base_digest_blake3={} simulated_target_digest_blake3={} verification_digest_blake3={} report_digest_blake3={}",
            self.exit_code(),
            self.verification.mod_id,
            self.base_version,
            self.target_version,
            self.verification.entries_verified,
            self.verification.stats.added_count,
            self.verification.stats.modified_count,
            self.verification.stats.removed_count,
            self.verification.stats.unchanged_count,
            self.verification.stats.patch_payload_bytes,
            self.verification.stats.net_byte_delta,
            hash_to_hex(&self.verification.plan_digest_blake3),
            hash_to_hex(&self.verification.actual_base_digest_blake3),
            hash_to_hex(&self.verification.simulated_target_digest_blake3),
            self.verification.report_digest_hex(),
            self.cli_report_digest_hex(),
        )
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        JsonValue::object([
            (
                "actual_base_digest_blake3",
                JsonValue::string(hash_to_hex(&self.verification.actual_base_digest_blake3)),
            ),
            (
                "base_version",
                JsonValue::string(self.base_version.to_string()),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-delta-bundle verify")),
            (
                "entries_verified",
                JsonValue::usize(self.verification.entries_verified),
            ),
            ("error_code", JsonValue::Null),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "mod_id",
                JsonValue::string(self.verification.mod_id.as_str()),
            ),
            (
                "plan_digest_blake3",
                JsonValue::string(hash_to_hex(&self.verification.plan_digest_blake3)),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "simulated_target_digest_blake3",
                JsonValue::string(hash_to_hex(
                    &self.verification.simulated_target_digest_blake3,
                )),
            ),
            ("stats", delta_stats_to_json(&self.verification.stats)),
            ("status", JsonValue::string("ok")),
            (
                "target_version",
                JsonValue::string(self.target_version.to_string()),
            ),
            (
                "verification_report_digest_blake3",
                JsonValue::string(self.verification.report_digest_hex()),
            ),
            (
                "verification_schema_version",
                JsonValue::U64(u64::from(self.verification.schema_version)),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let verification_ron = self.verification.to_canonical_ron().map_err(|err| {
            mod_delta_failed_error(
                "mod-delta-bundle verify",
                ModDeltaBundleOutputFormat::Ron,
                false,
                "MOD_DELTA_RON_SERIALIZE_FAILED",
                format!("failed to serialize verification report to RON: {err}"),
            )
        })?;
        let mut out = String::with_capacity(verification_ron.len() + 384);
        let _ = writeln!(out, "ModDeltaBundleVerifyCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    status: \"ok\",");
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(out, "    base_version: \"{}\",", self.base_version);
        let _ = writeln!(out, "    target_version: \"{}\",", self.target_version);
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        let _ = writeln!(out, "    verification:");
        for line in verification_ron.trim_end_matches('\n').lines() {
            let _ = writeln!(out, "        {line}");
        }
        if let Some(last) = out.pop()
            && last == '\n'
        {
            out.push_str(",\n");
        }
        let _ = writeln!(out, ")");
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModDeltaBundleApplyCliReport {
    pub schema_version: u64,
    pub base_version: ModSemVer,
    pub updated_manifest: ModDeltaManifest,
    pub verification: ModDeltaVerificationReport,
    pub has_changes: bool,
    pub fail_on_changes: bool,
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModDeltaBundleApplyCliReport {
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.fail_on_changes && self.has_changes {
            EXIT_MOD_DELTA_BUNDLE_CHANGES
        } else {
            EXIT_OK
        }
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        format!(
            "mod-delta-bundle apply: status={status} exit_code={} mod_id={} base_version={} updated_version={} has_changes={} updated_file_count={} updated_total_bytes={} entries_verified={} added={} modified={} removed={} unchanged={} plan_digest_blake3={} actual_base_digest_blake3={} updated_manifest_digest_blake3={} verification_digest_blake3={} report_digest_blake3={}",
            self.exit_code(),
            self.updated_manifest.mod_id,
            self.base_version,
            self.updated_manifest.version,
            self.has_changes,
            self.updated_manifest.file_count(),
            self.updated_manifest.total_bytes(),
            self.verification.entries_verified,
            self.verification.stats.added_count,
            self.verification.stats.modified_count,
            self.verification.stats.removed_count,
            self.verification.stats.unchanged_count,
            hash_to_hex(&self.verification.plan_digest_blake3),
            hash_to_hex(&self.verification.actual_base_digest_blake3),
            self.updated_manifest.manifest_digest_hex(),
            self.verification.report_digest_hex(),
            self.cli_report_digest_hex(),
        )
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        let error_code = if self.exit_code() == EXIT_OK {
            JsonValue::Null
        } else {
            JsonValue::string("MOD_DELTA_BUNDLE_CHANGES_DETECTED")
        };

        JsonValue::object([
            (
                "actual_base_digest_blake3",
                JsonValue::string(hash_to_hex(&self.verification.actual_base_digest_blake3)),
            ),
            (
                "base_version",
                JsonValue::string(self.base_version.to_string()),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-delta-bundle apply")),
            (
                "entries_verified",
                JsonValue::usize(self.verification.entries_verified),
            ),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("has_changes", JsonValue::Bool(self.has_changes)),
            (
                "mod_id",
                JsonValue::string(self.updated_manifest.mod_id.as_str()),
            ),
            (
                "plan_digest_blake3",
                JsonValue::string(hash_to_hex(&self.verification.plan_digest_blake3)),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            (
                "simulated_target_digest_blake3",
                JsonValue::string(hash_to_hex(
                    &self.verification.simulated_target_digest_blake3,
                )),
            ),
            ("stats", delta_stats_to_json(&self.verification.stats)),
            ("status", JsonValue::string(status)),
            (
                "updated_file_count",
                JsonValue::usize(self.updated_manifest.file_count()),
            ),
            (
                "updated_manifest_digest_blake3",
                JsonValue::string(self.updated_manifest.manifest_digest_hex()),
            ),
            (
                "updated_total_bytes",
                JsonValue::U64(self.updated_manifest.total_bytes()),
            ),
            (
                "updated_version",
                JsonValue::string(self.updated_manifest.version.to_string()),
            ),
            (
                "verification_report_digest_blake3",
                JsonValue::string(self.verification.report_digest_hex()),
            ),
        ])
        .to_pretty_string()
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let verification_ron = self.verification.to_canonical_ron().map_err(|err| {
            mod_delta_failed_error(
                "mod-delta-bundle apply",
                ModDeltaBundleOutputFormat::Ron,
                false,
                "MOD_DELTA_RON_SERIALIZE_FAILED",
                format!("failed to serialize verification report to RON: {err}"),
            )
        })?;
        let manifest_ron = self.updated_manifest.to_canonical_ron().map_err(|err| {
            mod_delta_failed_error(
                "mod-delta-bundle apply",
                ModDeltaBundleOutputFormat::Ron,
                false,
                "MOD_DELTA_RON_SERIALIZE_FAILED",
                format!("failed to serialize updated manifest to RON: {err}"),
            )
        })?;
        let status = if self.exit_code() == EXIT_OK {
            "ok"
        } else {
            "changed"
        };
        let mut out = String::with_capacity(verification_ron.len() + manifest_ron.len() + 384);
        let _ = writeln!(out, "ModDeltaBundleApplyCliReport(");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    status: \"{status}\",");
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(out, "    base_version: \"{}\",", self.base_version);
        let _ = writeln!(out, "    has_changes: {},", self.has_changes);
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        let _ = writeln!(out, "    verification:");
        for line in verification_ron.trim_end_matches('\n').lines() {
            let _ = writeln!(out, "        {line}");
        }
        if let Some(last) = out.pop()
            && last == '\n'
        {
            out.push_str(",\n");
        }
        let _ = writeln!(out, "    updated_manifest:");
        for line in manifest_ron.trim_end_matches('\n').lines() {
            let _ = writeln!(out, "        {line}");
        }
        if let Some(last) = out.pop()
            && last == '\n'
        {
            out.push_str(",\n");
        }
        let _ = writeln!(out, ")");
        Ok(out)
    }
}

#[must_use]
pub fn mod_delta_bundle_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub mod-delta-bundle plan --base <base.manifest.ron|json> --target <target.manifest.ron|json> [--bundle-out <plan.ron|json>] [--bundle-format auto|ron|json] [--format text|json|ron] [--json] [--ron] [--out <report_path>] [--fail-on-changes]",
        "  unbound-engine-hub mod-delta-bundle verify --base <base.manifest.ron|json> --bundle <plan.ron|json> [--format text|json|ron] [--json] [--ron] [--out <report_path>]",
        "  unbound-engine-hub mod-delta-bundle apply --base <base.manifest.ron|json> --bundle <plan.ron|json> [--manifest-out <updated.manifest.ron|json>] [--manifest-format auto|ron|json] [--format text|json|ron] [--json] [--ron] [--out <report_path>] [--fail-on-changes]",
    ]
    .join("\n")
}

pub fn parse_mod_delta_manifest_str(raw: &str) -> Result<ModDeltaManifest, ModDeltaError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(ModDeltaError::Deserialize {
            message: String::from("mod delta manifest input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        ModDeltaManifest::from_json_str(&normalized)
    } else {
        ModDeltaManifest::from_ron_str(&normalized)
    }
}

pub fn parse_mod_delta_plan_str(raw: &str) -> Result<ModDeltaPlan, ModDeltaError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(ModDeltaError::Deserialize {
            message: String::from("mod delta bundle plan input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        ModDeltaPlan::from_json_str(&normalized)
    } else {
        ModDeltaPlan::from_ron_str(&normalized)
    }
}

pub(crate) fn run_mod_delta_bundle_subcommand(args: &[String]) -> Result<String, HubError> {
    let Some(first) = args.first().map(String::as_str) else {
        return Err(HubError::InvalidArguments(format!(
            "missing subcommand for `mod-delta-bundle`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    };
    match first {
        "plan" => run_plan_cmd(&args[1..]),
        "verify" => run_verify_cmd(&args[1..]),
        "apply" => run_apply_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(mod_delta_bundle_usage_text()),
        other => Err(HubError::InvalidArguments(format!(
            "unknown `mod-delta-bundle` subcommand `{other}`\n\n{}",
            mod_delta_bundle_usage_text()
        ))),
    }
}

fn run_plan_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = ModDeltaBundlePlanCliOptions::default();
    let mut base_set = false;
    let mut target_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_delta_bundle_usage_text());
        } else if arg == "--base" {
            let value = next_flag_value(args, idx, arg)?;
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 1;
        } else if arg == "--target" {
            let value = next_flag_value(args, idx, arg)?;
            options.target_manifest_path = PathBuf::from(value);
            target_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--target=") {
            options.target_manifest_path = PathBuf::from(value);
            target_set = true;
            idx += 1;
        } else if arg == "--bundle-out" {
            let value = next_flag_value(args, idx, arg)?;
            options.bundle_out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--bundle-out=") {
            options.bundle_out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--bundle-format" {
            let value = next_flag_value(args, idx, arg)?;
            options.bundle_format =
                ModDeltaBundleArtifactFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--bundle-format=") {
            options.bundle_format =
                ModDeltaBundleArtifactFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModDeltaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModDeltaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-changes" {
            options.fail_on_changes = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-delta-bundle plan`\n\n{}",
                mod_delta_bundle_usage_text()
            )));
        }
    }

    if !base_set || options.base_manifest_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--base <base.manifest.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }
    if !target_set || options.target_manifest_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--target <target.manifest.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }

    let report = plan_mod_delta_bundle_cli(&options)?;
    let rendered = match options.format {
        ModDeltaBundleOutputFormat::Text => report.to_plain_text(),
        ModDeltaBundleOutputFormat::Json => report.to_deterministic_json(),
        ModDeltaBundleOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        atomic_write_normalized_lf(
            out_path,
            ".mod_delta_plan_report_",
            &rendered,
            "mod-delta-bundle plan",
            options.format,
        )?;
    }

    if report.exit_code() == EXIT_MOD_DELTA_BUNDLE_CHANGES {
        return Err(HubError::ModDeltaBundleChanges {
            code: "MOD_DELTA_BUNDLE_CHANGES_DETECTED",
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_verify_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = ModDeltaBundleVerifyCliOptions::default();
    let mut base_set = false;
    let mut bundle_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_delta_bundle_usage_text());
        } else if arg == "--base" {
            let value = next_flag_value(args, idx, arg)?;
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 1;
        } else if arg == "--bundle" || arg == "--plan" {
            let value = next_flag_value(args, idx, arg)?;
            options.bundle_path = PathBuf::from(value);
            bundle_set = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--bundle=")
            .or_else(|| arg.strip_prefix("--plan="))
        {
            options.bundle_path = PathBuf::from(value);
            bundle_set = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModDeltaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModDeltaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-delta-bundle verify`\n\n{}",
                mod_delta_bundle_usage_text()
            )));
        }
    }

    if !base_set || options.base_manifest_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--base <base.manifest.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }
    if !bundle_set || options.bundle_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--bundle <plan.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }

    let report = verify_mod_delta_bundle_cli(&options)?;
    let rendered = match options.format {
        ModDeltaBundleOutputFormat::Text => report.to_plain_text(),
        ModDeltaBundleOutputFormat::Json => report.to_deterministic_json(),
        ModDeltaBundleOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        atomic_write_normalized_lf(
            out_path,
            ".mod_delta_verify_report_",
            &rendered,
            "mod-delta-bundle verify",
            options.format,
        )?;
    }

    Ok(rendered)
}

fn run_apply_cmd(args: &[String]) -> Result<String, HubError> {
    let mut options = ModDeltaBundleApplyCliOptions::default();
    let mut base_set = false;
    let mut bundle_set = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_delta_bundle_usage_text());
        } else if arg == "--base" {
            let value = next_flag_value(args, idx, arg)?;
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--base=") {
            options.base_manifest_path = PathBuf::from(value);
            base_set = true;
            idx += 1;
        } else if arg == "--bundle" || arg == "--plan" {
            let value = next_flag_value(args, idx, arg)?;
            options.bundle_path = PathBuf::from(value);
            bundle_set = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--bundle=")
            .or_else(|| arg.strip_prefix("--plan="))
        {
            options.bundle_path = PathBuf::from(value);
            bundle_set = true;
            idx += 1;
        } else if arg == "--manifest-out" {
            let value = next_flag_value(args, idx, arg)?;
            options.manifest_out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--manifest-out=") {
            options.manifest_out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--manifest-format" {
            let value = next_flag_value(args, idx, arg)?;
            options.manifest_format =
                ModDeltaBundleArtifactFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--manifest-format=") {
            options.manifest_format =
                ModDeltaBundleArtifactFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg)?;
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format =
                ModDeltaBundleOutputFormat::parse(value).map_err(HubError::InvalidArguments)?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModDeltaBundleOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModDeltaBundleOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-changes" {
            options.fail_on_changes = true;
            idx += 1;
        } else {
            return Err(HubError::InvalidArguments(format!(
                "unknown argument `{arg}` for `mod-delta-bundle apply`\n\n{}",
                mod_delta_bundle_usage_text()
            )));
        }
    }

    if !base_set || options.base_manifest_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--base <base.manifest.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }
    if !bundle_set || options.bundle_path.as_os_str().is_empty() {
        return Err(HubError::InvalidArguments(format!(
            "missing required `--bundle <plan.ron|json>`\n\n{}",
            mod_delta_bundle_usage_text()
        )));
    }

    let report = apply_mod_delta_bundle_cli(&options)?;
    let rendered = match options.format {
        ModDeltaBundleOutputFormat::Text => report.to_plain_text(),
        ModDeltaBundleOutputFormat::Json => report.to_deterministic_json(),
        ModDeltaBundleOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        atomic_write_normalized_lf(
            out_path,
            ".mod_delta_apply_report_",
            &rendered,
            "mod-delta-bundle apply",
            options.format,
        )?;
    }

    if report.exit_code() == EXIT_MOD_DELTA_BUNDLE_CHANGES {
        return Err(HubError::ModDeltaBundleChanges {
            code: "MOD_DELTA_BUNDLE_CHANGES_DETECTED",
            report: rendered,
        });
    }

    Ok(rendered)
}

pub fn plan_mod_delta_bundle_cli(
    options: &ModDeltaBundlePlanCliOptions,
) -> Result<ModDeltaBundlePlanCliReport, HubError> {
    let command = "mod-delta-bundle plan";
    let base = load_manifest_from_path(&options.base_manifest_path, command, options.format)?;
    let target = load_manifest_from_path(&options.target_manifest_path, command, options.format)?;

    let plan = plan_mod_delta(&base, &target)
        .map_err(|err| map_mod_delta_error(command, options.format, &err))?;

    if let Some(bundle_out) = &options.bundle_out_path {
        let resolved_fmt = options.bundle_format.resolve_for_path(bundle_out);
        let serialized = match resolved_fmt {
            ModDeltaBundleArtifactFormat::Json => plan.to_deterministic_json(true),
            ModDeltaBundleArtifactFormat::Ron | ModDeltaBundleArtifactFormat::Auto => {
                plan.to_canonical_ron().map_err(|err| {
                    mod_delta_failed_error(
                        command,
                        options.format,
                        false,
                        "MOD_DELTA_RON_SERIALIZE_FAILED",
                        format!("failed to serialize delta bundle plan to RON: {err}"),
                    )
                })?
            }
        };
        atomic_write_normalized_lf(
            bundle_out,
            ".mod_delta_plan_artifact_",
            &serialized,
            command,
            options.format,
        )?;
    }

    let has_changes = !plan.is_no_op();
    let cli_report_digest_blake3 =
        compute_plan_cli_report_digest(&plan, has_changes, options.fail_on_changes);

    Ok(ModDeltaBundlePlanCliReport {
        schema_version: MOD_DELTA_BUNDLE_PLAN_CLI_JSON_SCHEMA_VERSION,
        plan,
        has_changes,
        fail_on_changes: options.fail_on_changes,
        cli_report_digest_blake3,
    })
}

pub fn verify_mod_delta_bundle_cli(
    options: &ModDeltaBundleVerifyCliOptions,
) -> Result<ModDeltaBundleVerifyCliReport, HubError> {
    let command = "mod-delta-bundle verify";
    let base = load_manifest_from_path(&options.base_manifest_path, command, options.format)?;
    let plan = load_plan_from_path(&options.bundle_path, command, options.format)?;

    let verification = verify_mod_delta(&base, &plan)
        .map_err(|err| map_mod_delta_error(command, options.format, &err))?;

    let cli_report_digest_blake3 =
        compute_verify_cli_report_digest(&plan.base_version, &plan.target_version, &verification);

    Ok(ModDeltaBundleVerifyCliReport {
        schema_version: MOD_DELTA_BUNDLE_VERIFY_CLI_JSON_SCHEMA_VERSION,
        base_version: plan.base_version,
        target_version: plan.target_version,
        verification,
        cli_report_digest_blake3,
    })
}

pub fn apply_mod_delta_bundle_cli(
    options: &ModDeltaBundleApplyCliOptions,
) -> Result<ModDeltaBundleApplyCliReport, HubError> {
    let command = "mod-delta-bundle apply";
    let base = load_manifest_from_path(&options.base_manifest_path, command, options.format)?;
    let plan = load_plan_from_path(&options.bundle_path, command, options.format)?;

    let (updated_manifest, verification) = apply_mod_delta_cloned(&base, &plan)
        .map_err(|err| map_mod_delta_error(command, options.format, &err))?;

    if let Some(manifest_out) = &options.manifest_out_path {
        let resolved_fmt = options.manifest_format.resolve_for_path(manifest_out);
        let serialized = match resolved_fmt {
            ModDeltaBundleArtifactFormat::Json => updated_manifest.to_deterministic_json(true),
            ModDeltaBundleArtifactFormat::Ron | ModDeltaBundleArtifactFormat::Auto => {
                updated_manifest.to_canonical_ron().map_err(|err| {
                    mod_delta_failed_error(
                        command,
                        options.format,
                        false,
                        "MOD_DELTA_RON_SERIALIZE_FAILED",
                        format!("failed to serialize updated manifest to RON: {err}"),
                    )
                })?
            }
        };
        atomic_write_normalized_lf(
            manifest_out,
            ".mod_delta_manifest_artifact_",
            &serialized,
            command,
            options.format,
        )?;
    }

    let has_changes = !plan.is_no_op();
    let cli_report_digest_blake3 = compute_apply_cli_report_digest(
        &base.version,
        &updated_manifest,
        &verification,
        has_changes,
        options.fail_on_changes,
    );

    Ok(ModDeltaBundleApplyCliReport {
        schema_version: MOD_DELTA_BUNDLE_APPLY_CLI_JSON_SCHEMA_VERSION,
        base_version: base.version,
        updated_manifest,
        verification,
        has_changes,
        fail_on_changes: options.fail_on_changes,
        cli_report_digest_blake3,
    })
}

fn load_manifest_from_path(
    path: &Path,
    command: &str,
    format: ModDeltaBundleOutputFormat,
) -> Result<ModDeltaManifest, HubError> {
    let display = normalize_display_path(path);
    let bytes = read_file_bounded(path, command, format)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_INVALID_UTF8",
            format!("manifest `{display}` is not valid UTF-8: {err}"),
        )
    })?;
    parse_mod_delta_manifest_str(&text).map_err(|err| map_mod_delta_error(command, format, &err))
}

fn load_plan_from_path(
    path: &Path,
    command: &str,
    format: ModDeltaBundleOutputFormat,
) -> Result<ModDeltaPlan, HubError> {
    let display = normalize_display_path(path);
    let bytes = read_file_bounded(path, command, format)?;
    let text = String::from_utf8(bytes).map_err(|err| {
        mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_INVALID_UTF8",
            format!("delta bundle `{display}` is not valid UTF-8: {err}"),
        )
    })?;
    parse_mod_delta_plan_str(&text).map_err(|err| map_mod_delta_error(command, format, &err))
}

fn map_mod_delta_error(
    command: &str,
    format: ModDeltaBundleOutputFormat,
    err: &ModDeltaError,
) -> HubError {
    match err {
        ModDeltaError::InvalidVirtualPath { .. } => {
            mod_delta_rejected_error(command, format, "MOD_DELTA_INVALID_PATH", err.to_string())
        }
        ModDeltaError::ReservedVirtualPath { .. } => {
            mod_delta_rejected_error(command, format, "MOD_DELTA_RESERVED_PATH", err.to_string())
        }
        ModDeltaError::DuplicateVirtualPath { .. } => {
            mod_delta_rejected_error(command, format, "MOD_DELTA_DUPLICATE_PATH", err.to_string())
        }
        ModDeltaError::ModIdMismatch { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_MOD_ID_MISMATCH",
            err.to_string(),
        ),
        ModDeltaError::BaseVersionMismatch { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_BASE_VERSION_MISMATCH",
            err.to_string(),
        ),
        ModDeltaError::BaseDigestMismatch { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_BASE_DIGEST_MISMATCH",
            err.to_string(),
        ),
        ModDeltaError::TargetDigestMismatch { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_TARGET_DIGEST_MISMATCH",
            err.to_string(),
        ),
        ModDeltaError::SelfDigestMismatch { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_DIGEST_TAMPERED",
            err.to_string(),
        ),
        ModDeltaError::PreconditionDrift { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_PRECONDITION_DRIFT",
            err.to_string(),
        ),
        ModDeltaError::InvalidDeltaEntry { .. } => {
            mod_delta_rejected_error(command, format, "MOD_DELTA_INVALID_ENTRY", err.to_string())
        }
        ModDeltaError::NonCanonicalOrder { .. } => mod_delta_rejected_error(
            command,
            format,
            "MOD_DELTA_NON_CANONICAL_ORDER",
            err.to_string(),
        ),
        ModDeltaError::StatsMismatch { .. } => {
            mod_delta_rejected_error(command, format, "MOD_DELTA_STATS_MISMATCH", err.to_string())
        }
        ModDeltaError::UnsupportedSchemaVersion { .. } => mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_UNSUPPORTED_SCHEMA",
            err.to_string(),
        ),
        ModDeltaError::SizeLimitExceeded { .. } => mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_FILE_TOO_LARGE",
            err.to_string(),
        ),
        ModDeltaError::Deserialize { .. } => mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_PARSE_FAILED",
            err.to_string(),
        ),
    }
}

fn delta_entry_to_json(entry: &ModDeltaEntry) -> JsonValue {
    JsonValue::object([
        (
            "base_blake3",
            entry
                .base_blake3
                .as_ref()
                .map_or(JsonValue::Null, |digest| {
                    JsonValue::string(hash_to_hex(digest))
                }),
        ),
        (
            "base_byte_len",
            entry.base_byte_len.map_or(JsonValue::Null, JsonValue::U64),
        ),
        ("op", JsonValue::string(entry.op.as_str())),
        (
            "target_blake3",
            entry
                .target_blake3
                .as_ref()
                .map_or(JsonValue::Null, |digest| {
                    JsonValue::string(hash_to_hex(digest))
                }),
        ),
        (
            "target_byte_len",
            entry
                .target_byte_len
                .map_or(JsonValue::Null, JsonValue::U64),
        ),
        ("virtual_path", JsonValue::string(&entry.virtual_path)),
    ])
}

fn delta_stats_to_json(stats: &ModDeltaStats) -> JsonValue {
    JsonValue::object([
        ("added_count", JsonValue::usize(stats.added_count)),
        ("base_total_bytes", JsonValue::U64(stats.base_total_bytes)),
        ("modified_count", JsonValue::usize(stats.modified_count)),
        ("net_byte_delta", JsonValue::I64(stats.net_byte_delta)),
        (
            "patch_payload_bytes",
            JsonValue::U64(stats.patch_payload_bytes),
        ),
        ("removed_count", JsonValue::usize(stats.removed_count)),
        (
            "target_total_bytes",
            JsonValue::U64(stats.target_total_bytes),
        ),
        ("unchanged_count", JsonValue::usize(stats.unchanged_count)),
    ])
}

fn compute_plan_cli_report_digest(
    plan: &ModDeltaPlan,
    has_changes: bool,
    fail_on_changes: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DELTA_BUNDLE_PLAN_CLI_DIGEST_DOMAIN);
    hasher.write_bytes(&MOD_DELTA_BUNDLE_PLAN_CLI_JSON_SCHEMA_VERSION.to_le_bytes());
    hasher.write_bytes(&plan.plan_digest_blake3);
    hasher.write_bytes(&[u8::from(has_changes), u8::from(fail_on_changes)]);
    hasher.finalize()
}

fn compute_verify_cli_report_digest(
    base_version: &ModSemVer,
    target_version: &ModSemVer,
    verification: &ModDeltaVerificationReport,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DELTA_BUNDLE_VERIFY_CLI_DIGEST_DOMAIN);
    hasher.write_bytes(&MOD_DELTA_BUNDLE_VERIFY_CLI_JSON_SCHEMA_VERSION.to_le_bytes());
    write_len_prefixed_str(&mut hasher, &base_version.to_string());
    write_len_prefixed_str(&mut hasher, &target_version.to_string());
    hasher.write_bytes(&verification.report_digest_blake3);
    hasher.finalize()
}

fn compute_apply_cli_report_digest(
    base_version: &ModSemVer,
    updated_manifest: &ModDeltaManifest,
    verification: &ModDeltaVerificationReport,
    has_changes: bool,
    fail_on_changes: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_DELTA_BUNDLE_APPLY_CLI_DIGEST_DOMAIN);
    hasher.write_bytes(&MOD_DELTA_BUNDLE_APPLY_CLI_JSON_SCHEMA_VERSION.to_le_bytes());
    write_len_prefixed_str(&mut hasher, &base_version.to_string());
    hasher.write_bytes(&updated_manifest.manifest_digest_blake3);
    hasher.write_bytes(&verification.report_digest_blake3);
    hasher.write_bytes(&[u8::from(has_changes), u8::from(fail_on_changes)]);
    hasher.finalize()
}

fn write_len_prefixed_str(hasher: &mut Blake3Hasher, value: &str) {
    hasher.write_bytes(&(value.len() as u64).to_le_bytes());
    hasher.write_bytes(value.as_bytes());
}

fn read_file_bounded(
    path: &Path,
    command: &str,
    format: ModDeltaBundleOutputFormat,
) -> Result<Vec<u8>, HubError> {
    let display = normalize_display_path(path);
    let metadata = fs::metadata(path).map_err(|err| {
        mod_delta_failed_error(
            command,
            format,
            true,
            "MOD_DELTA_IO_ERROR",
            format!("failed to read `{display}`: {err}"),
        )
    })?;
    if metadata.len() > MAX_MOD_DELTA_BUNDLE_CLI_FILE_BYTES {
        return Err(mod_delta_failed_error(
            command,
            format,
            false,
            "MOD_DELTA_FILE_TOO_LARGE",
            format!(
                "file `{display}` ({} bytes) exceeds maximum limit {MAX_MOD_DELTA_BUNDLE_CLI_FILE_BYTES} bytes",
                metadata.len()
            ),
        ));
    }
    fs::read(path).map_err(|err| {
        mod_delta_failed_error(
            command,
            format,
            true,
            "MOD_DELTA_IO_ERROR",
            format!("failed to read `{display}`: {err}"),
        )
    })
}

fn atomic_write_normalized_lf(
    path: &Path,
    prefix: &str,
    content: &str,
    command: &str,
    format: ModDeltaBundleOutputFormat,
) -> Result<(), HubError> {
    let mut normalized = normalize_lf(content);
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    let bytes = normalized.as_bytes();
    let expected_digest = raw_blake3(bytes);

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|err| {
        mod_delta_failed_error(
            command,
            format,
            true,
            "MOD_DELTA_IO_ERROR",
            format!(
                "failed creating parent directory `{}`: {err}",
                normalize_display_path(parent)
            ),
        )
    })?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!("{prefix}{pid}-{seq}.tmp"));

    let write_res = (|| -> Result<(), HubError> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| {
                mod_delta_failed_error(
                    command,
                    format,
                    true,
                    "MOD_DELTA_IO_ERROR",
                    format!(
                        "failed creating temp file `{}`: {err}",
                        normalize_display_path(&tmp_path)
                    ),
                )
            })?;
        file.write_all(bytes).map_err(|err| {
            mod_delta_failed_error(
                command,
                format,
                true,
                "MOD_DELTA_IO_ERROR",
                format!(
                    "failed writing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.sync_all().map_err(|err| {
            mod_delta_failed_error(
                command,
                format,
                true,
                "MOD_DELTA_IO_ERROR",
                format!(
                    "failed syncing temp file `{}`: {err}",
                    normalize_display_path(&tmp_path)
                ),
            )
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|err| {
            mod_delta_failed_error(
                command,
                format,
                true,
                "MOD_DELTA_IO_ERROR",
                format!("failed seeking temp file for readback: {err}"),
            )
        })?;
        let mut readback = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut readback).map_err(|err| {
            mod_delta_failed_error(
                command,
                format,
                true,
                "MOD_DELTA_IO_ERROR",
                format!("failed reading back temp file: {err}"),
            )
        })?;
        if raw_blake3(&readback) != expected_digest {
            return Err(mod_delta_failed_error(
                command,
                format,
                true,
                "MOD_DELTA_READBACK_MISMATCH",
                String::from("atomic write readback BLAKE3 mismatch"),
            ));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        mod_delta_failed_error(
            command,
            format,
            true,
            "MOD_DELTA_IO_ERROR",
            format!(
                "failed atomically renaming `{}` to `{}`: {err}",
                normalize_display_path(&tmp_path),
                normalize_display_path(path)
            ),
        )
    })
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

fn escape_ron_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn format_opt_u64_dash(value: Option<u64>) -> String {
    match value {
        Some(num) => num.to_string(),
        None => String::from("-"),
    }
}

fn next_flag_value<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        HubError::InvalidArguments(format!(
            "missing value for `{flag}`\n\n{}",
            mod_delta_bundle_usage_text()
        ))
    })
}

fn mod_delta_rejected_error(
    command: &str,
    format: ModDeltaBundleOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    let report = format_structured_error(
        command,
        format,
        EXIT_MOD_DELTA_BUNDLE_REJECTED,
        code,
        &message,
    );
    HubError::ModDeltaBundleRejected { code, report }
}

fn mod_delta_failed_error(
    command: &str,
    format: ModDeltaBundleOutputFormat,
    is_io: bool,
    code: &'static str,
    message: String,
) -> HubError {
    let exit_code = if is_io {
        EXIT_IO
    } else {
        EXIT_MOD_DELTA_BUNDLE_FAILED
    };
    let report = format_structured_error(command, format, exit_code, code, &message);
    HubError::ModDeltaBundleFailed {
        code,
        report,
        is_io,
    }
}

fn format_structured_error(
    command: &str,
    format: ModDeltaBundleOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        ModDeltaBundleOutputFormat::Json => JsonValue::object([
            ("command", JsonValue::string(command)),
            ("error_code", JsonValue::string(code)),
            ("exit_code", JsonValue::U64(u64::from(exit_code))),
            ("message", JsonValue::string(message)),
            ("status", JsonValue::string("failed")),
        ])
        .to_pretty_string(),
        ModDeltaBundleOutputFormat::Ron => format!(
            "ModDeltaBundleCliError(\n    command: \"{}\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \"{}\",\n)\n",
            escape_ron_str(command),
            escape_ron_str(message),
        ),
        ModDeltaBundleOutputFormat::Text => {
            format!(
                "{command}: status=failed exit_code={exit_code} error_code={code}\nerror: {message}"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::{ModDeltaFileDigest, ModId};

    fn make_temp_dir(label: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path =
            std::env::temp_dir().join(format!("unbound_mod_delta_bundle_ut_{label}_{pid}_{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    fn build_manifest(version: ModSemVer, files: &[(&str, &[u8])]) -> ModDeltaManifest {
        ModDeltaManifest::build(
            ModId::parse("community.delta_test").expect("valid mod id"),
            version,
            files
                .iter()
                .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
        )
        .expect("build manifest")
    }

    #[test]
    fn parse_manifest_and_plan_supports_ron_json_and_crlf() {
        let base = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/a.ron", b"alpha-v1"), ("data/b.ron", b"beta-v1")],
        );
        let target = build_manifest(
            ModSemVer::new(1, 1, 0),
            &[("data/a.ron", b"alpha-v2"), ("audio/c.ogg", b"gamma-v1")],
        );
        let plan = plan_mod_delta(&base, &target).expect("plan");

        let base_ron_crlf = base
            .to_canonical_ron()
            .expect("base ron")
            .replace('\n', "\r\n");
        let base_json_crlf = base.to_deterministic_json(true).replace('\n', "\r\n");
        assert_eq!(
            parse_mod_delta_manifest_str(&base_ron_crlf).expect("parse ron crlf"),
            base
        );
        assert_eq!(
            parse_mod_delta_manifest_str(&base_json_crlf).expect("parse json crlf"),
            base
        );

        let plan_ron_crlf = plan
            .to_canonical_ron()
            .expect("plan ron")
            .replace('\n', "\r\n");
        let plan_json_crlf = plan.to_deterministic_json(true).replace('\n', "\r\n");
        assert_eq!(
            parse_mod_delta_plan_str(&plan_ron_crlf).expect("parse plan ron crlf"),
            plan
        );
        assert_eq!(
            parse_mod_delta_plan_str(&plan_json_crlf).expect("parse plan json crlf"),
            plan
        );
    }

    #[test]
    fn plan_verify_apply_roundtrip_writes_artifacts_atomically() {
        let root = make_temp_dir("roundtrip");
        let base = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/keep.ron", b"keep"), ("data/edit.ron", b"old")],
        );
        let target = build_manifest(
            ModSemVer::new(1, 2, 0),
            &[
                ("data/keep.ron", b"keep"),
                ("data/edit.ron", b"new-content"),
                ("textures/new.png", b"png-bytes"),
            ],
        );

        let base_path = root.join("base.manifest.ron");
        let target_path = root.join("target.manifest.json");
        let bundle_path = root.join("patch.delta.ron");
        let updated_path = root.join("updated.manifest.json");

        fs::write(&base_path, base.to_canonical_ron().expect("base ron")).expect("write base");
        fs::write(&target_path, target.to_deterministic_json(true)).expect("write target");

        let plan_report = plan_mod_delta_bundle_cli(&ModDeltaBundlePlanCliOptions {
            base_manifest_path: base_path.clone(),
            target_manifest_path: target_path,
            bundle_out_path: Some(bundle_path.clone()),
            bundle_format: ModDeltaBundleArtifactFormat::Auto,
            format: ModDeltaBundleOutputFormat::Json,
            out_path: None,
            fail_on_changes: false,
        })
        .expect("plan cli");
        assert!(plan_report.has_changes);
        assert_eq!(plan_report.exit_code(), EXIT_OK);

        let verify_report = verify_mod_delta_bundle_cli(&ModDeltaBundleVerifyCliOptions {
            base_manifest_path: base_path.clone(),
            bundle_path: bundle_path.clone(),
            format: ModDeltaBundleOutputFormat::Json,
            out_path: None,
        })
        .expect("verify cli");
        assert_eq!(verify_report.exit_code(), EXIT_OK);
        assert_eq!(
            verify_report.verification.simulated_target_digest_blake3,
            target.manifest_digest_blake3
        );

        let apply_report = apply_mod_delta_bundle_cli(&ModDeltaBundleApplyCliOptions {
            base_manifest_path: base_path,
            bundle_path,
            manifest_out_path: Some(updated_path.clone()),
            manifest_format: ModDeltaBundleArtifactFormat::Auto,
            format: ModDeltaBundleOutputFormat::Json,
            out_path: None,
            fail_on_changes: false,
        })
        .expect("apply cli");
        assert_eq!(apply_report.updated_manifest, target);

        let reloaded =
            parse_mod_delta_manifest_str(&fs::read_to_string(&updated_path).expect("read updated"))
                .expect("parse updated");
        assert_eq!(reloaded, target);

        let _ = fs::remove_dir_all(&root);
    }
}
