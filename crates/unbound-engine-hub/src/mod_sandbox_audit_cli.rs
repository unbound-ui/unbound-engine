use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    MAX_MOD_SANDBOX_QUOTA_BYTES, ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction,
    ModDeltaManifest, ModDeltaOpKind, ModDeltaPlan, ModId, ModManifest, ModPackageKind,
    ModSandboxAuditReport, ModSandboxAuditVerdict, ModSandboxQuotaError, ModSandboxQuotaPolicy,
    ModSandboxQuotaPreset, ModSandboxViolation, audit_mod_sandbox_quota,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::{
    EXIT_MOD_SANDBOX_AUDIT_BLOCKED, EXIT_MOD_SANDBOX_AUDIT_FAILED, EXIT_MOD_SANDBOX_AUDIT_WARN,
    EXIT_OK, HubError,
};

pub const MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_SANDBOX_AUDIT_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-audit-cli:v1\0";
pub const MAX_MOD_SANDBOX_AUDIT_FILE_BYTES: u64 = MAX_MOD_SANDBOX_QUOTA_BYTES as u64;

const MAX_MOD_SANDBOX_RON_DEPTH: usize = 64;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSandboxAuditOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModSandboxAuditOutputFormat {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditCliOptions {
    pub manifest_path: PathBuf,
    pub preset: ModSandboxQuotaPreset,
    pub policy_path: Option<PathBuf>,
    pub fail_on_warn: bool,
    pub format: ModSandboxAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for ModSandboxAuditCliOptions {
    fn default() -> Self {
        Self {
            manifest_path: PathBuf::new(),
            preset: ModSandboxQuotaPreset::Standard,
            policy_path: None,
            fail_on_warn: false,
            format: ModSandboxAuditOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxPolicyCliOptions {
    pub preset: ModSandboxQuotaPreset,
    pub policy_path: Option<PathBuf>,
    pub format: ModSandboxAuditOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl Default for ModSandboxPolicyCliOptions {
    fn default() -> Self {
        Self {
            preset: ModSandboxQuotaPreset::Standard,
            policy_path: None,
            format: ModSandboxAuditOutputFormat::Text,
            out_path: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAuditCliReport {
    pub schema_version: u64,
    pub fail_on_warn: bool,
    pub cli_report_digest_blake3: [u8; 32],
    pub audit_report: ModSandboxAuditReport,
}

impl ModSandboxAuditCliReport {
    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn policy_digest_hex(&self) -> String {
        self.audit_report.policy_digest_hex()
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        self.audit_report.report_digest_hex()
    }

    #[must_use]
    pub const fn gate_failure(&self) -> Option<(u8, &'static str)> {
        match self.audit_report.verdict {
            ModSandboxAuditVerdict::Block => {
                Some((EXIT_MOD_SANDBOX_AUDIT_BLOCKED, "MOD_SANDBOX_AUDIT_BLOCKED"))
            }
            ModSandboxAuditVerdict::Warn if self.fail_on_warn => {
                Some((EXIT_MOD_SANDBOX_AUDIT_WARN, "MOD_SANDBOX_AUDIT_WARN"))
            }
            ModSandboxAuditVerdict::Pass | ModSandboxAuditVerdict::Warn => None,
        }
    }

    #[must_use]
    pub const fn gate_passed(&self) -> bool {
        self.gate_failure().is_none()
    }

    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.gate_failure() {
            Some((code, _)) => code,
            None => EXIT_OK,
        }
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let status = match self.exit_code() {
            EXIT_OK => "ok",
            EXIT_MOD_SANDBOX_AUDIT_WARN => "warn",
            _ => "blocked",
        };
        let util = &self.audit_report.utilization;
        let _ = write!(
            out,
            "mod-sandbox-audit: status={status} exit_code={} verdict={} mod_id={} package_kind={} policy_preset={} fail_on_warn={} files={}/{} ({}bps) bytes={}/{} ({}bps) largest_file={}/{} ({}bps) max_depth={}/{} overrides={} ({}/{}bps) warnings={} blocks={} policy_digest_blake3={} report_digest_blake3={} cli_report_digest_blake3={}",
            self.exit_code(),
            self.audit_report.verdict.as_str(),
            self.audit_report.mod_id.as_str(),
            self.audit_report.package_kind.as_str(),
            self.audit_report.policy_preset.as_str(),
            self.fail_on_warn,
            util.file_count,
            util.max_file_count,
            util.file_count_bps,
            util.total_bytes,
            util.max_total_bytes,
            util.total_bytes_bps,
            util.largest_file_bytes,
            util.max_single_file_bytes,
            util.largest_file_bps,
            util.max_observed_path_depth,
            util.max_allowed_path_depth,
            util.override_entry_count,
            util.override_ratio_bps,
            util.max_override_ratio_bps,
            self.audit_report.warning_count,
            self.audit_report.block_count,
            self.policy_digest_hex(),
            self.report_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for (domain, count) in &self.audit_report.domain_file_counts {
            let bytes = self
                .audit_report
                .domain_total_bytes
                .get(domain)
                .copied()
                .unwrap_or(0);
            let _ = write!(out, "\n  - domain={domain} files={count} bytes={bytes}");
        }
        for violation in &self.audit_report.violations {
            let path = violation.path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} path={} detail={}",
                violation.severity.as_str(),
                violation.kind.as_str(),
                path,
                violation.detail,
            );
        }
        out.push('\n');
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(
            320 + self.audit_report.domain_file_counts.len() * 64
                + self.audit_report.violations.len() * 112,
        );
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.to_json_value().write_pretty_into(out);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out);
        out
    }

    fn to_json_value(&self) -> JsonValue {
        let status = match self.exit_code() {
            EXIT_OK => "ok",
            EXIT_MOD_SANDBOX_AUDIT_WARN => "warn",
            _ => "blocked",
        };
        let error_code = self
            .gate_failure()
            .map_or(JsonValue::Null, |(_, code)| JsonValue::string(code));
        let util = &self.audit_report.utilization;
        let audited_paths: Vec<JsonValue> = self
            .audit_report
            .audited_paths
            .iter()
            .map(JsonValue::string)
            .collect();
        let domain_file_counts = JsonValue::object(
            self.audit_report
                .domain_file_counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let domain_total_bytes = JsonValue::object(
            self.audit_report
                .domain_total_bytes
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let extension_file_counts = JsonValue::object(
            self.audit_report
                .extension_file_counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let violation_counts = JsonValue::object(
            self.audit_report
                .violation_counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let violations: Vec<JsonValue> = self
            .audit_report
            .violations
            .iter()
            .map(violation_to_json)
            .collect();

        JsonValue::object([
            ("audited_paths", JsonValue::Array(audited_paths)),
            ("block_count", JsonValue::U64(self.audit_report.block_count)),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-sandbox-audit")),
            ("domain_file_counts", domain_file_counts),
            ("domain_total_bytes", domain_total_bytes),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("extension_file_counts", extension_file_counts),
            ("fail_on_warn", JsonValue::Bool(self.fail_on_warn)),
            (
                "mod_id",
                JsonValue::string(self.audit_report.mod_id.as_str()),
            ),
            (
                "package_kind",
                JsonValue::string(self.audit_report.package_kind.as_str()),
            ),
            (
                "policy_digest_blake3",
                JsonValue::string(self.policy_digest_hex()),
            ),
            (
                "policy_preset",
                JsonValue::string(self.audit_report.policy_preset.as_str()),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            (
                "utilization",
                JsonValue::object([
                    ("file_count", JsonValue::U64(util.file_count)),
                    (
                        "file_count_bps",
                        JsonValue::U64(u64::from(util.file_count_bps)),
                    ),
                    (
                        "largest_file_bps",
                        JsonValue::U64(u64::from(util.largest_file_bps)),
                    ),
                    (
                        "largest_file_bytes",
                        JsonValue::U64(util.largest_file_bytes),
                    ),
                    (
                        "max_allowed_path_depth",
                        JsonValue::U64(u64::from(util.max_allowed_path_depth)),
                    ),
                    ("max_file_count", JsonValue::U64(util.max_file_count)),
                    (
                        "max_observed_path_depth",
                        JsonValue::U64(u64::from(util.max_observed_path_depth)),
                    ),
                    (
                        "max_override_ratio_bps",
                        JsonValue::U64(u64::from(util.max_override_ratio_bps)),
                    ),
                    (
                        "max_single_file_bytes",
                        JsonValue::U64(util.max_single_file_bytes),
                    ),
                    ("max_total_bytes", JsonValue::U64(util.max_total_bytes)),
                    (
                        "override_entry_count",
                        JsonValue::U64(util.override_entry_count),
                    ),
                    (
                        "override_ratio_bps",
                        JsonValue::U64(u64::from(util.override_ratio_bps)),
                    ),
                    ("total_bytes", JsonValue::U64(util.total_bytes)),
                    (
                        "total_bytes_bps",
                        JsonValue::U64(u64::from(util.total_bytes_bps)),
                    ),
                ]),
            ),
            (
                "verdict",
                JsonValue::string(self.audit_report.verdict.as_str()),
            ),
            ("violation_counts", violation_counts),
            ("violations", JsonValue::Array(violations)),
            (
                "warning_count",
                JsonValue::U64(self.audit_report.warning_count),
            ),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), HubError> {
        self.audit_report.to_canonical_ron_into(out).map_err(|err| {
            sandbox_failed_error(
                "mod-sandbox-audit",
                ModSandboxAuditOutputFormat::Ron,
                "MOD_SANDBOX_RON_SERIALIZE_FAILED",
                format!("failed to serialize mod sandbox audit report to RON: {err}"),
            )
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxPolicyCliReport {
    pub schema_version: u64,
    pub policy_digest_blake3: [u8; 32],
    pub policy: ModSandboxQuotaPolicy,
}

impl ModSandboxPolicyCliReport {
    #[must_use]
    pub fn policy_digest_hex(&self) -> String {
        hash_to_hex(&self.policy_digest_blake3)
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let p = &self.policy;
        let _ = write!(
            out,
            "mod-sandbox-audit show-policy: status=ok exit_code={EXIT_OK} preset={} schema_version={} max_file_count={} max_total_bytes={} max_single_file_bytes={} max_path_depth={} max_override_ratio_bps={} warning_threshold_bps={} require_content_digest={} allowed_extensions={} denied_extensions={} allowed_mount_prefixes={} denied_mount_prefixes={} allowed_mount_domains={} denied_mount_domains={} policy_digest_blake3={}\n",
            p.preset.as_str(),
            p.schema_version,
            p.max_file_count,
            p.max_total_bytes,
            p.max_single_file_bytes,
            p.max_path_depth,
            p.max_override_ratio_bps,
            p.warning_threshold_bps,
            p.require_content_digest,
            p.allowed_extensions.len(),
            p.denied_extensions.len(),
            p.allowed_mount_prefixes.len(),
            p.denied_mount_prefixes.len(),
            p.allowed_mount_domains.len(),
            p.denied_mount_domains.len(),
            self.policy_digest_hex(),
        );
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(384);
        self.to_plain_text_into(&mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) {
        self.policy.to_deterministic_json_into(out, true);
    }

    #[must_use]
    pub fn to_deterministic_json(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), HubError> {
        self.policy.to_canonical_ron_into(out).map_err(|err| {
            sandbox_failed_error(
                "mod-sandbox-audit show-policy",
                ModSandboxAuditOutputFormat::Ron,
                "MOD_SANDBOX_POLICY_RON_SERIALIZE_FAILED",
                format!("failed to serialize mod sandbox quota policy to RON: {err}"),
            )
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }
}

#[must_use]
pub fn mod_sandbox_audit_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub mod-sandbox-audit [audit] (--manifest <manifest.ron|json> | --input <manifest.ron|json> | <manifest.ron|json>) [--preset strict|standard|permissive] [--policy <policy.ron|json>] [--fail-on-warn] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-audit show-policy|presets [--preset strict|standard|permissive] [--policy <policy.ron|json>] [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub fn parse_mod_sandbox_policy_str(
    raw: &str,
) -> Result<ModSandboxQuotaPolicy, ModSandboxQuotaError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(ModSandboxQuotaError::Deserialize {
            message: String::from("mod sandbox quota policy input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        ModSandboxQuotaPolicy::from_json_str(&normalized)
    } else {
        ModSandboxQuotaPolicy::from_ron_str(&normalized)
    }
}

pub fn parse_mod_sandbox_package_input_str(raw: &str) -> Result<ModAuditPackageInput, String> {
    let normalized = normalize_lf(raw);
    if normalized.len() > MAX_MOD_SANDBOX_QUOTA_BYTES {
        return Err(format!(
            "mod sandbox audit input size {} bytes exceeds maximum {MAX_MOD_SANDBOX_QUOTA_BYTES} bytes",
            normalized.len()
        ));
    }
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(String::from("mod sandbox audit input is empty"));
    }

    if trimmed.starts_with('{') {
        let parsed = ParsedJson::parse(&normalized)
            .map_err(|err| format!("failed to parse JSON mod manifest: {err}"))?;
        let obj = parsed
            .as_object()
            .map_err(|err| format!("expected top-level JSON object: {err}"))?;
        if obj.contains_key("plan_digest_blake3") {
            let plan = ModDeltaPlan::from_json_str(&normalized)
                .map_err(|err| format!("invalid ModDeltaPlan JSON: {err}"))?;
            return Ok(package_input_from_delta_plan(&plan));
        }
        if obj.contains_key("manifest_digest_blake3") {
            let manifest = ModDeltaManifest::from_json_str(&normalized)
                .map_err(|err| format!("invalid ModDeltaManifest JSON: {err}"))?;
            return Ok(package_input_from_delta_manifest(&manifest));
        }
        return decode_package_input_from_json(obj);
    }

    let parsed = parse_ron_to_json(&normalized)
        .map_err(|err| format!("failed to parse RON mod manifest: {err}"))?;
    let obj = parsed
        .as_object()
        .map_err(|err| format!("expected top-level RON struct: {err}"))?;
    if obj.contains_key("plan_digest_blake3") {
        let plan = ModDeltaPlan::from_ron_str(&normalized)
            .map_err(|err| format!("invalid ModDeltaPlan RON: {err}"))?;
        return Ok(package_input_from_delta_plan(&plan));
    }
    if obj.contains_key("manifest_digest_blake3") {
        let manifest = ModDeltaManifest::from_ron_str(&normalized)
            .map_err(|err| format!("invalid ModDeltaManifest RON: {err}"))?;
        return Ok(package_input_from_delta_manifest(&manifest));
    }
    if obj.contains_key("integrity") {
        let manifest = ModManifest::from_ron_str(&normalized)
            .map_err(|err| format!("invalid ModManifest RON: {err}"))?;
        return Ok(package_input_from_mod_manifest(&manifest));
    }
    decode_package_input_from_json(obj)
}

pub fn audit_mod_sandbox_cli(
    options: &ModSandboxAuditCliOptions,
) -> Result<ModSandboxAuditCliReport, HubError> {
    let command = "mod-sandbox-audit";
    if options.manifest_path.as_os_str().is_empty() {
        return Err(sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            format!(
                "missing required manifest path\n\n{}",
                mod_sandbox_audit_usage_text()
            ),
        ));
    }

    let policy = load_policy(
        options.preset,
        options.policy_path.as_deref(),
        command,
        options.format,
    )?;

    let raw_manifest = read_utf8_file_limited(
        &options.manifest_path,
        MAX_MOD_SANDBOX_AUDIT_FILE_BYTES,
        command,
        options.format,
    )?;
    let package_input = parse_mod_sandbox_package_input_str(&raw_manifest).map_err(|err| {
        sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_MANIFEST_PARSE_FAILED",
            err,
        )
    })?;

    let audit_report = audit_mod_sandbox_quota(&package_input, &policy).map_err(|err| {
        sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_POLICY_INVALID",
            err.to_string(),
        )
    })?;

    let cli_report_digest_blake3 = compute_audit_cli_report_digest(
        &audit_report.policy_digest_blake3,
        &audit_report.report_digest_blake3,
        options.fail_on_warn,
    );

    Ok(ModSandboxAuditCliReport {
        schema_version: MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION,
        fail_on_warn: options.fail_on_warn,
        cli_report_digest_blake3,
        audit_report,
    })
}

pub fn show_mod_sandbox_policy_cli(
    options: &ModSandboxPolicyCliOptions,
) -> Result<ModSandboxPolicyCliReport, HubError> {
    let command = "mod-sandbox-audit show-policy";
    let policy = load_policy(
        options.preset,
        options.policy_path.as_deref(),
        command,
        options.format,
    )?;
    let policy_digest_blake3 = policy.compute_digest_blake3();
    Ok(ModSandboxPolicyCliReport {
        schema_version: MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION,
        policy_digest_blake3,
        policy,
    })
}

pub(crate) fn run_mod_sandbox_audit_subcommand(args: &[String]) -> Result<String, HubError> {
    let hint_format = sniff_output_format(args);
    let Some(first) = args.first().map(String::as_str) else {
        return Err(sandbox_failed_error(
            "mod-sandbox-audit",
            hint_format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            format!(
                "missing arguments for `mod-sandbox-audit`\n\n{}",
                mod_sandbox_audit_usage_text()
            ),
        ));
    };
    match first {
        "audit" => run_audit_cmd(&args[1..]),
        "show-policy" | "presets" => run_show_policy_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(mod_sandbox_audit_usage_text()),
        other if other.starts_with('-') => run_audit_cmd(args),
        other => Err(sandbox_failed_error(
            "mod-sandbox-audit",
            hint_format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            format!(
                "unknown `mod-sandbox-audit` subcommand `{other}`\n\n{}",
                mod_sandbox_audit_usage_text()
            ),
        )),
    }
}

fn run_audit_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-audit";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxAuditCliOptions::default();
    let mut has_manifest = false;
    let mut explicit_preset = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_audit_usage_text());
        } else if arg == "--manifest" || arg == "--input" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.manifest_path = PathBuf::from(value);
            has_manifest = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--manifest=")
            .or_else(|| arg.strip_prefix("--input="))
        {
            options.manifest_path = PathBuf::from(value);
            has_manifest = true;
            idx += 1;
        } else if arg == "--preset" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.preset = parse_preset_flag(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            explicit_preset = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--preset=") {
            options.preset = parse_preset_flag(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            explicit_preset = true;
            idx += 1;
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.policy_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            options.policy_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-warn"
            || arg == "--fail-on-warning"
            || arg == "--fail-on-warnings"
        {
            options.fail_on_warn = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAuditOutputFormat::parse(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAuditOutputFormat::parse(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAuditOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(sandbox_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `mod-sandbox-audit`\n\n{}",
                    mod_sandbox_audit_usage_text()
                ),
            ));
        } else if !has_manifest {
            options.manifest_path = PathBuf::from(arg);
            has_manifest = true;
            idx += 1;
        } else {
            return Err(sandbox_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_INVALID_ARGUMENTS",
                format!(
                    "unexpected positional argument `{arg}` for `mod-sandbox-audit`\n\n{}",
                    mod_sandbox_audit_usage_text()
                ),
            ));
        }
    }

    if !has_manifest {
        return Err(sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            format!(
                "missing required `--manifest <manifest.ron|json>`\n\n{}",
                mod_sandbox_audit_usage_text()
            ),
        ));
    }

    if explicit_preset && options.policy_path.is_some() {
        return Err(sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            String::from("cannot specify both `--preset` and `--policy`"),
        ));
    }

    let report = audit_mod_sandbox_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAuditOutputFormat::Text => report.to_plain_text(),
        ModSandboxAuditOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAuditOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAuditOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAuditOutputFormat::Ron => report.to_canonical_ron()?,
            ModSandboxAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()?
                } else if path_has_extension(out_path, "json") {
                    report.to_deterministic_json()
                } else {
                    report.to_plain_text()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".mod_sandbox_audit_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    if let Some((exit_code, code)) = report.gate_failure() {
        if exit_code == EXIT_MOD_SANDBOX_AUDIT_BLOCKED {
            return Err(HubError::ModSandboxAuditBlocked {
                code,
                report: rendered,
            });
        }
        return Err(HubError::ModSandboxAuditWarn {
            code,
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_show_policy_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-audit show-policy";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxPolicyCliOptions::default();
    let mut explicit_preset = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_audit_usage_text());
        } else if arg == "--preset" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.preset = parse_preset_flag(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            explicit_preset = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--preset=") {
            options.preset = parse_preset_flag(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            explicit_preset = true;
            idx += 1;
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.policy_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            options.policy_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAuditOutputFormat::parse(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAuditOutputFormat::parse(value).map_err(|msg| {
                sandbox_failed_error(command, hint_format, "MOD_SANDBOX_INVALID_ARGUMENTS", msg)
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAuditOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAuditOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else {
            return Err(sandbox_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `mod-sandbox-audit show-policy`\n\n{}",
                    mod_sandbox_audit_usage_text()
                ),
            ));
        }
    }

    if explicit_preset && options.policy_path.is_some() {
        return Err(sandbox_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            String::from("cannot specify both `--preset` and `--policy`"),
        ));
    }

    let report = show_mod_sandbox_policy_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAuditOutputFormat::Text => report.to_plain_text(),
        ModSandboxAuditOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAuditOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAuditOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAuditOutputFormat::Ron => report.to_canonical_ron()?,
            ModSandboxAuditOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()?
                } else if path_has_extension(out_path, "json") {
                    report.to_deterministic_json()
                } else {
                    report.to_plain_text()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".mod_sandbox_policy_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    Ok(rendered)
}

fn load_policy(
    preset: ModSandboxQuotaPreset,
    policy_path: Option<&Path>,
    command: &str,
    format: ModSandboxAuditOutputFormat,
) -> Result<ModSandboxQuotaPolicy, HubError> {
    if let Some(path) = policy_path {
        let raw = read_utf8_file_limited(path, MAX_MOD_SANDBOX_AUDIT_FILE_BYTES, command, format)?;
        parse_mod_sandbox_policy_str(&raw).map_err(|err| {
            sandbox_failed_error(
                command,
                format,
                "MOD_SANDBOX_POLICY_PARSE_FAILED",
                format!(
                    "failed to load policy `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })
    } else {
        Ok(ModSandboxQuotaPolicy::from_preset(preset))
    }
}

fn package_input_from_delta_manifest(manifest: &ModDeltaManifest) -> ModAuditPackageInput {
    let entries = manifest
        .files
        .values()
        .map(|file| {
            ModAuditAssetEntry::new(file.virtual_path.clone(), file.byte_len)
                .with_mount_domain("mod")
                .with_content_blake3_hex(file.content_blake3_hex())
        })
        .collect();
    ModAuditPackageInput::full_bundle(manifest.mod_id.clone(), entries)
}

fn package_input_from_delta_plan(plan: &ModDeltaPlan) -> ModAuditPackageInput {
    let entries = plan
        .entries
        .iter()
        .map(|entry| {
            let (byte_len, digest, action, overrides_baseline) = match entry.op {
                ModDeltaOpKind::Add => (
                    entry.target_byte_len.unwrap_or(0),
                    entry.target_blake3,
                    ModDeltaEntryAction::Add,
                    false,
                ),
                ModDeltaOpKind::Modify => (
                    entry.target_byte_len.unwrap_or(0),
                    entry.target_blake3,
                    ModDeltaEntryAction::Modify,
                    true,
                ),
                ModDeltaOpKind::Remove => (
                    entry.base_byte_len.unwrap_or(0),
                    entry.base_blake3,
                    ModDeltaEntryAction::Remove,
                    true,
                ),
            };
            let mut item = ModAuditAssetEntry::new(entry.virtual_path.clone(), byte_len)
                .with_mount_domain("mod_patch")
                .with_overrides_baseline(overrides_baseline)
                .with_delta_action(action);
            if let Some(hash) = digest {
                item = item.with_content_blake3_hex(hash_to_hex(&hash));
            }
            item
        })
        .collect();
    ModAuditPackageInput::delta_patch(plan.mod_id.clone(), entries)
}

fn package_input_from_mod_manifest(manifest: &ModManifest) -> ModAuditPackageInput {
    let entries = manifest
        .integrity
        .files
        .iter()
        .map(|(path, digest)| {
            let mut item =
                ModAuditAssetEntry::new(path.clone(), digest.bytes).with_mount_domain("mod");
            if let Some(blake3_hex) = &digest.blake3 {
                item = item.with_content_blake3_hex(blake3_hex.clone());
            }
            item
        })
        .collect();
    ModAuditPackageInput::full_bundle(manifest.id.clone(), entries)
}

fn decode_package_input_from_json(
    obj: &BTreeMap<String, ParsedJson>,
) -> Result<ModAuditPackageInput, String> {
    for key in obj.keys() {
        if !matches!(key.as_str(), "mod_id" | "package_kind" | "entries") {
            return Err(format!(
                "unknown field `{key}` in ModAuditPackageInput (expected `mod_id`, `package_kind`, `entries`)"
            ));
        }
    }
    let raw_mod_id = obj
        .get("mod_id")
        .ok_or_else(|| String::from("missing required field `mod_id`"))?
        .as_str()
        .map_err(|err| format!("invalid `mod_id`: {err}"))?;
    let mod_id = ModId::parse(raw_mod_id).map_err(|err| format!("invalid `mod_id`: {err}"))?;

    let raw_kind = obj
        .get("package_kind")
        .ok_or_else(|| String::from("missing required field `package_kind`"))?
        .as_str()
        .map_err(|err| format!("invalid `package_kind`: {err}"))?;
    let package_kind = parse_package_kind(raw_kind)?;

    let raw_entries = obj
        .get("entries")
        .ok_or_else(|| String::from("missing required field `entries`"))?
        .as_array()
        .map_err(|err| format!("invalid `entries`: {err}"))?;

    let mut entries = Vec::with_capacity(raw_entries.len());
    for (idx, item) in raw_entries.iter().enumerate() {
        let entry_obj = item
            .as_object()
            .map_err(|err| format!("entries[{idx}] must be an object/struct: {err}"))?;
        entries.push(decode_asset_entry_from_json(entry_obj, idx)?);
    }

    Ok(ModAuditPackageInput {
        mod_id,
        package_kind,
        entries,
    })
}

fn decode_asset_entry_from_json(
    obj: &BTreeMap<String, ParsedJson>,
    idx: usize,
) -> Result<ModAuditAssetEntry, String> {
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "raw_path"
                | "byte_len"
                | "mount_domain"
                | "overrides_baseline"
                | "content_blake3_hex"
                | "delta_action"
        ) {
            return Err(format!(
                "unknown field `{key}` in ModAuditAssetEntry at entries[{idx}]"
            ));
        }
    }
    let raw_path = obj
        .get("raw_path")
        .ok_or_else(|| format!("missing `raw_path` at entries[{idx}]"))?
        .as_str()
        .map_err(|err| format!("invalid `raw_path` at entries[{idx}]: {err}"))?
        .to_owned();
    let byte_len = obj
        .get("byte_len")
        .ok_or_else(|| format!("missing `byte_len` at entries[{idx}]"))?
        .as_u64()
        .map_err(|err| format!("invalid `byte_len` at entries[{idx}]: {err}"))?;
    let mount_domain = match obj.get("mount_domain") {
        Some(v) => v
            .as_str()
            .map_err(|err| format!("invalid `mount_domain` at entries[{idx}]: {err}"))?
            .to_owned(),
        None => String::from("mod"),
    };
    let overrides_baseline = match obj.get("overrides_baseline") {
        Some(v) => v
            .as_bool()
            .map_err(|err| format!("invalid `overrides_baseline` at entries[{idx}]: {err}"))?,
        None => false,
    };
    let content_blake3_hex = match obj.get("content_blake3_hex") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => Some(
            v.as_str()
                .map_err(|err| format!("invalid `content_blake3_hex` at entries[{idx}]: {err}"))?
                .to_owned(),
        ),
    };
    let delta_action = match obj.get("delta_action") {
        None | Some(ParsedJson::Null) => None,
        Some(v) => {
            let raw = v
                .as_str()
                .map_err(|err| format!("invalid `delta_action` at entries[{idx}]: {err}"))?;
            Some(parse_delta_action(raw)?)
        }
    };

    Ok(ModAuditAssetEntry {
        raw_path,
        byte_len,
        mount_domain,
        overrides_baseline,
        content_blake3_hex,
        delta_action,
    })
}

fn parse_package_kind(raw: &str) -> Result<ModPackageKind, String> {
    match raw {
        "FullBundle" | "full-bundle" | "full_bundle" | "full" => Ok(ModPackageKind::FullBundle),
        "DeltaPatch" | "delta-patch" | "delta_patch" | "delta" => Ok(ModPackageKind::DeltaPatch),
        other => Err(format!(
            "unknown package_kind `{other}` (expected `FullBundle` or `DeltaPatch`)"
        )),
    }
}

fn parse_delta_action(raw: &str) -> Result<ModDeltaEntryAction, String> {
    match raw {
        "Add" | "add" => Ok(ModDeltaEntryAction::Add),
        "Modify" | "modify" => Ok(ModDeltaEntryAction::Modify),
        "Remove" | "remove" => Ok(ModDeltaEntryAction::Remove),
        other => Err(format!(
            "unknown delta_action `{other}` (expected `Add`, `Modify`, or `Remove`)"
        )),
    }
}

fn parse_preset_flag(raw: &str) -> Result<ModSandboxQuotaPreset, String> {
    match raw {
        "strict" | "Strict" => Ok(ModSandboxQuotaPreset::Strict),
        "standard" | "Standard" => Ok(ModSandboxQuotaPreset::Standard),
        "permissive" | "Permissive" => Ok(ModSandboxQuotaPreset::Permissive),
        other => Err(format!(
            "invalid preset `{other}` (expected `strict`, `standard`, or `permissive`)"
        )),
    }
}

fn violation_to_json(violation: &ModSandboxViolation) -> JsonValue {
    JsonValue::object([
        ("detail", JsonValue::string(&violation.detail)),
        ("kind", JsonValue::string(violation.kind.as_str())),
        (
            "path",
            violation
                .path
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("severity", JsonValue::string(violation.severity.as_str())),
    ])
}

fn compute_audit_cli_report_digest(
    policy_digest: &[u8; 32],
    report_digest: &[u8; 32],
    fail_on_warn: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_AUDIT_CLI_DIGEST_DOMAIN);
    hasher.write_u64(MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(policy_digest);
    hasher.write_bytes(report_digest);
    hasher.write_bytes(&[u8::from(fail_on_warn)]);
    hasher.finalize()
}

fn sniff_output_format(args: &[String]) -> ModSandboxAuditOutputFormat {
    let mut format = ModSandboxAuditOutputFormat::Text;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            format = ModSandboxAuditOutputFormat::Json;
        } else if arg == "--ron" {
            format = ModSandboxAuditOutputFormat::Ron;
        } else if arg == "--format" {
            if let Some(next) = args.get(idx + 1)
                && let Ok(parsed) = ModSandboxAuditOutputFormat::parse(next)
            {
                format = parsed;
            }
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(parsed) = ModSandboxAuditOutputFormat::parse(val)
        {
            format = parsed;
        }
        idx += 1;
    }
    format
}

fn next_flag_value<'a>(
    args: &'a [String],
    idx: usize,
    flag: &str,
    command: &str,
    format: ModSandboxAuditOutputFormat,
) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_INVALID_ARGUMENTS",
            format!(
                "missing value for `{flag}`\n\n{}",
                mod_sandbox_audit_usage_text()
            ),
        )
    })
}

fn sandbox_failed_error(
    command: &str,
    format: ModSandboxAuditOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::ModSandboxAuditFailed {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_MOD_SANDBOX_AUDIT_FAILED,
            code,
            &message,
        ),
    }
}

fn format_error_payload(
    command: &str,
    format: ModSandboxAuditOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        ModSandboxAuditOutputFormat::Json => {
            let mut out = JsonValue::object([
                ("command", JsonValue::string(command)),
                ("error_code", JsonValue::string(code)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("message", JsonValue::string(message)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("failed")),
            ])
            .to_pretty_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out
        }
        ModSandboxAuditOutputFormat::Ron => {
            let mut out = String::with_capacity(160 + command.len() + message.len());
            out.push_str("ModSandboxAuditCliError(\n    command: \"");
            push_escaped_ron_str(command, &mut out);
            let _ = write!(
                out,
                "\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \""
            );
            push_escaped_ron_str(message, &mut out);
            out.push_str("\",\n)\n");
            out
        }
        ModSandboxAuditOutputFormat::Text => {
            format!(
                "{command}: status=failed error_code={code} exit_code={exit_code} message={message}\n"
            )
        }
    }
}

fn push_escaped_ron_str(raw: &str, out: &mut String) {
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
}

fn path_has_extension(path: &Path, expected: &str) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(expected))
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

fn read_utf8_file_limited(
    path: &Path,
    max_bytes: u64,
    command: &str,
    format: ModSandboxAuditOutputFormat,
) -> Result<String, HubError> {
    let meta = fs::metadata(path).map_err(|err| {
        sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_IO_ERROR",
            format!("cannot read `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    if meta.len() > max_bytes {
        return Err(sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} bytes exceeds maximum {max_bytes} bytes",
                normalize_display_path(path),
                meta.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| {
        sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_IO_ERROR",
            format!("failed reading `{}`: {err}", normalize_display_path(path)),
        )
    })?;
    String::from_utf8(bytes).map_err(|err| {
        sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_INVALID_UTF8",
            format!(
                "invalid UTF-8 in `{}` at byte {}: {}",
                normalize_display_path(path),
                err.utf8_error().valid_up_to(),
                err.utf8_error()
            ),
        )
    })
}

fn atomic_write_normalized_lf(
    path: &Path,
    prefix: &str,
    content: &str,
    command: &str,
    format: ModSandboxAuditOutputFormat,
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
        sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_IO_ERROR",
            format!(
                "failed creating parent directory `{}`: {err}",
                normalize_display_path(parent)
            ),
        )
    })?;

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let tmp_path = parent.join(format!("{prefix}{pid}-{seq}.tmp"));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(0))?;
        let mut read_back = Vec::with_capacity(bytes.len());
        file.read_to_end(&mut read_back)?;
        if raw_blake3(&read_back) != expected_digest {
            return Err(std::io::Error::other(
                "read-back digest verification failed",
            ));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_IO_ERROR",
            format!(
                "failed writing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(sandbox_failed_error(
            command,
            format,
            "MOD_SANDBOX_IO_ERROR",
            format!(
                "failed committing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    Ok(())
}

fn raw_blake3(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(bytes);
    hasher.finalize()
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

fn parse_ron_to_json(input: &str) -> Result<ParsedJson, String> {
    let mut parser = RonParser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing RON tokens at byte offset {}", parser.pos));
    }
    Ok(val)
}

impl RonParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.bytes[self.pos..].starts_with(b"//") {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
            } else if self.bytes[self.pos..].starts_with(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos + 1 < self.bytes.len() {
                    if self.bytes[self.pos] == b'*' && self.bytes[self.pos + 1] == b'/' {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    return Err(String::from("unterminated RON block comment"));
                }
            } else {
                return Ok(());
            }
        }
    }

    fn parse_value(&mut self) -> Result<ParsedJson, String> {
        self.skip_ws_and_comments()?;
        self.depth += 1;
        if self.depth > MAX_MOD_SANDBOX_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum of {MAX_MOD_SANDBOX_RON_DEPTH}"
            ));
        }
        let result = match self.peek() {
            Some(b'(') => self.parse_struct_body(),
            Some(b'{') => self.parse_map(),
            Some(b'[') => self.parse_list(),
            Some(b'"') => self.parse_string().map(ParsedJson::String),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' => self.parse_ident_value(),
            Some(other) => Err(format!(
                "unexpected RON character `{}` at offset {}",
                other as char, self.pos
            )),
            None => Err(String::from("unexpected end of RON input")),
        };
        self.depth -= 1;
        result
    }

    fn parse_ident_value(&mut self) -> Result<ParsedJson, String> {
        let ident = self.parse_ident()?;
        self.skip_ws_and_comments()?;
        match ident.as_str() {
            "true" => Ok(ParsedJson::Bool(true)),
            "false" => Ok(ParsedJson::Bool(false)),
            "None" => Ok(ParsedJson::Null),
            "Some" => {
                self.expect_byte(b'(')?;
                let inner = self.parse_value()?;
                self.skip_ws_and_comments()?;
                if self.peek() == Some(b',') {
                    self.pos += 1;
                    self.skip_ws_and_comments()?;
                }
                self.expect_byte(b')')?;
                Ok(inner)
            }
            _ => {
                if self.peek() == Some(b'(') {
                    self.parse_struct_body()
                } else {
                    Ok(ParsedJson::String(ident))
                }
            }
        }
    }

    fn parse_struct_body(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'(')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            }
            let key = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON struct field `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b')') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            } else {
                return Err(format!(
                    "expected `,` or `)` in RON struct at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_map(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            }
            let key = if self.peek() == Some(b'"') {
                self.parse_string()?
            } else {
                self.parse_ident()?
            };
            self.skip_ws_and_comments()?;
            self.expect_byte(b':')?;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("duplicate RON map key `{key}`"));
            }
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(ParsedJson::Object(map));
            } else {
                return Err(format!(
                    "expected `,` or `}}` in RON map at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_list(&mut self) -> Result<ParsedJson, String> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedJson::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(ParsedJson::Array(items));
            } else {
                return Err(format!(
                    "expected `,` or `]` in RON list at offset {}",
                    self.pos
                ));
            }
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(format!("expected RON identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(str::to_owned)
            .map_err(|err| format!("invalid UTF-8 in RON identifier: {err}"))
    }

    fn parse_number(&mut self) -> Result<ParsedJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(format!("invalid RON number at offset {start}"));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 in RON number: {err}"))?;
        Ok(ParsedJson::Number(raw.replace('_', "")))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| String::from("unterminated RON escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'0' => out.push('\0'),
                        other => {
                            return Err(format!("unsupported RON escape `\\{}`", other as char));
                        }
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|err| format!("invalid UTF-8 in RON string: {err}"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected end of RON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated RON string"))
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(other) => Err(format!(
                "expected `{}` at offset {}, got `{}`",
                expected as char, self.pos, other as char
            )),
            None => Err(format!(
                "expected `{}` at offset {}, reached EOF",
                expected as char, self.pos
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn parse_policy_ron_json_and_crlf_match() {
        let policy = ModSandboxQuotaPolicy::strict();
        let ron_crlf = policy
            .to_canonical_ron()
            .expect("policy ron")
            .replace('\n', "\r\n");
        let json_crlf = policy.to_deterministic_json(true).replace('\n', "\r\n");

        let parsed_ron = parse_mod_sandbox_policy_str(&ron_crlf).expect("parse policy ron crlf");
        let parsed_json = parse_mod_sandbox_policy_str(&json_crlf).expect("parse policy json crlf");
        assert_eq!(parsed_ron, policy);
        assert_eq!(parsed_json, policy);
    }

    #[test]
    fn parse_package_input_ron_and_json_match() {
        let digest = sample_digest(0xab);
        let ron_input = format!(
            "ModAuditPackageInput(\r\n  mod_id: \"mod.sample\",\r\n  package_kind: FullBundle,\r\n  entries: [\r\n    ModAuditAssetEntry(\r\n      raw_path: \"textures/hero.png\",\r\n      byte_len: 1024,\r\n      mount_domain: \"mod\",\r\n      overrides_baseline: false,\r\n      content_blake3_hex: Some(\"{digest}\"),\r\n      delta_action: None,\r\n    ),\r\n  ],\r\n)\r\n"
        );
        let json_input = format!(
            "{{\r\n  \"mod_id\": \"mod.sample\",\r\n  \"package_kind\": \"FullBundle\",\r\n  \"entries\": [\r\n    {{\r\n      \"raw_path\": \"textures/hero.png\",\r\n      \"byte_len\": 1024,\r\n      \"mount_domain\": \"mod\",\r\n      \"overrides_baseline\": false,\r\n      \"content_blake3_hex\": \"{digest}\",\r\n      \"delta_action\": null\r\n    }}\r\n  ]\r\n}}\r\n"
        );
        let from_ron = parse_mod_sandbox_package_input_str(&ron_input).expect("ron input");
        let from_json = parse_mod_sandbox_package_input_str(&json_input).expect("json input");
        assert_eq!(from_ron, from_json);
        assert_eq!(from_ron.entries.len(), 1);
    }

    #[test]
    fn into_writers_clear_and_match_allocating_helpers() {
        let policy = ModSandboxQuotaPolicy::standard();
        let input = ModAuditPackageInput::full_bundle(
            ModId::parse("mod.clean").expect("mod id"),
            vec![
                ModAuditAssetEntry::new("textures/albedo.png", 4096)
                    .with_content_blake3_hex(sample_digest(0x11)),
            ],
        );
        let audit_report = audit_mod_sandbox_quota(&input, &policy).expect("audit");
        let cli_report = ModSandboxAuditCliReport {
            schema_version: MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION,
            fail_on_warn: false,
            cli_report_digest_blake3: compute_audit_cli_report_digest(
                &audit_report.policy_digest_blake3,
                &audit_report.report_digest_blake3,
                false,
            ),
            audit_report,
        };

        let mut buf = String::from("stale-buffer-content");
        cli_report.to_plain_text_into(&mut buf);
        assert_eq!(buf, cli_report.to_plain_text());
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));

        cli_report.to_deterministic_json_into(&mut buf);
        assert_eq!(buf, cli_report.to_deterministic_json());
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));

        cli_report
            .to_canonical_ron_into(&mut buf)
            .expect("ron into");
        assert_eq!(buf, cli_report.to_canonical_ron().expect("ron"));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));

        let policy_report = ModSandboxPolicyCliReport {
            schema_version: MOD_SANDBOX_AUDIT_CLI_JSON_SCHEMA_VERSION,
            policy_digest_blake3: policy.compute_digest_blake3(),
            policy,
        };
        policy_report.to_plain_text_into(&mut buf);
        assert_eq!(buf, policy_report.to_plain_text());
        policy_report.to_deterministic_json_into(&mut buf);
        assert_eq!(buf, policy_report.to_deterministic_json());
        policy_report
            .to_canonical_ron_into(&mut buf)
            .expect("policy ron into");
        assert_eq!(buf, policy_report.to_canonical_ron().expect("policy ron"));
    }
}
