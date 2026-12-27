use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_assets::{
    MAX_MOD_SANDBOX_ATTESTATION_BYTES, ModId, ModPackageKind, ModSandboxAttestationBundle,
    ModSandboxAttestationDecision, ModSandboxAttestationDiagnostic,
    ModSandboxAttestationDiagnosticKind, ModSandboxAttestationDiagnosticSeverity,
    ModSandboxAttestationError, ModSandboxAttestationVerificationReport,
    ModSandboxAttestationVerifyOptions, ModSandboxAuditVerdict, ModSandboxQuotaPolicy,
    ModSandboxQuotaPreset, ModSandboxRevocationList, ModSandboxUtilization, ModSandboxViolation,
    verify_mod_sandbox_attestation,
};
use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::{JsonValue, ParsedJson};
use crate::mod_sandbox_audit_cli::{
    parse_mod_sandbox_package_input_str, parse_mod_sandbox_policy_str,
};
use crate::{
    EXIT_MOD_SANDBOX_ATTESTATION_DENIED, EXIT_MOD_SANDBOX_ATTESTATION_FAILED,
    EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND, EXIT_OK, HubError,
};

pub const MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION: u64 = 1;
pub const MOD_SANDBOX_ATTESTATION_VERIFY_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-attestation-verify-cli:v1\0";
pub const MOD_SANDBOX_ATTESTATION_INSPECT_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-attestation-inspect-cli:v1\0";
pub const MOD_SANDBOX_ATTESTATION_DIFF_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-attestation-diff-cli:v1\0";
pub const MOD_SANDBOX_ATTESTATION_REVOCATION_CLI_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-hub:mod-sandbox-attestation-revocation-cli:v1\0";
pub const MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES: u64 =
    MAX_MOD_SANDBOX_ATTESTATION_BYTES as u64;
pub const MAX_MOD_SANDBOX_ATTESTATION_BATCH_INPUTS: usize = 256;

const MAX_ATTESTATION_RON_DEPTH: usize = 64;
const REVOCATION_LIST_DIGEST_DOMAIN: &[u8] = b"unbound-engine-hub:mod-sandbox-revocation-list:v1\0";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModSandboxAttestationOutputFormat {
    #[default]
    Text,
    Json,
    Ron,
}

impl ModSandboxAttestationOutputFormat {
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

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationVerifyCliOptions {
    pub bundle_path: PathBuf,
    pub current_epoch: Option<u64>,
    pub allow_warnings: bool,
    pub expected_preset: Option<ModSandboxQuotaPreset>,
    pub expected_policy_path: Option<PathBuf>,
    pub expected_package_digest_blake3: Option<[u8; 32]>,
    pub manifest_path: Option<PathBuf>,
    pub revocations_path: Option<PathBuf>,
    pub inline_revocations: ModSandboxRevocationList,
    pub format: ModSandboxAttestationOutputFormat,
    pub out_path: Option<PathBuf>,
}

impl ModSandboxAttestationVerifyCliOptions {
    #[must_use]
    pub fn for_bundle(bundle_path: PathBuf) -> Self {
        Self {
            bundle_path,
            allow_warnings: true,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationVerifyCliReport {
    pub schema_version: u64,
    pub allow_warnings: bool,
    pub issuer_id: String,
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    pub policy_preset: ModSandboxQuotaPreset,
    pub bundle_verdict: ModSandboxAuditVerdict,
    pub revocation_list_digest_blake3: [u8; 32],
    pub cli_report_digest_blake3: [u8; 32],
    pub verification_report: ModSandboxAttestationVerificationReport,
}

impl ModSandboxAttestationVerifyCliReport {
    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn revocation_list_digest_hex(&self) -> String {
        hash_to_hex(&self.revocation_list_digest_blake3)
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        self.verification_report.report_digest_hex()
    }

    #[must_use]
    pub fn attestation_digest_hex(&self) -> String {
        self.verification_report.attestation_digest_hex()
    }

    #[must_use]
    pub fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if !self.verification_report.is_denied() {
            return None;
        }
        let code = if self
            .verification_report
            .has_diagnostic(ModSandboxAttestationDiagnosticKind::RevocationHit)
        {
            "MOD_SANDBOX_ATTESTATION_REVOKED"
        } else if self
            .verification_report
            .has_diagnostic(ModSandboxAttestationDiagnosticKind::SelfDigestTampered)
        {
            "MOD_SANDBOX_ATTESTATION_TAMPERED"
        } else {
            "MOD_SANDBOX_ATTESTATION_DENIED"
        };
        Some((EXIT_MOD_SANDBOX_ATTESTATION_DENIED, code))
    }

    #[must_use]
    pub fn gate_passed(&self) -> bool {
        self.gate_failure().is_none()
    }

    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self.gate_failure() {
            Some((code, _)) => code,
            None => EXIT_OK,
        }
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let status = match self.verification_report.decision {
            ModSandboxAttestationDecision::Allow => "ok",
            ModSandboxAttestationDecision::AllowWithWarnings => "warn",
            ModSandboxAttestationDecision::Deny => "denied",
        };
        let _ = write!(
            out,
            "mod-sandbox-attestation verify: status={status} exit_code={} decision={} mod_id={} package_kind={} issuer_id={} epoch={} window={}..={} policy_preset={} bundle_verdict={} allow_warnings={} infos={} warnings={} errors={} attestation_digest_blake3={} revocation_list_digest_blake3={} report_digest_blake3={} cli_report_digest_blake3={}",
            self.exit_code(),
            self.verification_report.decision.as_str(),
            self.verification_report.mod_id.as_str(),
            self.verification_report.package_kind.as_str(),
            self.issuer_id,
            self.verification_report.current_epoch,
            self.issued_epoch,
            self.valid_until_epoch,
            self.policy_preset.as_str(),
            self.bundle_verdict.as_str(),
            self.allow_warnings,
            self.verification_report.info_count,
            self.verification_report.warning_count,
            self.verification_report.error_count,
            self.attestation_digest_hex(),
            self.revocation_list_digest_hex(),
            self.report_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for diag in &self.verification_report.diagnostics {
            let field = diag.field.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} field={} detail={}",
                diag.severity.as_str(),
                diag.kind.as_str(),
                field,
                diag.detail,
            );
        }
        out.push('\n');
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(384 + self.verification_report.diagnostics.len() * 112);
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
        let status = match self.verification_report.decision {
            ModSandboxAttestationDecision::Allow => "ok",
            ModSandboxAttestationDecision::AllowWithWarnings => "warn",
            ModSandboxAttestationDecision::Deny => "denied",
        };
        let error_code = self
            .gate_failure()
            .map_or(JsonValue::Null, |(_, code)| JsonValue::string(code));
        let diagnostic_counts = JsonValue::object(
            self.verification_report
                .diagnostic_counts
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let diagnostics: Vec<JsonValue> = self
            .verification_report
            .diagnostics
            .iter()
            .map(diagnostic_to_json)
            .collect();

        JsonValue::object([
            ("allow_warnings", JsonValue::Bool(self.allow_warnings)),
            (
                "attestation_digest_blake3",
                JsonValue::string(self.attestation_digest_hex()),
            ),
            (
                "bundle_verdict",
                JsonValue::string(self.bundle_verdict.as_str()),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            (
                "command",
                JsonValue::string("mod-sandbox-attestation verify"),
            ),
            (
                "current_epoch",
                JsonValue::U64(self.verification_report.current_epoch),
            ),
            (
                "decision",
                JsonValue::string(self.verification_report.decision.as_str()),
            ),
            ("diagnostic_counts", diagnostic_counts),
            ("diagnostics", JsonValue::Array(diagnostics)),
            ("error_code", error_code),
            (
                "error_count",
                JsonValue::U64(self.verification_report.error_count),
            ),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            (
                "info_count",
                JsonValue::U64(self.verification_report.info_count),
            ),
            ("issued_epoch", JsonValue::U64(self.issued_epoch)),
            ("issuer_id", JsonValue::string(&self.issuer_id)),
            (
                "mod_id",
                JsonValue::string(self.verification_report.mod_id.as_str()),
            ),
            (
                "package_kind",
                JsonValue::string(self.verification_report.package_kind.as_str()),
            ),
            (
                "policy_preset",
                JsonValue::string(self.policy_preset.as_str()),
            ),
            (
                "report_digest_blake3",
                JsonValue::string(self.report_digest_hex()),
            ),
            (
                "revocation_list_digest_blake3",
                JsonValue::string(self.revocation_list_digest_hex()),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            ("valid_until_epoch", JsonValue::U64(self.valid_until_epoch)),
            (
                "warning_count",
                JsonValue::U64(self.verification_report.warning_count),
            ),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), HubError> {
        self.verification_report
            .to_canonical_ron_into(out)
            .map_err(|err| {
                attestation_failed_error(
                    "mod-sandbox-attestation verify",
                    ModSandboxAttestationOutputFormat::Ron,
                    "MOD_SANDBOX_ATTESTATION_RON_SERIALIZE_FAILED",
                    format!("failed to serialize verification report to RON: {err}"),
                )
            })
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationInspectCliOptions {
    pub bundle_path: PathBuf,
    pub allow_unverified: bool,
    pub format: ModSandboxAttestationOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationInspectCliReport {
    pub schema_version: u64,
    pub self_digest_valid: bool,
    pub computed_attestation_digest_blake3: [u8; 32],
    pub cli_report_digest_blake3: [u8; 32],
    pub bundle: ModSandboxAttestationBundle,
}

impl ModSandboxAttestationInspectCliReport {
    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub fn computed_attestation_digest_hex(&self) -> String {
        hash_to_hex(&self.computed_attestation_digest_blake3)
    }

    #[must_use]
    pub fn exit_code(&self, allow_unverified: bool) -> u8 {
        if !self.self_digest_valid && !allow_unverified {
            EXIT_MOD_SANDBOX_ATTESTATION_DENIED
        } else {
            EXIT_OK
        }
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let integrity = if self.self_digest_valid {
            "verified"
        } else {
            "tampered"
        };
        let b = &self.bundle;
        let u = &b.utilization;
        let _ = write!(
            out,
            "mod-sandbox-attestation inspect: status={} integrity={integrity} mod_id={} package_kind={} issuer_id={} window={}..={} policy_preset={} verdict={} files={}/{} ({}bps) bytes={}/{} ({}bps) largest_file={}/{} ({}bps) max_depth={}/{} overrides={} ({}/{}bps) audited_paths={} warnings={} blocks={} tags={} policy_digest_blake3={} package_digest_blake3={} audit_report_digest_blake3={} attestation_digest_blake3={} computed_attestation_digest_blake3={} cli_report_digest_blake3={}",
            if self.self_digest_valid {
                "ok"
            } else {
                "tampered"
            },
            b.mod_id.as_str(),
            b.package_kind.as_str(),
            b.issuer_id,
            b.issued_epoch,
            b.valid_until_epoch,
            b.policy_preset.as_str(),
            b.verdict.as_str(),
            u.file_count,
            u.max_file_count,
            u.file_count_bps,
            u.total_bytes,
            u.max_total_bytes,
            u.total_bytes_bps,
            u.largest_file_bytes,
            u.max_single_file_bytes,
            u.largest_file_bps,
            u.max_observed_path_depth,
            u.max_allowed_path_depth,
            u.override_entry_count,
            u.override_ratio_bps,
            u.max_override_ratio_bps,
            b.audited_paths.len(),
            b.warning_count,
            b.block_count,
            b.tags.len(),
            b.policy_digest_hex(),
            b.package_digest_hex(),
            b.audit_report_digest_hex(),
            b.attestation_digest_hex(),
            self.computed_attestation_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for (k, v) in &b.tags {
            let _ = write!(out, "\n  tag {k}={v}");
        }
        for path in &b.audited_paths {
            let _ = write!(out, "\n  path {path}");
        }
        for warning in &b.warnings {
            let p = warning.path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} path={} detail={}",
                warning.severity.as_str(),
                warning.kind.as_str(),
                p,
                warning.detail,
            );
        }
        for blocker in &b.blockers {
            let p = blocker.path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  ! [{}] {} path={} detail={}",
                blocker.severity.as_str(),
                blocker.kind.as_str(),
                p,
                blocker.detail,
            );
        }
        out.push('\n');
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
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
        let b = &self.bundle;
        let status = if self.self_digest_valid {
            "ok"
        } else {
            "tampered"
        };
        let integrity_status = if self.self_digest_valid {
            "verified"
        } else {
            "tampered"
        };
        let audited_paths: Vec<JsonValue> = b.audited_paths.iter().map(JsonValue::string).collect();
        let tags = JsonValue::object(
            b.tags
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::string(v))),
        );
        let warnings: Vec<JsonValue> = b.warnings.iter().map(violation_to_json).collect();
        let blockers: Vec<JsonValue> = b.blockers.iter().map(violation_to_json).collect();

        JsonValue::object([
            (
                "attestation_digest_blake3",
                JsonValue::string(b.attestation_digest_hex()),
            ),
            (
                "audit_report_digest_blake3",
                JsonValue::string(b.audit_report_digest_hex()),
            ),
            ("audited_paths", JsonValue::Array(audited_paths)),
            ("block_count", JsonValue::U64(b.block_count)),
            ("blockers", JsonValue::Array(blockers)),
            (
                "bundle_schema_version",
                JsonValue::U64(u64::from(b.schema_version)),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            (
                "command",
                JsonValue::string("mod-sandbox-attestation inspect"),
            ),
            (
                "computed_attestation_digest_blake3",
                JsonValue::string(self.computed_attestation_digest_hex()),
            ),
            ("integrity_status", JsonValue::string(integrity_status)),
            ("issued_epoch", JsonValue::U64(b.issued_epoch)),
            ("issuer_id", JsonValue::string(&b.issuer_id)),
            ("mod_id", JsonValue::string(b.mod_id.as_str())),
            (
                "package_digest_blake3",
                JsonValue::string(b.package_digest_hex()),
            ),
            ("package_kind", JsonValue::string(b.package_kind.as_str())),
            (
                "policy_digest_blake3",
                JsonValue::string(b.policy_digest_hex()),
            ),
            ("policy_preset", JsonValue::string(b.policy_preset.as_str())),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("self_digest_valid", JsonValue::Bool(self.self_digest_valid)),
            ("status", JsonValue::string(status)),
            ("tags", tags),
            ("utilization", utilization_to_json(&b.utilization)),
            ("valid_until_epoch", JsonValue::U64(b.valid_until_epoch)),
            ("verdict", JsonValue::string(b.verdict.as_str())),
            ("warning_count", JsonValue::U64(b.warning_count)),
            ("warnings", JsonValue::Array(warnings)),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), HubError> {
        self.bundle.to_canonical_ron_into(out).map_err(|err| {
            attestation_failed_error(
                "mod-sandbox-attestation inspect",
                ModSandboxAttestationOutputFormat::Ron,
                "MOD_SANDBOX_ATTESTATION_RON_SERIALIZE_FAILED",
                format!("failed to serialize attestation bundle to RON: {err}"),
            )
        })
    }

    pub fn to_canonical_ron(&self) -> Result<String, HubError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModSandboxAttestationDiffSubjectKind {
    AttestationBundle,
    VerificationReport,
}

impl ModSandboxAttestationDiffSubjectKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationBundle => "attestation_bundle",
            Self::VerificationReport => "verification_report",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationUtilizationDelta {
    pub file_count_delta: i64,
    pub file_count_bps_delta: i64,
    pub total_bytes_delta: i64,
    pub total_bytes_bps_delta: i64,
    pub largest_file_bytes_delta: i64,
    pub largest_file_bps_delta: i64,
    pub max_observed_path_depth_delta: i64,
    pub override_entry_count_delta: i64,
    pub override_ratio_bps_delta: i64,
}

impl ModSandboxAttestationUtilizationDelta {
    #[must_use]
    pub const fn has_changes(&self) -> bool {
        self.file_count_delta != 0
            || self.file_count_bps_delta != 0
            || self.total_bytes_delta != 0
            || self.total_bytes_bps_delta != 0
            || self.largest_file_bytes_delta != 0
            || self.largest_file_bps_delta != 0
            || self.max_observed_path_depth_delta != 0
            || self.override_entry_count_delta != 0
            || self.override_ratio_bps_delta != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxAttestationDiffCliOptions {
    pub before_path: PathBuf,
    pub after_path: PathBuf,
    pub fail_on_regression: bool,
    pub fail_on_changes: bool,
    pub format: ModSandboxAttestationOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationDiffCliReport {
    pub schema_version: u64,
    pub subject_kind: ModSandboxAttestationDiffSubjectKind,
    pub before_mod_id: ModId,
    pub after_mod_id: ModId,
    pub before_digest_hex: String,
    pub after_digest_hex: String,
    pub before_status: String,
    pub after_status: String,
    pub has_changes: bool,
    pub has_regression: bool,
    pub regression_reasons: Vec<String>,
    pub warning_count_delta: i64,
    pub blocker_or_error_count_delta: i64,
    pub utilization_delta: Option<ModSandboxAttestationUtilizationDelta>,
    pub added_paths: Vec<String>,
    pub removed_paths: Vec<String>,
    pub added_violations: Vec<ModSandboxViolation>,
    pub removed_violations: Vec<ModSandboxViolation>,
    pub added_diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    pub removed_diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    pub changed_fields: Vec<String>,
    pub fail_on_regression: bool,
    pub fail_on_changes: bool,
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationDiffCliReport {
    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub const fn gate_failure(&self) -> Option<(u8, &'static str)> {
        if self.fail_on_regression && self.has_regression {
            return Some((
                EXIT_MOD_SANDBOX_ATTESTATION_DENIED,
                "MOD_SANDBOX_ATTESTATION_DIFF_REGRESSION",
            ));
        }
        if self.fail_on_changes && self.has_changes {
            return Some((
                EXIT_MOD_SANDBOX_ATTESTATION_DENIED,
                "MOD_SANDBOX_ATTESTATION_DIFF_CHANGED",
            ));
        }
        None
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
        let status = if self.gate_failure().is_some() {
            "denied"
        } else if self.has_regression {
            "regressed"
        } else if self.has_changes {
            "changed"
        } else {
            "unchanged"
        };
        let _ = write!(
            out,
            "mod-sandbox-attestation diff: status={status} exit_code={} subject_kind={} mod_id={}->{} status_transition={}->{} has_changes={} has_regression={} warning_delta={:+} blocker_or_error_delta={:+} added_paths={} removed_paths={} added_violations={} removed_violations={} added_diagnostics={} removed_diagnostics={} before_digest_blake3={} after_digest_blake3={} cli_report_digest_blake3={}",
            self.exit_code(),
            self.subject_kind.as_str(),
            self.before_mod_id.as_str(),
            self.after_mod_id.as_str(),
            self.before_status,
            self.after_status,
            self.has_changes,
            self.has_regression,
            self.warning_count_delta,
            self.blocker_or_error_count_delta,
            self.added_paths.len(),
            self.removed_paths.len(),
            self.added_violations.len(),
            self.removed_violations.len(),
            self.added_diagnostics.len(),
            self.removed_diagnostics.len(),
            self.before_digest_hex,
            self.after_digest_hex,
            self.cli_report_digest_hex(),
        );
        if let Some(u) = &self.utilization_delta {
            let _ = write!(
                out,
                "\n  utilization_delta: files={:+} ({:+}bps) bytes={:+} ({:+}bps) largest_file={:+} ({:+}bps) max_depth={:+} overrides={:+} ({:+}bps)",
                u.file_count_delta,
                u.file_count_bps_delta,
                u.total_bytes_delta,
                u.total_bytes_bps_delta,
                u.largest_file_bytes_delta,
                u.largest_file_bps_delta,
                u.max_observed_path_depth_delta,
                u.override_entry_count_delta,
                u.override_ratio_bps_delta,
            );
        }
        for field in &self.changed_fields {
            let _ = write!(out, "\n  ~ field={field}");
        }
        for reason in &self.regression_reasons {
            let _ = write!(out, "\n  ! regression={reason}");
        }
        for path in &self.added_paths {
            let _ = write!(out, "\n  + path={path}");
        }
        for path in &self.removed_paths {
            let _ = write!(out, "\n  - path={path}");
        }
        for v in &self.added_violations {
            let p = v.path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  + violation [{}] {} path={} detail={}",
                v.severity.as_str(),
                v.kind.as_str(),
                p,
                v.detail
            );
        }
        for v in &self.removed_violations {
            let p = v.path.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  - violation [{}] {} path={} detail={}",
                v.severity.as_str(),
                v.kind.as_str(),
                p,
                v.detail
            );
        }
        for d in &self.added_diagnostics {
            let f = d.field.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  + diagnostic [{}] {} field={} detail={}",
                d.severity.as_str(),
                d.kind.as_str(),
                f,
                d.detail
            );
        }
        for d in &self.removed_diagnostics {
            let f = d.field.as_deref().unwrap_or("-");
            let _ = write!(
                out,
                "\n  - diagnostic [{}] {} field={} detail={}",
                d.severity.as_str(),
                d.kind.as_str(),
                f,
                d.detail
            );
        }
        out.push('\n');
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(512);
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
        let status = if self.gate_failure().is_some() {
            "denied"
        } else if self.has_regression {
            "regressed"
        } else if self.has_changes {
            "changed"
        } else {
            "unchanged"
        };
        let error_code = self
            .gate_failure()
            .map_or(JsonValue::Null, |(_, code)| JsonValue::string(code));
        let util_json = match &self.utilization_delta {
            Some(u) => JsonValue::object([
                (
                    "file_count_bps_delta",
                    JsonValue::I64(u.file_count_bps_delta),
                ),
                ("file_count_delta", JsonValue::I64(u.file_count_delta)),
                (
                    "largest_file_bps_delta",
                    JsonValue::I64(u.largest_file_bps_delta),
                ),
                (
                    "largest_file_bytes_delta",
                    JsonValue::I64(u.largest_file_bytes_delta),
                ),
                (
                    "max_observed_path_depth_delta",
                    JsonValue::I64(u.max_observed_path_depth_delta),
                ),
                (
                    "override_entry_count_delta",
                    JsonValue::I64(u.override_entry_count_delta),
                ),
                (
                    "override_ratio_bps_delta",
                    JsonValue::I64(u.override_ratio_bps_delta),
                ),
                (
                    "total_bytes_bps_delta",
                    JsonValue::I64(u.total_bytes_bps_delta),
                ),
                ("total_bytes_delta", JsonValue::I64(u.total_bytes_delta)),
            ]),
            None => JsonValue::Null,
        };

        JsonValue::object([
            (
                "added_diagnostics",
                JsonValue::Array(
                    self.added_diagnostics
                        .iter()
                        .map(diagnostic_to_json)
                        .collect(),
                ),
            ),
            (
                "added_paths",
                JsonValue::Array(self.added_paths.iter().map(JsonValue::string).collect()),
            ),
            (
                "added_violations",
                JsonValue::Array(
                    self.added_violations
                        .iter()
                        .map(violation_to_json)
                        .collect(),
                ),
            ),
            (
                "after_digest_blake3",
                JsonValue::string(&self.after_digest_hex),
            ),
            (
                "after_mod_id",
                JsonValue::string(self.after_mod_id.as_str()),
            ),
            ("after_status", JsonValue::string(&self.after_status)),
            (
                "before_digest_blake3",
                JsonValue::string(&self.before_digest_hex),
            ),
            (
                "before_mod_id",
                JsonValue::string(self.before_mod_id.as_str()),
            ),
            ("before_status", JsonValue::string(&self.before_status)),
            (
                "blocker_or_error_count_delta",
                JsonValue::I64(self.blocker_or_error_count_delta),
            ),
            (
                "changed_fields",
                JsonValue::Array(self.changed_fields.iter().map(JsonValue::string).collect()),
            ),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            ("command", JsonValue::string("mod-sandbox-attestation diff")),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("fail_on_changes", JsonValue::Bool(self.fail_on_changes)),
            (
                "fail_on_regression",
                JsonValue::Bool(self.fail_on_regression),
            ),
            ("has_changes", JsonValue::Bool(self.has_changes)),
            ("has_regression", JsonValue::Bool(self.has_regression)),
            (
                "regression_reasons",
                JsonValue::Array(
                    self.regression_reasons
                        .iter()
                        .map(JsonValue::string)
                        .collect(),
                ),
            ),
            (
                "removed_diagnostics",
                JsonValue::Array(
                    self.removed_diagnostics
                        .iter()
                        .map(diagnostic_to_json)
                        .collect(),
                ),
            ),
            (
                "removed_paths",
                JsonValue::Array(self.removed_paths.iter().map(JsonValue::string).collect()),
            ),
            (
                "removed_violations",
                JsonValue::Array(
                    self.removed_violations
                        .iter()
                        .map(violation_to_json)
                        .collect(),
                ),
            ),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
            (
                "subject_kind",
                JsonValue::string(self.subject_kind.as_str()),
            ),
            ("utilization_delta", util_json),
            (
                "warning_count_delta",
                JsonValue::I64(self.warning_count_delta),
            ),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let status = if self.gate_failure().is_some() {
            "denied"
        } else if self.has_regression {
            "regressed"
        } else if self.has_changes {
            "changed"
        } else {
            "unchanged"
        };
        out.push_str("ModSandboxAttestationDiffReport(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    status: \"{status}\",");
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(out, "    subject_kind: \"{}\",", self.subject_kind.as_str());
        let _ = writeln!(
            out,
            "    before_mod_id: \"{}\",",
            self.before_mod_id.as_str()
        );
        let _ = writeln!(out, "    after_mod_id: \"{}\",", self.after_mod_id.as_str());
        let _ = writeln!(out, "    before_status: \"{}\",", self.before_status);
        let _ = writeln!(out, "    after_status: \"{}\",", self.after_status);
        let _ = writeln!(
            out,
            "    before_digest_blake3: \"{}\",",
            self.before_digest_hex
        );
        let _ = writeln!(
            out,
            "    after_digest_blake3: \"{}\",",
            self.after_digest_hex
        );
        let _ = writeln!(out, "    has_changes: {},", self.has_changes);
        let _ = writeln!(out, "    has_regression: {},", self.has_regression);
        let _ = writeln!(
            out,
            "    warning_count_delta: {},",
            self.warning_count_delta
        );
        let _ = writeln!(
            out,
            "    blocker_or_error_count_delta: {},",
            self.blocker_or_error_count_delta
        );
        out.push_str("    changed_fields: ");
        write_ron_str_list(out, &self.changed_fields);
        out.push_str(",\n    regression_reasons: ");
        write_ron_str_list(out, &self.regression_reasons);
        out.push_str(",\n    added_paths: ");
        write_ron_str_list(out, &self.added_paths);
        out.push_str(",\n    removed_paths: ");
        write_ron_str_list(out, &self.removed_paths);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        out.push_str(")\n");
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModSandboxRevocationCategory {
    AttestationDigest,
    PackageDigest,
    ModId,
    IssuerId,
}

impl ModSandboxRevocationCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AttestationDigest => "attestation_digest",
            Self::PackageDigest => "package_digest",
            Self::ModId => "mod_id",
            Self::IssuerId => "issuer_id",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRevocationCheckEntry {
    pub source_path: String,
    pub mod_id: ModId,
    pub package_kind: ModPackageKind,
    pub issuer_id: String,
    pub attestation_digest_hex: String,
    pub package_digest_hex: String,
    pub self_digest_valid: bool,
    pub revoked: bool,
    pub matched_categories: Vec<ModSandboxRevocationCategory>,
    pub matched_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModSandboxRevocationCheckCliOptions {
    pub revocations_path: Option<PathBuf>,
    pub inline_revocations: ModSandboxRevocationList,
    pub bundle_paths: Vec<PathBuf>,
    pub scan_dirs: Vec<PathBuf>,
    pub format: ModSandboxAttestationOutputFormat,
    pub out_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxRevocationCheckCliReport {
    pub schema_version: u64,
    pub checked_count: u64,
    pub revoked_count: u64,
    pub clean_count: u64,
    pub hit_counts_by_category: BTreeMap<ModSandboxRevocationCategory, u64>,
    pub entries: Vec<ModSandboxRevocationCheckEntry>,
    pub revocation_list_digest_blake3: [u8; 32],
    pub cli_report_digest_blake3: [u8; 32],
}

impl ModSandboxRevocationCheckCliReport {
    #[must_use]
    pub fn revocation_list_digest_hex(&self) -> String {
        hash_to_hex(&self.revocation_list_digest_blake3)
    }

    #[must_use]
    pub fn cli_report_digest_hex(&self) -> String {
        hash_to_hex(&self.cli_report_digest_blake3)
    }

    #[must_use]
    pub const fn has_revocations(&self) -> bool {
        self.revoked_count > 0
    }

    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.revoked_count > 0 {
            EXIT_MOD_SANDBOX_ATTESTATION_DENIED
        } else {
            EXIT_OK
        }
    }

    pub fn to_plain_text_into(&self, out: &mut String) {
        out.clear();
        let status = if self.revoked_count > 0 {
            "revoked"
        } else {
            "ok"
        };
        let _ = write!(
            out,
            "mod-sandbox-attestation check-revocation: status={status} exit_code={} checked={} revoked={} clean={} revocation_list_digest_blake3={} cli_report_digest_blake3={}",
            self.exit_code(),
            self.checked_count,
            self.revoked_count,
            self.clean_count,
            self.revocation_list_digest_hex(),
            self.cli_report_digest_hex(),
        );
        for (cat, count) in &self.hit_counts_by_category {
            let _ = write!(out, "\n  category {}={count}", cat.as_str());
        }
        for entry in &self.entries {
            let state = if entry.revoked { "REVOKED" } else { "CLEAN" };
            let cats: Vec<&str> = entry
                .matched_categories
                .iter()
                .map(|c| c.as_str())
                .collect();
            let _ = write!(
                out,
                "\n  - [{state}] mod_id={} issuer_id={} package_kind={} self_digest_valid={} categories=[{}] attestation_digest={} path={}",
                entry.mod_id.as_str(),
                entry.issuer_id,
                entry.package_kind.as_str(),
                entry.self_digest_valid,
                cats.join(","),
                entry.attestation_digest_hex,
                entry.source_path,
            );
            for reason in &entry.matched_reasons {
                let _ = write!(out, "\n    * {reason}");
            }
        }
        out.push('\n');
    }

    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::with_capacity(384 + self.entries.len() * 160);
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
        let status = if self.revoked_count > 0 {
            "revoked"
        } else {
            "ok"
        };
        let error_code = if self.revoked_count > 0 {
            JsonValue::string("MOD_SANDBOX_ATTESTATION_REVOKED")
        } else {
            JsonValue::Null
        };
        let hit_counts = JsonValue::object(
            self.hit_counts_by_category
                .iter()
                .map(|(k, v)| (k.as_str(), JsonValue::U64(*v))),
        );
        let entries: Vec<JsonValue> = self
            .entries
            .iter()
            .map(|e| {
                JsonValue::object([
                    (
                        "attestation_digest_blake3",
                        JsonValue::string(&e.attestation_digest_hex),
                    ),
                    ("issuer_id", JsonValue::string(&e.issuer_id)),
                    (
                        "matched_categories",
                        JsonValue::Array(
                            e.matched_categories
                                .iter()
                                .map(|c| JsonValue::string(c.as_str()))
                                .collect(),
                        ),
                    ),
                    (
                        "matched_reasons",
                        JsonValue::Array(e.matched_reasons.iter().map(JsonValue::string).collect()),
                    ),
                    ("mod_id", JsonValue::string(e.mod_id.as_str())),
                    (
                        "package_digest_blake3",
                        JsonValue::string(&e.package_digest_hex),
                    ),
                    ("package_kind", JsonValue::string(e.package_kind.as_str())),
                    ("revoked", JsonValue::Bool(e.revoked)),
                    ("self_digest_valid", JsonValue::Bool(e.self_digest_valid)),
                    ("source_path", JsonValue::string(&e.source_path)),
                ])
            })
            .collect();

        JsonValue::object([
            ("checked_count", JsonValue::U64(self.checked_count)),
            ("clean_count", JsonValue::U64(self.clean_count)),
            (
                "cli_report_digest_blake3",
                JsonValue::string(self.cli_report_digest_hex()),
            ),
            (
                "command",
                JsonValue::string("mod-sandbox-attestation check-revocation"),
            ),
            ("entries", JsonValue::Array(entries)),
            ("error_code", error_code),
            ("exit_code", JsonValue::U64(u64::from(self.exit_code()))),
            ("hit_counts_by_category", hit_counts),
            (
                "revocation_list_digest_blake3",
                JsonValue::string(self.revocation_list_digest_hex()),
            ),
            ("revoked_count", JsonValue::U64(self.revoked_count)),
            ("schema_version", JsonValue::U64(self.schema_version)),
            ("status", JsonValue::string(status)),
        ])
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) {
        out.clear();
        let status = if self.revoked_count > 0 {
            "revoked"
        } else {
            "ok"
        };
        out.push_str("ModSandboxRevocationCheckReport(\n");
        let _ = writeln!(out, "    schema_version: {},", self.schema_version);
        let _ = writeln!(out, "    status: \"{status}\",");
        let _ = writeln!(out, "    exit_code: {},", self.exit_code());
        let _ = writeln!(out, "    checked_count: {},", self.checked_count);
        let _ = writeln!(out, "    revoked_count: {},", self.revoked_count);
        let _ = writeln!(out, "    clean_count: {},", self.clean_count);
        out.push_str("    hit_counts_by_category: {");
        for (idx, (cat, count)) in self.hit_counts_by_category.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "\"{}\": {count}", cat.as_str());
        }
        out.push_str("},\n");
        out.push_str("    entries: [\n");
        for entry in &self.entries {
            out.push_str("        ModSandboxRevocationCheckEntry(\n");
            out.push_str("            source_path: \"");
            push_escaped_ron_str(&entry.source_path, out);
            out.push_str("\",\n");
            let _ = writeln!(out, "            mod_id: \"{}\",", entry.mod_id.as_str());
            let _ = writeln!(
                out,
                "            package_kind: \"{}\",",
                entry.package_kind.as_str()
            );
            out.push_str("            issuer_id: \"");
            push_escaped_ron_str(&entry.issuer_id, out);
            out.push_str("\",\n");
            let _ = writeln!(
                out,
                "            attestation_digest_blake3: \"{}\",",
                entry.attestation_digest_hex
            );
            let _ = writeln!(
                out,
                "            package_digest_blake3: \"{}\",",
                entry.package_digest_hex
            );
            let _ = writeln!(
                out,
                "            self_digest_valid: {},",
                entry.self_digest_valid
            );
            let _ = writeln!(out, "            revoked: {},", entry.revoked);
            let cats: Vec<String> = entry
                .matched_categories
                .iter()
                .map(|c| c.as_str().to_owned())
                .collect();
            out.push_str("            matched_categories: ");
            write_ron_str_list(out, &cats);
            out.push_str(",\n            matched_reasons: ");
            write_ron_str_list(out, &entry.matched_reasons);
            out.push_str(",\n        ),\n");
        }
        out.push_str("    ],\n");
        let _ = writeln!(
            out,
            "    revocation_list_digest_blake3: \"{}\",",
            self.revocation_list_digest_hex()
        );
        let _ = writeln!(
            out,
            "    cli_report_digest_blake3: \"{}\",",
            self.cli_report_digest_hex()
        );
        out.push_str(")\n");
    }

    #[must_use]
    pub fn to_canonical_ron(&self) -> String {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out);
        out
    }
}

#[must_use]
pub fn mod_sandbox_attestation_usage_text() -> String {
    [
        "USAGE:",
        "  unbound-engine-hub mod-sandbox-attestation verify (--bundle <file.json|ron> | --attestation <file.json|ron> | <file.json|ron>) [--epoch <u64>] [--revocations <revocations.json|ron>] [--revoke-attestation <hex64>]... [--revoke-package <hex64>]... [--revoke-mod <mod_id>]... [--revoke-issuer <issuer_id>]... [--preset strict|standard|permissive | --policy <policy.ron|json>] [--expected-package-digest <hex64>] [--manifest <manifest.ron|json>] [--fail-on-warn] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation inspect (--bundle <file.json|ron> | --attestation <file.json|ron> | <file.json|ron>) [--allow-unverified] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation diff (--before <before.json|ron> --after <after.json|ron> | <before.json|ron> <after.json|ron>) [--fail-on-regression] [--fail-on-changes] [--format text|json|ron] [--json] [--ron] [--out <path>]",
        "  unbound-engine-hub mod-sandbox-attestation check-revocation [--revocations <revocations.json|ron>] [--revoke-attestation <hex64>]... [--revoke-package <hex64>]... [--revoke-mod <mod_id>]... [--revoke-issuer <issuer_id>]... [--bundle <file.json|ron>]... [--dir <dir>]... [<file.json|ron>]... [--format text|json|ron] [--json] [--ron] [--out <path>]",
    ]
    .join("\n")
}

pub fn parse_mod_sandbox_attestation_bundle_str(
    raw: &str,
) -> Result<ModSandboxAttestationBundle, ModSandboxAttestationError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(ModSandboxAttestationError::Deserialize {
            message: String::from("mod sandbox attestation bundle input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        ModSandboxAttestationBundle::from_json_str_unverified(&normalized)
    } else {
        ModSandboxAttestationBundle::from_ron_str_unverified(&normalized)
    }
}

pub fn parse_mod_sandbox_verification_report_str(
    raw: &str,
) -> Result<ModSandboxAttestationVerificationReport, ModSandboxAttestationError> {
    let normalized = normalize_lf(raw);
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(ModSandboxAttestationError::Deserialize {
            message: String::from("mod sandbox verification report input is empty"),
        });
    }
    if trimmed.starts_with('{') {
        ModSandboxAttestationVerificationReport::from_json_str(&normalized)
    } else {
        ModSandboxAttestationVerificationReport::from_ron_str(&normalized)
    }
}

pub fn parse_mod_sandbox_revocation_list_str(
    raw: &str,
) -> Result<ModSandboxRevocationList, String> {
    let normalized = normalize_lf(raw);
    if normalized.len() > MAX_MOD_SANDBOX_ATTESTATION_BYTES {
        return Err(format!(
            "revocation list size {} bytes exceeds maximum {MAX_MOD_SANDBOX_ATTESTATION_BYTES} bytes",
            normalized.len()
        ));
    }
    let trimmed = normalized.trim_start();
    if trimmed.is_empty() {
        return Err(String::from("mod sandbox revocation list input is empty"));
    }

    let parsed = if trimmed.starts_with('{') {
        ParsedJson::parse(&normalized)
            .map_err(|err| format!("failed to parse JSON revocation list: {err}"))?
    } else {
        parse_ron_to_json(&normalized)
            .map_err(|err| format!("failed to parse RON revocation list: {err}"))?
    };

    let obj = parsed
        .as_object()
        .map_err(|err| format!("expected top-level object/struct for revocation list: {err}"))?;

    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "revoked_attestation_digests"
                | "revoked_package_digests"
                | "revoked_mod_ids"
                | "revoked_issuers"
        ) {
            return Err(format!("unknown field `{key}` in ModSandboxRevocationList"));
        }
    }

    let mut list = ModSandboxRevocationList::new();
    if let Some(val) = obj.get("revoked_attestation_digests") {
        let items = val
            .as_array()
            .map_err(|err| format!("invalid `revoked_attestation_digests`: {err}"))?;
        for (idx, item) in items.iter().enumerate() {
            let s = item
                .as_str()
                .map_err(|err| format!("invalid `revoked_attestation_digests[{idx}]`: {err}"))?;
            list = list.revoke_attestation_digest(s);
        }
    }
    if let Some(val) = obj.get("revoked_package_digests") {
        let items = val
            .as_array()
            .map_err(|err| format!("invalid `revoked_package_digests`: {err}"))?;
        for (idx, item) in items.iter().enumerate() {
            let s = item
                .as_str()
                .map_err(|err| format!("invalid `revoked_package_digests[{idx}]`: {err}"))?;
            list = list.revoke_package_digest(s);
        }
    }
    if let Some(val) = obj.get("revoked_mod_ids") {
        let items = val
            .as_array()
            .map_err(|err| format!("invalid `revoked_mod_ids`: {err}"))?;
        for (idx, item) in items.iter().enumerate() {
            let s = item
                .as_str()
                .map_err(|err| format!("invalid `revoked_mod_ids[{idx}]`: {err}"))?;
            let mod_id = ModId::parse(s)
                .map_err(|err| format!("invalid ModId at `revoked_mod_ids[{idx}]`: {err}"))?;
            list = list.revoke_mod_id(mod_id);
        }
    }
    if let Some(val) = obj.get("revoked_issuers") {
        let items = val
            .as_array()
            .map_err(|err| format!("invalid `revoked_issuers`: {err}"))?;
        for (idx, item) in items.iter().enumerate() {
            let s = item
                .as_str()
                .map_err(|err| format!("invalid `revoked_issuers[{idx}]`: {err}"))?;
            list = list.revoke_issuer(s);
        }
    }
    Ok(list)
}

pub fn verify_mod_sandbox_attestation_cli(
    options: &ModSandboxAttestationVerifyCliOptions,
) -> Result<ModSandboxAttestationVerifyCliReport, HubError> {
    let command = "mod-sandbox-attestation verify";
    if options.bundle_path.as_os_str().is_empty() {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required attestation bundle path\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }
    if options.expected_preset.is_some() && options.expected_policy_path.is_some() {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            String::from("cannot specify both `--preset` and `--policy`"),
        ));
    }

    let raw_bundle = read_utf8_file_limited(
        &options.bundle_path,
        MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
        command,
        options.format,
    )?;
    let bundle = parse_mod_sandbox_attestation_bundle_str(&raw_bundle).map_err(|err| {
        attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_PARSE_FAILED",
            format!(
                "failed to parse attestation bundle `{}`: {err}",
                normalize_display_path(&options.bundle_path)
            ),
        )
    })?;

    let expected_policy = load_optional_policy(
        options.expected_preset,
        options.expected_policy_path.as_deref(),
        command,
        options.format,
    )?;

    let expected_input = if let Some(manifest_path) = &options.manifest_path {
        let raw_manifest = read_utf8_file_limited(
            manifest_path,
            MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
            command,
            options.format,
        )?;
        let parsed = parse_mod_sandbox_package_input_str(&raw_manifest).map_err(|err| {
            attestation_failed_error(
                command,
                options.format,
                "MOD_SANDBOX_ATTESTATION_MANIFEST_PARSE_FAILED",
                format!(
                    "failed to parse manifest `{}`: {err}",
                    normalize_display_path(manifest_path)
                ),
            )
        })?;
        Some(parsed)
    } else {
        None
    };

    let revocations = load_and_merge_revocations(
        options.revocations_path.as_deref(),
        &options.inline_revocations,
        command,
        options.format,
    )?;
    let revocation_list_digest_blake3 = compute_revocation_list_digest(&revocations);

    let effective_epoch = options.current_epoch.unwrap_or(bundle.issued_epoch);
    let mut verify_opts = ModSandboxAttestationVerifyOptions::at_epoch(effective_epoch)
        .with_allow_warnings(options.allow_warnings)
        .with_revocations(revocations);
    if let Some(policy) = expected_policy {
        verify_opts = verify_opts.with_expected_policy(policy);
    }
    if let Some(pkg_digest) = options.expected_package_digest_blake3 {
        verify_opts = verify_opts.with_expected_package_digest(pkg_digest);
    }
    if let Some(pkg_input) = expected_input {
        verify_opts = verify_opts.with_expected_package_input(pkg_input);
    }

    let verification_report = verify_mod_sandbox_attestation(&bundle, &verify_opts);
    let cli_report_digest_blake3 = compute_verify_cli_report_digest(
        &verification_report.report_digest_blake3,
        &revocation_list_digest_blake3,
        options.allow_warnings,
    );

    Ok(ModSandboxAttestationVerifyCliReport {
        schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
        allow_warnings: options.allow_warnings,
        issuer_id: bundle.issuer_id,
        issued_epoch: bundle.issued_epoch,
        valid_until_epoch: bundle.valid_until_epoch,
        policy_preset: bundle.policy_preset,
        bundle_verdict: bundle.verdict,
        revocation_list_digest_blake3,
        cli_report_digest_blake3,
        verification_report,
    })
}

pub fn inspect_mod_sandbox_attestation_cli(
    options: &ModSandboxAttestationInspectCliOptions,
) -> Result<ModSandboxAttestationInspectCliReport, HubError> {
    let command = "mod-sandbox-attestation inspect";
    if options.bundle_path.as_os_str().is_empty() {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required attestation bundle path\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }

    let raw_bundle = read_utf8_file_limited(
        &options.bundle_path,
        MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
        command,
        options.format,
    )?;
    let bundle = parse_mod_sandbox_attestation_bundle_str(&raw_bundle).map_err(|err| {
        attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_PARSE_FAILED",
            format!(
                "failed to parse attestation bundle `{}`: {err}",
                normalize_display_path(&options.bundle_path)
            ),
        )
    })?;

    let computed_attestation_digest_blake3 = bundle.compute_digest_blake3();
    let self_digest_valid = computed_attestation_digest_blake3 == bundle.attestation_digest_blake3;
    let cli_report_digest_blake3 = compute_inspect_cli_report_digest(
        &bundle.attestation_digest_blake3,
        &computed_attestation_digest_blake3,
        self_digest_valid,
    );

    Ok(ModSandboxAttestationInspectCliReport {
        schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
        self_digest_valid,
        computed_attestation_digest_blake3,
        cli_report_digest_blake3,
        bundle,
    })
}

enum DiffArtifact {
    Bundle(Box<ModSandboxAttestationBundle>),
    Report(Box<ModSandboxAttestationVerificationReport>),
}

fn parse_diff_artifact(raw: &str) -> Result<DiffArtifact, String> {
    if let Ok(bundle) = parse_mod_sandbox_attestation_bundle_str(raw) {
        return Ok(DiffArtifact::Bundle(Box::new(bundle)));
    }
    if let Ok(report) = parse_mod_sandbox_verification_report_str(raw) {
        return Ok(DiffArtifact::Report(Box::new(report)));
    }
    let bundle_err = parse_mod_sandbox_attestation_bundle_str(raw)
        .err()
        .map_or_else(String::new, |e| e.to_string());
    let report_err = parse_mod_sandbox_verification_report_str(raw)
        .err()
        .map_or_else(String::new, |e| e.to_string());
    Err(format!(
        "input is neither a valid ModSandboxAttestationBundle ({bundle_err}) nor a valid ModSandboxAttestationVerificationReport ({report_err})"
    ))
}

pub fn diff_mod_sandbox_attestation_cli(
    options: &ModSandboxAttestationDiffCliOptions,
) -> Result<ModSandboxAttestationDiffCliReport, HubError> {
    let command = "mod-sandbox-attestation diff";
    if options.before_path.as_os_str().is_empty() || options.after_path.as_os_str().is_empty() {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required `--before` and `--after` paths\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }

    let raw_before = read_utf8_file_limited(
        &options.before_path,
        MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
        command,
        options.format,
    )?;
    let raw_after = read_utf8_file_limited(
        &options.after_path,
        MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
        command,
        options.format,
    )?;

    let before = parse_diff_artifact(&raw_before).map_err(|err| {
        attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_PARSE_FAILED",
            format!(
                "failed to parse `--before` `{}`: {err}",
                normalize_display_path(&options.before_path)
            ),
        )
    })?;
    let after = parse_diff_artifact(&raw_after).map_err(|err| {
        attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_PARSE_FAILED",
            format!(
                "failed to parse `--after` `{}`: {err}",
                normalize_display_path(&options.after_path)
            ),
        )
    })?;

    match (before, after) {
        (DiffArtifact::Bundle(b), DiffArtifact::Bundle(a)) => Ok(diff_bundles(
            &b,
            &a,
            options.fail_on_regression,
            options.fail_on_changes,
        )),
        (DiffArtifact::Report(b), DiffArtifact::Report(a)) => Ok(diff_verification_reports(
            &b,
            &a,
            options.fail_on_regression,
            options.fail_on_changes,
        )),
        _ => Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_DIFF_KIND_MISMATCH",
            String::from(
                "cannot diff an attestation bundle against a verification report; both inputs must have the same artifact kind",
            ),
        )),
    }
}

fn diff_bundles(
    before: &ModSandboxAttestationBundle,
    after: &ModSandboxAttestationBundle,
    fail_on_regression: bool,
    fail_on_changes: bool,
) -> ModSandboxAttestationDiffCliReport {
    let mut changed_fields = Vec::new();
    let mut regression_reasons = Vec::new();

    if before.mod_id != after.mod_id {
        changed_fields.push(String::from("mod_id"));
    }
    if before.package_kind != after.package_kind {
        changed_fields.push(String::from("package_kind"));
    }
    if before.issuer_id != after.issuer_id {
        changed_fields.push(String::from("issuer_id"));
    }
    if before.issued_epoch != after.issued_epoch {
        changed_fields.push(String::from("issued_epoch"));
    }
    if before.valid_until_epoch != after.valid_until_epoch {
        changed_fields.push(String::from("valid_until_epoch"));
    }
    if before.policy_preset != after.policy_preset {
        changed_fields.push(String::from("policy_preset"));
    }
    if before.policy_digest_blake3 != after.policy_digest_blake3 {
        changed_fields.push(String::from("policy_digest_blake3"));
    }
    if before.package_digest_blake3 != after.package_digest_blake3 {
        changed_fields.push(String::from("package_digest_blake3"));
    }
    if before.audit_report_digest_blake3 != after.audit_report_digest_blake3 {
        changed_fields.push(String::from("audit_report_digest_blake3"));
    }
    if before.verdict != after.verdict {
        changed_fields.push(String::from("verdict"));
    }
    if before.tags != after.tags {
        changed_fields.push(String::from("tags"));
    }
    if before.attestation_digest_blake3 != after.attestation_digest_blake3 {
        changed_fields.push(String::from("attestation_digest_blake3"));
    }

    let util_delta = ModSandboxAttestationUtilizationDelta {
        file_count_delta: signed_delta_u64(
            before.utilization.file_count,
            after.utilization.file_count,
        ),
        file_count_bps_delta: signed_delta_u64(
            u64::from(before.utilization.file_count_bps),
            u64::from(after.utilization.file_count_bps),
        ),
        total_bytes_delta: signed_delta_u64(
            before.utilization.total_bytes,
            after.utilization.total_bytes,
        ),
        total_bytes_bps_delta: signed_delta_u64(
            u64::from(before.utilization.total_bytes_bps),
            u64::from(after.utilization.total_bytes_bps),
        ),
        largest_file_bytes_delta: signed_delta_u64(
            before.utilization.largest_file_bytes,
            after.utilization.largest_file_bytes,
        ),
        largest_file_bps_delta: signed_delta_u64(
            u64::from(before.utilization.largest_file_bps),
            u64::from(after.utilization.largest_file_bps),
        ),
        max_observed_path_depth_delta: signed_delta_u64(
            u64::from(before.utilization.max_observed_path_depth),
            u64::from(after.utilization.max_observed_path_depth),
        ),
        override_entry_count_delta: signed_delta_u64(
            before.utilization.override_entry_count,
            after.utilization.override_entry_count,
        ),
        override_ratio_bps_delta: signed_delta_u64(
            u64::from(before.utilization.override_ratio_bps),
            u64::from(after.utilization.override_ratio_bps),
        ),
    };
    if util_delta.has_changes() {
        changed_fields.push(String::from("utilization"));
    }

    let added_paths: Vec<String> = after
        .audited_paths
        .difference(&before.audited_paths)
        .cloned()
        .collect();
    let removed_paths: Vec<String> = before
        .audited_paths
        .difference(&after.audited_paths)
        .cloned()
        .collect();

    let before_violations: BTreeSet<&ModSandboxViolation> = before
        .warnings
        .iter()
        .chain(before.blockers.iter())
        .collect();
    let after_violations: BTreeSet<&ModSandboxViolation> =
        after.warnings.iter().chain(after.blockers.iter()).collect();
    let added_violations: Vec<ModSandboxViolation> = after_violations
        .difference(&before_violations)
        .map(|v| (*v).clone())
        .collect();
    let removed_violations: Vec<ModSandboxViolation> = before_violations
        .difference(&after_violations)
        .map(|v| (*v).clone())
        .collect();

    let warning_count_delta = signed_delta_u64(before.warning_count, after.warning_count);
    let blocker_or_error_count_delta = signed_delta_u64(before.block_count, after.block_count);

    if verdict_rank(after.verdict) > verdict_rank(before.verdict) {
        regression_reasons.push(format!(
            "verdict regressed from {} to {}",
            before.verdict.as_str(),
            after.verdict.as_str()
        ));
    }
    if blocker_or_error_count_delta > 0 {
        regression_reasons.push(format!(
            "block_count increased by {blocker_or_error_count_delta} ({} -> {})",
            before.block_count, after.block_count
        ));
    }
    if warning_count_delta > 0 {
        regression_reasons.push(format!(
            "warning_count increased by {warning_count_delta} ({} -> {})",
            before.warning_count, after.warning_count
        ));
    }
    if before.verify_self_digest() && !after.verify_self_digest() {
        regression_reasons.push(String::from(
            "after bundle self-digest integrity is tampered",
        ));
    }

    let has_regression = !regression_reasons.is_empty();
    let has_changes = !changed_fields.is_empty()
        || !added_paths.is_empty()
        || !removed_paths.is_empty()
        || !added_violations.is_empty()
        || !removed_violations.is_empty();

    let before_digest_hex = before.attestation_digest_hex();
    let after_digest_hex = after.attestation_digest_hex();
    let cli_report_digest_blake3 = compute_diff_cli_report_digest(
        ModSandboxAttestationDiffSubjectKind::AttestationBundle,
        &before_digest_hex,
        &after_digest_hex,
        has_changes,
        has_regression,
        warning_count_delta,
        blocker_or_error_count_delta,
    );

    ModSandboxAttestationDiffCliReport {
        schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
        subject_kind: ModSandboxAttestationDiffSubjectKind::AttestationBundle,
        before_mod_id: before.mod_id.clone(),
        after_mod_id: after.mod_id.clone(),
        before_digest_hex,
        after_digest_hex,
        before_status: before.verdict.as_str().to_owned(),
        after_status: after.verdict.as_str().to_owned(),
        has_changes,
        has_regression,
        regression_reasons,
        warning_count_delta,
        blocker_or_error_count_delta,
        utilization_delta: Some(util_delta),
        added_paths,
        removed_paths,
        added_violations,
        removed_violations,
        added_diagnostics: Vec::new(),
        removed_diagnostics: Vec::new(),
        changed_fields,
        fail_on_regression,
        fail_on_changes,
        cli_report_digest_blake3,
    }
}

fn diff_verification_reports(
    before: &ModSandboxAttestationVerificationReport,
    after: &ModSandboxAttestationVerificationReport,
    fail_on_regression: bool,
    fail_on_changes: bool,
) -> ModSandboxAttestationDiffCliReport {
    let mut changed_fields = Vec::new();
    let mut regression_reasons = Vec::new();

    if before.mod_id != after.mod_id {
        changed_fields.push(String::from("mod_id"));
    }
    if before.package_kind != after.package_kind {
        changed_fields.push(String::from("package_kind"));
    }
    if before.current_epoch != after.current_epoch {
        changed_fields.push(String::from("current_epoch"));
    }
    if before.attestation_digest_blake3 != after.attestation_digest_blake3 {
        changed_fields.push(String::from("attestation_digest_blake3"));
    }
    if before.decision != after.decision {
        changed_fields.push(String::from("decision"));
    }
    if before.report_digest_blake3 != after.report_digest_blake3 {
        changed_fields.push(String::from("report_digest_blake3"));
    }

    let before_diags: BTreeSet<&ModSandboxAttestationDiagnostic> =
        before.diagnostics.iter().collect();
    let after_diags: BTreeSet<&ModSandboxAttestationDiagnostic> =
        after.diagnostics.iter().collect();
    let added_diagnostics: Vec<ModSandboxAttestationDiagnostic> = after_diags
        .difference(&before_diags)
        .map(|d| (*d).clone())
        .collect();
    let removed_diagnostics: Vec<ModSandboxAttestationDiagnostic> = before_diags
        .difference(&after_diags)
        .map(|d| (*d).clone())
        .collect();

    let warning_count_delta = signed_delta_u64(before.warning_count, after.warning_count);
    let blocker_or_error_count_delta = signed_delta_u64(before.error_count, after.error_count);

    if decision_rank(after.decision) > decision_rank(before.decision) {
        regression_reasons.push(format!(
            "decision regressed from {} to {}",
            before.decision.as_str(),
            after.decision.as_str()
        ));
    }
    if blocker_or_error_count_delta > 0 {
        regression_reasons.push(format!(
            "error_count increased by {blocker_or_error_count_delta} ({} -> {})",
            before.error_count, after.error_count
        ));
    }
    if warning_count_delta > 0 {
        regression_reasons.push(format!(
            "warning_count increased by {warning_count_delta} ({} -> {})",
            before.warning_count, after.warning_count
        ));
    }
    let new_errors = added_diagnostics
        .iter()
        .filter(|d| d.severity == ModSandboxAttestationDiagnosticSeverity::Error)
        .count();
    if new_errors > 0 && blocker_or_error_count_delta <= 0 {
        regression_reasons.push(format!("introduced {new_errors} new error diagnostic(s)"));
    }

    let has_regression = !regression_reasons.is_empty();
    let has_changes = !changed_fields.is_empty()
        || !added_diagnostics.is_empty()
        || !removed_diagnostics.is_empty();

    let before_digest_hex = before.report_digest_hex();
    let after_digest_hex = after.report_digest_hex();
    let cli_report_digest_blake3 = compute_diff_cli_report_digest(
        ModSandboxAttestationDiffSubjectKind::VerificationReport,
        &before_digest_hex,
        &after_digest_hex,
        has_changes,
        has_regression,
        warning_count_delta,
        blocker_or_error_count_delta,
    );

    ModSandboxAttestationDiffCliReport {
        schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
        subject_kind: ModSandboxAttestationDiffSubjectKind::VerificationReport,
        before_mod_id: before.mod_id.clone(),
        after_mod_id: after.mod_id.clone(),
        before_digest_hex,
        after_digest_hex,
        before_status: before.decision.as_str().to_owned(),
        after_status: after.decision.as_str().to_owned(),
        has_changes,
        has_regression,
        regression_reasons,
        warning_count_delta,
        blocker_or_error_count_delta,
        utilization_delta: None,
        added_paths: Vec::new(),
        removed_paths: Vec::new(),
        added_violations: Vec::new(),
        removed_violations: Vec::new(),
        added_diagnostics,
        removed_diagnostics,
        changed_fields,
        fail_on_regression,
        fail_on_changes,
        cli_report_digest_blake3,
    }
}

pub fn check_mod_sandbox_revocation_cli(
    options: &ModSandboxRevocationCheckCliOptions,
) -> Result<ModSandboxRevocationCheckCliReport, HubError> {
    let command = "mod-sandbox-attestation check-revocation";
    let revocations = load_and_merge_revocations(
        options.revocations_path.as_deref(),
        &options.inline_revocations,
        command,
        options.format,
    )?;

    let mut candidate_paths: BTreeSet<PathBuf> = BTreeSet::new();
    for path in &options.bundle_paths {
        candidate_paths.insert(path.clone());
    }
    for dir in &options.scan_dirs {
        collect_attestation_files_in_dir(dir, &mut candidate_paths, command, options.format)?;
    }

    if candidate_paths.is_empty() {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "no attestation bundle targets supplied (use `--bundle <file>`, `--dir <dir>`, or positional paths)\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }
    if candidate_paths.len() > MAX_MOD_SANDBOX_ATTESTATION_BATCH_INPUTS {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_BATCH_LIMIT_EXCEEDED",
            format!(
                "batch size {} exceeds maximum supported limit of {MAX_MOD_SANDBOX_ATTESTATION_BATCH_INPUTS}",
                candidate_paths.len()
            ),
        ));
    }

    let mut entries = Vec::with_capacity(candidate_paths.len());
    let mut hit_counts_by_category: BTreeMap<ModSandboxRevocationCategory, u64> = BTreeMap::new();
    let mut revoked_count: u64 = 0;

    for path in &candidate_paths {
        let raw = read_utf8_file_limited(
            path,
            MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
            command,
            options.format,
        )?;
        let bundle = parse_mod_sandbox_attestation_bundle_str(&raw).map_err(|err| {
            attestation_failed_error(
                command,
                options.format,
                "MOD_SANDBOX_ATTESTATION_PARSE_FAILED",
                format!(
                    "failed to parse attestation bundle `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;

        let att_hex = bundle.attestation_digest_hex();
        let pkg_hex = bundle.package_digest_hex();
        let mut matched_categories = Vec::new();
        let mut matched_reasons = Vec::new();

        if revocations
            .revoked_attestation_digests
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&att_hex))
        {
            matched_categories.push(ModSandboxRevocationCategory::AttestationDigest);
            matched_reasons.push(format!("attestation digest `{att_hex}` is revoked"));
            *hit_counts_by_category
                .entry(ModSandboxRevocationCategory::AttestationDigest)
                .or_insert(0) += 1;
        }
        if revocations
            .revoked_package_digests
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&pkg_hex))
        {
            matched_categories.push(ModSandboxRevocationCategory::PackageDigest);
            matched_reasons.push(format!("package digest `{pkg_hex}` is revoked"));
            *hit_counts_by_category
                .entry(ModSandboxRevocationCategory::PackageDigest)
                .or_insert(0) += 1;
        }
        if revocations.revoked_mod_ids.contains(&bundle.mod_id) {
            matched_categories.push(ModSandboxRevocationCategory::ModId);
            matched_reasons.push(format!("mod `{}` is revoked", bundle.mod_id.as_str()));
            *hit_counts_by_category
                .entry(ModSandboxRevocationCategory::ModId)
                .or_insert(0) += 1;
        }
        if revocations
            .revoked_issuers
            .iter()
            .any(|issuer| issuer.trim() == bundle.issuer_id.trim())
        {
            matched_categories.push(ModSandboxRevocationCategory::IssuerId);
            matched_reasons.push(format!("issuer `{}` is revoked", bundle.issuer_id));
            *hit_counts_by_category
                .entry(ModSandboxRevocationCategory::IssuerId)
                .or_insert(0) += 1;
        }

        let revoked = !matched_categories.is_empty();
        if revoked {
            revoked_count += 1;
        }

        entries.push(ModSandboxRevocationCheckEntry {
            source_path: normalize_display_path(path),
            mod_id: bundle.mod_id.clone(),
            package_kind: bundle.package_kind,
            issuer_id: bundle.issuer_id.clone(),
            attestation_digest_hex: att_hex,
            package_digest_hex: pkg_hex,
            self_digest_valid: bundle.verify_self_digest(),
            revoked,
            matched_categories,
            matched_reasons,
        });
    }

    entries.sort_by(|a, b| {
        (
            a.mod_id.as_str(),
            a.attestation_digest_hex.as_str(),
            a.source_path.as_str(),
        )
            .cmp(&(
                b.mod_id.as_str(),
                b.attestation_digest_hex.as_str(),
                b.source_path.as_str(),
            ))
    });

    let checked_count = entries.len() as u64;
    let clean_count = checked_count.saturating_sub(revoked_count);
    let revocation_list_digest_blake3 = compute_revocation_list_digest(&revocations);
    let cli_report_digest_blake3 =
        compute_revocation_check_cli_report_digest(&revocation_list_digest_blake3, &entries);

    Ok(ModSandboxRevocationCheckCliReport {
        schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
        checked_count,
        revoked_count,
        clean_count,
        hit_counts_by_category,
        entries,
        revocation_list_digest_blake3,
        cli_report_digest_blake3,
    })
}

pub(crate) fn run_mod_sandbox_attestation_subcommand(args: &[String]) -> Result<String, HubError> {
    let hint_format = sniff_output_format(args);
    let Some(first) = args.first().map(String::as_str) else {
        return Err(attestation_failed_error(
            "mod-sandbox-attestation",
            hint_format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing subcommand for `mod-sandbox-attestation`\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    };

    match first {
        "verify" => run_verify_cmd(&args[1..]),
        "inspect" => run_inspect_cmd(&args[1..]),
        "diff" => run_diff_cmd(&args[1..]),
        "check-revocation" => run_check_revocation_cmd(&args[1..]),
        "help" | "--help" | "-h" => Ok(mod_sandbox_attestation_usage_text()),
        other => Err(attestation_failed_error(
            "mod-sandbox-attestation",
            hint_format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "unknown `mod-sandbox-attestation` subcommand `{other}`\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        )),
    }
}

fn run_verify_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-attestation verify";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxAttestationVerifyCliOptions {
        allow_warnings: true,
        ..ModSandboxAttestationVerifyCliOptions::default()
    };
    let mut has_bundle = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_attestation_usage_text());
        } else if arg == "--bundle" || arg == "--attestation" || arg == "--input" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.bundle_path = PathBuf::from(value);
            has_bundle = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--bundle=")
            .or_else(|| arg.strip_prefix("--attestation="))
            .or_else(|| arg.strip_prefix("--input="))
        {
            options.bundle_path = PathBuf::from(value);
            has_bundle = true;
            idx += 1;
        } else if arg == "--epoch" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.current_epoch = Some(parse_u64_flag(value, "--epoch", command, hint_format)?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--epoch=") {
            options.current_epoch = Some(parse_u64_flag(value, "--epoch", command, hint_format)?);
            idx += 1;
        } else if arg == "--revocations" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.revocations_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revocations=") {
            options.revocations_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--revoke-attestation" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations =
                options.inline_revocations.revoke_attestation_digest(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-attestation=") {
            options.inline_revocations =
                options.inline_revocations.revoke_attestation_digest(value);
            idx += 1;
        } else if arg == "--revoke-package" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_package_digest(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-package=") {
            options.inline_revocations = options.inline_revocations.revoke_package_digest(value);
            idx += 1;
        } else if arg == "--revoke-mod" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            let mod_id = parse_mod_id_flag(value, "--revoke-mod", command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_mod_id(mod_id);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-mod=") {
            let mod_id = parse_mod_id_flag(value, "--revoke-mod", command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_mod_id(mod_id);
            idx += 1;
        } else if arg == "--revoke-issuer" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_issuer(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-issuer=") {
            options.inline_revocations = options.inline_revocations.revoke_issuer(value);
            idx += 1;
        } else if arg == "--preset" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.expected_preset = Some(parse_preset_flag(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--preset=") {
            options.expected_preset = Some(parse_preset_flag(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?);
            idx += 1;
        } else if arg == "--policy" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.expected_policy_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--policy=") {
            options.expected_policy_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--expected-package-digest" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.expected_package_digest_blake3 = Some(parse_hex32_flag(
                value,
                "--expected-package-digest",
                command,
                hint_format,
            )?);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--expected-package-digest=") {
            options.expected_package_digest_blake3 = Some(parse_hex32_flag(
                value,
                "--expected-package-digest",
                command,
                hint_format,
            )?);
            idx += 1;
        } else if arg == "--manifest" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.manifest_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--manifest=") {
            options.manifest_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--fail-on-warn"
            || arg == "--fail-on-warning"
            || arg == "--fail-on-warnings"
            || arg == "--deny-warnings"
        {
            options.allow_warnings = false;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAttestationOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAttestationOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        } else if !has_bundle {
            options.bundle_path = PathBuf::from(arg);
            has_bundle = true;
            idx += 1;
        } else {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unexpected positional argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        }
    }

    if !has_bundle {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required `--bundle <file.json|ron>`\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }

    let report = verify_mod_sandbox_attestation_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAttestationOutputFormat::Text => report.to_plain_text(),
        ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron()?,
            ModSandboxAttestationOutputFormat::Text => {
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
            ".mod_sandbox_attestation_verify_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    if let Some((_, code)) = report.gate_failure() {
        return Err(HubError::ModSandboxAttestationDenied {
            code,
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_inspect_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-attestation inspect";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxAttestationInspectCliOptions::default();
    let mut has_bundle = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_attestation_usage_text());
        } else if arg == "--bundle" || arg == "--attestation" || arg == "--input" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.bundle_path = PathBuf::from(value);
            has_bundle = true;
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--bundle=")
            .or_else(|| arg.strip_prefix("--attestation="))
            .or_else(|| arg.strip_prefix("--input="))
        {
            options.bundle_path = PathBuf::from(value);
            has_bundle = true;
            idx += 1;
        } else if arg == "--allow-unverified" {
            options.allow_unverified = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAttestationOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAttestationOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        } else if !has_bundle {
            options.bundle_path = PathBuf::from(arg);
            has_bundle = true;
            idx += 1;
        } else {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unexpected positional argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        }
    }

    if !has_bundle {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required `--bundle <file.json|ron>`\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }

    let report = inspect_mod_sandbox_attestation_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAttestationOutputFormat::Text => report.to_plain_text(),
        ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron()?,
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron()?,
            ModSandboxAttestationOutputFormat::Text => {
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
            ".mod_sandbox_attestation_inspect_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    if !report.self_digest_valid && !options.allow_unverified {
        return Err(HubError::ModSandboxAttestationDenied {
            code: "MOD_SANDBOX_ATTESTATION_TAMPERED",
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_diff_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-attestation diff";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxAttestationDiffCliOptions::default();
    let mut positional: Vec<&str> = Vec::new();
    let mut has_before = false;
    let mut has_after = false;
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_attestation_usage_text());
        } else if arg == "--before" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.before_path = PathBuf::from(value);
            has_before = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--before=") {
            options.before_path = PathBuf::from(value);
            has_before = true;
            idx += 1;
        } else if arg == "--after" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.after_path = PathBuf::from(value);
            has_after = true;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--after=") {
            options.after_path = PathBuf::from(value);
            has_after = true;
            idx += 1;
        } else if arg == "--fail-on-regression" {
            options.fail_on_regression = true;
            idx += 1;
        } else if arg == "--fail-on-changes" {
            options.fail_on_changes = true;
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAttestationOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAttestationOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        } else {
            positional.push(arg);
            idx += 1;
        }
    }

    for pos in positional {
        if !has_before {
            options.before_path = PathBuf::from(pos);
            has_before = true;
        } else if !has_after {
            options.after_path = PathBuf::from(pos);
            has_after = true;
        } else {
            return Err(attestation_failed_error(
                command,
                options.format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unexpected positional argument `{pos}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        }
    }

    if !has_before || !has_after {
        return Err(attestation_failed_error(
            command,
            options.format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing required `--before` and `--after` paths\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        ));
    }

    let report = diff_mod_sandbox_attestation_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAttestationOutputFormat::Text => report.to_plain_text(),
        ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron(),
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron(),
            ModSandboxAttestationOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()
                } else if path_has_extension(out_path, "json") {
                    report.to_deterministic_json()
                } else {
                    report.to_plain_text()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".mod_sandbox_attestation_diff_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    if let Some((_, code)) = report.gate_failure() {
        return Err(HubError::ModSandboxAttestationDenied {
            code,
            report: rendered,
        });
    }

    Ok(rendered)
}

fn run_check_revocation_cmd(args: &[String]) -> Result<String, HubError> {
    let command = "mod-sandbox-attestation check-revocation";
    let hint_format = sniff_output_format(args);
    let mut options = ModSandboxRevocationCheckCliOptions::default();
    let mut idx = 0;

    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--help" || arg == "-h" {
            return Ok(mod_sandbox_attestation_usage_text());
        } else if arg == "--revocations" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.revocations_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revocations=") {
            options.revocations_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg == "--revoke-attestation" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations =
                options.inline_revocations.revoke_attestation_digest(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-attestation=") {
            options.inline_revocations =
                options.inline_revocations.revoke_attestation_digest(value);
            idx += 1;
        } else if arg == "--revoke-package" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_package_digest(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-package=") {
            options.inline_revocations = options.inline_revocations.revoke_package_digest(value);
            idx += 1;
        } else if arg == "--revoke-mod" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            let mod_id = parse_mod_id_flag(value, "--revoke-mod", command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_mod_id(mod_id);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-mod=") {
            let mod_id = parse_mod_id_flag(value, "--revoke-mod", command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_mod_id(mod_id);
            idx += 1;
        } else if arg == "--revoke-issuer" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.inline_revocations = options.inline_revocations.revoke_issuer(value);
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--revoke-issuer=") {
            options.inline_revocations = options.inline_revocations.revoke_issuer(value);
            idx += 1;
        } else if arg == "--bundle" || arg == "--attestation" || arg == "--input" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.bundle_paths.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg
            .strip_prefix("--bundle=")
            .or_else(|| arg.strip_prefix("--attestation="))
            .or_else(|| arg.strip_prefix("--input="))
        {
            options.bundle_paths.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--dir" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.scan_dirs.push(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--dir=") {
            options.scan_dirs.push(PathBuf::from(value));
            idx += 1;
        } else if arg == "--format" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--format=") {
            options.format = ModSandboxAttestationOutputFormat::parse(value).map_err(|msg| {
                attestation_failed_error(
                    command,
                    hint_format,
                    "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                    msg,
                )
            })?;
            idx += 1;
        } else if arg == "--json" {
            options.format = ModSandboxAttestationOutputFormat::Json;
            idx += 1;
        } else if arg == "--ron" {
            options.format = ModSandboxAttestationOutputFormat::Ron;
            idx += 1;
        } else if arg == "--out" {
            let value = next_flag_value(args, idx, arg, command, hint_format)?;
            options.out_path = Some(PathBuf::from(value));
            idx += 2;
        } else if let Some(value) = arg.strip_prefix("--out=") {
            options.out_path = Some(PathBuf::from(value));
            idx += 1;
        } else if arg.starts_with('-') {
            return Err(attestation_failed_error(
                command,
                hint_format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!(
                    "unknown argument `{arg}` for `{command}`\n\n{}",
                    mod_sandbox_attestation_usage_text()
                ),
            ));
        } else {
            options.bundle_paths.push(PathBuf::from(arg));
            idx += 1;
        }
    }

    let report = check_mod_sandbox_revocation_cli(&options)?;
    let rendered = match options.format {
        ModSandboxAttestationOutputFormat::Text => report.to_plain_text(),
        ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
        ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron(),
    };

    if let Some(out_path) = &options.out_path {
        let out_payload = match options.format {
            ModSandboxAttestationOutputFormat::Json => report.to_deterministic_json(),
            ModSandboxAttestationOutputFormat::Ron => report.to_canonical_ron(),
            ModSandboxAttestationOutputFormat::Text => {
                if path_has_extension(out_path, "ron") {
                    report.to_canonical_ron()
                } else if path_has_extension(out_path, "json") {
                    report.to_deterministic_json()
                } else {
                    report.to_plain_text()
                }
            }
        };
        atomic_write_normalized_lf(
            out_path,
            ".mod_sandbox_attestation_revocation_",
            &out_payload,
            command,
            options.format,
        )?;
    }

    if report.has_revocations() {
        return Err(HubError::ModSandboxAttestationDenied {
            code: "MOD_SANDBOX_ATTESTATION_REVOKED",
            report: rendered,
        });
    }

    Ok(rendered)
}

fn load_optional_policy(
    preset: Option<ModSandboxQuotaPreset>,
    policy_path: Option<&Path>,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<Option<ModSandboxQuotaPolicy>, HubError> {
    if let Some(path) = policy_path {
        let raw = read_utf8_file_limited(
            path,
            MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
            command,
            format,
        )?;
        let parsed = parse_mod_sandbox_policy_str(&raw).map_err(|err| {
            attestation_failed_error(
                command,
                format,
                "MOD_SANDBOX_ATTESTATION_POLICY_PARSE_FAILED",
                format!(
                    "failed to load policy `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?;
        Ok(Some(parsed))
    } else {
        Ok(preset.map(ModSandboxQuotaPolicy::from_preset))
    }
}

fn load_and_merge_revocations(
    revocations_path: Option<&Path>,
    inline: &ModSandboxRevocationList,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<ModSandboxRevocationList, HubError> {
    let mut merged = if let Some(path) = revocations_path {
        let raw = read_utf8_file_limited(
            path,
            MAX_MOD_SANDBOX_ATTESTATION_CLI_FILE_BYTES,
            command,
            format,
        )?;
        parse_mod_sandbox_revocation_list_str(&raw).map_err(|err| {
            attestation_failed_error(
                command,
                format,
                "MOD_SANDBOX_ATTESTATION_REVOCATION_PARSE_FAILED",
                format!(
                    "failed to parse revocation list `{}`: {err}",
                    normalize_display_path(path)
                ),
            )
        })?
    } else {
        ModSandboxRevocationList::new()
    };

    for digest in &inline.revoked_attestation_digests {
        merged = merged.revoke_attestation_digest(digest.clone());
    }
    for digest in &inline.revoked_package_digests {
        merged = merged.revoke_package_digest(digest.clone());
    }
    for mod_id in &inline.revoked_mod_ids {
        merged = merged.revoke_mod_id(mod_id.clone());
    }
    for issuer in &inline.revoked_issuers {
        merged = merged.revoke_issuer(issuer.clone());
    }
    Ok(merged)
}

fn collect_attestation_files_in_dir(
    dir: &Path,
    out: &mut BTreeSet<PathBuf>,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<(), HubError> {
    let meta = fs::metadata(dir).map_err(|err| map_io_error(dir, &err, command, format))?;
    if !meta.is_dir() {
        return Err(attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!("`{}` is not a directory", normalize_display_path(dir)),
        ));
    }

    let read_dir = fs::read_dir(dir).map_err(|err| map_io_error(dir, &err, command, format))?;
    let mut children = Vec::new();
    for entry in read_dir {
        let entry = entry.map_err(|err| map_io_error(dir, &err, command, format))?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let child_meta =
            fs::metadata(&path).map_err(|err| map_io_error(&path, &err, command, format))?;
        if child_meta.is_file()
            && (path_has_extension(&path, "json") || path_has_extension(&path, "ron"))
        {
            out.insert(path);
        }
    }
    Ok(())
}

fn compute_revocation_list_digest(list: &ModSandboxRevocationList) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(REVOCATION_LIST_DIGEST_DOMAIN);
    hasher.write_u64(list.revoked_attestation_digests.len() as u64);
    for item in &list.revoked_attestation_digests {
        let norm = item.trim().to_ascii_lowercase();
        hasher.write_u64(norm.len() as u64);
        hasher.write_bytes(norm.as_bytes());
    }
    hasher.write_u64(list.revoked_package_digests.len() as u64);
    for item in &list.revoked_package_digests {
        let norm = item.trim().to_ascii_lowercase();
        hasher.write_u64(norm.len() as u64);
        hasher.write_bytes(norm.as_bytes());
    }
    hasher.write_u64(list.revoked_mod_ids.len() as u64);
    for item in &list.revoked_mod_ids {
        hasher.write_u64(item.as_str().len() as u64);
        hasher.write_bytes(item.as_str().as_bytes());
    }
    hasher.write_u64(list.revoked_issuers.len() as u64);
    for item in &list.revoked_issuers {
        let norm = item.trim();
        hasher.write_u64(norm.len() as u64);
        hasher.write_bytes(norm.as_bytes());
    }
    hasher.finalize()
}

fn compute_verify_cli_report_digest(
    report_digest: &[u8; 32],
    revocation_digest: &[u8; 32],
    allow_warnings: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_VERIFY_CLI_DIGEST_DOMAIN);
    hasher.write_u64(MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(report_digest);
    hasher.write_bytes(revocation_digest);
    hasher.write_bytes(&[u8::from(allow_warnings)]);
    hasher.finalize()
}

fn compute_inspect_cli_report_digest(
    recorded_digest: &[u8; 32],
    computed_digest: &[u8; 32],
    self_digest_valid: bool,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_INSPECT_CLI_DIGEST_DOMAIN);
    hasher.write_u64(MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(recorded_digest);
    hasher.write_bytes(computed_digest);
    hasher.write_bytes(&[u8::from(self_digest_valid)]);
    hasher.finalize()
}

fn compute_diff_cli_report_digest(
    subject_kind: ModSandboxAttestationDiffSubjectKind,
    before_digest_hex: &str,
    after_digest_hex: &str,
    has_changes: bool,
    has_regression: bool,
    warning_delta: i64,
    blocker_or_error_delta: i64,
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_DIFF_CLI_DIGEST_DOMAIN);
    hasher.write_u64(MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(subject_kind.as_str().as_bytes());
    hasher.write_bytes(before_digest_hex.as_bytes());
    hasher.write_bytes(after_digest_hex.as_bytes());
    hasher.write_bytes(&[u8::from(has_changes), u8::from(has_regression)]);
    hasher.write_bytes(&warning_delta.to_le_bytes());
    hasher.write_bytes(&blocker_or_error_delta.to_le_bytes());
    hasher.finalize()
}

fn compute_revocation_check_cli_report_digest(
    revocation_digest: &[u8; 32],
    entries: &[ModSandboxRevocationCheckEntry],
) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(MOD_SANDBOX_ATTESTATION_REVOCATION_CLI_DIGEST_DOMAIN);
    hasher.write_u64(MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION);
    hasher.write_bytes(revocation_digest);
    hasher.write_u64(entries.len() as u64);
    for entry in entries {
        hasher.write_u64(entry.mod_id.as_str().len() as u64);
        hasher.write_bytes(entry.mod_id.as_str().as_bytes());
        hasher.write_bytes(entry.attestation_digest_hex.as_bytes());
        hasher.write_bytes(&[u8::from(entry.revoked), u8::from(entry.self_digest_valid)]);
        hasher.write_u64(entry.matched_categories.len() as u64);
        for cat in &entry.matched_categories {
            hasher.write_bytes(cat.as_str().as_bytes());
        }
    }
    hasher.finalize()
}

const fn verdict_rank(verdict: ModSandboxAuditVerdict) -> u8 {
    match verdict {
        ModSandboxAuditVerdict::Pass => 0,
        ModSandboxAuditVerdict::Warn => 1,
        ModSandboxAuditVerdict::Block => 2,
    }
}

const fn decision_rank(decision: ModSandboxAttestationDecision) -> u8 {
    match decision {
        ModSandboxAttestationDecision::Allow => 0,
        ModSandboxAttestationDecision::AllowWithWarnings => 1,
        ModSandboxAttestationDecision::Deny => 2,
    }
}

fn signed_delta_u64(before: u64, after: u64) -> i64 {
    if after >= before {
        i64::try_from(after - before).unwrap_or(i64::MAX)
    } else {
        let diff = before - after;
        i64::try_from(diff).map_or(i64::MIN, |v| -v)
    }
}

fn utilization_to_json(util: &ModSandboxUtilization) -> JsonValue {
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
    ])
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

fn diagnostic_to_json(diag: &ModSandboxAttestationDiagnostic) -> JsonValue {
    JsonValue::object([
        ("detail", JsonValue::string(&diag.detail)),
        (
            "field",
            diag.field
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::string),
        ),
        ("kind", JsonValue::string(diag.kind.as_str())),
        ("severity", JsonValue::string(diag.severity.as_str())),
    ])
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

fn parse_u64_flag(
    raw: &str,
    flag: &str,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|err| {
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!("invalid u64 value `{raw}` for `{flag}`: {err}"),
        )
    })
}

fn parse_mod_id_flag(
    raw: &str,
    flag: &str,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<ModId, HubError> {
    ModId::parse(raw).map_err(|err| {
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!("invalid ModId `{raw}` for `{flag}`: {err}"),
        )
    })
}

fn parse_hex32_flag(
    raw: &str,
    flag: &str,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> Result<[u8; 32], HubError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() != 64 {
        return Err(attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "invalid 64-character hex digest for `{flag}`: got {} bytes",
                trimmed.len()
            ),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = hex_nibble(bytes[idx * 2]).ok_or_else(|| {
            attestation_failed_error(
                command,
                format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!("invalid hex character in `{flag}`"),
            )
        })?;
        let lo = hex_nibble(bytes[idx * 2 + 1]).ok_or_else(|| {
            attestation_failed_error(
                command,
                format,
                "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
                format!("invalid hex character in `{flag}`"),
            )
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn sniff_output_format(args: &[String]) -> ModSandboxAttestationOutputFormat {
    let mut format = ModSandboxAttestationOutputFormat::Text;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--json" {
            format = ModSandboxAttestationOutputFormat::Json;
        } else if arg == "--ron" {
            format = ModSandboxAttestationOutputFormat::Ron;
        } else if arg == "--format" {
            if let Some(next) = args.get(idx + 1)
                && let Ok(parsed) = ModSandboxAttestationOutputFormat::parse(next)
            {
                format = parsed;
            }
            idx += 1;
        } else if let Some(val) = arg.strip_prefix("--format=")
            && let Ok(parsed) = ModSandboxAttestationOutputFormat::parse(val)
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
    format: ModSandboxAttestationOutputFormat,
) -> Result<&'a str, HubError> {
    args.get(idx + 1).map(String::as_str).ok_or_else(|| {
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_ARGUMENTS",
            format!(
                "missing value for `{flag}`\n\n{}",
                mod_sandbox_attestation_usage_text()
            ),
        )
    })
}

fn attestation_not_found_error(
    command: &str,
    format: ModSandboxAttestationOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::ModSandboxAttestationNotFound {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_MOD_SANDBOX_ATTESTATION_NOT_FOUND,
            code,
            &message,
        ),
    }
}

fn attestation_failed_error(
    command: &str,
    format: ModSandboxAttestationOutputFormat,
    code: &'static str,
    message: String,
) -> HubError {
    HubError::ModSandboxAttestationFailed {
        code,
        report: format_error_payload(
            command,
            format,
            EXIT_MOD_SANDBOX_ATTESTATION_FAILED,
            code,
            &message,
        ),
    }
}

fn map_io_error(
    path: &Path,
    err: &std::io::Error,
    command: &str,
    format: ModSandboxAttestationOutputFormat,
) -> HubError {
    if err.kind() == ErrorKind::NotFound {
        attestation_not_found_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_NOT_FOUND",
            format!("path not found `{}`: {err}", normalize_display_path(path)),
        )
    } else {
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_IO_ERROR",
            format!("cannot read `{}`: {err}", normalize_display_path(path)),
        )
    }
}

fn format_error_payload(
    command: &str,
    format: ModSandboxAttestationOutputFormat,
    exit_code: u8,
    code: &'static str,
    message: &str,
) -> String {
    match format {
        ModSandboxAttestationOutputFormat::Json => {
            let mut out = JsonValue::object([
                ("command", JsonValue::string(command)),
                ("error_code", JsonValue::string(code)),
                ("exit_code", JsonValue::U64(u64::from(exit_code))),
                ("message", JsonValue::string(message)),
                (
                    "schema_version",
                    JsonValue::U64(MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION),
                ),
                ("status", JsonValue::string("failed")),
            ])
            .to_pretty_string();
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out
        }
        ModSandboxAttestationOutputFormat::Ron => {
            let mut out = String::with_capacity(160 + command.len() + message.len());
            out.push_str("ModSandboxAttestationCliError(\n    command: \"");
            push_escaped_ron_str(command, &mut out);
            let _ = write!(
                out,
                "\",\n    status: \"failed\",\n    exit_code: {exit_code},\n    error_code: \"{code}\",\n    message: \""
            );
            push_escaped_ron_str(message, &mut out);
            out.push_str("\",\n)\n");
            out
        }
        ModSandboxAttestationOutputFormat::Text => {
            format!(
                "{command}: status=failed error_code={code} exit_code={exit_code} message={message}\n"
            )
        }
    }
}

fn write_ron_str_list(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push('"');
        push_escaped_ron_str(item, out);
        out.push('"');
    }
    out.push(']');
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
    format: ModSandboxAttestationOutputFormat,
) -> Result<String, HubError> {
    let meta = fs::metadata(path).map_err(|err| map_io_error(path, &err, command, format))?;
    if meta.len() > max_bytes {
        return Err(attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_FILE_TOO_LARGE",
            format!(
                "file `{}` size {} bytes exceeds maximum {max_bytes} bytes",
                normalize_display_path(path),
                meta.len()
            ),
        ));
    }
    let bytes = fs::read(path).map_err(|err| map_io_error(path, &err, command, format))?;
    String::from_utf8(bytes).map_err(|err| {
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_INVALID_UTF8",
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
    format: ModSandboxAttestationOutputFormat,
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
        attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_IO_ERROR",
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
        return Err(attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_IO_ERROR",
            format!(
                "failed writing output `{}`: {err}",
                normalize_display_path(path)
            ),
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(attestation_failed_error(
            command,
            format,
            "MOD_SANDBOX_ATTESTATION_IO_ERROR",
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
        if self.depth > MAX_ATTESTATION_RON_DEPTH {
            return Err(format!(
                "RON nesting depth exceeds maximum of {MAX_ATTESTATION_RON_DEPTH}"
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
    use unbound_engine_assets::{
        ModAuditAssetEntry, ModAuditPackageInput, ModSandboxAttestationIssueOptions,
        issue_mod_sandbox_attestation,
    };

    use super::*;

    fn sample_digest(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn parse_revocation_list_ron_json_and_crlf_match() {
        let digest_a = sample_digest(0xaa);
        let digest_b = sample_digest(0xbb);
        let json_crlf = format!(
            "{{\r\n  \"revoked_attestation_digests\": [\"{digest_a}\"],\r\n  \"revoked_package_digests\": [\"{digest_b}\"],\r\n  \"revoked_mod_ids\": [\"mod.revoked\"],\r\n  \"revoked_issuers\": [\"issuer.compromised\"]\r\n}}\r\n"
        );
        let ron_crlf = format!(
            "ModSandboxRevocationList(\r\n  revoked_attestation_digests: [\"{digest_a}\"],\r\n  revoked_package_digests: [\"{digest_b}\"],\r\n  revoked_mod_ids: [\"mod.revoked\"],\r\n  revoked_issuers: [\"issuer.compromised\"],\r\n)\r\n"
        );

        let from_json = parse_mod_sandbox_revocation_list_str(&json_crlf).expect("parse json");
        let from_ron = parse_mod_sandbox_revocation_list_str(&ron_crlf).expect("parse ron");
        assert_eq!(from_json, from_ron);
        assert_eq!(from_json.revoked_attestation_digests.len(), 1);
        assert_eq!(from_json.revoked_package_digests.len(), 1);
        assert_eq!(from_json.revoked_mod_ids.len(), 1);
        assert_eq!(from_json.revoked_issuers.len(), 1);
    }

    #[test]
    fn into_writers_clear_and_match_allocating_helpers() {
        let policy = ModSandboxQuotaPolicy::standard();
        let input = ModAuditPackageInput::full_bundle(
            ModId::parse("mod.unit_attest").expect("mod id"),
            vec![
                ModAuditAssetEntry::new("textures/albedo.png", 1024)
                    .with_content_blake3_hex(sample_digest(0x11)),
            ],
        );
        let bundle = issue_mod_sandbox_attestation(
            &input,
            &policy,
            &ModSandboxAttestationIssueOptions::new("issuer.ci", 100, 200),
        )
        .expect("issue attestation");
        let verification_report = verify_mod_sandbox_attestation(
            &bundle,
            &ModSandboxAttestationVerifyOptions::at_epoch(150),
        );
        let rev_digest = compute_revocation_list_digest(&ModSandboxRevocationList::new());
        let verify_cli = ModSandboxAttestationVerifyCliReport {
            schema_version: MOD_SANDBOX_ATTESTATION_CLI_JSON_SCHEMA_VERSION,
            allow_warnings: true,
            issuer_id: bundle.issuer_id.clone(),
            issued_epoch: bundle.issued_epoch,
            valid_until_epoch: bundle.valid_until_epoch,
            policy_preset: bundle.policy_preset,
            bundle_verdict: bundle.verdict,
            revocation_list_digest_blake3: rev_digest,
            cli_report_digest_blake3: compute_verify_cli_report_digest(
                &verification_report.report_digest_blake3,
                &rev_digest,
                true,
            ),
            verification_report,
        };

        let mut buf = String::from("stale-buffer-content");
        verify_cli.to_plain_text_into(&mut buf);
        assert_eq!(buf, verify_cli.to_plain_text());
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));

        verify_cli.to_deterministic_json_into(&mut buf);
        assert_eq!(buf, verify_cli.to_deterministic_json());
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));

        verify_cli.to_canonical_ron_into(&mut buf).expect("ron");
        assert_eq!(buf, verify_cli.to_canonical_ron().expect("ron"));
        assert!(buf.ends_with('\n'));
        assert!(!buf.contains('\r'));
    }
}
