use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_bundle::{ModBundle, inspect_mod_bundle};
use crate::mod_delta_bundle::{ModDeltaOpKind, ModDeltaPlan};
use crate::mod_manifest::ModId;
use crate::mod_sandbox_quota::{
    ModAuditAssetEntry, ModAuditPackageInput, ModDeltaEntryAction, ModPackageKind,
    ModSandboxAuditReport, ModSandboxAuditSeverity, ModSandboxAuditVerdict, ModSandboxQuotaError,
    ModSandboxQuotaPolicy, ModSandboxQuotaPreset, ModSandboxUtilization, ModSandboxViolation,
    ModSandboxViolationKind, audit_mod_sandbox_quota,
};
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_SANDBOX_ATTESTATION_BYTES: usize = 8 * 1024 * 1024;
pub const MOD_SANDBOX_ATTESTATION_PACKAGE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-package:v1\0";
pub const MOD_SANDBOX_ATTESTATION_BUNDLE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-bundle:v1\0";
pub const MOD_SANDBOX_ATTESTATION_VERIFY_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-attestation-verify-report:v1\0";

const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut out);
        serializer.serialize_str(&out)
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        struct Hex32Visitor;

        impl de::Visitor<'_> for Hex32Visitor {
            type Value = [u8; 32];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Hex32Visitor)
    }
}

mod opt_hex32_serde {
    use serde::{Deserializer, Serializer, de};

    use super::{decode_lower_hex_32, encode_lower_hex_into};

    pub(super) fn serialize<S>(bytes: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match bytes {
            Some(digest) => {
                let mut out = String::with_capacity(64);
                encode_lower_hex_into(digest, &mut out);
                serializer.serialize_some(&out)
            }
            None => serializer.serialize_none(),
        }
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptHex32Visitor;

        impl<'de> de::Visitor<'de> for OptHex32Visitor {
            type Value = Option<[u8; 32]>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an optional 64-character lowercase hexadecimal 32-byte digest")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                struct StrVisitor;
                impl de::Visitor<'_> for StrVisitor {
                    type Value = [u8; 32];

                    fn expecting(
                        &self,
                        formatter: &mut std::fmt::Formatter<'_>,
                    ) -> std::fmt::Result {
                        formatter.write_str("a 64-character lowercase hexadecimal 32-byte digest")
                    }

                    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
                    where
                        E: de::Error,
                    {
                        decode_lower_hex_32(value).map_err(E::custom)
                    }
                }
                deserializer.deserialize_str(StrVisitor).map(Some)
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                decode_lower_hex_32(value).map(Some).map_err(E::custom)
            }
        }

        deserializer.deserialize_option(OptHex32Visitor)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxAttestationError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    Deserialize {
        message: String,
    },
    Quota(ModSandboxQuotaError),
    InvalidEpochWindow {
        issued_epoch: u64,
        valid_until_epoch: u64,
    },
    InvalidIssuerId {
        reason: String,
    },
    InvalidPackageDigest {
        reason: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
}

impl From<ModSandboxQuotaError> for ModSandboxAttestationError {
    fn from(err: ModSandboxQuotaError) -> Self {
        Self::Quota(err)
    }
}

impl fmt::Display for ModSandboxAttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox attestation schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod sandbox attestation payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(
                    f,
                    "failed to deserialize mod sandbox attestation payload: {message}"
                )
            }
            Self::Quota(err) => write!(f, "mod sandbox quota error: {err}"),
            Self::InvalidEpochWindow {
                issued_epoch,
                valid_until_epoch,
            } => write!(
                f,
                "invalid attestation epoch window: issued_epoch ({issued_epoch}) exceeds valid_until_epoch ({valid_until_epoch})"
            ),
            Self::InvalidIssuerId { reason } => {
                write!(f, "invalid attestation issuer_id: {reason}")
            }
            Self::InvalidPackageDigest { reason } => {
                write!(f, "invalid package digest: {reason}")
            }
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected `{expected_hex}`, computed `{actual_hex}`"
            ),
        }
    }
}

impl std::error::Error for ModSandboxAttestationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModSandboxAttestationDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Info" => Ok(Self::Info),
            "Warning" => Ok(Self::Warning),
            "Error" => Ok(Self::Error),
            other => Err(format!(
                "unknown ModSandboxAttestationDiagnosticSeverity `{other}`"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationDecision {
    Allow,
    AllowWithWarnings,
    Deny,
}

impl ModSandboxAttestationDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::AllowWithWarnings => "AllowWithWarnings",
            Self::Deny => "Deny",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Allow" => Ok(Self::Allow),
            "AllowWithWarnings" => Ok(Self::AllowWithWarnings),
            "Deny" => Ok(Self::Deny),
            other => Err(format!("unknown ModSandboxAttestationDecision `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAttestationDiagnosticKind {
    UnsupportedSchemaVersion,
    SelfDigestTampered,
    PolicyDrift,
    PackageDigestMismatch,
    EpochWindowInverted,
    NotYetValidEpoch,
    ExpiredEpoch,
    BlockerOmitted,
    AuditReportMismatch,
    RevocationHit,
    NonCanonicalOrdering,
    VerdictBlocked,
    VerdictHasWarnings,
}

impl ModSandboxAttestationDiagnosticKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion => "UnsupportedSchemaVersion",
            Self::SelfDigestTampered => "SelfDigestTampered",
            Self::PolicyDrift => "PolicyDrift",
            Self::PackageDigestMismatch => "PackageDigestMismatch",
            Self::EpochWindowInverted => "EpochWindowInverted",
            Self::NotYetValidEpoch => "NotYetValidEpoch",
            Self::ExpiredEpoch => "ExpiredEpoch",
            Self::BlockerOmitted => "BlockerOmitted",
            Self::AuditReportMismatch => "AuditReportMismatch",
            Self::RevocationHit => "RevocationHit",
            Self::NonCanonicalOrdering => "NonCanonicalOrdering",
            Self::VerdictBlocked => "VerdictBlocked",
            Self::VerdictHasWarnings => "VerdictHasWarnings",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "UnsupportedSchemaVersion" => Ok(Self::UnsupportedSchemaVersion),
            "SelfDigestTampered" => Ok(Self::SelfDigestTampered),
            "PolicyDrift" => Ok(Self::PolicyDrift),
            "PackageDigestMismatch" => Ok(Self::PackageDigestMismatch),
            "EpochWindowInverted" => Ok(Self::EpochWindowInverted),
            "NotYetValidEpoch" => Ok(Self::NotYetValidEpoch),
            "ExpiredEpoch" => Ok(Self::ExpiredEpoch),
            "BlockerOmitted" => Ok(Self::BlockerOmitted),
            "AuditReportMismatch" => Ok(Self::AuditReportMismatch),
            "RevocationHit" => Ok(Self::RevocationHit),
            "NonCanonicalOrdering" => Ok(Self::NonCanonicalOrdering),
            "VerdictBlocked" => Ok(Self::VerdictBlocked),
            "VerdictHasWarnings" => Ok(Self::VerdictHasWarnings),
            other => Err(format!(
                "unknown ModSandboxAttestationDiagnosticKind `{other}`"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationIssueOptions {
    pub issuer_id: String,
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    #[serde(with = "opt_hex32_serde")]
    pub package_digest_override: Option<[u8; 32]>,
    pub tags: BTreeMap<String, String>,
}

impl ModSandboxAttestationIssueOptions {
    #[must_use]
    pub fn new(issuer_id: impl Into<String>, issued_epoch: u64, valid_until_epoch: u64) -> Self {
        Self {
            issuer_id: issuer_id.into(),
            issued_epoch,
            valid_until_epoch,
            package_digest_override: None,
            tags: BTreeMap::new(),
        }
    }

    #[must_use]
    pub const fn with_package_digest_override(mut self, digest_blake3: [u8; 32]) -> Self {
        self.package_digest_override = Some(digest_blake3);
        self
    }

    #[must_use]
    pub fn with_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.tags.insert(key.into(), value.into());
        self
    }

    fn validate_and_normalize(
        &self,
    ) -> Result<(String, BTreeMap<String, String>), ModSandboxAttestationError> {
        let issuer = normalize_lf(self.issuer_id.trim());
        if issuer.is_empty() {
            return Err(ModSandboxAttestationError::InvalidIssuerId {
                reason: String::from("issuer_id must not be empty"),
            });
        }
        if issuer.chars().any(|ch| ch.is_control()) {
            return Err(ModSandboxAttestationError::InvalidIssuerId {
                reason: String::from("issuer_id must not contain control characters"),
            });
        }
        if self.issued_epoch > self.valid_until_epoch {
            return Err(ModSandboxAttestationError::InvalidEpochWindow {
                issued_epoch: self.issued_epoch,
                valid_until_epoch: self.valid_until_epoch,
            });
        }
        let mut tags = BTreeMap::new();
        for (k, v) in &self.tags {
            let nk = normalize_lf(k.trim());
            let nv = normalize_lf(v);
            if !nk.is_empty() {
                tags.insert(nk, nv);
            }
        }
        Ok((issuer, tags))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxRevocationList {
    pub revoked_attestation_digests: BTreeSet<String>,
    pub revoked_package_digests: BTreeSet<String>,
    pub revoked_mod_ids: BTreeSet<ModId>,
    pub revoked_issuers: BTreeSet<String>,
}

impl ModSandboxRevocationList {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn revoke_attestation_digest(mut self, digest_hex: impl Into<String>) -> Self {
        let normalized = digest_hex.into().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.revoked_attestation_digests.insert(normalized);
        }
        self
    }

    #[must_use]
    pub fn revoke_package_digest(mut self, digest_hex: impl Into<String>) -> Self {
        let normalized = digest_hex.into().trim().to_ascii_lowercase();
        if !normalized.is_empty() {
            self.revoked_package_digests.insert(normalized);
        }
        self
    }

    #[must_use]
    pub fn revoke_mod_id(mut self, mod_id: ModId) -> Self {
        self.revoked_mod_ids.insert(mod_id);
        self
    }

    #[must_use]
    pub fn revoke_issuer(mut self, issuer_id: impl Into<String>) -> Self {
        let normalized = normalize_lf(issuer_id.into().trim());
        if !normalized.is_empty() {
            self.revoked_issuers.insert(normalized);
        }
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxAttestationVerifyOptions {
    pub current_epoch: u64,
    pub allow_warnings: bool,
    pub expected_policy: Option<ModSandboxQuotaPolicy>,
    pub expected_package_digest_blake3: Option<[u8; 32]>,
    pub expected_package_input: Option<ModAuditPackageInput>,
    pub revocations: ModSandboxRevocationList,
}

impl ModSandboxAttestationVerifyOptions {
    #[must_use]
    pub fn at_epoch(current_epoch: u64) -> Self {
        Self {
            current_epoch,
            allow_warnings: true,
            expected_policy: None,
            expected_package_digest_blake3: None,
            expected_package_input: None,
            revocations: ModSandboxRevocationList::new(),
        }
    }

    #[must_use]
    pub const fn with_allow_warnings(mut self, allow_warnings: bool) -> Self {
        self.allow_warnings = allow_warnings;
        self
    }

    #[must_use]
    pub fn with_expected_policy(mut self, policy: ModSandboxQuotaPolicy) -> Self {
        self.expected_policy = Some(policy);
        self
    }

    #[must_use]
    pub const fn with_expected_package_digest(mut self, digest_blake3: [u8; 32]) -> Self {
        self.expected_package_digest_blake3 = Some(digest_blake3);
        self
    }

    #[must_use]
    pub fn with_expected_package_input(mut self, input: ModAuditPackageInput) -> Self {
        self.expected_package_input = Some(input);
        self
    }

    #[must_use]
    pub fn with_revocations(mut self, revocations: ModSandboxRevocationList) -> Self {
        self.revocations = revocations;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationBundle {
    pub schema_version: u32,
    pub mod_id: ModId,
    pub package_kind: ModPackageKind,
    pub issuer_id: String,
    pub issued_epoch: u64,
    pub valid_until_epoch: u64,
    pub policy_preset: ModSandboxQuotaPreset,
    #[serde(with = "hex32_serde")]
    pub policy_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub package_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub audit_report_digest_blake3: [u8; 32],
    pub verdict: ModSandboxAuditVerdict,
    pub utilization: ModSandboxUtilization,
    pub audited_paths: BTreeSet<String>,
    pub warning_count: u64,
    pub block_count: u64,
    pub warnings: Vec<ModSandboxViolation>,
    pub blockers: Vec<ModSandboxViolation>,
    pub tags: BTreeMap<String, String>,
    #[serde(with = "hex32_serde")]
    pub attestation_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationBundle {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.verdict, ModSandboxAuditVerdict::Pass)
    }

    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self.verdict, ModSandboxAuditVerdict::Block)
    }

    #[must_use]
    pub const fn has_warnings(&self) -> bool {
        self.warning_count > 0
    }

    #[must_use]
    pub fn policy_digest_hex(&self) -> String {
        format_hex32(&self.policy_digest_blake3)
    }

    #[must_use]
    pub fn package_digest_hex(&self) -> String {
        format_hex32(&self.package_digest_blake3)
    }

    #[must_use]
    pub fn audit_report_digest_hex(&self) -> String {
        format_hex32(&self.audit_report_digest_blake3)
    }

    #[must_use]
    pub fn attestation_digest_hex(&self) -> String {
        format_hex32(&self.attestation_digest_blake3)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_BUNDLE_DIGEST_DOMAIN);
        write_u32_le(out, self.schema_version);
        write_len_prefixed_str(out, self.mod_id.as_str());
        write_len_prefixed_str(out, self.package_kind.as_str());
        write_len_prefixed_str(out, &self.issuer_id);
        write_u64_le(out, self.issued_epoch);
        write_u64_le(out, self.valid_until_epoch);
        write_len_prefixed_str(out, self.policy_preset.as_str());
        out.extend_from_slice(&self.policy_digest_blake3);
        out.extend_from_slice(&self.package_digest_blake3);
        out.extend_from_slice(&self.audit_report_digest_blake3);
        write_len_prefixed_str(out, self.verdict.as_str());

        write_utilization_bytes(out, &self.utilization);
        write_str_set(out, &self.audited_paths);
        write_u64_le(out, self.warning_count);
        write_u64_le(out, self.block_count);
        write_violations_bytes(out, &self.warnings);
        write_violations_bytes(out, &self.blockers);

        write_u64_le(out, self.tags.len() as u64);
        for (k, v) in &self.tags {
            write_len_prefixed_str(out, k);
            write_len_prefixed_str(out, v);
        }
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(1024);
        self.compute_digest_blake3_into(&mut scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(1024);
        self.compute_digest_blake3_into(&mut scratch) == self.attestation_digest_blake3
    }

    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION {
            return Err(ModSandboxAttestationError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let mut scratch = Vec::with_capacity(1024);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.attestation_digest_blake3 {
            return Err(ModSandboxAttestationError::SelfDigestMismatch {
                subject: "mod sandbox attestation bundle",
                expected_hex: self.attestation_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn verify_offline(
        &self,
        options: &ModSandboxAttestationVerifyOptions,
    ) -> ModSandboxAttestationVerificationReport {
        verify_mod_sandbox_attestation(self, options)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        let parsed = Self::from_ron_str_unverified(raw)?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn from_ron_str_unverified(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        check_payload_size(raw)?;
        let normalized = normalize_lf(raw);
        let mut parsed = ron::from_str::<Self>(&normalized).map_err(|err| {
            ModSandboxAttestationError::Deserialize {
                message: err.to_string(),
            }
        })?;
        normalize_bundle_strings(&mut parsed);
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_attestation_bundle_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        let parsed = Self::from_json_str_unverified(raw)?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn from_json_str_unverified(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        check_payload_size(raw)?;
        let normalized = normalize_lf(raw);
        let value = parse_json_str(&normalized)
            .map_err(|message| ModSandboxAttestationError::Deserialize { message })?;
        let mut parsed = decode_attestation_bundle_json(&value)
            .map_err(|message| ModSandboxAttestationError::Deserialize { message })?;
        normalize_bundle_strings(&mut parsed);
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationDiagnostic {
    pub kind: ModSandboxAttestationDiagnosticKind,
    pub severity: ModSandboxAttestationDiagnosticSeverity,
    pub field: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAttestationVerificationReport {
    pub schema_version: u32,
    pub mod_id: ModId,
    pub package_kind: ModPackageKind,
    pub current_epoch: u64,
    #[serde(with = "hex32_serde")]
    pub attestation_digest_blake3: [u8; 32],
    pub decision: ModSandboxAttestationDecision,
    pub info_count: u64,
    pub warning_count: u64,
    pub error_count: u64,
    pub diagnostic_counts: BTreeMap<ModSandboxAttestationDiagnosticKind, u64>,
    pub diagnostics: Vec<ModSandboxAttestationDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxAttestationVerificationReport {
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(
            self.decision,
            ModSandboxAttestationDecision::Allow | ModSandboxAttestationDecision::AllowWithWarnings
        )
    }

    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self.decision, ModSandboxAttestationDecision::Deny)
    }

    #[must_use]
    pub fn has_diagnostic(&self, kind: ModSandboxAttestationDiagnosticKind) -> bool {
        self.diagnostic_counts.contains_key(&kind)
    }

    #[must_use]
    pub fn attestation_digest_hex(&self) -> String {
        format_hex32(&self.attestation_digest_blake3)
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_ATTESTATION_VERIFY_REPORT_DIGEST_DOMAIN);
        write_u32_le(out, self.schema_version);
        write_len_prefixed_str(out, self.mod_id.as_str());
        write_len_prefixed_str(out, self.package_kind.as_str());
        write_u64_le(out, self.current_epoch);
        out.extend_from_slice(&self.attestation_digest_blake3);
        write_len_prefixed_str(out, self.decision.as_str());
        write_u64_le(out, self.info_count);
        write_u64_le(out, self.warning_count);
        write_u64_le(out, self.error_count);

        write_u64_le(out, self.diagnostic_counts.len() as u64);
        for (kind, count) in &self.diagnostic_counts {
            write_len_prefixed_str(out, kind.as_str());
            write_u64_le(out, *count);
        }

        write_u64_le(out, self.diagnostics.len() as u64);
        for diag in &self.diagnostics {
            write_len_prefixed_str(out, diag.kind.as_str());
            write_len_prefixed_str(out, diag.severity.as_str());
            match &diag.field {
                Some(field) => {
                    out.push(1);
                    write_len_prefixed_str(out, field);
                }
                None => out.push(0),
            }
            write_len_prefixed_str(out, &diag.detail);
        }
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(1024);
        self.compute_digest_blake3_into(&mut scratch)
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(1024);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    pub fn validate_integrity(&self) -> Result<(), ModSandboxAttestationError> {
        if self.schema_version != MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION {
            return Err(ModSandboxAttestationError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let mut scratch = Vec::with_capacity(1024);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.report_digest_blake3 {
            return Err(ModSandboxAttestationError::SelfDigestMismatch {
                subject: "mod sandbox attestation verification report",
                expected_hex: self.report_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        check_payload_size(raw)?;
        let normalized = normalize_lf(raw);
        let parsed = ron::from_str::<Self>(&normalized).map_err(|err| {
            ModSandboxAttestationError::Deserialize {
                message: err.to_string(),
            }
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_verification_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxAttestationError> {
        check_payload_size(raw)?;
        let normalized = normalize_lf(raw);
        let value = parse_json_str(&normalized)
            .map_err(|message| ModSandboxAttestationError::Deserialize { message })?;
        let parsed = decode_verification_report_json(&value)
            .map_err(|message| ModSandboxAttestationError::Deserialize { message })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[must_use]
pub fn compute_audit_package_digest_blake3_into(
    input: &ModAuditPackageInput,
    scratch: &mut Vec<u8>,
) -> [u8; 32] {
    let mut rows: Vec<(String, String, u64, bool, u8, String)> =
        Vec::with_capacity(input.entries.len());
    for entry in &input.entries {
        let norm_path = normalize_virtual_path(&entry.raw_path)
            .unwrap_or_else(|_| normalize_lf(&entry.raw_path));
        let norm_domain = entry.mount_domain.trim().to_ascii_lowercase();
        let action_code = match entry.delta_action {
            None => 0_u8,
            Some(ModDeltaEntryAction::Add) => 1_u8,
            Some(ModDeltaEntryAction::Modify) => 2_u8,
            Some(ModDeltaEntryAction::Remove) => 3_u8,
        };
        let content_digest = entry
            .content_blake3_hex
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        rows.push((
            norm_path,
            norm_domain,
            entry.byte_len,
            entry.overrides_baseline,
            action_code,
            content_digest,
        ));
    }
    rows.sort();

    scratch.clear();
    scratch.extend_from_slice(MOD_SANDBOX_ATTESTATION_PACKAGE_DIGEST_DOMAIN);
    write_len_prefixed_str(scratch, input.mod_id.as_str());
    write_len_prefixed_str(scratch, input.package_kind.as_str());
    write_u64_le(scratch, rows.len() as u64);
    for (path, domain, byte_len, overrides_baseline, action_code, content_digest) in &rows {
        write_len_prefixed_str(scratch, path);
        write_len_prefixed_str(scratch, domain);
        write_u64_le(scratch, *byte_len);
        scratch.push(u8::from(*overrides_baseline));
        scratch.push(*action_code);
        write_len_prefixed_str(scratch, content_digest);
    }
    *blake3::hash(scratch).as_bytes()
}

#[must_use]
pub fn compute_audit_package_digest_blake3(input: &ModAuditPackageInput) -> [u8; 32] {
    let mut scratch = Vec::with_capacity(1024);
    compute_audit_package_digest_blake3_into(input, &mut scratch)
}

pub fn audit_input_from_mod_bundle(
    bundle: &ModBundle,
    mount_domain: &str,
    baseline_paths: &BTreeSet<String>,
) -> Result<(ModAuditPackageInput, [u8; 32]), ModSandboxAttestationError> {
    let inspection = inspect_mod_bundle(bundle.as_bytes()).map_err(|err| {
        ModSandboxAttestationError::InvalidPackageDigest {
            reason: err.to_string(),
        }
    })?;
    let package_digest = decode_lower_hex_32(&bundle.bundle_blake3)
        .map_err(|reason| ModSandboxAttestationError::InvalidPackageDigest { reason })?;
    let canonical_baselines: BTreeSet<String> = baseline_paths
        .iter()
        .map(|p| normalize_virtual_path(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let mut entries = Vec::with_capacity(bundle.index.entries.len());
    for entry in &bundle.index.entries {
        let canonical = normalize_virtual_path(&entry.path).unwrap_or_else(|_| entry.path.clone());
        let overrides = canonical_baselines.contains(&canonical);
        entries.push(
            ModAuditAssetEntry::new(entry.path.clone(), entry.length)
                .with_mount_domain(mount_domain)
                .with_overrides_baseline(overrides)
                .with_content_blake3_hex(entry.blake3.clone()),
        );
    }

    Ok((
        ModAuditPackageInput::full_bundle(inspection.mod_id, entries),
        package_digest,
    ))
}

#[must_use]
pub fn audit_input_from_mod_delta_plan(
    plan: &ModDeltaPlan,
    mount_domain: &str,
) -> (ModAuditPackageInput, [u8; 32]) {
    let mut entries = Vec::with_capacity(plan.entries.len());
    for entry in &plan.entries {
        let (action, overrides, byte_len, digest) = match entry.op {
            ModDeltaOpKind::Add => (
                ModDeltaEntryAction::Add,
                false,
                entry.target_byte_len.unwrap_or(0),
                entry.target_blake3,
            ),
            ModDeltaOpKind::Modify => (
                ModDeltaEntryAction::Modify,
                true,
                entry.target_byte_len.unwrap_or(0),
                entry.target_blake3,
            ),
            ModDeltaOpKind::Remove => (
                ModDeltaEntryAction::Remove,
                true,
                entry.base_byte_len.unwrap_or(0),
                entry.base_blake3,
            ),
        };
        let mut asset = ModAuditAssetEntry::new(entry.virtual_path.clone(), byte_len)
            .with_mount_domain(mount_domain)
            .with_overrides_baseline(overrides)
            .with_delta_action(action);
        if let Some(hash) = digest {
            asset = asset.with_content_blake3_hex(format_hex32(&hash));
        }
        entries.push(asset);
    }

    (
        ModAuditPackageInput::delta_patch(plan.mod_id.clone(), entries),
        plan.plan_digest_blake3,
    )
}

pub fn issue_mod_sandbox_attestation(
    input: &ModAuditPackageInput,
    policy: &ModSandboxQuotaPolicy,
    options: &ModSandboxAttestationIssueOptions,
) -> Result<ModSandboxAttestationBundle, ModSandboxAttestationError> {
    let (issuer_id, tags) = options.validate_and_normalize()?;
    let report = audit_mod_sandbox_quota(input, policy)?;
    let mut scratch = Vec::with_capacity(1024);
    let package_digest_blake3 = options
        .package_digest_override
        .unwrap_or_else(|| compute_audit_package_digest_blake3_into(input, &mut scratch));
    Ok(build_bundle_from_report(
        &report,
        issuer_id,
        options.issued_epoch,
        options.valid_until_epoch,
        package_digest_blake3,
        tags,
        &mut scratch,
    ))
}

pub fn issue_mod_sandbox_attestation_for_bundle(
    bundle: &ModBundle,
    mount_domain: &str,
    baseline_paths: &BTreeSet<String>,
    policy: &ModSandboxQuotaPolicy,
    options: &ModSandboxAttestationIssueOptions,
) -> Result<ModSandboxAttestationBundle, ModSandboxAttestationError> {
    let (input, bundle_digest) = audit_input_from_mod_bundle(bundle, mount_domain, baseline_paths)?;
    let mut effective_options = options.clone();
    if effective_options.package_digest_override.is_none() {
        effective_options.package_digest_override = Some(bundle_digest);
    }
    issue_mod_sandbox_attestation(&input, policy, &effective_options)
}

pub fn issue_mod_sandbox_attestation_for_delta_plan(
    plan: &ModDeltaPlan,
    mount_domain: &str,
    policy: &ModSandboxQuotaPolicy,
    options: &ModSandboxAttestationIssueOptions,
) -> Result<ModSandboxAttestationBundle, ModSandboxAttestationError> {
    let (input, plan_digest) = audit_input_from_mod_delta_plan(plan, mount_domain);
    let mut effective_options = options.clone();
    if effective_options.package_digest_override.is_none() {
        effective_options.package_digest_override = Some(plan_digest);
    }
    issue_mod_sandbox_attestation(&input, policy, &effective_options)
}

fn build_bundle_from_report(
    report: &ModSandboxAuditReport,
    issuer_id: String,
    issued_epoch: u64,
    valid_until_epoch: u64,
    package_digest_blake3: [u8; 32],
    tags: BTreeMap<String, String>,
    scratch: &mut Vec<u8>,
) -> ModSandboxAttestationBundle {
    let mut warnings = Vec::new();
    let mut blockers = Vec::new();
    for violation in &report.violations {
        match violation.severity {
            ModSandboxAuditSeverity::Warning => warnings.push(violation.clone()),
            ModSandboxAuditSeverity::Block => blockers.push(violation.clone()),
        }
    }
    warnings.sort();
    warnings.dedup();
    blockers.sort();
    blockers.dedup();

    let mut bundle = ModSandboxAttestationBundle {
        schema_version: MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION,
        mod_id: report.mod_id.clone(),
        package_kind: report.package_kind,
        issuer_id,
        issued_epoch,
        valid_until_epoch,
        policy_preset: report.policy_preset,
        policy_digest_blake3: report.policy_digest_blake3,
        package_digest_blake3,
        audit_report_digest_blake3: report.report_digest_blake3,
        verdict: report.verdict,
        utilization: report.utilization,
        audited_paths: report.audited_paths.clone(),
        warning_count: warnings.len() as u64,
        block_count: blockers.len() as u64,
        warnings,
        blockers,
        tags,
        attestation_digest_blake3: [0_u8; 32],
    };
    bundle.attestation_digest_blake3 = bundle.compute_digest_blake3_into(scratch);
    bundle
}

#[must_use]
pub fn verify_mod_sandbox_attestation(
    bundle: &ModSandboxAttestationBundle,
    options: &ModSandboxAttestationVerifyOptions,
) -> ModSandboxAttestationVerificationReport {
    let mut diag_set: BTreeSet<ModSandboxAttestationDiagnostic> = BTreeSet::new();
    let mut scratch = Vec::with_capacity(1024);

    if bundle.schema_version != MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::UnsupportedSchemaVersion,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("schema_version")),
            detail: format!(
                "unsupported schema_version {} (expected {MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION})",
                bundle.schema_version
            ),
        });
    }

    let computed_self = bundle.compute_digest_blake3_into(&mut scratch);
    if computed_self != bundle.attestation_digest_blake3 {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::SelfDigestTampered,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("attestation_digest_blake3")),
            detail: format!(
                "attestation self-digest mismatch: recorded `{}`, computed `{}`",
                bundle.attestation_digest_hex(),
                format_hex32(&computed_self)
            ),
        });
    }

    if !is_strictly_sorted(&bundle.warnings) {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("warnings")),
            detail: String::from(
                "warnings list is not strictly sorted in canonical ascending order without duplicates",
            ),
        });
    }
    if !is_strictly_sorted(&bundle.blockers) {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::NonCanonicalOrdering,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("blockers")),
            detail: String::from(
                "blockers list is not strictly sorted in canonical ascending order without duplicates",
            ),
        });
    }

    if bundle.issued_epoch > bundle.valid_until_epoch {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::EpochWindowInverted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("issued_epoch")),
            detail: format!(
                "issued_epoch ({}) exceeds valid_until_epoch ({})",
                bundle.issued_epoch, bundle.valid_until_epoch
            ),
        });
    } else {
        if options.current_epoch < bundle.issued_epoch {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::NotYetValidEpoch,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("issued_epoch")),
                detail: format!(
                    "current_epoch ({}) is earlier than issued_epoch ({})",
                    options.current_epoch, bundle.issued_epoch
                ),
            });
        }
        if options.current_epoch > bundle.valid_until_epoch {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::ExpiredEpoch,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("valid_until_epoch")),
                detail: format!(
                    "current_epoch ({}) exceeds valid_until_epoch ({})",
                    options.current_epoch, bundle.valid_until_epoch
                ),
            });
        }
    }

    if bundle.block_count != bundle.blockers.len() as u64 {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("block_count")),
            detail: format!(
                "recorded block_count ({}) does not match blockers entry count ({})",
                bundle.block_count,
                bundle.blockers.len()
            ),
        });
    }
    if bundle.warning_count != bundle.warnings.len() as u64 {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("warning_count")),
            detail: format!(
                "recorded warning_count ({}) does not match warnings entry count ({})",
                bundle.warning_count,
                bundle.warnings.len()
            ),
        });
    }
    if bundle
        .warnings
        .iter()
        .any(|v| v.severity != ModSandboxAuditSeverity::Warning)
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("warnings")),
            detail: String::from("warnings list contains non-Warning severity entry"),
        });
    }
    if bundle
        .blockers
        .iter()
        .any(|v| v.severity != ModSandboxAuditSeverity::Block)
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("blockers")),
            detail: String::from("blockers list contains non-Block severity entry"),
        });
    }
    if bundle.verdict == ModSandboxAuditVerdict::Block && bundle.blockers.is_empty() {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("blockers")),
            detail: String::from("verdict is Block but blockers list is empty"),
        });
    }
    if bundle.verdict != ModSandboxAuditVerdict::Block
        && (!bundle.blockers.is_empty() || bundle.block_count > 0)
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("verdict")),
            detail: format!(
                "verdict is {} despite {} blocking violation(s)",
                bundle.verdict.as_str(),
                bundle.blockers.len().max(bundle.block_count as usize)
            ),
        });
    }

    if let Some(expected_policy) = &options.expected_policy {
        let canonical = expected_policy.canonicalized();
        let expected_digest = canonical.compute_digest_blake3_into(&mut scratch);
        if expected_digest != bundle.policy_digest_blake3 {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::PolicyDrift,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("policy_digest_blake3")),
                detail: format!(
                    "policy digest drift: attestation bound `{}`, expected `{}`",
                    bundle.policy_digest_hex(),
                    format_hex32(&expected_digest)
                ),
            });
        }
        if canonical.preset != bundle.policy_preset {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::PolicyDrift,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("policy_preset")),
                detail: format!(
                    "policy preset drift: attestation bound `{}`, expected `{}`",
                    bundle.policy_preset.as_str(),
                    canonical.preset.as_str()
                ),
            });
        }
    }

    if let Some(expected_pkg_digest) = options.expected_package_digest_blake3
        && expected_pkg_digest != bundle.package_digest_blake3
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::PackageDigestMismatch,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("package_digest_blake3")),
            detail: format!(
                "package digest mismatch: attestation bound `{}`, expected `{}`",
                bundle.package_digest_hex(),
                format_hex32(&expected_pkg_digest)
            ),
        });
    }

    if let Some(expected_input) = &options.expected_package_input {
        if expected_input.mod_id != bundle.mod_id {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::PackageDigestMismatch,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("mod_id")),
                detail: format!(
                    "mod_id mismatch: attestation bound `{}`, expected `{}`",
                    bundle.mod_id.as_str(),
                    expected_input.mod_id.as_str()
                ),
            });
        }
        if expected_input.package_kind != bundle.package_kind {
            diag_set.insert(ModSandboxAttestationDiagnostic {
                kind: ModSandboxAttestationDiagnosticKind::PackageDigestMismatch,
                severity: ModSandboxAttestationDiagnosticSeverity::Error,
                field: Some(String::from("package_kind")),
                detail: format!(
                    "package_kind mismatch: attestation bound `{}`, expected `{}`",
                    bundle.package_kind.as_str(),
                    expected_input.package_kind.as_str()
                ),
            });
        }
        if options.expected_package_digest_blake3.is_none() {
            let computed_pkg =
                compute_audit_package_digest_blake3_into(expected_input, &mut scratch);
            if computed_pkg != bundle.package_digest_blake3 {
                diag_set.insert(ModSandboxAttestationDiagnostic {
                    kind: ModSandboxAttestationDiagnosticKind::PackageDigestMismatch,
                    severity: ModSandboxAttestationDiagnosticSeverity::Error,
                    field: Some(String::from("package_digest_blake3")),
                    detail: format!(
                        "recomputed package digest `{}` does not match attestation `{}`",
                        format_hex32(&computed_pkg),
                        bundle.package_digest_hex()
                    ),
                });
            }
        }

        if let Some(expected_policy) = &options.expected_policy
            && let Ok(recomputed_report) = audit_mod_sandbox_quota(expected_input, expected_policy)
        {
            let recorded_blockers: BTreeSet<&ModSandboxViolation> =
                bundle.blockers.iter().collect();
            let mut missing_blockers: u64 = 0;
            for violation in &recomputed_report.violations {
                if violation.severity == ModSandboxAuditSeverity::Block
                    && !recorded_blockers.contains(violation)
                {
                    missing_blockers += 1;
                }
            }
            if missing_blockers > 0 {
                diag_set.insert(ModSandboxAttestationDiagnostic {
                    kind: ModSandboxAttestationDiagnosticKind::BlockerOmitted,
                    severity: ModSandboxAttestationDiagnosticSeverity::Error,
                    field: Some(String::from("blockers")),
                    detail: format!(
                        "attestation omits {missing_blockers} blocking violation(s) found during offline re-audit"
                    ),
                });
            }
            if recomputed_report.report_digest_blake3 != bundle.audit_report_digest_blake3 {
                diag_set.insert(ModSandboxAttestationDiagnostic {
                    kind: ModSandboxAttestationDiagnosticKind::AuditReportMismatch,
                    severity: ModSandboxAttestationDiagnosticSeverity::Error,
                    field: Some(String::from("audit_report_digest_blake3")),
                    detail: format!(
                        "recomputed audit report digest `{}` does not match attestation `{}`",
                        recomputed_report.report_digest_hex(),
                        bundle.audit_report_digest_hex()
                    ),
                });
            }
        }
    }

    let att_hex = bundle.attestation_digest_hex();
    if options
        .revocations
        .revoked_attestation_digests
        .iter()
        .any(|d| d.trim().eq_ignore_ascii_case(&att_hex))
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::RevocationHit,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("attestation_digest_blake3")),
            detail: format!("attestation digest `{att_hex}` is revoked"),
        });
    }
    let pkg_hex = bundle.package_digest_hex();
    if options
        .revocations
        .revoked_package_digests
        .iter()
        .any(|d| d.trim().eq_ignore_ascii_case(&pkg_hex))
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::RevocationHit,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("package_digest_blake3")),
            detail: format!("package digest `{pkg_hex}` is revoked"),
        });
    }
    if options.revocations.revoked_mod_ids.contains(&bundle.mod_id) {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::RevocationHit,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("mod_id")),
            detail: format!("mod `{}` is revoked", bundle.mod_id.as_str()),
        });
    }
    if options
        .revocations
        .revoked_issuers
        .iter()
        .any(|issuer| issuer.trim() == bundle.issuer_id.trim())
    {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::RevocationHit,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("issuer_id")),
            detail: format!("issuer `{}` is revoked", bundle.issuer_id),
        });
    }

    if bundle.verdict == ModSandboxAuditVerdict::Block {
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::VerdictBlocked,
            severity: ModSandboxAttestationDiagnosticSeverity::Error,
            field: Some(String::from("verdict")),
            detail: format!(
                "attestation verdict is Block ({} blocking violation(s))",
                bundle.block_count
            ),
        });
    } else if bundle.verdict == ModSandboxAuditVerdict::Warn || bundle.warning_count > 0 {
        let severity = if options.allow_warnings {
            ModSandboxAttestationDiagnosticSeverity::Warning
        } else {
            ModSandboxAttestationDiagnosticSeverity::Error
        };
        diag_set.insert(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::VerdictHasWarnings,
            severity,
            field: Some(String::from("verdict")),
            detail: format!(
                "attestation contains {} warning(s) (allow_warnings={})",
                bundle.warning_count, options.allow_warnings
            ),
        });
    }

    let diagnostics: Vec<ModSandboxAttestationDiagnostic> = diag_set.into_iter().collect();
    let mut diagnostic_counts: BTreeMap<ModSandboxAttestationDiagnosticKind, u64> = BTreeMap::new();
    let mut info_count: u64 = 0;
    let mut warning_count: u64 = 0;
    let mut error_count: u64 = 0;

    for diag in &diagnostics {
        *diagnostic_counts.entry(diag.kind).or_insert(0) += 1;
        match diag.severity {
            ModSandboxAttestationDiagnosticSeverity::Info => info_count += 1,
            ModSandboxAttestationDiagnosticSeverity::Warning => warning_count += 1,
            ModSandboxAttestationDiagnosticSeverity::Error => error_count += 1,
        }
    }

    let decision = if error_count > 0 {
        ModSandboxAttestationDecision::Deny
    } else if warning_count > 0 {
        ModSandboxAttestationDecision::AllowWithWarnings
    } else {
        ModSandboxAttestationDecision::Allow
    };

    let mut report = ModSandboxAttestationVerificationReport {
        schema_version: MOD_SANDBOX_ATTESTATION_SCHEMA_VERSION,
        mod_id: bundle.mod_id.clone(),
        package_kind: bundle.package_kind,
        current_epoch: options.current_epoch,
        attestation_digest_blake3: bundle.attestation_digest_blake3,
        decision,
        info_count,
        warning_count,
        error_count,
        diagnostic_counts,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn is_strictly_sorted<T: Ord>(items: &[T]) -> bool {
    items.windows(2).all(|pair| pair[0] < pair[1])
}

fn normalize_lf(raw: &str) -> String {
    if !raw.contains('\r') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\r' {
            if bytes.get(idx + 1) == Some(&b'\n') {
                idx += 1;
            } else {
                out.push('\n');
                idx += 1;
            }
        } else {
            let rest = &raw[idx..];
            if let Some(ch) = rest.chars().next() {
                out.push(ch);
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    out
}

fn normalize_bundle_strings(bundle: &mut ModSandboxAttestationBundle) {
    bundle.issuer_id = normalize_lf(&bundle.issuer_id);
    for violation in &mut bundle.warnings {
        violation.detail = normalize_lf(&violation.detail);
        if let Some(path) = &mut violation.path {
            *path = normalize_lf(path);
        }
    }
    for violation in &mut bundle.blockers {
        violation.detail = normalize_lf(&violation.detail);
        if let Some(path) = &mut violation.path {
            *path = normalize_lf(path);
        }
    }
    let old_tags = std::mem::take(&mut bundle.tags);
    for (k, v) in old_tags {
        bundle.tags.insert(normalize_lf(&k), normalize_lf(&v));
    }
}

fn check_payload_size(raw: &str) -> Result<(), ModSandboxAttestationError> {
    if raw.len() > MAX_MOD_SANDBOX_ATTESTATION_BYTES {
        return Err(ModSandboxAttestationError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_SANDBOX_ATTESTATION_BYTES,
        });
    }
    Ok(())
}

fn write_u32_le(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_u64_le(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn write_len_prefixed_str(out: &mut Vec<u8>, text: &str) {
    write_u64_le(out, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
}

fn write_str_set(out: &mut Vec<u8>, set: &BTreeSet<String>) {
    write_u64_le(out, set.len() as u64);
    for item in set {
        write_len_prefixed_str(out, item);
    }
}

fn write_utilization_bytes(out: &mut Vec<u8>, util: &ModSandboxUtilization) {
    write_u64_le(out, util.file_count);
    write_u64_le(out, util.max_file_count);
    write_u32_le(out, util.file_count_bps);
    write_u64_le(out, util.total_bytes);
    write_u64_le(out, util.max_total_bytes);
    write_u32_le(out, util.total_bytes_bps);
    write_u64_le(out, util.largest_file_bytes);
    write_u64_le(out, util.max_single_file_bytes);
    write_u32_le(out, util.largest_file_bps);
    write_u32_le(out, util.max_observed_path_depth);
    write_u32_le(out, util.max_allowed_path_depth);
    write_u64_le(out, util.override_entry_count);
    write_u32_le(out, util.override_ratio_bps);
    write_u32_le(out, util.max_override_ratio_bps);
}

fn write_violations_bytes(out: &mut Vec<u8>, violations: &[ModSandboxViolation]) {
    write_u64_le(out, violations.len() as u64);
    for violation in violations {
        write_len_prefixed_str(out, violation.kind.as_str());
        write_len_prefixed_str(out, violation.severity.as_str());
        match &violation.path {
            Some(path) => {
                out.push(1);
                write_len_prefixed_str(out, path);
            }
            None => out.push(0),
        }
        write_len_prefixed_str(out, &violation.detail);
    }
}

fn encode_canonical_ron_into<T: Serialize>(value: &T, out: &mut String) -> Result<(), AssetError> {
    out.clear();
    let config = PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n");
    let raw = ron::ser::to_string_pretty(value, config).map_err(|err| AssetError::Serialize {
        message: err.to_string(),
    })?;
    for chunk in raw.split('\r') {
        out.push_str(chunk);
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn format_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    encode_lower_hex_into(bytes, &mut out);
    out
}

fn decode_lower_hex_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got {} bytes",
            value.len()
        ));
    }
    let bytes = value.as_bytes();
    let mut out = [0_u8; 32];
    for idx in 0..32 {
        let hi = decode_lower_hex_nibble(bytes[idx * 2])?;
        let lo = decode_lower_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character `{}`",
            byte as char
        )),
    }
}

fn parse_package_kind(raw: &str) -> Result<ModPackageKind, String> {
    match raw {
        "FullBundle" => Ok(ModPackageKind::FullBundle),
        "DeltaPatch" => Ok(ModPackageKind::DeltaPatch),
        other => Err(format!("unknown ModPackageKind `{other}`")),
    }
}

fn parse_quota_preset(raw: &str) -> Result<ModSandboxQuotaPreset, String> {
    match raw {
        "Strict" => Ok(ModSandboxQuotaPreset::Strict),
        "Standard" => Ok(ModSandboxQuotaPreset::Standard),
        "Permissive" => Ok(ModSandboxQuotaPreset::Permissive),
        "Custom" => Ok(ModSandboxQuotaPreset::Custom),
        other => Err(format!("unknown ModSandboxQuotaPreset `{other}`")),
    }
}

fn parse_audit_verdict(raw: &str) -> Result<ModSandboxAuditVerdict, String> {
    match raw {
        "Pass" => Ok(ModSandboxAuditVerdict::Pass),
        "Warn" => Ok(ModSandboxAuditVerdict::Warn),
        "Block" => Ok(ModSandboxAuditVerdict::Block),
        other => Err(format!("unknown ModSandboxAuditVerdict `{other}`")),
    }
}

fn parse_audit_severity(raw: &str) -> Result<ModSandboxAuditSeverity, String> {
    match raw {
        "Warning" => Ok(ModSandboxAuditSeverity::Warning),
        "Block" => Ok(ModSandboxAuditSeverity::Block),
        other => Err(format!("unknown ModSandboxAuditSeverity `{other}`")),
    }
}

fn parse_violation_kind(raw: &str) -> Result<ModSandboxViolationKind, String> {
    match raw {
        "FileCountQuotaExceeded" => Ok(ModSandboxViolationKind::FileCountQuotaExceeded),
        "TotalBytesQuotaExceeded" => Ok(ModSandboxViolationKind::TotalBytesQuotaExceeded),
        "OverrideRatioQuotaExceeded" => Ok(ModSandboxViolationKind::OverrideRatioQuotaExceeded),
        "SingleFileSizeExceeded" => Ok(ModSandboxViolationKind::SingleFileSizeExceeded),
        "PathDepthExceeded" => Ok(ModSandboxViolationKind::PathDepthExceeded),
        "DisallowedExtension" => Ok(ModSandboxViolationKind::DisallowedExtension),
        "ForbiddenMountPrefix" => Ok(ModSandboxViolationKind::ForbiddenMountPrefix),
        "PathTraversalOrReserved" => Ok(ModSandboxViolationKind::PathTraversalOrReserved),
        "DuplicateCanonicalPath" => Ok(ModSandboxViolationKind::DuplicateCanonicalPath),
        "InvalidContentDigest" => Ok(ModSandboxViolationKind::InvalidContentDigest),
        "QuotaWarningThresholdReached" => Ok(ModSandboxViolationKind::QuotaWarningThresholdReached),
        other => Err(format!("unknown ModSandboxViolationKind `{other}`")),
    }
}

struct JsonWriter<'a> {
    buf: &'a mut String,
    pretty: bool,
    depth: usize,
}

impl<'a> JsonWriter<'a> {
    fn new(buf: &'a mut String, pretty: bool) -> Self {
        Self {
            buf,
            pretty,
            depth: 0,
        }
    }

    fn finish_lf(self) {
        self.buf.push('\n');
    }

    fn push_newline_indent(&mut self) {
        if self.pretty {
            self.buf.push('\n');
            for _ in 0..self.depth {
                self.buf.push_str("  ");
            }
        }
    }

    fn begin_object(&mut self) {
        self.buf.push('{');
        self.depth += 1;
    }

    fn end_object(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push('}');
    }

    fn begin_array(&mut self) {
        self.buf.push('[');
        self.depth += 1;
    }

    fn end_array(&mut self, empty: bool) {
        self.depth = self.depth.saturating_sub(1);
        if !empty {
            self.push_newline_indent();
        }
        self.buf.push(']');
    }

    fn field(&mut self, key: &str, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
        self.write_str(key);
        self.buf.push(':');
        if self.pretty {
            self.buf.push(' ');
        }
    }

    fn array_item(&mut self, first: bool) {
        if !first {
            self.buf.push(',');
        }
        self.push_newline_indent();
    }

    fn write_str(&mut self, text: &str) {
        self.buf.push('"');
        for ch in text.chars() {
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

    fn write_opt_str(&mut self, text: Option<&str>) {
        match text {
            Some(value) => self.write_str(value),
            None => self.buf.push_str("null"),
        }
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hash32(&mut self, digest: &[u8; 32]) {
        self.buf.push('"');
        encode_lower_hex_into(digest, self.buf);
        self.buf.push('"');
    }

    fn write_str_set(&mut self, set: &BTreeSet<String>) {
        self.begin_array();
        for (idx, item) in set.iter().enumerate() {
            self.array_item(idx == 0);
            self.write_str(item);
        }
        self.end_array(set.is_empty());
    }

    fn write_str_map(&mut self, map: &BTreeMap<String, String>) {
        self.begin_object();
        for (idx, (key, value)) in map.iter().enumerate() {
            self.field(key, idx == 0);
            self.write_str(value);
        }
        self.end_object(map.is_empty());
    }

    fn write_violations(&mut self, violations: &[ModSandboxViolation]) {
        self.begin_array();
        for (idx, violation) in violations.iter().enumerate() {
            self.array_item(idx == 0);
            self.begin_object();
            self.field("kind", true);
            self.write_str(violation.kind.as_str());
            self.field("severity", false);
            self.write_str(violation.severity.as_str());
            self.field("path", false);
            self.write_opt_str(violation.path.as_deref());
            self.field("detail", false);
            self.write_str(&violation.detail);
            self.end_object(false);
        }
        self.end_array(violations.is_empty());
    }
}

fn write_utilization_json(writer: &mut JsonWriter<'_>, util: &ModSandboxUtilization) {
    writer.begin_object();
    writer.field("file_count", true);
    writer.write_u64(util.file_count);
    writer.field("max_file_count", false);
    writer.write_u64(util.max_file_count);
    writer.field("file_count_bps", false);
    writer.write_u64(u64::from(util.file_count_bps));
    writer.field("total_bytes", false);
    writer.write_u64(util.total_bytes);
    writer.field("max_total_bytes", false);
    writer.write_u64(util.max_total_bytes);
    writer.field("total_bytes_bps", false);
    writer.write_u64(u64::from(util.total_bytes_bps));
    writer.field("largest_file_bytes", false);
    writer.write_u64(util.largest_file_bytes);
    writer.field("max_single_file_bytes", false);
    writer.write_u64(util.max_single_file_bytes);
    writer.field("largest_file_bps", false);
    writer.write_u64(u64::from(util.largest_file_bps));
    writer.field("max_observed_path_depth", false);
    writer.write_u64(u64::from(util.max_observed_path_depth));
    writer.field("max_allowed_path_depth", false);
    writer.write_u64(u64::from(util.max_allowed_path_depth));
    writer.field("override_entry_count", false);
    writer.write_u64(util.override_entry_count);
    writer.field("override_ratio_bps", false);
    writer.write_u64(u64::from(util.override_ratio_bps));
    writer.field("max_override_ratio_bps", false);
    writer.write_u64(u64::from(util.max_override_ratio_bps));
    writer.end_object(false);
}

fn write_attestation_bundle_json(
    writer: &mut JsonWriter<'_>,
    bundle: &ModSandboxAttestationBundle,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(bundle.schema_version));
    writer.field("mod_id", false);
    writer.write_str(bundle.mod_id.as_str());
    writer.field("package_kind", false);
    writer.write_str(bundle.package_kind.as_str());
    writer.field("issuer_id", false);
    writer.write_str(&bundle.issuer_id);
    writer.field("issued_epoch", false);
    writer.write_u64(bundle.issued_epoch);
    writer.field("valid_until_epoch", false);
    writer.write_u64(bundle.valid_until_epoch);
    writer.field("policy_preset", false);
    writer.write_str(bundle.policy_preset.as_str());
    writer.field("policy_digest_blake3", false);
    writer.write_hash32(&bundle.policy_digest_blake3);
    writer.field("package_digest_blake3", false);
    writer.write_hash32(&bundle.package_digest_blake3);
    writer.field("audit_report_digest_blake3", false);
    writer.write_hash32(&bundle.audit_report_digest_blake3);
    writer.field("verdict", false);
    writer.write_str(bundle.verdict.as_str());
    writer.field("utilization", false);
    write_utilization_json(writer, &bundle.utilization);
    writer.field("audited_paths", false);
    writer.write_str_set(&bundle.audited_paths);
    writer.field("warning_count", false);
    writer.write_u64(bundle.warning_count);
    writer.field("block_count", false);
    writer.write_u64(bundle.block_count);
    writer.field("warnings", false);
    writer.write_violations(&bundle.warnings);
    writer.field("blockers", false);
    writer.write_violations(&bundle.blockers);
    writer.field("tags", false);
    writer.write_str_map(&bundle.tags);
    writer.field("attestation_digest_blake3", false);
    writer.write_hash32(&bundle.attestation_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModSandboxAttestationVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));
    writer.field("mod_id", false);
    writer.write_str(report.mod_id.as_str());
    writer.field("package_kind", false);
    writer.write_str(report.package_kind.as_str());
    writer.field("current_epoch", false);
    writer.write_u64(report.current_epoch);
    writer.field("attestation_digest_blake3", false);
    writer.write_hash32(&report.attestation_digest_blake3);
    writer.field("decision", false);
    writer.write_str(report.decision.as_str());
    writer.field("info_count", false);
    writer.write_u64(report.info_count);
    writer.field("warning_count", false);
    writer.write_u64(report.warning_count);
    writer.field("error_count", false);
    writer.write_u64(report.error_count);

    writer.field("diagnostic_counts", false);
    writer.begin_object();
    for (idx, (kind, count)) in report.diagnostic_counts.iter().enumerate() {
        writer.field(kind.as_str(), idx == 0);
        writer.write_u64(*count);
    }
    writer.end_object(report.diagnostic_counts.is_empty());

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("kind", true);
        writer.write_str(diag.kind.as_str());
        writer.field("severity", false);
        writer.write_str(diag.severity.as_str());
        writer.field("field", false);
        writer.write_opt_str(diag.field.as_deref());
        writer.field("detail", false);
        writer.write_str(&diag.detail);
        writer.end_object(false);
    }
    writer.end_array(report.diagnostics.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hash32(&report.report_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool,
    U64(u64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let byte = self
            .peek()
            .ok_or_else(|| String::from("unexpected end of JSON input"))?;
        match byte {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool),
            b'f' => self.expect_literal(b"false", JsonValue::Bool),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            other => Err(format!(
                "unexpected JSON token `{}` at byte {}",
                other as char, self.pos
            )),
        }
    }

    fn expect_literal(&mut self, literal: &[u8], value: JsonValue) -> Result<JsonValue, String> {
        if self.bytes.get(self.pos..self.pos + literal.len()) == Some(literal) {
            self.pos += literal.len();
            Ok(value)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| format!("invalid UTF-8 integer: {err}"))?;
        if slice.len() > 1 && slice.starts_with('0') {
            return Err(format!(
                "leading zeros are not allowed in JSON integer `{slice}`"
            ));
        }
        slice
            .parse::<u64>()
            .map_err(|err| format!("invalid u64 `{slice}`: {err}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at byte {}", self.pos));
        }
        self.pos += 1;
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
                        .ok_or_else(|| String::from("unterminated JSON escape"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| String::from("truncated \\u escape"))?;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| String::from("invalid \\u escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| format!("invalid \\u escape `{hex_str}`"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| format!("invalid Unicode scalar `U+{code:04X}`"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(format!("unsupported JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!(
                        "unescaped control character in JSON string at byte {}",
                        self.pos
                    ));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|err| format!("invalid UTF-8 in JSON string: {err}"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected end of JSON string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(String::from("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` at byte {}", self.pos));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON content at byte {}", parser.pos));
    }
    Ok(value)
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, String> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(format!("expected JSON object for {context}")),
    }
}

fn expect_exact_keys(
    map: &BTreeMap<String, JsonValue>,
    expected: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !expected.contains(&key.as_str()) {
            return Err(format!("unknown JSON field `{key}` in {context}"));
        }
    }
    for key in expected {
        if !map.contains_key(*key) {
            return Err(format!("missing JSON field `{key}` in {context}"));
        }
    }
    Ok(())
}

fn expect_u64(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<u64, String> {
    match map.get(key) {
        Some(JsonValue::U64(num)) => Ok(*num),
        _ => Err(format!("expected u64 for JSON field `{key}`")),
    }
}

fn expect_u32(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<u32, String> {
    let value = expect_u64(map, key)?;
    u32::try_from(value).map_err(|_| format!("u32 overflow for JSON field `{key}`: {value}"))
}

fn expect_str<'a>(map: &'a BTreeMap<String, JsonValue>, key: &str) -> Result<&'a str, String> {
    match map.get(key) {
        Some(JsonValue::String(text)) => Ok(text.as_str()),
        _ => Err(format!("expected string for JSON field `{key}`")),
    }
}

fn expect_opt_str(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        Some(JsonValue::String(text)) => Ok(Some(text.clone())),
        Some(JsonValue::Null) => Ok(None),
        _ => Err(format!("expected string or null for JSON field `{key}`")),
    }
}

fn expect_str_set(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<BTreeSet<String>, String> {
    let items = match map.get(key) {
        Some(JsonValue::Array(items)) => items,
        _ => return Err(format!("expected string array for JSON field `{key}`")),
    };
    let mut set = BTreeSet::new();
    for item in items {
        match item {
            JsonValue::String(text) => {
                set.insert(text.clone());
            }
            _ => return Err(format!("expected string item in JSON array `{key}`")),
        }
    }
    Ok(set)
}

fn expect_str_map(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<BTreeMap<String, String>, String> {
    let obj = match map.get(key) {
        Some(JsonValue::Object(obj)) => obj,
        _ => return Err(format!("expected object for JSON field `{key}`")),
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        match v {
            JsonValue::String(text) => {
                out.insert(k.clone(), text.clone());
            }
            _ => return Err(format!("expected string value for `{key}.{k}`")),
        }
    }
    Ok(out)
}

fn decode_utilization_json(value: &JsonValue) -> Result<ModSandboxUtilization, String> {
    let util_obj = expect_object(value, "ModSandboxUtilization")?;
    expect_exact_keys(
        util_obj,
        &[
            "file_count",
            "max_file_count",
            "file_count_bps",
            "total_bytes",
            "max_total_bytes",
            "total_bytes_bps",
            "largest_file_bytes",
            "max_single_file_bytes",
            "largest_file_bps",
            "max_observed_path_depth",
            "max_allowed_path_depth",
            "override_entry_count",
            "override_ratio_bps",
            "max_override_ratio_bps",
        ],
        "ModSandboxUtilization",
    )?;
    Ok(ModSandboxUtilization {
        file_count: expect_u64(util_obj, "file_count")?,
        max_file_count: expect_u64(util_obj, "max_file_count")?,
        file_count_bps: expect_u32(util_obj, "file_count_bps")?,
        total_bytes: expect_u64(util_obj, "total_bytes")?,
        max_total_bytes: expect_u64(util_obj, "max_total_bytes")?,
        total_bytes_bps: expect_u32(util_obj, "total_bytes_bps")?,
        largest_file_bytes: expect_u64(util_obj, "largest_file_bytes")?,
        max_single_file_bytes: expect_u64(util_obj, "max_single_file_bytes")?,
        largest_file_bps: expect_u32(util_obj, "largest_file_bps")?,
        max_observed_path_depth: expect_u32(util_obj, "max_observed_path_depth")?,
        max_allowed_path_depth: expect_u32(util_obj, "max_allowed_path_depth")?,
        override_entry_count: expect_u64(util_obj, "override_entry_count")?,
        override_ratio_bps: expect_u32(util_obj, "override_ratio_bps")?,
        max_override_ratio_bps: expect_u32(util_obj, "max_override_ratio_bps")?,
    })
}

fn decode_violations_json(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Vec<ModSandboxViolation>, String> {
    let arr = match map.get(key) {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err(format!("expected array for `{key}`")),
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let vobj = expect_object(item, "ModSandboxViolation")?;
        expect_exact_keys(
            vobj,
            &["kind", "severity", "path", "detail"],
            "ModSandboxViolation",
        )?;
        out.push(ModSandboxViolation {
            kind: parse_violation_kind(expect_str(vobj, "kind")?)?,
            severity: parse_audit_severity(expect_str(vobj, "severity")?)?,
            path: expect_opt_str(vobj, "path")?,
            detail: expect_str(vobj, "detail")?.to_owned(),
        });
    }
    Ok(out)
}

fn decode_attestation_bundle_json(
    value: &JsonValue,
) -> Result<ModSandboxAttestationBundle, String> {
    let obj = expect_object(value, "ModSandboxAttestationBundle")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "mod_id",
            "package_kind",
            "issuer_id",
            "issued_epoch",
            "valid_until_epoch",
            "policy_preset",
            "policy_digest_blake3",
            "package_digest_blake3",
            "audit_report_digest_blake3",
            "verdict",
            "utilization",
            "audited_paths",
            "warning_count",
            "block_count",
            "warnings",
            "blockers",
            "tags",
            "attestation_digest_blake3",
        ],
        "ModSandboxAttestationBundle",
    )?;

    let util_val = obj
        .get("utilization")
        .ok_or_else(|| String::from("missing `utilization`"))?;

    Ok(ModSandboxAttestationBundle {
        schema_version: expect_u32(obj, "schema_version")?,
        mod_id: ModId::parse(expect_str(obj, "mod_id")?).map_err(|err| err.to_string())?,
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        issuer_id: expect_str(obj, "issuer_id")?.to_owned(),
        issued_epoch: expect_u64(obj, "issued_epoch")?,
        valid_until_epoch: expect_u64(obj, "valid_until_epoch")?,
        policy_preset: parse_quota_preset(expect_str(obj, "policy_preset")?)?,
        policy_digest_blake3: decode_lower_hex_32(expect_str(obj, "policy_digest_blake3")?)?,
        package_digest_blake3: decode_lower_hex_32(expect_str(obj, "package_digest_blake3")?)?,
        audit_report_digest_blake3: decode_lower_hex_32(expect_str(
            obj,
            "audit_report_digest_blake3",
        )?)?,
        verdict: parse_audit_verdict(expect_str(obj, "verdict")?)?,
        utilization: decode_utilization_json(util_val)?,
        audited_paths: expect_str_set(obj, "audited_paths")?,
        warning_count: expect_u64(obj, "warning_count")?,
        block_count: expect_u64(obj, "block_count")?,
        warnings: decode_violations_json(obj, "warnings")?,
        blockers: decode_violations_json(obj, "blockers")?,
        tags: expect_str_map(obj, "tags")?,
        attestation_digest_blake3: decode_lower_hex_32(expect_str(
            obj,
            "attestation_digest_blake3",
        )?)?,
    })
}

fn decode_verification_report_json(
    value: &JsonValue,
) -> Result<ModSandboxAttestationVerificationReport, String> {
    let obj = expect_object(value, "ModSandboxAttestationVerificationReport")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "mod_id",
            "package_kind",
            "current_epoch",
            "attestation_digest_blake3",
            "decision",
            "info_count",
            "warning_count",
            "error_count",
            "diagnostic_counts",
            "diagnostics",
            "report_digest_blake3",
        ],
        "ModSandboxAttestationVerificationReport",
    )?;

    let dc_obj = match obj.get("diagnostic_counts") {
        Some(v) => expect_object(v, "diagnostic_counts")?,
        None => return Err(String::from("missing `diagnostic_counts`")),
    };
    let mut diagnostic_counts = BTreeMap::new();
    for (k, v) in dc_obj {
        let kind = ModSandboxAttestationDiagnosticKind::parse_str(k)?;
        let count = match v {
            JsonValue::U64(num) => *num,
            _ => return Err(format!("expected u64 for diagnostic_counts.{k}")),
        };
        diagnostic_counts.insert(kind, count);
    }

    let diags_arr = match obj.get("diagnostics") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err(String::from("expected array for `diagnostics`")),
    };
    let mut diagnostics = Vec::with_capacity(diags_arr.len());
    for item in diags_arr {
        let dobj = expect_object(item, "ModSandboxAttestationDiagnostic")?;
        expect_exact_keys(
            dobj,
            &["kind", "severity", "field", "detail"],
            "ModSandboxAttestationDiagnostic",
        )?;
        diagnostics.push(ModSandboxAttestationDiagnostic {
            kind: ModSandboxAttestationDiagnosticKind::parse_str(expect_str(dobj, "kind")?)?,
            severity: ModSandboxAttestationDiagnosticSeverity::parse_str(expect_str(
                dobj, "severity",
            )?)?,
            field: expect_opt_str(dobj, "field")?,
            detail: expect_str(dobj, "detail")?.to_owned(),
        });
    }

    Ok(ModSandboxAttestationVerificationReport {
        schema_version: expect_u32(obj, "schema_version")?,
        mod_id: ModId::parse(expect_str(obj, "mod_id")?).map_err(|err| err.to_string())?,
        package_kind: parse_package_kind(expect_str(obj, "package_kind")?)?,
        current_epoch: expect_u64(obj, "current_epoch")?,
        attestation_digest_blake3: decode_lower_hex_32(expect_str(
            obj,
            "attestation_digest_blake3",
        )?)?,
        decision: ModSandboxAttestationDecision::parse_str(expect_str(obj, "decision")?)?,
        info_count: expect_u64(obj, "info_count")?,
        warning_count: expect_u64(obj, "warning_count")?,
        error_count: expect_u64(obj, "error_count")?,
        diagnostic_counts,
        diagnostics,
        report_digest_blake3: decode_lower_hex_32(expect_str(obj, "report_digest_blake3")?)?,
    })
}
