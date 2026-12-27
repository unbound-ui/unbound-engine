use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, is_reserved_mod_path, is_valid_hex_digest};
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_SANDBOX_QUOTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_SANDBOX_QUOTA_BYTES: usize = 8 * 1024 * 1024;
pub const MOD_SANDBOX_BASIS_POINTS_SCALE: u32 = 10_000;
pub const MOD_SANDBOX_POLICY_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-policy:v1\0";
pub const MOD_SANDBOX_AUDIT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-sandbox-audit-report:v1\0";

const MAX_JSON_DEPTH: usize = 64;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModSandboxQuotaError {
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
    InvalidPolicy {
        reason: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
}

impl fmt::Display for ModSandboxQuotaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod sandbox quota schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod sandbox quota payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(
                    f,
                    "failed to deserialize mod sandbox quota payload: {message}"
                )
            }
            Self::InvalidPolicy { reason } => {
                write!(f, "invalid mod sandbox quota policy: {reason}")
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

impl std::error::Error for ModSandboxQuotaError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaPreset {
    Strict,
    Standard,
    Permissive,
    Custom,
}

impl ModSandboxQuotaPreset {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Standard => "Standard",
            Self::Permissive => "Permissive",
            Self::Custom => "Custom",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Strict" => Ok(Self::Strict),
            "Standard" => Ok(Self::Standard),
            "Permissive" => Ok(Self::Permissive),
            "Custom" => Ok(Self::Custom),
            other => Err(format!("unknown ModSandboxQuotaPreset `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModPackageKind {
    FullBundle,
    DeltaPatch,
}

impl ModPackageKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FullBundle => "FullBundle",
            Self::DeltaPatch => "DeltaPatch",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "FullBundle" => Ok(Self::FullBundle),
            "DeltaPatch" => Ok(Self::DeltaPatch),
            other => Err(format!("unknown ModPackageKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDeltaEntryAction {
    Add,
    Modify,
    Remove,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAuditSeverity {
    Warning,
    Block,
}

impl ModSandboxAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "Warning",
            Self::Block => "Block",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Warning" => Ok(Self::Warning),
            "Block" => Ok(Self::Block),
            other => Err(format!("unknown ModSandboxAuditSeverity `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxAuditVerdict {
    Pass,
    Warn,
    Block,
}

impl ModSandboxAuditVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "Pass",
            Self::Warn => "Warn",
            Self::Block => "Block",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "Pass" => Ok(Self::Pass),
            "Warn" => Ok(Self::Warn),
            "Block" => Ok(Self::Block),
            other => Err(format!("unknown ModSandboxAuditVerdict `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxViolationKind {
    FileCountQuotaExceeded,
    TotalBytesQuotaExceeded,
    OverrideRatioQuotaExceeded,
    SingleFileSizeExceeded,
    PathDepthExceeded,
    DisallowedExtension,
    ForbiddenMountPrefix,
    PathTraversalOrReserved,
    DuplicateCanonicalPath,
    InvalidContentDigest,
    QuotaWarningThresholdReached,
}

impl ModSandboxViolationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FileCountQuotaExceeded => "FileCountQuotaExceeded",
            Self::TotalBytesQuotaExceeded => "TotalBytesQuotaExceeded",
            Self::OverrideRatioQuotaExceeded => "OverrideRatioQuotaExceeded",
            Self::SingleFileSizeExceeded => "SingleFileSizeExceeded",
            Self::PathDepthExceeded => "PathDepthExceeded",
            Self::DisallowedExtension => "DisallowedExtension",
            Self::ForbiddenMountPrefix => "ForbiddenMountPrefix",
            Self::PathTraversalOrReserved => "PathTraversalOrReserved",
            Self::DuplicateCanonicalPath => "DuplicateCanonicalPath",
            Self::InvalidContentDigest => "InvalidContentDigest",
            Self::QuotaWarningThresholdReached => "QuotaWarningThresholdReached",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "FileCountQuotaExceeded" => Ok(Self::FileCountQuotaExceeded),
            "TotalBytesQuotaExceeded" => Ok(Self::TotalBytesQuotaExceeded),
            "OverrideRatioQuotaExceeded" => Ok(Self::OverrideRatioQuotaExceeded),
            "SingleFileSizeExceeded" => Ok(Self::SingleFileSizeExceeded),
            "PathDepthExceeded" => Ok(Self::PathDepthExceeded),
            "DisallowedExtension" => Ok(Self::DisallowedExtension),
            "ForbiddenMountPrefix" => Ok(Self::ForbiddenMountPrefix),
            "PathTraversalOrReserved" => Ok(Self::PathTraversalOrReserved),
            "DuplicateCanonicalPath" => Ok(Self::DuplicateCanonicalPath),
            "InvalidContentDigest" => Ok(Self::InvalidContentDigest),
            "QuotaWarningThresholdReached" => Ok(Self::QuotaWarningThresholdReached),
            other => Err(format!("unknown ModSandboxViolationKind `{other}`")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaPolicy {
    pub schema_version: u32,
    pub preset: ModSandboxQuotaPreset,
    pub max_file_count: u64,
    pub max_total_bytes: u64,
    pub max_single_file_bytes: u64,
    pub max_path_depth: u32,
    pub max_override_ratio_bps: u32,
    pub warning_threshold_bps: u32,
    pub require_content_digest: bool,
    pub allowed_extensions: BTreeSet<String>,
    pub denied_extensions: BTreeSet<String>,
    pub allowed_mount_prefixes: BTreeSet<String>,
    pub denied_mount_prefixes: BTreeSet<String>,
    pub allowed_mount_domains: BTreeSet<String>,
    pub denied_mount_domains: BTreeSet<String>,
}

impl Default for ModSandboxQuotaPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

impl ModSandboxQuotaPolicy {
    #[must_use]
    pub fn from_preset(preset: ModSandboxQuotaPreset) -> Self {
        match preset {
            ModSandboxQuotaPreset::Strict => Self::strict(),
            ModSandboxQuotaPreset::Standard | ModSandboxQuotaPreset::Custom => Self::standard(),
            ModSandboxQuotaPreset::Permissive => Self::permissive(),
        }
    }

    #[must_use]
    pub fn strict() -> Self {
        Self {
            schema_version: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
            preset: ModSandboxQuotaPreset::Strict,
            max_file_count: 512,
            max_total_bytes: 64 * 1024 * 1024,
            max_single_file_bytes: 8 * 1024 * 1024,
            max_path_depth: 6,
            max_override_ratio_bps: 2_500,
            warning_threshold_bps: 8_000,
            require_content_digest: true,
            allowed_extensions: string_set(&[
                "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png", "ron",
                "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cha", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh",
                "slang", "so", "vbs", "wasm",
            ]),
            allowed_mount_prefixes: string_set(&[
                "assets/",
                "audio/",
                "config/",
                "data/",
                "i18n/",
                "meshes/",
                "narrative/",
                "prefabs/",
                "scenes/",
                "textures/",
                "ui/",
            ]),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: string_set(&["mod", "mod_patch"]),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    #[must_use]
    pub fn standard() -> Self {
        Self {
            schema_version: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
            preset: ModSandboxQuotaPreset::Standard,
            max_file_count: 4_096,
            max_total_bytes: 256 * 1024 * 1024,
            max_single_file_bytes: 32 * 1024 * 1024,
            max_path_depth: 10,
            max_override_ratio_bps: 5_000,
            warning_threshold_bps: 8_500,
            require_content_digest: false,
            allowed_extensions: string_set(&[
                "cha", "csv", "glb", "gltf", "jpeg", "jpg", "json", "ktx2", "ogg", "otf", "png",
                "ron", "slang", "ttf", "txt", "wav", "webp",
            ]),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&[
                "crash-bundle/",
                "engine/internal/",
                "meta/",
                "system/",
            ]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal", "host", "system"]),
        }
    }

    #[must_use]
    pub fn permissive() -> Self {
        Self {
            schema_version: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
            preset: ModSandboxQuotaPreset::Permissive,
            max_file_count: 32_768,
            max_total_bytes: 1024 * 1024 * 1024,
            max_single_file_bytes: 128 * 1024 * 1024,
            max_path_depth: 16,
            max_override_ratio_bps: MOD_SANDBOX_BASIS_POINTS_SCALE,
            warning_threshold_bps: 9_000,
            require_content_digest: false,
            allowed_extensions: BTreeSet::new(),
            denied_extensions: string_set(&[
                "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "scr", "sh", "so", "vbs",
            ]),
            allowed_mount_prefixes: BTreeSet::new(),
            denied_mount_prefixes: string_set(&["crash-bundle/", "engine/internal/"]),
            allowed_mount_domains: BTreeSet::new(),
            denied_mount_domains: string_set(&["engine_internal"]),
        }
    }

    #[must_use]
    pub fn canonicalized(&self) -> Self {
        Self {
            schema_version: self.schema_version,
            preset: self.preset,
            max_file_count: self.max_file_count,
            max_total_bytes: self.max_total_bytes,
            max_single_file_bytes: self.max_single_file_bytes,
            max_path_depth: self.max_path_depth,
            max_override_ratio_bps: self.max_override_ratio_bps,
            warning_threshold_bps: self.warning_threshold_bps,
            require_content_digest: self.require_content_digest,
            allowed_extensions: self
                .allowed_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            denied_extensions: self
                .denied_extensions
                .iter()
                .map(|ext| normalize_extension(ext))
                .filter(|ext| !ext.is_empty())
                .collect(),
            allowed_mount_prefixes: self
                .allowed_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            denied_mount_prefixes: self
                .denied_mount_prefixes
                .iter()
                .map(|prefix| normalize_prefix(prefix))
                .filter(|prefix| !prefix.is_empty())
                .collect(),
            allowed_mount_domains: self
                .allowed_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
            denied_mount_domains: self
                .denied_mount_domains
                .iter()
                .map(|domain| normalize_domain(domain))
                .filter(|domain| !domain.is_empty())
                .collect(),
        }
    }

    pub fn validate(&self) -> Result<(), ModSandboxQuotaError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_SCHEMA_VERSION {
            return Err(ModSandboxQuotaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        if self.max_file_count == 0 {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: String::from("max_file_count must be greater than 0"),
            });
        }
        if self.max_total_bytes == 0 {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: String::from("max_total_bytes must be greater than 0"),
            });
        }
        if self.max_single_file_bytes == 0 {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: String::from("max_single_file_bytes must be greater than 0"),
            });
        }
        if self.max_single_file_bytes > self.max_total_bytes {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: format!(
                    "max_single_file_bytes ({}) must not exceed max_total_bytes ({})",
                    self.max_single_file_bytes, self.max_total_bytes
                ),
            });
        }
        if self.max_path_depth == 0 {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: String::from("max_path_depth must be greater than 0"),
            });
        }
        if self.max_override_ratio_bps > MOD_SANDBOX_BASIS_POINTS_SCALE {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: format!(
                    "max_override_ratio_bps ({}) must not exceed {MOD_SANDBOX_BASIS_POINTS_SCALE}",
                    self.max_override_ratio_bps
                ),
            });
        }
        if self.warning_threshold_bps > MOD_SANDBOX_BASIS_POINTS_SCALE {
            return Err(ModSandboxQuotaError::InvalidPolicy {
                reason: format!(
                    "warning_threshold_bps ({}) must not exceed {MOD_SANDBOX_BASIS_POINTS_SCALE}",
                    self.warning_threshold_bps
                ),
            });
        }
        Ok(())
    }

    pub fn audit(
        &self,
        input: &ModAuditPackageInput,
    ) -> Result<ModSandboxAuditReport, ModSandboxQuotaError> {
        audit_mod_sandbox_quota(input, self)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        let canonical = self.canonicalized();
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_POLICY_DIGEST_DOMAIN);
        write_u32_le(out, canonical.schema_version);
        write_len_prefixed_str(out, canonical.preset.as_str());
        write_u64_le(out, canonical.max_file_count);
        write_u64_le(out, canonical.max_total_bytes);
        write_u64_le(out, canonical.max_single_file_bytes);
        write_u32_le(out, canonical.max_path_depth);
        write_u32_le(out, canonical.max_override_ratio_bps);
        write_u32_le(out, canonical.warning_threshold_bps);
        out.push(u8::from(canonical.require_content_digest));
        write_str_set(out, &canonical.allowed_extensions);
        write_str_set(out, &canonical.denied_extensions);
        write_str_set(out, &canonical.allowed_mount_prefixes);
        write_str_set(out, &canonical.denied_mount_prefixes);
        write_str_set(out, &canonical.allowed_mount_domains);
        write_str_set(out, &canonical.denied_mount_domains);
    }

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn compute_digest_blake3(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_digest_blake3_into(&mut scratch)
    }

    #[must_use]
    pub fn digest_hex(&self) -> String {
        format_hex32(&self.compute_digest_blake3())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        let canonical = self.canonicalized();
        encode_canonical_ron_into(&canonical, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxQuotaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModSandboxQuotaError::Deserialize {
                message: err.to_string(),
            })?;
        let canonical = parsed.canonicalized();
        canonical.validate()?;
        Ok(canonical)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        let canonical = self.canonicalized();
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_policy_json(&mut writer, &canonical);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxQuotaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModSandboxQuotaError::Deserialize { message })?;
        let parsed = decode_policy_json(&value)
            .map_err(|message| ModSandboxQuotaError::Deserialize { message })?;
        let canonical = parsed.canonicalized();
        canonical.validate()?;
        Ok(canonical)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModAuditAssetEntry {
    pub raw_path: String,
    pub byte_len: u64,
    pub mount_domain: String,
    pub overrides_baseline: bool,
    pub content_blake3_hex: Option<String>,
    pub delta_action: Option<ModDeltaEntryAction>,
}

impl ModAuditAssetEntry {
    #[must_use]
    pub fn new(raw_path: impl Into<String>, byte_len: u64) -> Self {
        Self {
            raw_path: raw_path.into(),
            byte_len,
            mount_domain: String::from("mod"),
            overrides_baseline: false,
            content_blake3_hex: None,
            delta_action: None,
        }
    }

    #[must_use]
    pub fn with_mount_domain(mut self, mount_domain: impl Into<String>) -> Self {
        self.mount_domain = mount_domain.into();
        self
    }

    #[must_use]
    pub const fn with_overrides_baseline(mut self, overrides_baseline: bool) -> Self {
        self.overrides_baseline = overrides_baseline;
        self
    }

    #[must_use]
    pub fn with_content_blake3_hex(mut self, digest_hex: impl Into<String>) -> Self {
        self.content_blake3_hex = Some(digest_hex.into());
        self
    }

    #[must_use]
    pub const fn with_delta_action(mut self, action: ModDeltaEntryAction) -> Self {
        self.delta_action = Some(action);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModAuditPackageInput {
    pub mod_id: ModId,
    pub package_kind: ModPackageKind,
    pub entries: Vec<ModAuditAssetEntry>,
}

impl ModAuditPackageInput {
    #[must_use]
    pub fn full_bundle(mod_id: ModId, entries: Vec<ModAuditAssetEntry>) -> Self {
        Self {
            mod_id,
            package_kind: ModPackageKind::FullBundle,
            entries,
        }
    }

    #[must_use]
    pub fn delta_patch(mod_id: ModId, entries: Vec<ModAuditAssetEntry>) -> Self {
        Self {
            mod_id,
            package_kind: ModPackageKind::DeltaPatch,
            entries,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxViolation {
    pub kind: ModSandboxViolationKind,
    pub severity: ModSandboxAuditSeverity,
    pub path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxUtilization {
    pub file_count: u64,
    pub max_file_count: u64,
    pub file_count_bps: u32,
    pub total_bytes: u64,
    pub max_total_bytes: u64,
    pub total_bytes_bps: u32,
    pub largest_file_bytes: u64,
    pub max_single_file_bytes: u64,
    pub largest_file_bps: u32,
    pub max_observed_path_depth: u32,
    pub max_allowed_path_depth: u32,
    pub override_entry_count: u64,
    pub override_ratio_bps: u32,
    pub max_override_ratio_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxAuditReport {
    pub schema_version: u32,
    pub mod_id: ModId,
    pub package_kind: ModPackageKind,
    pub policy_preset: ModSandboxQuotaPreset,
    #[serde(with = "hex32_serde")]
    pub policy_digest_blake3: [u8; 32],
    pub verdict: ModSandboxAuditVerdict,
    pub utilization: ModSandboxUtilization,
    pub audited_paths: BTreeSet<String>,
    pub domain_file_counts: BTreeMap<String, u64>,
    pub domain_total_bytes: BTreeMap<String, u64>,
    pub extension_file_counts: BTreeMap<String, u64>,
    pub violation_counts: BTreeMap<ModSandboxViolationKind, u64>,
    pub warning_count: u64,
    pub block_count: u64,
    pub violations: Vec<ModSandboxViolation>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModSandboxAuditReport {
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
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_SANDBOX_AUDIT_REPORT_DIGEST_DOMAIN);
        write_u32_le(out, self.schema_version);
        write_len_prefixed_str(out, self.mod_id.as_str());
        write_len_prefixed_str(out, self.package_kind.as_str());
        write_len_prefixed_str(out, self.policy_preset.as_str());
        out.extend_from_slice(&self.policy_digest_blake3);
        write_len_prefixed_str(out, self.verdict.as_str());

        write_u64_le(out, self.utilization.file_count);
        write_u64_le(out, self.utilization.max_file_count);
        write_u32_le(out, self.utilization.file_count_bps);
        write_u64_le(out, self.utilization.total_bytes);
        write_u64_le(out, self.utilization.max_total_bytes);
        write_u32_le(out, self.utilization.total_bytes_bps);
        write_u64_le(out, self.utilization.largest_file_bytes);
        write_u64_le(out, self.utilization.max_single_file_bytes);
        write_u32_le(out, self.utilization.largest_file_bps);
        write_u32_le(out, self.utilization.max_observed_path_depth);
        write_u32_le(out, self.utilization.max_allowed_path_depth);
        write_u64_le(out, self.utilization.override_entry_count);
        write_u32_le(out, self.utilization.override_ratio_bps);
        write_u32_le(out, self.utilization.max_override_ratio_bps);

        write_str_set(out, &self.audited_paths);
        write_str_u64_map(out, &self.domain_file_counts);
        write_str_u64_map(out, &self.domain_total_bytes);
        write_str_u64_map(out, &self.extension_file_counts);

        write_u64_le(out, self.violation_counts.len() as u64);
        for (kind, count) in &self.violation_counts {
            write_len_prefixed_str(out, kind.as_str());
            write_u64_le(out, *count);
        }

        write_u64_le(out, self.warning_count);
        write_u64_le(out, self.block_count);

        write_u64_le(out, self.violations.len() as u64);
        for violation in &self.violations {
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

    #[must_use]
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(1024);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    pub fn validate_integrity(&self) -> Result<(), ModSandboxQuotaError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_SCHEMA_VERSION {
            return Err(ModSandboxQuotaError::UnsupportedSchemaVersion {
                expected: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        let mut scratch = Vec::with_capacity(1024);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.report_digest_blake3 {
            return Err(ModSandboxQuotaError::SelfDigestMismatch {
                subject: "mod sandbox audit report",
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

    pub fn from_ron_str(raw: &str) -> Result<Self, ModSandboxQuotaError> {
        check_payload_size(raw)?;
        let parsed =
            ron::from_str::<Self>(raw).map_err(|err| ModSandboxQuotaError::Deserialize {
                message: err.to_string(),
            })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModSandboxQuotaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModSandboxQuotaError::Deserialize { message })?;
        let parsed = decode_report_json(&value)
            .map_err(|message| ModSandboxQuotaError::Deserialize { message })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

pub fn audit_mod_sandbox_quota(
    input: &ModAuditPackageInput,
    policy: &ModSandboxQuotaPolicy,
) -> Result<ModSandboxAuditReport, ModSandboxQuotaError> {
    let canonical_policy = policy.canonicalized();
    canonical_policy.validate()?;

    let mut scratch = Vec::with_capacity(1024);
    let policy_digest_blake3 = canonical_policy.compute_digest_blake3_into(&mut scratch);

    struct CanonicalCandidate<'a> {
        sort_key: (
            String,
            String,
            u64,
            bool,
            Option<ModDeltaEntryAction>,
            Option<&'a str>,
            &'a str,
        ),
        canonical_path: Option<String>,
        path_error: Option<String>,
        domain: String,
        entry: &'a ModAuditAssetEntry,
    }

    let mut candidates = Vec::with_capacity(input.entries.len());
    for entry in &input.entries {
        let domain = normalize_domain(&entry.mount_domain);
        let (canonical_path, path_error, key_path) = match normalize_virtual_path(&entry.raw_path) {
            Ok(norm) => {
                let norm_str = norm.into_owned();
                let key = norm_str.clone();
                (Some(norm_str), None, key)
            }
            Err(err) => (None, Some(err.to_string()), entry.raw_path.clone()),
        };
        candidates.push(CanonicalCandidate {
            sort_key: (
                key_path,
                domain.clone(),
                entry.byte_len,
                entry.overrides_baseline,
                entry.delta_action,
                entry.content_blake3_hex.as_deref(),
                entry.raw_path.as_str(),
            ),
            canonical_path,
            path_error,
            domain,
            entry,
        });
    }
    candidates.sort_by(|a, b| a.sort_key.cmp(&b.sort_key));

    let mut audited_paths = BTreeSet::new();
    let mut duplicate_paths_reported = BTreeSet::new();
    let mut domain_file_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut domain_total_bytes: BTreeMap<String, u64> = BTreeMap::new();
    let mut extension_file_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut violation_set = BTreeSet::new();

    let mut file_count: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut largest_file_bytes: u64 = 0;
    let mut max_observed_path_depth: u32 = 0;
    let mut override_entry_count: u64 = 0;

    for candidate in &candidates {
        let entry = candidate.entry;
        let is_remove_delta = input.package_kind == ModPackageKind::DeltaPatch
            && entry.delta_action == Some(ModDeltaEntryAction::Remove);
        let effective_bytes = if is_remove_delta { 0 } else { entry.byte_len };

        file_count = file_count.saturating_add(1);
        total_bytes = total_bytes.saturating_add(effective_bytes);
        if effective_bytes > largest_file_bytes {
            largest_file_bytes = effective_bytes;
        }
        if entry.overrides_baseline {
            override_entry_count = override_entry_count.saturating_add(1);
        }

        let domain_key = if candidate.domain.is_empty() {
            String::from("<empty>")
        } else {
            candidate.domain.clone()
        };
        *domain_file_counts.entry(domain_key.clone()).or_insert(0) += 1;
        let domain_bytes = domain_total_bytes.entry(domain_key).or_insert(0);
        *domain_bytes = domain_bytes.saturating_add(effective_bytes);

        let display_path = candidate
            .canonical_path
            .as_deref()
            .unwrap_or(entry.raw_path.as_str());

        if let Some(reason) = &candidate.path_error {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::PathTraversalOrReserved,
                severity: ModSandboxAuditSeverity::Block,
                path: Some(entry.raw_path.clone()),
                detail: format!("invalid virtual path: {reason}"),
            });
        } else if let Some(canonical_path) = &candidate.canonical_path {
            if !audited_paths.insert(canonical_path.clone())
                && duplicate_paths_reported.insert(canonical_path.clone())
            {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::DuplicateCanonicalPath,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "multiple entries normalize to duplicate canonical path `{canonical_path}`"
                    ),
                });
            }

            if is_reserved_mod_path(canonical_path) {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::PathTraversalOrReserved,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!("path `{canonical_path}` targets a reserved engine namespace"),
                });
            } else if let Some(reserved_seg) = find_windows_reserved_segment(canonical_path) {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::PathTraversalOrReserved,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "path segment `{reserved_seg}` uses a reserved device filename"
                    ),
                });
            }

            let depth = path_segment_depth(canonical_path);
            if depth > max_observed_path_depth {
                max_observed_path_depth = depth;
            }
            if depth > canonical_policy.max_path_depth {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::PathDepthExceeded,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "path depth {depth} exceeds maximum allowed depth {}",
                        canonical_policy.max_path_depth
                    ),
                });
            }

            let ext = extract_lowercase_extension(canonical_path);
            let ext_stat_key = if ext.is_empty() {
                String::from("<none>")
            } else {
                ext.clone()
            };
            *extension_file_counts.entry(ext_stat_key).or_insert(0) += 1;

            if !ext.is_empty() && canonical_policy.denied_extensions.contains(&ext) {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::DisallowedExtension,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!("extension `.{ext}` is explicitly denied by sandbox policy"),
                });
            } else if !canonical_policy.allowed_extensions.is_empty()
                && (ext.is_empty() || !canonical_policy.allowed_extensions.contains(&ext))
            {
                let ext_label = if ext.is_empty() {
                    String::from("<none>")
                } else {
                    format!(".{ext}")
                };
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::DisallowedExtension,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "extension `{ext_label}` is not present in sandbox policy allowlist"
                    ),
                });
            }

            if let Some(denied_prefix) =
                matching_prefix(canonical_path, &canonical_policy.denied_mount_prefixes)
            {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::ForbiddenMountPrefix,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "path `{canonical_path}` matches denied mount prefix `{denied_prefix}`"
                    ),
                });
            } else if !canonical_policy.allowed_mount_prefixes.is_empty()
                && matching_prefix(canonical_path, &canonical_policy.allowed_mount_prefixes)
                    .is_none()
            {
                violation_set.insert(ModSandboxViolation {
                    kind: ModSandboxViolationKind::ForbiddenMountPrefix,
                    severity: ModSandboxAuditSeverity::Block,
                    path: Some(canonical_path.clone()),
                    detail: format!(
                        "path `{canonical_path}` does not match any allowed mount prefix"
                    ),
                });
            }
        }

        if candidate.domain.is_empty() {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::ForbiddenMountPrefix,
                severity: ModSandboxAuditSeverity::Block,
                path: Some(display_path.to_owned()),
                detail: String::from("mount domain must not be empty"),
            });
        } else if canonical_policy
            .denied_mount_domains
            .contains(&candidate.domain)
        {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::ForbiddenMountPrefix,
                severity: ModSandboxAuditSeverity::Block,
                path: Some(display_path.to_owned()),
                detail: format!(
                    "mount domain `{}` is explicitly denied by sandbox policy",
                    candidate.domain
                ),
            });
        } else if !canonical_policy.allowed_mount_domains.is_empty()
            && !canonical_policy
                .allowed_mount_domains
                .contains(&candidate.domain)
        {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::ForbiddenMountPrefix,
                severity: ModSandboxAuditSeverity::Block,
                path: Some(display_path.to_owned()),
                detail: format!(
                    "mount domain `{}` is not present in sandbox policy allowlist",
                    candidate.domain
                ),
            });
        }

        if effective_bytes > canonical_policy.max_single_file_bytes {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::SingleFileSizeExceeded,
                severity: ModSandboxAuditSeverity::Block,
                path: Some(display_path.to_owned()),
                detail: format!(
                    "file size {effective_bytes} bytes exceeds single-file limit {} bytes",
                    canonical_policy.max_single_file_bytes
                ),
            });
        }

        match &entry.content_blake3_hex {
            Some(digest) => {
                if !is_valid_hex_digest(digest) {
                    violation_set.insert(ModSandboxViolation {
                        kind: ModSandboxViolationKind::InvalidContentDigest,
                        severity: ModSandboxAuditSeverity::Block,
                        path: Some(display_path.to_owned()),
                        detail: format!(
                            "content blake3 digest `{digest}` is not a valid 64-char lowercase hex string"
                        ),
                    });
                }
            }
            None => {
                if canonical_policy.require_content_digest && !is_remove_delta {
                    violation_set.insert(ModSandboxViolation {
                        kind: ModSandboxViolationKind::InvalidContentDigest,
                        severity: ModSandboxAuditSeverity::Block,
                        path: Some(display_path.to_owned()),
                        detail: String::from(
                            "sandbox policy requires a valid content blake3 digest for every asset entry",
                        ),
                    });
                }
            }
        }
    }

    let file_count_bps = compute_ratio_bps(file_count, canonical_policy.max_file_count);
    let total_bytes_bps = compute_ratio_bps(total_bytes, canonical_policy.max_total_bytes);
    let largest_file_bps =
        compute_ratio_bps(largest_file_bytes, canonical_policy.max_single_file_bytes);
    let override_ratio_bps = if file_count == 0 {
        0
    } else {
        compute_ratio_bps(override_entry_count, file_count)
    };

    if file_count > canonical_policy.max_file_count {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::FileCountQuotaExceeded,
            severity: ModSandboxAuditSeverity::Block,
            path: None,
            detail: format!(
                "file count {file_count} exceeds quota {} ({file_count_bps} bps)",
                canonical_policy.max_file_count
            ),
        });
    } else if canonical_policy.warning_threshold_bps > 0
        && file_count_bps >= canonical_policy.warning_threshold_bps
    {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::QuotaWarningThresholdReached,
            severity: ModSandboxAuditSeverity::Warning,
            path: None,
            detail: format!(
                "file count utilization {file_count_bps} bps ({file_count}/{}) reached warning threshold {} bps",
                canonical_policy.max_file_count, canonical_policy.warning_threshold_bps
            ),
        });
    }

    if total_bytes > canonical_policy.max_total_bytes {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::TotalBytesQuotaExceeded,
            severity: ModSandboxAuditSeverity::Block,
            path: None,
            detail: format!(
                "total size {total_bytes} bytes exceeds quota {} bytes ({total_bytes_bps} bps)",
                canonical_policy.max_total_bytes
            ),
        });
    } else if canonical_policy.warning_threshold_bps > 0
        && total_bytes_bps >= canonical_policy.warning_threshold_bps
    {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::QuotaWarningThresholdReached,
            severity: ModSandboxAuditSeverity::Warning,
            path: None,
            detail: format!(
                "total bytes utilization {total_bytes_bps} bps ({total_bytes}/{}) reached warning threshold {} bps",
                canonical_policy.max_total_bytes, canonical_policy.warning_threshold_bps
            ),
        });
    }

    if largest_file_bytes <= canonical_policy.max_single_file_bytes
        && canonical_policy.warning_threshold_bps > 0
        && largest_file_bps >= canonical_policy.warning_threshold_bps
    {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::QuotaWarningThresholdReached,
            severity: ModSandboxAuditSeverity::Warning,
            path: None,
            detail: format!(
                "largest single file utilization {largest_file_bps} bps ({largest_file_bytes}/{}) reached warning threshold {} bps",
                canonical_policy.max_single_file_bytes, canonical_policy.warning_threshold_bps
            ),
        });
    }

    if override_ratio_bps > canonical_policy.max_override_ratio_bps {
        violation_set.insert(ModSandboxViolation {
            kind: ModSandboxViolationKind::OverrideRatioQuotaExceeded,
            severity: ModSandboxAuditSeverity::Block,
            path: None,
            detail: format!(
                "baseline override ratio {override_ratio_bps} bps ({override_entry_count}/{file_count}) exceeds limit {} bps",
                canonical_policy.max_override_ratio_bps
            ),
        });
    } else if canonical_policy.max_override_ratio_bps > 0
        && canonical_policy.warning_threshold_bps > 0
        && override_entry_count > 0
    {
        let override_budget_bps = compute_ratio_bps(
            u64::from(override_ratio_bps),
            u64::from(canonical_policy.max_override_ratio_bps),
        );
        if override_budget_bps >= canonical_policy.warning_threshold_bps {
            violation_set.insert(ModSandboxViolation {
                kind: ModSandboxViolationKind::QuotaWarningThresholdReached,
                severity: ModSandboxAuditSeverity::Warning,
                path: None,
                detail: format!(
                    "baseline override budget utilization {override_budget_bps} bps ({override_ratio_bps}/{} bps) reached warning threshold {} bps",
                    canonical_policy.max_override_ratio_bps, canonical_policy.warning_threshold_bps
                ),
            });
        }
    }

    let violations: Vec<ModSandboxViolation> = violation_set.into_iter().collect();
    let mut violation_counts: BTreeMap<ModSandboxViolationKind, u64> = BTreeMap::new();
    let mut warning_count: u64 = 0;
    let mut block_count: u64 = 0;
    for violation in &violations {
        *violation_counts.entry(violation.kind).or_insert(0) += 1;
        match violation.severity {
            ModSandboxAuditSeverity::Warning => warning_count += 1,
            ModSandboxAuditSeverity::Block => block_count += 1,
        }
    }

    let verdict = if block_count > 0 {
        ModSandboxAuditVerdict::Block
    } else if warning_count > 0 {
        ModSandboxAuditVerdict::Warn
    } else {
        ModSandboxAuditVerdict::Pass
    };

    let utilization = ModSandboxUtilization {
        file_count,
        max_file_count: canonical_policy.max_file_count,
        file_count_bps,
        total_bytes,
        max_total_bytes: canonical_policy.max_total_bytes,
        total_bytes_bps,
        largest_file_bytes,
        max_single_file_bytes: canonical_policy.max_single_file_bytes,
        largest_file_bps,
        max_observed_path_depth,
        max_allowed_path_depth: canonical_policy.max_path_depth,
        override_entry_count,
        override_ratio_bps,
        max_override_ratio_bps: canonical_policy.max_override_ratio_bps,
    };

    let mut report = ModSandboxAuditReport {
        schema_version: MOD_SANDBOX_QUOTA_SCHEMA_VERSION,
        mod_id: input.mod_id.clone(),
        package_kind: input.package_kind,
        policy_preset: canonical_policy.preset,
        policy_digest_blake3,
        verdict,
        utilization,
        audited_paths,
        domain_file_counts,
        domain_total_bytes,
        extension_file_counts,
        violation_counts,
        warning_count,
        block_count,
        violations,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    Ok(report)
}

#[must_use]
fn compute_ratio_bps(used: u64, limit: u64) -> u32 {
    if used == 0 {
        return 0;
    }
    if limit == 0 {
        return u32::MAX;
    }
    let scaled = u128::from(used).saturating_mul(u128::from(MOD_SANDBOX_BASIS_POINTS_SCALE));
    let bps = scaled / u128::from(limit);
    u32::try_from(bps).unwrap_or(u32::MAX)
}

fn string_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn normalize_extension(raw: &str) -> String {
    raw.trim().trim_start_matches('.').to_ascii_lowercase()
}

fn normalize_prefix(raw: &str) -> String {
    let trimmed = raw.trim().replace('\\', "/");
    let stripped = trimmed.trim_start_matches("./").trim_start_matches('/');
    stripped.to_ascii_lowercase()
}

fn normalize_domain(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn path_segment_depth(canonical_path: &str) -> u32 {
    let count = canonical_path
        .split('/')
        .filter(|seg| !seg.is_empty())
        .count();
    u32::try_from(count).unwrap_or(u32::MAX)
}

fn extract_lowercase_extension(canonical_path: &str) -> String {
    let file_name = canonical_path.rsplit('/').next().unwrap_or(canonical_path);
    match file_name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    }
}

fn matching_prefix<'a>(canonical_path: &str, prefixes: &'a BTreeSet<String>) -> Option<&'a str> {
    let lower_path = canonical_path.to_ascii_lowercase();
    for prefix in prefixes {
        if lower_path == prefix.trim_end_matches('/') || lower_path.starts_with(prefix.as_str()) {
            return Some(prefix.as_str());
        }
    }
    None
}

fn find_windows_reserved_segment(canonical_path: &str) -> Option<&str> {
    for seg in canonical_path.split('/') {
        let stem = seg.split('.').next().unwrap_or(seg);
        if WINDOWS_RESERVED_STEMS
            .iter()
            .any(|reserved| stem.eq_ignore_ascii_case(reserved))
        {
            return Some(seg);
        }
    }
    None
}

fn check_payload_size(raw: &str) -> Result<(), ModSandboxQuotaError> {
    if raw.len() > MAX_MOD_SANDBOX_QUOTA_BYTES {
        return Err(ModSandboxQuotaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_SANDBOX_QUOTA_BYTES,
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

fn write_str_u64_map(out: &mut Vec<u8>, map: &BTreeMap<String, u64>) {
    write_u64_le(out, map.len() as u64);
    for (key, value) in map {
        write_len_prefixed_str(out, key);
        write_u64_le(out, *value);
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

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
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

    fn write_str_u64_map(&mut self, map: &BTreeMap<String, u64>) {
        self.begin_object();
        for (idx, (key, value)) in map.iter().enumerate() {
            self.field(key, idx == 0);
            self.write_u64(*value);
        }
        self.end_object(map.is_empty());
    }
}

fn write_policy_json(writer: &mut JsonWriter<'_>, policy: &ModSandboxQuotaPolicy) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(policy.schema_version));
    writer.field("preset", false);
    writer.write_str(policy.preset.as_str());
    writer.field("max_file_count", false);
    writer.write_u64(policy.max_file_count);
    writer.field("max_total_bytes", false);
    writer.write_u64(policy.max_total_bytes);
    writer.field("max_single_file_bytes", false);
    writer.write_u64(policy.max_single_file_bytes);
    writer.field("max_path_depth", false);
    writer.write_u64(u64::from(policy.max_path_depth));
    writer.field("max_override_ratio_bps", false);
    writer.write_u64(u64::from(policy.max_override_ratio_bps));
    writer.field("warning_threshold_bps", false);
    writer.write_u64(u64::from(policy.warning_threshold_bps));
    writer.field("require_content_digest", false);
    writer.write_bool(policy.require_content_digest);
    writer.field("allowed_extensions", false);
    writer.write_str_set(&policy.allowed_extensions);
    writer.field("denied_extensions", false);
    writer.write_str_set(&policy.denied_extensions);
    writer.field("allowed_mount_prefixes", false);
    writer.write_str_set(&policy.allowed_mount_prefixes);
    writer.field("denied_mount_prefixes", false);
    writer.write_str_set(&policy.denied_mount_prefixes);
    writer.field("allowed_mount_domains", false);
    writer.write_str_set(&policy.allowed_mount_domains);
    writer.field("denied_mount_domains", false);
    writer.write_str_set(&policy.denied_mount_domains);
    writer.end_object(false);
}

fn write_report_json(writer: &mut JsonWriter<'_>, report: &ModSandboxAuditReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));
    writer.field("mod_id", false);
    writer.write_str(report.mod_id.as_str());
    writer.field("package_kind", false);
    writer.write_str(report.package_kind.as_str());
    writer.field("policy_preset", false);
    writer.write_str(report.policy_preset.as_str());
    writer.field("policy_digest_blake3", false);
    writer.write_hash32(&report.policy_digest_blake3);
    writer.field("verdict", false);
    writer.write_str(report.verdict.as_str());

    writer.field("utilization", false);
    writer.begin_object();
    writer.field("file_count", true);
    writer.write_u64(report.utilization.file_count);
    writer.field("max_file_count", false);
    writer.write_u64(report.utilization.max_file_count);
    writer.field("file_count_bps", false);
    writer.write_u64(u64::from(report.utilization.file_count_bps));
    writer.field("total_bytes", false);
    writer.write_u64(report.utilization.total_bytes);
    writer.field("max_total_bytes", false);
    writer.write_u64(report.utilization.max_total_bytes);
    writer.field("total_bytes_bps", false);
    writer.write_u64(u64::from(report.utilization.total_bytes_bps));
    writer.field("largest_file_bytes", false);
    writer.write_u64(report.utilization.largest_file_bytes);
    writer.field("max_single_file_bytes", false);
    writer.write_u64(report.utilization.max_single_file_bytes);
    writer.field("largest_file_bps", false);
    writer.write_u64(u64::from(report.utilization.largest_file_bps));
    writer.field("max_observed_path_depth", false);
    writer.write_u64(u64::from(report.utilization.max_observed_path_depth));
    writer.field("max_allowed_path_depth", false);
    writer.write_u64(u64::from(report.utilization.max_allowed_path_depth));
    writer.field("override_entry_count", false);
    writer.write_u64(report.utilization.override_entry_count);
    writer.field("override_ratio_bps", false);
    writer.write_u64(u64::from(report.utilization.override_ratio_bps));
    writer.field("max_override_ratio_bps", false);
    writer.write_u64(u64::from(report.utilization.max_override_ratio_bps));
    writer.end_object(false);

    writer.field("audited_paths", false);
    writer.write_str_set(&report.audited_paths);
    writer.field("domain_file_counts", false);
    writer.write_str_u64_map(&report.domain_file_counts);
    writer.field("domain_total_bytes", false);
    writer.write_str_u64_map(&report.domain_total_bytes);
    writer.field("extension_file_counts", false);
    writer.write_str_u64_map(&report.extension_file_counts);

    writer.field("violation_counts", false);
    writer.begin_object();
    for (idx, (kind, count)) in report.violation_counts.iter().enumerate() {
        writer.field(kind.as_str(), idx == 0);
        writer.write_u64(*count);
    }
    writer.end_object(report.violation_counts.is_empty());

    writer.field("warning_count", false);
    writer.write_u64(report.warning_count);
    writer.field("block_count", false);
    writer.write_u64(report.block_count);

    writer.field("violations", false);
    writer.begin_array();
    for (idx, violation) in report.violations.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("kind", true);
        writer.write_str(violation.kind.as_str());
        writer.field("severity", false);
        writer.write_str(violation.severity.as_str());
        writer.field("path", false);
        writer.write_opt_str(violation.path.as_deref());
        writer.field("detail", false);
        writer.write_str(&violation.detail);
        writer.end_object(false);
    }
    writer.end_array(report.violations.is_empty());

    writer.field("report_digest_blake3", false);
    writer.write_hash32(&report.report_digest_blake3);
    writer.end_object(false);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    Null,
    Bool(bool),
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
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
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

fn expect_bool(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<bool, String> {
    match map.get(key) {
        Some(JsonValue::Bool(flag)) => Ok(*flag),
        _ => Err(format!("expected bool for JSON field `{key}`")),
    }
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

fn expect_str_u64_map(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<BTreeMap<String, u64>, String> {
    let obj = match map.get(key) {
        Some(JsonValue::Object(obj)) => obj,
        _ => return Err(format!("expected object for JSON field `{key}`")),
    };
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        match v {
            JsonValue::U64(num) => {
                out.insert(k.clone(), *num);
            }
            _ => return Err(format!("expected u64 value for `{key}.{k}`")),
        }
    }
    Ok(out)
}

fn decode_policy_json(value: &JsonValue) -> Result<ModSandboxQuotaPolicy, String> {
    let obj = expect_object(value, "ModSandboxQuotaPolicy")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "preset",
            "max_file_count",
            "max_total_bytes",
            "max_single_file_bytes",
            "max_path_depth",
            "max_override_ratio_bps",
            "warning_threshold_bps",
            "require_content_digest",
            "allowed_extensions",
            "denied_extensions",
            "allowed_mount_prefixes",
            "denied_mount_prefixes",
            "allowed_mount_domains",
            "denied_mount_domains",
        ],
        "ModSandboxQuotaPolicy",
    )?;
    Ok(ModSandboxQuotaPolicy {
        schema_version: expect_u32(obj, "schema_version")?,
        preset: ModSandboxQuotaPreset::parse_str(expect_str(obj, "preset")?)?,
        max_file_count: expect_u64(obj, "max_file_count")?,
        max_total_bytes: expect_u64(obj, "max_total_bytes")?,
        max_single_file_bytes: expect_u64(obj, "max_single_file_bytes")?,
        max_path_depth: expect_u32(obj, "max_path_depth")?,
        max_override_ratio_bps: expect_u32(obj, "max_override_ratio_bps")?,
        warning_threshold_bps: expect_u32(obj, "warning_threshold_bps")?,
        require_content_digest: expect_bool(obj, "require_content_digest")?,
        allowed_extensions: expect_str_set(obj, "allowed_extensions")?,
        denied_extensions: expect_str_set(obj, "denied_extensions")?,
        allowed_mount_prefixes: expect_str_set(obj, "allowed_mount_prefixes")?,
        denied_mount_prefixes: expect_str_set(obj, "denied_mount_prefixes")?,
        allowed_mount_domains: expect_str_set(obj, "allowed_mount_domains")?,
        denied_mount_domains: expect_str_set(obj, "denied_mount_domains")?,
    })
}

fn decode_report_json(value: &JsonValue) -> Result<ModSandboxAuditReport, String> {
    let obj = expect_object(value, "ModSandboxAuditReport")?;
    expect_exact_keys(
        obj,
        &[
            "schema_version",
            "mod_id",
            "package_kind",
            "policy_preset",
            "policy_digest_blake3",
            "verdict",
            "utilization",
            "audited_paths",
            "domain_file_counts",
            "domain_total_bytes",
            "extension_file_counts",
            "violation_counts",
            "warning_count",
            "block_count",
            "violations",
            "report_digest_blake3",
        ],
        "ModSandboxAuditReport",
    )?;

    let util_obj = match obj.get("utilization") {
        Some(v) => expect_object(v, "ModSandboxUtilization")?,
        None => return Err(String::from("missing `utilization`")),
    };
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

    let utilization = ModSandboxUtilization {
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
    };

    let vc_obj = match obj.get("violation_counts") {
        Some(v) => expect_object(v, "violation_counts")?,
        None => return Err(String::from("missing `violation_counts`")),
    };
    let mut violation_counts = BTreeMap::new();
    for (k, v) in vc_obj {
        let kind = ModSandboxViolationKind::parse_str(k)?;
        let count = match v {
            JsonValue::U64(num) => *num,
            _ => return Err(format!("expected u64 for violation_counts.{k}")),
        };
        violation_counts.insert(kind, count);
    }

    let violations_arr = match obj.get("violations") {
        Some(JsonValue::Array(arr)) => arr,
        _ => return Err(String::from("expected array for `violations`")),
    };
    let mut violations = Vec::with_capacity(violations_arr.len());
    for item in violations_arr {
        let vobj = expect_object(item, "ModSandboxViolation")?;
        expect_exact_keys(
            vobj,
            &["kind", "severity", "path", "detail"],
            "ModSandboxViolation",
        )?;
        violations.push(ModSandboxViolation {
            kind: ModSandboxViolationKind::parse_str(expect_str(vobj, "kind")?)?,
            severity: ModSandboxAuditSeverity::parse_str(expect_str(vobj, "severity")?)?,
            path: expect_opt_str(vobj, "path")?,
            detail: expect_str(vobj, "detail")?.to_owned(),
        });
    }

    Ok(ModSandboxAuditReport {
        schema_version: expect_u32(obj, "schema_version")?,
        mod_id: ModId::parse(expect_str(obj, "mod_id")?).map_err(|err| err.to_string())?,
        package_kind: ModPackageKind::parse_str(expect_str(obj, "package_kind")?)?,
        policy_preset: ModSandboxQuotaPreset::parse_str(expect_str(obj, "policy_preset")?)?,
        policy_digest_blake3: decode_lower_hex_32(expect_str(obj, "policy_digest_blake3")?)?,
        verdict: ModSandboxAuditVerdict::parse_str(expect_str(obj, "verdict")?)?,
        utilization,
        audited_paths: expect_str_set(obj, "audited_paths")?,
        domain_file_counts: expect_str_u64_map(obj, "domain_file_counts")?,
        domain_total_bytes: expect_str_u64_map(obj, "domain_total_bytes")?,
        extension_file_counts: expect_str_u64_map(obj, "extension_file_counts")?,
        violation_counts,
        warning_count: expect_u64(obj, "warning_count")?,
        block_count: expect_u64(obj, "block_count")?,
        violations,
        report_digest_blake3: decode_lower_hex_32(expect_str(obj, "report_digest_blake3")?)?,
    })
}
