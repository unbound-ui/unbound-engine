use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer, is_reserved_mod_path};
use crate::virtual_mounts::normalize_virtual_path;

pub const MOD_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MOD_DELTA_MANIFEST_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-delta-manifest:v1\0";
pub const MOD_DELTA_PLAN_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-delta-plan:v1\0";
pub const MOD_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-delta-verification:v1\0";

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
    use serde::{Deserialize, Deserializer, Serializer, de};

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
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(value) => decode_lower_hex_32(&value)
                .map(Some)
                .map_err(de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModDeltaError {
    InvalidVirtualPath {
        raw_path: String,
        reason: String,
    },
    ReservedVirtualPath {
        virtual_path: String,
    },
    DuplicateVirtualPath {
        virtual_path: String,
    },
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
    ModIdMismatch {
        base_mod_id: ModId,
        target_mod_id: ModId,
    },
    BaseVersionMismatch {
        expected: ModSemVer,
        actual: ModSemVer,
    },
    BaseDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    TargetDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    SelfDigestMismatch {
        subject: &'static str,
        expected_hex: String,
        actual_hex: String,
    },
    PreconditionDrift {
        virtual_path: String,
        reason: String,
    },
    InvalidDeltaEntry {
        virtual_path: String,
        reason: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    StatsMismatch {
        reason: String,
    },
}

impl fmt::Display for ModDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVirtualPath { raw_path, reason } => {
                write!(f, "invalid virtual path `{raw_path}`: {reason}")
            }
            Self::ReservedVirtualPath { virtual_path } => {
                write!(
                    f,
                    "reserved virtual path `{virtual_path}` is not allowed in mod delta"
                )
            }
            Self::DuplicateVirtualPath { virtual_path } => {
                write!(
                    f,
                    "duplicate virtual path `{virtual_path}` in mod delta manifest"
                )
            }
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod delta payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(f, "failed to deserialize mod delta payload: {message}")
            }
            Self::ModIdMismatch {
                base_mod_id,
                target_mod_id,
            } => write!(
                f,
                "mod id mismatch: base `{base_mod_id}` vs target `{target_mod_id}`"
            ),
            Self::BaseVersionMismatch { expected, actual } => write!(
                f,
                "base version mismatch: expected {expected}, found {actual}"
            ),
            Self::BaseDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "base manifest digest mismatch: expected {expected_hex}, actual {actual_hex}"
            ),
            Self::TargetDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "target manifest digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                subject,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "{subject} digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PreconditionDrift {
                virtual_path,
                reason,
            } => write!(f, "precondition drift at `{virtual_path}`: {reason}"),
            Self::InvalidDeltaEntry {
                virtual_path,
                reason,
            } => write!(f, "invalid delta entry `{virtual_path}`: {reason}"),
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical delta ordering: {message}")
            }
            Self::StatsMismatch { reason } => write!(f, "delta stats mismatch: {reason}"),
        }
    }
}

impl std::error::Error for ModDeltaError {}

/// Validates and normalizes a virtual path for mod delta manifests and plans,
/// rejecting traversal (`..`), absolute paths, and reserved engine namespaces.
pub fn validate_mod_delta_path(raw: &str) -> Result<String, ModDeltaError> {
    let normalized =
        normalize_virtual_path(raw).map_err(|err| ModDeltaError::InvalidVirtualPath {
            raw_path: raw.to_owned(),
            reason: err.to_string(),
        })?;
    if is_reserved_mod_path(&normalized) {
        return Err(ModDeltaError::ReservedVirtualPath {
            virtual_path: normalized,
        });
    }
    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaFileDigest {
    pub virtual_path: String,
    pub byte_len: u64,
    #[serde(with = "hex32_serde")]
    pub content_blake3: [u8; 32],
}

impl ModDeltaFileDigest {
    #[must_use]
    pub fn from_bytes(virtual_path: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            virtual_path: virtual_path.into(),
            byte_len: bytes.len() as u64,
            content_blake3: *blake3::hash(bytes).as_bytes(),
        }
    }

    #[must_use]
    pub fn from_digest(
        virtual_path: impl Into<String>,
        byte_len: u64,
        content_blake3: [u8; 32],
    ) -> Self {
        Self {
            virtual_path: virtual_path.into(),
            byte_len,
            content_blake3,
        }
    }

    #[must_use]
    pub fn content_blake3_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.content_blake3, &mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaManifest {
    pub schema_version: u32,
    pub mod_id: ModId,
    pub version: ModSemVer,
    pub files: BTreeMap<String, ModDeltaFileDigest>,
    #[serde(with = "hex32_serde")]
    pub manifest_digest_blake3: [u8; 32],
}

impl ModDeltaManifest {
    pub fn build(
        mod_id: ModId,
        version: ModSemVer,
        files: impl IntoIterator<Item = ModDeltaFileDigest>,
    ) -> Result<Self, ModDeltaError> {
        let mut canonical_files = BTreeMap::new();
        for mut entry in files {
            let normalized = validate_mod_delta_path(&entry.virtual_path)?;
            entry.virtual_path = normalized.clone();
            if canonical_files.insert(normalized.clone(), entry).is_some() {
                return Err(ModDeltaError::DuplicateVirtualPath {
                    virtual_path: normalized,
                });
            }
        }
        Ok(Self::from_canonical_files(mod_id, version, canonical_files))
    }

    fn from_canonical_files(
        mod_id: ModId,
        version: ModSemVer,
        files: BTreeMap<String, ModDeltaFileDigest>,
    ) -> Self {
        let mut manifest = Self {
            schema_version: MOD_DELTA_SCHEMA_VERSION,
            mod_id,
            version,
            files,
            manifest_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(256);
        manifest.manifest_digest_blake3 = manifest.compute_digest_blake3_into(&mut scratch);
        manifest
    }

    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.files
            .values()
            .fold(0_u64, |acc, item| acc.saturating_add(item.byte_len))
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DELTA_MANIFEST_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, self.mod_id.as_str());
        encode_semver(out, &self.version);
        encode_len(out, self.files.len());
        for (path, entry) in &self.files {
            encode_str(out, path);
            encode_str(out, &entry.virtual_path);
            encode_u64(out, entry.byte_len);
            out.extend_from_slice(&entry.content_blake3);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.manifest_digest_blake3
    }

    #[must_use]
    pub fn manifest_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.manifest_digest_blake3, &mut out);
        out
    }

    pub fn validate_integrity(&self) -> Result<(), ModDeltaError> {
        if self.schema_version != MOD_DELTA_SCHEMA_VERSION {
            return Err(ModDeltaError::UnsupportedSchemaVersion {
                expected: MOD_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        for (key_path, entry) in &self.files {
            let normalized = validate_mod_delta_path(key_path)?;
            if normalized != *key_path || normalized != entry.virtual_path {
                return Err(ModDeltaError::InvalidVirtualPath {
                    raw_path: entry.virtual_path.clone(),
                    reason: format!(
                        "manifest map key `{key_path}` and entry path `{}` must match canonical `{normalized}`",
                        entry.virtual_path
                    ),
                });
            }
        }
        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.manifest_digest_blake3 {
            return Err(ModDeltaError::SelfDigestMismatch {
                subject: "mod delta manifest",
                expected_hex: self.manifest_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDeltaError> {
        check_payload_size(raw)?;
        let parsed = ron::from_str::<Self>(raw).map_err(|err| ModDeltaError::Deserialize {
            message: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_manifest_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDeltaError::Deserialize { message })?;
        let parsed = decode_manifest_json(&value)
            .map_err(|message| ModDeltaError::Deserialize { message })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModDeltaOpKind {
    Add,
    Modify,
    Remove,
}

impl ModDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "add" => Ok(Self::Add),
            "modify" => Ok(Self::Modify),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModDeltaOpKind `{other}`")),
        }
    }

    const fn discriminant(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Modify => 2,
            Self::Remove => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaEntry {
    pub virtual_path: String,
    pub op: ModDeltaOpKind,
    pub base_byte_len: Option<u64>,
    pub target_byte_len: Option<u64>,
    #[serde(with = "opt_hex32_serde")]
    pub base_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex32_serde")]
    pub target_blake3: Option<[u8; 32]>,
}

impl ModDeltaEntry {
    #[must_use]
    pub fn patch_transfer_bytes(&self) -> u64 {
        match self.op {
            ModDeltaOpKind::Add | ModDeltaOpKind::Modify => self.target_byte_len.unwrap_or(0),
            ModDeltaOpKind::Remove => 0,
        }
    }

    #[must_use]
    pub fn net_byte_delta(&self) -> i128 {
        i128::from(self.target_byte_len.unwrap_or(0)) - i128::from(self.base_byte_len.unwrap_or(0))
    }

    fn validate_structure(&self) -> Result<(), ModDeltaError> {
        let normalized = validate_mod_delta_path(&self.virtual_path)?;
        if normalized != self.virtual_path {
            return Err(ModDeltaError::InvalidVirtualPath {
                raw_path: self.virtual_path.clone(),
                reason: format!(
                    "delta entry path `{}` is not canonical `{normalized}`",
                    self.virtual_path
                ),
            });
        }
        match self.op {
            ModDeltaOpKind::Add => {
                if self.base_byte_len.is_some()
                    || self.base_blake3.is_some()
                    || self.target_byte_len.is_none()
                    || self.target_blake3.is_none()
                {
                    return Err(ModDeltaError::InvalidDeltaEntry {
                        virtual_path: self.virtual_path.clone(),
                        reason: String::from(
                            "Add entry must have no base metadata and full target metadata",
                        ),
                    });
                }
            }
            ModDeltaOpKind::Modify => {
                let (Some(b_len), Some(b_hash), Some(t_len), Some(t_hash)) = (
                    self.base_byte_len,
                    self.base_blake3,
                    self.target_byte_len,
                    self.target_blake3,
                ) else {
                    return Err(ModDeltaError::InvalidDeltaEntry {
                        virtual_path: self.virtual_path.clone(),
                        reason: String::from(
                            "Modify entry must include both base and target metadata",
                        ),
                    });
                };
                if b_len == t_len && b_hash == t_hash {
                    return Err(ModDeltaError::InvalidDeltaEntry {
                        virtual_path: self.virtual_path.clone(),
                        reason: String::from(
                            "Modify entry base and target metadata must not be identical",
                        ),
                    });
                }
            }
            ModDeltaOpKind::Remove => {
                if self.base_byte_len.is_none()
                    || self.base_blake3.is_none()
                    || self.target_byte_len.is_some()
                    || self.target_blake3.is_some()
                {
                    return Err(ModDeltaError::InvalidDeltaEntry {
                        virtual_path: self.virtual_path.clone(),
                        reason: String::from(
                            "Remove entry must have full base metadata and no target metadata",
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaStats {
    pub added_count: usize,
    pub modified_count: usize,
    pub removed_count: usize,
    pub unchanged_count: usize,
    pub base_total_bytes: u64,
    pub target_total_bytes: u64,
    pub patch_payload_bytes: u64,
    pub net_byte_delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaPlan {
    pub schema_version: u32,
    pub mod_id: ModId,
    pub base_version: ModSemVer,
    pub target_version: ModSemVer,
    #[serde(with = "hex32_serde")]
    pub base_manifest_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_manifest_digest_blake3: [u8; 32],
    pub entries: Vec<ModDeltaEntry>,
    pub stats: ModDeltaStats,
    #[serde(with = "hex32_serde")]
    pub plan_digest_blake3: [u8; 32],
}

impl ModDeltaPlan {
    #[must_use]
    pub fn is_no_op(&self) -> bool {
        self.entries.is_empty() && self.base_version == self.target_version
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DELTA_PLAN_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, self.mod_id.as_str());
        encode_semver(out, &self.base_version);
        encode_semver(out, &self.target_version);
        out.extend_from_slice(&self.base_manifest_digest_blake3);
        out.extend_from_slice(&self.target_manifest_digest_blake3);
        encode_len(out, self.entries.len());
        for entry in &self.entries {
            encode_str(out, &entry.virtual_path);
            out.push(entry.op.discriminant());
            encode_opt_u64(out, entry.base_byte_len);
            encode_opt_u64(out, entry.target_byte_len);
            encode_opt_hash32(out, entry.base_blake3.as_ref());
            encode_opt_hash32(out, entry.target_blake3.as_ref());
        }
        encode_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.plan_digest_blake3
    }

    #[must_use]
    pub fn plan_digest_hex(&self) -> String {
        format_hex32(&self.plan_digest_blake3)
    }

    #[must_use]
    pub fn base_manifest_digest_hex(&self) -> String {
        format_hex32(&self.base_manifest_digest_blake3)
    }

    #[must_use]
    pub fn target_manifest_digest_hex(&self) -> String {
        format_hex32(&self.target_manifest_digest_blake3)
    }

    pub fn validate_integrity(&self) -> Result<(), ModDeltaError> {
        if self.schema_version != MOD_DELTA_SCHEMA_VERSION {
            return Err(ModDeltaError::UnsupportedSchemaVersion {
                expected: MOD_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        let mut prev_path: Option<&str> = None;
        let mut added = 0_usize;
        let mut modified = 0_usize;
        let mut removed = 0_usize;
        let mut patch_payload_bytes = 0_u64;

        for entry in &self.entries {
            entry.validate_structure()?;
            if let Some(prev) = prev_path
                && entry.virtual_path.as_str() <= prev
            {
                return Err(ModDeltaError::NonCanonicalOrder {
                    message: format!(
                        "entry `{}` must be strictly greater than `{prev}`",
                        entry.virtual_path
                    ),
                });
            }
            prev_path = Some(entry.virtual_path.as_str());
            match entry.op {
                ModDeltaOpKind::Add => added += 1,
                ModDeltaOpKind::Modify => modified += 1,
                ModDeltaOpKind::Remove => removed += 1,
            }
            patch_payload_bytes = patch_payload_bytes.saturating_add(entry.patch_transfer_bytes());
        }

        let expected_net_delta = clamp_i128_to_i64(
            i128::from(self.stats.target_total_bytes) - i128::from(self.stats.base_total_bytes),
        );
        if self.stats.added_count != added
            || self.stats.modified_count != modified
            || self.stats.removed_count != removed
            || self.stats.patch_payload_bytes != patch_payload_bytes
            || self.stats.net_byte_delta != expected_net_delta
        {
            return Err(ModDeltaError::StatsMismatch {
                reason: format!(
                    "expected (add={added}, modify={modified}, remove={removed}, patch_bytes={patch_payload_bytes}, net_delta={expected_net_delta}), found (add={}, modify={}, remove={}, patch_bytes={}, net_delta={})",
                    self.stats.added_count,
                    self.stats.modified_count,
                    self.stats.removed_count,
                    self.stats.patch_payload_bytes,
                    self.stats.net_byte_delta
                ),
            });
        }

        let mut scratch = Vec::with_capacity(256);
        let computed = self.compute_digest_blake3_into(&mut scratch);
        if computed != self.plan_digest_blake3 {
            return Err(ModDeltaError::SelfDigestMismatch {
                subject: "mod delta plan",
                expected_hex: self.plan_digest_hex(),
                actual_hex: format_hex32(&computed),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModDeltaError> {
        check_payload_size(raw)?;
        let parsed = ron::from_str::<Self>(raw).map_err(|err| ModDeltaError::Deserialize {
            message: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_plan_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModDeltaError> {
        check_payload_size(raw)?;
        let value =
            parse_json_str(raw).map_err(|message| ModDeltaError::Deserialize { message })?;
        let parsed =
            decode_plan_json(&value).map_err(|message| ModDeltaError::Deserialize { message })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDeltaVerificationReport {
    pub schema_version: u32,
    pub mod_id: ModId,
    #[serde(with = "hex32_serde")]
    pub plan_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub actual_base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub simulated_target_digest_blake3: [u8; 32],
    pub entries_verified: usize,
    pub stats: ModDeltaStats,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModDeltaVerificationReport {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_DELTA_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_str(out, self.mod_id.as_str());
        out.extend_from_slice(&self.plan_digest_blake3);
        out.extend_from_slice(&self.actual_base_digest_blake3);
        out.extend_from_slice(&self.simulated_target_digest_blake3);
        encode_len(out, self.entries_verified);
        encode_stats(out, &self.stats);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        self.compute_digest_blake3_into(&mut scratch) == self.report_digest_blake3
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        format_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_verification_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

/// Deterministically plans an incremental delta from `base` to `target`.
pub fn plan_mod_delta(
    base: &ModDeltaManifest,
    target: &ModDeltaManifest,
) -> Result<ModDeltaPlan, ModDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;

    if base.mod_id != target.mod_id {
        return Err(ModDeltaError::ModIdMismatch {
            base_mod_id: base.mod_id.clone(),
            target_mod_id: target.mod_id.clone(),
        });
    }

    let mut all_paths = BTreeSet::new();
    for path in base.files.keys() {
        all_paths.insert(path.as_str());
    }
    for path in target.files.keys() {
        all_paths.insert(path.as_str());
    }

    let mut entries = Vec::new();
    let mut added_count = 0_usize;
    let mut modified_count = 0_usize;
    let mut removed_count = 0_usize;
    let mut unchanged_count = 0_usize;
    let mut patch_payload_bytes = 0_u64;

    for path in all_paths {
        match (base.files.get(path), target.files.get(path)) {
            (None, Some(target_file)) => {
                added_count += 1;
                patch_payload_bytes = patch_payload_bytes.saturating_add(target_file.byte_len);
                entries.push(ModDeltaEntry {
                    virtual_path: path.to_owned(),
                    op: ModDeltaOpKind::Add,
                    base_byte_len: None,
                    target_byte_len: Some(target_file.byte_len),
                    base_blake3: None,
                    target_blake3: Some(target_file.content_blake3),
                });
            }
            (Some(base_file), Some(target_file)) => {
                if base_file.byte_len == target_file.byte_len
                    && base_file.content_blake3 == target_file.content_blake3
                {
                    unchanged_count += 1;
                } else {
                    modified_count += 1;
                    patch_payload_bytes = patch_payload_bytes.saturating_add(target_file.byte_len);
                    entries.push(ModDeltaEntry {
                        virtual_path: path.to_owned(),
                        op: ModDeltaOpKind::Modify,
                        base_byte_len: Some(base_file.byte_len),
                        target_byte_len: Some(target_file.byte_len),
                        base_blake3: Some(base_file.content_blake3),
                        target_blake3: Some(target_file.content_blake3),
                    });
                }
            }
            (Some(base_file), None) => {
                removed_count += 1;
                entries.push(ModDeltaEntry {
                    virtual_path: path.to_owned(),
                    op: ModDeltaOpKind::Remove,
                    base_byte_len: Some(base_file.byte_len),
                    target_byte_len: None,
                    base_blake3: Some(base_file.content_blake3),
                    target_blake3: None,
                });
            }
            (None, None) => {}
        }
    }

    let base_total_bytes = base.total_bytes();
    let target_total_bytes = target.total_bytes();
    let net_byte_delta =
        clamp_i128_to_i64(i128::from(target_total_bytes) - i128::from(base_total_bytes));

    let stats = ModDeltaStats {
        added_count,
        modified_count,
        removed_count,
        unchanged_count,
        base_total_bytes,
        target_total_bytes,
        patch_payload_bytes,
        net_byte_delta,
    };

    let mut plan = ModDeltaPlan {
        schema_version: MOD_DELTA_SCHEMA_VERSION,
        mod_id: base.mod_id.clone(),
        base_version: base.version.clone(),
        target_version: target.version.clone(),
        base_manifest_digest_blake3: base.manifest_digest_blake3,
        target_manifest_digest_blake3: target.manifest_digest_blake3,
        entries,
        stats,
        plan_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    Ok(plan)
}

/// Performs a non-mutating dry-run verification of `plan` against `current`.
pub fn verify_mod_delta(
    current: &ModDeltaManifest,
    plan: &ModDeltaPlan,
) -> Result<ModDeltaVerificationReport, ModDeltaError> {
    let (_, report) = simulate_and_verify_mod_delta(current, plan)?;
    Ok(report)
}

/// Atomically verifies and applies `plan` to `current`.
/// On any failure (drift, tamper, path violation, or target digest mismatch),
/// `current` is left completely unchanged.
pub fn apply_mod_delta(
    current: &mut ModDeltaManifest,
    plan: &ModDeltaPlan,
) -> Result<ModDeltaVerificationReport, ModDeltaError> {
    let (next_manifest, report) = simulate_and_verify_mod_delta(current, plan)?;
    *current = next_manifest;
    Ok(report)
}

/// Verifies and applies `plan` onto a cloned copy of `current`, returning the
/// new target manifest alongside the verification report.
pub fn apply_mod_delta_cloned(
    current: &ModDeltaManifest,
    plan: &ModDeltaPlan,
) -> Result<(ModDeltaManifest, ModDeltaVerificationReport), ModDeltaError> {
    simulate_and_verify_mod_delta(current, plan)
}

fn simulate_and_verify_mod_delta(
    current: &ModDeltaManifest,
    plan: &ModDeltaPlan,
) -> Result<(ModDeltaManifest, ModDeltaVerificationReport), ModDeltaError> {
    current.validate_integrity()?;
    plan.validate_integrity()?;

    if current.mod_id != plan.mod_id {
        return Err(ModDeltaError::ModIdMismatch {
            base_mod_id: current.mod_id.clone(),
            target_mod_id: plan.mod_id.clone(),
        });
    }
    if current.version != plan.base_version {
        return Err(ModDeltaError::BaseVersionMismatch {
            expected: plan.base_version.clone(),
            actual: current.version.clone(),
        });
    }

    let mut staged_files = current.files.clone();
    for entry in &plan.entries {
        match entry.op {
            ModDeltaOpKind::Add => {
                if staged_files.contains_key(&entry.virtual_path) {
                    return Err(ModDeltaError::PreconditionDrift {
                        virtual_path: entry.virtual_path.clone(),
                        reason: String::from("path already exists before Add operation"),
                    });
                }
                let target_len =
                    entry
                        .target_byte_len
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Add entry missing target_byte_len"),
                        })?;
                let target_hash =
                    entry
                        .target_blake3
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Add entry missing target_blake3"),
                        })?;
                staged_files.insert(
                    entry.virtual_path.clone(),
                    ModDeltaFileDigest::from_digest(
                        entry.virtual_path.clone(),
                        target_len,
                        target_hash,
                    ),
                );
            }
            ModDeltaOpKind::Modify => {
                let existing = staged_files.get(&entry.virtual_path).ok_or_else(|| {
                    ModDeltaError::PreconditionDrift {
                        virtual_path: entry.virtual_path.clone(),
                        reason: String::from("path missing before Modify operation"),
                    }
                })?;
                let expected_base_len =
                    entry
                        .base_byte_len
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Modify entry missing base_byte_len"),
                        })?;
                let expected_base_hash =
                    entry
                        .base_blake3
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Modify entry missing base_blake3"),
                        })?;
                if existing.byte_len != expected_base_len
                    || existing.content_blake3 != expected_base_hash
                {
                    return Err(ModDeltaError::PreconditionDrift {
                        virtual_path: entry.virtual_path.clone(),
                        reason: format!(
                            "pre-modify digest mismatch: expected len={expected_base_len} blake3={}, actual len={} blake3={}",
                            format_hex32(&expected_base_hash),
                            existing.byte_len,
                            existing.content_blake3_hex()
                        ),
                    });
                }
                let target_len =
                    entry
                        .target_byte_len
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Modify entry missing target_byte_len"),
                        })?;
                let target_hash =
                    entry
                        .target_blake3
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Modify entry missing target_blake3"),
                        })?;
                staged_files.insert(
                    entry.virtual_path.clone(),
                    ModDeltaFileDigest::from_digest(
                        entry.virtual_path.clone(),
                        target_len,
                        target_hash,
                    ),
                );
            }
            ModDeltaOpKind::Remove => {
                let existing = staged_files.get(&entry.virtual_path).ok_or_else(|| {
                    ModDeltaError::PreconditionDrift {
                        virtual_path: entry.virtual_path.clone(),
                        reason: String::from("path missing before Remove operation"),
                    }
                })?;
                let expected_base_len =
                    entry
                        .base_byte_len
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Remove entry missing base_byte_len"),
                        })?;
                let expected_base_hash =
                    entry
                        .base_blake3
                        .ok_or_else(|| ModDeltaError::InvalidDeltaEntry {
                            virtual_path: entry.virtual_path.clone(),
                            reason: String::from("Remove entry missing base_blake3"),
                        })?;
                if existing.byte_len != expected_base_len
                    || existing.content_blake3 != expected_base_hash
                {
                    return Err(ModDeltaError::PreconditionDrift {
                        virtual_path: entry.virtual_path.clone(),
                        reason: format!(
                            "pre-remove digest mismatch: expected len={expected_base_len} blake3={}, actual len={} blake3={}",
                            format_hex32(&expected_base_hash),
                            existing.byte_len,
                            existing.content_blake3_hex()
                        ),
                    });
                }
                staged_files.remove(&entry.virtual_path);
            }
        }
    }

    if current.manifest_digest_blake3 != plan.base_manifest_digest_blake3 {
        return Err(ModDeltaError::BaseDigestMismatch {
            expected_hex: plan.base_manifest_digest_hex(),
            actual_hex: current.manifest_digest_hex(),
        });
    }

    let next_manifest = ModDeltaManifest::from_canonical_files(
        plan.mod_id.clone(),
        plan.target_version.clone(),
        staged_files,
    );
    if next_manifest.manifest_digest_blake3 != plan.target_manifest_digest_blake3 {
        return Err(ModDeltaError::TargetDigestMismatch {
            expected_hex: plan.target_manifest_digest_hex(),
            actual_hex: next_manifest.manifest_digest_hex(),
        });
    }

    let mut report = ModDeltaVerificationReport {
        schema_version: MOD_DELTA_SCHEMA_VERSION,
        mod_id: plan.mod_id.clone(),
        plan_digest_blake3: plan.plan_digest_blake3,
        actual_base_digest_blake3: current.manifest_digest_blake3,
        simulated_target_digest_blake3: next_manifest.manifest_digest_blake3,
        entries_verified: plan.entries.len(),
        stats: plan.stats,
        report_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);

    Ok((next_manifest, report))
}

fn check_payload_size(raw: &str) -> Result<(), ModDeltaError> {
    if raw.len() > MAX_MOD_DELTA_BYTES {
        return Err(ModDeltaError::SizeLimitExceeded {
            bytes: raw.len(),
            max_bytes: MAX_MOD_DELTA_BYTES,
        });
    }
    Ok(())
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_len(out: &mut Vec<u8>, len: usize) {
    encode_u64(out, len as u64);
}

fn encode_str(out: &mut Vec<u8>, text: &str) {
    encode_len(out, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, text: Option<&str>) {
    match text {
        Some(value) => {
            out.push(1);
            encode_str(out, value);
        }
        None => out.push(0),
    }
}

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(val) => {
            out.push(1);
            encode_u64(out, val);
        }
        None => out.push(0),
    }
}

fn encode_opt_hash32(out: &mut Vec<u8>, digest: Option<&[u8; 32]>) {
    match digest {
        Some(bytes) => {
            out.push(1);
            out.extend_from_slice(bytes);
        }
        None => out.push(0),
    }
}

fn encode_semver(out: &mut Vec<u8>, version: &ModSemVer) {
    encode_u32(out, version.major);
    encode_u32(out, version.minor);
    encode_u32(out, version.patch);
    encode_opt_str(out, version.pre.as_deref());
}

fn encode_stats(out: &mut Vec<u8>, stats: &ModDeltaStats) {
    encode_len(out, stats.added_count);
    encode_len(out, stats.modified_count);
    encode_len(out, stats.removed_count);
    encode_len(out, stats.unchanged_count);
    encode_u64(out, stats.base_total_bytes);
    encode_u64(out, stats.target_total_bytes);
    encode_u64(out, stats.patch_payload_bytes);
    encode_i64(out, stats.net_byte_delta);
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

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i64(&mut self, value: i64) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(num) => self.write_u64(num),
            None => self.buf.push_str("null"),
        }
    }

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_hash32(&mut self, digest: &[u8; 32]) {
        self.buf.push('"');
        encode_lower_hex_into(digest, self.buf);
        self.buf.push('"');
    }

    fn write_opt_hash32(&mut self, digest: Option<&[u8; 32]>) {
        match digest {
            Some(bytes) => self.write_hash32(bytes),
            None => self.buf.push_str("null"),
        }
    }
}

fn write_manifest_json(writer: &mut JsonWriter<'_>, manifest: &ModDeltaManifest) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(manifest.schema_version));

    writer.field("mod_id", false);
    writer.write_str(manifest.mod_id.as_str());

    writer.field("version", false);
    writer.write_str(&manifest.version.to_string());

    writer.field("files", false);
    writer.begin_object();
    for (idx, (key, entry)) in manifest.files.iter().enumerate() {
        writer.field(key, idx == 0);
        writer.begin_object();
        writer.field("virtual_path", true);
        writer.write_str(&entry.virtual_path);
        writer.field("byte_len", false);
        writer.write_u64(entry.byte_len);
        writer.field("content_blake3", false);
        writer.write_hash32(&entry.content_blake3);
        writer.end_object(false);
    }
    writer.end_object(manifest.files.is_empty());

    writer.field("manifest_digest_blake3", false);
    writer.write_hash32(&manifest.manifest_digest_blake3);
    writer.end_object(false);
}

fn write_stats_json(writer: &mut JsonWriter<'_>, stats: &ModDeltaStats) {
    writer.begin_object();
    writer.field("added_count", true);
    writer.write_usize(stats.added_count);
    writer.field("modified_count", false);
    writer.write_usize(stats.modified_count);
    writer.field("removed_count", false);
    writer.write_usize(stats.removed_count);
    writer.field("unchanged_count", false);
    writer.write_usize(stats.unchanged_count);
    writer.field("base_total_bytes", false);
    writer.write_u64(stats.base_total_bytes);
    writer.field("target_total_bytes", false);
    writer.write_u64(stats.target_total_bytes);
    writer.field("patch_payload_bytes", false);
    writer.write_u64(stats.patch_payload_bytes);
    writer.field("net_byte_delta", false);
    writer.write_i64(stats.net_byte_delta);
    writer.end_object(false);
}

fn write_plan_json(writer: &mut JsonWriter<'_>, plan: &ModDeltaPlan) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(plan.schema_version));

    writer.field("mod_id", false);
    writer.write_str(plan.mod_id.as_str());

    writer.field("base_version", false);
    writer.write_str(&plan.base_version.to_string());

    writer.field("target_version", false);
    writer.write_str(&plan.target_version.to_string());

    writer.field("base_manifest_digest_blake3", false);
    writer.write_hash32(&plan.base_manifest_digest_blake3);

    writer.field("target_manifest_digest_blake3", false);
    writer.write_hash32(&plan.target_manifest_digest_blake3);

    writer.field("entries", false);
    writer.begin_array();
    for (idx, entry) in plan.entries.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("virtual_path", true);
        writer.write_str(&entry.virtual_path);
        writer.field("op", false);
        writer.write_str(entry.op.as_str());
        writer.field("base_byte_len", false);
        writer.write_opt_u64(entry.base_byte_len);
        writer.field("target_byte_len", false);
        writer.write_opt_u64(entry.target_byte_len);
        writer.field("base_blake3", false);
        writer.write_opt_hash32(entry.base_blake3.as_ref());
        writer.field("target_blake3", false);
        writer.write_opt_hash32(entry.target_blake3.as_ref());
        writer.end_object(false);
    }
    writer.end_array(plan.entries.is_empty());

    writer.field("stats", false);
    write_stats_json(writer, &plan.stats);

    writer.field("plan_digest_blake3", false);
    writer.write_hash32(&plan.plan_digest_blake3);
    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModDeltaVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));

    writer.field("mod_id", false);
    writer.write_str(report.mod_id.as_str());

    writer.field("plan_digest_blake3", false);
    writer.write_hash32(&report.plan_digest_blake3);

    writer.field("actual_base_digest_blake3", false);
    writer.write_hash32(&report.actual_base_digest_blake3);

    writer.field("simulated_target_digest_blake3", false);
    writer.write_hash32(&report.simulated_target_digest_blake3);

    writer.field("entries_verified", false);
    writer.write_usize(report.entries_verified);

    writer.field("stats", false);
    write_stats_json(writer, &report.stats);

    writer.field("report_digest_blake3", false);
    writer.write_hash32(&report.report_digest_blake3);
    writer.end_object(false);
}

enum JsonValue {
    Null,
    Bool,
    Int(i128),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\r' | b'\n') = self.peek() {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool)
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool)
            }
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => self.parse_int(),
            Some(ch) => Err(format!(
                "unexpected token `{}` at byte {}",
                ch as char, self.pos
            )),
            None => Err(String::from("unexpected end of JSON input")),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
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
                    break;
                }
                _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
            }
        }
        Ok(JsonValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.pos));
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
                        .ok_or_else(|| String::from("unterminated escape sequence"))?;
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
                            let code = self.parse_hex4()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| format!("invalid unicode escape \\u{code:04x}"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(format!("invalid JSON escape `\\{}`", other as char));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(format!("unescaped control character at byte {}", self.pos));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| String::from("invalid UTF-8 in JSON string"))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| String::from("unexpected EOF in string"))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(String::from("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err(String::from("truncated \\uXXXX escape"));
        }
        let slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| String::from("invalid hex escape"))?;
        self.pos += 4;
        u16::from_str_radix(slice, 16).map_err(|_| format!("invalid hex escape `{slice}`"))
    }

    fn parse_int(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(format!("invalid integer at byte {start}"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| String::from("invalid UTF-8 in integer"))?;
        let num = slice
            .parse::<i128>()
            .map_err(|_| format!("integer out of range `{slice}`"))?;
        Ok(JsonValue::Int(num))
    }
}

fn parse_json_str(raw: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(raw);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON bytes at offset {}", parser.pos));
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

fn check_allowed_fields(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown field `{key}` in {context}"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, String> {
    map.get(key)
        .ok_or_else(|| format!("missing field `{key}` in {context}"))
}

fn expect_str<'a>(value: &'a JsonValue, field: &str) -> Result<&'a str, String> {
    match value {
        JsonValue::Str(s) => Ok(s.as_str()),
        _ => Err(format!("expected string for `{field}`")),
    }
}

fn expect_u32(value: &JsonValue, field: &str) -> Result<u32, String> {
    match value {
        JsonValue::Int(n) => u32::try_from(*n).map_err(|_| format!("invalid u32 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_u64(value: &JsonValue, field: &str) -> Result<u64, String> {
    match value {
        JsonValue::Int(n) => u64::try_from(*n).map_err(|_| format!("invalid u64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_i64(value: &JsonValue, field: &str) -> Result<i64, String> {
    match value {
        JsonValue::Int(n) => i64::try_from(*n).map_err(|_| format!("invalid i64 for `{field}`")),
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_opt_u64(value: &JsonValue, field: &str) -> Result<Option<u64>, String> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) => u64::try_from(*n)
            .map(Some)
            .map_err(|_| format!("invalid u64 for `{field}`")),
        _ => Err(format!("expected integer or null for `{field}`")),
    }
}

fn expect_usize(value: &JsonValue, field: &str) -> Result<usize, String> {
    match value {
        JsonValue::Int(n) => {
            usize::try_from(*n).map_err(|_| format!("invalid usize for `{field}`"))
        }
        _ => Err(format!("expected integer for `{field}`")),
    }
}

fn expect_hash32(value: &JsonValue, field: &str) -> Result<[u8; 32], String> {
    decode_lower_hex_32(expect_str(value, field)?)
}

fn expect_opt_hash32(value: &JsonValue, field: &str) -> Result<Option<[u8; 32]>, String> {
    match value {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => decode_lower_hex_32(s).map(Some),
        _ => Err(format!("expected hex digest string or null for `{field}`")),
    }
}

fn expect_array<'a>(value: &'a JsonValue, field: &str) -> Result<&'a [JsonValue], String> {
    match value {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(format!("expected array for `{field}`")),
    }
}

fn decode_manifest_json(value: &JsonValue) -> Result<ModDeltaManifest, String> {
    let obj = expect_object(value, "ModDeltaManifest")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "mod_id",
            "version",
            "files",
            "manifest_digest_blake3",
        ],
        "ModDeltaManifest",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModDeltaManifest")?,
        "schema_version",
    )?;
    let mod_id = ModId::parse(expect_str(
        req_field(obj, "mod_id", "ModDeltaManifest")?,
        "mod_id",
    )?)?;
    let version = ModSemVer::parse(expect_str(
        req_field(obj, "version", "ModDeltaManifest")?,
        "version",
    )?)?;
    let files_obj = expect_object(
        req_field(obj, "files", "ModDeltaManifest")?,
        "ModDeltaManifest.files",
    )?;
    let mut files = BTreeMap::new();
    for (key, item) in files_obj {
        let item_obj = expect_object(item, "ModDeltaFileDigest")?;
        check_allowed_fields(
            item_obj,
            &["virtual_path", "byte_len", "content_blake3"],
            "ModDeltaFileDigest",
        )?;
        let digest = ModDeltaFileDigest {
            virtual_path: expect_str(
                req_field(item_obj, "virtual_path", "ModDeltaFileDigest")?,
                "virtual_path",
            )?
            .to_owned(),
            byte_len: expect_u64(
                req_field(item_obj, "byte_len", "ModDeltaFileDigest")?,
                "byte_len",
            )?,
            content_blake3: expect_hash32(
                req_field(item_obj, "content_blake3", "ModDeltaFileDigest")?,
                "content_blake3",
            )?,
        };
        files.insert(key.clone(), digest);
    }
    let manifest_digest_blake3 = expect_hash32(
        req_field(obj, "manifest_digest_blake3", "ModDeltaManifest")?,
        "manifest_digest_blake3",
    )?;
    Ok(ModDeltaManifest {
        schema_version,
        mod_id,
        version,
        files,
        manifest_digest_blake3,
    })
}

fn decode_stats_json(value: &JsonValue) -> Result<ModDeltaStats, String> {
    let obj = expect_object(value, "ModDeltaStats")?;
    check_allowed_fields(
        obj,
        &[
            "added_count",
            "modified_count",
            "removed_count",
            "unchanged_count",
            "base_total_bytes",
            "target_total_bytes",
            "patch_payload_bytes",
            "net_byte_delta",
        ],
        "ModDeltaStats",
    )?;
    Ok(ModDeltaStats {
        added_count: expect_usize(
            req_field(obj, "added_count", "ModDeltaStats")?,
            "added_count",
        )?,
        modified_count: expect_usize(
            req_field(obj, "modified_count", "ModDeltaStats")?,
            "modified_count",
        )?,
        removed_count: expect_usize(
            req_field(obj, "removed_count", "ModDeltaStats")?,
            "removed_count",
        )?,
        unchanged_count: expect_usize(
            req_field(obj, "unchanged_count", "ModDeltaStats")?,
            "unchanged_count",
        )?,
        base_total_bytes: expect_u64(
            req_field(obj, "base_total_bytes", "ModDeltaStats")?,
            "base_total_bytes",
        )?,
        target_total_bytes: expect_u64(
            req_field(obj, "target_total_bytes", "ModDeltaStats")?,
            "target_total_bytes",
        )?,
        patch_payload_bytes: expect_u64(
            req_field(obj, "patch_payload_bytes", "ModDeltaStats")?,
            "patch_payload_bytes",
        )?,
        net_byte_delta: expect_i64(
            req_field(obj, "net_byte_delta", "ModDeltaStats")?,
            "net_byte_delta",
        )?,
    })
}

fn decode_plan_json(value: &JsonValue) -> Result<ModDeltaPlan, String> {
    let obj = expect_object(value, "ModDeltaPlan")?;
    check_allowed_fields(
        obj,
        &[
            "schema_version",
            "mod_id",
            "base_version",
            "target_version",
            "base_manifest_digest_blake3",
            "target_manifest_digest_blake3",
            "entries",
            "stats",
            "plan_digest_blake3",
        ],
        "ModDeltaPlan",
    )?;
    let schema_version = expect_u32(
        req_field(obj, "schema_version", "ModDeltaPlan")?,
        "schema_version",
    )?;
    let mod_id = ModId::parse(expect_str(
        req_field(obj, "mod_id", "ModDeltaPlan")?,
        "mod_id",
    )?)?;
    let base_version = ModSemVer::parse(expect_str(
        req_field(obj, "base_version", "ModDeltaPlan")?,
        "base_version",
    )?)?;
    let target_version = ModSemVer::parse(expect_str(
        req_field(obj, "target_version", "ModDeltaPlan")?,
        "target_version",
    )?)?;
    let base_manifest_digest_blake3 = expect_hash32(
        req_field(obj, "base_manifest_digest_blake3", "ModDeltaPlan")?,
        "base_manifest_digest_blake3",
    )?;
    let target_manifest_digest_blake3 = expect_hash32(
        req_field(obj, "target_manifest_digest_blake3", "ModDeltaPlan")?,
        "target_manifest_digest_blake3",
    )?;
    let raw_entries = expect_array(req_field(obj, "entries", "ModDeltaPlan")?, "entries")?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    for item in raw_entries {
        let entry_obj = expect_object(item, "ModDeltaEntry")?;
        check_allowed_fields(
            entry_obj,
            &[
                "virtual_path",
                "op",
                "base_byte_len",
                "target_byte_len",
                "base_blake3",
                "target_blake3",
            ],
            "ModDeltaEntry",
        )?;
        entries.push(ModDeltaEntry {
            virtual_path: expect_str(
                req_field(entry_obj, "virtual_path", "ModDeltaEntry")?,
                "virtual_path",
            )?
            .to_owned(),
            op: ModDeltaOpKind::parse_str(expect_str(
                req_field(entry_obj, "op", "ModDeltaEntry")?,
                "op",
            )?)?,
            base_byte_len: expect_opt_u64(
                req_field(entry_obj, "base_byte_len", "ModDeltaEntry")?,
                "base_byte_len",
            )?,
            target_byte_len: expect_opt_u64(
                req_field(entry_obj, "target_byte_len", "ModDeltaEntry")?,
                "target_byte_len",
            )?,
            base_blake3: expect_opt_hash32(
                req_field(entry_obj, "base_blake3", "ModDeltaEntry")?,
                "base_blake3",
            )?,
            target_blake3: expect_opt_hash32(
                req_field(entry_obj, "target_blake3", "ModDeltaEntry")?,
                "target_blake3",
            )?,
        });
    }
    let stats = decode_stats_json(req_field(obj, "stats", "ModDeltaPlan")?)?;
    let plan_digest_blake3 = expect_hash32(
        req_field(obj, "plan_digest_blake3", "ModDeltaPlan")?,
        "plan_digest_blake3",
    )?;
    Ok(ModDeltaPlan {
        schema_version,
        mod_id,
        base_version,
        target_version,
        base_manifest_digest_blake3,
        target_manifest_digest_blake3,
        entries,
        stats,
        plan_digest_blake3,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn build_manifest(version: ModSemVer, items: &[(&str, &[u8])]) -> ModDeltaManifest {
        ModDeltaManifest::build(
            id("community.weapons"),
            version,
            items
                .iter()
                .map(|(path, bytes)| ModDeltaFileDigest::from_bytes(*path, bytes)),
        )
        .expect("manifest build")
    }

    #[test]
    fn plan_verify_and_apply_add_modify_remove_roundtrip() {
        let base = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[
                ("data/keep.ron", b"keep-bytes"),
                ("data/modify.ron", b"old-content"),
                ("textures/remove.png", b"removed-png-data"),
            ],
        );
        let target = build_manifest(
            ModSemVer::new(1, 1, 0),
            &[
                ("data/keep.ron", b"keep-bytes"),
                ("data/modify.ron", b"new-content-longer"),
                ("audio/added.ogg", b"added-ogg-payload"),
            ],
        );

        let plan = plan_mod_delta(&base, &target).expect("plan delta");
        assert!(plan.verify_self_digest());
        assert_eq!(plan.stats.added_count, 1);
        assert_eq!(plan.stats.modified_count, 1);
        assert_eq!(plan.stats.removed_count, 1);
        assert_eq!(plan.stats.unchanged_count, 1);
        assert_eq!(
            plan.stats.patch_payload_bytes,
            (b"new-content-longer".len() + b"added-ogg-payload".len()) as u64
        );
        assert_eq!(
            plan.entries
                .iter()
                .map(|entry| (entry.virtual_path.as_str(), entry.op))
                .collect::<Vec<_>>(),
            vec![
                ("audio/added.ogg", ModDeltaOpKind::Add),
                ("data/modify.ron", ModDeltaOpKind::Modify),
                ("textures/remove.png", ModDeltaOpKind::Remove),
            ]
        );

        let dry_run = verify_mod_delta(&base, &plan).expect("dry run verify");
        assert!(dry_run.verify_self_digest());
        assert_eq!(
            dry_run.simulated_target_digest_blake3,
            target.manifest_digest_blake3
        );

        let mut actual = base.clone();
        let applied = apply_mod_delta(&mut actual, &plan).expect("apply delta");
        assert_eq!(applied, dry_run);
        assert_eq!(actual, target);
    }

    #[test]
    fn rejects_traversal_absolute_and_reserved_paths() {
        for bad in [
            "../secret.ron",
            "data/../../escape.ron",
            "/etc/passwd",
            "C:/windows/win.ini",
            "",
        ] {
            assert!(
                matches!(
                    validate_mod_delta_path(bad),
                    Err(ModDeltaError::InvalidVirtualPath { .. })
                ),
                "expected InvalidVirtualPath for `{bad}`"
            );
        }

        for reserved in [
            "engine/internal/boot.ron",
            "./engine\\internal//shader.slang",
            "meta/package-manifest.json",
            "crash-bundle/report.json",
        ] {
            assert!(
                matches!(
                    validate_mod_delta_path(reserved),
                    Err(ModDeltaError::ReservedVirtualPath { .. })
                ),
                "expected ReservedVirtualPath for `{reserved}`"
            );
        }
    }

    #[test]
    fn apply_is_atomic_on_base_drift_and_tamper() {
        let base = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/a.ron", b"alpha-v1"), ("data/b.ron", b"beta-v1")],
        );
        let target = build_manifest(
            ModSemVer::new(1, 0, 1),
            &[("data/a.ron", b"alpha-v2"), ("data/b.ron", b"beta-v1")],
        );
        let plan = plan_mod_delta(&base, &target).expect("plan");

        // Precondition drift on modified file leaves current untouched.
        let mut drifted_target = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/a.ron", b"alpha-drifted"), ("data/b.ron", b"beta-v1")],
        );
        let snapshot = drifted_target.clone();
        assert!(matches!(
            apply_mod_delta(&mut drifted_target, &plan),
            Err(ModDeltaError::PreconditionDrift { .. })
        ));
        assert_eq!(drifted_target, snapshot);

        // Untouched file drift triggers BaseDigestMismatch and leaves current untouched.
        let mut drifted_other = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/a.ron", b"alpha-v1"), ("data/b.ron", b"beta-drifted")],
        );
        let snapshot_other = drifted_other.clone();
        assert!(matches!(
            apply_mod_delta(&mut drifted_other, &plan),
            Err(ModDeltaError::BaseDigestMismatch { .. })
        ));
        assert_eq!(drifted_other, snapshot_other);

        // Tampered plan digest is rejected before mutation.
        let mut tampered_plan = plan.clone();
        tampered_plan.plan_digest_blake3[0] ^= 0xff;
        let mut clean = base.clone();
        assert!(matches!(
            apply_mod_delta(&mut clean, &tampered_plan),
            Err(ModDeltaError::SelfDigestMismatch { .. })
        ));
        assert_eq!(clean, base);
    }

    #[test]
    fn ron_and_json_roundtrip_and_into_buffer_reuse_are_byte_identical() {
        let base_a = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[
                ("./textures\\b.png", b"tex-b"),
                ("data/a.ron", b"data-a-v1"),
            ],
        );
        let base_b = build_manifest(
            ModSemVer::new(1, 0, 0),
            &[("data/a.ron", b"data-a-v1"), ("textures/b.png", b"tex-b")],
        );
        assert_eq!(base_a, base_b);

        let target = build_manifest(
            ModSemVer::new(1, 1, 0),
            &[("data/a.ron", b"data-a-v2"), ("ui/c.ron", b"ui-c")],
        );
        let plan_a = plan_mod_delta(&base_a, &target).expect("plan a");
        let plan_b = plan_mod_delta(&base_b, &target).expect("plan b");
        assert_eq!(plan_a, plan_b);

        let ron_fresh = plan_a.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("stale-buffer-content");
        plan_b
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron into");
        assert_eq!(ron_fresh, ron_buf);
        assert_eq!(
            ModDeltaPlan::from_ron_str(&ron_fresh).expect("ron roundtrip"),
            plan_a
        );

        let json_pretty = plan_a.to_deterministic_json(true);
        let mut json_buf = String::from("stale-json-content");
        plan_b.to_deterministic_json_into(&mut json_buf, true);
        assert_eq!(json_pretty, json_buf);
        assert_eq!(
            ModDeltaPlan::from_json_str(&json_pretty).expect("json pretty roundtrip"),
            plan_a
        );

        let json_compact = plan_a.to_deterministic_json(false);
        plan_b.to_deterministic_json_into(&mut json_buf, false);
        assert_eq!(json_compact, json_buf);
        assert_eq!(
            ModDeltaPlan::from_json_str(&json_compact).expect("json compact roundtrip"),
            plan_a
        );
    }
}
