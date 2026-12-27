use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer, is_valid_mod_id};
use crate::mod_manifest_lockfile::ModManifestLockfile;
use crate::uid::normalize_asset_path;

pub const MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_MOD_LOCKFILE_WORKSPACE_ID_LEN: usize = 128;
pub const MAX_MOD_LOCKFILE_ENTRIES: usize = 512;
pub const MAX_MOD_LOCKFILE_ASSETS_PER_MOD: usize = 4096;
pub const MAX_MOD_LOCKFILE_DEPS_PER_MOD: usize = 128;
pub const MAX_MOD_LOCKFILE_SOURCE_URI_LEN: usize = 512;
pub const MAX_MOD_LOCKFILE_TAGS: usize = 32;
pub const MAX_MOD_LOCKFILE_TAG_LEN: usize = 64;
pub const MAX_MOD_LOCKFILE_METADATA_ENTRIES: usize = 32;
pub const MAX_MOD_LOCKFILE_METADATA_KEY_LEN: usize = 64;
pub const MAX_MOD_LOCKFILE_METADATA_VALUE_LEN: usize = 256;
pub const MAX_MOD_LOCKFILE_APPROVAL_TOKEN_LEN: usize = 128;

pub const MOD_MANIFEST_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-snapshot:v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-delta-payload:v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-delta-patch:v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_ROLLBACK_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-delta-rollback:v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-delta-verification:v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-delta-diagnostic:v1\0";
pub const MOD_MANIFEST_LOCKFILE_CONFLICT_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile-conflict-report:v1\0";

const MAX_JSON_DEPTH: usize = 64;

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&super::encode_hex32(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        super::decode_hex32(&s).map_err(de::Error::custom)
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex32(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-character lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!(
            "invalid lowercase hex character '{}'",
            char::from(b)
        )),
    }
}

fn blake3_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
}

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    buf: &mut String,
) -> Result<(), ModManifestLockfileDeltaError> {
    buf.clear();
    let raw = ron::ser::to_string_pretty(value, canonical_ron_config()).map_err(|err| {
        ModManifestLockfileDeltaError::Serialize {
            message: err.to_string(),
        }
    })?;
    if raw.len() + 1 > MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES {
        return Err(ModManifestLockfileDeltaError::SizeLimitExceeded {
            bytes: raw.len() + 1,
            max_bytes: MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES,
        });
    }
    for ch in raw.chars() {
        if ch != '\r' {
            buf.push(ch);
        }
    }
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
    Ok(())
}

fn check_input_size(input: &str) -> Result<(), ModManifestLockfileDeltaError> {
    if input.len() > MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES {
        return Err(ModManifestLockfileDeltaError::SizeLimitExceeded {
            bytes: input.len(),
            max_bytes: MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES,
        });
    }
    Ok(())
}

// ============================================================================
// Public Validators
// ============================================================================

pub fn validate_mod_lockfile_workspace_id(
    workspace_id: &str,
) -> Result<(), ModManifestLockfileDeltaError> {
    if workspace_id.is_empty()
        || workspace_id.len() > MAX_MOD_LOCKFILE_WORKSPACE_ID_LEN
        || !workspace_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: "workspace_id".to_owned(),
            reason: format!(
                "workspace_id '{workspace_id}' must be 1..={MAX_MOD_LOCKFILE_WORKSPACE_ID_LEN} ASCII [A-Za-z0-9-_.:] characters"
            ),
        });
    }
    Ok(())
}

pub fn validate_mod_lockfile_checksum_hex(
    field: &str,
    hex: &str,
) -> Result<(), ModManifestLockfileDeltaError> {
    decode_hex32(hex).map(|_| ()).map_err(|reason| {
        ModManifestLockfileDeltaError::InvalidChecksumFormat {
            field: field.to_owned(),
            value: hex.to_owned(),
            reason,
        }
    })
}

pub fn validate_mod_lockfile_approval_token(
    token: &str,
) -> Result<(), ModManifestLockfileDeltaError> {
    if token.len() < 8
        || token.len() > MAX_MOD_LOCKFILE_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(ModManifestLockfileDeltaError::InvalidApprovalToken {
            reason: format!(
                "approval token must be 8..={MAX_MOD_LOCKFILE_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
            ),
        });
    }
    Ok(())
}

pub fn validate_mod_lockfile_source_uri(uri: &str) -> Result<(), ModManifestLockfileDeltaError> {
    if uri.is_empty()
        || uri.len() > MAX_MOD_LOCKFILE_SOURCE_URI_LEN
        || uri.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: "source_uri".to_owned(),
            reason: format!(
                "source_uri must be 1..={MAX_MOD_LOCKFILE_SOURCE_URI_LEN} non-whitespace, non-control characters"
            ),
        });
    }
    Ok(())
}

fn validate_tag(tag: &str) -> Result<(), ModManifestLockfileDeltaError> {
    if tag.is_empty()
        || tag.len() > MAX_MOD_LOCKFILE_TAG_LEN
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: "tags".to_owned(),
            reason: format!(
                "tag '{tag}' must be 1..={MAX_MOD_LOCKFILE_TAG_LEN} ASCII [A-Za-z0-9-_.:/] characters"
            ),
        });
    }
    Ok(())
}

fn validate_metadata_entry(key: &str, value: &str) -> Result<(), ModManifestLockfileDeltaError> {
    if key.is_empty()
        || key.len() > MAX_MOD_LOCKFILE_METADATA_KEY_LEN
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: "metadata.key".to_owned(),
            reason: format!(
                "metadata key '{key}' must be 1..={MAX_MOD_LOCKFILE_METADATA_KEY_LEN} ASCII [A-Za-z0-9-_.:] characters"
            ),
        });
    }
    if value.len() > MAX_MOD_LOCKFILE_METADATA_VALUE_LEN
        || value.bytes().any(|b| b.is_ascii_control())
    {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: format!("metadata.{key}"),
            reason: format!(
                "metadata value must be <= {MAX_MOD_LOCKFILE_METADATA_VALUE_LEN} bytes without ASCII control characters"
            ),
        });
    }
    Ok(())
}

fn validate_mod_id_field(field: &str, mod_id: &ModId) -> Result<(), ModManifestLockfileDeltaError> {
    if !is_valid_mod_id(mod_id.as_str()) {
        return Err(ModManifestLockfileDeltaError::InvalidField {
            field: field.to_owned(),
            reason: format!("invalid mod id '{}'", mod_id.as_str()),
        });
    }
    Ok(())
}

// ============================================================================
// Domain Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockLevel {
    Advisory,
    Standard,
    Pinned,
    Protected,
}

impl ModManifestLockLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "Advisory",
            Self::Standard => "Standard",
            Self::Pinned => "Pinned",
            Self::Protected => "Protected",
        }
    }

    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Advisory => 1,
            Self::Standard => 2,
            Self::Pinned => 3,
            Self::Protected => 4,
        }
    }

    #[must_use]
    pub const fn is_protected_or_pinned(self) -> bool {
        matches!(self, Self::Pinned | Self::Protected)
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Advisory" => Ok(Self::Advisory),
            "Standard" => Ok(Self::Standard),
            "Pinned" => Ok(Self::Pinned),
            "Protected" => Ok(Self::Protected),
            other => Err(format!("unknown ModManifestLockLevel '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        self.security_rank()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockfileSourceKind {
    OfficialRegistry,
    SignedArchive,
    LocalWorkspace,
    MirrorRegistry,
}

impl ModLockfileSourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialRegistry => "OfficialRegistry",
            Self::SignedArchive => "SignedArchive",
            Self::LocalWorkspace => "LocalWorkspace",
            Self::MirrorRegistry => "MirrorRegistry",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "OfficialRegistry" => Ok(Self::OfficialRegistry),
            "SignedArchive" => Ok(Self::SignedArchive),
            "LocalWorkspace" => Ok(Self::LocalWorkspace),
            "MirrorRegistry" => Ok(Self::MirrorRegistry),
            other => Err(format!("unknown ModLockfileSourceKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::OfficialRegistry => 1,
            Self::SignedArchive => 2,
            Self::LocalWorkspace => 3,
            Self::MirrorRegistry => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockfileSignatureStatus {
    Unsigned,
    TrustedSignature,
    PinnedKeySignature,
    Revoked,
}

impl ModLockfileSignatureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "Unsigned",
            Self::TrustedSignature => "TrustedSignature",
            Self::PinnedKeySignature => "PinnedKeySignature",
            Self::Revoked => "Revoked",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Unsigned" => Ok(Self::Unsigned),
            "TrustedSignature" => Ok(Self::TrustedSignature),
            "PinnedKeySignature" => Ok(Self::PinnedKeySignature),
            "Revoked" => Ok(Self::Revoked),
            other => Err(format!("unknown ModLockfileSignatureStatus '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Unsigned => 1,
            Self::TrustedSignature => 2,
            Self::PinnedKeySignature => 3,
            Self::Revoked => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileAssetChecksum {
    pub byte_len: u64,
    pub content_blake3_hex: String,
}

impl ModLockfileAssetChecksum {
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            byte_len: bytes.len() as u64,
            content_blake3_hex: encode_hex32(blake3::hash(bytes).as_bytes()),
        }
    }

    #[must_use]
    pub fn from_hex(byte_len: u64, content_blake3_hex: impl Into<String>) -> Self {
        Self {
            byte_len,
            content_blake3_hex: content_blake3_hex.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileSourceRecord {
    pub source_kind: ModLockfileSourceKind,
    pub source_uri: String,
    pub signature_status: ModLockfileSignatureStatus,
    pub signer_fingerprint_hex: Option<String>,
    pub signature_blake3_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileCompatConstraint {
    pub min_engine_version: ModSemVer,
    pub max_engine_version: Option<ModSemVer>,
}

impl ModLockfileCompatConstraint {
    #[must_use]
    pub fn supports(&self, engine_version: &ModSemVer) -> bool {
        if engine_version < &self.min_engine_version {
            return false;
        }
        if let Some(max_ver) = &self.max_engine_version
            && engine_version > max_ver
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileDependencyRef {
    pub mod_id: ModId,
    pub min_version: ModSemVer,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileEntry {
    pub mod_id: ModId,
    pub version: ModSemVer,
    pub load_order: u32,
    pub lock_level: ModManifestLockLevel,
    pub manifest_blake3_hex: String,
    pub content_blake3_hex: String,
    pub assets: BTreeMap<String, ModLockfileAssetChecksum>,
    pub source: ModLockfileSourceRecord,
    pub compat: ModLockfileCompatConstraint,
    pub dependencies: Vec<ModLockfileDependencyRef>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModManifestLockfileEntry {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaError> {
        validate_mod_id_field("entry.mod_id", &self.mod_id)?;
        validate_mod_lockfile_checksum_hex("entry.manifest_blake3_hex", &self.manifest_blake3_hex)?;
        validate_mod_lockfile_checksum_hex("entry.content_blake3_hex", &self.content_blake3_hex)?;
        if self.assets.len() > MAX_MOD_LOCKFILE_ASSETS_PER_MOD {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.assets".to_owned(),
                reason: format!(
                    "mod '{}' has {} assets (max {MAX_MOD_LOCKFILE_ASSETS_PER_MOD})",
                    self.mod_id.as_str(),
                    self.assets.len()
                ),
            });
        }
        for (path, asset) in &self.assets {
            let normalized = normalize_asset_path(path).map_err(|err| {
                ModManifestLockfileDeltaError::InvalidField {
                    field: format!("entry.assets[{path}]"),
                    reason: format!(
                        "asset virtual path '{path}' in mod '{}' failed normalization: {err}",
                        self.mod_id.as_str()
                    ),
                }
            })?;
            if normalized.is_empty() || normalized != *path {
                return Err(ModManifestLockfileDeltaError::InvalidField {
                    field: format!("entry.assets[{path}]"),
                    reason: format!(
                        "asset virtual path '{path}' in mod '{}' must be non-empty and normalized",
                        self.mod_id.as_str()
                    ),
                });
            }
            validate_mod_lockfile_checksum_hex(
                &format!("entry.assets[{path}].content_blake3_hex"),
                &asset.content_blake3_hex,
            )?;
        }

        validate_mod_lockfile_source_uri(&self.source.source_uri)?;
        if let Some(fp) = &self.source.signer_fingerprint_hex {
            validate_mod_lockfile_checksum_hex("entry.source.signer_fingerprint_hex", fp)?;
        }
        if let Some(sig) = &self.source.signature_blake3_hex {
            validate_mod_lockfile_checksum_hex("entry.source.signature_blake3_hex", sig)?;
        }
        if matches!(
            self.source.signature_status,
            ModLockfileSignatureStatus::TrustedSignature
                | ModLockfileSignatureStatus::PinnedKeySignature
        ) && (self.source.signer_fingerprint_hex.is_none()
            || self.source.signature_blake3_hex.is_none())
        {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.source".to_owned(),
                reason: format!(
                    "signed mod '{}' must include both signer_fingerprint_hex and signature_blake3_hex",
                    self.mod_id.as_str()
                ),
            });
        }

        if let Some(max_ver) = &self.compat.max_engine_version
            && &self.compat.min_engine_version > max_ver
        {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.compat".to_owned(),
                reason: format!(
                    "mod '{}' min_engine_version {} exceeds max_engine_version {}",
                    self.mod_id.as_str(),
                    self.compat.min_engine_version,
                    max_ver
                ),
            });
        }

        if self.dependencies.len() > MAX_MOD_LOCKFILE_DEPS_PER_MOD {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.dependencies".to_owned(),
                reason: format!(
                    "mod '{}' has {} dependencies (max {MAX_MOD_LOCKFILE_DEPS_PER_MOD})",
                    self.mod_id.as_str(),
                    self.dependencies.len()
                ),
            });
        }

        let mut seen_deps = BTreeSet::new();
        for dep in &self.dependencies {
            validate_mod_id_field("entry.dependencies.mod_id", &dep.mod_id)?;
            if dep.mod_id == self.mod_id {
                return Err(ModManifestLockfileDeltaError::DuplicateOrSelfDependency {
                    mod_id: self.mod_id.clone(),
                    dependency_id: dep.mod_id.clone(),
                    reason: "mod cannot depend on itself".to_owned(),
                });
            }
            if !seen_deps.insert(dep.mod_id.clone()) {
                return Err(ModManifestLockfileDeltaError::DuplicateOrSelfDependency {
                    mod_id: self.mod_id.clone(),
                    dependency_id: dep.mod_id.clone(),
                    reason: "duplicate dependency reference".to_owned(),
                });
            }
        }

        if self.tags.len() > MAX_MOD_LOCKFILE_TAGS {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.tags".to_owned(),
                reason: format!(
                    "mod '{}' has {} tags (max {MAX_MOD_LOCKFILE_TAGS})",
                    self.mod_id.as_str(),
                    self.tags.len()
                ),
            });
        }
        for tag in &self.tags {
            validate_tag(tag)?;
        }

        if self.metadata.len() > MAX_MOD_LOCKFILE_METADATA_ENTRIES {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entry.metadata".to_owned(),
                reason: format!(
                    "mod '{}' has {} metadata entries (max {MAX_MOD_LOCKFILE_METADATA_ENTRIES})",
                    self.mod_id.as_str(),
                    self.metadata.len()
                ),
            });
        }
        for (k, v) in &self.metadata {
            validate_metadata_entry(k, v)?;
        }

        Ok(())
    }
}

// ============================================================================
// Snapshot & Builder & Audit Summary
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileSnapshot {
    pub schema_version: u32,
    pub workspace_id: String,
    pub revision: u64,
    pub engine_version: ModSemVer,
    pub entries: BTreeMap<ModId, ModManifestLockfileEntry>,
    pub protected_mod_ids: BTreeSet<ModId>,
    #[serde(with = "hex32_serde")]
    pub snapshot_digest_blake3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileAuditSummary {
    pub workspace_id: String,
    pub revision: u64,
    pub engine_version: ModSemVer,
    pub total_entries: usize,
    pub advisory_count: usize,
    pub standard_count: usize,
    pub pinned_count: usize,
    pub protected_count: usize,
    pub signed_count: usize,
    pub unsigned_count: usize,
    pub revoked_count: usize,
    pub total_locked_assets: usize,
    pub total_locked_bytes: u64,
    pub total_dependency_edges: usize,
    pub protected_mod_set_count: usize,
    pub snapshot_digest_hex: String,
}

#[derive(Debug, Clone)]
pub struct ModManifestLockfileSnapshotBuilder {
    workspace_id: String,
    revision: u64,
    engine_version: ModSemVer,
    entries: BTreeMap<ModId, ModManifestLockfileEntry>,
    protected_mod_ids: BTreeSet<ModId>,
}

impl ModManifestLockfileSnapshotBuilder {
    #[must_use]
    pub fn new(workspace_id: impl Into<String>, revision: u64, engine_version: ModSemVer) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            revision,
            engine_version,
            entries: BTreeMap::new(),
            protected_mod_ids: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_entry(mut self, entry: ModManifestLockfileEntry) -> Self {
        self.entries.insert(entry.mod_id.clone(), entry);
        self
    }

    #[must_use]
    pub fn with_protected_mod(mut self, mod_id: ModId) -> Self {
        self.protected_mod_ids.insert(mod_id);
        self
    }

    pub fn build(self) -> Result<ModManifestLockfileSnapshot, ModManifestLockfileDeltaError> {
        let mut snapshot = ModManifestLockfileSnapshot {
            schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
            workspace_id: self.workspace_id,
            revision: self.revision,
            engine_version: self.engine_version,
            entries: self.entries,
            protected_mod_ids: self.protected_mod_ids,
            snapshot_digest_blake3: [0u8; 32],
        };
        snapshot.validate_integrity_without_digest()?;
        snapshot.recompute_digest();
        Ok(snapshot)
    }
}

impl ModManifestLockfileSnapshot {
    #[must_use]
    pub fn builder(
        workspace_id: impl Into<String>,
        revision: u64,
        engine_version: ModSemVer,
    ) -> ModManifestLockfileSnapshotBuilder {
        ModManifestLockfileSnapshotBuilder::new(workspace_id, revision, engine_version)
    }

    pub fn from_manifest_lockfile(
        workspace_id: impl Into<String>,
        revision: u64,
        engine_version: ModSemVer,
        lockfile: &ModManifestLockfile,
        default_source_uri_prefix: &str,
    ) -> Result<Self, ModManifestLockfileDeltaError> {
        let mut builder = Self::builder(workspace_id, revision, engine_version.clone());
        for locked in &lockfile.mods {
            let mut assets = BTreeMap::new();
            for (path, asset) in &locked.assets {
                assets.insert(
                    path.clone(),
                    ModLockfileAssetChecksum {
                        byte_len: asset.byte_len,
                        content_blake3_hex: encode_hex32(&asset.content_blake3),
                    },
                );
            }
            let manifest_hex = locked
                .manifest_blake3
                .map(|d| encode_hex32(&d))
                .unwrap_or_else(|| encode_hex32(&locked.mod_content_blake3));
            let load_order = u32::try_from(locked.load_order).map_err(|_| {
                ModManifestLockfileDeltaError::InvalidField {
                    field: "load_order".to_owned(),
                    reason: format!("load_order {} exceeds u32::MAX", locked.load_order),
                }
            })?;
            let entry = ModManifestLockfileEntry {
                mod_id: locked.id.clone(),
                version: locked.version.clone(),
                load_order,
                lock_level: ModManifestLockLevel::Standard,
                manifest_blake3_hex: manifest_hex,
                content_blake3_hex: encode_hex32(&locked.mod_content_blake3),
                assets,
                source: ModLockfileSourceRecord {
                    source_kind: ModLockfileSourceKind::LocalWorkspace,
                    source_uri: format!("{default_source_uri_prefix}/{}", locked.id.as_str()),
                    signature_status: ModLockfileSignatureStatus::Unsigned,
                    signer_fingerprint_hex: None,
                    signature_blake3_hex: None,
                },
                compat: ModLockfileCompatConstraint {
                    min_engine_version: engine_version.clone(),
                    max_engine_version: None,
                },
                dependencies: Vec::new(),
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            };
            builder = builder.with_entry(entry);
        }
        builder.build()
    }

    pub fn recompute_digest(&mut self) {
        let mut buf = Vec::new();
        self.encode_canonical_bytes_into(&mut buf);
        self.snapshot_digest_blake3 =
            blake3_domain_digest(MOD_MANIFEST_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN, &buf);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        self.encode_canonical_bytes_into(scratch);
        blake3_domain_digest(MOD_MANIFEST_LOCKFILE_SNAPSHOT_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn snapshot_digest_hex(&self) -> String {
        encode_hex32(&self.snapshot_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModManifestLockfileDeltaError> {
        let mut scratch = Vec::new();
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.snapshot_digest_blake3 {
            return Err(ModManifestLockfileDeltaError::SnapshotDigestMismatch {
                expected_hex: encode_hex32(&self.snapshot_digest_blake3),
                actual_hex: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn validate_integrity_without_digest(&self) -> Result<(), ModManifestLockfileDeltaError> {
        if self.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION {
            return Err(ModManifestLockfileDeltaError::UnsupportedSchemaVersion {
                expected: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_mod_lockfile_workspace_id(&self.workspace_id)?;
        if self.entries.len() > MAX_MOD_LOCKFILE_ENTRIES {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "entries".to_owned(),
                reason: format!(
                    "snapshot has {} entries (max {MAX_MOD_LOCKFILE_ENTRIES})",
                    self.entries.len()
                ),
            });
        }
        for (key, entry) in &self.entries {
            if key != &entry.mod_id {
                return Err(ModManifestLockfileDeltaError::InvalidField {
                    field: "entries".to_owned(),
                    reason: format!(
                        "entry map key '{}' does not match entry.mod_id '{}'",
                        key.as_str(),
                        entry.mod_id.as_str()
                    ),
                });
            }
            entry.validate()?;
            if !entry.compat.supports(&self.engine_version) {
                return Err(ModManifestLockfileDeltaError::CompatViolation {
                    mod_id: entry.mod_id.clone(),
                    reason: format!(
                        "incompatible with engine {} (min {}, max {:?})",
                        self.engine_version,
                        entry.compat.min_engine_version,
                        entry.compat.max_engine_version
                    ),
                });
            }
        }
        for entry in self.entries.values() {
            for dep in &entry.dependencies {
                match self.entries.get(&dep.mod_id) {
                    Some(target) => {
                        if target.version < dep.min_version {
                            return Err(ModManifestLockfileDeltaError::DanglingDependency {
                                mod_id: entry.mod_id.clone(),
                                dependency_id: dep.mod_id.clone(),
                                reason: format!(
                                    "requires >= {}, but locked version is {}",
                                    dep.min_version, target.version
                                ),
                            });
                        }
                    }
                    None if !dep.optional => {
                        return Err(ModManifestLockfileDeltaError::DanglingDependency {
                            mod_id: entry.mod_id.clone(),
                            dependency_id: dep.mod_id.clone(),
                            reason: "required dependency mod is absent from lockfile".to_owned(),
                        });
                    }
                    None => {}
                }
            }
        }
        for protected_id in &self.protected_mod_ids {
            validate_mod_id_field("protected_mod_ids", protected_id)?;
        }
        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), ModManifestLockfileDeltaError> {
        self.validate_integrity_without_digest()?;
        self.verify_self_digest()
    }

    #[must_use]
    pub fn audit_summary(&self) -> ModManifestLockfileAuditSummary {
        let mut advisory_count = 0usize;
        let mut standard_count = 0usize;
        let mut pinned_count = 0usize;
        let mut protected_count = 0usize;
        let mut signed_count = 0usize;
        let mut unsigned_count = 0usize;
        let mut revoked_count = 0usize;
        let mut total_locked_assets = 0usize;
        let mut total_locked_bytes = 0u64;
        let mut total_dependency_edges = 0usize;

        for entry in self.entries.values() {
            match entry.lock_level {
                ModManifestLockLevel::Advisory => advisory_count += 1,
                ModManifestLockLevel::Standard => standard_count += 1,
                ModManifestLockLevel::Pinned => pinned_count += 1,
                ModManifestLockLevel::Protected => protected_count += 1,
            }
            match entry.source.signature_status {
                ModLockfileSignatureStatus::Unsigned => unsigned_count += 1,
                ModLockfileSignatureStatus::TrustedSignature
                | ModLockfileSignatureStatus::PinnedKeySignature => signed_count += 1,
                ModLockfileSignatureStatus::Revoked => revoked_count += 1,
            }
            total_locked_assets += entry.assets.len();
            for asset in entry.assets.values() {
                total_locked_bytes = total_locked_bytes.saturating_add(asset.byte_len);
            }
            total_dependency_edges += entry.dependencies.len();
        }

        ModManifestLockfileAuditSummary {
            workspace_id: self.workspace_id.clone(),
            revision: self.revision,
            engine_version: self.engine_version.clone(),
            total_entries: self.entries.len(),
            advisory_count,
            standard_count,
            pinned_count,
            protected_count,
            signed_count,
            unsigned_count,
            revoked_count,
            total_locked_assets,
            total_locked_bytes,
            total_dependency_edges,
            protected_mod_set_count: self.protected_mod_ids.len(),
            snapshot_digest_hex: self.snapshot_digest_hex(),
        }
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        encode_str(out, &self.workspace_id);
        out.extend_from_slice(&self.revision.to_le_bytes());
        encode_semver(out, &self.engine_version);
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for (mod_id, entry) in &self.entries {
            encode_str(out, mod_id.as_str());
            encode_entry(out, entry);
        }
        out.extend_from_slice(&(self.protected_mod_ids.len() as u64).to_le_bytes());
        for mod_id in &self.protected_mod_ids {
            encode_str(out, mod_id.as_str());
        }
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let snapshot: Self =
            ron::from_str(raw).map_err(|err| ModManifestLockfileDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_snapshot(self);
        buf.push('\n');
        if buf.len() > MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES {
            return Err(ModManifestLockfileDeltaError::SizeLimitExceeded {
                bytes: buf.len(),
                max_bytes: MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let snapshot = parser.parse_snapshot()?;
        parser.expect_eof()?;
        snapshot.validate_integrity()?;
        Ok(snapshot)
    }
}

impl ModManifestLockfileAuditSummary {
    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_audit_summary(self);
        buf.push('\n');
        Ok(())
    }
}

// ============================================================================
// Delta Patch & Rollback Plan Types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModManifestLockfileDeltaOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }

    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "Add" => Ok(Self::Add),
            "Update" => Ok(Self::Update),
            "Remove" => Ok(Self::Remove),
            other => Err(format!("unknown ModManifestLockfileDeltaOpKind '{other}'")),
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Add => 1,
            Self::Update => 2,
            Self::Remove => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileEngineVersionDelta {
    pub before: ModSemVer,
    pub after: ModSemVer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileEntryDelta {
    pub mod_id: ModId,
    pub op: ModManifestLockfileDeltaOpKind,
    pub before: Option<ModManifestLockfileEntry>,
    pub after: Option<ModManifestLockfileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileProtectedModDelta {
    pub mod_id: ModId,
    pub op: ModManifestLockfileDeltaOpKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaStats {
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub engine_version_changed: bool,
    pub total_operations: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatch {
    pub schema_version: u32,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    pub engine_version_delta: Option<ModLockfileEngineVersionDelta>,
    pub entry_deltas: Vec<ModManifestLockfileEntryDelta>,
    pub protected_mod_deltas: Vec<ModLockfileProtectedModDelta>,
    pub stats: ModManifestLockfileDeltaStats,
    #[serde(with = "hex32_serde")]
    pub payload_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
}

impl ModManifestLockfileDeltaPatch {
    #[must_use]
    pub fn compute_stats(&self) -> ModManifestLockfileDeltaStats {
        let mut stats = ModManifestLockfileDeltaStats::default();
        for delta in &self.entry_deltas {
            match delta.op {
                ModManifestLockfileDeltaOpKind::Add => stats.entries_added += 1,
                ModManifestLockfileDeltaOpKind::Update => stats.entries_updated += 1,
                ModManifestLockfileDeltaOpKind::Remove => stats.entries_removed += 1,
            }
        }
        for delta in &self.protected_mod_deltas {
            match delta.op {
                ModManifestLockfileDeltaOpKind::Add => stats.protected_mods_added += 1,
                ModManifestLockfileDeltaOpKind::Remove => stats.protected_mods_removed += 1,
                ModManifestLockfileDeltaOpKind::Update => {}
            }
        }
        stats.engine_version_changed = self.engine_version_delta.is_some();
        stats.total_operations = self.entry_deltas.len()
            + self.protected_mod_deltas.len()
            + usize::from(stats.engine_version_changed);
        stats
    }

    pub fn recompute_stats_and_digests(&mut self) {
        self.stats = self.compute_stats();
        let mut scratch = Vec::new();
        self.payload_digest_blake3 = self.compute_payload_digest_blake3_into(&mut scratch);
        self.patch_digest_blake3 = self.compute_patch_digest_blake3_into(&mut scratch);
    }

    pub fn compute_payload_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_payload(scratch, self);
        blake3_domain_digest(MOD_MANIFEST_LOCKFILE_DELTA_PAYLOAD_DIGEST_DOMAIN, scratch)
    }

    pub fn compute_patch_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        encode_patch_envelope(scratch, self);
        blake3_domain_digest(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn payload_digest_hex(&self) -> String {
        encode_hex32(&self.payload_digest_blake3)
    }

    #[must_use]
    pub fn patch_digest_hex(&self) -> String {
        encode_hex32(&self.patch_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModManifestLockfileDeltaError> {
        let mut scratch = Vec::new();
        let actual_payload = self.compute_payload_digest_blake3_into(&mut scratch);
        if actual_payload != self.payload_digest_blake3 {
            return Err(ModManifestLockfileDeltaError::PayloadDigestMismatch {
                expected_hex: encode_hex32(&self.payload_digest_blake3),
                actual_hex: encode_hex32(&actual_payload),
            });
        }
        let actual_patch = self.compute_patch_digest_blake3_into(&mut scratch);
        if actual_patch != self.patch_digest_blake3 {
            return Err(ModManifestLockfileDeltaError::PatchDigestMismatch {
                expected_hex: encode_hex32(&self.patch_digest_blake3),
                actual_hex: encode_hex32(&actual_patch),
            });
        }
        Ok(())
    }

    pub fn validate_integrity(&self) -> Result<(), ModManifestLockfileDeltaError> {
        if self.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION {
            return Err(ModManifestLockfileDeltaError::UnsupportedSchemaVersion {
                expected: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }
        validate_mod_lockfile_workspace_id(&self.workspace_id)?;

        if let Some(ev) = &self.engine_version_delta
            && ev.before == ev.after
        {
            return Err(ModManifestLockfileDeltaError::InvalidField {
                field: "engine_version_delta".to_owned(),
                reason: "engine_version_delta before and after must differ".to_owned(),
            });
        }

        let mut prev_entry_id: Option<&ModId> = None;
        for delta in &self.entry_deltas {
            validate_mod_id_field("entry_deltas.mod_id", &delta.mod_id)?;
            if let Some(prev) = prev_entry_id
                && &delta.mod_id <= prev
            {
                return Err(ModManifestLockfileDeltaError::NonCanonicalOrder {
                    message: format!(
                        "entry_deltas must be strictly sorted by mod_id without duplicates (saw '{}' after '{}')",
                        delta.mod_id.as_str(),
                        prev.as_str()
                    ),
                });
            }
            prev_entry_id = Some(&delta.mod_id);
            match delta.op {
                ModManifestLockfileDeltaOpKind::Add => {
                    if delta.before.is_some() {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.before".to_owned(),
                            reason: "Add delta must not carry a `before` entry".to_owned(),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.after".to_owned(),
                            reason: "Add delta must carry an `after` entry".to_owned(),
                        });
                    };
                    if after.mod_id != delta.mod_id {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.after.mod_id".to_owned(),
                            reason: "after.mod_id does not match delta.mod_id".to_owned(),
                        });
                    }
                    after.validate()?;
                }
                ModManifestLockfileDeltaOpKind::Update => {
                    let (Some(before), Some(after)) = (&delta.before, &delta.after) else {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas".to_owned(),
                            reason: "Update delta must carry both `before` and `after` entries"
                                .to_owned(),
                        });
                    };
                    if before.mod_id != delta.mod_id || after.mod_id != delta.mod_id {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas".to_owned(),
                            reason: "before/after mod_id must match delta.mod_id".to_owned(),
                        });
                    }
                    if before == after {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas".to_owned(),
                            reason: format!(
                                "Update delta for '{}' has identical before and after entries",
                                delta.mod_id.as_str()
                            ),
                        });
                    }
                    before.validate()?;
                    after.validate()?;
                }
                ModManifestLockfileDeltaOpKind::Remove => {
                    let Some(before) = &delta.before else {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.before".to_owned(),
                            reason: "Remove delta must carry a `before` entry".to_owned(),
                        });
                    };
                    if delta.after.is_some() {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.after".to_owned(),
                            reason: "Remove delta must not carry an `after` entry".to_owned(),
                        });
                    }
                    if before.mod_id != delta.mod_id {
                        return Err(ModManifestLockfileDeltaError::InvalidField {
                            field: "entry_deltas.before.mod_id".to_owned(),
                            reason: "before.mod_id does not match delta.mod_id".to_owned(),
                        });
                    }
                    before.validate()?;
                }
            }
        }

        let mut prev_prot_id: Option<&ModId> = None;
        for delta in &self.protected_mod_deltas {
            validate_mod_id_field("protected_mod_deltas.mod_id", &delta.mod_id)?;
            if delta.op == ModManifestLockfileDeltaOpKind::Update {
                return Err(ModManifestLockfileDeltaError::InvalidField {
                    field: "protected_mod_deltas.op".to_owned(),
                    reason: "protected_mod_deltas only permits Add or Remove".to_owned(),
                });
            }
            if let Some(prev) = prev_prot_id
                && &delta.mod_id <= prev
            {
                return Err(ModManifestLockfileDeltaError::NonCanonicalOrder {
                    message: format!(
                        "protected_mod_deltas must be strictly sorted by mod_id without duplicates (saw '{}' after '{}')",
                        delta.mod_id.as_str(),
                        prev.as_str()
                    ),
                });
            }
            prev_prot_id = Some(&delta.mod_id);
        }

        let expected_stats = self.compute_stats();
        if self.stats != expected_stats {
            return Err(ModManifestLockfileDeltaError::StatsMismatch {
                message: format!(
                    "patch stats mismatch: recorded total_operations={}, computed total_operations={}",
                    self.stats.total_operations, expected_stats.total_operations
                ),
            });
        }

        self.verify_self_digest()
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let patch: Self =
            ron::from_str(raw).map_err(|err| ModManifestLockfileDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        patch.validate_integrity()?;
        Ok(patch)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_patch(self);
        buf.push('\n');
        if buf.len() > MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES {
            return Err(ModManifestLockfileDeltaError::SizeLimitExceeded {
                bytes: buf.len(),
                max_bytes: MAX_MOD_MANIFEST_LOCKFILE_DELTA_BYTES,
            });
        }
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let patch = parser.parse_patch()?;
        parser.expect_eof()?;
        patch.validate_integrity()?;
        Ok(patch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaRollbackPlan {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_revision: u64,
    pub to_revision: u64,
    #[serde(with = "hex32_serde")]
    pub expected_current_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub restored_digest_blake3: [u8; 32],
    pub inverse_patch: ModManifestLockfileDeltaPatch,
    #[serde(with = "hex32_serde")]
    pub rollback_digest_blake3: [u8; 32],
}

impl ModManifestLockfileDeltaRollbackPlan {
    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(&self.schema_version.to_le_bytes());
        encode_str(scratch, &self.workspace_id);
        scratch.extend_from_slice(&self.from_revision.to_le_bytes());
        scratch.extend_from_slice(&self.to_revision.to_le_bytes());
        scratch.extend_from_slice(&self.expected_current_digest_blake3);
        scratch.extend_from_slice(&self.restored_digest_blake3);
        scratch.extend_from_slice(&self.inverse_patch.patch_digest_blake3);
        blake3_domain_digest(MOD_MANIFEST_LOCKFILE_DELTA_ROLLBACK_DIGEST_DOMAIN, scratch)
    }

    #[must_use]
    pub fn rollback_digest_hex(&self) -> String {
        encode_hex32(&self.rollback_digest_blake3)
    }

    pub fn verify_self_digest(&self) -> Result<(), ModManifestLockfileDeltaError> {
        self.inverse_patch.validate_integrity()?;
        let mut scratch = Vec::new();
        let actual = self.compute_digest_blake3_into(&mut scratch);
        if actual != self.rollback_digest_blake3 {
            return Err(ModManifestLockfileDeltaError::RollbackDigestMismatch {
                expected_hex: encode_hex32(&self.rollback_digest_blake3),
                actual_hex: encode_hex32(&actual),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let plan: Self =
            ron::from_str(raw).map_err(|err| ModManifestLockfileDeltaError::Deserialize {
                message: err.to_string(),
            })?;
        plan.verify_self_digest()?;
        Ok(plan)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_rollback_plan(self);
        buf.push('\n');
        Ok(())
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ModManifestLockfileDeltaError> {
        check_input_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let plan = parser.parse_rollback_plan()?;
        parser.expect_eof()?;
        plan.verify_self_digest()?;
        Ok(plan)
    }
}

// ============================================================================
// Preflight Options, Diagnostics, Verification, Conflict & Apply Outcome
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPreflightOptions {
    pub allow_noop_replay: bool,
    pub allow_revision_rollback: bool,
    pub allow_protected_downgrade_or_removal: bool,
    pub approval_token: Option<String>,
    pub strict_checksum_verification: bool,
    pub strict_dependency_closure: bool,
}

impl Default for ModManifestLockfileDeltaPreflightOptions {
    fn default() -> Self {
        Self {
            allow_noop_replay: true,
            allow_revision_rollback: false,
            allow_protected_downgrade_or_removal: false,
            approval_token: None,
            strict_checksum_verification: true,
            strict_dependency_closure: true,
        }
    }
}

impl ModManifestLockfileDeltaPreflightOptions {
    #[must_use]
    pub fn for_rollback() -> Self {
        Self {
            allow_noop_replay: true,
            allow_revision_rollback: true,
            allow_protected_downgrade_or_removal: true,
            approval_token: Some("rollback-plan-authorized".to_owned()),
            strict_checksum_verification: true,
            strict_dependency_closure: true,
        }
    }

    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_downgrade_or_removal = true;
        self.approval_token = Some(token.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

impl ModManifestLockfileDeltaDiagnosticSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Error => "Error",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::Info => 1,
            Self::Warning => 2,
            Self::Error => 3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaDiagnosticCode {
    SchemaVersionMismatch,
    WorkspaceIdMismatch,
    SnapshotDigestTampered,
    PayloadDigestTampered,
    PatchDigestTampered,
    BaselineDigestDrift,
    RevisionConflict,
    IdempotentReplayDetected,
    EntryPreconditionMismatch,
    ProtectedEntryDowngradeDenied,
    ProtectedEntryRemovalDenied,
    ProtectedModSetRemovalDenied,
    InvalidApprovalToken,
    InvalidChecksumFormat,
    DuplicateDependencyReference,
    DanglingDependencyReference,
    CompatConstraintViolation,
    TargetDigestMismatch,
    PatchIntegrityInvalid,
}

impl ModManifestLockfileDeltaDiagnosticCode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaVersionMismatch => "SchemaVersionMismatch",
            Self::WorkspaceIdMismatch => "WorkspaceIdMismatch",
            Self::SnapshotDigestTampered => "SnapshotDigestTampered",
            Self::PayloadDigestTampered => "PayloadDigestTampered",
            Self::PatchDigestTampered => "PatchDigestTampered",
            Self::BaselineDigestDrift => "BaselineDigestDrift",
            Self::RevisionConflict => "RevisionConflict",
            Self::IdempotentReplayDetected => "IdempotentReplayDetected",
            Self::EntryPreconditionMismatch => "EntryPreconditionMismatch",
            Self::ProtectedEntryDowngradeDenied => "ProtectedEntryDowngradeDenied",
            Self::ProtectedEntryRemovalDenied => "ProtectedEntryRemovalDenied",
            Self::ProtectedModSetRemovalDenied => "ProtectedModSetRemovalDenied",
            Self::InvalidApprovalToken => "InvalidApprovalToken",
            Self::InvalidChecksumFormat => "InvalidChecksumFormat",
            Self::DuplicateDependencyReference => "DuplicateDependencyReference",
            Self::DanglingDependencyReference => "DanglingDependencyReference",
            Self::CompatConstraintViolation => "CompatConstraintViolation",
            Self::TargetDigestMismatch => "TargetDigestMismatch",
            Self::PatchIntegrityInvalid => "PatchIntegrityInvalid",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::SchemaVersionMismatch => 1,
            Self::WorkspaceIdMismatch => 2,
            Self::SnapshotDigestTampered => 3,
            Self::PayloadDigestTampered => 4,
            Self::PatchDigestTampered => 5,
            Self::BaselineDigestDrift => 6,
            Self::RevisionConflict => 7,
            Self::IdempotentReplayDetected => 8,
            Self::EntryPreconditionMismatch => 9,
            Self::ProtectedEntryDowngradeDenied => 10,
            Self::ProtectedEntryRemovalDenied => 11,
            Self::ProtectedModSetRemovalDenied => 12,
            Self::InvalidApprovalToken => 13,
            Self::InvalidChecksumFormat => 14,
            Self::DuplicateDependencyReference => 15,
            Self::DanglingDependencyReference => 16,
            Self::CompatConstraintViolation => 17,
            Self::TargetDigestMismatch => 18,
            Self::PatchIntegrityInvalid => 19,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaDiagnostic {
    pub severity: ModManifestLockfileDeltaDiagnosticSeverity,
    pub code: ModManifestLockfileDeltaDiagnosticCode,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaDiagnosticSummary {
    pub total: usize,
    pub info_count: usize,
    pub warning_count: usize,
    pub error_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaDiagnosticReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub passed: bool,
    pub idempotent_replay: bool,
    pub summary: ModManifestLockfileDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModManifestLockfileDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModManifestLockfileDeltaDiagnosticReport {
    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        encode_hex32(&self.report_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_diagnostic_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaVerificationReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub valid: bool,
    pub idempotent_replay: bool,
    pub base_revision: u64,
    pub target_revision: u64,
    #[serde(with = "hex32_serde")]
    pub base_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub target_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub diagnostic_summary: ModManifestLockfileDeltaDiagnosticSummary,
    pub diagnostics: Vec<ModManifestLockfileDeltaDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub verification_digest_blake3: [u8; 32],
}

impl ModManifestLockfileDeltaVerificationReport {
    #[must_use]
    pub fn verification_digest_hex(&self) -> String {
        encode_hex32(&self.verification_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_verification_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileConflictKind {
    WorkspaceMismatch,
    BaselineDivergence,
    EngineVersionConflict,
    EntryConcurrentMutation,
    ProtectedModConcurrentMutation,
}

impl ModManifestLockfileConflictKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "WorkspaceMismatch",
            Self::BaselineDivergence => "BaselineDivergence",
            Self::EngineVersionConflict => "EngineVersionConflict",
            Self::EntryConcurrentMutation => "EntryConcurrentMutation",
            Self::ProtectedModConcurrentMutation => "ProtectedModConcurrentMutation",
        }
    }

    const fn tag_byte(self) -> u8 {
        match self {
            Self::WorkspaceMismatch => 1,
            Self::BaselineDivergence => 2,
            Self::EngineVersionConflict => 3,
            Self::EntryConcurrentMutation => 4,
            Self::ProtectedModConcurrentMutation => 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileConflictItem {
    pub kind: ModManifestLockfileConflictKind,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileConflictReport {
    pub schema_version: u32,
    pub workspace_id: String,
    pub has_conflicts: bool,
    #[serde(with = "hex32_serde")]
    pub left_patch_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub right_patch_digest_blake3: [u8; 32],
    pub conflicts: Vec<ModManifestLockfileConflictItem>,
    #[serde(with = "hex32_serde")]
    pub conflict_report_digest_blake3: [u8; 32],
}

impl ModManifestLockfileConflictReport {
    #[must_use]
    pub fn conflict_report_digest_hex(&self) -> String {
        encode_hex32(&self.conflict_report_digest_blake3)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        serialize_canonical_ron_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, ModManifestLockfileDeltaError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(
        &self,
        buf: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaError> {
        buf.clear();
        let mut w = JsonWriter::new(buf);
        w.write_conflict_report(self);
        buf.push('\n');
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaApplyOutcome {
    pub workspace_id: String,
    pub previous_revision: u64,
    pub new_revision: u64,
    pub idempotent_replay: bool,
    #[serde(with = "hex32_serde")]
    pub previous_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub new_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub patch_digest_blake3: [u8; 32],
    pub stats: ModManifestLockfileDeltaStats,
    pub audit_summary: ModManifestLockfileAuditSummary,
}

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModManifestLockfileDeltaError {
    UnsupportedSchemaVersion {
        expected: u32,
        actual: u32,
    },
    SizeLimitExceeded {
        bytes: usize,
        max_bytes: usize,
    },
    InvalidField {
        field: String,
        reason: String,
    },
    InvalidChecksumFormat {
        field: String,
        value: String,
        reason: String,
    },
    InvalidApprovalToken {
        reason: String,
    },
    DuplicateOrSelfDependency {
        mod_id: ModId,
        dependency_id: ModId,
        reason: String,
    },
    DanglingDependency {
        mod_id: ModId,
        dependency_id: ModId,
        reason: String,
    },
    CompatViolation {
        mod_id: ModId,
        reason: String,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    RevisionConflict {
        base_revision: u64,
        target_revision: u64,
        reason: String,
    },
    SnapshotDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PayloadDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    PatchDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    RollbackDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    NonCanonicalOrder {
        message: String,
    },
    StatsMismatch {
        message: String,
    },
    PreflightRejected {
        report: Box<ModManifestLockfileDeltaDiagnosticReport>,
    },
    Serialize {
        message: String,
    },
    Deserialize {
        message: String,
    },
}

impl fmt::Display for ModManifestLockfileDeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod manifest lockfile delta schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod manifest lockfile delta payload size {bytes} exceeds maximum {max_bytes} bytes"
            ),
            Self::InvalidField { field, reason } => {
                write!(f, "invalid field '{field}': {reason}")
            }
            Self::InvalidChecksumFormat {
                field,
                value,
                reason,
            } => write!(
                f,
                "invalid checksum format in '{field}' ('{value}'): {reason}"
            ),
            Self::InvalidApprovalToken { reason } => {
                write!(f, "invalid approval token: {reason}")
            }
            Self::DuplicateOrSelfDependency {
                mod_id,
                dependency_id,
                reason,
            } => write!(
                f,
                "invalid dependency '{}' in mod '{}': {reason}",
                dependency_id.as_str(),
                mod_id.as_str()
            ),
            Self::DanglingDependency {
                mod_id,
                dependency_id,
                reason,
            } => write!(
                f,
                "dangling dependency '{}' in mod '{}': {reason}",
                dependency_id.as_str(),
                mod_id.as_str()
            ),
            Self::CompatViolation { mod_id, reason } => write!(
                f,
                "mod '{}' compatibility violation: {reason}",
                mod_id.as_str()
            ),
            Self::WorkspaceMismatch { expected, actual } => write!(
                f,
                "workspace mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::RevisionConflict {
                base_revision,
                target_revision,
                reason,
            } => write!(
                f,
                "revision conflict (base={base_revision}, target={target_revision}): {reason}"
            ),
            Self::SnapshotDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "snapshot digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PayloadDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "patch payload digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::PatchDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "patch envelope digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::RollbackDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "rollback plan digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical ordering: {message}")
            }
            Self::StatsMismatch { message } => write!(f, "{message}"),
            Self::PreflightRejected { report } => write!(
                f,
                "preflight rejected mod manifest lockfile delta for '{}' with {} error(s)",
                report.workspace_id, report.summary.error_count
            ),
            Self::Serialize { message } => write!(f, "serialization error: {message}"),
            Self::Deserialize { message } => write!(f, "deserialization error: {message}"),
        }
    }
}

impl std::error::Error for ModManifestLockfileDeltaError {}

impl From<ModManifestLockfileDeltaError> for AssetError {
    fn from(err: ModManifestLockfileDeltaError) -> Self {
        Self::Serialize {
            message: err.to_string(),
        }
    }
}

// ============================================================================
// Planning, Rollback, Conflict Detection, Preflight, Verification, Apply
// ============================================================================

pub fn plan_mod_manifest_lockfile_delta(
    base: &ModManifestLockfileSnapshot,
    target: &ModManifestLockfileSnapshot,
) -> Result<ModManifestLockfileDeltaPatch, ModManifestLockfileDeltaError> {
    base.validate_integrity()?;
    target.validate_integrity()?;
    if base.workspace_id != target.workspace_id {
        return Err(ModManifestLockfileDeltaError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            actual: target.workspace_id.clone(),
        });
    }
    if target.revision <= base.revision {
        return Err(ModManifestLockfileDeltaError::RevisionConflict {
            base_revision: base.revision,
            target_revision: target.revision,
            reason: "target revision must strictly advance beyond base revision".to_owned(),
        });
    }

    let engine_version_delta = if base.engine_version != target.engine_version {
        Some(ModLockfileEngineVersionDelta {
            before: base.engine_version.clone(),
            after: target.engine_version.clone(),
        })
    } else {
        None
    };

    let mut all_mod_ids = BTreeSet::new();
    for id in base.entries.keys() {
        all_mod_ids.insert(id.clone());
    }
    for id in target.entries.keys() {
        all_mod_ids.insert(id.clone());
    }

    let mut entry_deltas = Vec::new();
    for mod_id in all_mod_ids {
        match (base.entries.get(&mod_id), target.entries.get(&mod_id)) {
            (None, Some(after)) => {
                entry_deltas.push(ModManifestLockfileEntryDelta {
                    mod_id,
                    op: ModManifestLockfileDeltaOpKind::Add,
                    before: None,
                    after: Some(after.clone()),
                });
            }
            (Some(before), Some(after)) if before != after => {
                entry_deltas.push(ModManifestLockfileEntryDelta {
                    mod_id,
                    op: ModManifestLockfileDeltaOpKind::Update,
                    before: Some(before.clone()),
                    after: Some(after.clone()),
                });
            }
            (Some(before), None) => {
                entry_deltas.push(ModManifestLockfileEntryDelta {
                    mod_id,
                    op: ModManifestLockfileDeltaOpKind::Remove,
                    before: Some(before.clone()),
                    after: None,
                });
            }
            _ => {}
        }
    }

    let mut all_prot_ids = BTreeSet::new();
    for id in &base.protected_mod_ids {
        all_prot_ids.insert(id.clone());
    }
    for id in &target.protected_mod_ids {
        all_prot_ids.insert(id.clone());
    }

    let mut protected_mod_deltas = Vec::new();
    for mod_id in all_prot_ids {
        let in_base = base.protected_mod_ids.contains(&mod_id);
        let in_target = target.protected_mod_ids.contains(&mod_id);
        if !in_base && in_target {
            protected_mod_deltas.push(ModLockfileProtectedModDelta {
                mod_id,
                op: ModManifestLockfileDeltaOpKind::Add,
            });
        } else if in_base && !in_target {
            protected_mod_deltas.push(ModLockfileProtectedModDelta {
                mod_id,
                op: ModManifestLockfileDeltaOpKind::Remove,
            });
        }
    }

    let mut patch = ModManifestLockfileDeltaPatch {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: target.revision,
        base_digest_blake3: base.snapshot_digest_blake3,
        target_digest_blake3: target.snapshot_digest_blake3,
        engine_version_delta,
        entry_deltas,
        protected_mod_deltas,
        stats: ModManifestLockfileDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    patch.recompute_stats_and_digests();
    Ok(patch)
}

pub fn build_mod_manifest_lockfile_rollback_plan(
    base: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> Result<ModManifestLockfileDeltaRollbackPlan, ModManifestLockfileDeltaError> {
    base.validate_integrity()?;
    patch.validate_integrity()?;
    if base.workspace_id != patch.workspace_id {
        return Err(ModManifestLockfileDeltaError::WorkspaceMismatch {
            expected: base.workspace_id.clone(),
            actual: patch.workspace_id.clone(),
        });
    }
    if base.snapshot_digest_blake3 != patch.base_digest_blake3 {
        return Err(ModManifestLockfileDeltaError::SnapshotDigestMismatch {
            expected_hex: encode_hex32(&patch.base_digest_blake3),
            actual_hex: encode_hex32(&base.snapshot_digest_blake3),
        });
    }

    let inv_engine = patch
        .engine_version_delta
        .as_ref()
        .map(|ev| ModLockfileEngineVersionDelta {
            before: ev.after.clone(),
            after: ev.before.clone(),
        });

    let inv_entries: Vec<ModManifestLockfileEntryDelta> = patch
        .entry_deltas
        .iter()
        .map(|delta| match delta.op {
            ModManifestLockfileDeltaOpKind::Add => ModManifestLockfileEntryDelta {
                mod_id: delta.mod_id.clone(),
                op: ModManifestLockfileDeltaOpKind::Remove,
                before: delta.after.clone(),
                after: None,
            },
            ModManifestLockfileDeltaOpKind::Update => ModManifestLockfileEntryDelta {
                mod_id: delta.mod_id.clone(),
                op: ModManifestLockfileDeltaOpKind::Update,
                before: delta.after.clone(),
                after: delta.before.clone(),
            },
            ModManifestLockfileDeltaOpKind::Remove => ModManifestLockfileEntryDelta {
                mod_id: delta.mod_id.clone(),
                op: ModManifestLockfileDeltaOpKind::Add,
                before: None,
                after: delta.before.clone(),
            },
        })
        .collect();

    let inv_protected: Vec<ModLockfileProtectedModDelta> = patch
        .protected_mod_deltas
        .iter()
        .map(|delta| ModLockfileProtectedModDelta {
            mod_id: delta.mod_id.clone(),
            op: match delta.op {
                ModManifestLockfileDeltaOpKind::Add => ModManifestLockfileDeltaOpKind::Remove,
                ModManifestLockfileDeltaOpKind::Remove => ModManifestLockfileDeltaOpKind::Add,
                ModManifestLockfileDeltaOpKind::Update => ModManifestLockfileDeltaOpKind::Update,
            },
        })
        .collect();

    let mut inverse_patch = ModManifestLockfileDeltaPatch {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: patch.workspace_id.clone(),
        base_revision: patch.target_revision,
        target_revision: patch.base_revision,
        base_digest_blake3: patch.target_digest_blake3,
        target_digest_blake3: patch.base_digest_blake3,
        engine_version_delta: inv_engine,
        entry_deltas: inv_entries,
        protected_mod_deltas: inv_protected,
        stats: ModManifestLockfileDeltaStats::default(),
        payload_digest_blake3: [0u8; 32],
        patch_digest_blake3: [0u8; 32],
    };
    inverse_patch.recompute_stats_and_digests();

    let mut plan = ModManifestLockfileDeltaRollbackPlan {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: patch.workspace_id.clone(),
        from_revision: patch.target_revision,
        to_revision: patch.base_revision,
        expected_current_digest_blake3: patch.target_digest_blake3,
        restored_digest_blake3: patch.base_digest_blake3,
        inverse_patch,
        rollback_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    plan.rollback_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    Ok(plan)
}

pub fn plan_mod_manifest_lockfile_delta_with_rollback(
    base: &ModManifestLockfileSnapshot,
    target: &ModManifestLockfileSnapshot,
) -> Result<
    (
        ModManifestLockfileDeltaPatch,
        ModManifestLockfileDeltaRollbackPlan,
    ),
    ModManifestLockfileDeltaError,
> {
    let patch = plan_mod_manifest_lockfile_delta(base, target)?;
    let rollback = build_mod_manifest_lockfile_rollback_plan(base, &patch)?;
    Ok((patch, rollback))
}

pub fn detect_mod_manifest_lockfile_patch_conflicts(
    left: &ModManifestLockfileDeltaPatch,
    right: &ModManifestLockfileDeltaPatch,
) -> Result<ModManifestLockfileConflictReport, ModManifestLockfileDeltaError> {
    left.validate_integrity()?;
    right.validate_integrity()?;

    let mut conflicts = Vec::new();

    if left.workspace_id != right.workspace_id {
        conflicts.push(ModManifestLockfileConflictItem {
            kind: ModManifestLockfileConflictKind::WorkspaceMismatch,
            subject: "workspace_id".to_owned(),
            message: format!(
                "left patch workspace '{}' differs from right patch workspace '{}'",
                left.workspace_id, right.workspace_id
            ),
        });
    }

    if left.base_revision != right.base_revision
        || left.base_digest_blake3 != right.base_digest_blake3
    {
        conflicts.push(ModManifestLockfileConflictItem {
            kind: ModManifestLockfileConflictKind::BaselineDivergence,
            subject: "baseline".to_owned(),
            message: format!(
                "patches target different baselines (left rev {} / {}, right rev {} / {})",
                left.base_revision,
                encode_hex32(&left.base_digest_blake3),
                right.base_revision,
                encode_hex32(&right.base_digest_blake3),
            ),
        });
    }

    if let (Some(l_ev), Some(r_ev)) = (&left.engine_version_delta, &right.engine_version_delta)
        && l_ev.after != r_ev.after
    {
        conflicts.push(ModManifestLockfileConflictItem {
            kind: ModManifestLockfileConflictKind::EngineVersionConflict,
            subject: "engine_version".to_owned(),
            message: format!(
                "concurrent engine_version updates: left -> {}, right -> {}",
                l_ev.after, r_ev.after
            ),
        });
    }

    let left_entries: BTreeMap<&ModId, &ModManifestLockfileEntryDelta> =
        left.entry_deltas.iter().map(|d| (&d.mod_id, d)).collect();
    for r_delta in &right.entry_deltas {
        if let Some(l_delta) = left_entries.get(&r_delta.mod_id)
            && (l_delta.op != r_delta.op || l_delta.after != r_delta.after)
        {
            conflicts.push(ModManifestLockfileConflictItem {
                kind: ModManifestLockfileConflictKind::EntryConcurrentMutation,
                subject: r_delta.mod_id.as_str().to_owned(),
                message: format!(
                    "concurrent mutation on mod '{}': left {:?}, right {:?}",
                    r_delta.mod_id.as_str(),
                    l_delta.op,
                    r_delta.op
                ),
            });
        }
    }

    let left_prot: BTreeMap<&ModId, ModManifestLockfileDeltaOpKind> = left
        .protected_mod_deltas
        .iter()
        .map(|d| (&d.mod_id, d.op))
        .collect();
    for r_delta in &right.protected_mod_deltas {
        if let Some(&l_op) = left_prot.get(&r_delta.mod_id)
            && l_op != r_delta.op
        {
            conflicts.push(ModManifestLockfileConflictItem {
                kind: ModManifestLockfileConflictKind::ProtectedModConcurrentMutation,
                subject: r_delta.mod_id.as_str().to_owned(),
                message: format!(
                    "concurrent protected_mod_ids mutation on '{}': left {:?}, right {:?}",
                    r_delta.mod_id.as_str(),
                    l_op,
                    r_delta.op
                ),
            });
        }
    }

    let has_conflicts = !conflicts.is_empty();
    let mut report = ModManifestLockfileConflictReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: left.workspace_id.clone(),
        has_conflicts,
        left_patch_digest_blake3: left.patch_digest_blake3,
        right_patch_digest_blake3: right.patch_digest_blake3,
        conflicts,
        conflict_report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_conflict_report(&mut scratch, &report);
    report.conflict_report_digest_blake3 = blake3_domain_digest(
        MOD_MANIFEST_LOCKFILE_CONFLICT_REPORT_DIGEST_DOMAIN,
        &scratch,
    );
    Ok(report)
}

pub fn preflight_mod_manifest_lockfile_delta(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> ModManifestLockfileDeltaDiagnosticReport {
    preflight_mod_manifest_lockfile_delta_with_options(
        current,
        patch,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    )
}

pub fn preflight_mod_manifest_lockfile_delta_with_options(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> ModManifestLockfileDeltaDiagnosticReport {
    let (report, _) = evaluate_preflight(current, patch, options);
    report
}

pub fn diagnose_mod_manifest_lockfile_delta(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> ModManifestLockfileDeltaDiagnosticReport {
    preflight_mod_manifest_lockfile_delta(current, patch)
}

pub fn diagnose_mod_manifest_lockfile_delta_with_options(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> ModManifestLockfileDeltaDiagnosticReport {
    preflight_mod_manifest_lockfile_delta_with_options(current, patch, options)
}

pub fn verify_mod_manifest_lockfile_delta(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> ModManifestLockfileDeltaVerificationReport {
    verify_mod_manifest_lockfile_delta_with_options(
        current,
        patch,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    )
}

pub fn verify_mod_manifest_lockfile_delta_with_options(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> ModManifestLockfileDeltaVerificationReport {
    let (diag_report, _) = evaluate_preflight(current, patch, options);
    let mut report = ModManifestLockfileDeltaVerificationReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: current.workspace_id.clone(),
        valid: diag_report.passed,
        idempotent_replay: diag_report.idempotent_replay,
        base_revision: patch.base_revision,
        target_revision: patch.target_revision,
        base_digest_blake3: patch.base_digest_blake3,
        target_digest_blake3: patch.target_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        diagnostic_summary: diag_report.summary,
        diagnostics: diag_report.diagnostics,
        verification_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_verification_report(&mut scratch, &report);
    report.verification_digest_blake3 = blake3_domain_digest(
        MOD_MANIFEST_LOCKFILE_DELTA_VERIFICATION_DIGEST_DOMAIN,
        &scratch,
    );
    report
}

pub fn apply_mod_manifest_lockfile_delta(
    current: &mut ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> Result<ModManifestLockfileDeltaApplyOutcome, ModManifestLockfileDeltaError> {
    apply_mod_manifest_lockfile_delta_with_options(
        current,
        patch,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_manifest_lockfile_delta_with_options(
    current: &mut ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> Result<ModManifestLockfileDeltaApplyOutcome, ModManifestLockfileDeltaError> {
    let (report, candidate_opt) = evaluate_preflight(current, patch, options);
    if !report.passed {
        return Err(ModManifestLockfileDeltaError::PreflightRejected {
            report: Box::new(report),
        });
    }

    let previous_revision = current.revision;
    let previous_digest_blake3 = current.snapshot_digest_blake3;

    if report.idempotent_replay {
        return Ok(ModManifestLockfileDeltaApplyOutcome {
            workspace_id: current.workspace_id.clone(),
            previous_revision,
            new_revision: current.revision,
            idempotent_replay: true,
            previous_digest_blake3,
            new_digest_blake3: current.snapshot_digest_blake3,
            patch_digest_blake3: patch.patch_digest_blake3,
            stats: patch.stats.clone(),
            audit_summary: current.audit_summary(),
        });
    }

    let Some(candidate) = candidate_opt else {
        return Err(ModManifestLockfileDeltaError::PreflightRejected {
            report: Box::new(report),
        });
    };

    // Atomic swap: `current` is only mutated after all checks & target digest verification pass.
    *current = candidate;

    Ok(ModManifestLockfileDeltaApplyOutcome {
        workspace_id: current.workspace_id.clone(),
        previous_revision,
        new_revision: current.revision,
        idempotent_replay: false,
        previous_digest_blake3,
        new_digest_blake3: current.snapshot_digest_blake3,
        patch_digest_blake3: patch.patch_digest_blake3,
        stats: patch.stats.clone(),
        audit_summary: current.audit_summary(),
    })
}

pub fn apply_mod_manifest_lockfile_delta_cloned(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
) -> Result<
    (
        ModManifestLockfileSnapshot,
        ModManifestLockfileDeltaApplyOutcome,
    ),
    ModManifestLockfileDeltaError,
> {
    apply_mod_manifest_lockfile_delta_cloned_with_options(
        current,
        patch,
        &ModManifestLockfileDeltaPreflightOptions::default(),
    )
}

pub fn apply_mod_manifest_lockfile_delta_cloned_with_options(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> Result<
    (
        ModManifestLockfileSnapshot,
        ModManifestLockfileDeltaApplyOutcome,
    ),
    ModManifestLockfileDeltaError,
> {
    let mut cloned = current.clone();
    let outcome = apply_mod_manifest_lockfile_delta_with_options(&mut cloned, patch, options)?;
    Ok((cloned, outcome))
}

pub fn apply_mod_manifest_lockfile_delta_rollback(
    current: &mut ModManifestLockfileSnapshot,
    rollback_plan: &ModManifestLockfileDeltaRollbackPlan,
) -> Result<ModManifestLockfileDeltaApplyOutcome, ModManifestLockfileDeltaError> {
    rollback_plan.verify_self_digest()?;
    apply_mod_manifest_lockfile_delta_with_options(
        current,
        &rollback_plan.inverse_patch,
        &ModManifestLockfileDeltaPreflightOptions::for_rollback(),
    )
}

pub fn apply_mod_manifest_lockfile_delta_rollback_cloned(
    current: &ModManifestLockfileSnapshot,
    rollback_plan: &ModManifestLockfileDeltaRollbackPlan,
) -> Result<
    (
        ModManifestLockfileSnapshot,
        ModManifestLockfileDeltaApplyOutcome,
    ),
    ModManifestLockfileDeltaError,
> {
    let mut cloned = current.clone();
    let outcome = apply_mod_manifest_lockfile_delta_rollback(&mut cloned, rollback_plan)?;
    Ok((cloned, outcome))
}

// ============================================================================
// Internal Preflight Evaluation Engine
// ============================================================================

fn evaluate_preflight(
    current: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> (
    ModManifestLockfileDeltaDiagnosticReport,
    Option<ModManifestLockfileSnapshot>,
) {
    let mut diagnostics = Vec::new();

    if current.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION
        || patch.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION
    {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::SchemaVersionMismatch,
            subject: "schema_version".to_owned(),
            message: format!(
                "schema version mismatch (snapshot={}, patch={}, expected={})",
                current.schema_version,
                patch.schema_version,
                MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION
            ),
        });
    }

    if current.workspace_id != patch.workspace_id {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::WorkspaceIdMismatch,
            subject: "workspace_id".to_owned(),
            message: format!(
                "workspace mismatch: snapshot '{}', patch '{}'",
                current.workspace_id, patch.workspace_id
            ),
        });
    }

    if let Err(err) = current.verify_self_digest() {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::SnapshotDigestTampered,
            subject: "snapshot_digest_blake3".to_owned(),
            message: err.to_string(),
        });
    }

    let mut scratch = Vec::new();
    let actual_payload_digest = patch.compute_payload_digest_blake3_into(&mut scratch);
    if actual_payload_digest != patch.payload_digest_blake3 {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::PayloadDigestTampered,
            subject: "payload_digest_blake3".to_owned(),
            message: format!(
                "patch payload digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.payload_digest_blake3),
                encode_hex32(&actual_payload_digest)
            ),
        });
    }

    let actual_patch_digest = patch.compute_patch_digest_blake3_into(&mut scratch);
    if actual_patch_digest != patch.patch_digest_blake3 {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::PatchDigestTampered,
            subject: "patch_digest_blake3".to_owned(),
            message: format!(
                "patch envelope digest mismatch: expected {}, computed {}",
                encode_hex32(&patch.patch_digest_blake3),
                encode_hex32(&actual_patch_digest)
            ),
        });
    }

    // Check structural / checksum / dependency integrity of patch deltas.
    check_patch_entries_integrity(patch, options, &mut diagnostics);

    let has_structural_errors = diagnostics
        .iter()
        .any(|d| d.severity == ModManifestLockfileDeltaDiagnosticSeverity::Error);

    // Idempotent replay detection: current snapshot already matches patch target digest & revision.
    if !has_structural_errors
        && current.snapshot_digest_blake3 == patch.target_digest_blake3
        && current.revision == patch.target_revision
    {
        if options.allow_noop_replay {
            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                severity: ModManifestLockfileDeltaDiagnosticSeverity::Info,
                code: ModManifestLockfileDeltaDiagnosticCode::IdempotentReplayDetected,
                subject: "snapshot".to_owned(),
                message: format!(
                    "snapshot already at target revision {} ({}); idempotent replay accepted",
                    patch.target_revision,
                    encode_hex32(&patch.target_digest_blake3)
                ),
            });
            return (
                build_diagnostic_report(&current.workspace_id, true, diagnostics),
                None,
            );
        } else {
            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                code: ModManifestLockfileDeltaDiagnosticCode::IdempotentReplayDetected,
                subject: "snapshot".to_owned(),
                message: format!(
                    "snapshot already at target revision {} and allow_noop_replay=false",
                    patch.target_revision
                ),
            });
            return (
                build_diagnostic_report(&current.workspace_id, true, diagnostics),
                None,
            );
        }
    }

    // Baseline digest drift & revision conflict checks.
    if current.snapshot_digest_blake3 != patch.base_digest_blake3 {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::BaselineDigestDrift,
            subject: "base_digest_blake3".to_owned(),
            message: format!(
                "baseline digest drift: patch expects {}, current snapshot is {}",
                encode_hex32(&patch.base_digest_blake3),
                encode_hex32(&current.snapshot_digest_blake3)
            ),
        });
    }

    if current.revision != patch.base_revision {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::RevisionConflict,
            subject: "base_revision".to_owned(),
            message: format!(
                "base revision mismatch: patch expects {}, current snapshot is {}",
                patch.base_revision, current.revision
            ),
        });
    }

    if !options.allow_revision_rollback && patch.target_revision <= patch.base_revision {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::RevisionConflict,
            subject: "target_revision".to_owned(),
            message: format!(
                "target revision {} does not advance beyond base revision {} (rollback disallowed)",
                patch.target_revision, patch.base_revision
            ),
        });
    }

    // Approval token check helper.
    let approval_authorized = check_approval_authorization(options, &mut diagnostics);

    // Check protected / pinned entry downgrade or removal gates and preconditions.
    for delta in &patch.entry_deltas {
        let existing = current.entries.get(&delta.mod_id);
        let in_protected_set = current.protected_mod_ids.contains(&delta.mod_id);
        match delta.op {
            ModManifestLockfileDeltaOpKind::Add => {
                if existing.is_some() {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "Add precondition failed: mod '{}' already exists in snapshot",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Update => {
                match (existing, &delta.before, &delta.after) {
                    (Some(cur), Some(expected_before), Some(after)) => {
                        if cur != expected_before {
                            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                                code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                                subject: delta.mod_id.as_str().to_owned(),
                                message: format!(
                                    "Update precondition failed: current entry for '{}' differs from patch `before`",
                                    delta.mod_id.as_str()
                                ),
                            });
                        }
                        let is_downgrade =
                            after.lock_level.security_rank() < cur.lock_level.security_rank();
                        let touches_protected_lock =
                            cur.lock_level.is_protected_or_pinned() || in_protected_set;
                        if touches_protected_lock && is_downgrade && !approval_authorized {
                            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                                code: ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryDowngradeDenied,
                                subject: delta.mod_id.as_str().to_owned(),
                                message: format!(
                                    "unauthorized lock_level downgrade on protected/pinned mod '{}' ({} -> {}); explicit approval token required",
                                    delta.mod_id.as_str(),
                                    cur.lock_level.as_str(),
                                    after.lock_level.as_str()
                                ),
                            });
                        }
                    }
                    _ => {
                        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                            code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                            subject: delta.mod_id.as_str().to_owned(),
                            message: format!(
                                "Update precondition failed: mod '{}' is missing from snapshot or delta payload incomplete",
                                delta.mod_id.as_str()
                            ),
                        });
                    }
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => match (existing, &delta.before) {
                (Some(cur), Some(expected_before)) => {
                    if cur != expected_before {
                        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                            code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                            subject: delta.mod_id.as_str().to_owned(),
                            message: format!(
                                "Remove precondition failed: current entry for '{}' differs from patch `before`",
                                delta.mod_id.as_str()
                            ),
                        });
                    }
                    if (cur.lock_level.is_protected_or_pinned() || in_protected_set)
                        && !approval_authorized
                    {
                        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                            code:
                                ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryRemovalDenied,
                            subject: delta.mod_id.as_str().to_owned(),
                            message: format!(
                                "unauthorized removal of protected/pinned mod '{}' (lock_level={}); explicit approval token required",
                                delta.mod_id.as_str(),
                                cur.lock_level.as_str()
                            ),
                        });
                    }
                }
                _ => {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "Remove precondition failed: mod '{}' is absent from snapshot",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            },
        }
    }

    for delta in &patch.protected_mod_deltas {
        let present = current.protected_mod_ids.contains(&delta.mod_id);
        match delta.op {
            ModManifestLockfileDeltaOpKind::Add => {
                if present {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "protected_mod_ids Add precondition failed: '{}' is already protected",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                if !present {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "protected_mod_ids Remove precondition failed: '{}' is not in protected_mod_ids",
                            delta.mod_id.as_str()
                        ),
                    });
                } else if !approval_authorized {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::ProtectedModSetRemovalDenied,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: format!(
                            "unauthorized removal of '{}' from protected_mod_ids; explicit approval token required",
                            delta.mod_id.as_str()
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Update => {}
        }
    }

    // If any error has already been recorded, stop before constructing candidate.
    if diagnostics
        .iter()
        .any(|d| d.severity == ModManifestLockfileDeltaDiagnosticSeverity::Error)
    {
        return (
            build_diagnostic_report(&current.workspace_id, false, diagnostics),
            None,
        );
    }

    // Build candidate snapshot cleanly on a clone (zero side effects on `current`).
    let mut candidate = current.clone();
    candidate.revision = patch.target_revision;
    if let Some(ev) = &patch.engine_version_delta {
        if candidate.engine_version != ev.before {
            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                code: ModManifestLockfileDeltaDiagnosticCode::EntryPreconditionMismatch,
                subject: "engine_version".to_owned(),
                message: format!(
                    "engine_version precondition mismatch: expected {}, actual {}",
                    ev.before, candidate.engine_version
                ),
            });
        } else {
            candidate.engine_version = ev.after.clone();
        }
    }

    for delta in &patch.entry_deltas {
        match delta.op {
            ModManifestLockfileDeltaOpKind::Add | ModManifestLockfileDeltaOpKind::Update => {
                if let Some(after) = &delta.after {
                    candidate
                        .entries
                        .insert(delta.mod_id.clone(), after.clone());
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                candidate.entries.remove(&delta.mod_id);
            }
        }
    }

    for delta in &patch.protected_mod_deltas {
        match delta.op {
            ModManifestLockfileDeltaOpKind::Add => {
                candidate.protected_mod_ids.insert(delta.mod_id.clone());
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                candidate.protected_mod_ids.remove(&delta.mod_id);
            }
            ModManifestLockfileDeltaOpKind::Update => {}
        }
    }

    // Validate post-merge dependency closure & compatibility constraints.
    validate_candidate_post_merge(&candidate, options, &mut diagnostics);

    candidate.recompute_digest();
    if candidate.snapshot_digest_blake3 != patch.target_digest_blake3 {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::TargetDigestMismatch,
            subject: "target_digest_blake3".to_owned(),
            message: format!(
                "post-merge snapshot digest mismatch: patch expects {}, computed {}",
                encode_hex32(&patch.target_digest_blake3),
                encode_hex32(&candidate.snapshot_digest_blake3)
            ),
        });
    }

    let report = build_diagnostic_report(&current.workspace_id, false, diagnostics);
    let candidate_out = if report.passed { Some(candidate) } else { None };
    (report, candidate_out)
}

fn check_approval_authorization(
    options: &ModManifestLockfileDeltaPreflightOptions,
    diagnostics: &mut Vec<ModManifestLockfileDeltaDiagnostic>,
) -> bool {
    if !options.allow_protected_downgrade_or_removal {
        return false;
    }
    match &options.approval_token {
        Some(token) => match validate_mod_lockfile_approval_token(token) {
            Ok(()) => true,
            Err(err) => {
                diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                    severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                    code: ModManifestLockfileDeltaDiagnosticCode::InvalidApprovalToken,
                    subject: "approval_token".to_owned(),
                    message: err.to_string(),
                });
                false
            }
        },
        None => {
            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                code: ModManifestLockfileDeltaDiagnosticCode::InvalidApprovalToken,
                subject: "approval_token".to_owned(),
                message: "allow_protected_downgrade_or_removal=true requires a non-empty valid approval_token".to_owned(),
            });
            false
        }
    }
}

fn check_patch_entries_integrity(
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
    diagnostics: &mut Vec<ModManifestLockfileDeltaDiagnostic>,
) {
    let expected_stats = patch.compute_stats();
    if patch.stats != expected_stats {
        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
            code: ModManifestLockfileDeltaDiagnosticCode::PatchIntegrityInvalid,
            subject: "stats".to_owned(),
            message: format!(
                "patch stats mismatch: recorded {}, computed {}",
                patch.stats.total_operations, expected_stats.total_operations
            ),
        });
    }

    for delta in &patch.entry_deltas {
        if let Some(after) = &delta.after {
            if options.strict_checksum_verification {
                if let Err(err) = validate_mod_lockfile_checksum_hex(
                    "entry.manifest_blake3_hex",
                    &after.manifest_blake3_hex,
                ) {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::InvalidChecksumFormat,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: err.to_string(),
                    });
                }
                if let Err(err) = validate_mod_lockfile_checksum_hex(
                    "entry.content_blake3_hex",
                    &after.content_blake3_hex,
                ) {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::InvalidChecksumFormat,
                        subject: delta.mod_id.as_str().to_owned(),
                        message: err.to_string(),
                    });
                }
                for (path, asset) in &after.assets {
                    if let Err(err) = validate_mod_lockfile_checksum_hex(
                        &format!("entry.assets[{path}].content_blake3_hex"),
                        &asset.content_blake3_hex,
                    ) {
                        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                            code: ModManifestLockfileDeltaDiagnosticCode::InvalidChecksumFormat,
                            subject: format!("{}:{path}", delta.mod_id.as_str()),
                            message: err.to_string(),
                        });
                    }
                }
            }

            let mut seen = BTreeSet::new();
            for dep in &after.dependencies {
                if dep.mod_id == after.mod_id {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::DuplicateDependencyReference,
                        subject: after.mod_id.as_str().to_owned(),
                        message: format!("mod '{}' cannot depend on itself", after.mod_id.as_str()),
                    });
                } else if !seen.insert(dep.mod_id.clone()) {
                    diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                        severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                        code: ModManifestLockfileDeltaDiagnosticCode::DuplicateDependencyReference,
                        subject: after.mod_id.as_str().to_owned(),
                        message: format!(
                            "mod '{}' has duplicate dependency reference '{}'",
                            after.mod_id.as_str(),
                            dep.mod_id.as_str()
                        ),
                    });
                }
            }
        }
    }
}

fn validate_candidate_post_merge(
    candidate: &ModManifestLockfileSnapshot,
    options: &ModManifestLockfileDeltaPreflightOptions,
    diagnostics: &mut Vec<ModManifestLockfileDeltaDiagnostic>,
) {
    for entry in candidate.entries.values() {
        if !entry.compat.supports(&candidate.engine_version) {
            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                code: ModManifestLockfileDeltaDiagnosticCode::CompatConstraintViolation,
                subject: entry.mod_id.as_str().to_owned(),
                message: format!(
                    "mod '{}' does not support engine version {} (min={}, max={:?})",
                    entry.mod_id.as_str(),
                    candidate.engine_version,
                    entry.compat.min_engine_version,
                    entry.compat.max_engine_version
                ),
            });
        }
        if options.strict_dependency_closure {
            for dep in &entry.dependencies {
                match candidate.entries.get(&dep.mod_id) {
                    Some(target) => {
                        if target.version < dep.min_version {
                            diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                                severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                                code: ModManifestLockfileDeltaDiagnosticCode::DanglingDependencyReference,
                                subject: entry.mod_id.as_str().to_owned(),
                                message: format!(
                                    "mod '{}' requires '{}' >= {}, but locked version is {}",
                                    entry.mod_id.as_str(),
                                    dep.mod_id.as_str(),
                                    dep.min_version,
                                    target.version
                                ),
                            });
                        }
                    }
                    None if !dep.optional => {
                        diagnostics.push(ModManifestLockfileDeltaDiagnostic {
                            severity: ModManifestLockfileDeltaDiagnosticSeverity::Error,
                            code:
                                ModManifestLockfileDeltaDiagnosticCode::DanglingDependencyReference,
                            subject: entry.mod_id.as_str().to_owned(),
                            message: format!(
                                "mod '{}' references missing required dependency '{}'",
                                entry.mod_id.as_str(),
                                dep.mod_id.as_str()
                            ),
                        });
                    }
                    None => {}
                }
            }
        }
    }
}

fn build_diagnostic_report(
    workspace_id: &str,
    idempotent_replay: bool,
    diagnostics: Vec<ModManifestLockfileDeltaDiagnostic>,
) -> ModManifestLockfileDeltaDiagnosticReport {
    let mut summary = ModManifestLockfileDeltaDiagnosticSummary {
        total: diagnostics.len(),
        info_count: 0,
        warning_count: 0,
        error_count: 0,
    };
    for diag in &diagnostics {
        match diag.severity {
            ModManifestLockfileDeltaDiagnosticSeverity::Info => summary.info_count += 1,
            ModManifestLockfileDeltaDiagnosticSeverity::Warning => summary.warning_count += 1,
            ModManifestLockfileDeltaDiagnosticSeverity::Error => summary.error_count += 1,
        }
    }
    let passed = summary.error_count == 0;
    let mut report = ModManifestLockfileDeltaDiagnosticReport {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_SCHEMA_VERSION,
        workspace_id: workspace_id.to_owned(),
        passed,
        idempotent_replay,
        summary,
        diagnostics,
        report_digest_blake3: [0u8; 32],
    };
    let mut scratch = Vec::new();
    encode_diagnostic_report(&mut scratch, &report);
    report.report_digest_blake3 = blake3_domain_digest(
        MOD_MANIFEST_LOCKFILE_DELTA_DIAGNOSTIC_DIGEST_DOMAIN,
        &scratch,
    );
    report
}

// ============================================================================
// Canonical Binary Encoders for BLAKE3 Domain Digests
// ============================================================================

fn encode_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_opt_str(out: &mut Vec<u8>, opt: Option<&str>) {
    match opt {
        Some(s) => {
            out.push(1);
            encode_str(out, s);
        }
        None => out.push(0),
    }
}

fn encode_semver(out: &mut Vec<u8>, ver: &ModSemVer) {
    out.extend_from_slice(&ver.major.to_le_bytes());
    out.extend_from_slice(&ver.minor.to_le_bytes());
    out.extend_from_slice(&ver.patch.to_le_bytes());
}

fn encode_opt_semver(out: &mut Vec<u8>, opt: Option<&ModSemVer>) {
    match opt {
        Some(ver) => {
            out.push(1);
            encode_semver(out, ver);
        }
        None => out.push(0),
    }
}

fn encode_entry(out: &mut Vec<u8>, entry: &ModManifestLockfileEntry) {
    encode_str(out, entry.mod_id.as_str());
    encode_semver(out, &entry.version);
    out.extend_from_slice(&entry.load_order.to_le_bytes());
    out.push(entry.lock_level.tag_byte());
    encode_str(out, &entry.manifest_blake3_hex);
    encode_str(out, &entry.content_blake3_hex);

    out.extend_from_slice(&(entry.assets.len() as u64).to_le_bytes());
    for (path, asset) in &entry.assets {
        encode_str(out, path);
        out.extend_from_slice(&asset.byte_len.to_le_bytes());
        encode_str(out, &asset.content_blake3_hex);
    }

    out.push(entry.source.source_kind.tag_byte());
    encode_str(out, &entry.source.source_uri);
    out.push(entry.source.signature_status.tag_byte());
    encode_opt_str(out, entry.source.signer_fingerprint_hex.as_deref());
    encode_opt_str(out, entry.source.signature_blake3_hex.as_deref());

    encode_semver(out, &entry.compat.min_engine_version);
    encode_opt_semver(out, entry.compat.max_engine_version.as_ref());

    out.extend_from_slice(&(entry.dependencies.len() as u64).to_le_bytes());
    for dep in &entry.dependencies {
        encode_str(out, dep.mod_id.as_str());
        encode_semver(out, &dep.min_version);
        out.push(u8::from(dep.optional));
    }

    out.extend_from_slice(&(entry.tags.len() as u64).to_le_bytes());
    for tag in &entry.tags {
        encode_str(out, tag);
    }

    out.extend_from_slice(&(entry.metadata.len() as u64).to_le_bytes());
    for (k, v) in &entry.metadata {
        encode_str(out, k);
        encode_str(out, v);
    }
}

fn encode_opt_entry(out: &mut Vec<u8>, opt: Option<&ModManifestLockfileEntry>) {
    match opt {
        Some(entry) => {
            out.push(1);
            encode_entry(out, entry);
        }
        None => out.push(0),
    }
}

fn encode_patch_payload(out: &mut Vec<u8>, patch: &ModManifestLockfileDeltaPatch) {
    match &patch.engine_version_delta {
        Some(ev) => {
            out.push(1);
            encode_semver(out, &ev.before);
            encode_semver(out, &ev.after);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&(patch.entry_deltas.len() as u64).to_le_bytes());
    for delta in &patch.entry_deltas {
        encode_str(out, delta.mod_id.as_str());
        out.push(delta.op.tag_byte());
        encode_opt_entry(out, delta.before.as_ref());
        encode_opt_entry(out, delta.after.as_ref());
    }
    out.extend_from_slice(&(patch.protected_mod_deltas.len() as u64).to_le_bytes());
    for delta in &patch.protected_mod_deltas {
        encode_str(out, delta.mod_id.as_str());
        out.push(delta.op.tag_byte());
    }
}

fn encode_patch_envelope(out: &mut Vec<u8>, patch: &ModManifestLockfileDeltaPatch) {
    out.extend_from_slice(&patch.schema_version.to_le_bytes());
    encode_str(out, &patch.workspace_id);
    out.extend_from_slice(&patch.base_revision.to_le_bytes());
    out.extend_from_slice(&patch.target_revision.to_le_bytes());
    out.extend_from_slice(&patch.base_digest_blake3);
    out.extend_from_slice(&patch.target_digest_blake3);
    out.extend_from_slice(&(patch.stats.entries_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.entries_updated as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.entries_removed as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_mods_added as u64).to_le_bytes());
    out.extend_from_slice(&(patch.stats.protected_mods_removed as u64).to_le_bytes());
    out.push(u8::from(patch.stats.engine_version_changed));
    out.extend_from_slice(&(patch.stats.total_operations as u64).to_le_bytes());
    out.extend_from_slice(&patch.payload_digest_blake3);
}

fn encode_diagnostic_report(out: &mut Vec<u8>, report: &ModManifestLockfileDeltaDiagnosticReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.push(u8::from(report.passed));
    out.push(u8::from(report.idempotent_replay));
    out.extend_from_slice(&(report.summary.total as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.info_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.warning_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.summary.error_count as u64).to_le_bytes());
    out.extend_from_slice(&(report.diagnostics.len() as u64).to_le_bytes());
    for diag in &report.diagnostics {
        out.push(diag.severity.tag_byte());
        out.push(diag.code.tag_byte());
        encode_str(out, &diag.subject);
        encode_str(out, &diag.message);
    }
}

fn encode_verification_report(
    out: &mut Vec<u8>,
    report: &ModManifestLockfileDeltaVerificationReport,
) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.push(u8::from(report.valid));
    out.push(u8::from(report.idempotent_replay));
    out.extend_from_slice(&report.base_revision.to_le_bytes());
    out.extend_from_slice(&report.target_revision.to_le_bytes());
    out.extend_from_slice(&report.base_digest_blake3);
    out.extend_from_slice(&report.target_digest_blake3);
    out.extend_from_slice(&report.patch_digest_blake3);
    out.extend_from_slice(&(report.diagnostics.len() as u64).to_le_bytes());
    for diag in &report.diagnostics {
        out.push(diag.severity.tag_byte());
        out.push(diag.code.tag_byte());
        encode_str(out, &diag.subject);
        encode_str(out, &diag.message);
    }
}

fn encode_conflict_report(out: &mut Vec<u8>, report: &ModManifestLockfileConflictReport) {
    out.extend_from_slice(&report.schema_version.to_le_bytes());
    encode_str(out, &report.workspace_id);
    out.push(u8::from(report.has_conflicts));
    out.extend_from_slice(&report.left_patch_digest_blake3);
    out.extend_from_slice(&report.right_patch_digest_blake3);
    out.extend_from_slice(&(report.conflicts.len() as u64).to_le_bytes());
    for item in &report.conflicts {
        out.push(item.kind.tag_byte());
        encode_str(out, &item.subject);
        encode_str(out, &item.message);
    }
}

// ============================================================================
// Deterministic JSON Writer
// ============================================================================

struct JsonWriter<'a> {
    out: &'a mut String,
}

impl<'a> JsonWriter<'a> {
    fn new(out: &'a mut String) -> Self {
        Self { out }
    }

    fn write_str(&mut self, value: &str) {
        self.out.push('"');
        for ch in value.chars() {
            match ch {
                '"' => self.out.push_str("\\\""),
                '\\' => self.out.push_str("\\\\"),
                '\n' => self.out.push_str("\\n"),
                '\r' => self.out.push_str("\\r"),
                '\t' => self.out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.out, "\\u{:04x}", c as u32);
                }
                c => self.out.push(c),
            }
        }
        self.out.push('"');
    }

    fn write_opt_str(&mut self, opt: Option<&str>) {
        match opt {
            Some(s) => self.write_str(s),
            None => self.out.push_str("null"),
        }
    }

    fn write_bool(&mut self, value: bool) {
        self.out.push_str(if value { "true" } else { "false" });
    }

    fn write_u64(&mut self, value: u64) {
        let _ = write!(self.out, "{value}");
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        self.write_str(&encode_hex32(bytes));
    }

    fn write_semver(&mut self, ver: &ModSemVer) {
        self.out.push_str("{\"major\":");
        self.write_u64(u64::from(ver.major));
        self.out.push_str(",\"minor\":");
        self.write_u64(u64::from(ver.minor));
        self.out.push_str(",\"patch\":");
        self.write_u64(u64::from(ver.patch));
        self.out.push('}');
    }

    fn write_opt_semver(&mut self, opt: Option<&ModSemVer>) {
        match opt {
            Some(ver) => self.write_semver(ver),
            None => self.out.push_str("null"),
        }
    }

    fn write_entry(&mut self, entry: &ModManifestLockfileEntry) {
        self.out.push_str("{\"assets\":{");
        for (idx, (path, asset)) in entry.assets.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(path);
            self.out.push_str(":{\"byte_len\":");
            self.write_u64(asset.byte_len);
            self.out.push_str(",\"content_blake3_hex\":");
            self.write_str(&asset.content_blake3_hex);
            self.out.push('}');
        }
        self.out.push_str("},\"compat\":{\"max_engine_version\":");
        self.write_opt_semver(entry.compat.max_engine_version.as_ref());
        self.out.push_str(",\"min_engine_version\":");
        self.write_semver(&entry.compat.min_engine_version);
        self.out.push_str("},\"content_blake3_hex\":");
        self.write_str(&entry.content_blake3_hex);
        self.out.push_str(",\"dependencies\":[");
        for (idx, dep) in entry.dependencies.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"min_version\":");
            self.write_semver(&dep.min_version);
            self.out.push_str(",\"mod_id\":");
            self.write_str(dep.mod_id.as_str());
            self.out.push_str(",\"optional\":");
            self.write_bool(dep.optional);
            self.out.push('}');
        }
        self.out.push_str("],\"load_order\":");
        self.write_u64(u64::from(entry.load_order));
        self.out.push_str(",\"lock_level\":");
        self.write_str(entry.lock_level.as_str());
        self.out.push_str(",\"manifest_blake3_hex\":");
        self.write_str(&entry.manifest_blake3_hex);
        self.out.push_str(",\"metadata\":{");
        for (idx, (k, v)) in entry.metadata.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(k);
            self.out.push(':');
            self.write_str(v);
        }
        self.out.push_str("},\"mod_id\":");
        self.write_str(entry.mod_id.as_str());
        self.out.push_str(",\"source\":{\"signature_blake3_hex\":");
        self.write_opt_str(entry.source.signature_blake3_hex.as_deref());
        self.out.push_str(",\"signature_status\":");
        self.write_str(entry.source.signature_status.as_str());
        self.out.push_str(",\"signer_fingerprint_hex\":");
        self.write_opt_str(entry.source.signer_fingerprint_hex.as_deref());
        self.out.push_str(",\"source_kind\":");
        self.write_str(entry.source.source_kind.as_str());
        self.out.push_str(",\"source_uri\":");
        self.write_str(&entry.source.source_uri);
        self.out.push_str("},\"tags\":[");
        for (idx, tag) in entry.tags.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(tag);
        }
        self.out.push_str("],\"version\":");
        self.write_semver(&entry.version);
        self.out.push('}');
    }

    fn write_opt_entry(&mut self, opt: Option<&ModManifestLockfileEntry>) {
        match opt {
            Some(entry) => self.write_entry(entry),
            None => self.out.push_str("null"),
        }
    }

    fn write_snapshot(&mut self, s: &ModManifestLockfileSnapshot) {
        self.out.push_str("{\"engine_version\":");
        self.write_semver(&s.engine_version);
        self.out.push_str(",\"entries\":{");
        for (idx, (mod_id, entry)) in s.entries.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(mod_id.as_str());
            self.out.push(':');
            self.write_entry(entry);
        }
        self.out.push_str("},\"protected_mod_ids\":[");
        for (idx, mod_id) in s.protected_mod_ids.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.write_str(mod_id.as_str());
        }
        self.out.push_str("],\"revision\":");
        self.write_u64(s.revision);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(s.schema_version));
        self.out.push_str(",\"snapshot_digest_blake3\":");
        self.write_hex32(&s.snapshot_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&s.workspace_id);
        self.out.push('}');
    }

    fn write_stats(&mut self, stats: &ModManifestLockfileDeltaStats) {
        self.out.push_str("{\"engine_version_changed\":");
        self.write_bool(stats.engine_version_changed);
        self.out.push_str(",\"entries_added\":");
        self.write_u64(stats.entries_added as u64);
        self.out.push_str(",\"entries_removed\":");
        self.write_u64(stats.entries_removed as u64);
        self.out.push_str(",\"entries_updated\":");
        self.write_u64(stats.entries_updated as u64);
        self.out.push_str(",\"protected_mods_added\":");
        self.write_u64(stats.protected_mods_added as u64);
        self.out.push_str(",\"protected_mods_removed\":");
        self.write_u64(stats.protected_mods_removed as u64);
        self.out.push_str(",\"total_operations\":");
        self.write_u64(stats.total_operations as u64);
        self.out.push('}');
    }

    fn write_patch(&mut self, p: &ModManifestLockfileDeltaPatch) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&p.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(p.base_revision);
        self.out.push_str(",\"engine_version_delta\":");
        match &p.engine_version_delta {
            Some(ev) => {
                self.out.push_str("{\"after\":");
                self.write_semver(&ev.after);
                self.out.push_str(",\"before\":");
                self.write_semver(&ev.before);
                self.out.push('}');
            }
            None => self.out.push_str("null"),
        }
        self.out.push_str(",\"entry_deltas\":[");
        for (idx, d) in p.entry_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"after\":");
            self.write_opt_entry(d.after.as_ref());
            self.out.push_str(",\"before\":");
            self.write_opt_entry(d.before.as_ref());
            self.out.push_str(",\"mod_id\":");
            self.write_str(d.mod_id.as_str());
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push('}');
        }
        self.out.push_str("],\"patch_digest_blake3\":");
        self.write_hex32(&p.patch_digest_blake3);
        self.out.push_str(",\"payload_digest_blake3\":");
        self.write_hex32(&p.payload_digest_blake3);
        self.out.push_str(",\"protected_mod_deltas\":[");
        for (idx, d) in p.protected_mod_deltas.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"mod_id\":");
            self.write_str(d.mod_id.as_str());
            self.out.push_str(",\"op\":");
            self.write_str(d.op.as_str());
            self.out.push('}');
        }
        self.out.push_str("],\"schema_version\":");
        self.write_u64(u64::from(p.schema_version));
        self.out.push_str(",\"stats\":");
        self.write_stats(&p.stats);
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&p.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(p.target_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&p.workspace_id);
        self.out.push('}');
    }

    fn write_rollback_plan(&mut self, r: &ModManifestLockfileDeltaRollbackPlan) {
        self.out.push_str("{\"expected_current_digest_blake3\":");
        self.write_hex32(&r.expected_current_digest_blake3);
        self.out.push_str(",\"from_revision\":");
        self.write_u64(r.from_revision);
        self.out.push_str(",\"inverse_patch\":");
        self.write_patch(&r.inverse_patch);
        self.out.push_str(",\"restored_digest_blake3\":");
        self.write_hex32(&r.restored_digest_blake3);
        self.out.push_str(",\"rollback_digest_blake3\":");
        self.write_hex32(&r.rollback_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"to_revision\":");
        self.write_u64(r.to_revision);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_audit_summary(&mut self, a: &ModManifestLockfileAuditSummary) {
        self.out.push_str("{\"advisory_count\":");
        self.write_u64(a.advisory_count as u64);
        self.out.push_str(",\"engine_version\":");
        self.write_semver(&a.engine_version);
        self.out.push_str(",\"pinned_count\":");
        self.write_u64(a.pinned_count as u64);
        self.out.push_str(",\"protected_count\":");
        self.write_u64(a.protected_count as u64);
        self.out.push_str(",\"protected_mod_set_count\":");
        self.write_u64(a.protected_mod_set_count as u64);
        self.out.push_str(",\"revision\":");
        self.write_u64(a.revision);
        self.out.push_str(",\"revoked_count\":");
        self.write_u64(a.revoked_count as u64);
        self.out.push_str(",\"signed_count\":");
        self.write_u64(a.signed_count as u64);
        self.out.push_str(",\"snapshot_digest_hex\":");
        self.write_str(&a.snapshot_digest_hex);
        self.out.push_str(",\"standard_count\":");
        self.write_u64(a.standard_count as u64);
        self.out.push_str(",\"total_dependency_edges\":");
        self.write_u64(a.total_dependency_edges as u64);
        self.out.push_str(",\"total_entries\":");
        self.write_u64(a.total_entries as u64);
        self.out.push_str(",\"total_locked_assets\":");
        self.write_u64(a.total_locked_assets as u64);
        self.out.push_str(",\"total_locked_bytes\":");
        self.write_u64(a.total_locked_bytes);
        self.out.push_str(",\"unsigned_count\":");
        self.write_u64(a.unsigned_count as u64);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&a.workspace_id);
        self.out.push('}');
    }

    fn write_diagnostics(&mut self, diags: &[ModManifestLockfileDeltaDiagnostic]) {
        self.out.push('[');
        for (idx, d) in diags.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"code\":");
            self.write_str(d.code.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&d.message);
            self.out.push_str(",\"severity\":");
            self.write_str(d.severity.as_str());
            self.out.push_str(",\"subject\":");
            self.write_str(&d.subject);
            self.out.push('}');
        }
        self.out.push(']');
    }

    fn write_diagnostic_summary(&mut self, s: &ModManifestLockfileDeltaDiagnosticSummary) {
        self.out.push_str("{\"error_count\":");
        self.write_u64(s.error_count as u64);
        self.out.push_str(",\"info_count\":");
        self.write_u64(s.info_count as u64);
        self.out.push_str(",\"total\":");
        self.write_u64(s.total as u64);
        self.out.push_str(",\"warning_count\":");
        self.write_u64(s.warning_count as u64);
        self.out.push('}');
    }

    fn write_diagnostic_report(&mut self, r: &ModManifestLockfileDeltaDiagnosticReport) {
        self.out.push_str("{\"diagnostics\":");
        self.write_diagnostics(&r.diagnostics);
        self.out.push_str(",\"idempotent_replay\":");
        self.write_bool(r.idempotent_replay);
        self.out.push_str(",\"passed\":");
        self.write_bool(r.passed);
        self.out.push_str(",\"report_digest_blake3\":");
        self.write_hex32(&r.report_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"summary\":");
        self.write_diagnostic_summary(&r.summary);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_verification_report(&mut self, r: &ModManifestLockfileDeltaVerificationReport) {
        self.out.push_str("{\"base_digest_blake3\":");
        self.write_hex32(&r.base_digest_blake3);
        self.out.push_str(",\"base_revision\":");
        self.write_u64(r.base_revision);
        self.out.push_str(",\"diagnostic_summary\":");
        self.write_diagnostic_summary(&r.diagnostic_summary);
        self.out.push_str(",\"diagnostics\":");
        self.write_diagnostics(&r.diagnostics);
        self.out.push_str(",\"idempotent_replay\":");
        self.write_bool(r.idempotent_replay);
        self.out.push_str(",\"patch_digest_blake3\":");
        self.write_hex32(&r.patch_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"target_digest_blake3\":");
        self.write_hex32(&r.target_digest_blake3);
        self.out.push_str(",\"target_revision\":");
        self.write_u64(r.target_revision);
        self.out.push_str(",\"valid\":");
        self.write_bool(r.valid);
        self.out.push_str(",\"verification_digest_blake3\":");
        self.write_hex32(&r.verification_digest_blake3);
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }

    fn write_conflict_report(&mut self, r: &ModManifestLockfileConflictReport) {
        self.out.push_str("{\"conflict_report_digest_blake3\":");
        self.write_hex32(&r.conflict_report_digest_blake3);
        self.out.push_str(",\"conflicts\":[");
        for (idx, item) in r.conflicts.iter().enumerate() {
            if idx > 0 {
                self.out.push(',');
            }
            self.out.push_str("{\"kind\":");
            self.write_str(item.kind.as_str());
            self.out.push_str(",\"message\":");
            self.write_str(&item.message);
            self.out.push_str(",\"subject\":");
            self.write_str(&item.subject);
            self.out.push('}');
        }
        self.out.push_str("],\"has_conflicts\":");
        self.write_bool(r.has_conflicts);
        self.out.push_str(",\"left_patch_digest_blake3\":");
        self.write_hex32(&r.left_patch_digest_blake3);
        self.out.push_str(",\"right_patch_digest_blake3\":");
        self.write_hex32(&r.right_patch_digest_blake3);
        self.out.push_str(",\"schema_version\":");
        self.write_u64(u64::from(r.schema_version));
        self.out.push_str(",\"workspace_id\":");
        self.write_str(&r.workspace_id);
        self.out.push('}');
    }
}

// ============================================================================
// Strict Deterministic JSON Parser (Rejects Unknown Fields, Dup Keys, Floats)
// ============================================================================

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModManifestLockfileDeltaError {
        ModManifestLockfileDeltaError::Deserialize {
            message: format!("JSON parse error at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ModManifestLockfileDeltaError> {
        self.skip_ws();
        match self.bytes.get(self.pos) {
            Some(&b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(&b) => Err(self.err(format!(
                "expected '{}', found '{}'",
                char::from(expected),
                char::from(b)
            ))),
            None => Err(self.err(format!(
                "unexpected EOF, expected '{}'",
                char::from(expected)
            ))),
        }
    }

    fn expect_eof(&mut self) -> Result<(), ModManifestLockfileDeltaError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing bytes after JSON value"));
        }
        Ok(())
    }

    fn enter_depth(&mut self) -> Result<(), ModManifestLockfileDeltaError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err(format!("JSON nesting depth exceeds {MAX_JSON_DEPTH}")));
        }
        Ok(())
    }

    fn leave_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn try_consume_null(&mut self) -> Result<bool, ModManifestLockfileDeltaError> {
        if self.peek() == Some(b'n') {
            if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                self.pos += 4;
                return Ok(true);
            }
            return Err(self.err("invalid literal starting with 'n'"));
        }
        Ok(false)
    }

    fn parse_bool(&mut self) -> Result<bool, ModManifestLockfileDeltaError> {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean literal"))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, ModManifestLockfileDeltaError> {
        self.skip_ws();
        let start = self.pos;
        match self.bytes.get(self.pos) {
            Some(b'-') => return Err(self.err("negative integer not allowed for unsigned field")),
            Some(b'0') => {
                self.pos += 1;
                if let Some(&next) = self.bytes.get(self.pos) {
                    if next.is_ascii_digit() {
                        return Err(self.err("leading zeros are not allowed in JSON numbers"));
                    }
                    if matches!(next, b'.' | b'e' | b'E') {
                        return Err(self.err("floating-point numbers are strictly rejected"));
                    }
                }
                return Ok(0);
            }
            Some(b'1'..=b'9') => {
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() {
                        self.pos += 1;
                    } else if matches!(b, b'.' | b'e' | b'E') {
                        return Err(self.err("floating-point numbers are strictly rejected"));
                    } else {
                        break;
                    }
                }
            }
            _ => return Err(self.err("expected unsigned integer")),
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| self.err(err.to_string()))?;
        slice
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 '{slice}': {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, ModManifestLockfileDeltaError> {
        let val = self.parse_u64()?;
        u32::try_from(val).map_err(|_| self.err(format!("value {val} exceeds u32::MAX")))
    }

    fn parse_usize(&mut self) -> Result<usize, ModManifestLockfileDeltaError> {
        let val = self.parse_u64()?;
        usize::try_from(val).map_err(|_| self.err(format!("value {val} exceeds usize::MAX")))
    }

    fn parse_string(&mut self) -> Result<String, ModManifestLockfileDeltaError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated string escape"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_u16_hex()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("invalid unicode scalar escape"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(self.err(format!(
                                "invalid escape sequence '\\{}'",
                                char::from(other)
                            )));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    let ch_start = self.pos - 1;
                    let remaining = std::str::from_utf8(&self.bytes[ch_start..])
                        .map_err(|err| self.err(format!("invalid UTF-8: {err}")))?;
                    let Some(ch) = remaining.chars().next() else {
                        return Err(self.err("unexpected EOF in string"));
                    };
                    out.push(ch);
                    self.pos = ch_start + ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_u16_hex(&mut self) -> Result<u16, ModManifestLockfileDeltaError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("incomplete \\uXXXX escape"));
        };
        self.pos += 4;
        let s = std::str::from_utf8(slice).map_err(|err| self.err(err.to_string()))?;
        u16::from_str_radix(s, 16).map_err(|err| self.err(format!("invalid \\u escape: {err}")))
    }

    fn parse_opt_string(&mut self) -> Result<Option<String>, ModManifestLockfileDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_string()?))
        }
    }

    fn parse_hex32(&mut self) -> Result<[u8; 32], ModManifestLockfileDeltaError> {
        let s = self.parse_string()?;
        decode_hex32(&s).map_err(|e| self.err(e))
    }

    fn parse_mod_id(&mut self) -> Result<ModId, ModManifestLockfileDeltaError> {
        let raw = self.parse_string()?;
        ModId::parse(raw).map_err(|err| self.err(err))
    }

    fn parse_object<F>(&mut self, mut visit: F) -> Result<(), ModManifestLockfileDeltaError>
    where
        F: FnMut(&mut Self, &str) -> Result<(), ModManifestLockfileDeltaError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'{')?;
        let mut seen = BTreeSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.leave_depth();
            return Ok(());
        }
        loop {
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                return Err(self.err(format!("duplicate JSON object key '{key}'")));
            }
            self.expect_byte(b':')?;
            visit(self, &key)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_array<F>(&mut self, mut visit: F) -> Result<(), ModManifestLockfileDeltaError>
    where
        F: FnMut(&mut Self) -> Result<(), ModManifestLockfileDeltaError>,
    {
        self.enter_depth()?;
        self.expect_byte(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.leave_depth();
            return Ok(());
        }
        loop {
            visit(self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
        self.leave_depth();
        Ok(())
    }

    fn parse_semver(&mut self) -> Result<ModSemVer, ModManifestLockfileDeltaError> {
        let mut major = None;
        let mut minor = None;
        let mut patch = None;
        self.parse_object(|p, key| match key {
            "major" => {
                major = Some(p.parse_u32()?);
                Ok(())
            }
            "minor" => {
                minor = Some(p.parse_u32()?);
                Ok(())
            }
            "patch" => {
                patch = Some(p.parse_u32()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModSemVer field '{other}'"))),
        })?;
        Ok(ModSemVer::new(
            major.ok_or_else(|| self.err("missing field 'major'"))?,
            minor.ok_or_else(|| self.err("missing field 'minor'"))?,
            patch.ok_or_else(|| self.err("missing field 'patch'"))?,
        ))
    }

    fn parse_opt_semver(&mut self) -> Result<Option<ModSemVer>, ModManifestLockfileDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_semver()?))
        }
    }

    fn parse_asset_checksum(
        &mut self,
    ) -> Result<ModLockfileAssetChecksum, ModManifestLockfileDeltaError> {
        let mut byte_len = None;
        let mut content_blake3_hex = None;
        self.parse_object(|p, key| match key {
            "byte_len" => {
                byte_len = Some(p.parse_u64()?);
                Ok(())
            }
            "content_blake3_hex" => {
                content_blake3_hex = Some(p.parse_string()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModLockfileAssetChecksum field '{other}'"))),
        })?;
        Ok(ModLockfileAssetChecksum {
            byte_len: byte_len.ok_or_else(|| self.err("missing field 'byte_len'"))?,
            content_blake3_hex: content_blake3_hex
                .ok_or_else(|| self.err("missing field 'content_blake3_hex'"))?,
        })
    }

    fn parse_source_record(
        &mut self,
    ) -> Result<ModLockfileSourceRecord, ModManifestLockfileDeltaError> {
        let mut source_kind = None;
        let mut source_uri = None;
        let mut signature_status = None;
        let mut signer_fingerprint_hex = None;
        let mut signature_blake3_hex = None;
        self.parse_object(|p, key| match key {
            "source_kind" => {
                let raw = p.parse_string()?;
                source_kind =
                    Some(ModLockfileSourceKind::from_str_strict(&raw).map_err(|e| p.err(e))?);
                Ok(())
            }
            "source_uri" => {
                source_uri = Some(p.parse_string()?);
                Ok(())
            }
            "signature_status" => {
                let raw = p.parse_string()?;
                signature_status =
                    Some(ModLockfileSignatureStatus::from_str_strict(&raw).map_err(|e| p.err(e))?);
                Ok(())
            }
            "signer_fingerprint_hex" => {
                signer_fingerprint_hex = Some(p.parse_opt_string()?);
                Ok(())
            }
            "signature_blake3_hex" => {
                signature_blake3_hex = Some(p.parse_opt_string()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModLockfileSourceRecord field '{other}'"))),
        })?;
        Ok(ModLockfileSourceRecord {
            source_kind: source_kind.ok_or_else(|| self.err("missing field 'source_kind'"))?,
            source_uri: source_uri.ok_or_else(|| self.err("missing field 'source_uri'"))?,
            signature_status: signature_status
                .ok_or_else(|| self.err("missing field 'signature_status'"))?,
            signer_fingerprint_hex: signer_fingerprint_hex
                .ok_or_else(|| self.err("missing field 'signer_fingerprint_hex'"))?,
            signature_blake3_hex: signature_blake3_hex
                .ok_or_else(|| self.err("missing field 'signature_blake3_hex'"))?,
        })
    }

    fn parse_compat_constraint(
        &mut self,
    ) -> Result<ModLockfileCompatConstraint, ModManifestLockfileDeltaError> {
        let mut min_engine_version = None;
        let mut max_engine_version = None;
        self.parse_object(|p, key| match key {
            "min_engine_version" => {
                min_engine_version = Some(p.parse_semver()?);
                Ok(())
            }
            "max_engine_version" => {
                max_engine_version = Some(p.parse_opt_semver()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModLockfileCompatConstraint field '{other}'"
            ))),
        })?;
        Ok(ModLockfileCompatConstraint {
            min_engine_version: min_engine_version
                .ok_or_else(|| self.err("missing field 'min_engine_version'"))?,
            max_engine_version: max_engine_version
                .ok_or_else(|| self.err("missing field 'max_engine_version'"))?,
        })
    }

    fn parse_dependency_ref(
        &mut self,
    ) -> Result<ModLockfileDependencyRef, ModManifestLockfileDeltaError> {
        let mut mod_id = None;
        let mut min_version = None;
        let mut optional = None;
        self.parse_object(|p, key| match key {
            "mod_id" => {
                mod_id = Some(p.parse_mod_id()?);
                Ok(())
            }
            "min_version" => {
                min_version = Some(p.parse_semver()?);
                Ok(())
            }
            "optional" => {
                optional = Some(p.parse_bool()?);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModLockfileDependencyRef field '{other}'"))),
        })?;
        Ok(ModLockfileDependencyRef {
            mod_id: mod_id.ok_or_else(|| self.err("missing field 'mod_id'"))?,
            min_version: min_version.ok_or_else(|| self.err("missing field 'min_version'"))?,
            optional: optional.ok_or_else(|| self.err("missing field 'optional'"))?,
        })
    }

    fn parse_entry(&mut self) -> Result<ModManifestLockfileEntry, ModManifestLockfileDeltaError> {
        let mut mod_id = None;
        let mut version = None;
        let mut load_order = None;
        let mut lock_level = None;
        let mut manifest_blake3_hex = None;
        let mut content_blake3_hex = None;
        let mut assets = None;
        let mut source = None;
        let mut compat = None;
        let mut dependencies = None;
        let mut tags = None;
        let mut metadata = None;

        self.parse_object(|p, key| match key {
            "mod_id" => {
                mod_id = Some(p.parse_mod_id()?);
                Ok(())
            }
            "version" => {
                version = Some(p.parse_semver()?);
                Ok(())
            }
            "load_order" => {
                load_order = Some(p.parse_u32()?);
                Ok(())
            }
            "lock_level" => {
                let raw = p.parse_string()?;
                lock_level =
                    Some(ModManifestLockLevel::from_str_strict(&raw).map_err(|e| p.err(e))?);
                Ok(())
            }
            "manifest_blake3_hex" => {
                manifest_blake3_hex = Some(p.parse_string()?);
                Ok(())
            }
            "content_blake3_hex" => {
                content_blake3_hex = Some(p.parse_string()?);
                Ok(())
            }
            "assets" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, path| {
                    let checksum = p2.parse_asset_checksum()?;
                    map.insert(path.to_owned(), checksum);
                    Ok(())
                })?;
                assets = Some(map);
                Ok(())
            }
            "source" => {
                source = Some(p.parse_source_record()?);
                Ok(())
            }
            "compat" => {
                compat = Some(p.parse_compat_constraint()?);
                Ok(())
            }
            "dependencies" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    list.push(p2.parse_dependency_ref()?);
                    Ok(())
                })?;
                dependencies = Some(list);
                Ok(())
            }
            "tags" => {
                let mut set = BTreeSet::new();
                p.parse_array(|p2| {
                    set.insert(p2.parse_string()?);
                    Ok(())
                })?;
                tags = Some(set);
                Ok(())
            }
            "metadata" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, k| {
                    let v = p2.parse_string()?;
                    map.insert(k.to_owned(), v);
                    Ok(())
                })?;
                metadata = Some(map);
                Ok(())
            }
            other => Err(p.err(format!("unknown ModManifestLockfileEntry field '{other}'"))),
        })?;

        Ok(ModManifestLockfileEntry {
            mod_id: mod_id.ok_or_else(|| self.err("missing field 'mod_id'"))?,
            version: version.ok_or_else(|| self.err("missing field 'version'"))?,
            load_order: load_order.ok_or_else(|| self.err("missing field 'load_order'"))?,
            lock_level: lock_level.ok_or_else(|| self.err("missing field 'lock_level'"))?,
            manifest_blake3_hex: manifest_blake3_hex
                .ok_or_else(|| self.err("missing field 'manifest_blake3_hex'"))?,
            content_blake3_hex: content_blake3_hex
                .ok_or_else(|| self.err("missing field 'content_blake3_hex'"))?,
            assets: assets.ok_or_else(|| self.err("missing field 'assets'"))?,
            source: source.ok_or_else(|| self.err("missing field 'source'"))?,
            compat: compat.ok_or_else(|| self.err("missing field 'compat'"))?,
            dependencies: dependencies.ok_or_else(|| self.err("missing field 'dependencies'"))?,
            tags: tags.ok_or_else(|| self.err("missing field 'tags'"))?,
            metadata: metadata.ok_or_else(|| self.err("missing field 'metadata'"))?,
        })
    }

    fn parse_opt_entry(
        &mut self,
    ) -> Result<Option<ModManifestLockfileEntry>, ModManifestLockfileDeltaError> {
        if self.try_consume_null()? {
            Ok(None)
        } else {
            Ok(Some(self.parse_entry()?))
        }
    }

    fn parse_snapshot(
        &mut self,
    ) -> Result<ModManifestLockfileSnapshot, ModManifestLockfileDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut revision = None;
        let mut engine_version = None;
        let mut entries = None;
        let mut protected_mod_ids = None;
        let mut snapshot_digest_blake3 = None;

        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "revision" => {
                revision = Some(p.parse_u64()?);
                Ok(())
            }
            "engine_version" => {
                engine_version = Some(p.parse_semver()?);
                Ok(())
            }
            "entries" => {
                let mut map = BTreeMap::new();
                p.parse_object(|p2, mod_key| {
                    let id = ModId::parse(mod_key.to_owned()).map_err(|e| p2.err(e))?;
                    let entry = p2.parse_entry()?;
                    map.insert(id, entry);
                    Ok(())
                })?;
                entries = Some(map);
                Ok(())
            }
            "protected_mod_ids" => {
                let mut set = BTreeSet::new();
                p.parse_array(|p2| {
                    set.insert(p2.parse_mod_id()?);
                    Ok(())
                })?;
                protected_mod_ids = Some(set);
                Ok(())
            }
            "snapshot_digest_blake3" => {
                snapshot_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModManifestLockfileSnapshot field '{other}'"
            ))),
        })?;

        Ok(ModManifestLockfileSnapshot {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            revision: revision.ok_or_else(|| self.err("missing field 'revision'"))?,
            engine_version: engine_version
                .ok_or_else(|| self.err("missing field 'engine_version'"))?,
            entries: entries.ok_or_else(|| self.err("missing field 'entries'"))?,
            protected_mod_ids: protected_mod_ids
                .ok_or_else(|| self.err("missing field 'protected_mod_ids'"))?,
            snapshot_digest_blake3: snapshot_digest_blake3
                .ok_or_else(|| self.err("missing field 'snapshot_digest_blake3'"))?,
        })
    }

    fn parse_stats(
        &mut self,
    ) -> Result<ModManifestLockfileDeltaStats, ModManifestLockfileDeltaError> {
        let mut entries_added = None;
        let mut entries_updated = None;
        let mut entries_removed = None;
        let mut protected_mods_added = None;
        let mut protected_mods_removed = None;
        let mut engine_version_changed = None;
        let mut total_operations = None;

        self.parse_object(|p, key| match key {
            "entries_added" => {
                entries_added = Some(p.parse_usize()?);
                Ok(())
            }
            "entries_updated" => {
                entries_updated = Some(p.parse_usize()?);
                Ok(())
            }
            "entries_removed" => {
                entries_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_mods_added" => {
                protected_mods_added = Some(p.parse_usize()?);
                Ok(())
            }
            "protected_mods_removed" => {
                protected_mods_removed = Some(p.parse_usize()?);
                Ok(())
            }
            "engine_version_changed" => {
                engine_version_changed = Some(p.parse_bool()?);
                Ok(())
            }
            "total_operations" => {
                total_operations = Some(p.parse_usize()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModManifestLockfileDeltaStats field '{other}'"
            ))),
        })?;

        Ok(ModManifestLockfileDeltaStats {
            entries_added: entries_added
                .ok_or_else(|| self.err("missing field 'entries_added'"))?,
            entries_updated: entries_updated
                .ok_or_else(|| self.err("missing field 'entries_updated'"))?,
            entries_removed: entries_removed
                .ok_or_else(|| self.err("missing field 'entries_removed'"))?,
            protected_mods_added: protected_mods_added
                .ok_or_else(|| self.err("missing field 'protected_mods_added'"))?,
            protected_mods_removed: protected_mods_removed
                .ok_or_else(|| self.err("missing field 'protected_mods_removed'"))?,
            engine_version_changed: engine_version_changed
                .ok_or_else(|| self.err("missing field 'engine_version_changed'"))?,
            total_operations: total_operations
                .ok_or_else(|| self.err("missing field 'total_operations'"))?,
        })
    }

    fn parse_patch(
        &mut self,
    ) -> Result<ModManifestLockfileDeltaPatch, ModManifestLockfileDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut base_revision = None;
        let mut target_revision = None;
        let mut base_digest_blake3 = None;
        let mut target_digest_blake3 = None;
        let mut engine_version_delta = None;
        let mut entry_deltas = None;
        let mut protected_mod_deltas = None;
        let mut stats = None;
        let mut payload_digest_blake3 = None;
        let mut patch_digest_blake3 = None;

        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "base_revision" => {
                base_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "target_revision" => {
                target_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "base_digest_blake3" => {
                base_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "target_digest_blake3" => {
                target_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "engine_version_delta" => {
                if p.try_consume_null()? {
                    engine_version_delta = Some(None);
                } else {
                    let mut before = None;
                    let mut after = None;
                    p.parse_object(|p2, k| match k {
                        "before" => {
                            before = Some(p2.parse_semver()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p2.parse_semver()?);
                            Ok(())
                        }
                        other => Err(p2.err(format!(
                            "unknown ModLockfileEngineVersionDelta field '{other}'"
                        ))),
                    })?;
                    engine_version_delta = Some(Some(ModLockfileEngineVersionDelta {
                        before: before.ok_or_else(|| p.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p.err("missing field 'after'"))?,
                    }));
                }
                Ok(())
            }
            "entry_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut mod_id = None;
                    let mut op = None;
                    let mut before = None;
                    let mut after = None;
                    p2.parse_object(|p3, k| match k {
                        "mod_id" => {
                            mod_id = Some(p3.parse_mod_id()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModManifestLockfileDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        "before" => {
                            before = Some(p3.parse_opt_entry()?);
                            Ok(())
                        }
                        "after" => {
                            after = Some(p3.parse_opt_entry()?);
                            Ok(())
                        }
                        other => Err(p3.err(format!(
                            "unknown ModManifestLockfileEntryDelta field '{other}'"
                        ))),
                    })?;
                    list.push(ModManifestLockfileEntryDelta {
                        mod_id: mod_id.ok_or_else(|| p2.err("missing field 'mod_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                        before: before.ok_or_else(|| p2.err("missing field 'before'"))?,
                        after: after.ok_or_else(|| p2.err("missing field 'after'"))?,
                    });
                    Ok(())
                })?;
                entry_deltas = Some(list);
                Ok(())
            }
            "protected_mod_deltas" => {
                let mut list = Vec::new();
                p.parse_array(|p2| {
                    let mut mod_id = None;
                    let mut op = None;
                    p2.parse_object(|p3, k| match k {
                        "mod_id" => {
                            mod_id = Some(p3.parse_mod_id()?);
                            Ok(())
                        }
                        "op" => {
                            let raw = p3.parse_string()?;
                            op = Some(
                                ModManifestLockfileDeltaOpKind::from_str_strict(&raw)
                                    .map_err(|e| p3.err(e))?,
                            );
                            Ok(())
                        }
                        other => Err(p3.err(format!(
                            "unknown ModLockfileProtectedModDelta field '{other}'"
                        ))),
                    })?;
                    list.push(ModLockfileProtectedModDelta {
                        mod_id: mod_id.ok_or_else(|| p2.err("missing field 'mod_id'"))?,
                        op: op.ok_or_else(|| p2.err("missing field 'op'"))?,
                    });
                    Ok(())
                })?;
                protected_mod_deltas = Some(list);
                Ok(())
            }
            "stats" => {
                stats = Some(p.parse_stats()?);
                Ok(())
            }
            "payload_digest_blake3" => {
                payload_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "patch_digest_blake3" => {
                patch_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModManifestLockfileDeltaPatch field '{other}'"
            ))),
        })?;

        Ok(ModManifestLockfileDeltaPatch {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            base_revision: base_revision
                .ok_or_else(|| self.err("missing field 'base_revision'"))?,
            target_revision: target_revision
                .ok_or_else(|| self.err("missing field 'target_revision'"))?,
            base_digest_blake3: base_digest_blake3
                .ok_or_else(|| self.err("missing field 'base_digest_blake3'"))?,
            target_digest_blake3: target_digest_blake3
                .ok_or_else(|| self.err("missing field 'target_digest_blake3'"))?,
            engine_version_delta: engine_version_delta
                .ok_or_else(|| self.err("missing field 'engine_version_delta'"))?,
            entry_deltas: entry_deltas.ok_or_else(|| self.err("missing field 'entry_deltas'"))?,
            protected_mod_deltas: protected_mod_deltas
                .ok_or_else(|| self.err("missing field 'protected_mod_deltas'"))?,
            stats: stats.ok_or_else(|| self.err("missing field 'stats'"))?,
            payload_digest_blake3: payload_digest_blake3
                .ok_or_else(|| self.err("missing field 'payload_digest_blake3'"))?,
            patch_digest_blake3: patch_digest_blake3
                .ok_or_else(|| self.err("missing field 'patch_digest_blake3'"))?,
        })
    }

    fn parse_rollback_plan(
        &mut self,
    ) -> Result<ModManifestLockfileDeltaRollbackPlan, ModManifestLockfileDeltaError> {
        let mut schema_version = None;
        let mut workspace_id = None;
        let mut from_revision = None;
        let mut to_revision = None;
        let mut expected_current_digest_blake3 = None;
        let mut restored_digest_blake3 = None;
        let mut inverse_patch = None;
        let mut rollback_digest_blake3 = None;

        self.parse_object(|p, key| match key {
            "schema_version" => {
                schema_version = Some(p.parse_u32()?);
                Ok(())
            }
            "workspace_id" => {
                workspace_id = Some(p.parse_string()?);
                Ok(())
            }
            "from_revision" => {
                from_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "to_revision" => {
                to_revision = Some(p.parse_u64()?);
                Ok(())
            }
            "expected_current_digest_blake3" => {
                expected_current_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "restored_digest_blake3" => {
                restored_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            "inverse_patch" => {
                inverse_patch = Some(p.parse_patch()?);
                Ok(())
            }
            "rollback_digest_blake3" => {
                rollback_digest_blake3 = Some(p.parse_hex32()?);
                Ok(())
            }
            other => Err(p.err(format!(
                "unknown ModManifestLockfileDeltaRollbackPlan field '{other}'"
            ))),
        })?;

        Ok(ModManifestLockfileDeltaRollbackPlan {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field 'schema_version'"))?,
            workspace_id: workspace_id.ok_or_else(|| self.err("missing field 'workspace_id'"))?,
            from_revision: from_revision
                .ok_or_else(|| self.err("missing field 'from_revision'"))?,
            to_revision: to_revision.ok_or_else(|| self.err("missing field 'to_revision'"))?,
            expected_current_digest_blake3: expected_current_digest_blake3
                .ok_or_else(|| self.err("missing field 'expected_current_digest_blake3'"))?,
            restored_digest_blake3: restored_digest_blake3
                .ok_or_else(|| self.err("missing field 'restored_digest_blake3'"))?,
            inverse_patch: inverse_patch
                .ok_or_else(|| self.err("missing field 'inverse_patch'"))?,
            rollback_digest_blake3: rollback_digest_blake3
                .ok_or_else(|| self.err("missing field 'rollback_digest_blake3'"))?,
        })
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_from_seed(seed: &str) -> String {
        encode_hex32(blake3::hash(seed.as_bytes()).as_bytes())
    }

    fn make_entry(
        id: &str,
        ver: (u32, u32, u32),
        load_order: u32,
        lock_level: ModManifestLockLevel,
    ) -> ModManifestLockfileEntry {
        let mut assets = BTreeMap::new();
        assets.insert(
            format!("textures/{id}_albedo.png"),
            ModLockfileAssetChecksum::from_bytes(format!("pixel:{id}:{ver:?}").as_bytes()),
        );
        ModManifestLockfileEntry {
            mod_id: ModId::parse(id.to_owned()).expect("valid mod id"),
            version: ModSemVer::new(ver.0, ver.1, ver.2),
            load_order,
            lock_level,
            manifest_blake3_hex: hex_from_seed(&format!("manifest:{id}:{ver:?}")),
            content_blake3_hex: hex_from_seed(&format!("content:{id}:{ver:?}")),
            assets,
            source: ModLockfileSourceRecord {
                source_kind: ModLockfileSourceKind::OfficialRegistry,
                source_uri: format!("https://mods.unbound.dev/pkg/{id}"),
                signature_status: ModLockfileSignatureStatus::TrustedSignature,
                signer_fingerprint_hex: Some(hex_from_seed("signer-official")),
                signature_blake3_hex: Some(hex_from_seed(&format!("sig:{id}:{ver:?}"))),
            },
            compat: ModLockfileCompatConstraint {
                min_engine_version: ModSemVer::new(0, 1, 0),
                max_engine_version: Some(ModSemVer::new(2, 0, 0)),
            },
            dependencies: Vec::new(),
            tags: BTreeSet::from(["core".to_owned()]),
            metadata: BTreeMap::from([("channel".to_owned(), "stable".to_owned())]),
        }
    }

    #[test]
    fn plan_apply_rollback_and_idempotent_replay() {
        let core = make_entry("core-lib", (1, 0, 0), 0, ModManifestLockLevel::Protected);
        let ui = make_entry("ui-pack", (1, 2, 0), 1, ModManifestLockLevel::Standard);

        let base = ModManifestLockfileSnapshot::builder("ws-unit-01", 1, ModSemVer::new(0, 5, 0))
            .with_entry(core.clone())
            .with_entry(ui.clone())
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("build base");

        let mut ui_v2 = make_entry("ui-pack", (1, 3, 0), 1, ModManifestLockLevel::Standard);
        ui_v2.dependencies.push(ModLockfileDependencyRef {
            mod_id: core.mod_id.clone(),
            min_version: ModSemVer::new(1, 0, 0),
            optional: false,
        });
        let audio = make_entry("audio-hd", (0, 9, 0), 2, ModManifestLockLevel::Advisory);

        let target = ModManifestLockfileSnapshot::builder("ws-unit-01", 2, ModSemVer::new(0, 5, 0))
            .with_entry(core.clone())
            .with_entry(ui_v2)
            .with_entry(audio)
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("build target");

        let (patch, rollback) =
            plan_mod_manifest_lockfile_delta_with_rollback(&base, &target).expect("plan");
        assert_eq!(patch.stats.entries_added, 1);
        assert_eq!(patch.stats.entries_updated, 1);
        assert_eq!(patch.stats.entries_removed, 0);

        let mut working = base.clone();
        let outcome = apply_mod_manifest_lockfile_delta(&mut working, &patch).expect("apply");
        assert!(!outcome.idempotent_replay);
        assert_eq!(working, target);

        // Idempotent replay succeeds as no-op.
        let replay = apply_mod_manifest_lockfile_delta(&mut working, &patch).expect("replay");
        assert!(replay.idempotent_replay);
        assert_eq!(working, target);

        // Reversible rollback restores exact base snapshot.
        let rb_outcome =
            apply_mod_manifest_lockfile_delta_rollback(&mut working, &rollback).expect("rollback");
        assert!(!rb_outcome.idempotent_replay);
        assert_eq!(working, base);
    }

    #[test]
    fn rejects_protected_downgrade_and_removal_without_approval_zero_side_effects() {
        let core = make_entry("core-lib", (1, 0, 0), 0, ModManifestLockLevel::Protected);
        let base = ModManifestLockfileSnapshot::builder("ws-unit-02", 1, ModSemVer::new(0, 5, 0))
            .with_entry(core.clone())
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("base");

        let mut downgraded = core.clone();
        downgraded.lock_level = ModManifestLockLevel::Standard;
        let target = ModManifestLockfileSnapshot::builder("ws-unit-02", 2, ModSemVer::new(0, 5, 0))
            .with_entry(downgraded)
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("target");

        let patch = plan_mod_manifest_lockfile_delta(&base, &target).expect("plan");

        let mut working = base.clone();
        let err = apply_mod_manifest_lockfile_delta(&mut working, &patch)
            .expect_err("must reject unauthorized downgrade");
        assert_eq!(working, base, "rejected merge must have zero side effects");
        match err {
            ModManifestLockfileDeltaError::PreflightRejected { report } => {
                assert!(report.diagnostics.iter().any(|d| {
                    d.code == ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryDowngradeDenied
                }));
            }
            other => panic!("unexpected error: {other}"),
        }

        // With explicit valid approval token, merge succeeds.
        let opts = ModManifestLockfileDeltaPreflightOptions::default()
            .with_approval_token("APPROVE-SEC-2026-001");
        let outcome = apply_mod_manifest_lockfile_delta_with_options(&mut working, &patch, &opts)
            .expect("approved merge");
        assert_eq!(outcome.new_revision, 2);
        assert_eq!(working, target);
    }

    #[test]
    fn detects_dual_layer_digest_tampering_and_strict_json_rejection() {
        let base = ModManifestLockfileSnapshot::builder("ws-unit-03", 1, ModSemVer::new(0, 5, 0))
            .with_entry(make_entry(
                "mod-a",
                (1, 0, 0),
                0,
                ModManifestLockLevel::Standard,
            ))
            .build()
            .expect("base");

        let target = ModManifestLockfileSnapshot::builder("ws-unit-03", 2, ModSemVer::new(0, 5, 0))
            .with_entry(make_entry(
                "mod-a",
                (1, 1, 0),
                0,
                ModManifestLockLevel::Standard,
            ))
            .build()
            .expect("target");

        let mut patch = plan_mod_manifest_lockfile_delta(&base, &target).expect("plan");

        // RON & JSON round-trip with buffer reuse.
        let mut buf = String::from("stale-buffer-content");
        patch.to_canonical_ron_into(&mut buf).expect("ron");
        assert!(buf.ends_with('\n') && !buf.contains('\r'));
        let ron_rt = ModManifestLockfileDeltaPatch::from_ron_str(&buf).expect("ron rt");
        assert_eq!(ron_rt, patch);

        patch.to_deterministic_json_into(&mut buf).expect("json");
        assert!(buf.ends_with('\n'));
        let json_rt = ModManifestLockfileDeltaPatch::from_json_str(&buf).expect("json rt");
        assert_eq!(json_rt, patch);

        // Strict JSON rejects unknown field, duplicate key, and float.
        let unknown_field =
            buf.replace("\"workspace_id\":", "\"extra_unknown\":1,\"workspace_id\":");
        assert!(ModManifestLockfileDeltaPatch::from_json_str(&unknown_field).is_err());

        let dup_key = buf.replace(
            "\"base_revision\":1,",
            "\"base_revision\":1,\"base_revision\":1,",
        );
        assert!(ModManifestLockfileDeltaPatch::from_json_str(&dup_key).is_err());

        let float_rev = buf.replace("\"base_revision\":1,", "\"base_revision\":1.0,");
        assert!(ModManifestLockfileDeltaPatch::from_json_str(&float_rev).is_err());

        // Tamper inner payload digest.
        patch.payload_digest_blake3[0] ^= 0xff;
        let report = preflight_mod_manifest_lockfile_delta(&base, &patch);
        assert!(!report.passed);
        assert!(
            report.diagnostics.iter().any(|d| {
                d.code == ModManifestLockfileDeltaDiagnosticCode::PayloadDigestTampered
            })
        );
    }

    #[test]
    fn detects_concurrent_patch_conflicts() {
        let base = ModManifestLockfileSnapshot::builder("ws-unit-04", 1, ModSemVer::new(0, 5, 0))
            .with_entry(make_entry(
                "shared-mod",
                (1, 0, 0),
                0,
                ModManifestLockLevel::Standard,
            ))
            .build()
            .expect("base");

        let left_target =
            ModManifestLockfileSnapshot::builder("ws-unit-04", 2, ModSemVer::new(0, 5, 0))
                .with_entry(make_entry(
                    "shared-mod",
                    (1, 1, 0),
                    0,
                    ModManifestLockLevel::Standard,
                ))
                .build()
                .expect("left");

        let right_target =
            ModManifestLockfileSnapshot::builder("ws-unit-04", 2, ModSemVer::new(0, 5, 0))
                .with_entry(make_entry(
                    "shared-mod",
                    (1, 2, 0),
                    0,
                    ModManifestLockLevel::Standard,
                ))
                .build()
                .expect("right");

        let left_patch = plan_mod_manifest_lockfile_delta(&base, &left_target).expect("left patch");
        let right_patch =
            plan_mod_manifest_lockfile_delta(&base, &right_target).expect("right patch");
        let conflict =
            detect_mod_manifest_lockfile_patch_conflicts(&left_patch, &right_patch).expect("cmp");
        assert!(conflict.has_conflicts);
        assert!(conflict.conflicts.iter().any(|c| {
            c.kind == ModManifestLockfileConflictKind::EntryConcurrentMutation
                && c.subject == "shared-mod"
        }));
    }
}
