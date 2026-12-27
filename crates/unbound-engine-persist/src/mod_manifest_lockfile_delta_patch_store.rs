use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::{Builder, NamedTempFile};

use crate::canonical_ron::{canonical_pretty_config, validate_ron_text_safety};
use crate::envelope::{DEFAULT_MAX_NESTING_DEPTH, encode_hex};
use crate::error::PersistError;
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id, validate_mod_version};

pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_STORE_DIR_NAME: &str =
    "mod_manifest_lockfile_delta_patches";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_manifest_lockfile_delta_patch.ron";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ENTRIES: usize = 512;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD: usize = 4096;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD: usize = 128;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN: usize = 512;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_baseline.v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.payload.v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.snapshot.v1\0";
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_manifest_lockfile_delta_patch.diff.v1\0";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_ASSET_PATH_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaLockLevel {
    Advisory,
    Standard,
    Pinned,
    Protected,
}

impl ModManifestLockfileDeltaLockLevel {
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Advisory" => Some(Self::Advisory),
            "Standard" => Some(Self::Standard),
            "Pinned" => Some(Self::Pinned),
            "Protected" => Some(Self::Protected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaSourceKind {
    OfficialRegistry,
    SignedArchive,
    LocalWorkspace,
    MirrorRegistry,
}

impl ModManifestLockfileDeltaSourceKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialRegistry => "OfficialRegistry",
            Self::SignedArchive => "SignedArchive",
            Self::LocalWorkspace => "LocalWorkspace",
            Self::MirrorRegistry => "MirrorRegistry",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "OfficialRegistry" => Some(Self::OfficialRegistry),
            "SignedArchive" => Some(Self::SignedArchive),
            "LocalWorkspace" => Some(Self::LocalWorkspace),
            "MirrorRegistry" => Some(Self::MirrorRegistry),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaSignatureStatus {
    Unsigned,
    TrustedSignature,
    PinnedKeySignature,
    Revoked,
}

impl ModManifestLockfileDeltaSignatureStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "Unsigned",
            Self::TrustedSignature => "TrustedSignature",
            Self::PinnedKeySignature => "PinnedKeySignature",
            Self::Revoked => "Revoked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Unsigned" => Some(Self::Unsigned),
            "TrustedSignature" => Some(Self::TrustedSignature),
            "PinnedKeySignature" => Some(Self::PinnedKeySignature),
            "Revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaAssetChecksum {
    pub byte_len: u64,
    pub content_blake3_hex: String,
}

impl ModManifestLockfileDeltaAssetChecksum {
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let digest = blake3::hash(bytes);
        Self {
            byte_len: bytes.len() as u64,
            content_blake3_hex: encode_hex(digest.as_bytes()),
        }
    }

    #[must_use]
    pub fn from_hex(byte_len: u64, content_blake3_hex: impl Into<String>) -> Self {
        Self {
            byte_len,
            content_blake3_hex: content_blake3_hex.into(),
        }
    }

    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_digest_hex("asset.content_blake3_hex", &self.content_blake3_hex)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaSourceRecord {
    pub source_kind: ModManifestLockfileDeltaSourceKind,
    pub source_uri: String,
    pub signature_status: ModManifestLockfileDeltaSignatureStatus,
    pub signer_fingerprint_hex: Option<String>,
    pub signature_blake3_hex: Option<String>,
}

impl ModManifestLockfileDeltaSourceRecord {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_source_uri(&self.source_uri)?;
        if let Some(fp) = &self.signer_fingerprint_hex {
            validate_digest_hex("source.signer_fingerprint_hex", fp)?;
        }
        if let Some(sig) = &self.signature_blake3_hex {
            validate_digest_hex("source.signature_blake3_hex", sig)?;
        }
        if matches!(
            self.signature_status,
            ModManifestLockfileDeltaSignatureStatus::TrustedSignature
                | ModManifestLockfileDeltaSignatureStatus::PinnedKeySignature
        ) && (self.signer_fingerprint_hex.is_none() || self.signature_blake3_hex.is_none())
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "entry.source",
                reason: String::from(
                    "signed source requires both signer_fingerprint_hex and signature_blake3_hex",
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaCompatConstraint {
    pub min_engine_version: String,
    pub max_engine_version: Option<String>,
}

impl ModManifestLockfileDeltaCompatConstraint {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        let min_v = parse_semver_triple("compat.min_engine_version", &self.min_engine_version)?;
        if let Some(max_raw) = &self.max_engine_version {
            let max_v = parse_semver_triple("compat.max_engine_version", max_raw)?;
            if min_v > max_v {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "entry.compat",
                    reason: format!(
                        "min_engine_version {} exceeds max_engine_version {}",
                        self.min_engine_version, max_raw
                    ),
                });
            }
        }
        Ok(())
    }

    pub fn supports(
        &self,
        engine_version: &str,
    ) -> Result<bool, ModManifestLockfileDeltaPatchStoreError> {
        let eng = parse_semver_triple("engine_version", engine_version)?;
        let min_v = parse_semver_triple("compat.min_engine_version", &self.min_engine_version)?;
        if eng < min_v {
            return Ok(false);
        }
        if let Some(max_raw) = &self.max_engine_version {
            let max_v = parse_semver_triple("compat.max_engine_version", max_raw)?;
            if eng > max_v {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaDependencyRef {
    pub mod_id: String,
    pub min_version: String,
    pub optional: bool,
}

impl ModManifestLockfileDeltaDependencyRef {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "dependency.mod_id",
                reason: err.to_string(),
            }
        })?;
        parse_semver_triple("dependency.min_version", &self.min_version)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaEntryRecord {
    pub mod_id: String,
    pub version: String,
    pub load_order: u32,
    pub lock_level: ModManifestLockfileDeltaLockLevel,
    pub manifest_blake3_hex: String,
    pub content_blake3_hex: String,
    pub assets: BTreeMap<String, ModManifestLockfileDeltaAssetChecksum>,
    pub source: ModManifestLockfileDeltaSourceRecord,
    pub compat: ModManifestLockfileDeltaCompatConstraint,
    pub dependencies: Vec<ModManifestLockfileDeltaDependencyRef>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModManifestLockfileDeltaEntryRecord {
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        mod_id: impl Into<String>,
        version: impl Into<String>,
        load_order: u32,
        lock_level: ModManifestLockfileDeltaLockLevel,
        manifest_blake3_hex: impl Into<String>,
        content_blake3_hex: impl Into<String>,
        source: ModManifestLockfileDeltaSourceRecord,
        compat: ModManifestLockfileDeltaCompatConstraint,
    ) -> Result<Self, ModManifestLockfileDeltaPatchStoreError> {
        let record = Self {
            mod_id: mod_id.into(),
            version: version.into(),
            load_order,
            lock_level,
            manifest_blake3_hex: manifest_blake3_hex.into(),
            content_blake3_hex: content_blake3_hex.into(),
            assets: BTreeMap::new(),
            source,
            compat,
            dependencies: Vec::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
        };
        record.validate()?;
        Ok(record)
    }

    #[must_use]
    pub fn with_asset(
        mut self,
        virtual_path: impl Into<String>,
        checksum: ModManifestLockfileDeltaAssetChecksum,
    ) -> Self {
        self.assets.insert(virtual_path.into(), checksum);
        self
    }

    #[must_use]
    pub fn with_dependency(mut self, dep: ModManifestLockfileDeltaDependencyRef) -> Self {
        self.dependencies.push(dep);
        self
    }

    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tags.insert(tag.into());
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "entry.mod_id",
                reason: err.to_string(),
            }
        })?;
        parse_semver_triple("entry.version", &self.version)?;
        validate_digest_hex("entry.manifest_blake3_hex", &self.manifest_blake3_hex)?;
        validate_digest_hex("entry.content_blake3_hex", &self.content_blake3_hex)?;

        if self.assets.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field: "entry.assets",
                actual: self.assets.len(),
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ASSETS_PER_MOD,
            });
        }
        for (path, asset) in &self.assets {
            validate_asset_virtual_path(path)?;
            asset.validate()?;
        }

        self.source.validate()?;
        self.compat.validate()?;

        if self.dependencies.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field: "entry.dependencies",
                actual: self.dependencies.len(),
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DEPS_PER_MOD,
            });
        }
        let mut seen_deps = BTreeSet::new();
        for dep in &self.dependencies {
            dep.validate()?;
            if dep.mod_id == self.mod_id {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "entry.dependencies",
                    reason: format!("mod {:?} cannot depend on itself", self.mod_id),
                });
            }
            if !seen_deps.insert(dep.mod_id.clone()) {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "entry.dependencies",
                    reason: format!(
                        "mod {:?} has duplicate dependency {:?}",
                        self.mod_id, dep.mod_id
                    ),
                });
            }
        }

        validate_tags("entry.tags", &self.tags)?;
        validate_metadata_map("entry.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileBaselineSnapshot {
    pub workspace_id: String,
    pub revision: u64,
    pub engine_version: String,
    pub entries: BTreeMap<String, ModManifestLockfileDeltaEntryRecord>,
    pub protected_mod_ids: BTreeSet<String>,
}

impl ModManifestLockfileBaselineSnapshot {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        self.validate_with_closure(true)
    }

    pub fn validate_with_closure(
        &self,
        strict_dependency_closure: bool,
    ) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        parse_semver_triple("engine_version", &self.engine_version)?;

        if self.entries.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ENTRIES {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field: "entries",
                actual: self.entries.len(),
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ENTRIES,
            });
        }
        for (key, entry) in &self.entries {
            if key != &entry.mod_id {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "entries",
                    reason: format!(
                        "map key {key:?} does not match entry.mod_id {:?}",
                        entry.mod_id
                    ),
                });
            }
            entry.validate()?;
            if !entry.compat.supports(&self.engine_version)? {
                return Err(ModManifestLockfileDeltaPatchStoreError::CompatViolation {
                    mod_id: entry.mod_id.clone(),
                    reason: format!(
                        "incompatible with engine_version {} (min={}, max={:?})",
                        self.engine_version,
                        entry.compat.min_engine_version,
                        entry.compat.max_engine_version
                    ),
                });
            }
        }
        if strict_dependency_closure {
            for entry in self.entries.values() {
                for dep in &entry.dependencies {
                    match self.entries.get(&dep.mod_id) {
                        Some(target) => {
                            let target_ver = parse_semver_triple("entry.version", &target.version)?;
                            let req_ver =
                                parse_semver_triple("dependency.min_version", &dep.min_version)?;
                            if target_ver < req_ver {
                                return Err(
                                    ModManifestLockfileDeltaPatchStoreError::DanglingDependency {
                                        mod_id: entry.mod_id.clone(),
                                        dependency_id: dep.mod_id.clone(),
                                        reason: format!(
                                            "requires >= {}, locked version is {}",
                                            dep.min_version, target.version
                                        ),
                                    },
                                );
                            }
                        }
                        None if !dep.optional => {
                            return Err(
                                ModManifestLockfileDeltaPatchStoreError::DanglingDependency {
                                    mod_id: entry.mod_id.clone(),
                                    dependency_id: dep.mod_id.clone(),
                                    reason: String::from("required dependency is absent"),
                                },
                            );
                        }
                        None => {}
                    }
                }
            }
        }
        for mod_id in &self.protected_mod_ids {
            validate_mod_id(mod_id).map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "protected_mod_ids",
                    reason: err.to_string(),
                }
            })?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModManifestLockfileBaselineSnapshot::compute_digest_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_mod_protected_or_pinned(&self, mod_id: &str) -> bool {
        self.protected_mod_ids.contains(mod_id)
            || self
                .entries
                .get(mod_id)
                .is_some_and(|e| e.lock_level.is_protected_or_pinned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaEngineVersionChange {
    pub before: String,
    pub after: String,
}

impl ModManifestLockfileDeltaEngineVersionChange {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        parse_semver_triple("engine_version_delta.before", &self.before)?;
        parse_semver_triple("engine_version_delta.after", &self.after)?;
        if self.before == self.after {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "engine_version_delta",
                reason: String::from("before and after engine_version must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaEntryChange {
    pub mod_id: String,
    pub kind: ModManifestLockfileDeltaOpKind,
    pub before: Option<ModManifestLockfileDeltaEntryRecord>,
    pub after: Option<ModManifestLockfileDeltaEntryRecord>,
}

impl ModManifestLockfileDeltaEntryChange {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "entry_delta.mod_id",
                reason: err.to_string(),
            }
        })?;
        match self.kind {
            ModManifestLockfileDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.before",
                        reason: String::from("Add entry delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.after",
                        reason: String::from("Add entry delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.mod_id != self.mod_id {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.after",
                        reason: format!(
                            "after.mod_id {:?} does not match {:?}",
                            after.mod_id, self.mod_id
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.before",
                        reason: String::from("Update entry delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.after",
                        reason: String::from("Update entry delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.mod_id != self.mod_id || after.mod_id != self.mod_id {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta",
                        reason: format!(
                            "before/after mod_id must match delta key {:?}",
                            self.mod_id
                        ),
                    });
                }
                if before == after {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta",
                        reason: format!(
                            "Update entry delta for {:?} has identical before and after",
                            self.mod_id
                        ),
                    });
                }
            }
            ModManifestLockfileDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.before",
                        reason: String::from("Remove entry delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.after",
                        reason: String::from("Remove entry delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.mod_id != self.mod_id {
                    return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                        field: "entry_delta.before",
                        reason: format!(
                            "before.mod_id {:?} does not match {:?}",
                            before.mod_id, self.mod_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaProtectedModOpKind {
    Add,
    Remove,
}

impl ModManifestLockfileDeltaProtectedModOpKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaProtectedModChange {
    pub mod_id: String,
    pub kind: ModManifestLockfileDeltaProtectedModOpKind,
}

impl ModManifestLockfileDeltaProtectedModChange {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field: "protected_mod_delta.mod_id",
                reason: err.to_string(),
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModManifestLockfileDeltaPreflightVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModManifestLockfileDeltaAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaAuditFinding {
    pub code: String,
    pub severity: ModManifestLockfileDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModManifestLockfileDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPreflightAudit {
    pub verdict: ModManifestLockfileDeltaPreflightVerdict,
    pub findings: Vec<ModManifestLockfileDeltaAuditFinding>,
}

impl ModManifestLockfileDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        if self.findings.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaApprovalOptions {
    pub allow_protected_downgrade_or_removal: bool,
    pub approved_protected_mod_ids: BTreeSet<String>,
    pub allow_protected_mod_set_removal: bool,
    pub approval_token: Option<String>,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
    pub strict_dependency_closure: bool,
}

impl Default for ModManifestLockfileDeltaApprovalOptions {
    fn default() -> Self {
        Self {
            allow_protected_downgrade_or_removal: false,
            approved_protected_mod_ids: BTreeSet::new(),
            allow_protected_mod_set_removal: false,
            approval_token: None,
            allow_revision_regression: false,
            allow_noop_patch: false,
            strict_dependency_closure: true,
        }
    }
}

impl ModManifestLockfileDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_downgrade_or_removal = true;
        self.allow_protected_mod_set_removal = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_protected_downgrade_or_removal: true,
            approved_protected_mod_ids: BTreeSet::new(),
            allow_protected_mod_set_removal: true,
            approval_token: Some(String::from("approval-all-authorized")),
            allow_revision_regression: true,
            allow_noop_patch: true,
            strict_dependency_closure: true,
        }
    }

    fn validate_token_if_required(&self) -> Result<bool, ModManifestLockfileDeltaPatchStoreError> {
        let global_flag =
            self.allow_protected_downgrade_or_removal || self.allow_protected_mod_set_removal;
        match &self.approval_token {
            Some(token) => {
                validate_mod_manifest_lockfile_approval_token(token).map_err(|err| {
                    ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                        code: "INVALID_APPROVAL_TOKEN",
                        target: String::from("approval_token"),
                        reason: err.to_string(),
                    }
                })?;
                Ok(true)
            }
            None if global_flag => Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason: String::from(
                    "global protected override requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            }),
            None => Ok(false),
        }
    }

    fn is_protected_mod_approved(&self, mod_id: &str, token_valid: bool) -> bool {
        (self.allow_protected_downgrade_or_removal && token_valid)
            || self.approved_protected_mod_ids.contains(mod_id)
    }

    fn is_protected_set_removal_approved(&self, mod_id: &str, token_valid: bool) -> bool {
        (self.allow_protected_mod_set_removal && token_valid)
            || self.approved_protected_mod_ids.contains(mod_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchStats {
    pub engine_version_changed: bool,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_delta: Option<ModManifestLockfileDeltaEngineVersionChange>,
    pub entry_deltas: BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    pub protected_mod_deltas: BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct PayloadDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    engine_version_delta: &'a Option<ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &'a BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &'a BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
}

#[derive(Serialize)]
struct SnapshotDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    previous_snapshot_blake3_hex: &'a Option<String>,
    author: &'a str,
    reason: &'a str,
    engine_version_delta: &'a Option<ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &'a BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &'a BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a ModManifestLockfileDeltaPatchStats,
    preflight_audit: &'a ModManifestLockfileDeltaPreflightAudit,
    payload_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_delta: Option<ModManifestLockfileDeltaEngineVersionChange>,
    pub entry_deltas: BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    pub protected_mod_deltas: BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModManifestLockfileDeltaPatchStats,
    pub preflight_audit: ModManifestLockfileDeltaPreflightAudit,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
}

impl ModManifestLockfileDeltaPatchSnapshot {
    pub fn build(
        params: ModManifestLockfileDeltaPatchBuildParams,
    ) -> Result<Self, ModManifestLockfileDeltaPatchStoreError> {
        let stats = compute_stats(
            params.engine_version_delta.as_ref(),
            &params.entry_deltas,
            &params.protected_mod_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            params.engine_version_delta.as_ref(),
            &params.entry_deltas,
            &params.protected_mod_deltas,
        );
        let mut snapshot = Self {
            schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: params.previous_snapshot_blake3_hex,
            author: params.author,
            reason: params.reason,
            engine_version_delta: params.engine_version_delta,
            entry_deltas: params.entry_deltas,
            protected_mod_deltas: params.protected_mod_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            payload_blake3_hex: String::new(),
            content_blake3_hex: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.payload_blake3_hex = snapshot.compute_payload_blake3_hex()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        Ok(snapshot)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        previous_snapshot_blake3_hex: Option<String>,
        base: &ModManifestLockfileBaselineSnapshot,
        target: &ModManifestLockfileBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, ModManifestLockfileDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(ModManifestLockfileDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let engine_version_delta = if base.engine_version != target.engine_version {
            Some(ModManifestLockfileDeltaEngineVersionChange {
                before: base.engine_version.clone(),
                after: target.engine_version.clone(),
            })
        } else {
            None
        };

        let mut entry_deltas = BTreeMap::new();
        let mut all_mod_ids = BTreeSet::new();
        for id in base.entries.keys() {
            all_mod_ids.insert(id.clone());
        }
        for id in target.entries.keys() {
            all_mod_ids.insert(id.clone());
        }
        for mod_id in all_mod_ids {
            match (base.entries.get(&mod_id), target.entries.get(&mod_id)) {
                (None, Some(after)) => {
                    entry_deltas.insert(
                        mod_id.clone(),
                        ModManifestLockfileDeltaEntryChange {
                            mod_id,
                            kind: ModManifestLockfileDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    entry_deltas.insert(
                        mod_id.clone(),
                        ModManifestLockfileDeltaEntryChange {
                            mod_id,
                            kind: ModManifestLockfileDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    entry_deltas.insert(
                        mod_id.clone(),
                        ModManifestLockfileDeltaEntryChange {
                            mod_id,
                            kind: ModManifestLockfileDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut protected_mod_deltas = BTreeMap::new();
        for mod_id in target.protected_mod_ids.difference(&base.protected_mod_ids) {
            protected_mod_deltas.insert(
                mod_id.clone(),
                ModManifestLockfileDeltaProtectedModChange {
                    mod_id: mod_id.clone(),
                    kind: ModManifestLockfileDeltaProtectedModOpKind::Add,
                },
            );
        }
        for mod_id in base.protected_mod_ids.difference(&target.protected_mod_ids) {
            protected_mod_deltas.insert(
                mod_id.clone(),
                ModManifestLockfileDeltaProtectedModChange {
                    mod_id: mod_id.clone(),
                    kind: ModManifestLockfileDeltaProtectedModOpKind::Remove,
                },
            );
        }

        Self::build(ModManifestLockfileDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            previous_snapshot_blake3_hex,
            author: author.into(),
            reason: reason.into(),
            engine_version_delta,
            entry_deltas,
            protected_mod_deltas,
            approval_notes,
        })
    }

    pub fn compute_payload_blake3_hex(
        &self,
    ) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = PayloadDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            engine_version_delta: &self.engine_version_delta,
            entry_deltas: &self.entry_deltas,
            protected_mod_deltas: &self.protected_mod_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModManifestLockfileDeltaPatchSnapshot::compute_payload_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PAYLOAD_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_content_blake3_hex(
        &self,
    ) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        let view = SnapshotDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            previous_snapshot_blake3_hex: &self.previous_snapshot_blake3_hex,
            author: &self.author,
            reason: &self.reason,
            engine_version_delta: &self.engine_version_delta,
            entry_deltas: &self.entry_deltas,
            protected_mod_deltas: &self.protected_mod_deltas,
            approval_notes: &self.approval_notes,
            stats: &self.stats,
            preflight_audit: &self.preflight_audit,
            payload_blake3_hex: &self.payload_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModManifestLockfileDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SNAPSHOT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("payload_blake3_hex", &self.payload_blake3_hex)?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;

        let expected_stats = compute_stats(
            self.engine_version_delta.as_ref(),
            &self.entry_deltas,
            &self.protected_mod_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_payload = self.compute_payload_blake3_hex()?;
        if actual_payload != self.payload_blake3_hex {
            return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} payload_blake3_hex", self.patch_id),
                expected: self.payload_blake3_hex.clone(),
                actual: actual_payload,
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        if self.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_mod_manifest_lockfile_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "target_revision",
                value: self.target_revision,
            });
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.previous_snapshot_blake3_hex {
            validate_digest_hex("previous_snapshot_blake3_hex", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if let Some(ev) = &self.engine_version_delta {
            ev.validate()?;
        }
        let total_deltas = self.entry_deltas.len()
            + self.protected_mod_deltas.len()
            + usize::from(self.engine_version_delta.is_some());
        if total_deltas > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_DELTAS,
            });
        }
        for (key, change) in &self.entry_deltas {
            if key != &change.mod_id {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "entry_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.mod_id {:?}",
                        change.mod_id
                    ),
                });
            }
            change.validate()?;
        }
        for (key, change) in &self.protected_mod_deltas {
            if key != &change.mod_id {
                return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                    field: "protected_mod_deltas",
                    reason: format!(
                        "map key {key:?} does not match change.mod_id {:?}",
                        change.mod_id
                    ),
                });
            }
            change.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &ModManifestLockfileBaselineSnapshot,
        options: &ModManifestLockfileDeltaApprovalOptions,
    ) -> Result<ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaPatchStoreError> {
        self.validate()?;
        base.validate_with_closure(options.strict_dependency_closure)?;

        if self.workspace_id != base.workspace_id {
            return Err(ModManifestLockfileDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::BaselineDigestMismatch {
                    expected: self.base_snapshot_blake3_hex.clone(),
                    actual: actual_base_digest,
                },
            );
        }

        let token_valid = options.validate_token_if_required()?;

        // Build candidate cleanly on a clone so rejected paths have zero side effects.
        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(ev) = &self.engine_version_delta {
            if next.engine_version != ev.before {
                return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                    target: String::from("engine_version"),
                    reason: format!(
                        "expected base engine_version {}, found {}",
                        ev.before, next.engine_version
                    ),
                });
            }
            next.engine_version = ev.after.clone();
        }

        for (mod_id, change) in &self.entry_deltas {
            let in_protected_set = base.protected_mod_ids.contains(mod_id);
            match change.kind {
                ModManifestLockfileDeltaOpKind::Add => {
                    if next.entries.contains_key(mod_id) {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("cannot Add lockfile entry that already exists"),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("missing after record in Add entry delta"),
                        });
                    };
                    next.entries.insert(mod_id.clone(), after.clone());
                }
                ModManifestLockfileDeltaOpKind::Update => {
                    let Some(existing) = next.entries.get(mod_id) else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("cannot Update non-existent lockfile entry"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("missing before record in Update entry delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from(
                                "existing lockfile entry does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &change.after else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("missing after record in Update entry delta"),
                        });
                    };
                    let is_downgrade =
                        after.lock_level.security_rank() < existing.lock_level.security_rank();
                    let touches_protected =
                        existing.lock_level.is_protected_or_pinned() || in_protected_set;
                    if touches_protected
                        && is_downgrade
                        && !options.is_protected_mod_approved(mod_id, token_valid)
                    {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_ENTRY_DOWNGRADE_BLOCKED",
                            target: mod_id.clone(),
                            reason: format!(
                                "unauthorized lock_level downgrade on protected/pinned mod {mod_id:?} ({} -> {})",
                                existing.lock_level.as_str(),
                                after.lock_level.as_str()
                            ),
                        });
                    }
                    next.entries.insert(mod_id.clone(), after.clone());
                }
                ModManifestLockfileDeltaOpKind::Remove => {
                    let Some(existing) = next.entries.get(mod_id) else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("cannot Remove non-existent lockfile entry"),
                        });
                    };
                    let Some(expected_before) = &change.before else {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("missing before record in Remove entry delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from(
                                "existing lockfile entry does not match Remove before snapshot",
                            ),
                        });
                    }
                    if (existing.lock_level.is_protected_or_pinned() || in_protected_set)
                        && !options.is_protected_mod_approved(mod_id, token_valid)
                    {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_ENTRY_REMOVAL_BLOCKED",
                            target: mod_id.clone(),
                            reason: format!(
                                "unauthorized removal of protected/pinned mod {mod_id:?} (lock_level={})",
                                existing.lock_level.as_str()
                            ),
                        });
                    }
                    next.entries.remove(mod_id);
                }
            }
        }

        for (mod_id, change) in &self.protected_mod_deltas {
            match change.kind {
                ModManifestLockfileDeltaProtectedModOpKind::Add => {
                    if !next.protected_mod_ids.insert(mod_id.clone()) {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("mod_id already exists in protected_mod_ids"),
                        });
                    }
                }
                ModManifestLockfileDeltaProtectedModOpKind::Remove => {
                    if !next.protected_mod_ids.contains(mod_id) {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("mod_id not found in protected_mod_ids"),
                        });
                    }
                    if !options.is_protected_set_removal_approved(mod_id, token_valid) {
                        return Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_MOD_SET_REMOVAL_BLOCKED",
                            target: mod_id.clone(),
                            reason: format!(
                                "unauthorized removal of {mod_id:?} from protected_mod_ids"
                            ),
                        });
                    }
                    next.protected_mod_ids.remove(mod_id);
                }
            }
        }

        next.validate_with_closure(options.strict_dependency_closure)?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        to_canonical_mod_manifest_lockfile_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        to_canonical_mod_manifest_lockfile_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        to_canonical_mod_manifest_lockfile_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        to_canonical_mod_manifest_lockfile_delta_patch_json_into(self, out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for ModManifestLockfileDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl ModManifestLockfileDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        if self.max_history > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModManifestLockfileDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeReplace,
    FailDuringReplaceRollback,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModManifestLockfileDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: ModManifestLockfileDeltaPreflightVerdict,
    pub content_blake3_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModManifestLockfileDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModManifestLockfileDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModManifestLockfileDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchSaveReport {
    pub patch_id: String,
    pub previous_sequence: Option<u64>,
    pub saved_sequence: u64,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub archived_previous: bool,
    pub pruned_sequences: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModManifestLockfileDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModManifestLockfileDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<ModManifestLockfileDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl ModManifestLockfileDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    ModManifestLockfileDeltaPatchRecoverySource::Backup
                        | ModManifestLockfileDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<ModManifestLockfileDeltaPatchSnapshot>,
    pub source: Option<ModManifestLockfileDeltaPatchRecoverySource>,
    pub recovery: ModManifestLockfileDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: ModManifestLockfileDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub resulting_snapshot: ModManifestLockfileBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModManifestLockfileDeltaPatchStoreError {
    UnsupportedSchemaVersion {
        found: u32,
        expected: u32,
    },
    InvalidSequence {
        field: &'static str,
        value: u64,
    },
    NonMonotonicSequence {
        current: u64,
        proposed: u64,
    },
    DuplicatePatchId {
        patch_id: String,
    },
    InvalidField {
        field: &'static str,
        reason: String,
    },
    DanglingDependency {
        mod_id: String,
        dependency_id: String,
        reason: String,
    },
    CompatViolation {
        mod_id: String,
        reason: String,
    },
    LimitExceeded {
        field: &'static str,
        actual: usize,
        max_allowed: usize,
    },
    InvalidDigestHex {
        field: &'static str,
        value: String,
    },
    IntegrityMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    WorkspaceMismatch {
        expected: String,
        actual: String,
    },
    BaselineRevisionMismatch {
        expected: u64,
        actual: u64,
    },
    BaselineDigestMismatch {
        expected: String,
        actual: String,
    },
    ApprovalRejected {
        code: &'static str,
        target: String,
        reason: String,
    },
    ApplyConflict {
        target: String,
        reason: String,
    },
    InvalidConfig {
        field: &'static str,
        value: usize,
        max_allowed: usize,
    },
    NotFound {
        target: String,
    },
    InvalidUtf8 {
        context: String,
        valid_up_to: usize,
        message: String,
    },
    NestingDepthExceeded {
        depth: usize,
        max_depth: usize,
    },
    RonCodec {
        context: String,
        message: String,
    },
    JsonCodec {
        context: String,
        message: String,
    },
    RolledBack {
        operation: &'static str,
        path: String,
        reason: String,
    },
    CrashSimulated {
        operation: &'static str,
        path: String,
        reason: String,
    },
    RecoveryFailed {
        path: String,
        reason: String,
    },
    Io {
        operation: &'static str,
        path: String,
        message: String,
    },
}

impl ModManifestLockfileDeltaPatchStoreError {
    fn io(operation: &'static str, path: &Path, err: &std::io::Error) -> Self {
        Self::Io {
            operation,
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchemaVersion { .. } => {
                "MOD_MANIFEST_LOCKFILE_DELTA_UNSUPPORTED_SCHEMA"
            }
            Self::InvalidSequence { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => {
                "MOD_MANIFEST_LOCKFILE_DELTA_NON_MONOTONIC_SEQUENCE"
            }
            Self::DuplicatePatchId { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INVALID_FIELD",
            Self::DanglingDependency { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_DANGLING_DEPENDENCY",
            Self::CompatViolation { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_COMPAT_VIOLATION",
            Self::LimitExceeded { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INTEGRITY_MISMATCH",
            Self::WorkspaceMismatch { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "MOD_MANIFEST_LOCKFILE_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => {
                "MOD_MANIFEST_LOCKFILE_DELTA_BASELINE_DIGEST_MISMATCH"
            }
            Self::ApprovalRejected { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => {
                "MOD_MANIFEST_LOCKFILE_DELTA_NESTING_DEPTH_EXCEEDED"
            }
            Self::RonCodec { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_MANIFEST_LOCKFILE_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for ModManifestLockfileDeltaPatchStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion { found, expected } => {
                write!(
                    f,
                    "unsupported schema_version {found} (expected {expected})"
                )
            }
            Self::InvalidSequence { field, value } => {
                write!(f, "invalid {field} {value} (must be >= 1)")
            }
            Self::NonMonotonicSequence { current, proposed } => {
                write!(
                    f,
                    "non-monotonic sequence: current={current}, proposed={proposed}"
                )
            }
            Self::DuplicatePatchId { patch_id } => {
                write!(f, "duplicate patch_id {patch_id:?}")
            }
            Self::InvalidField { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::DanglingDependency {
                mod_id,
                dependency_id,
                reason,
            } => write!(
                f,
                "dangling dependency {dependency_id:?} in mod {mod_id:?}: {reason}"
            ),
            Self::CompatViolation { mod_id, reason } => {
                write!(f, "compatibility violation in mod {mod_id:?}: {reason}")
            }
            Self::LimitExceeded {
                field,
                actual,
                max_allowed,
            } => write!(f, "{field} count/size {actual} exceeds limit {max_allowed}"),
            Self::InvalidDigestHex { field, value } => write!(
                f,
                "invalid 64-char lowercase BLAKE3 hex in {field}: {value:?}"
            ),
            Self::IntegrityMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "integrity mismatch in {context}: expected {expected}, got {actual}"
            ),
            Self::WorkspaceMismatch { expected, actual } => {
                write!(
                    f,
                    "workspace_id mismatch: expected {expected:?}, got {actual:?}"
                )
            }
            Self::BaselineRevisionMismatch { expected, actual } => write!(
                f,
                "baseline revision mismatch: expected {expected}, got {actual}"
            ),
            Self::BaselineDigestMismatch { expected, actual } => write!(
                f,
                "baseline digest mismatch: expected {expected}, got {actual}"
            ),
            Self::ApprovalRejected {
                code,
                target,
                reason,
            } => write!(f, "approval rejected [{code}] on {target:?}: {reason}"),
            Self::ApplyConflict { target, reason } => {
                write!(f, "delta apply conflict on {target:?}: {reason}")
            }
            Self::InvalidConfig {
                field,
                value,
                max_allowed,
            } => write!(
                f,
                "invalid store config {field}={value} (allowed 0..={max_allowed} / 1..={max_allowed})"
            ),
            Self::NotFound { target } => write!(f, "delta patch snapshot not found: {target}"),
            Self::InvalidUtf8 {
                context,
                valid_up_to,
                message,
            } => write!(
                f,
                "invalid UTF-8 in {context} at byte {valid_up_to}: {message}"
            ),
            Self::NestingDepthExceeded { depth, max_depth } => {
                write!(f, "nesting depth {depth} exceeds limit {max_depth}")
            }
            Self::RonCodec { context, message } => {
                write!(f, "RON codec error in {context}: {message}")
            }
            Self::JsonCodec { context, message } => {
                write!(f, "JSON codec error in {context}: {message}")
            }
            Self::RolledBack {
                operation,
                path,
                reason,
            } => write!(f, "{operation} rolled back on {path}: {reason}"),
            Self::CrashSimulated {
                operation,
                path,
                reason,
            } => write!(f, "simulated crash during {operation} on {path}: {reason}"),
            Self::RecoveryFailed { path, reason } => {
                write!(f, "recovery failed on {path}: {reason}")
            }
            Self::Io {
                operation,
                path,
                message,
            } => write!(f, "I/O error during {operation} on {path}: {message}"),
        }
    }
}

impl std::error::Error for ModManifestLockfileDeltaPatchStoreError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModManifestLockfileDeltaPatchStore {
    root_dir: PathBuf,
    config: ModManifestLockfileDeltaPatchStoreConfig,
}

impl ModManifestLockfileDeltaPatchStore {
    pub fn open(
        root_dir: impl Into<PathBuf>,
    ) -> Result<Self, ModManifestLockfileDeltaPatchStoreError> {
        Self::open_with_config(
            root_dir,
            ModManifestLockfileDeltaPatchStoreConfig::default(),
        )
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: ModManifestLockfileDeltaPatchStoreConfig,
    ) -> Result<Self, ModManifestLockfileDeltaPatchStoreError> {
        config.validate()?;
        let store = Self {
            root_dir: root_dir.into(),
            config,
        };
        store.ensure_layout()?;
        Ok(store)
    }

    #[must_use]
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    #[must_use]
    pub fn active_path(&self) -> PathBuf {
        self.root_dir
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> ModManifestLockfileDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, ModManifestLockfileDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    pub fn save_snapshot(
        &self,
        snapshot: &ModManifestLockfileDeltaPatchSnapshot,
    ) -> Result<ModManifestLockfileDeltaPatchSaveReport, ModManifestLockfileDeltaPatchStoreError>
    {
        self.save_snapshot_with_fault(snapshot, ModManifestLockfileDeltaPatchFaultInjection::None)
    }

    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModManifestLockfileDeltaPatchSnapshot,
        fault: ModManifestLockfileDeltaPatchFaultInjection,
    ) -> Result<ModManifestLockfileDeltaPatchSaveReport, ModManifestLockfileDeltaPatchStoreError>
    {
        snapshot.validate()?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(
                        ModManifestLockfileDeltaPatchStoreError::NonMonotonicSequence {
                            current: doc.sequence,
                            proposed: snapshot.sequence,
                        },
                    );
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(ModManifestLockfileDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                if let Some(prev_hex) = &snapshot.previous_snapshot_blake3_hex
                    && prev_hex != &doc.content_blake3_hex
                {
                    return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                        context: String::from("previous_snapshot_blake3_hex"),
                        expected: doc.content_blake3_hex.clone(),
                        actual: prev_hex.clone(),
                    });
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(ModManifestLockfileDeltaPatchStoreError::io(
                    "read_existing_active",
                    &active_path,
                    &err,
                ));
            }
        };

        for hist_seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist_doc) = self.load_history_sequence(hist_seq)?
                && hist_doc.patch_id == snapshot.patch_id
            {
                return Err(ModManifestLockfileDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_mod_manifest_lockfile_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed =
                    parse_mod_manifest_lockfile_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.content_blake3_hex.clone(),
                        actual: parsed.content_blake3_hex,
                    });
                }
                Ok(())
            },
        )?;

        let mut archived_previous = false;
        let mut pruned_sequences = Vec::new();
        let previous_sequence = existing.as_ref().map(|(doc, _)| doc.sequence);

        if let Some((prev_doc, prev_bytes)) = &existing
            && self.config.max_history > 0
        {
            let hist_path = self.history_path(prev_doc.sequence)?;
            atomic_write_new_file(&hist_path, prev_bytes)?;
            archived_previous = true;
            pruned_sequences = self.prune_history()?;
        }

        Ok(ModManifestLockfileDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            previous_sequence,
            saved_sequence: snapshot.sequence,
            payload_blake3_hex: snapshot.payload_blake3_hex.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            archived_previous,
            pruned_sequences,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<
        Option<ModManifestLockfileDeltaPatchSnapshot>,
        ModManifestLockfileDeltaPatchStoreError,
    > {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModManifestLockfileDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<ModManifestLockfileDeltaPatchSafeLoadOutcome, ModManifestLockfileDeltaPatchStoreError>
    {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(ModManifestLockfileDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(ModManifestLockfileDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError>
    {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(ModManifestLockfileDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc = parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(
            |err| ModManifestLockfileDeltaPatchStoreError::RecoveryFailed {
                path: bak_ctx,
                reason: format!("backup file is corrupted: {err}"),
            },
        )?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        fs::remove_file(&bak_path).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<ModManifestLockfileDeltaPatchRecoveryReport, ModManifestLockfileDeltaPatchStoreError>
    {
        let mut report = ModManifestLockfileDeltaPatchRecoveryReport::default();
        if !self.root_dir.exists() {
            return Ok(report);
        }
        self.ensure_layout()?;

        cleanup_temp_files_in_dir(&self.root_dir, &mut report.removed_temp_files)?;
        cleanup_temp_files_in_dir(&self.history_dir(), &mut report.removed_temp_files)?;
        report.removed_temp_files.sort();

        let active_path = self.active_path();
        let bak_path = self.active_backup_path();

        if active_path.exists() {
            match self.load_active() {
                Ok(Some(doc)) => {
                    if bak_path.exists() {
                        fs::remove_file(&bak_path).map_err(|err| {
                            ModManifestLockfileDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from =
                        Some(ModManifestLockfileDeltaPatchRecoverySource::Active);
                    report.active_sequence = Some(doc.sequence);
                    report.pruned_quarantine_files = self.prune_quarantine()?;
                    return Ok(report);
                }
                Ok(None) => {}
                Err(err) => {
                    let record = self.quarantine_corrupt_file(&active_path, &err.to_string())?;
                    report.quarantined_files.push(record);
                }
            }
        }

        if bak_path.exists() {
            match fs::read(&bak_path) {
                Ok(bak_bytes) => {
                    let bak_ctx = bak_path.display().to_string();
                    match self
                        .check_payload_size("backup_snapshot", bak_bytes.len())
                        .and_then(|()| {
                            parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModManifestLockfileDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(ModManifestLockfileDeltaPatchRecoverySource::Backup);
                            report.active_sequence = Some(doc.sequence);
                            report.pruned_quarantine_files = self.prune_quarantine()?;
                            return Ok(report);
                        }
                        Err(err) => {
                            let record =
                                self.quarantine_corrupt_file(&bak_path, &err.to_string())?;
                            report.quarantined_files.push(record);
                        }
                    }
                }
                Err(err) => {
                    return Err(ModManifestLockfileDeltaPatchStoreError::io(
                        "read_backup_during_recover",
                        &bak_path,
                        &err,
                    ));
                }
            }
        }

        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        for &seq in sequences.iter().rev() {
            let hist_path = self.history_path(seq)?;
            let Ok(bytes) = fs::read(&hist_path) else {
                continue;
            };
            let ctx = hist_path.display().to_string();
            if self
                .check_payload_size("history_snapshot", bytes.len())
                .and_then(|()| parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(ModManifestLockfileDeltaPatchRecoverySource::History);
                report.active_sequence = Some(seq);
                break;
            }
        }

        report.pruned_quarantine_files = self.prune_quarantine()?;
        report.cleaned_backups.sort();
        Ok(report)
    }

    pub fn list_history(
        &self,
    ) -> Result<Vec<ModManifestLockfileDeltaPatchSummary>, ModManifestLockfileDeltaPatchStoreError>
    {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        let mut summaries = Vec::with_capacity(sequences.len());
        for seq in sequences {
            if let Some(doc) = self.load_history_sequence(seq)? {
                summaries.push(summary_from_snapshot(&doc));
            }
        }
        Ok(summaries)
    }

    pub fn load_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<
        Option<ModManifestLockfileDeltaPatchSnapshot>,
        ModManifestLockfileDeltaPatchStoreError,
    > {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_manifest_lockfile_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModManifestLockfileDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<
        Option<ModManifestLockfileDeltaPatchSnapshot>,
        ModManifestLockfileDeltaPatchStoreError,
    > {
        validate_mod_manifest_lockfile_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == patch_id
            {
                return Ok(Some(hist));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, ModManifestLockfileDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("read_quarantine_dir", &dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::io("read_quarantine_entry", &dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX)
            {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn rollback_to_sequence(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModManifestLockfileDeltaPatchRollbackReport, ModManifestLockfileDeltaPatchStoreError>
    {
        if target_sequence == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: current.sequence,
            },
        )?;
        let mut notes = historical.approval_notes.clone();
        notes.insert(
            String::from("rollback_from_sequence"),
            target_sequence.to_string(),
        );
        notes.insert(
            String::from("rollback_from_patch_id"),
            historical.patch_id.clone(),
        );

        let restored = ModManifestLockfileDeltaPatchSnapshot::build(
            ModManifestLockfileDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                previous_snapshot_blake3_hex: Some(current.content_blake3_hex.clone()),
                author: author.into(),
                reason: reason.into(),
                engine_version_delta: historical.engine_version_delta,
                entry_deltas: historical.entry_deltas,
                protected_mod_deltas: historical.protected_mod_deltas,
                approval_notes: notes,
            },
        )?;

        self.save_snapshot(&restored)?;
        Ok(ModManifestLockfileDeltaPatchRollbackReport {
            previous_sequence: current.sequence,
            restored_from_sequence: target_sequence,
            restored_from_patch_id: historical.patch_id,
            new_sequence: next_sequence,
            snapshot: restored,
        })
    }

    pub fn rollback_to_patch_id(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ModManifestLockfileDeltaPatchRollbackReport, ModManifestLockfileDeltaPatchStoreError>
    {
        validate_mod_manifest_lockfile_delta_patch_id(target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence(seq, rollback_patch_id, author, reason);
            }
        }
        Err(ModManifestLockfileDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModManifestLockfileDeltaPatchDiff, ModManifestLockfileDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_mod_manifest_lockfile_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &ModManifestLockfileBaselineSnapshot,
    ) -> Result<ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &ModManifestLockfileDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &ModManifestLockfileBaselineSnapshot,
        options: &ModManifestLockfileDeltaApprovalOptions,
    ) -> Result<ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &ModManifestLockfileBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &ModManifestLockfileDeltaApprovalOptions,
    ) -> Result<ModManifestLockfileDeltaPatchReplayReport, ModManifestLockfileDeltaPatchStoreError>
    {
        initial_base.validate_with_closure(options.strict_dependency_closure)?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "up_to_sequence",
                value: limit,
            });
        }

        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if up_to_sequence.is_some_and(|limit| seq > limit) {
                continue;
            }
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()?
            && up_to_sequence.is_none_or(|limit| active.sequence <= limit)
        {
            ordered.insert(active.sequence, active);
        }

        if ordered.is_empty() {
            return Err(ModManifestLockfileDeltaPatchStoreError::NotFound {
                target: String::from("replay patch chain"),
            });
        }

        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        for (seq, patch) in ordered {
            current = patch.apply_to_baseline(&current, options)?;
            applied_sequences.push(seq);
            applied_patch_ids.push(patch.patch_id);
        }
        let resulting_digest_hex = current.compute_digest_hex()?;
        Ok(ModManifestLockfileDeltaPatchReplayReport {
            initial_revision: initial_base.revision,
            final_revision: current.revision,
            applied_sequences,
            applied_patch_ids,
            resulting_snapshot: current,
            resulting_digest_hex,
        })
    }

    fn load_sequence_any(
        &self,
        sequence: u64,
    ) -> Result<
        Option<ModManifestLockfileDeltaPatchSnapshot>,
        ModManifestLockfileDeltaPatchStoreError,
    > {
        if sequence == 0 {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        if let Some(active) = self.load_active()?
            && active.sequence == sequence
        {
            return Ok(Some(active));
        }
        self.load_history_sequence(sequence)
    }

    fn ensure_layout(&self) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io(
                "create_history_dir",
                &self.history_dir(),
                &err,
            )
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io(
                "create_quarantine_dir",
                &self.quarantine_dir(),
                &err,
            )
        })?;
        Ok(())
    }

    fn check_payload_size(
        &self,
        field: &'static str,
        size: usize,
    ) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
        if size > self.config.max_payload_bytes {
            return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
                field,
                actual: size,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, ModManifestLockfileDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let remove_count = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(remove_count);
        for &seq in sequences.iter().take(remove_count) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModManifestLockfileDeltaPatchStoreError::io("prune_history_file", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        path: &Path,
        reason: &str,
    ) -> Result<
        ModManifestLockfileDeltaPatchQuarantineRecord,
        ModManifestLockfileDeltaPatchStoreError,
    > {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &err)
        })?;

        let existing = self.list_quarantine()?;
        let next_idx = existing.len() + 1;
        let raw_bytes = fs::read(path).unwrap_or_default();
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..12];
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "q_{next_idx:06}_{base_name}_{short_hex}{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let target_path = q_dir.join(target_name);
        if self.config.max_quarantine > 0 {
            fs::rename(path, &target_path).or_else(|_| {
                atomic_write_new_file(&target_path, &raw_bytes)?;
                fs::remove_file(path).map_err(|err| {
                    ModManifestLockfileDeltaPatchStoreError::io(
                        "remove_quarantined_source",
                        path,
                        &err,
                    )
                })
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                ModManifestLockfileDeltaPatchStoreError::io(
                    "remove_corrupt_no_quarantine",
                    path,
                    &err,
                )
            })?;
        }
        Ok(ModManifestLockfileDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: target_path.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModManifestLockfileDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let remove_count = names.len() - self.config.max_quarantine;
        let mut pruned = Vec::with_capacity(remove_count);
        for name in names.iter().take(remove_count) {
            let path = self.quarantine_dir().join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModManifestLockfileDeltaPatchStoreError::io(
                        "prune_quarantine_file",
                        &path,
                        &err,
                    )
                })?;
                pruned.push(path.display().to_string());
            }
        }
        pruned.sort();
        Ok(pruned)
    }
}

pub fn apply_mod_manifest_lockfile_delta_patch_to_baseline(
    base: &ModManifestLockfileBaselineSnapshot,
    patch: &ModManifestLockfileDeltaPatchSnapshot,
) -> Result<ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &ModManifestLockfileDeltaApprovalOptions::default())
}

pub fn apply_mod_manifest_lockfile_delta_patch_to_baseline_with_options(
    base: &ModManifestLockfileBaselineSnapshot,
    patch: &ModManifestLockfileDeltaPatchSnapshot,
    options: &ModManifestLockfileDeltaApprovalOptions,
) -> Result<ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_mod_manifest_lockfile_delta_patch_snapshots(
    from: &ModManifestLockfileDeltaPatchSnapshot,
    to: &ModManifestLockfileDeltaPatchSnapshot,
) -> Result<ModManifestLockfileDeltaPatchDiff, ModManifestLockfileDeltaPatchStoreError> {
    let mut entries = Vec::new();

    if from.engine_version_delta != to.engine_version_delta {
        let from_summary = from
            .engine_version_delta
            .as_ref()
            .map(|ev| format!("{}->{}", ev.before, ev.after));
        let to_summary = to
            .engine_version_delta
            .as_ref()
            .map(|ev| format!("{}->{}", ev.before, ev.after));
        let kind = match (&from_summary, &to_summary) {
            (None, Some(_)) => ModManifestLockfileDeltaPatchDiffKind::Added,
            (Some(_), None) => ModManifestLockfileDeltaPatchDiffKind::Removed,
            _ => ModManifestLockfileDeltaPatchDiffKind::Modified,
        };
        entries.push(ModManifestLockfileDeltaPatchDiffEntry {
            scope: String::from("engine_version_delta"),
            key: String::from("engine_version"),
            kind,
            from_summary,
            to_summary,
        });
    }

    let mut all_entries = BTreeSet::new();
    for k in from.entry_deltas.keys() {
        all_entries.insert(k.clone());
    }
    for k in to.entry_deltas.keys() {
        all_entries.insert(k.clone());
    }
    for key in all_entries {
        match (from.entry_deltas.get(&key), to.entry_deltas.get(&key)) {
            (None, Some(after)) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("entry_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("entry_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                    scope: String::from("entry_delta"),
                    key,
                    kind: ModManifestLockfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_protected = BTreeSet::new();
    for k in from.protected_mod_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for k in to.protected_mod_deltas.keys() {
        all_protected.insert(k.clone());
    }
    for key in all_protected {
        match (
            from.protected_mod_deltas.get(&key),
            to.protected_mod_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModManifestLockfileDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModManifestLockfileDeltaPatchDiffEntry {
                    scope: String::from("protected_mod_delta"),
                    key,
                    kind: ModManifestLockfileDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    entries.sort();

    #[derive(Serialize)]
    struct DiffHashView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [ModManifestLockfileDeltaPatchDiffEntry],
    }
    let view = DiffHashView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::RonCodec {
            context: String::from("diff_mod_manifest_lockfile_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(ModManifestLockfileDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

pub fn to_canonical_mod_manifest_lockfile_delta_patch_ron(
    snapshot: &ModManifestLockfileDeltaPatchSnapshot,
) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_manifest_lockfile_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_manifest_lockfile_delta_patch_ron_into(
    snapshot: &ModManifestLockfileDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::RonCodec {
                context: String::from("ModManifestLockfileDeltaPatchSnapshot::to_canonical_ron"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.push_str(&encoded);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_mod_manifest_lockfile_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    validate_ron_safety(input, context)?;
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let doc: ModManifestLockfileDeltaPatchSnapshot = ron::Options::default()
        .from_str(&normalized)
        .map_err(|err| ModManifestLockfileDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_manifest_lockfile_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_manifest_lockfile_delta_patch_ron_str(text, context)
}

pub fn to_canonical_mod_manifest_lockfile_delta_patch_json(
    snapshot: &ModManifestLockfileDeltaPatchSnapshot,
) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_manifest_lockfile_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_manifest_lockfile_delta_patch_json_into(
    snapshot: &ModManifestLockfileDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema_version\": {},", snapshot.schema_version);
    out.push_str("  \"patch_id\": ");
    write_json_string(out, &snapshot.patch_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"sequence\": {},", snapshot.sequence);
    out.push_str("  \"workspace_id\": ");
    write_json_string(out, &snapshot.workspace_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"base_revision\": {},", snapshot.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snapshot.target_revision);
    out.push_str("  \"base_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"target_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"previous_snapshot_blake3_hex\": ");
    match &snapshot.previous_snapshot_blake3_hex {
        Some(hex) => write_json_string(out, hex),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"author\": ");
    write_json_string(out, &snapshot.author);
    out.push_str(",\n");
    out.push_str("  \"reason\": ");
    write_json_string(out, &snapshot.reason);
    out.push_str(",\n");
    out.push_str("  \"engine_version_delta\": ");
    match &snapshot.engine_version_delta {
        Some(ev) => write_engine_version_delta_json(out, ev, 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"entry_deltas\": ");
    write_entry_deltas_json(out, &snapshot.entry_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"protected_mod_deltas\": ");
    write_protected_mod_deltas_json(out, &snapshot.protected_mod_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"approval_notes\": ");
    write_string_map_json(out, &snapshot.approval_notes, 2);
    out.push_str(",\n");
    out.push_str("  \"stats\": ");
    write_stats_json(out, &snapshot.stats, 2);
    out.push_str(",\n");
    out.push_str("  \"preflight_audit\": ");
    write_preflight_audit_json(out, &snapshot.preflight_audit, 2);
    out.push_str(",\n");
    out.push_str("  \"payload_blake3_hex\": ");
    write_json_string(out, &snapshot.payload_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str("\n}\n");
    Ok(())
}

pub fn parse_mod_manifest_lockfile_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_manifest_lockfile_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_manifest_lockfile_delta_patch_json_str(text, context)
}

pub fn validate_mod_manifest_lockfile_delta_patch_id(
    patch_id: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    let bytes = patch_id.as_bytes();
    if bytes.len() < MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN
        || bytes.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "length {} must be within {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_ID_LEN}..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_ID_LEN}",
                bytes.len()
            ),
        });
    }
    if patch_id.contains("..")
        || patch_id.contains('/')
        || patch_id.contains('\\')
        || patch_id.contains('\0')
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must not contain path separators or '..'"),
        });
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must start with lowercase ASCII alphanumeric"),
        });
    }
    if !bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("allowed characters are [a-z0-9._-]"),
        });
    }
    Ok(())
}

pub fn validate_mod_manifest_lockfile_approval_token(
    token: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if token.len() < MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: format!(
                "approval token must be {MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
            ),
        });
    }
    Ok(())
}

fn parse_semver_triple(
    field: &'static str,
    raw: &str,
) -> Result<(u32, u32, u32), ModManifestLockfileDeltaPatchStoreError> {
    validate_mod_version(raw).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("invalid SemVer {raw:?}: {err}"),
        }
    })?;
    let core = raw.split(['-', '+']).next().unwrap_or(raw);
    let mut parts = core.split('.');
    let major_s =
        parts
            .next()
            .ok_or_else(|| ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("missing major in SemVer {raw:?}"),
            })?;
    let minor_s =
        parts
            .next()
            .ok_or_else(|| ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("missing minor in SemVer {raw:?}"),
            })?;
    let patch_s =
        parts
            .next()
            .ok_or_else(|| ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("missing patch in SemVer {raw:?}"),
            })?;
    if parts.next().is_some() {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("too many numeric components in SemVer {raw:?}"),
        });
    }
    let major = major_s.parse::<u32>().map_err(|_| {
        ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("invalid major component in SemVer {raw:?}"),
        }
    })?;
    let minor = minor_s.parse::<u32>().map_err(|_| {
        ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("invalid minor component in SemVer {raw:?}"),
        }
    })?;
    let patch = patch_s.parse::<u32>().map_err(|_| {
        ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("invalid patch component in SemVer {raw:?}"),
        }
    })?;
    Ok((major, minor, patch))
}

fn validate_asset_virtual_path(path: &str) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if path.is_empty() || path.len() > MAX_ASSET_PATH_LEN {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "entry.assets",
            reason: format!("asset path {path:?} length must be within 1..={MAX_ASSET_PATH_LEN}"),
        });
    }
    if path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path.contains('\0')
        || path.bytes().any(|b| b.is_ascii_control())
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "entry.assets",
            reason: format!("asset virtual path {path:?} must be normalized and relative"),
        });
    }
    Ok(())
}

fn validate_source_uri(uri: &str) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if uri.is_empty()
        || uri.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN
        || uri.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "entry.source.source_uri",
            reason: format!(
                "source_uri must be 1..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_SOURCE_URI_LEN} non-whitespace, non-control characters"
            ),
        });
    }
    Ok(())
}

fn validate_workspace_id(
    workspace_id: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if workspace_id.is_empty()
        || workspace_id.len() > MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: format!(
                "length {} must be within 1..={MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_WORKSPACE_ID_LEN}",
                workspace_id.len()
            ),
        });
    }
    if workspace_id.starts_with('.')
        || workspace_id.ends_with('.')
        || workspace_id.contains("..")
        || workspace_id.contains('/')
        || workspace_id.contains('\\')
        || workspace_id.contains('\0')
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("must not start/end with '.', contain '..', or path separators"),
        });
    }
    if !workspace_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field: "workspace_id",
            reason: String::from("allowed characters are ASCII alphanumeric, '.', '_', '-', ':'"),
        });
    }
    Ok(())
}

fn summary_from_snapshot(
    doc: &ModManifestLockfileDeltaPatchSnapshot,
) -> ModManifestLockfileDeltaPatchSummary {
    ModManifestLockfileDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
    }
}

fn compute_stats(
    engine_version_delta: Option<&ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
) -> ModManifestLockfileDeltaPatchStats {
    let engine_version_changed = engine_version_delta.is_some();
    let mut entries_added = 0usize;
    let mut entries_updated = 0usize;
    let mut entries_removed = 0usize;
    for change in entry_deltas.values() {
        match change.kind {
            ModManifestLockfileDeltaOpKind::Add => entries_added += 1,
            ModManifestLockfileDeltaOpKind::Update => entries_updated += 1,
            ModManifestLockfileDeltaOpKind::Remove => entries_removed += 1,
        }
    }
    let mut protected_mods_added = 0usize;
    let mut protected_mods_removed = 0usize;
    for change in protected_mod_deltas.values() {
        match change.kind {
            ModManifestLockfileDeltaProtectedModOpKind::Add => protected_mods_added += 1,
            ModManifestLockfileDeltaProtectedModOpKind::Remove => protected_mods_removed += 1,
        }
    }
    let total_changes = usize::from(engine_version_changed)
        + entries_added
        + entries_updated
        + entries_removed
        + protected_mods_added
        + protected_mods_removed;
    ModManifestLockfileDeltaPatchStats {
        engine_version_changed,
        entries_added,
        entries_updated,
        entries_removed,
        protected_mods_added,
        protected_mods_removed,
        total_changes,
    }
}

fn compute_preflight_audit(
    engine_version_delta: Option<&ModManifestLockfileDeltaEngineVersionChange>,
    entry_deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    protected_mod_deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
) -> ModManifestLockfileDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if let Some(ev) = engine_version_delta {
        has_warning = true;
        findings.push(ModManifestLockfileDeltaAuditFinding {
            code: String::from("ENGINE_VERSION_CHANGED"),
            severity: ModManifestLockfileDeltaAuditSeverity::Warning,
            target: String::from("engine_version"),
            message: format!("engine_version changed from {} to {}", ev.before, ev.after),
        });
    }

    for (mod_id, change) in entry_deltas {
        match (&change.kind, &change.before, &change.after) {
            (ModManifestLockfileDeltaOpKind::Update, Some(before), Some(after)) => {
                if before.lock_level.is_protected_or_pinned()
                    && after.lock_level.security_rank() < before.lock_level.security_rank()
                {
                    has_blocked = true;
                    findings.push(ModManifestLockfileDeltaAuditFinding {
                        code: String::from("PROTECTED_ENTRY_DOWNGRADE"),
                        severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                        target: mod_id.clone(),
                        message: format!(
                            "Update downgrades protected/pinned mod {mod_id:?} lock_level ({} -> {})",
                            before.lock_level.as_str(),
                            after.lock_level.as_str()
                        ),
                    });
                }
            }
            (ModManifestLockfileDeltaOpKind::Remove, Some(before), _)
                if before.lock_level.is_protected_or_pinned() =>
            {
                has_blocked = true;
                findings.push(ModManifestLockfileDeltaAuditFinding {
                    code: String::from("PROTECTED_ENTRY_REMOVAL"),
                    severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                    target: mod_id.clone(),
                    message: format!(
                        "Remove targets protected/pinned mod {mod_id:?} (lock_level={})",
                        before.lock_level.as_str()
                    ),
                });
            }
            _ => {}
        }
    }

    for (mod_id, change) in protected_mod_deltas {
        if change.kind == ModManifestLockfileDeltaProtectedModOpKind::Remove {
            has_blocked = true;
            findings.push(ModManifestLockfileDeltaAuditFinding {
                code: String::from("PROTECTED_MOD_SET_REMOVAL"),
                severity: ModManifestLockfileDeltaAuditSeverity::Blocked,
                target: mod_id.clone(),
                message: format!("Remove protected_mod_ids entry for {mod_id:?}"),
            });
        }
    }

    findings.sort();
    findings.truncate(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModManifestLockfileDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModManifestLockfileDeltaPreflightVerdict::Warning
    } else {
        ModManifestLockfileDeltaPreflightVerdict::Approved
    };
    ModManifestLockfileDeltaPreflightAudit { verdict, findings }
}

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if value.is_empty() {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > max_len {
        return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not have leading/trailing whitespace or control chars"),
        });
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.trim() != tag {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid tag {tag:?}"),
            });
        }
        if !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("tag {tag:?} contains unsupported character"),
            });
        }
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(ModManifestLockfileDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (key, value) in map {
        if key.is_empty()
            || key.len() > MAX_KV_KEY_LEN
            || key.trim() != key
            || key.chars().any(char::is_control)
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map key {key:?}"),
            });
        }
        if value.len() > MAX_KV_VALUE_LEN
            || value.trim() != value
            || value.chars().any(char::is_control)
        {
            return Err(ModManifestLockfileDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid map value for key {key:?}"),
            });
        }
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    let valid = value.len() == DIGEST_HEX_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if valid {
        Ok(())
    } else {
        Err(ModManifestLockfileDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        })
    }
}

fn compute_domain_digest(domain: &[u8], canonical_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    let len_u64 = u64::try_from(canonical_bytes.len()).unwrap_or(u64::MAX);
    hasher.update(&len_u64.to_le_bytes());
    hasher.update(canonical_bytes);
    *hasher.finalize().as_bytes()
}

fn validate_ron_safety(
    input: &str,
    context: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    validate_ron_text_safety(input, context, DEFAULT_MAX_NESTING_DEPTH).map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModManifestLockfileDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        PersistError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        } => ModManifestLockfileDeltaPatchStoreError::InvalidUtf8 {
            context: ctx,
            valid_up_to,
            message,
        },
        other => ModManifestLockfileDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let mut tmp_paths = Vec::new();
    let entries = fs::read_dir(dir).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("read_dir_for_tmp", dir, &err)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("read_dir_entry", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.ends_with(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX))
        {
            tmp_paths.push(path);
        }
    }
    tmp_paths.sort();
    for path in tmp_paths {
        fs::remove_file(&path).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("remove_stale_tmp", &path, &err)
        })?;
        removed.push(path.display().to_string());
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, ModManifestLockfileDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let suffix = format!(".{MOD_MANIFEST_LOCKFILE_DELTA_PATCH_FILE_EXTENSION}");
    let mut sequences = BTreeSet::new();
    let entries = fs::read_dir(dir).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("read_history_dir", dir, &err)
    })?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(stem) = name
            .strip_prefix("seq_")
            .and_then(|s| s.strip_suffix(&suffix))
            && let Ok(seq) = stem.parse::<u64>()
            && seq >= 1
        {
            sequences.insert(seq);
        }
    }
    Ok(sequences.into_iter().collect())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModManifestLockfileDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod-manifest-lockfile-delta-")
        .suffix(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("create_temp_file", parent, &err)
        })?;
    temp.write_all(bytes).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(file) => {
                file.sync_all().map_err(|err| {
                    ModManifestLockfileDeltaPatchStoreError::io("sync_target_file", target, &err)
                })?;
                return Ok(());
            }
            Err(err) => {
                if attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS
                    && matches!(
                        err.error.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                    )
                {
                    temp = err.file;
                    continue;
                }
                return Err(ModManifestLockfileDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModManifestLockfileDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("atomic persist retry attempts exhausted"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModManifestLockfileDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModManifestLockfileDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModManifestLockfileDeltaPatchStoreError>,
{
    let parent = target
        .parent()
        .ok_or_else(|| ModManifestLockfileDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        ModManifestLockfileDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModManifestLockfileDeltaPatchFaultInjection::FailBeforeReplace {
        drop(temp);
        return Err(ModManifestLockfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before atomic replace"),
        });
    }

    let bak_path = backup_path_for(target);
    let previous_bytes = match fs::read(target) {
        Ok(bytes) => {
            atomic_write_new_file(&bak_path, &bytes)?;
            Some(bytes)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(ModManifestLockfileDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModManifestLockfileDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModManifestLockfileDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModManifestLockfileDeltaPatchFaultInjection::FailDuringReplaceRollback {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModManifestLockfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during replace; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModManifestLockfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| ModManifestLockfileDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModManifestLockfileDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("remove_committed_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("remove_partial_new_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModManifestLockfileDeltaPatchStoreError::io("remove_rolled_back_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

// ============================================================================
// Deterministic JSON Writer
// ============================================================================

fn write_indent(out: &mut String, spaces: usize) {
    for _ in 0..spaces {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_json_string(out: &mut String, value: Option<&str>) {
    match value {
        Some(s) => write_json_string(out, s),
        None => out.push_str("null"),
    }
}

fn write_string_set_json(out: &mut String, values: &BTreeSet<String>, indent: usize) {
    if values.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = values.len();
    for (idx, item) in values.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = map.len();
    for (idx, (key, value)) in map.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": ");
        write_json_string(out, value);
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_engine_version_delta_json(
    out: &mut String,
    ev: &ModManifestLockfileDeltaEngineVersionChange,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"before\": ");
    write_json_string(out, &ev.before);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"after\": ");
    write_json_string(out, &ev.after);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_assets_map_json(
    out: &mut String,
    assets: &BTreeMap<String, ModManifestLockfileDeltaAssetChecksum>,
    indent: usize,
) {
    if assets.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = assets.len();
    for (idx, (path, asset)) in assets.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, path);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"byte_len\": {},", asset.byte_len);
        write_indent(out, indent + 4);
        out.push_str("\"content_blake3_hex\": ");
        write_json_string(out, &asset.content_blake3_hex);
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_source_record_json(
    out: &mut String,
    source: &ModManifestLockfileDeltaSourceRecord,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"source_kind\": ");
    write_json_string(out, source.source_kind.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"source_uri\": ");
    write_json_string(out, &source.source_uri);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"signature_status\": ");
    write_json_string(out, source.signature_status.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"signer_fingerprint_hex\": ");
    write_opt_json_string(out, source.signer_fingerprint_hex.as_deref());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"signature_blake3_hex\": ");
    write_opt_json_string(out, source.signature_blake3_hex.as_deref());
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_compat_constraint_json(
    out: &mut String,
    compat: &ModManifestLockfileDeltaCompatConstraint,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"min_engine_version\": ");
    write_json_string(out, &compat.min_engine_version);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"max_engine_version\": ");
    write_opt_json_string(out, compat.max_engine_version.as_deref());
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_dependencies_json(
    out: &mut String,
    deps: &[ModManifestLockfileDeltaDependencyRef],
    indent: usize,
) {
    if deps.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let total = deps.len();
    for (idx, dep) in deps.iter().enumerate() {
        write_indent(out, indent + 2);
        out.push_str("{\n");
        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &dep.mod_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"min_version\": ");
        write_json_string(out, &dep.min_version);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        let _ = writeln!(out, "\"optional\": {}", dep.optional);
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push(']');
}

fn write_entry_record_json(
    out: &mut String,
    entry: &ModManifestLockfileDeltaEntryRecord,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &entry.mod_id);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"version\": ");
    write_json_string(out, &entry.version);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"load_order\": {},", entry.load_order);
    write_indent(out, indent + 2);
    out.push_str("\"lock_level\": ");
    write_json_string(out, entry.lock_level.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"manifest_blake3_hex\": ");
    write_json_string(out, &entry.manifest_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"content_blake3_hex\": ");
    write_json_string(out, &entry.content_blake3_hex);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"assets\": ");
    write_assets_map_json(out, &entry.assets, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"source\": ");
    write_source_record_json(out, &entry.source, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"compat\": ");
    write_compat_constraint_json(out, &entry.compat, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"dependencies\": ");
    write_dependencies_json(out, &entry.dependencies, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &entry.tags, indent + 2);
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &entry.metadata, indent + 2);
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

fn write_entry_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModManifestLockfileDeltaEntryChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &change.mod_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &change.before {
            Some(rec) => write_entry_record_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &change.after {
            Some(rec) => write_entry_record_json(out, rec, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_protected_mod_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModManifestLockfileDeltaProtectedModChange>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let total = deltas.len();
    for (idx, (key, change)) in deltas.iter().enumerate() {
        write_indent(out, indent + 2);
        write_json_string(out, key);
        out.push_str(": {\n");
        write_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &change.mod_id);
        out.push_str(",\n");
        write_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, change.kind.as_str());
        out.push('\n');
        write_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < total {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, indent);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &ModManifestLockfileDeltaPatchStats, indent: usize) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"engine_version_changed\": {},",
        stats.engine_version_changed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"entries_added\": {},", stats.entries_added);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"entries_updated\": {},", stats.entries_updated);
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"entries_removed\": {},", stats.entries_removed);
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_mods_added\": {},",
        stats.protected_mods_added
    );
    write_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_mods_removed\": {},",
        stats.protected_mods_removed
    );
    write_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_changes\": {}", stats.total_changes);
    write_indent(out, indent);
    out.push('}');
}

fn write_preflight_audit_json(
    out: &mut String,
    audit: &ModManifestLockfileDeltaPreflightAudit,
    indent: usize,
) {
    out.push_str("{\n");
    write_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");
    write_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        let total = audit.findings.len();
        for (idx, item) in audit.findings.iter().enumerate() {
            write_indent(out, indent + 4);
            out.push_str("{\n");
            write_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &item.code);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"severity\": ");
            write_json_string(out, item.severity.as_str());
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"target\": ");
            write_json_string(out, &item.target);
            out.push_str(",\n");
            write_indent(out, indent + 6);
            out.push_str("\"message\": ");
            write_json_string(out, &item.message);
            out.push('\n');
            write_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < total {
                out.push(',');
            }
            out.push('\n');
        }
        write_indent(out, indent + 2);
        out.push(']');
    }
    out.push('\n');
    write_indent(out, indent);
    out.push('}');
}

// ============================================================================
// Strict Deterministic JSON Parser
// ============================================================================

#[derive(Debug, Clone)]
enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModManifestLockfileDeltaPatchStoreError {
        ModManifestLockfileDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        self.skip_ws();
        let value = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON document"));
        }
        Ok(value)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::NestingDepthExceeded {
                    depth,
                    max_depth: self.max_depth,
                },
            );
        }
        self.skip_ws();
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_unsigned_integer(),
            _ => Err(self.err(format!("unexpected JSON token byte 0x{b:02x}"))),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        value: JsonValue,
    ) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_unsigned_integer(
        &mut self,
    ) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        let start = self.pos;
        let Some(&first) = self.bytes.get(self.pos) else {
            return Err(self.err("expected digit in JSON integer"));
        };
        if first == b'0' {
            self.pos += 1;
            if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                return Err(self.err("leading zeros are not allowed in JSON numbers"));
            }
        } else {
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are not allowed in deterministic JSON"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in JSON integer"))?;
        slice
            .parse::<u64>()
            .map(JsonValue::U64)
            .map_err(|err| self.err(format!("invalid u64 JSON number: {err}")))
    }

    fn parse_string(&mut self) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(self.err("expected '\"' to start JSON string"));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated escape sequence in JSON string"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code_unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code_unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err(self.err("missing low surrogate in JSON \\u escape"));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err("invalid low surrogate in JSON \\u escape"));
                            }
                            let combined = 0x10000
                                + ((u32::from(code_unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let Some(ch) = char::from_u32(combined) else {
                                return Err(self.err("invalid Unicode scalar from surrogate pair"));
                            };
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                            return Err(self.err("unpaired low surrogate in JSON \\u escape"));
                        } else {
                            let Some(ch) = char::from_u32(u32::from(code_unit)) else {
                                return Err(self.err("invalid Unicode scalar in JSON \\u escape"));
                            };
                            out.push(ch);
                        }
                    }
                    _ => return Err(self.err(format!("invalid JSON escape byte 0x{esc:02x}"))),
                }
                continue;
            }
            if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            let remaining = std::str::from_utf8(&self.bytes[self.pos..])
                .map_err(|_| self.err("invalid UTF-8 inside JSON string"))?;
            let Some(ch) = remaining.chars().next() else {
                return Err(self.err("unexpected end of JSON string"));
            };
            out.push(ch);
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ModManifestLockfileDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape in JSON string"));
        };
        let text = std::str::from_utf8(slice)
            .map_err(|_| self.err("non-UTF-8 hex digits in \\uXXXX escape"))?;
        let parsed = u16::from_str_radix(text, 16)
            .map_err(|_| self.err("invalid hex digits in \\uXXXX escape"))?;
        self.pos += 4;
        Ok(parsed)
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::NestingDepthExceeded {
                    depth,
                    max_depth: self.max_depth,
                },
            );
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModManifestLockfileDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(
                ModManifestLockfileDeltaPatchStoreError::NestingDepthExceeded {
                    depth,
                    max_depth: self.max_depth,
                },
            );
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            self.pos += 1;
            let value = self.parse_value(depth)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => {
                    self.pos += 1;
                }
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModManifestLockfileDeltaPatchStoreError {
    ModManifestLockfileDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn expect_object<'a>(
    value: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModManifestLockfileDeltaPatchStoreError> {
    match value {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(
            context,
            format!("expected JSON object for {field}"),
        )),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    object_name: &str,
) -> Result<(), ModManifestLockfileDeltaPatchStoreError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {object_name}"),
            ));
        }
    }
    Ok(())
}

fn expect_u64(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, ModManifestLockfileDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::U64(v)) => Ok(*v),
        Some(_) => Err(json_err(
            context,
            format!("expected unsigned integer for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_u32(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, ModManifestLockfileDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    u32::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows u32")))
}

fn expect_usize(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<usize, ModManifestLockfileDeltaPatchStoreError> {
    let raw = expect_u64(map, key, context)?;
    usize::try_from(raw).map_err(|_| json_err(context, format!("field {key} overflows usize")))
}

fn expect_bool(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModManifestLockfileDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Bool(v)) => Ok(*v),
        Some(_) => Err(json_err(context, format!("expected boolean for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, ModManifestLockfileDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.clone()),
        Some(_) => Err(json_err(context, format!("expected string for {key}"))),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn expect_optional_string(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, ModManifestLockfileDeltaPatchStoreError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(json_err(
            context,
            format!("expected string or null for {key}"),
        )),
        None => Err(json_err(context, format!("missing required field {key}"))),
    }
}

fn decode_string_set(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, ModManifestLockfileDeltaPatchStoreError> {
    let JsonValue::Array(items) = value else {
        return Err(json_err(context, format!("expected array for {field}")));
    };
    let mut out = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(json_err(
                context,
                format!("expected string element in {field}"),
            ));
        };
        if !out.insert(s.clone()) {
            return Err(json_err(
                context,
                format!("duplicate element {s:?} in {field}"),
            ));
        }
    }
    Ok(out)
}

fn decode_string_map(
    value: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, ModManifestLockfileDeltaPatchStoreError> {
    let obj = expect_object(value, context, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::String(s) = v else {
            return Err(json_err(
                context,
                format!("expected string value for {field}.{k}"),
            ));
        };
        out.insert(k.clone(), s.clone());
    }
    Ok(out)
}

fn decode_entry_record(
    value: &JsonValue,
    context: &str,
) -> Result<ModManifestLockfileDeltaEntryRecord, ModManifestLockfileDeltaPatchStoreError> {
    let obj = expect_object(value, context, "ModManifestLockfileDeltaEntryRecord")?;
    reject_unknown_keys(
        obj,
        &[
            "mod_id",
            "version",
            "load_order",
            "lock_level",
            "manifest_blake3_hex",
            "content_blake3_hex",
            "assets",
            "source",
            "compat",
            "dependencies",
            "tags",
            "metadata",
        ],
        context,
        "ModManifestLockfileDeltaEntryRecord",
    )?;
    let lock_level_str = expect_string(obj, "lock_level", context)?;
    let lock_level = ModManifestLockfileDeltaLockLevel::from_exact_str(&lock_level_str)
        .ok_or_else(|| json_err(context, format!("invalid lock_level {lock_level_str:?}")))?;

    let assets_val = obj
        .get("assets")
        .ok_or_else(|| json_err(context, "missing required field assets"))?;
    let assets_obj = expect_object(assets_val, context, "assets")?;
    let mut assets = BTreeMap::new();
    for (path, v) in assets_obj {
        let a_obj = expect_object(v, context, "ModManifestLockfileDeltaAssetChecksum")?;
        reject_unknown_keys(
            a_obj,
            &["byte_len", "content_blake3_hex"],
            context,
            "ModManifestLockfileDeltaAssetChecksum",
        )?;
        assets.insert(
            path.clone(),
            ModManifestLockfileDeltaAssetChecksum {
                byte_len: expect_u64(a_obj, "byte_len", context)?,
                content_blake3_hex: expect_string(a_obj, "content_blake3_hex", context)?,
            },
        );
    }

    let source_val = obj
        .get("source")
        .ok_or_else(|| json_err(context, "missing required field source"))?;
    let source_obj = expect_object(source_val, context, "ModManifestLockfileDeltaSourceRecord")?;
    reject_unknown_keys(
        source_obj,
        &[
            "source_kind",
            "source_uri",
            "signature_status",
            "signer_fingerprint_hex",
            "signature_blake3_hex",
        ],
        context,
        "ModManifestLockfileDeltaSourceRecord",
    )?;
    let source_kind_str = expect_string(source_obj, "source_kind", context)?;
    let source_kind = ModManifestLockfileDeltaSourceKind::from_exact_str(&source_kind_str)
        .ok_or_else(|| json_err(context, format!("invalid source_kind {source_kind_str:?}")))?;
    let sig_status_str = expect_string(source_obj, "signature_status", context)?;
    let signature_status = ModManifestLockfileDeltaSignatureStatus::from_exact_str(&sig_status_str)
        .ok_or_else(|| {
            json_err(
                context,
                format!("invalid signature_status {sig_status_str:?}"),
            )
        })?;
    let source = ModManifestLockfileDeltaSourceRecord {
        source_kind,
        source_uri: expect_string(source_obj, "source_uri", context)?,
        signature_status,
        signer_fingerprint_hex: expect_optional_string(
            source_obj,
            "signer_fingerprint_hex",
            context,
        )?,
        signature_blake3_hex: expect_optional_string(source_obj, "signature_blake3_hex", context)?,
    };

    let compat_val = obj
        .get("compat")
        .ok_or_else(|| json_err(context, "missing required field compat"))?;
    let compat_obj = expect_object(
        compat_val,
        context,
        "ModManifestLockfileDeltaCompatConstraint",
    )?;
    reject_unknown_keys(
        compat_obj,
        &["min_engine_version", "max_engine_version"],
        context,
        "ModManifestLockfileDeltaCompatConstraint",
    )?;
    let compat = ModManifestLockfileDeltaCompatConstraint {
        min_engine_version: expect_string(compat_obj, "min_engine_version", context)?,
        max_engine_version: expect_optional_string(compat_obj, "max_engine_version", context)?,
    };

    let deps_val = obj
        .get("dependencies")
        .ok_or_else(|| json_err(context, "missing required field dependencies"))?;
    let JsonValue::Array(raw_deps) = deps_val else {
        return Err(json_err(context, "expected array for dependencies"));
    };
    let mut dependencies = Vec::with_capacity(raw_deps.len());
    for item in raw_deps {
        let d_obj = expect_object(item, context, "ModManifestLockfileDeltaDependencyRef")?;
        reject_unknown_keys(
            d_obj,
            &["mod_id", "min_version", "optional"],
            context,
            "ModManifestLockfileDeltaDependencyRef",
        )?;
        dependencies.push(ModManifestLockfileDeltaDependencyRef {
            mod_id: expect_string(d_obj, "mod_id", context)?,
            min_version: expect_string(d_obj, "min_version", context)?,
            optional: expect_bool(d_obj, "optional", context)?,
        });
    }

    let tags_val = obj
        .get("tags")
        .ok_or_else(|| json_err(context, "missing required field tags"))?;
    let meta_val = obj
        .get("metadata")
        .ok_or_else(|| json_err(context, "missing required field metadata"))?;

    Ok(ModManifestLockfileDeltaEntryRecord {
        mod_id: expect_string(obj, "mod_id", context)?,
        version: expect_string(obj, "version", context)?,
        load_order: expect_u32(obj, "load_order", context)?,
        lock_level,
        manifest_blake3_hex: expect_string(obj, "manifest_blake3_hex", context)?,
        content_blake3_hex: expect_string(obj, "content_blake3_hex", context)?,
        assets,
        source,
        compat,
        dependencies,
        tags: decode_string_set(tags_val, context, "tags")?,
        metadata: decode_string_map(meta_val, context, "metadata")?,
    })
}

fn decode_snapshot_from_json(
    value: &JsonValue,
    context: &str,
) -> Result<ModManifestLockfileDeltaPatchSnapshot, ModManifestLockfileDeltaPatchStoreError> {
    let map = expect_object(value, context, "ModManifestLockfileDeltaPatchSnapshot")?;
    reject_unknown_keys(
        map,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "previous_snapshot_blake3_hex",
            "author",
            "reason",
            "engine_version_delta",
            "entry_deltas",
            "protected_mod_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "payload_blake3_hex",
            "content_blake3_hex",
        ],
        context,
        "ModManifestLockfileDeltaPatchSnapshot",
    )?;

    let engine_version_delta = match map.get("engine_version_delta") {
        Some(JsonValue::Null) => None,
        Some(v) => {
            let ev_obj = expect_object(v, context, "ModManifestLockfileDeltaEngineVersionChange")?;
            reject_unknown_keys(
                ev_obj,
                &["before", "after"],
                context,
                "ModManifestLockfileDeltaEngineVersionChange",
            )?;
            Some(ModManifestLockfileDeltaEngineVersionChange {
                before: expect_string(ev_obj, "before", context)?,
                after: expect_string(ev_obj, "after", context)?,
            })
        }
        None => {
            return Err(json_err(
                context,
                "missing required field engine_version_delta",
            ));
        }
    };

    let ed_val = map
        .get("entry_deltas")
        .ok_or_else(|| json_err(context, "missing required field entry_deltas"))?;
    let ed_obj = expect_object(ed_val, context, "entry_deltas")?;
    let mut entry_deltas = BTreeMap::new();
    for (k, v) in ed_obj {
        let obj = expect_object(v, context, "ModManifestLockfileDeltaEntryChange")?;
        reject_unknown_keys(
            obj,
            &["mod_id", "kind", "before", "after"],
            context,
            "ModManifestLockfileDeltaEntryChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModManifestLockfileDeltaOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| json_err(context, format!("invalid entry delta kind {kind_str:?}")))?;
        let before = match obj.get("before") {
            Some(JsonValue::Null) => None,
            Some(b) => Some(decode_entry_record(b, context)?),
            None => return Err(json_err(context, "missing required field before")),
        };
        let after = match obj.get("after") {
            Some(JsonValue::Null) => None,
            Some(a) => Some(decode_entry_record(a, context)?),
            None => return Err(json_err(context, "missing required field after")),
        };
        entry_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaEntryChange {
                mod_id: expect_string(obj, "mod_id", context)?,
                kind,
                before,
                after,
            },
        );
    }

    let pmd_val = map
        .get("protected_mod_deltas")
        .ok_or_else(|| json_err(context, "missing required field protected_mod_deltas"))?;
    let pmd_obj = expect_object(pmd_val, context, "protected_mod_deltas")?;
    let mut protected_mod_deltas = BTreeMap::new();
    for (k, v) in pmd_obj {
        let obj = expect_object(v, context, "ModManifestLockfileDeltaProtectedModChange")?;
        reject_unknown_keys(
            obj,
            &["mod_id", "kind"],
            context,
            "ModManifestLockfileDeltaProtectedModChange",
        )?;
        let kind_str = expect_string(obj, "kind", context)?;
        let kind = ModManifestLockfileDeltaProtectedModOpKind::from_exact_str(&kind_str)
            .ok_or_else(|| {
                json_err(
                    context,
                    format!("invalid protected mod delta kind {kind_str:?}"),
                )
            })?;
        protected_mod_deltas.insert(
            k.clone(),
            ModManifestLockfileDeltaProtectedModChange {
                mod_id: expect_string(obj, "mod_id", context)?,
                kind,
            },
        );
    }

    let notes_val = map
        .get("approval_notes")
        .ok_or_else(|| json_err(context, "missing required field approval_notes"))?;
    let approval_notes = decode_string_map(notes_val, context, "approval_notes")?;

    let stats_val = map
        .get("stats")
        .ok_or_else(|| json_err(context, "missing required field stats"))?;
    let stats_obj = expect_object(stats_val, context, "stats")?;
    reject_unknown_keys(
        stats_obj,
        &[
            "engine_version_changed",
            "entries_added",
            "entries_updated",
            "entries_removed",
            "protected_mods_added",
            "protected_mods_removed",
            "total_changes",
        ],
        context,
        "ModManifestLockfileDeltaPatchStats",
    )?;
    let stats = ModManifestLockfileDeltaPatchStats {
        engine_version_changed: expect_bool(stats_obj, "engine_version_changed", context)?,
        entries_added: expect_usize(stats_obj, "entries_added", context)?,
        entries_updated: expect_usize(stats_obj, "entries_updated", context)?,
        entries_removed: expect_usize(stats_obj, "entries_removed", context)?,
        protected_mods_added: expect_usize(stats_obj, "protected_mods_added", context)?,
        protected_mods_removed: expect_usize(stats_obj, "protected_mods_removed", context)?,
        total_changes: expect_usize(stats_obj, "total_changes", context)?,
    };

    let audit_val = map
        .get("preflight_audit")
        .ok_or_else(|| json_err(context, "missing required field preflight_audit"))?;
    let audit_obj = expect_object(audit_val, context, "preflight_audit")?;
    reject_unknown_keys(
        audit_obj,
        &["verdict", "findings"],
        context,
        "ModManifestLockfileDeltaPreflightAudit",
    )?;
    let verdict_str = expect_string(audit_obj, "verdict", context)?;
    let verdict = ModManifestLockfileDeltaPreflightVerdict::from_exact_str(&verdict_str)
        .ok_or_else(|| json_err(context, format!("invalid verdict {verdict_str:?}")))?;
    let findings_val = audit_obj
        .get("findings")
        .ok_or_else(|| json_err(context, "missing required field findings"))?;
    let JsonValue::Array(raw_findings) = findings_val else {
        return Err(json_err(context, "expected array for findings"));
    };
    let mut findings = Vec::with_capacity(raw_findings.len());
    for item in raw_findings {
        let f_obj = expect_object(item, context, "ModManifestLockfileDeltaAuditFinding")?;
        reject_unknown_keys(
            f_obj,
            &["code", "severity", "target", "message"],
            context,
            "ModManifestLockfileDeltaAuditFinding",
        )?;
        let sev_str = expect_string(f_obj, "severity", context)?;
        let severity = ModManifestLockfileDeltaAuditSeverity::from_exact_str(&sev_str)
            .ok_or_else(|| json_err(context, format!("invalid severity {sev_str:?}")))?;
        findings.push(ModManifestLockfileDeltaAuditFinding {
            code: expect_string(f_obj, "code", context)?,
            severity,
            target: expect_string(f_obj, "target", context)?,
            message: expect_string(f_obj, "message", context)?,
        });
    }

    Ok(ModManifestLockfileDeltaPatchSnapshot {
        schema_version: expect_u32(map, "schema_version", context)?,
        patch_id: expect_string(map, "patch_id", context)?,
        sequence: expect_u64(map, "sequence", context)?,
        workspace_id: expect_string(map, "workspace_id", context)?,
        base_revision: expect_u64(map, "base_revision", context)?,
        target_revision: expect_u64(map, "target_revision", context)?,
        base_snapshot_blake3_hex: expect_string(map, "base_snapshot_blake3_hex", context)?,
        target_snapshot_blake3_hex: expect_string(map, "target_snapshot_blake3_hex", context)?,
        previous_snapshot_blake3_hex: expect_optional_string(
            map,
            "previous_snapshot_blake3_hex",
            context,
        )?,
        author: expect_string(map, "author", context)?,
        reason: expect_string(map, "reason", context)?,
        engine_version_delta,
        entry_deltas,
        protected_mod_deltas,
        approval_notes,
        stats,
        preflight_audit: ModManifestLockfileDeltaPreflightAudit { verdict, findings },
        payload_blake3_hex: expect_string(map, "payload_blake3_hex", context)?,
        content_blake3_hex: expect_string(map, "content_blake3_hex", context)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn hex_from_seed(seed: &str) -> String {
        encode_hex(blake3::hash(seed.as_bytes()).as_bytes())
    }

    fn make_entry(
        mod_id: &str,
        version: &str,
        load_order: u32,
        lock_level: ModManifestLockfileDeltaLockLevel,
    ) -> ModManifestLockfileDeltaEntryRecord {
        ModManifestLockfileDeltaEntryRecord::new(
            mod_id,
            version,
            load_order,
            lock_level,
            hex_from_seed(&format!("manifest:{mod_id}:{version}")),
            hex_from_seed(&format!("content:{mod_id}:{version}")),
            ModManifestLockfileDeltaSourceRecord {
                source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
                source_uri: format!("https://mods.unbound.dev/pkg/{mod_id}"),
                signature_status: ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
                signer_fingerprint_hex: Some(hex_from_seed("official-signer")),
                signature_blake3_hex: Some(hex_from_seed(&format!("sig:{mod_id}:{version}"))),
            },
            ModManifestLockfileDeltaCompatConstraint {
                min_engine_version: String::from("0.1.0"),
                max_engine_version: Some(String::from("2.0.0")),
            },
        )
        .expect("valid entry")
        .with_asset(
            format!("textures/{mod_id}_albedo.png"),
            ModManifestLockfileDeltaAssetChecksum::from_bytes(
                format!("pixels:{mod_id}:{version}").as_bytes(),
            ),
        )
        .with_tag("core")
        .with_metadata("channel", "stable")
    }

    fn sample_baseline(revision: u64) -> ModManifestLockfileBaselineSnapshot {
        let core = make_entry(
            "core-lib",
            "1.0.0",
            0,
            ModManifestLockfileDeltaLockLevel::Protected,
        );
        let pinned = make_entry(
            "net-sync",
            "1.2.0",
            1,
            ModManifestLockfileDeltaLockLevel::Pinned,
        );
        let ui = make_entry(
            "ui-pack",
            "0.9.0",
            2,
            ModManifestLockfileDeltaLockLevel::Standard,
        );
        ModManifestLockfileBaselineSnapshot {
            workspace_id: String::from("ws.survivor_lockfile"),
            revision,
            engine_version: String::from("0.5.0"),
            entries: BTreeMap::from([
                (String::from("core-lib"), core),
                (String::from("net-sync"), pinned),
                (String::from("ui-pack"), ui),
            ]),
            protected_mod_ids: BTreeSet::from([String::from("core-lib")]),
        }
    }

    #[test]
    fn canonical_ron_json_roundtrip_and_buffer_reuse() {
        let base = sample_baseline(1);
        assert!(base.is_mod_protected_or_pinned("core-lib"));
        assert!(base.is_mod_protected_or_pinned("net-sync"));
        assert!(!base.is_mod_protected_or_pinned("ui-pack"));

        let mut target = base.clone();
        target.revision = 2;
        target.engine_version = String::from("0.6.0");
        let ui_v2 = make_entry(
            "ui-pack",
            "1.0.0",
            2,
            ModManifestLockfileDeltaLockLevel::Standard,
        )
        .with_dependency(ModManifestLockfileDeltaDependencyRef {
            mod_id: String::from("core-lib"),
            min_version: String::from("1.0.0"),
            optional: false,
        });
        target.entries.insert(String::from("ui-pack"), ui_v2);
        target.entries.insert(
            String::from("audio-hd"),
            make_entry(
                "audio-hd",
                "0.4.0",
                3,
                ModManifestLockfileDeltaLockLevel::Advisory,
            ),
        );

        let snap = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "lockpatch-001",
            1,
            "release-bot",
            "upgrade ui-pack and add audio-hd",
            None,
            &base,
            &target,
            BTreeMap::from([(String::from("ticket"), String::from("spec-293"))]),
        )
        .expect("build patch");
        assert!(snap.stats.engine_version_changed);
        assert_eq!(snap.stats.entries_added, 1);
        assert_eq!(snap.stats.entries_updated, 1);
        assert_eq!(snap.stats.total_changes, 3);
        assert_eq!(
            snap.preflight_audit.verdict,
            ModManifestLockfileDeltaPreflightVerdict::Warning
        );

        let ron_a = snap.to_canonical_ron().expect("ron");
        let mut ron_buf = String::from("dirty-prefix");
        snap.to_canonical_ron_into(&mut ron_buf).expect("ron into");
        assert_eq!(ron_a, ron_buf);
        let crlf_ron = ron_a.replace('\n', "\r\n");
        let parsed_ron = parse_mod_manifest_lockfile_delta_patch_ron_str(&crlf_ron, "crlf_ron")
            .expect("parse ron");
        assert_eq!(parsed_ron, snap);

        let json_a = snap.to_canonical_json().expect("json");
        let mut json_buf = String::from("dirty-json");
        snap.to_canonical_json_into(&mut json_buf)
            .expect("json into");
        assert_eq!(json_a, json_buf);
        let parsed_json = parse_mod_manifest_lockfile_delta_patch_json_str(&json_a, "json_rt")
            .expect("parse json");
        assert_eq!(parsed_json, snap);
    }

    #[test]
    fn rejects_tampering_unknown_fields_dup_keys_and_json_floats() {
        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        target.entries.remove("ui-pack");
        let snap = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "lockpatch-tamper",
            1,
            "tester",
            "remove ui-pack",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");

        let mut tampered = snap.clone();
        tampered.reason = String::from("mutated reason");
        assert!(matches!(
            tampered.validate(),
            Err(ModManifestLockfileDeltaPatchStoreError::IntegrityMismatch { .. })
        ));

        let ron_text = snap.to_canonical_ron().expect("ron");
        let unknown_ron = ron_text.replacen(
            "schema_version: 1,",
            "schema_version: 1,\n    extra_field: true,",
            1,
        );
        assert!(matches!(
            parse_mod_manifest_lockfile_delta_patch_ron_str(&unknown_ron, "unknown_ron"),
            Err(ModManifestLockfileDeltaPatchStoreError::RonCodec { .. })
        ));

        let json_text = snap.to_canonical_json().expect("json");
        let float_json = json_text.replacen("\"sequence\": 1,", "\"sequence\": 1.5,", 1);
        assert!(matches!(
            parse_mod_manifest_lockfile_delta_patch_json_str(&float_json, "float_json"),
            Err(ModManifestLockfileDeltaPatchStoreError::JsonCodec { .. })
        ));

        let dup_json = json_text.replacen(
            "\"sequence\": 1,",
            "\"sequence\": 1,\n  \"sequence\": 1,",
            1,
        );
        assert!(matches!(
            parse_mod_manifest_lockfile_delta_patch_json_str(&dup_json, "dup_json"),
            Err(ModManifestLockfileDeltaPatchStoreError::JsonCodec { .. })
        ));
    }

    #[test]
    fn enforces_protected_and_pinned_approval_gates_with_zero_side_effects() {
        let base = sample_baseline(1);
        let mut target = base.clone();
        target.revision = 2;
        if let Some(core) = target.entries.get_mut("core-lib") {
            core.lock_level = ModManifestLockfileDeltaLockLevel::Standard;
        }
        target.entries.remove("net-sync");

        let snap = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "lockpatch-guarded",
            1,
            "tester",
            "downgrade core-lib and remove pinned net-sync",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build");
        assert_eq!(
            snap.preflight_audit.verdict,
            ModManifestLockfileDeltaPreflightVerdict::Blocked
        );

        let err1 =
            snap.apply_to_baseline(&base, &ModManifestLockfileDeltaApprovalOptions::default());
        assert!(matches!(
            err1,
            Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "PROTECTED_ENTRY_DOWNGRADE_BLOCKED",
                ..
            })
        ));

        let mut partial_opts = ModManifestLockfileDeltaApprovalOptions::default();
        partial_opts
            .approved_protected_mod_ids
            .insert(String::from("core-lib"));
        let err2 = snap.apply_to_baseline(&base, &partial_opts);
        assert!(matches!(
            err2,
            Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "PROTECTED_ENTRY_REMOVAL_BLOCKED",
                ..
            })
        ));

        // Invalid short token is rejected.
        let bad_token_opts =
            ModManifestLockfileDeltaApprovalOptions::default().with_approval_token("short");
        assert!(matches!(
            snap.apply_to_baseline(&base, &bad_token_opts),
            Err(ModManifestLockfileDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                ..
            })
        ));

        // Valid explicit approval token succeeds.
        let ok_opts = ModManifestLockfileDeltaApprovalOptions::default()
            .with_approval_token("APPROVE-LOCK-2026-001");
        let applied = snap
            .apply_to_baseline(&base, &ok_opts)
            .expect("approved apply");
        assert_eq!(applied, target);
    }

    #[test]
    fn fault_injection_quarantine_recovery_and_replay() {
        let dir = TempDir::new().expect("tempdir");
        let store = ModManifestLockfileDeltaPatchStore::open_with_config(
            dir.path(),
            ModManifestLockfileDeltaPatchStoreConfig {
                max_history: 4,
                max_quarantine: 2,
                max_payload_bytes: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            },
        )
        .expect("open");

        let b1 = sample_baseline(1);
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.entries.insert(
            String::from("audio-hd"),
            make_entry(
                "audio-hd",
                "1.0.0",
                3,
                ModManifestLockfileDeltaLockLevel::Advisory,
            ),
        );
        let mut b3 = b2.clone();
        b3.revision = 3;
        b3.entries.remove("ui-pack");

        let p1 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "lockpatch-seq-1",
            1,
            "tester",
            "add audio-hd",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        )
        .expect("p1");
        let r1 = store.save_snapshot(&p1).expect("save p1");
        assert_eq!(r1.saved_sequence, 1);

        let p2 = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "lockpatch-seq-2",
            2,
            "tester",
            "remove ui-pack",
            Some(p1.content_blake3_hex.clone()),
            &b2,
            &b3,
            BTreeMap::new(),
        )
        .expect("p2");

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModManifestLockfileDeltaPatchFaultInjection::FailBeforeReplace
            ),
            Err(ModManifestLockfileDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModManifestLockfileDeltaPatchFaultInjection::FailDuringReplaceRollback
            ),
            Err(ModManifestLockfileDeltaPatchStoreError::RolledBack { .. })
        ));
        assert_eq!(store.load_active().expect("load").as_ref(), Some(&p1));

        assert!(matches!(
            store.save_snapshot_with_fault(
                &p2,
                ModManifestLockfileDeltaPatchFaultInjection::SimulateHalfWriteCrash
            ),
            Err(ModManifestLockfileDeltaPatchStoreError::CrashSimulated { .. })
        ));
        assert!(store.load_active().is_err());

        let safe = store.load_active_safe().expect("safe load");
        assert_eq!(safe.snapshot.as_ref(), Some(&p1));
        assert_eq!(
            safe.source,
            Some(ModManifestLockfileDeltaPatchRecoverySource::Backup)
        );
        assert_eq!(safe.recovery.quarantined_files.len(), 1);
        assert!(!safe.recovery.removed_temp_files.is_empty());

        let rec2 = store.recover().expect("recover 2");
        assert!(!rec2.had_recovery_actions());

        store.save_snapshot(&p2).expect("save p2");
        let replay = store
            .replay_history_onto_baseline(
                &b1,
                None,
                &ModManifestLockfileDeltaApprovalOptions::default(),
            )
            .expect("replay");
        assert_eq!(replay.applied_sequences, vec![1, 2]);
        assert_eq!(replay.resulting_snapshot, b3);
    }
}
