use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer};
use crate::mod_resolver::ModLoadPlan;
use crate::uid::normalize_asset_path;

pub const MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION: u32 = 1;
pub const MAX_MOD_LOCKFILE_BYTES: usize = 16 * 1024 * 1024;
pub const MOD_MANIFEST_LOCKFILE_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-manifest-lockfile:v1\0";
pub const MOD_LOCKFILE_MOD_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-lockfile-mod-entry:v1\0";
pub const MOD_LOCKFILE_VERIFICATION_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-lockfile-verification:v1\0";
pub const MOD_LOCKFILE_DIFF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-lockfile-diff:v1\0";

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
pub enum ModLockfileError {
    DuplicateModId {
        mod_id: ModId,
    },
    InvalidAssetPath {
        mod_id: ModId,
        raw_path: String,
        reason: String,
    },
    DuplicateAssetPath {
        mod_id: ModId,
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
    ModDigestMismatch {
        mod_id: ModId,
        expected_hex: String,
        actual_hex: String,
    },
    SelfDigestMismatch {
        expected_hex: String,
        actual_hex: String,
    },
    NonCanonicalOrder {
        message: String,
    },
}

impl fmt::Display for ModLockfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateModId { mod_id } => {
                write!(f, "duplicate mod id `{mod_id}` in lockfile input")
            }
            Self::InvalidAssetPath {
                mod_id,
                raw_path,
                reason,
            } => write!(
                f,
                "invalid virtual asset path `{raw_path}` in mod `{mod_id}`: {reason}"
            ),
            Self::DuplicateAssetPath {
                mod_id,
                virtual_path,
            } => write!(
                f,
                "duplicate virtual asset path `{virtual_path}` in mod `{mod_id}`"
            ),
            Self::UnsupportedSchemaVersion { expected, actual } => write!(
                f,
                "unsupported mod lockfile schema version {actual} (expected {expected})"
            ),
            Self::SizeLimitExceeded { bytes, max_bytes } => write!(
                f,
                "mod lockfile payload size {bytes} bytes exceeds maximum {max_bytes} bytes"
            ),
            Self::Deserialize { message } => {
                write!(f, "failed to deserialize mod lockfile RON: {message}")
            }
            Self::ModDigestMismatch {
                mod_id,
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "mod `{mod_id}` content digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::SelfDigestMismatch {
                expected_hex,
                actual_hex,
            } => write!(
                f,
                "lockfile digest mismatch: expected {expected_hex}, computed {actual_hex}"
            ),
            Self::NonCanonicalOrder { message } => {
                write!(f, "non-canonical lockfile ordering: {message}")
            }
        }
    }
}

impl std::error::Error for ModLockfileError {}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockedAssetEntry {
    pub virtual_path: String,
    pub byte_len: u64,
    #[serde(with = "hex32_serde")]
    pub content_blake3: [u8; 32],
}

impl ModLockedAssetEntry {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileModInput {
    pub id: ModId,
    pub version: ModSemVer,
    pub load_order: usize,
    pub manifest_blake3: Option<[u8; 32]>,
    pub assets: Vec<ModLockedAssetEntry>,
}

impl ModLockfileModInput {
    #[must_use]
    pub fn new(id: ModId, version: ModSemVer, load_order: usize) -> Self {
        Self {
            id,
            version,
            load_order,
            manifest_blake3: None,
            assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_manifest_bytes(mut self, raw_manifest: &[u8]) -> Self {
        self.manifest_blake3 = Some(*blake3::hash(raw_manifest).as_bytes());
        self
    }

    #[must_use]
    pub fn with_manifest_blake3(mut self, digest: [u8; 32]) -> Self {
        self.manifest_blake3 = Some(digest);
        self
    }

    #[must_use]
    pub fn with_asset_bytes(mut self, virtual_path: impl Into<String>, bytes: &[u8]) -> Self {
        self.assets
            .push(ModLockedAssetEntry::from_bytes(virtual_path, bytes));
        self
    }

    #[must_use]
    pub fn with_asset_entry(mut self, entry: ModLockedAssetEntry) -> Self {
        self.assets.push(entry);
        self
    }

    #[must_use]
    pub fn with_assets<I>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = ModLockedAssetEntry>,
    {
        self.assets.extend(entries);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockedModEntry {
    pub load_order: usize,
    pub id: ModId,
    pub version: ModSemVer,
    #[serde(with = "opt_hex32_serde")]
    pub manifest_blake3: Option<[u8; 32]>,
    pub assets: BTreeMap<String, ModLockedAssetEntry>,
    #[serde(with = "hex32_serde")]
    pub mod_content_blake3: [u8; 32],
}

impl ModLockedModEntry {
    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.assets
            .values()
            .fold(0_u64, |acc, entry| acc.saturating_add(entry.byte_len))
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOCKFILE_MOD_DIGEST_DOMAIN);
        encode_locked_mod_body(out, self);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn mod_content_blake3_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.mod_content_blake3, &mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfile {
    pub schema_version: u32,
    pub mods: Vec<ModLockedModEntry>,
    #[serde(with = "hex32_serde")]
    pub lockfile_digest_blake3: [u8; 32],
}

impl ModManifestLockfile {
    #[must_use]
    pub fn empty() -> Self {
        let mut lockfile = Self {
            schema_version: MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION,
            mods: Vec::new(),
            lockfile_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(64);
        lockfile.lockfile_digest_blake3 = lockfile.compute_digest_blake3_into(&mut scratch);
        lockfile
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mods.is_empty()
    }

    #[must_use]
    pub fn mod_count(&self) -> usize {
        self.mods.len()
    }

    #[must_use]
    pub fn total_asset_count(&self) -> usize {
        self.mods.iter().map(ModLockedModEntry::asset_count).sum()
    }

    #[must_use]
    pub fn find_mod(&self, id: &ModId) -> Option<&ModLockedModEntry> {
        self.mods.iter().find(|entry| &entry.id == id)
    }

    #[must_use]
    pub fn mod_ids(&self) -> Vec<ModId> {
        self.mods.iter().map(|entry| entry.id.clone()).collect()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_MANIFEST_LOCKFILE_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        encode_len(out, self.mods.len());
        for entry in &self.mods {
            encode_locked_mod_body(out, entry);
            out.extend_from_slice(&entry.mod_content_blake3);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn verify_self_digest(&self) -> bool {
        let mut scratch = Vec::with_capacity(256);
        for entry in &self.mods {
            if entry.compute_digest_blake3_into(&mut scratch) != entry.mod_content_blake3 {
                return false;
            }
        }
        self.compute_digest_blake3_into(&mut scratch) == self.lockfile_digest_blake3
    }

    #[must_use]
    pub fn lockfile_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.lockfile_digest_blake3, &mut out);
        out
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), AssetError> {
        encode_canonical_ron_into(self, out)
    }

    pub fn to_canonical_ron(&self) -> Result<String, AssetError> {
        let mut out = String::with_capacity(512);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, ModLockfileError> {
        if raw.len() > MAX_MOD_LOCKFILE_BYTES {
            return Err(ModLockfileError::SizeLimitExceeded {
                bytes: raw.len(),
                max_bytes: MAX_MOD_LOCKFILE_BYTES,
            });
        }
        let parsed = ron::from_str::<Self>(raw).map_err(|err| ModLockfileError::Deserialize {
            message: err.to_string(),
        })?;
        parsed.validate_integrity()?;
        Ok(parsed)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_lockfile_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }

    fn validate_integrity(&self) -> Result<(), ModLockfileError> {
        if self.schema_version != MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION {
            return Err(ModLockfileError::UnsupportedSchemaVersion {
                expected: MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION,
                actual: self.schema_version,
            });
        }

        let mut seen_ids = BTreeSet::new();
        let mut prev_sort_key: Option<(usize, &ModId)> = None;
        let mut scratch = Vec::with_capacity(256);

        for entry in &self.mods {
            if !seen_ids.insert(entry.id.clone()) {
                return Err(ModLockfileError::DuplicateModId {
                    mod_id: entry.id.clone(),
                });
            }
            let current_key = (entry.load_order, &entry.id);
            if let Some(prev) = prev_sort_key
                && current_key < prev
            {
                return Err(ModLockfileError::NonCanonicalOrder {
                    message: format!(
                        "mod `{}` (load_order={}) appears out of canonical order",
                        entry.id, entry.load_order
                    ),
                });
            }
            prev_sort_key = Some(current_key);

            for (key_path, asset) in &entry.assets {
                let normalized = normalize_asset_path(key_path).map_err(|err| {
                    ModLockfileError::InvalidAssetPath {
                        mod_id: entry.id.clone(),
                        raw_path: key_path.clone(),
                        reason: err.to_string(),
                    }
                })?;
                if normalized != *key_path || normalized != asset.virtual_path {
                    return Err(ModLockfileError::InvalidAssetPath {
                        mod_id: entry.id.clone(),
                        raw_path: asset.virtual_path.clone(),
                        reason: format!(
                            "asset map key `{key_path}` and entry path `{}` must match canonical `{normalized}`",
                            asset.virtual_path
                        ),
                    });
                }
            }

            let computed_mod_digest = entry.compute_digest_blake3_into(&mut scratch);
            if computed_mod_digest != entry.mod_content_blake3 {
                let mut actual_hex = String::with_capacity(64);
                encode_lower_hex_into(&computed_mod_digest, &mut actual_hex);
                return Err(ModLockfileError::ModDigestMismatch {
                    mod_id: entry.id.clone(),
                    expected_hex: entry.mod_content_blake3_hex(),
                    actual_hex,
                });
            }
        }

        let computed_digest = self.compute_digest_blake3_into(&mut scratch);
        if computed_digest != self.lockfile_digest_blake3 {
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&computed_digest, &mut actual_hex);
            return Err(ModLockfileError::SelfDigestMismatch {
                expected_hex: self.lockfile_digest_hex(),
                actual_hex,
            });
        }

        Ok(())
    }
}

pub fn build_mod_lockfile<I>(inputs: I) -> Result<ModManifestLockfile, ModLockfileError>
where
    I: IntoIterator<Item = ModLockfileModInput>,
{
    let mut seen_mods = BTreeSet::new();
    let mut mods = Vec::new();
    let mut scratch = Vec::with_capacity(256);

    for input in inputs {
        if !seen_mods.insert(input.id.clone()) {
            return Err(ModLockfileError::DuplicateModId { mod_id: input.id });
        }

        let mut normalized_assets = BTreeMap::new();
        for asset in input.assets {
            let normalized_path = normalize_asset_path(&asset.virtual_path).map_err(|err| {
                ModLockfileError::InvalidAssetPath {
                    mod_id: input.id.clone(),
                    raw_path: asset.virtual_path.clone(),
                    reason: err.to_string(),
                }
            })?;
            let normalized_entry = ModLockedAssetEntry {
                virtual_path: normalized_path.clone(),
                byte_len: asset.byte_len,
                content_blake3: asset.content_blake3,
            };
            if normalized_assets
                .insert(normalized_path.clone(), normalized_entry)
                .is_some()
            {
                return Err(ModLockfileError::DuplicateAssetPath {
                    mod_id: input.id.clone(),
                    virtual_path: normalized_path,
                });
            }
        }

        let mut mod_entry = ModLockedModEntry {
            load_order: input.load_order,
            id: input.id,
            version: input.version,
            manifest_blake3: input.manifest_blake3,
            assets: normalized_assets,
            mod_content_blake3: [0_u8; 32],
        };
        mod_entry.mod_content_blake3 = mod_entry.compute_digest_blake3_into(&mut scratch);
        mods.push(mod_entry);
    }

    mods.sort_by(|left, right| {
        left.load_order
            .cmp(&right.load_order)
            .then_with(|| left.id.cmp(&right.id))
    });

    let mut lockfile = ModManifestLockfile {
        schema_version: MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION,
        mods,
        lockfile_digest_blake3: [0_u8; 32],
    };
    lockfile.lockfile_digest_blake3 = lockfile.compute_digest_blake3_into(&mut scratch);
    Ok(lockfile)
}

pub fn build_mod_lockfile_from_plan(
    plan: &ModLoadPlan,
    mod_assets: &BTreeMap<ModId, Vec<ModLockedAssetEntry>>,
    manifest_digests: &BTreeMap<ModId, [u8; 32]>,
) -> Result<ModManifestLockfile, ModLockfileError> {
    let inputs = plan.entries.iter().map(|entry| {
        let mut input =
            ModLockfileModInput::new(entry.id.clone(), entry.version.clone(), entry.index);
        if let Some(digest) = manifest_digests.get(&entry.id) {
            input = input.with_manifest_blake3(*digest);
        }
        if let Some(assets) = mod_assets.get(&entry.id) {
            input = input.with_assets(assets.iter().cloned());
        }
        input
    });
    build_mod_lockfile(inputs)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLockfileObservedMod {
    pub id: ModId,
    pub version: ModSemVer,
    pub load_order: Option<usize>,
    pub manifest_blake3: Option<[u8; 32]>,
    pub assets: Vec<ModLockedAssetEntry>,
}

impl ModLockfileObservedMod {
    #[must_use]
    pub fn new(id: ModId, version: ModSemVer) -> Self {
        Self {
            id,
            version,
            load_order: None,
            manifest_blake3: None,
            assets: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_load_order(mut self, load_order: usize) -> Self {
        self.load_order = Some(load_order);
        self
    }

    #[must_use]
    pub fn with_manifest_bytes(mut self, raw_manifest: &[u8]) -> Self {
        self.manifest_blake3 = Some(*blake3::hash(raw_manifest).as_bytes());
        self
    }

    #[must_use]
    pub fn with_manifest_blake3(mut self, digest: [u8; 32]) -> Self {
        self.manifest_blake3 = Some(digest);
        self
    }

    #[must_use]
    pub fn with_asset_bytes(mut self, virtual_path: impl Into<String>, bytes: &[u8]) -> Self {
        self.assets
            .push(ModLockedAssetEntry::from_bytes(virtual_path, bytes));
        self
    }

    #[must_use]
    pub fn with_asset_entry(mut self, entry: ModLockedAssetEntry) -> Self {
        self.assets.push(entry);
        self
    }

    #[must_use]
    pub fn with_assets<I>(mut self, entries: I) -> Self
    where
        I: IntoIterator<Item = ModLockedAssetEntry>,
    {
        self.assets.extend(entries);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModLockfileVerifyOptions {
    pub check_load_order: bool,
    pub allow_extra_mods: bool,
    pub allow_extra_assets: bool,
    pub verify_lockfile_self_digest: bool,
}

impl Default for ModLockfileVerifyOptions {
    fn default() -> Self {
        Self {
            check_load_order: true,
            allow_extra_mods: false,
            allow_extra_assets: false,
            verify_lockfile_self_digest: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileViolationKind {
    LockfileDigestMismatch,
    MissingMod,
    ExtraMod,
    VersionDrift,
    LoadOrderDrift,
    ManifestHashMismatch,
    MissingAsset,
    ExtraUnregisteredAsset,
    AssetHashTampered,
}

impl ModLockfileViolationKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockfileDigestMismatch => "lockfile_digest_mismatch",
            Self::MissingMod => "missing_mod",
            Self::ExtraMod => "extra_mod",
            Self::VersionDrift => "version_drift",
            Self::LoadOrderDrift => "load_order_drift",
            Self::ManifestHashMismatch => "manifest_hash_mismatch",
            Self::MissingAsset => "missing_asset",
            Self::ExtraUnregisteredAsset => "extra_unregistered_asset",
            Self::AssetHashTampered => "asset_hash_tampered",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::LockfileDigestMismatch => 0,
            Self::MissingMod => 1,
            Self::ExtraMod => 2,
            Self::VersionDrift => 3,
            Self::LoadOrderDrift => 4,
            Self::ManifestHashMismatch => 5,
            Self::MissingAsset => 6,
            Self::ExtraUnregisteredAsset => 7,
            Self::AssetHashTampered => 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileDiagnostic {
    pub kind: ModLockfileViolationKind,
    pub mod_id: Option<ModId>,
    pub virtual_path: Option<String>,
    pub expected: Option<String>,
    pub actual: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileVerificationStatus {
    Passed,
    Failed,
}

impl ModLockfileVerificationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Failed => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileVerificationReport {
    pub schema_version: u32,
    pub status: ModLockfileVerificationStatus,
    #[serde(with = "hex32_serde")]
    pub expected_lockfile_digest_blake3: [u8; 32],
    pub checked_mod_count: usize,
    pub checked_asset_count: usize,
    pub diagnostics: Vec<ModLockfileDiagnostic>,
    #[serde(with = "hex32_serde")]
    pub report_digest_blake3: [u8; 32],
}

impl ModLockfileVerificationReport {
    #[must_use]
    pub const fn is_passed(&self) -> bool {
        matches!(self.status, ModLockfileVerificationStatus::Passed)
    }

    #[must_use]
    pub const fn is_failed(&self) -> bool {
        matches!(self.status, ModLockfileVerificationStatus::Failed)
    }

    #[must_use]
    pub fn violation_count(&self) -> usize {
        self.diagnostics.len()
    }

    #[must_use]
    pub fn count_by_kind(&self, kind: ModLockfileViolationKind) -> usize {
        self.diagnostics
            .iter()
            .filter(|diag| diag.kind == kind)
            .count()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOCKFILE_VERIFICATION_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.push(self.status.tag());
        out.extend_from_slice(&self.expected_lockfile_digest_blake3);
        encode_len(out, self.checked_mod_count);
        encode_len(out, self.checked_asset_count);
        encode_len(out, self.diagnostics.len());
        for diag in &self.diagnostics {
            out.push(diag.kind.tag());
            encode_opt_str(out, diag.mod_id.as_ref().map(ModId::as_str));
            encode_opt_str(out, diag.virtual_path.as_deref());
            encode_opt_str(out, diag.expected.as_deref());
            encode_opt_str(out, diag.actual.as_deref());
            encode_str(out, &diag.message);
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn report_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.report_digest_blake3, &mut out);
        out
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

pub fn verify_mod_lockfile<I>(
    lockfile: &ModManifestLockfile,
    observed: I,
) -> ModLockfileVerificationReport
where
    I: IntoIterator<Item = ModLockfileObservedMod>,
{
    verify_mod_lockfile_with_options(lockfile, observed, &ModLockfileVerifyOptions::default())
}

pub fn verify_mod_lockfile_with_options<I>(
    lockfile: &ModManifestLockfile,
    observed: I,
    options: &ModLockfileVerifyOptions,
) -> ModLockfileVerificationReport
where
    I: IntoIterator<Item = ModLockfileObservedMod>,
{
    let mut diagnostics = Vec::new();
    let mut scratch = Vec::with_capacity(256);

    if options.verify_lockfile_self_digest {
        for entry in &lockfile.mods {
            let computed = entry.compute_digest_blake3_into(&mut scratch);
            if computed != entry.mod_content_blake3 {
                let mut actual_hex = String::with_capacity(64);
                encode_lower_hex_into(&computed, &mut actual_hex);
                diagnostics.push(ModLockfileDiagnostic {
                    kind: ModLockfileViolationKind::LockfileDigestMismatch,
                    mod_id: Some(entry.id.clone()),
                    virtual_path: None,
                    expected: Some(entry.mod_content_blake3_hex()),
                    actual: Some(actual_hex),
                    message: format!(
                        "locked mod `{}` content digest does not match canonical body",
                        entry.id
                    ),
                });
            }
        }
        let computed_lockfile_digest = lockfile.compute_digest_blake3_into(&mut scratch);
        if computed_lockfile_digest != lockfile.lockfile_digest_blake3 {
            let mut actual_hex = String::with_capacity(64);
            encode_lower_hex_into(&computed_lockfile_digest, &mut actual_hex);
            diagnostics.push(ModLockfileDiagnostic {
                kind: ModLockfileViolationKind::LockfileDigestMismatch,
                mod_id: None,
                virtual_path: None,
                expected: Some(lockfile.lockfile_digest_hex()),
                actual: Some(actual_hex),
                message: String::from(
                    "lockfile overall digest does not match canonical lockfile body",
                ),
            });
        }
    }

    struct NormalizedObservedMod {
        version: ModSemVer,
        load_order: Option<usize>,
        manifest_blake3: Option<[u8; 32]>,
        assets: BTreeMap<String, ModLockedAssetEntry>,
        invalid_paths: Vec<(String, String)>,
    }

    let mut observed_map: BTreeMap<ModId, NormalizedObservedMod> = BTreeMap::new();
    for obs in observed {
        let mut assets = BTreeMap::new();
        let mut invalid_paths = Vec::new();
        for asset in obs.assets {
            match normalize_asset_path(&asset.virtual_path) {
                Ok(normalized) => {
                    assets.insert(
                        normalized.clone(),
                        ModLockedAssetEntry {
                            virtual_path: normalized,
                            byte_len: asset.byte_len,
                            content_blake3: asset.content_blake3,
                        },
                    );
                }
                Err(err) => {
                    invalid_paths.push((asset.virtual_path, err.to_string()));
                }
            }
        }
        invalid_paths.sort();
        observed_map.insert(
            obs.id,
            NormalizedObservedMod {
                version: obs.version,
                load_order: obs.load_order,
                manifest_blake3: obs.manifest_blake3,
                assets,
                invalid_paths,
            },
        );
    }

    let mut locked_ids = BTreeSet::new();
    let mut checked_asset_count = 0_usize;

    for locked_mod in &lockfile.mods {
        locked_ids.insert(locked_mod.id.clone());
        let Some(actual_mod) = observed_map.get(&locked_mod.id) else {
            diagnostics.push(ModLockfileDiagnostic {
                kind: ModLockfileViolationKind::MissingMod,
                mod_id: Some(locked_mod.id.clone()),
                virtual_path: None,
                expected: Some(locked_mod.version.to_string()),
                actual: None,
                message: format!(
                    "expected mod `{}` version {} is missing",
                    locked_mod.id, locked_mod.version
                ),
            });
            continue;
        };

        if actual_mod.version != locked_mod.version {
            diagnostics.push(ModLockfileDiagnostic {
                kind: ModLockfileViolationKind::VersionDrift,
                mod_id: Some(locked_mod.id.clone()),
                virtual_path: None,
                expected: Some(locked_mod.version.to_string()),
                actual: Some(actual_mod.version.to_string()),
                message: format!(
                    "mod `{}` version drifted from {} to {}",
                    locked_mod.id, locked_mod.version, actual_mod.version
                ),
            });
        }

        if options.check_load_order
            && let Some(actual_order) = actual_mod.load_order
            && actual_order != locked_mod.load_order
        {
            diagnostics.push(ModLockfileDiagnostic {
                kind: ModLockfileViolationKind::LoadOrderDrift,
                mod_id: Some(locked_mod.id.clone()),
                virtual_path: None,
                expected: Some(locked_mod.load_order.to_string()),
                actual: Some(actual_order.to_string()),
                message: format!(
                    "mod `{}` load order drifted from {} to {actual_order}",
                    locked_mod.id, locked_mod.load_order
                ),
            });
        }

        if let Some(expected_manifest_digest) = locked_mod.manifest_blake3
            && actual_mod.manifest_blake3 != Some(expected_manifest_digest)
        {
            let mut expected_hex = String::with_capacity(64);
            encode_lower_hex_into(&expected_manifest_digest, &mut expected_hex);
            let actual_hex = actual_mod.manifest_blake3.map(|digest| {
                let mut hex = String::with_capacity(64);
                encode_lower_hex_into(&digest, &mut hex);
                hex
            });
            diagnostics.push(ModLockfileDiagnostic {
                kind: ModLockfileViolationKind::ManifestHashMismatch,
                mod_id: Some(locked_mod.id.clone()),
                virtual_path: None,
                expected: Some(expected_hex),
                actual: actual_hex,
                message: format!("mod `{}` manifest BLAKE3 digest mismatch", locked_mod.id),
            });
        }

        for (vpath, expected_asset) in &locked_mod.assets {
            checked_asset_count = checked_asset_count.saturating_add(1);
            let Some(actual_asset) = actual_mod.assets.get(vpath) else {
                diagnostics.push(ModLockfileDiagnostic {
                    kind: ModLockfileViolationKind::MissingAsset,
                    mod_id: Some(locked_mod.id.clone()),
                    virtual_path: Some(vpath.clone()),
                    expected: Some(format!(
                        "{}:{}B",
                        expected_asset.content_blake3_hex(),
                        expected_asset.byte_len
                    )),
                    actual: None,
                    message: format!(
                        "locked asset `{vpath}` in mod `{}` is missing",
                        locked_mod.id
                    ),
                });
                continue;
            };

            if actual_asset.content_blake3 != expected_asset.content_blake3
                || actual_asset.byte_len != expected_asset.byte_len
            {
                diagnostics.push(ModLockfileDiagnostic {
                    kind: ModLockfileViolationKind::AssetHashTampered,
                    mod_id: Some(locked_mod.id.clone()),
                    virtual_path: Some(vpath.clone()),
                    expected: Some(format!(
                        "{}:{}B",
                        expected_asset.content_blake3_hex(),
                        expected_asset.byte_len
                    )),
                    actual: Some(format!(
                        "{}:{}B",
                        actual_asset.content_blake3_hex(),
                        actual_asset.byte_len
                    )),
                    message: format!(
                        "asset `{vpath}` in mod `{}` failed BLAKE3/size integrity check",
                        locked_mod.id
                    ),
                });
            }
        }

        if !options.allow_extra_assets {
            for (vpath, actual_asset) in &actual_mod.assets {
                if !locked_mod.assets.contains_key(vpath) {
                    diagnostics.push(ModLockfileDiagnostic {
                        kind: ModLockfileViolationKind::ExtraUnregisteredAsset,
                        mod_id: Some(locked_mod.id.clone()),
                        virtual_path: Some(vpath.clone()),
                        expected: None,
                        actual: Some(format!(
                            "{}:{}B",
                            actual_asset.content_blake3_hex(),
                            actual_asset.byte_len
                        )),
                        message: format!(
                            "unregistered extra asset `{vpath}` found in mod `{}`",
                            locked_mod.id
                        ),
                    });
                }
            }
            for (raw_path, reason) in &actual_mod.invalid_paths {
                diagnostics.push(ModLockfileDiagnostic {
                    kind: ModLockfileViolationKind::ExtraUnregisteredAsset,
                    mod_id: Some(locked_mod.id.clone()),
                    virtual_path: Some(raw_path.clone()),
                    expected: None,
                    actual: Some(reason.clone()),
                    message: format!(
                        "invalid unregistered asset path `{raw_path}` in mod `{}`: {reason}",
                        locked_mod.id
                    ),
                });
            }
        }
    }

    if !options.allow_extra_mods {
        for (obs_id, obs_mod) in &observed_map {
            if !locked_ids.contains(obs_id) {
                diagnostics.push(ModLockfileDiagnostic {
                    kind: ModLockfileViolationKind::ExtraMod,
                    mod_id: Some(obs_id.clone()),
                    virtual_path: None,
                    expected: None,
                    actual: Some(obs_mod.version.to_string()),
                    message: format!(
                        "unexpected mod `{obs_id}` version {} is not registered in lockfile",
                        obs_mod.version
                    ),
                });
            }
        }
    }

    diagnostics.sort_by(|left, right| {
        left.mod_id
            .cmp(&right.mod_id)
            .then_with(|| left.virtual_path.cmp(&right.virtual_path))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.expected.cmp(&right.expected))
            .then_with(|| left.actual.cmp(&right.actual))
            .then_with(|| left.message.cmp(&right.message))
    });

    let status = if diagnostics.is_empty() {
        ModLockfileVerificationStatus::Passed
    } else {
        ModLockfileVerificationStatus::Failed
    };

    let mut report = ModLockfileVerificationReport {
        schema_version: MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION,
        status,
        expected_lockfile_digest_blake3: lockfile.lockfile_digest_blake3,
        checked_mod_count: lockfile.mods.len(),
        checked_asset_count,
        diagnostics,
        report_digest_blake3: [0_u8; 32],
    };
    report.report_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileModChangeKind {
    Added,
    Removed,
    Modified,
}

impl ModLockfileModChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Modified => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLockfileAssetChangeKind {
    Added,
    Removed,
    Modified,
}

impl ModLockfileAssetChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::Modified => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileAssetDiffEntry {
    pub virtual_path: String,
    pub kind: ModLockfileAssetChangeKind,
    pub before_bytes: Option<u64>,
    pub after_bytes: Option<u64>,
    #[serde(with = "opt_hex32_serde")]
    pub before_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex32_serde")]
    pub after_blake3: Option<[u8; 32]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileModDiffEntry {
    pub id: ModId,
    pub kind: ModLockfileModChangeKind,
    pub before_version: Option<ModSemVer>,
    pub after_version: Option<ModSemVer>,
    pub before_load_order: Option<usize>,
    pub after_load_order: Option<usize>,
    #[serde(with = "opt_hex32_serde")]
    pub before_manifest_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex32_serde")]
    pub after_manifest_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex32_serde")]
    pub before_mod_content_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex32_serde")]
    pub after_mod_content_blake3: Option<[u8; 32]>,
    pub asset_changes: Vec<ModLockfileAssetDiffEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileDiffReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub before_lockfile_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub after_lockfile_digest_blake3: [u8; 32],
    pub mod_changes: Vec<ModLockfileModDiffEntry>,
    pub added_mods: usize,
    pub removed_mods: usize,
    pub modified_mods: usize,
    pub added_assets: usize,
    pub removed_assets: usize,
    pub modified_assets: usize,
    #[serde(with = "hex32_serde")]
    pub diff_digest_blake3: [u8; 32],
}

impl ModLockfileDiffReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mod_changes.is_empty()
    }

    #[must_use]
    pub fn has_changes(&self) -> bool {
        !self.mod_changes.is_empty()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_LOCKFILE_DIFF_DIGEST_DOMAIN);
        encode_u32(out, self.schema_version);
        out.extend_from_slice(&self.before_lockfile_digest_blake3);
        out.extend_from_slice(&self.after_lockfile_digest_blake3);
        encode_len(out, self.added_mods);
        encode_len(out, self.removed_mods);
        encode_len(out, self.modified_mods);
        encode_len(out, self.added_assets);
        encode_len(out, self.removed_assets);
        encode_len(out, self.modified_assets);
        encode_len(out, self.mod_changes.len());
        for change in &self.mod_changes {
            encode_str(out, change.id.as_str());
            out.push(change.kind.tag());
            encode_opt_semver(out, change.before_version.as_ref());
            encode_opt_semver(out, change.after_version.as_ref());
            encode_opt_usize(out, change.before_load_order);
            encode_opt_usize(out, change.after_load_order);
            encode_opt_hash32(out, change.before_manifest_blake3.as_ref());
            encode_opt_hash32(out, change.after_manifest_blake3.as_ref());
            encode_opt_hash32(out, change.before_mod_content_blake3.as_ref());
            encode_opt_hash32(out, change.after_mod_content_blake3.as_ref());
            encode_len(out, change.asset_changes.len());
            for asset in &change.asset_changes {
                encode_str(out, &asset.virtual_path);
                out.push(asset.kind.tag());
                encode_opt_u64(out, asset.before_bytes);
                encode_opt_u64(out, asset.after_bytes);
                encode_opt_hash32(out, asset.before_blake3.as_ref());
                encode_opt_hash32(out, asset.after_blake3.as_ref());
            }
        }
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn diff_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.diff_digest_blake3, &mut out);
        out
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
        write_diff_report_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

#[must_use]
pub fn diff_mod_lockfiles(
    before: &ModManifestLockfile,
    after: &ModManifestLockfile,
) -> ModLockfileDiffReport {
    let before_map: BTreeMap<&ModId, &ModLockedModEntry> =
        before.mods.iter().map(|entry| (&entry.id, entry)).collect();
    let after_map: BTreeMap<&ModId, &ModLockedModEntry> =
        after.mods.iter().map(|entry| (&entry.id, entry)).collect();

    let mut all_ids = BTreeSet::new();
    for id in before_map.keys() {
        all_ids.insert((*id).clone());
    }
    for id in after_map.keys() {
        all_ids.insert((*id).clone());
    }

    let mut mod_changes = Vec::new();
    let mut added_mods = 0_usize;
    let mut removed_mods = 0_usize;
    let mut modified_mods = 0_usize;
    let mut added_assets = 0_usize;
    let mut removed_assets = 0_usize;
    let mut modified_assets = 0_usize;

    for id in all_ids {
        match (before_map.get(&id).copied(), after_map.get(&id).copied()) {
            (None, Some(after_mod)) => {
                added_mods += 1;
                let asset_changes: Vec<ModLockfileAssetDiffEntry> = after_mod
                    .assets
                    .values()
                    .map(|asset| {
                        added_assets += 1;
                        ModLockfileAssetDiffEntry {
                            virtual_path: asset.virtual_path.clone(),
                            kind: ModLockfileAssetChangeKind::Added,
                            before_bytes: None,
                            after_bytes: Some(asset.byte_len),
                            before_blake3: None,
                            after_blake3: Some(asset.content_blake3),
                        }
                    })
                    .collect();
                mod_changes.push(ModLockfileModDiffEntry {
                    id,
                    kind: ModLockfileModChangeKind::Added,
                    before_version: None,
                    after_version: Some(after_mod.version.clone()),
                    before_load_order: None,
                    after_load_order: Some(after_mod.load_order),
                    before_manifest_blake3: None,
                    after_manifest_blake3: after_mod.manifest_blake3,
                    before_mod_content_blake3: None,
                    after_mod_content_blake3: Some(after_mod.mod_content_blake3),
                    asset_changes,
                });
            }
            (Some(before_mod), None) => {
                removed_mods += 1;
                let asset_changes: Vec<ModLockfileAssetDiffEntry> = before_mod
                    .assets
                    .values()
                    .map(|asset| {
                        removed_assets += 1;
                        ModLockfileAssetDiffEntry {
                            virtual_path: asset.virtual_path.clone(),
                            kind: ModLockfileAssetChangeKind::Removed,
                            before_bytes: Some(asset.byte_len),
                            after_bytes: None,
                            before_blake3: Some(asset.content_blake3),
                            after_blake3: None,
                        }
                    })
                    .collect();
                mod_changes.push(ModLockfileModDiffEntry {
                    id,
                    kind: ModLockfileModChangeKind::Removed,
                    before_version: Some(before_mod.version.clone()),
                    after_version: None,
                    before_load_order: Some(before_mod.load_order),
                    after_load_order: None,
                    before_manifest_blake3: before_mod.manifest_blake3,
                    after_manifest_blake3: None,
                    before_mod_content_blake3: Some(before_mod.mod_content_blake3),
                    after_mod_content_blake3: None,
                    asset_changes,
                });
            }
            (Some(before_mod), Some(after_mod)) => {
                let mut asset_paths = BTreeSet::new();
                for path in before_mod.assets.keys() {
                    asset_paths.insert(path.as_str());
                }
                for path in after_mod.assets.keys() {
                    asset_paths.insert(path.as_str());
                }

                let mut asset_changes = Vec::new();
                for path in asset_paths {
                    match (before_mod.assets.get(path), after_mod.assets.get(path)) {
                        (None, Some(after_asset)) => {
                            added_assets += 1;
                            asset_changes.push(ModLockfileAssetDiffEntry {
                                virtual_path: path.to_owned(),
                                kind: ModLockfileAssetChangeKind::Added,
                                before_bytes: None,
                                after_bytes: Some(after_asset.byte_len),
                                before_blake3: None,
                                after_blake3: Some(after_asset.content_blake3),
                            });
                        }
                        (Some(before_asset), None) => {
                            removed_assets += 1;
                            asset_changes.push(ModLockfileAssetDiffEntry {
                                virtual_path: path.to_owned(),
                                kind: ModLockfileAssetChangeKind::Removed,
                                before_bytes: Some(before_asset.byte_len),
                                after_bytes: None,
                                before_blake3: Some(before_asset.content_blake3),
                                after_blake3: None,
                            });
                        }
                        (Some(before_asset), Some(after_asset)) => {
                            if before_asset.content_blake3 != after_asset.content_blake3
                                || before_asset.byte_len != after_asset.byte_len
                            {
                                modified_assets += 1;
                                asset_changes.push(ModLockfileAssetDiffEntry {
                                    virtual_path: path.to_owned(),
                                    kind: ModLockfileAssetChangeKind::Modified,
                                    before_bytes: Some(before_asset.byte_len),
                                    after_bytes: Some(after_asset.byte_len),
                                    before_blake3: Some(before_asset.content_blake3),
                                    after_blake3: Some(after_asset.content_blake3),
                                });
                            }
                        }
                        (None, None) => {}
                    }
                }

                let metadata_changed = before_mod.version != after_mod.version
                    || before_mod.load_order != after_mod.load_order
                    || before_mod.manifest_blake3 != after_mod.manifest_blake3
                    || before_mod.mod_content_blake3 != after_mod.mod_content_blake3;

                if metadata_changed || !asset_changes.is_empty() {
                    modified_mods += 1;
                    mod_changes.push(ModLockfileModDiffEntry {
                        id,
                        kind: ModLockfileModChangeKind::Modified,
                        before_version: Some(before_mod.version.clone()),
                        after_version: Some(after_mod.version.clone()),
                        before_load_order: Some(before_mod.load_order),
                        after_load_order: Some(after_mod.load_order),
                        before_manifest_blake3: before_mod.manifest_blake3,
                        after_manifest_blake3: after_mod.manifest_blake3,
                        before_mod_content_blake3: Some(before_mod.mod_content_blake3),
                        after_mod_content_blake3: Some(after_mod.mod_content_blake3),
                        asset_changes,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut report = ModLockfileDiffReport {
        schema_version: MOD_MANIFEST_LOCKFILE_SCHEMA_VERSION,
        before_lockfile_digest_blake3: before.lockfile_digest_blake3,
        after_lockfile_digest_blake3: after.lockfile_digest_blake3,
        mod_changes,
        added_mods,
        removed_mods,
        modified_mods,
        added_assets,
        removed_assets,
        modified_assets,
        diff_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(256);
    report.diff_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

fn encode_locked_mod_body(out: &mut Vec<u8>, entry: &ModLockedModEntry) {
    encode_len(out, entry.load_order);
    encode_str(out, entry.id.as_str());
    encode_semver(out, &entry.version);
    encode_opt_hash32(out, entry.manifest_blake3.as_ref());
    encode_len(out, entry.assets.len());
    for (path, asset) in &entry.assets {
        encode_str(out, path);
        encode_str(out, &asset.virtual_path);
        encode_u64(out, asset.byte_len);
        out.extend_from_slice(&asset.content_blake3);
    }
}

fn encode_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_u64(out: &mut Vec<u8>, value: u64) {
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

fn encode_opt_usize(out: &mut Vec<u8>, value: Option<usize>) {
    match value {
        Some(val) => {
            out.push(1);
            encode_len(out, val);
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

fn encode_opt_semver(out: &mut Vec<u8>, version: Option<&ModSemVer>) {
    match version {
        Some(ver) => {
            out.push(1);
            encode_semver(out, ver);
        }
        None => out.push(0),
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

    fn write_opt_str(&mut self, value: Option<&str>) {
        match value {
            Some(text) => self.write_str(text),
            None => self.buf.push_str("null"),
        }
    }

    fn write_u64(&mut self, value: u64) {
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

    fn write_opt_usize(&mut self, value: Option<usize>) {
        match value {
            Some(num) => self.write_usize(num),
            None => self.buf.push_str("null"),
        }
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

fn write_lockfile_json(writer: &mut JsonWriter<'_>, lockfile: &ModManifestLockfile) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(lockfile.schema_version));

    writer.field("lockfile_digest_blake3", false);
    writer.write_hash32(&lockfile.lockfile_digest_blake3);

    writer.field("mods", false);
    writer.begin_array();
    for (idx, entry) in lockfile.mods.iter().enumerate() {
        writer.array_item(idx == 0);
        write_locked_mod_json(writer, entry);
    }
    writer.end_array(lockfile.mods.is_empty());

    writer.end_object(false);
}

fn write_locked_mod_json(writer: &mut JsonWriter<'_>, entry: &ModLockedModEntry) {
    writer.begin_object();
    writer.field("load_order", true);
    writer.write_usize(entry.load_order);

    writer.field("id", false);
    writer.write_str(entry.id.as_str());

    writer.field("version", false);
    let version_str = entry.version.to_string();
    writer.write_str(&version_str);

    writer.field("manifest_blake3", false);
    writer.write_opt_hash32(entry.manifest_blake3.as_ref());

    writer.field("mod_content_blake3", false);
    writer.write_hash32(&entry.mod_content_blake3);

    writer.field("assets", false);
    writer.begin_array();
    for (idx, asset) in entry.assets.values().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("virtual_path", true);
        writer.write_str(&asset.virtual_path);
        writer.field("byte_len", false);
        writer.write_u64(asset.byte_len);
        writer.field("content_blake3", false);
        writer.write_hash32(&asset.content_blake3);
        writer.end_object(false);
    }
    writer.end_array(entry.assets.is_empty());

    writer.end_object(false);
}

fn write_verification_report_json(
    writer: &mut JsonWriter<'_>,
    report: &ModLockfileVerificationReport,
) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));

    writer.field("status", false);
    writer.write_str(report.status.as_str());

    writer.field("expected_lockfile_digest_blake3", false);
    writer.write_hash32(&report.expected_lockfile_digest_blake3);

    writer.field("checked_mod_count", false);
    writer.write_usize(report.checked_mod_count);

    writer.field("checked_asset_count", false);
    writer.write_usize(report.checked_asset_count);

    writer.field("report_digest_blake3", false);
    writer.write_hash32(&report.report_digest_blake3);

    writer.field("diagnostics", false);
    writer.begin_array();
    for (idx, diag) in report.diagnostics.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("kind", true);
        writer.write_str(diag.kind.as_str());
        writer.field("mod_id", false);
        writer.write_opt_str(diag.mod_id.as_ref().map(ModId::as_str));
        writer.field("virtual_path", false);
        writer.write_opt_str(diag.virtual_path.as_deref());
        writer.field("expected", false);
        writer.write_opt_str(diag.expected.as_deref());
        writer.field("actual", false);
        writer.write_opt_str(diag.actual.as_deref());
        writer.field("message", false);
        writer.write_str(&diag.message);
        writer.end_object(false);
    }
    writer.end_array(report.diagnostics.is_empty());

    writer.end_object(false);
}

fn write_diff_report_json(writer: &mut JsonWriter<'_>, report: &ModLockfileDiffReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));

    writer.field("before_lockfile_digest_blake3", false);
    writer.write_hash32(&report.before_lockfile_digest_blake3);

    writer.field("after_lockfile_digest_blake3", false);
    writer.write_hash32(&report.after_lockfile_digest_blake3);

    writer.field("added_mods", false);
    writer.write_usize(report.added_mods);

    writer.field("removed_mods", false);
    writer.write_usize(report.removed_mods);

    writer.field("modified_mods", false);
    writer.write_usize(report.modified_mods);

    writer.field("added_assets", false);
    writer.write_usize(report.added_assets);

    writer.field("removed_assets", false);
    writer.write_usize(report.removed_assets);

    writer.field("modified_assets", false);
    writer.write_usize(report.modified_assets);

    writer.field("diff_digest_blake3", false);
    writer.write_hash32(&report.diff_digest_blake3);

    writer.field("mod_changes", false);
    writer.begin_array();
    for (idx, change) in report.mod_changes.iter().enumerate() {
        writer.array_item(idx == 0);
        writer.begin_object();
        writer.field("id", true);
        writer.write_str(change.id.as_str());
        writer.field("kind", false);
        writer.write_str(change.kind.as_str());
        writer.field("before_version", false);
        let before_ver = change.before_version.as_ref().map(ToString::to_string);
        writer.write_opt_str(before_ver.as_deref());
        writer.field("after_version", false);
        let after_ver = change.after_version.as_ref().map(ToString::to_string);
        writer.write_opt_str(after_ver.as_deref());
        writer.field("before_load_order", false);
        writer.write_opt_usize(change.before_load_order);
        writer.field("after_load_order", false);
        writer.write_opt_usize(change.after_load_order);
        writer.field("before_manifest_blake3", false);
        writer.write_opt_hash32(change.before_manifest_blake3.as_ref());
        writer.field("after_manifest_blake3", false);
        writer.write_opt_hash32(change.after_manifest_blake3.as_ref());
        writer.field("before_mod_content_blake3", false);
        writer.write_opt_hash32(change.before_mod_content_blake3.as_ref());
        writer.field("after_mod_content_blake3", false);
        writer.write_opt_hash32(change.after_mod_content_blake3.as_ref());
        writer.field("asset_changes", false);
        writer.begin_array();
        for (a_idx, asset) in change.asset_changes.iter().enumerate() {
            writer.array_item(a_idx == 0);
            writer.begin_object();
            writer.field("virtual_path", true);
            writer.write_str(&asset.virtual_path);
            writer.field("kind", false);
            writer.write_str(asset.kind.as_str());
            writer.field("before_bytes", false);
            writer.write_opt_u64(asset.before_bytes);
            writer.field("after_bytes", false);
            writer.write_opt_u64(asset.after_bytes);
            writer.field("before_blake3", false);
            writer.write_opt_hash32(asset.before_blake3.as_ref());
            writer.field("after_blake3", false);
            writer.write_opt_hash32(asset.after_blake3.as_ref());
            writer.end_object(false);
        }
        writer.end_array(change.asset_changes.is_empty());
        writer.end_object(false);
    }
    writer.end_array(report.mod_changes.is_empty());

    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    #[test]
    fn build_lockfile_is_order_independent_and_verifies_self_digest() {
        let mod_a = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"manifest-core-v1")
            .with_asset_bytes("textures\\hero.png", b"hero-v1")
            .with_asset_bytes("data/rules.ron", b"rules-v1");
        let mod_b = ModLockfileModInput::new(mod_id("gameplay.pack"), ModSemVer::new(2, 1, 0), 1)
            .with_manifest_bytes(b"manifest-gameplay-v2")
            .with_asset_bytes("audio/theme.ogg", b"theme-v1")
            .with_asset_bytes("data/combat.ron", b"combat-v1");

        let lock_ab = build_mod_lockfile([mod_a.clone(), mod_b.clone()]).expect("build ab");
        let mod_a_rev = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_manifest_bytes(b"manifest-core-v1")
            .with_asset_bytes("data/rules.ron", b"rules-v1")
            .with_asset_bytes("textures/hero.png", b"hero-v1");
        let mod_b_rev =
            ModLockfileModInput::new(mod_id("gameplay.pack"), ModSemVer::new(2, 1, 0), 1)
                .with_manifest_bytes(b"manifest-gameplay-v2")
                .with_asset_bytes("data/combat.ron", b"combat-v1")
                .with_asset_bytes("audio/theme.ogg", b"theme-v1");
        let lock_ba = build_mod_lockfile([mod_b_rev, mod_a_rev]).expect("build ba");

        assert_eq!(lock_ab, lock_ba);
        assert!(lock_ab.verify_self_digest());
        assert_eq!(lock_ab.mod_count(), 2);
        assert_eq!(lock_ab.total_asset_count(), 4);
        assert_eq!(
            lock_ab.mod_ids(),
            vec![mod_id("core.base"), mod_id("gameplay.pack")]
        );
    }

    #[test]
    fn build_lockfile_rejects_duplicate_mod_and_invalid_asset_paths() {
        let dup_a = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0);
        let dup_b = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 1, 0), 1);
        assert!(matches!(
            build_mod_lockfile([dup_a, dup_b]),
            Err(ModLockfileError::DuplicateModId { .. })
        ));

        let bad_path = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_asset_bytes("../escape.bin", b"bad");
        assert!(matches!(
            build_mod_lockfile([bad_path]),
            Err(ModLockfileError::InvalidAssetPath { .. })
        ));

        let dup_asset = ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
            .with_asset_bytes("data/rules.ron", b"v1")
            .with_asset_bytes("data\\rules.ron", b"v2");
        assert!(matches!(
            build_mod_lockfile([dup_asset]),
            Err(ModLockfileError::DuplicateAssetPath { .. })
        ));
    }

    #[test]
    fn ron_and_json_roundtrip_and_buffer_reuse_are_byte_identical() {
        let lockfile = build_mod_lockfile([ModLockfileModInput::new(
            mod_id("core.base"),
            ModSemVer::new(1, 0, 0),
            0,
        )
        .with_manifest_bytes(b"manifest-core")
        .with_asset_bytes("data/rules.ron", b"rules-v1")])
        .expect("build");

        let ron_a = lockfile.to_canonical_ron().expect("ron");
        assert!(!ron_a.contains('\r'));
        assert!(ron_a.ends_with('\n'));
        let decoded = ModManifestLockfile::from_ron_str(&ron_a).expect("decode ron");
        assert_eq!(decoded, lockfile);

        let mut reused_ron = String::from("dirty-prefix-that-must-be-cleared");
        lockfile
            .to_canonical_ron_into(&mut reused_ron)
            .expect("ron into");
        assert_eq!(reused_ron, ron_a);

        let json_pretty = lockfile.to_deterministic_json(true);
        assert!(!json_pretty.contains('\r'));
        assert!(json_pretty.ends_with('\n'));
        let mut reused_json = String::from("stale-json-content");
        lockfile.to_deterministic_json_into(&mut reused_json, true);
        assert_eq!(reused_json, json_pretty);

        let tampered_ron = ron_a.replace("rules.ron", "hacked.ron");
        assert!(matches!(
            ModManifestLockfile::from_ron_str(&tampered_ron),
            Err(ModLockfileError::ModDigestMismatch { .. })
        ));
    }

    #[test]
    fn verifier_detects_missing_extra_drift_and_tamper() {
        let lockfile = build_mod_lockfile([
            ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
                .with_manifest_bytes(b"manifest-core")
                .with_asset_bytes("data/rules.ron", b"rules-v1")
                .with_asset_bytes("textures/ui.png", b"ui-v1"),
            ModLockfileModInput::new(mod_id("dlc.weapons"), ModSemVer::new(1, 2, 0), 1)
                .with_asset_bytes("data/swords.ron", b"swords-v1"),
        ])
        .expect("build");

        let clean_report = verify_mod_lockfile(
            &lockfile,
            [
                ModLockfileObservedMod::new(mod_id("dlc.weapons"), ModSemVer::new(1, 2, 0))
                    .with_load_order(1)
                    .with_asset_bytes("data/swords.ron", b"swords-v1"),
                ModLockfileObservedMod::new(mod_id("core.base"), ModSemVer::new(1, 0, 0))
                    .with_load_order(0)
                    .with_manifest_bytes(b"manifest-core")
                    .with_asset_bytes("textures/ui.png", b"ui-v1")
                    .with_asset_bytes("data/rules.ron", b"rules-v1"),
            ],
        );
        assert!(clean_report.is_passed());
        assert_eq!(clean_report.violation_count(), 0);

        let failed_report = verify_mod_lockfile(
            &lockfile,
            [
                ModLockfileObservedMod::new(mod_id("core.base"), ModSemVer::new(1, 0, 1))
                    .with_load_order(2)
                    .with_manifest_bytes(b"manifest-core-tampered")
                    .with_asset_bytes("data/rules.ron", b"rules-tampered")
                    .with_asset_bytes("data/injected.ron", b"unregistered"),
                ModLockfileObservedMod::new(mod_id("rogue.mod"), ModSemVer::new(0, 1, 0)),
            ],
        );
        assert!(failed_report.is_failed());
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::MissingMod),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::ExtraMod),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::VersionDrift),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::LoadOrderDrift),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::ManifestHashMismatch),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::MissingAsset),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::AssetHashTampered),
            1
        );
        assert_eq!(
            failed_report.count_by_kind(ModLockfileViolationKind::ExtraUnregisteredAsset),
            1
        );
    }

    #[test]
    fn diff_mod_lockfiles_tracks_added_removed_and_modified_entries() {
        let before = build_mod_lockfile([
            ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 0, 0), 0)
                .with_asset_bytes("data/rules.ron", b"rules-v1")
                .with_asset_bytes("data/legacy.ron", b"legacy-v1"),
            ModLockfileModInput::new(mod_id("old.pack"), ModSemVer::new(1, 0, 0), 1)
                .with_asset_bytes("data/old.ron", b"old"),
        ])
        .expect("before");

        let after = build_mod_lockfile([
            ModLockfileModInput::new(mod_id("core.base"), ModSemVer::new(1, 1, 0), 0)
                .with_asset_bytes("data/rules.ron", b"rules-v2")
                .with_asset_bytes("data/new.ron", b"new-v1"),
            ModLockfileModInput::new(mod_id("fresh.pack"), ModSemVer::new(0, 5, 0), 1)
                .with_asset_bytes("data/fresh.ron", b"fresh"),
        ])
        .expect("after");

        let diff = diff_mod_lockfiles(&before, &after);
        assert!(diff.has_changes());
        assert_eq!(diff.added_mods, 1);
        assert_eq!(diff.removed_mods, 1);
        assert_eq!(diff.modified_mods, 1);
        assert_eq!(diff.added_assets, 2);
        assert_eq!(diff.removed_assets, 2);
        assert_eq!(diff.modified_assets, 1);

        let same_diff = diff_mod_lockfiles(&before, &before);
        assert!(same_diff.is_empty());
        assert!(!same_diff.has_changes());
    }
}
