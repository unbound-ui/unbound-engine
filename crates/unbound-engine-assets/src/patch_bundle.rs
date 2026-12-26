use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::AssetError;
use crate::uid::{AssetKind, AssetUid, normalize_asset_path};

pub const DELTA_PACK_MAGIC: &[u8; 4] = b"UBDP";
pub const DELTA_PACK_VERSION: u32 = 1;
pub const DELTA_PACK_HEADER_LEN: usize = 24;

pub const DELTA_FLAG_HAS_CHUNK_DELTAS: u32 = 1 << 0;
pub const DELTA_FLAG_HAS_TOMBSTONE: u32 = 1 << 1;

pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 64 * 1024;
const CHUNK_DELTA_FALLBACK_NUM: usize = 3;
const CHUNK_DELTA_FALLBACK_DEN: usize = 4;

const RECIPE_HASH_DOMAIN: &[u8] = b"unbound-asset-recipe-v2:";
const DEPS_MERKLE_DOMAIN: &[u8] = b"unbound-asset-deps-merkle-v2:";
const COOKED_PAYLOAD_DOMAIN: &[u8] = b"unbound-cooked-payload-v2:";
const SNAPSHOT_ARCHIVE_DOMAIN: &[u8] = b"unbound-asset-snapshot-v2:";
const DELTA_MANIFEST_DOMAIN: &[u8] = b"unbound-delta-manifest-v1:";
const ENDIAN_LE_MARKER: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ContentDigest([u8; 32]);

impl ContentDigest {
    pub const ZERO: Self = Self([0_u8; 32]);

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push_str(&format!("{byte:02x}"));
        }
        out
    }

    pub fn from_hex(hex: &str) -> Result<Self, PatchBundleError> {
        let trimmed = hex.trim();
        if trimmed.len() != 64 {
            return Err(PatchBundleError::InvalidDigestHex {
                message: format!(
                    "expected 64 lowercase hex characters for BLAKE3 digest, got {}",
                    trimmed.len()
                ),
            });
        }
        let mut bytes = [0_u8; 32];
        for (idx, slot) in bytes.iter_mut().enumerate() {
            let start = idx * 2;
            let piece = &trimmed[start..start + 2];
            *slot =
                u8::from_str_radix(piece, 16).map_err(|err| PatchBundleError::InvalidDigestHex {
                    message: format!("invalid hex byte `{piece}` at offset {start}: {err}"),
                })?;
        }
        Ok(Self(bytes))
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for ContentDigest {
    type Err = PatchBundleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for ContentDigest {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchBundleError {
    InvalidDigestHex {
        message: String,
    },
    InvalidHeader {
        message: String,
    },
    UnsupportedVersion {
        expected: u32,
        found: u32,
    },
    ManifestCrcMismatch {
        expected: u32,
        actual: u32,
    },
    ManifestSerialize {
        message: String,
    },
    ManifestDeserialize {
        message: String,
    },
    BlobOutOfBounds {
        path: String,
        offset: u64,
        length: u64,
        section_len: usize,
    },
    BlobCrcMismatch {
        path: String,
        expected: u32,
        actual: u32,
    },
    DigestMismatch {
        path: String,
        expected: ContentDigest,
        actual: ContentDigest,
    },
    BaseArchiveMismatch {
        expected: ContentDigest,
        actual: ContentDigest,
    },
    TargetArchiveMismatch {
        expected: ContentDigest,
        actual: ContentDigest,
    },
    ChainSequenceMismatch {
        prev_sequence: u32,
        next_sequence: u32,
    },
    ChainAnchorMismatch {
        prev_target: ContentDigest,
        next_base: ContentDigest,
    },
    MissingBaseAsset {
        path: String,
    },
    BaseChunkOutOfBounds {
        path: String,
        base_offset: u64,
        length: u64,
        base_len: usize,
    },
    RebuiltLengthMismatch {
        path: String,
        expected: u64,
        actual: usize,
    },
    InvalidOperation {
        path: String,
        message: String,
    },
    Asset(AssetError),
}

impl fmt::Display for PatchBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigestHex { message } => write!(f, "invalid digest hex: {message}"),
            Self::InvalidHeader { message } => write!(f, "invalid UBDP header: {message}"),
            Self::UnsupportedVersion { expected, found } => {
                write!(
                    f,
                    "unsupported UBDP version: expected {expected}, found {found}"
                )
            }
            Self::ManifestCrcMismatch { expected, actual } => {
                write!(
                    f,
                    "UBDP manifest CRC32 mismatch: expected {expected:#010x}, got {actual:#010x}"
                )
            }
            Self::ManifestSerialize { message } => {
                write!(f, "failed to serialize UBDP manifest: {message}")
            }
            Self::ManifestDeserialize { message } => {
                write!(f, "failed to deserialize UBDP manifest: {message}")
            }
            Self::BlobOutOfBounds {
                path,
                offset,
                length,
                section_len,
            } => write!(
                f,
                "blob slice out of bounds for `{path}`: offset={offset}, length={length}, section_len={section_len}"
            ),
            Self::BlobCrcMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "blob CRC32 mismatch for `{path}`: expected {expected:#010x}, got {actual:#010x}"
            ),
            Self::DigestMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "BLAKE3 digest mismatch for `{path}`: expected {expected}, got {actual}"
            ),
            Self::BaseArchiveMismatch { expected, actual } => write!(
                f,
                "patch base archive BLAKE3 mismatch: expected {expected}, got {actual}"
            ),
            Self::TargetArchiveMismatch { expected, actual } => write!(
                f,
                "patch target archive BLAKE3 mismatch: expected {expected}, got {actual}"
            ),
            Self::ChainSequenceMismatch {
                prev_sequence,
                next_sequence,
            } => write!(
                f,
                "patch chain sequence must be strictly increasing: prev={prev_sequence}, next={next_sequence}"
            ),
            Self::ChainAnchorMismatch {
                prev_target,
                next_base,
            } => write!(
                f,
                "patch chain anchor mismatch: prev target={prev_target}, next base={next_base}"
            ),
            Self::MissingBaseAsset { path } => {
                write!(f, "base asset missing for delta/tombstone `{path}`")
            }
            Self::BaseChunkOutOfBounds {
                path,
                base_offset,
                length,
                base_len,
            } => write!(
                f,
                "base chunk copy out of bounds for `{path}`: offset={base_offset}, length={length}, base_len={base_len}"
            ),
            Self::RebuiltLengthMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "rebuilt asset length mismatch for `{path}`: expected {expected}, got {actual}"
            ),
            Self::InvalidOperation { path, message } => {
                write!(f, "invalid delta patch operation for `{path}`: {message}")
            }
            Self::Asset(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PatchBundleError {}

impl From<AssetError> for PatchBundleError {
    fn from(value: AssetError) -> Self {
        Self::Asset(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookRecipeInput {
    pub source_blake3: ContentDigest,
    pub meta_version: u32,
    pub kind: AssetKind,
    pub import_settings: BTreeMap<String, String>,
    pub cooker_id: String,
    pub cooker_schema_version: u32,
    pub target_profile: String,
    pub deps_merkle_blake3: ContentDigest,
}

#[must_use]
const fn asset_kind_discriminant(kind: AssetKind) -> u16 {
    match kind {
        AssetKind::Gltf => 1,
        AssetKind::Texture => 2,
        AssetKind::Audio => 3,
        AssetKind::Scene => 4,
        AssetKind::Prefab => 5,
        AssetKind::RonData => 6,
        AssetKind::Binary => 7,
    }
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

#[must_use]
pub fn compute_cooked_payload_hash(payload: &[u8]) -> ContentDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COOKED_PAYLOAD_DOMAIN);
    hasher.update(payload);
    ContentDigest::from_bytes(*hasher.finalize().as_bytes())
}

#[must_use]
pub fn compute_deps_merkle_root(deps: &BTreeMap<AssetUid, ContentDigest>) -> ContentDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DEPS_MERKLE_DOMAIN);
    let count = deps.len() as u64;
    hasher.update(&count.to_le_bytes());
    for (uid, cooked_hash) in deps {
        hasher.update(&uid.as_u128().to_be_bytes());
        hasher.update(cooked_hash.as_bytes());
    }
    ContentDigest::from_bytes(*hasher.finalize().as_bytes())
}

#[must_use]
pub fn compute_cook_recipe_hash(input: &CookRecipeInput) -> ContentDigest {
    let mut hasher = blake3::Hasher::new();
    hasher.update(RECIPE_HASH_DOMAIN);
    update_len_prefixed(&mut hasher, input.source_blake3.as_bytes());
    hasher.update(&input.meta_version.to_le_bytes());
    hasher.update(&asset_kind_discriminant(input.kind).to_le_bytes());

    let settings_count = input.import_settings.len() as u64;
    hasher.update(&settings_count.to_le_bytes());
    for (key, value) in &input.import_settings {
        update_len_prefixed(&mut hasher, key.as_bytes());
        update_len_prefixed(&mut hasher, value.as_bytes());
    }

    update_len_prefixed(&mut hasher, input.cooker_id.as_bytes());
    hasher.update(&input.cooker_schema_version.to_le_bytes());
    update_len_prefixed(&mut hasher, input.target_profile.as_bytes());
    hasher.update(&[ENDIAN_LE_MARKER]);
    hasher.update(input.deps_merkle_blake3.as_bytes());
    ContentDigest::from_bytes(*hasher.finalize().as_bytes())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TombstoneScope {
    #[default]
    OfficialBelow,
    AllLowerLayers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ChunkDeltaOp {
    CopyBaseChunk {
        base_offset: u64,
        length: u64,
    },
    InsertPatchBytes {
        blob_offset: u64,
        length: u64,
        crc32: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DeltaPatchOp {
    PutFull {
        uid: AssetUid,
        kind: AssetKind,
        path: String,
        source_path: String,
        recipe_blake3: ContentDigest,
        cooked_blake3: ContentDigest,
        blob_offset: u64,
        blob_length: u64,
        crc32: u32,
        import_settings: BTreeMap<String, String>,
    },
    ApplyChunkDelta {
        uid: AssetUid,
        kind: AssetKind,
        path: String,
        source_path: String,
        base_cooked_blake3: ContentDigest,
        target_recipe_blake3: ContentDigest,
        target_cooked_blake3: ContentDigest,
        chunk_size_bytes: u32,
        recipe_ops: Vec<ChunkDeltaOp>,
        target_length: u64,
        target_crc32: u32,
    },
    Tombstone {
        uid: AssetUid,
        path: String,
        expected_base_cooked_blake3: ContentDigest,
    },
}

impl DeltaPatchOp {
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::PutFull { path, .. }
            | Self::ApplyChunkDelta { path, .. }
            | Self::Tombstone { path, .. } => path,
        }
    }

    #[must_use]
    pub const fn uid(&self) -> AssetUid {
        match self {
            Self::PutFull { uid, .. }
            | Self::ApplyChunkDelta { uid, .. }
            | Self::Tombstone { uid, .. } => *uid,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeltaPatchSummary {
    pub put_full_count: usize,
    pub chunk_delta_count: usize,
    pub tombstone_count: usize,
    pub total_ops: usize,
    pub payload_section_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaPatchManifest {
    pub version: u32,
    pub patch_id: String,
    pub patch_sequence: u32,
    pub engine_compat: String,
    pub base_archive_blake3: ContentDigest,
    pub target_archive_blake3: ContentDigest,
    pub base_ubpk_version: u32,
    pub target_ubpk_version: u32,
    pub tombstone_scope: TombstoneScope,
    pub operations: Vec<DeltaPatchOp>,
}

impl DeltaPatchManifest {
    pub fn canonicalize(&mut self) {
        self.operations
            .sort_by(|a, b| a.path().cmp(b.path()).then_with(|| a.uid().cmp(&b.uid())));
    }

    #[must_use]
    pub fn compute_flags(&self) -> u32 {
        let mut flags = 0_u32;
        for op in &self.operations {
            match op {
                DeltaPatchOp::ApplyChunkDelta { .. } => flags |= DELTA_FLAG_HAS_CHUNK_DELTAS,
                DeltaPatchOp::Tombstone { .. } => flags |= DELTA_FLAG_HAS_TOMBSTONE,
                DeltaPatchOp::PutFull { .. } => {}
            }
        }
        flags
    }

    pub fn to_canonical_ron(&self) -> Result<String, PatchBundleError> {
        let mut cloned = self.clone();
        cloned.canonicalize();
        let config = PrettyConfig::new()
            .struct_names(true)
            .new_line("\n")
            .indentor("  ");
        ron::ser::to_string_pretty(&cloned, config).map_err(|err| {
            PatchBundleError::ManifestSerialize {
                message: err.to_string(),
            }
        })
    }

    pub fn from_ron(text: &str) -> Result<Self, PatchBundleError> {
        let manifest: Self =
            ron::from_str(text).map_err(|err| PatchBundleError::ManifestDeserialize {
                message: err.to_string(),
            })?;
        if manifest.version != DELTA_PACK_VERSION {
            return Err(PatchBundleError::UnsupportedVersion {
                expected: DELTA_PACK_VERSION,
                found: manifest.version,
            });
        }
        Ok(manifest)
    }

    pub fn manifest_blake3(&self) -> Result<ContentDigest, PatchBundleError> {
        let canonical = self.to_canonical_ron()?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(DELTA_MANIFEST_DOMAIN);
        hasher.update(canonical.as_bytes());
        Ok(ContentDigest::from_bytes(*hasher.finalize().as_bytes()))
    }

    pub fn verify_chain_successor(&self, next: &Self) -> Result<(), PatchBundleError> {
        if next.patch_sequence <= self.patch_sequence {
            return Err(PatchBundleError::ChainSequenceMismatch {
                prev_sequence: self.patch_sequence,
                next_sequence: next.patch_sequence,
            });
        }
        if next.base_archive_blake3 != self.target_archive_blake3 {
            return Err(PatchBundleError::ChainAnchorMismatch {
                prev_target: self.target_archive_blake3,
                next_base: next.base_archive_blake3,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn summary(&self, payload_section_bytes: usize) -> DeltaPatchSummary {
        let mut put_full_count = 0_usize;
        let mut chunk_delta_count = 0_usize;
        let mut tombstone_count = 0_usize;
        for op in &self.operations {
            match op {
                DeltaPatchOp::PutFull { .. } => put_full_count += 1,
                DeltaPatchOp::ApplyChunkDelta { .. } => chunk_delta_count += 1,
                DeltaPatchOp::Tombstone { .. } => tombstone_count += 1,
            }
        }
        DeltaPatchSummary {
            put_full_count,
            chunk_delta_count,
            tombstone_count,
            total_ops: self.operations.len(),
            payload_section_bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetSnapshotEntry {
    pub uid: AssetUid,
    pub kind: AssetKind,
    pub path: String,
    pub source_path: String,
    pub recipe_blake3: ContentDigest,
    pub cooked_blake3: ContentDigest,
    pub payload: Vec<u8>,
    pub import_settings: BTreeMap<String, String>,
}

impl AssetSnapshotEntry {
    pub fn new(
        path: impl AsRef<str>,
        kind: AssetKind,
        payload: Vec<u8>,
        recipe_blake3: ContentDigest,
        import_settings: BTreeMap<String, String>,
    ) -> Result<Self, PatchBundleError> {
        let normalized = normalize_asset_path(path.as_ref())?;
        let uid = AssetUid::from_path(&normalized);
        let cooked_blake3 = compute_cooked_payload_hash(&payload);
        Ok(Self {
            uid,
            kind,
            path: normalized.clone(),
            source_path: normalized,
            recipe_blake3,
            cooked_blake3,
            payload,
            import_settings,
        })
    }

    #[must_use]
    pub fn with_uid(mut self, uid: AssetUid) -> Self {
        self.uid = uid;
        self
    }

    pub fn verify_digest(&self) -> Result<(), PatchBundleError> {
        let actual = compute_cooked_payload_hash(&self.payload);
        if actual != self.cooked_blake3 {
            return Err(PatchBundleError::DigestMismatch {
                path: self.path.clone(),
                expected: self.cooked_blake3,
                actual,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AssetSnapshot {
    entries: BTreeMap<String, AssetSnapshotEntry>,
}

impl AssetSnapshot {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, entry: AssetSnapshotEntry) -> Result<(), PatchBundleError> {
        let normalized = normalize_asset_path(&entry.path)?;
        entry.verify_digest()?;
        let mut stored = entry;
        stored.path = normalized.clone();
        self.entries.insert(normalized, stored);
        Ok(())
    }

    #[must_use]
    pub fn get(&self, normalized_path: &str) -> Option<&AssetSnapshotEntry> {
        self.entries.get(normalized_path)
    }

    pub fn remove(&mut self, normalized_path: &str) -> Option<AssetSnapshotEntry> {
        self.entries.remove(normalized_path)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &BTreeMap<String, AssetSnapshotEntry> {
        &self.entries
    }

    #[must_use]
    pub fn archive_blake3(&self) -> ContentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SNAPSHOT_ARCHIVE_DOMAIN);
        let count = self.entries.len() as u64;
        hasher.update(&count.to_le_bytes());
        for (path, entry) in &self.entries {
            update_len_prefixed(&mut hasher, path.as_bytes());
            hasher.update(&entry.uid.as_u128().to_be_bytes());
            hasher.update(&asset_kind_discriminant(entry.kind).to_le_bytes());
            hasher.update(entry.recipe_blake3.as_bytes());
            hasher.update(entry.cooked_blake3.as_bytes());
            let settings_count = entry.import_settings.len() as u64;
            hasher.update(&settings_count.to_le_bytes());
            for (k, v) in &entry.import_settings {
                update_len_prefixed(&mut hasher, k.as_bytes());
                update_len_prefixed(&mut hasher, v.as_bytes());
            }
        }
        ContentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaBuildConfig {
    pub patch_id: String,
    pub patch_sequence: u32,
    pub engine_compat: String,
    pub tombstone_scope: TombstoneScope,
    pub chunk_size_bytes: usize,
    pub enable_chunk_delta: bool,
}

impl Default for DeltaBuildConfig {
    fn default() -> Self {
        Self {
            patch_id: String::from("patch-0001"),
            patch_sequence: 1,
            engine_compat: String::from(">=0.1.0, <0.2.0"),
            tombstone_scope: TombstoneScope::OfficialBelow,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            enable_chunk_delta: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaPatchBundle {
    pub manifest: DeltaPatchManifest,
    pub payload_section: Vec<u8>,
}

enum PlannedChunkStep {
    CopyBase { base_offset: u64, length: u64 },
    InsertBlob { digest: ContentDigest },
}

enum PlannedOp {
    PutFull {
        entry: AssetSnapshotEntry,
        blob_digest: ContentDigest,
    },
    ApplyChunkDelta {
        entry: AssetSnapshotEntry,
        base_cooked_blake3: ContentDigest,
        chunk_size_bytes: u32,
        steps: Vec<PlannedChunkStep>,
    },
    Tombstone {
        uid: AssetUid,
        path: String,
        expected_base_cooked_blake3: ContentDigest,
    },
}

fn plan_chunk_delta(
    base_bytes: &[u8],
    target_bytes: &[u8],
    chunk_size: usize,
    blob_pool: &mut BTreeMap<ContentDigest, Vec<u8>>,
) -> Option<Vec<PlannedChunkStep>> {
    if chunk_size == 0 || target_bytes.len() <= chunk_size || base_bytes.len() < chunk_size {
        return None;
    }

    let mut base_index: BTreeMap<ContentDigest, u64> = BTreeMap::new();
    let mut base_offset = 0_usize;
    while base_offset + chunk_size <= base_bytes.len() {
        let chunk = &base_bytes[base_offset..base_offset + chunk_size];
        let digest = compute_cooked_payload_hash(chunk);
        base_index.entry(digest).or_insert(base_offset as u64);
        base_offset += chunk_size;
    }

    let mut steps: Vec<PlannedChunkStep> = Vec::new();
    let mut pending_insert: Vec<u8> = Vec::new();
    let mut inserted_total = 0_usize;
    let mut pos = 0_usize;

    while pos < target_bytes.len() {
        let remaining = target_bytes.len() - pos;
        if remaining >= chunk_size {
            let chunk = &target_bytes[pos..pos + chunk_size];
            let digest = compute_cooked_payload_hash(chunk);
            if let Some(&matched_base_offset) = base_index.get(&digest) {
                if !pending_insert.is_empty() {
                    let insert_digest = compute_cooked_payload_hash(&pending_insert);
                    inserted_total += pending_insert.len();
                    blob_pool
                        .entry(insert_digest)
                        .or_insert_with(|| std::mem::take(&mut pending_insert));
                    pending_insert.clear();
                    steps.push(PlannedChunkStep::InsertBlob {
                        digest: insert_digest,
                    });
                }
                if let Some(PlannedChunkStep::CopyBase {
                    base_offset: prev_off,
                    length: prev_len,
                }) = steps.last_mut()
                {
                    if *prev_off + *prev_len == matched_base_offset {
                        *prev_len += chunk_size as u64;
                        pos += chunk_size;
                        continue;
                    }
                }
                steps.push(PlannedChunkStep::CopyBase {
                    base_offset: matched_base_offset,
                    length: chunk_size as u64,
                });
                pos += chunk_size;
                continue;
            }
        }

        let step_len = remaining.min(chunk_size);
        pending_insert.extend_from_slice(&target_bytes[pos..pos + step_len]);
        pos += step_len;
    }

    if !pending_insert.is_empty() {
        let insert_digest = compute_cooked_payload_hash(&pending_insert);
        inserted_total += pending_insert.len();
        blob_pool
            .entry(insert_digest)
            .or_insert_with(|| std::mem::take(&mut pending_insert));
        steps.push(PlannedChunkStep::InsertBlob {
            digest: insert_digest,
        });
    }

    // ADR-0008: if delta bytes >= 75% of target size, fall back to PutFull.
    if inserted_total * CHUNK_DELTA_FALLBACK_DEN >= target_bytes.len() * CHUNK_DELTA_FALLBACK_NUM {
        return None;
    }

    Some(steps)
}

impl DeltaPatchBundle {
    pub fn build_from_snapshots(
        base: &AssetSnapshot,
        target: &AssetSnapshot,
        config: &DeltaBuildConfig,
    ) -> Result<Self, PatchBundleError> {
        let mut all_paths: BTreeSet<&str> = BTreeSet::new();
        for path in base.entries().keys() {
            all_paths.insert(path.as_str());
        }
        for path in target.entries().keys() {
            all_paths.insert(path.as_str());
        }

        let mut blob_pool: BTreeMap<ContentDigest, Vec<u8>> = BTreeMap::new();
        let mut planned_ops: Vec<PlannedOp> = Vec::new();

        for path in all_paths {
            match (base.get(path), target.get(path)) {
                (Some(b), Some(t)) => {
                    if b.uid == t.uid
                        && b.kind == t.kind
                        && b.recipe_blake3 == t.recipe_blake3
                        && b.cooked_blake3 == t.cooked_blake3
                        && b.import_settings == t.import_settings
                    {
                        continue;
                    }
                    let chunk_size = config.chunk_size_bytes;
                    let maybe_delta =
                        if config.enable_chunk_delta && b.import_settings == t.import_settings {
                        let mut temp_pool = BTreeMap::new();
                        match plan_chunk_delta(&b.payload, &t.payload, chunk_size, &mut temp_pool) {
                            Some(steps) => {
                                for (k, v) in temp_pool {
                                    blob_pool.entry(k).or_insert(v);
                                }
                                Some(steps)
                            }
                            None => None,
                        }
                    } else {
                        None
                    };

                    if let Some(steps) = maybe_delta {
                        let chunk_size_u32 = u32::try_from(chunk_size).map_err(|_| {
                            PatchBundleError::InvalidOperation {
                                path: t.path.clone(),
                                message: format!("chunk_size_bytes {chunk_size} exceeds u32::MAX"),
                            }
                        })?;
                        planned_ops.push(PlannedOp::ApplyChunkDelta {
                            entry: t.clone(),
                            base_cooked_blake3: b.cooked_blake3,
                            chunk_size_bytes: chunk_size_u32,
                            steps,
                        });
                    } else {
                        blob_pool
                            .entry(t.cooked_blake3)
                            .or_insert_with(|| t.payload.clone());
                        planned_ops.push(PlannedOp::PutFull {
                            entry: t.clone(),
                            blob_digest: t.cooked_blake3,
                        });
                    }
                }
                (None, Some(t)) => {
                    blob_pool
                        .entry(t.cooked_blake3)
                        .or_insert_with(|| t.payload.clone());
                    planned_ops.push(PlannedOp::PutFull {
                        entry: t.clone(),
                        blob_digest: t.cooked_blake3,
                    });
                }
                (Some(b), None) => {
                    planned_ops.push(PlannedOp::Tombstone {
                        uid: b.uid,
                        path: b.path.clone(),
                        expected_base_cooked_blake3: b.cooked_blake3,
                    });
                }
                (None, None) => {}
            }
        }

        // Lay out deduplicated blobs in deterministic BLAKE3 digest order.
        let mut payload_section: Vec<u8> = Vec::new();
        let mut blob_spans: BTreeMap<ContentDigest, (u64, u64, u32)> = BTreeMap::new();
        for (digest, bytes) in blob_pool {
            let offset = payload_section.len() as u64;
            let length = bytes.len() as u64;
            let crc32 = crc32fast::hash(&bytes);
            payload_section.extend_from_slice(&bytes);
            blob_spans.insert(digest, (offset, length, crc32));
        }

        let mut operations: Vec<DeltaPatchOp> = Vec::with_capacity(planned_ops.len());
        for planned in planned_ops {
            match planned {
                PlannedOp::PutFull { entry, blob_digest } => {
                    let (blob_offset, blob_length, crc32) = blob_spans[&blob_digest];
                    operations.push(DeltaPatchOp::PutFull {
                        uid: entry.uid,
                        kind: entry.kind,
                        path: entry.path,
                        source_path: entry.source_path,
                        recipe_blake3: entry.recipe_blake3,
                        cooked_blake3: entry.cooked_blake3,
                        blob_offset,
                        blob_length,
                        crc32,
                        import_settings: entry.import_settings,
                    });
                }
                PlannedOp::ApplyChunkDelta {
                    entry,
                    base_cooked_blake3,
                    chunk_size_bytes,
                    steps,
                } => {
                    let mut recipe_ops = Vec::with_capacity(steps.len());
                    for step in steps {
                        match step {
                            PlannedChunkStep::CopyBase {
                                base_offset,
                                length,
                            } => {
                                recipe_ops.push(ChunkDeltaOp::CopyBaseChunk {
                                    base_offset,
                                    length,
                                });
                            }
                            PlannedChunkStep::InsertBlob { digest } => {
                                let (blob_offset, length, crc32) = blob_spans[&digest];
                                recipe_ops.push(ChunkDeltaOp::InsertPatchBytes {
                                    blob_offset,
                                    length,
                                    crc32,
                                });
                            }
                        }
                    }
                    let target_crc32 = crc32fast::hash(&entry.payload);
                    operations.push(DeltaPatchOp::ApplyChunkDelta {
                        uid: entry.uid,
                        kind: entry.kind,
                        path: entry.path,
                        source_path: entry.source_path,
                        base_cooked_blake3,
                        target_recipe_blake3: entry.recipe_blake3,
                        target_cooked_blake3: entry.cooked_blake3,
                        chunk_size_bytes,
                        recipe_ops,
                        target_length: entry.payload.len() as u64,
                        target_crc32,
                    });
                }
                PlannedOp::Tombstone {
                    uid,
                    path,
                    expected_base_cooked_blake3,
                } => {
                    operations.push(DeltaPatchOp::Tombstone {
                        uid,
                        path,
                        expected_base_cooked_blake3,
                    });
                }
            }
        }

        let mut manifest = DeltaPatchManifest {
            version: DELTA_PACK_VERSION,
            patch_id: config.patch_id.clone(),
            patch_sequence: config.patch_sequence,
            engine_compat: config.engine_compat.clone(),
            base_archive_blake3: base.archive_blake3(),
            target_archive_blake3: target.archive_blake3(),
            base_ubpk_version: 2,
            target_ubpk_version: 2,
            tombstone_scope: config.tombstone_scope,
            operations,
        };
        manifest.canonicalize();

        Ok(Self {
            manifest,
            payload_section,
        })
    }

    pub fn encode_bytes(&self) -> Result<Vec<u8>, PatchBundleError> {
        let manifest_ron = self.manifest.to_canonical_ron()?;
        let manifest_bytes = manifest_ron.as_bytes();
        let manifest_len = manifest_bytes.len() as u64;
        let manifest_crc32 = crc32fast::hash(manifest_bytes);
        let flags = self.manifest.compute_flags();

        let total_len =
            DELTA_PACK_HEADER_LEN + manifest_bytes.len() + self.payload_section.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(DELTA_PACK_MAGIC);
        out.extend_from_slice(&DELTA_PACK_VERSION.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&manifest_len.to_le_bytes());
        out.extend_from_slice(&manifest_crc32.to_le_bytes());
        out.extend_from_slice(manifest_bytes);
        out.extend_from_slice(&self.payload_section);
        Ok(out)
    }

    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self, PatchBundleError> {
        if bytes.len() < DELTA_PACK_HEADER_LEN {
            return Err(PatchBundleError::InvalidHeader {
                message: format!(
                    "buffer too short: expected at least {DELTA_PACK_HEADER_LEN} bytes, got {}",
                    bytes.len()
                ),
            });
        }
        if &bytes[0..4] != DELTA_PACK_MAGIC {
            return Err(PatchBundleError::InvalidHeader {
                message: String::from("magic bytes do not match `UBDP`"),
            });
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != DELTA_PACK_VERSION {
            return Err(PatchBundleError::UnsupportedVersion {
                expected: DELTA_PACK_VERSION,
                found: version,
            });
        }
        let _flags = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let manifest_len_u64 = u64::from_le_bytes([
            bytes[12], bytes[13], bytes[14], bytes[15], bytes[16], bytes[17], bytes[18], bytes[19],
        ]);
        let expected_crc = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);

        let manifest_len =
            usize::try_from(manifest_len_u64).map_err(|_| PatchBundleError::InvalidHeader {
                message: format!("manifest_len {manifest_len_u64} exceeds addressable usize"),
            })?;
        let manifest_end = DELTA_PACK_HEADER_LEN.checked_add(manifest_len).ok_or_else(|| {
            PatchBundleError::InvalidHeader {
                message: String::from("manifest length overflow"),
            }
        })?;
        if manifest_end > bytes.len() {
            return Err(PatchBundleError::InvalidHeader {
                message: format!(
                    "manifest ends at {manifest_end} but buffer length is {}",
                    bytes.len()
                ),
            });
        }

        let manifest_slice = &bytes[DELTA_PACK_HEADER_LEN..manifest_end];
        let actual_crc = crc32fast::hash(manifest_slice);
        if actual_crc != expected_crc {
            return Err(PatchBundleError::ManifestCrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let manifest_text = std::str::from_utf8(manifest_slice).map_err(|err| {
            PatchBundleError::ManifestDeserialize {
                message: format!("manifest is not valid UTF-8: {err}"),
            }
        })?;
        let manifest = DeltaPatchManifest::from_ron(manifest_text)?;
        let payload_section = bytes[manifest_end..].to_vec();

        let bundle = Self {
            manifest,
            payload_section,
        };
        bundle.verify_integrity()?;
        Ok(bundle)
    }

    pub fn verify_integrity(&self) -> Result<(), PatchBundleError> {
        for op in &self.manifest.operations {
            match op {
                DeltaPatchOp::PutFull {
                    path,
                    cooked_blake3,
                    blob_offset,
                    blob_length,
                    crc32,
                    ..
                } => {
                    let slice = self.slice_payload(path, *blob_offset, *blob_length)?;
                    let actual_crc = crc32fast::hash(slice);
                    if actual_crc != *crc32 {
                        return Err(PatchBundleError::BlobCrcMismatch {
                            path: path.clone(),
                            expected: *crc32,
                            actual: actual_crc,
                        });
                    }
                    let actual_digest = compute_cooked_payload_hash(slice);
                    if actual_digest != *cooked_blake3 {
                        return Err(PatchBundleError::DigestMismatch {
                            path: path.clone(),
                            expected: *cooked_blake3,
                            actual: actual_digest,
                        });
                    }
                }
                DeltaPatchOp::ApplyChunkDelta {
                    path, recipe_ops, ..
                } => {
                    for chunk_op in recipe_ops {
                        if let ChunkDeltaOp::InsertPatchBytes {
                            blob_offset,
                            length,
                            crc32,
                        } = chunk_op
                        {
                            let slice = self.slice_payload(path, *blob_offset, *length)?;
                            let actual_crc = crc32fast::hash(slice);
                            if actual_crc != *crc32 {
                                return Err(PatchBundleError::BlobCrcMismatch {
                                    path: path.clone(),
                                    expected: *crc32,
                                    actual: actual_crc,
                                });
                            }
                        }
                    }
                }
                DeltaPatchOp::Tombstone { path, .. } => {
                    let _ = normalize_asset_path(path)?;
                }
            }
        }
        Ok(())
    }

    pub fn apply_to_snapshot(
        &self,
        base: &AssetSnapshot,
    ) -> Result<AssetSnapshot, PatchBundleError> {
        let actual_base = base.archive_blake3();
        if actual_base != self.manifest.base_archive_blake3 {
            return Err(PatchBundleError::BaseArchiveMismatch {
                expected: self.manifest.base_archive_blake3,
                actual: actual_base,
            });
        }

        let mut next = base.clone();
        for op in &self.manifest.operations {
            match op {
                DeltaPatchOp::PutFull {
                    uid,
                    kind,
                    path,
                    source_path,
                    recipe_blake3,
                    cooked_blake3,
                    blob_offset,
                    blob_length,
                    crc32,
                    import_settings,
                } => {
                    let slice = self.slice_payload(path, *blob_offset, *blob_length)?;
                    let actual_crc = crc32fast::hash(slice);
                    if actual_crc != *crc32 {
                        return Err(PatchBundleError::BlobCrcMismatch {
                            path: path.clone(),
                            expected: *crc32,
                            actual: actual_crc,
                        });
                    }
                    let actual_digest = compute_cooked_payload_hash(slice);
                    if actual_digest != *cooked_blake3 {
                        return Err(PatchBundleError::DigestMismatch {
                            path: path.clone(),
                            expected: *cooked_blake3,
                            actual: actual_digest,
                        });
                    }
                    let entry = AssetSnapshotEntry {
                        uid: *uid,
                        kind: *kind,
                        path: path.clone(),
                        source_path: source_path.clone(),
                        recipe_blake3: *recipe_blake3,
                        cooked_blake3: *cooked_blake3,
                        payload: slice.to_vec(),
                        import_settings: import_settings.clone(),
                    };
                    next.insert(entry)?;
                }
                DeltaPatchOp::ApplyChunkDelta {
                    uid,
                    kind,
                    path,
                    source_path,
                    base_cooked_blake3,
                    target_recipe_blake3,
                    target_cooked_blake3,
                    recipe_ops,
                    target_length,
                    target_crc32,
                    ..
                } => {
                    let base_entry =
                        base.get(path)
                            .ok_or_else(|| PatchBundleError::MissingBaseAsset {
                                path: path.clone(),
                            })?;
                    if base_entry.cooked_blake3 != *base_cooked_blake3 {
                        return Err(PatchBundleError::DigestMismatch {
                            path: path.clone(),
                            expected: *base_cooked_blake3,
                            actual: base_entry.cooked_blake3,
                        });
                    }

                    let capacity = usize::try_from(*target_length).unwrap_or(0);
                    let mut rebuilt = Vec::with_capacity(capacity);
                    for chunk_op in recipe_ops {
                        match chunk_op {
                            ChunkDeltaOp::CopyBaseChunk {
                                base_offset,
                                length,
                            } => {
                                let start = usize::try_from(*base_offset).map_err(|_| {
                                    PatchBundleError::BaseChunkOutOfBounds {
                                        path: path.clone(),
                                        base_offset: *base_offset,
                                        length: *length,
                                        base_len: base_entry.payload.len(),
                                    }
                                })?;
                                let len = usize::try_from(*length).map_err(|_| {
                                    PatchBundleError::BaseChunkOutOfBounds {
                                        path: path.clone(),
                                        base_offset: *base_offset,
                                        length: *length,
                                        base_len: base_entry.payload.len(),
                                    }
                                })?;
                                let end = start.checked_add(len).ok_or_else(|| {
                                    PatchBundleError::BaseChunkOutOfBounds {
                                        path: path.clone(),
                                        base_offset: *base_offset,
                                        length: *length,
                                        base_len: base_entry.payload.len(),
                                    }
                                })?;
                                if end > base_entry.payload.len() {
                                    return Err(PatchBundleError::BaseChunkOutOfBounds {
                                        path: path.clone(),
                                        base_offset: *base_offset,
                                        length: *length,
                                        base_len: base_entry.payload.len(),
                                    });
                                }
                                rebuilt.extend_from_slice(&base_entry.payload[start..end]);
                            }
                            ChunkDeltaOp::InsertPatchBytes {
                                blob_offset,
                                length,
                                crc32,
                            } => {
                                let slice = self.slice_payload(path, *blob_offset, *length)?;
                                let actual_crc = crc32fast::hash(slice);
                                if actual_crc != *crc32 {
                                    return Err(PatchBundleError::BlobCrcMismatch {
                                        path: path.clone(),
                                        expected: *crc32,
                                        actual: actual_crc,
                                    });
                                }
                                rebuilt.extend_from_slice(slice);
                            }
                        }
                    }

                    if rebuilt.len() as u64 != *target_length {
                        return Err(PatchBundleError::RebuiltLengthMismatch {
                            path: path.clone(),
                            expected: *target_length,
                            actual: rebuilt.len(),
                        });
                    }
                    let rebuilt_crc = crc32fast::hash(&rebuilt);
                    if rebuilt_crc != *target_crc32 {
                        return Err(PatchBundleError::BlobCrcMismatch {
                            path: path.clone(),
                            expected: *target_crc32,
                            actual: rebuilt_crc,
                        });
                    }
                    let rebuilt_digest = compute_cooked_payload_hash(&rebuilt);
                    if rebuilt_digest != *target_cooked_blake3 {
                        return Err(PatchBundleError::DigestMismatch {
                            path: path.clone(),
                            expected: *target_cooked_blake3,
                            actual: rebuilt_digest,
                        });
                    }

                    let entry = AssetSnapshotEntry {
                        uid: *uid,
                        kind: *kind,
                        path: path.clone(),
                        source_path: source_path.clone(),
                        recipe_blake3: *target_recipe_blake3,
                        cooked_blake3: *target_cooked_blake3,
                        payload: rebuilt,
                        import_settings: base_entry.import_settings.clone(),
                    };
                    next.insert(entry)?;
                }
                DeltaPatchOp::Tombstone {
                    path,
                    expected_base_cooked_blake3,
                    ..
                } => {
                    let base_entry =
                        base.get(path)
                            .ok_or_else(|| PatchBundleError::MissingBaseAsset {
                                path: path.clone(),
                            })?;
                    if base_entry.cooked_blake3 != *expected_base_cooked_blake3 {
                        return Err(PatchBundleError::DigestMismatch {
                            path: path.clone(),
                            expected: *expected_base_cooked_blake3,
                            actual: base_entry.cooked_blake3,
                        });
                    }
                    next.remove(path);
                }
            }
        }

        let actual_target = next.archive_blake3();
        if actual_target != self.manifest.target_archive_blake3 {
            return Err(PatchBundleError::TargetArchiveMismatch {
                expected: self.manifest.target_archive_blake3,
                actual: actual_target,
            });
        }
        Ok(next)
    }

    pub fn bundle_blake3(&self) -> Result<ContentDigest, PatchBundleError> {
        let encoded = self.encode_bytes()?;
        Ok(ContentDigest::from_bytes(*blake3::hash(&encoded).as_bytes()))
    }

    #[must_use]
    pub fn summary(&self) -> DeltaPatchSummary {
        self.manifest.summary(self.payload_section.len())
    }

    fn slice_payload(
        &self,
        path: &str,
        offset: u64,
        length: u64,
    ) -> Result<&[u8], PatchBundleError> {
        let start = usize::try_from(offset).map_err(|_| PatchBundleError::BlobOutOfBounds {
            path: path.to_owned(),
            offset,
            length,
            section_len: self.payload_section.len(),
        })?;
        let len = usize::try_from(length).map_err(|_| PatchBundleError::BlobOutOfBounds {
            path: path.to_owned(),
            offset,
            length,
            section_len: self.payload_section.len(),
        })?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| PatchBundleError::BlobOutOfBounds {
                path: path.to_owned(),
                offset,
                length,
                section_len: self.payload_section.len(),
            })?;
        if end > self.payload_section.len() {
            return Err(PatchBundleError::BlobOutOfBounds {
                path: path.to_owned(),
                offset,
                length,
                section_len: self.payload_section.len(),
            });
        }
        Ok(&self.payload_section[start..end])
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        AssetSnapshot, AssetSnapshotEntry, ContentDigest, CookRecipeInput,
        DELTA_FLAG_HAS_CHUNK_DELTAS, DELTA_FLAG_HAS_TOMBSTONE, DeltaBuildConfig, DeltaPatchBundle,
        DeltaPatchOp, PatchBundleError, compute_cook_recipe_hash, compute_cooked_payload_hash,
        compute_deps_merkle_root,
    };
    use crate::uid::{AssetKind, AssetUid};

    fn sample_recipe(seed: &[u8], profile: &str) -> ContentDigest {
        let mut settings = BTreeMap::new();
        settings.insert(String::from("compression"), String::from("bc7"));
        compute_cook_recipe_hash(&CookRecipeInput {
            source_blake3: ContentDigest::from_bytes(*blake3::hash(seed).as_bytes()),
            meta_version: 1,
            kind: AssetKind::Texture,
            import_settings: settings,
            cooker_id: String::from("unbound.tex.cooker"),
            cooker_schema_version: 2,
            target_profile: String::from(profile),
            deps_merkle_blake3: compute_deps_merkle_root(&BTreeMap::new()),
        })
    }

    #[test]
    fn content_digest_hex_roundtrip_and_rejection() {
        let digest = compute_cooked_payload_hash(b"hello-world");
        let hex = digest.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(ContentDigest::from_hex(&hex).ok(), Some(digest));
        assert!(ContentDigest::from_hex("abcd").is_err());
        assert!(ContentDigest::from_hex(&"z".repeat(64)).is_err());
    }

    #[test]
    fn cook_recipe_hash_is_sensitive_to_profile_and_deps_merkle() {
        let r1 = sample_recipe(b"tex-a", "generic-v2");
        let r2 = sample_recipe(b"tex-a", "desktop-bc7");
        assert_ne!(r1, r2);

        let mut deps = BTreeMap::new();
        deps.insert(
            AssetUid::from_path("prefabs/a.prefab.ron"),
            compute_cooked_payload_hash(b"v1"),
        );
        let m1 = compute_deps_merkle_root(&deps);
        deps.insert(
            AssetUid::from_path("prefabs/a.prefab.ron"),
            compute_cooked_payload_hash(b"v2"),
        );
        let m2 = compute_deps_merkle_root(&deps);
        assert_ne!(m1, m2);
    }

    #[test]
    fn delta_bundle_roundtrip_dedup_chunk_delta_and_tombstone() {
        let mut base = AssetSnapshot::new();
        let mut large_base = vec![0x11_u8; 256 * 1024];
        for (i, byte) in large_base.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        base.insert(
            AssetSnapshotEntry::new(
                "textures/atlas.bin",
                AssetKind::Texture,
                large_base.clone(),
                sample_recipe(b"atlas-v1", "generic-v2"),
                BTreeMap::new(),
            )
            .expect("base atlas"),
        )
        .expect("insert atlas");
        base.insert(
            AssetSnapshotEntry::new(
                "scenes/old.scene.ron",
                AssetKind::Scene,
                b"old-scene".to_vec(),
                sample_recipe(b"old-scene", "generic-v2"),
                BTreeMap::new(),
            )
            .expect("old scene"),
        )
        .expect("insert old scene");

        let mut target = AssetSnapshot::new();
        let mut large_target = large_base;
        // Modify only a single 64 KiB chunk out of 256 KiB -> should trigger ApplyChunkDelta.
        for byte in &mut large_target[65536..65536 + 1024] {
            *byte ^= 0xFF;
        }
        target
            .insert(
                AssetSnapshotEntry::new(
                    "textures/atlas.bin",
                    AssetKind::Texture,
                    large_target,
                    sample_recipe(b"atlas-v2", "generic-v2"),
                    BTreeMap::new(),
                )
                .expect("target atlas"),
            )
            .expect("insert target atlas");

        // Two distinct assets sharing identical cooked bytes -> deduplicated in payload_section.
        let shared_payload = b"identical-config-payload-bytes".to_vec();
        target
            .insert(
                AssetSnapshotEntry::new(
                    "config/a.ron",
                    AssetKind::RonData,
                    shared_payload.clone(),
                    sample_recipe(b"cfg-a", "generic-v2"),
                    BTreeMap::new(),
                )
                .expect("cfg a"),
            )
            .expect("insert cfg a");
        target
            .insert(
                AssetSnapshotEntry::new(
                    "config/b.ron",
                    AssetKind::RonData,
                    shared_payload.clone(),
                    sample_recipe(b"cfg-b", "generic-v2"),
                    BTreeMap::new(),
                )
                .expect("cfg b"),
            )
            .expect("insert cfg b");

        let cfg = DeltaBuildConfig::default();
        let bundle = DeltaPatchBundle::build_from_snapshots(&base, &target, &cfg).expect("build");
        let flags = bundle.manifest.compute_flags();
        assert_ne!(flags & DELTA_FLAG_HAS_CHUNK_DELTAS, 0);
        assert_ne!(flags & DELTA_FLAG_HAS_TOMBSTONE, 0);

        let summary = bundle.summary();
        assert_eq!(summary.put_full_count, 2);
        assert_eq!(summary.chunk_delta_count, 1);
        assert_eq!(summary.tombstone_count, 1);

        // Verify shared payload deduplication: both PutFull ops point to the exact same blob span.
        let put_spans: Vec<(u64, u64)> = bundle
            .manifest
            .operations
            .iter()
            .filter_map(|op| match op {
                DeltaPatchOp::PutFull {
                    blob_offset,
                    blob_length,
                    ..
                } => Some((*blob_offset, *blob_length)),
                _ => None,
            })
            .collect();
        assert_eq!(put_spans.len(), 2);
        assert_eq!(put_spans[0], put_spans[1]);
        assert_eq!(put_spans[0].1 as usize, shared_payload.len());

        // Encode, decode, verify, and apply to base -> bitwise-identical target snapshot.
        let encoded = bundle.encode_bytes().expect("encode");
        let decoded = DeltaPatchBundle::decode_and_verify(&encoded).expect("decode");
        assert_eq!(decoded, bundle);

        let applied = decoded.apply_to_snapshot(&base).expect("apply");
        assert_eq!(applied.archive_blake3(), target.archive_blake3());
        assert_eq!(applied, target);

        // Tampering a single byte in payload triggers CRC/BLAKE3 verification failure.
        let mut tampered = encoded;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0x01;
        }
        let err = DeltaPatchBundle::decode_and_verify(&tampered).expect_err("tamper detected");
        assert!(matches!(err, PatchBundleError::BlobCrcMismatch { .. }));
    }
}
