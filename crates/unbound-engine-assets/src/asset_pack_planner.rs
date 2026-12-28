use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_core::PieParticipant;

pub const ASSET_PACK_PLANNER_SCHEMA_VERSION: u32 = 1;
pub const ASSET_PACK_MANIFEST_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.asset_pack_manifest.v1:";
pub const ASSET_PACK_CHUNK_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.asset_pack_chunk.v1:";
pub const ASSET_PACK_DIFF_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.asset_pack_diff.v1:";
pub const ASSET_PACK_PLANNER_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets.asset_pack_planner.state.v1:";

pub const DEFAULT_MAX_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_SHARED_PROMOTION_THRESHOLD: usize = 2;
pub const DEFAULT_BASE_CHUNK_ID: &str = "pak_base";
pub const MAX_ASSET_PACK_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetPackPlannerError {
    ZeroMaxChunkBytes,
    InvalidSharedPromotionThreshold {
        threshold: usize,
    },
    EmptyBaseChunkId,
    EmptyAssetKey,
    DuplicateAssetKey {
        asset_key: String,
    },
    EmptyDependencyKey {
        asset_key: String,
    },
    EmptyLevelId,
    DuplicateLevelId {
        level_id: String,
    },
    EmptyManifestId,
    EmptyChunkGroupId {
        asset_key: String,
    },
    ZeroSplitPartBytes {
        asset_key: String,
    },
    DanglingAssetKey {
        owner: String,
        missing_asset_key: String,
    },
    DependencyCycle {
        cycle: Vec<String>,
    },
    AssetExceedsMaxChunkBytes {
        asset_key: String,
        size_bytes: u64,
        max_chunk_bytes: u64,
    },
    InvalidHexDigest {
        detail: String,
    },
    UnsupportedSchemaVersion {
        expected: u32,
        found: u32,
    },
    PayloadTooLarge {
        max_bytes: usize,
        actual_bytes: usize,
    },
    IntegrityViolation {
        detail: String,
    },
    Serialize {
        detail: String,
    },
    Deserialize {
        detail: String,
    },
}

impl fmt::Display for AssetPackPlannerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroMaxChunkBytes => write!(f, "max_chunk_bytes must be greater than zero"),
            Self::InvalidSharedPromotionThreshold { threshold } => write!(
                f,
                "shared_promotion_threshold must be >= 1, found {threshold}"
            ),
            Self::EmptyBaseChunkId => write!(f, "base_chunk_id must not be empty"),
            Self::EmptyAssetKey => write!(f, "asset key must not be empty"),
            Self::DuplicateAssetKey { asset_key } => {
                write!(f, "duplicate asset key in pack input: `{asset_key}`")
            }
            Self::EmptyDependencyKey { asset_key } => {
                write!(f, "asset `{asset_key}` contains an empty dependency key")
            }
            Self::EmptyLevelId => write!(f, "level_id must not be empty"),
            Self::DuplicateLevelId { level_id } => {
                write!(f, "duplicate level_id in level roots: `{level_id}`")
            }
            Self::EmptyManifestId => write!(f, "manifest_id must not be empty"),
            Self::EmptyChunkGroupId { asset_key } => {
                write!(f, "override for `{asset_key}` has an empty chunk group_id")
            }
            Self::ZeroSplitPartBytes { asset_key } => {
                write!(
                    f,
                    "force-split override for `{asset_key}` has zero max_part_bytes"
                )
            }
            Self::DanglingAssetKey {
                owner,
                missing_asset_key,
            } => write!(
                f,
                "`{owner}` references missing asset key `{missing_asset_key}`"
            ),
            Self::DependencyCycle { cycle } => {
                write!(f, "dependency cycle detected: {}", cycle.join(" -> "))
            }
            Self::AssetExceedsMaxChunkBytes {
                asset_key,
                size_bytes,
                max_chunk_bytes,
            } => write!(
                f,
                "asset `{asset_key}` ({size_bytes} bytes) exceeds max_chunk_bytes ({max_chunk_bytes} bytes)"
            ),
            Self::InvalidHexDigest { detail } => write!(f, "invalid hex digest: {detail}"),
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "unsupported asset pack schema version: expected {expected}, found {found}"
            ),
            Self::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "asset pack payload exceeds limit ({actual_bytes} > {max_bytes} bytes)"
            ),
            Self::IntegrityViolation { detail } => {
                write!(f, "asset pack integrity violation: {detail}")
            }
            Self::Serialize { detail } => write!(f, "asset pack serialization failed: {detail}"),
            Self::Deserialize { detail } => {
                write!(f, "asset pack deserialization failed: {detail}")
            }
        }
    }
}

impl std::error::Error for AssetPackPlannerError {}

mod hex_digest_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{decode_hex_32, encode_hex_32};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex_32(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let raw = String::deserialize(deserializer)?;
        decode_hex_32(&raw).map_err(serde::de::Error::custom)
    }
}

mod opt_hex_digest_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use super::{decode_hex_32, encode_hex_32};

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&encode_hex_32(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        match raw {
            Some(hex) => decode_hex_32(&hex)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum OversizedAssetPolicy {
    #[default]
    Reject,
    Split,
}

impl OversizedAssetPolicy {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Reject => 0,
            Self::Split => 1,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reject => "Reject",
            Self::Split => "Split",
        }
    }

    pub fn from_str_name(raw: &str) -> Result<Self, AssetPackPlannerError> {
        match raw {
            "Reject" => Ok(Self::Reject),
            "Split" => Ok(Self::Split),
            other => Err(AssetPackPlannerError::Deserialize {
                detail: format!("unknown OversizedAssetPolicy variant `{other}`"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPackConfig {
    pub max_chunk_bytes: u64,
    pub shared_promotion_threshold: usize,
    pub base_chunk_id: String,
    pub oversized_policy: OversizedAssetPolicy,
}

impl Default for AssetPackConfig {
    fn default() -> Self {
        Self {
            max_chunk_bytes: DEFAULT_MAX_CHUNK_BYTES,
            shared_promotion_threshold: DEFAULT_SHARED_PROMOTION_THRESHOLD,
            base_chunk_id: DEFAULT_BASE_CHUNK_ID.to_owned(),
            oversized_policy: OversizedAssetPolicy::Reject,
        }
    }
}

impl AssetPackConfig {
    #[must_use]
    pub fn new(
        max_chunk_bytes: u64,
        shared_promotion_threshold: usize,
        base_chunk_id: impl Into<String>,
    ) -> Self {
        Self {
            max_chunk_bytes,
            shared_promotion_threshold,
            base_chunk_id: base_chunk_id.into(),
            oversized_policy: OversizedAssetPolicy::Reject,
        }
    }

    #[must_use]
    pub const fn with_oversized_policy(mut self, policy: OversizedAssetPolicy) -> Self {
        self.oversized_policy = policy;
        self
    }

    pub fn validate(&self) -> Result<(), AssetPackPlannerError> {
        if self.max_chunk_bytes == 0 {
            return Err(AssetPackPlannerError::ZeroMaxChunkBytes);
        }
        if self.shared_promotion_threshold == 0 {
            return Err(AssetPackPlannerError::InvalidSharedPromotionThreshold {
                threshold: self.shared_promotion_threshold,
            });
        }
        if self.base_chunk_id.is_empty() {
            return Err(AssetPackPlannerError::EmptyBaseChunkId);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetChunkOverride {
    PinToBaseChunk,
    PinToChunkGroup { group_id: String },
    ForceSplit { max_part_bytes: u64 },
}

impl AssetChunkOverride {
    pub fn validate(&self, asset_key: &str) -> Result<(), AssetPackPlannerError> {
        match self {
            Self::PinToBaseChunk => Ok(()),
            Self::PinToChunkGroup { group_id } => {
                if group_id.is_empty() {
                    return Err(AssetPackPlannerError::EmptyChunkGroupId {
                        asset_key: asset_key.to_owned(),
                    });
                }
                Ok(())
            }
            Self::ForceSplit { max_part_bytes } => {
                if *max_part_bytes == 0 {
                    return Err(AssetPackPlannerError::ZeroSplitPartBytes {
                        asset_key: asset_key.to_owned(),
                    });
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackAssetInput {
    pub asset_key: String,
    #[serde(with = "hex_digest_serde")]
    pub content_blake3: [u8; 32],
    pub size_bytes: u64,
    pub dependencies: Vec<String>,
}

impl PackAssetInput {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        content_blake3: [u8; 32],
        size_bytes: u64,
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            content_blake3,
            size_bytes,
            dependencies,
        }
    }

    #[must_use]
    pub fn from_bytes(
        asset_key: impl Into<String>,
        payload_bytes: &[u8],
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            content_blake3: *blake3::hash(payload_bytes).as_bytes(),
            size_bytes: u64::try_from(payload_bytes.len()).unwrap_or(u64::MAX),
            dependencies,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LevelRootInput {
    pub level_id: String,
    pub root_assets: Vec<String>,
}

impl LevelRootInput {
    #[must_use]
    pub fn new(level_id: impl Into<String>, root_assets: Vec<String>) -> Self {
        Self {
            level_id: level_id.into(),
            root_assets,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetSplitPart {
    pub part_index: u32,
    pub total_parts: u32,
    pub byte_offset: u64,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkAssetRecord {
    pub asset_key: String,
    #[serde(with = "hex_digest_serde")]
    pub content_blake3: [u8; 32],
    pub asset_total_bytes: u64,
    pub stored_bytes: u64,
    pub split_part: Option<AssetSplitPart>,
    pub shared_level_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetChunkEntry {
    pub chunk_id: String,
    pub is_base_chunk: bool,
    pub has_split_assets: bool,
    pub group_tag: String,
    pub total_bytes: u64,
    pub entries: Vec<ChunkAssetRecord>,
    #[serde(with = "hex_digest_serde")]
    pub chunk_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetChunkManifest {
    pub schema_version: u32,
    pub config: AssetPackConfig,
    pub chunks: Vec<AssetChunkEntry>,
    pub asset_to_chunks: BTreeMap<String, Vec<String>>,
    pub level_chunks: BTreeMap<String, BTreeSet<String>>,
    pub promoted_shared_assets: BTreeSet<String>,
    pub split_assets: BTreeSet<String>,
    pub total_asset_count: usize,
    pub total_bytes: u64,
}

impl AssetChunkManifest {
    #[must_use]
    pub fn manifest_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_PACK_MANIFEST_HASH_DOMAIN);
        write_manifest_hash(&mut hasher, self);
        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), AssetPackPlannerError> {
        if self.schema_version != ASSET_PACK_PLANNER_SCHEMA_VERSION {
            return Err(AssetPackPlannerError::UnsupportedSchemaVersion {
                expected: ASSET_PACK_PLANNER_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        self.config.validate()?;

        let mut seen_chunk_ids: BTreeSet<&str> = BTreeSet::new();
        let mut sum_bytes: u64 = 0;
        for chunk in &self.chunks {
            if chunk.chunk_id.is_empty() {
                return Err(AssetPackPlannerError::IntegrityViolation {
                    detail: "chunk_id must not be empty".to_owned(),
                });
            }
            if !seen_chunk_ids.insert(chunk.chunk_id.as_str()) {
                return Err(AssetPackPlannerError::IntegrityViolation {
                    detail: format!("duplicate chunk_id `{}` in manifest", chunk.chunk_id),
                });
            }
            if chunk.total_bytes > self.config.max_chunk_bytes {
                return Err(AssetPackPlannerError::IntegrityViolation {
                    detail: format!(
                        "chunk `{}` total_bytes ({}) exceeds max_chunk_bytes ({})",
                        chunk.chunk_id, chunk.total_bytes, self.config.max_chunk_bytes
                    ),
                });
            }
            let computed_bytes = chunk
                .entries
                .iter()
                .fold(0_u64, |acc, item| acc.saturating_add(item.stored_bytes));
            if computed_bytes != chunk.total_bytes {
                return Err(AssetPackPlannerError::IntegrityViolation {
                    detail: format!(
                        "chunk `{}` total_bytes mismatch: header={}, sum={}",
                        chunk.chunk_id, chunk.total_bytes, computed_bytes
                    ),
                });
            }
            let expected_hash = compute_chunk_hash(
                &chunk.chunk_id,
                chunk.is_base_chunk,
                chunk.has_split_assets,
                &chunk.group_tag,
                chunk.total_bytes,
                &chunk.entries,
            );
            if expected_hash != chunk.chunk_hash {
                return Err(AssetPackPlannerError::IntegrityViolation {
                    detail: format!(
                        "chunk `{}` hash mismatch: expected {}, found {}",
                        chunk.chunk_id,
                        encode_hex_32(&expected_hash),
                        encode_hex_32(&chunk.chunk_hash)
                    ),
                });
            }
            sum_bytes = sum_bytes.saturating_add(chunk.total_bytes);
        }
        if sum_bytes != self.total_bytes {
            return Err(AssetPackPlannerError::IntegrityViolation {
                detail: format!(
                    "manifest total_bytes mismatch: header={}, sum={}",
                    self.total_bytes, sum_bytes
                ),
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, AssetPackPlannerError> {
        let rendered = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            AssetPackPlannerError::Serialize {
                detail: err.to_string(),
            }
        })?;
        Ok(normalize_lf_terminated(&rendered))
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let manifest: Self =
            ron::from_str(raw).map_err(|err| AssetPackPlannerError::Deserialize {
                detail: err.to_string(),
            })?;
        manifest.validate()?;
        Ok(manifest)
    }

    #[must_use]
    pub fn to_json_canonical(&self) -> String {
        let mut out = String::new();
        write_manifest_json(self, &mut out, 0);
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let manifest = parser.parse_manifest()?;
        parser.finish()?;
        manifest.validate()?;
        Ok(manifest)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChunkDiffKind {
    Added,
    Modified,
    Reused,
    Removed,
}

impl ChunkDiffKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Modified => 1,
            Self::Reused => 2,
            Self::Removed => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Reused => "Reused",
            Self::Removed => "Removed",
        }
    }

    pub fn from_str_name(raw: &str) -> Result<Self, AssetPackPlannerError> {
        match raw {
            "Added" => Ok(Self::Added),
            "Modified" => Ok(Self::Modified),
            "Reused" => Ok(Self::Reused),
            "Removed" => Ok(Self::Removed),
            other => Err(AssetPackPlannerError::Deserialize {
                detail: format!("unknown ChunkDiffKind variant `{other}`"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkDiffEntry {
    pub chunk_id: String,
    pub kind: ChunkDiffKind,
    pub old_bytes: u64,
    pub new_bytes: u64,
    #[serde(with = "opt_hex_digest_serde")]
    pub old_chunk_hash: Option<[u8; 32]>,
    #[serde(with = "opt_hex_digest_serde")]
    pub new_chunk_hash: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetDiffKind {
    Added,
    Modified,
    Reused,
    Removed,
}

impl AssetDiffKind {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Modified => 1,
            Self::Reused => 2,
            Self::Removed => 3,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Modified => "Modified",
            Self::Reused => "Reused",
            Self::Removed => "Removed",
        }
    }

    pub fn from_str_name(raw: &str) -> Result<Self, AssetPackPlannerError> {
        match raw {
            "Added" => Ok(Self::Added),
            "Modified" => Ok(Self::Modified),
            "Reused" => Ok(Self::Reused),
            "Removed" => Ok(Self::Removed),
            other => Err(AssetPackPlannerError::Deserialize {
                detail: format!("unknown AssetDiffKind variant `{other}`"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetDiffEntry {
    pub asset_key: String,
    pub kind: AssetDiffKind,
    pub old_size_bytes: u64,
    pub new_size_bytes: u64,
    #[serde(with = "opt_hex_digest_serde")]
    pub old_content_blake3: Option<[u8; 32]>,
    #[serde(with = "opt_hex_digest_serde")]
    pub new_content_blake3: Option<[u8; 32]>,
    pub old_chunks: Vec<String>,
    pub new_chunks: Vec<String>,
    pub chunk_relocated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPackDiffPlan {
    pub schema_version: u32,
    #[serde(with = "hex_digest_serde")]
    pub old_manifest_hash: [u8; 32],
    #[serde(with = "hex_digest_serde")]
    pub new_manifest_hash: [u8; 32],
    pub added_chunks: Vec<ChunkDiffEntry>,
    pub modified_chunks: Vec<ChunkDiffEntry>,
    pub reused_chunks: Vec<ChunkDiffEntry>,
    pub removed_chunks: Vec<ChunkDiffEntry>,
    pub added_assets: Vec<AssetDiffEntry>,
    pub modified_assets: Vec<AssetDiffEntry>,
    pub reused_assets: Vec<AssetDiffEntry>,
    pub removed_assets: Vec<AssetDiffEntry>,
    pub chunk_download_bytes: u64,
    pub chunk_reused_bytes: u64,
    pub chunk_removed_bytes: u64,
    pub asset_download_bytes: u64,
    pub asset_reused_bytes: u64,
    pub asset_removed_bytes: u64,
}

impl AssetPackDiffPlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added_chunks.is_empty()
            && self.modified_chunks.is_empty()
            && self.removed_chunks.is_empty()
            && self.added_assets.is_empty()
            && self.modified_assets.is_empty()
            && self.removed_assets.is_empty()
    }

    #[must_use]
    pub fn diff_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_PACK_DIFF_HASH_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.old_manifest_hash);
        hasher.update(&self.new_manifest_hash);

        write_chunk_diff_list_hash(&mut hasher, &self.added_chunks);
        write_chunk_diff_list_hash(&mut hasher, &self.modified_chunks);
        write_chunk_diff_list_hash(&mut hasher, &self.reused_chunks);
        write_chunk_diff_list_hash(&mut hasher, &self.removed_chunks);

        write_asset_diff_list_hash(&mut hasher, &self.added_assets);
        write_asset_diff_list_hash(&mut hasher, &self.modified_assets);
        write_asset_diff_list_hash(&mut hasher, &self.reused_assets);
        write_asset_diff_list_hash(&mut hasher, &self.removed_assets);

        hasher.update(&self.chunk_download_bytes.to_le_bytes());
        hasher.update(&self.chunk_reused_bytes.to_le_bytes());
        hasher.update(&self.chunk_removed_bytes.to_le_bytes());
        hasher.update(&self.asset_download_bytes.to_le_bytes());
        hasher.update(&self.asset_reused_bytes.to_le_bytes());
        hasher.update(&self.asset_removed_bytes.to_le_bytes());

        *hasher.finalize().as_bytes()
    }

    pub fn validate(&self) -> Result<(), AssetPackPlannerError> {
        if self.schema_version != ASSET_PACK_PLANNER_SCHEMA_VERSION {
            return Err(AssetPackPlannerError::UnsupportedSchemaVersion {
                expected: ASSET_PACK_PLANNER_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, AssetPackPlannerError> {
        let rendered = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            AssetPackPlannerError::Serialize {
                detail: err.to_string(),
            }
        })?;
        Ok(normalize_lf_terminated(&rendered))
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let diff: Self = ron::from_str(raw).map_err(|err| AssetPackPlannerError::Deserialize {
            detail: err.to_string(),
        })?;
        diff.validate()?;
        Ok(diff)
    }

    #[must_use]
    pub fn to_json_canonical(&self) -> String {
        let mut out = String::new();
        write_diff_json(self, &mut out, 0);
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let diff = parser.parse_diff_plan()?;
        parser.finish()?;
        diff.validate()?;
        Ok(diff)
    }
}

#[must_use]
pub fn diff_pack_manifests(
    old: &AssetChunkManifest,
    new: &AssetChunkManifest,
) -> AssetPackDiffPlan {
    let old_chunks: BTreeMap<&str, &AssetChunkEntry> = old
        .chunks
        .iter()
        .map(|chunk| (chunk.chunk_id.as_str(), chunk))
        .collect();
    let new_chunks: BTreeMap<&str, &AssetChunkEntry> = new
        .chunks
        .iter()
        .map(|chunk| (chunk.chunk_id.as_str(), chunk))
        .collect();

    let mut all_chunk_ids: BTreeSet<&str> = BTreeSet::new();
    all_chunk_ids.extend(old_chunks.keys().copied());
    all_chunk_ids.extend(new_chunks.keys().copied());

    let mut added_chunks = Vec::new();
    let mut modified_chunks = Vec::new();
    let mut reused_chunks = Vec::new();
    let mut removed_chunks = Vec::new();

    let mut chunk_download_bytes: u64 = 0;
    let mut chunk_reused_bytes: u64 = 0;
    let mut chunk_removed_bytes: u64 = 0;

    for chunk_id in all_chunk_ids {
        match (old_chunks.get(chunk_id), new_chunks.get(chunk_id)) {
            (None, Some(new_c)) => {
                chunk_download_bytes = chunk_download_bytes.saturating_add(new_c.total_bytes);
                added_chunks.push(ChunkDiffEntry {
                    chunk_id: chunk_id.to_owned(),
                    kind: ChunkDiffKind::Added,
                    old_bytes: 0,
                    new_bytes: new_c.total_bytes,
                    old_chunk_hash: None,
                    new_chunk_hash: Some(new_c.chunk_hash),
                });
            }
            (Some(old_c), None) => {
                chunk_removed_bytes = chunk_removed_bytes.saturating_add(old_c.total_bytes);
                removed_chunks.push(ChunkDiffEntry {
                    chunk_id: chunk_id.to_owned(),
                    kind: ChunkDiffKind::Removed,
                    old_bytes: old_c.total_bytes,
                    new_bytes: 0,
                    old_chunk_hash: Some(old_c.chunk_hash),
                    new_chunk_hash: None,
                });
            }
            (Some(old_c), Some(new_c)) => {
                if old_c.chunk_hash == new_c.chunk_hash {
                    chunk_reused_bytes = chunk_reused_bytes.saturating_add(new_c.total_bytes);
                    reused_chunks.push(ChunkDiffEntry {
                        chunk_id: chunk_id.to_owned(),
                        kind: ChunkDiffKind::Reused,
                        old_bytes: old_c.total_bytes,
                        new_bytes: new_c.total_bytes,
                        old_chunk_hash: Some(old_c.chunk_hash),
                        new_chunk_hash: Some(new_c.chunk_hash),
                    });
                } else {
                    chunk_download_bytes = chunk_download_bytes.saturating_add(new_c.total_bytes);
                    modified_chunks.push(ChunkDiffEntry {
                        chunk_id: chunk_id.to_owned(),
                        kind: ChunkDiffKind::Modified,
                        old_bytes: old_c.total_bytes,
                        new_bytes: new_c.total_bytes,
                        old_chunk_hash: Some(old_c.chunk_hash),
                        new_chunk_hash: Some(new_c.chunk_hash),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let old_assets = collect_manifest_assets(old);
    let new_assets = collect_manifest_assets(new);

    let mut all_asset_keys: BTreeSet<&str> = BTreeSet::new();
    all_asset_keys.extend(old_assets.keys().map(String::as_str));
    all_asset_keys.extend(new_assets.keys().map(String::as_str));

    let mut added_assets = Vec::new();
    let mut modified_assets = Vec::new();
    let mut reused_assets = Vec::new();
    let mut removed_assets = Vec::new();

    let mut asset_download_bytes: u64 = 0;
    let mut asset_reused_bytes: u64 = 0;
    let mut asset_removed_bytes: u64 = 0;

    for asset_key in all_asset_keys {
        match (old_assets.get(asset_key), new_assets.get(asset_key)) {
            (None, Some(new_a)) => {
                asset_download_bytes = asset_download_bytes.saturating_add(new_a.size_bytes);
                added_assets.push(AssetDiffEntry {
                    asset_key: asset_key.to_owned(),
                    kind: AssetDiffKind::Added,
                    old_size_bytes: 0,
                    new_size_bytes: new_a.size_bytes,
                    old_content_blake3: None,
                    new_content_blake3: Some(new_a.content_blake3),
                    old_chunks: Vec::new(),
                    new_chunks: new_a.chunk_ids.clone(),
                    chunk_relocated: false,
                });
            }
            (Some(old_a), None) => {
                asset_removed_bytes = asset_removed_bytes.saturating_add(old_a.size_bytes);
                removed_assets.push(AssetDiffEntry {
                    asset_key: asset_key.to_owned(),
                    kind: AssetDiffKind::Removed,
                    old_size_bytes: old_a.size_bytes,
                    new_size_bytes: 0,
                    old_content_blake3: Some(old_a.content_blake3),
                    new_content_blake3: None,
                    old_chunks: old_a.chunk_ids.clone(),
                    new_chunks: Vec::new(),
                    chunk_relocated: false,
                });
            }
            (Some(old_a), Some(new_a)) => {
                let chunk_relocated = old_a.chunk_ids != new_a.chunk_ids;
                if old_a.content_blake3 == new_a.content_blake3
                    && old_a.size_bytes == new_a.size_bytes
                {
                    asset_reused_bytes = asset_reused_bytes.saturating_add(new_a.size_bytes);
                    reused_assets.push(AssetDiffEntry {
                        asset_key: asset_key.to_owned(),
                        kind: AssetDiffKind::Reused,
                        old_size_bytes: old_a.size_bytes,
                        new_size_bytes: new_a.size_bytes,
                        old_content_blake3: Some(old_a.content_blake3),
                        new_content_blake3: Some(new_a.content_blake3),
                        old_chunks: old_a.chunk_ids.clone(),
                        new_chunks: new_a.chunk_ids.clone(),
                        chunk_relocated,
                    });
                } else {
                    asset_download_bytes = asset_download_bytes.saturating_add(new_a.size_bytes);
                    modified_assets.push(AssetDiffEntry {
                        asset_key: asset_key.to_owned(),
                        kind: AssetDiffKind::Modified,
                        old_size_bytes: old_a.size_bytes,
                        new_size_bytes: new_a.size_bytes,
                        old_content_blake3: Some(old_a.content_blake3),
                        new_content_blake3: Some(new_a.content_blake3),
                        old_chunks: old_a.chunk_ids.clone(),
                        new_chunks: new_a.chunk_ids.clone(),
                        chunk_relocated,
                    });
                }
            }
            (None, None) => {}
        }
    }

    AssetPackDiffPlan {
        schema_version: ASSET_PACK_PLANNER_SCHEMA_VERSION,
        old_manifest_hash: old.manifest_hash(),
        new_manifest_hash: new.manifest_hash(),
        added_chunks,
        modified_chunks,
        reused_chunks,
        removed_chunks,
        added_assets,
        modified_assets,
        reused_assets,
        removed_assets,
        chunk_download_bytes,
        chunk_reused_bytes,
        chunk_removed_bytes,
        asset_download_bytes,
        asset_reused_bytes,
        asset_removed_bytes,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetPackPlannerSnapshot {
    pub schema_version: u32,
    pub logical_tick: u64,
    pub config: AssetPackConfig,
    pub overrides: BTreeMap<String, AssetChunkOverride>,
    pub cached_manifests: BTreeMap<String, AssetChunkManifest>,
    pub staged_manifests: BTreeMap<String, AssetChunkManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetPackPlanner {
    schema_version: u32,
    logical_tick: u64,
    config: AssetPackConfig,
    overrides: BTreeMap<String, AssetChunkOverride>,
    cached_manifests: BTreeMap<String, AssetChunkManifest>,
    staged_manifests: BTreeMap<String, AssetChunkManifest>,
    pie_snapshot: Option<AssetPackPlannerSnapshot>,
}

impl Default for AssetPackPlanner {
    fn default() -> Self {
        Self {
            schema_version: ASSET_PACK_PLANNER_SCHEMA_VERSION,
            logical_tick: 0,
            config: AssetPackConfig::default(),
            overrides: BTreeMap::new(),
            cached_manifests: BTreeMap::new(),
            staged_manifests: BTreeMap::new(),
            pie_snapshot: None,
        }
    }
}

impl AssetPackPlanner {
    pub fn new(config: AssetPackConfig) -> Result<Self, AssetPackPlannerError> {
        config.validate()?;
        Ok(Self {
            schema_version: ASSET_PACK_PLANNER_SCHEMA_VERSION,
            logical_tick: 0,
            config,
            overrides: BTreeMap::new(),
            cached_manifests: BTreeMap::new(),
            staged_manifests: BTreeMap::new(),
            pie_snapshot: None,
        })
    }

    #[must_use]
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    #[must_use]
    pub const fn logical_tick(&self) -> u64 {
        self.logical_tick
    }

    pub fn set_logical_tick(&mut self, tick: u64) {
        self.logical_tick = tick;
    }

    #[must_use]
    pub fn config(&self) -> &AssetPackConfig {
        &self.config
    }

    pub fn set_config(&mut self, config: AssetPackConfig) -> Result<(), AssetPackPlannerError> {
        config.validate()?;
        self.config = config;
        Ok(())
    }

    #[must_use]
    pub fn overrides(&self) -> &BTreeMap<String, AssetChunkOverride> {
        &self.overrides
    }

    #[must_use]
    pub fn override_count(&self) -> usize {
        self.overrides.len()
    }

    pub fn set_override(
        &mut self,
        asset_key: impl Into<String>,
        rule: AssetChunkOverride,
    ) -> Result<(), AssetPackPlannerError> {
        let key = asset_key.into();
        if key.is_empty() {
            return Err(AssetPackPlannerError::EmptyAssetKey);
        }
        rule.validate(&key)?;
        self.overrides.insert(key, rule);
        Ok(())
    }

    pub fn remove_override(&mut self, asset_key: &str) -> Option<AssetChunkOverride> {
        self.overrides.remove(asset_key)
    }

    pub fn clear_overrides(&mut self) {
        self.overrides.clear();
    }

    #[must_use]
    pub fn cached_manifests(&self) -> &BTreeMap<String, AssetChunkManifest> {
        &self.cached_manifests
    }

    #[must_use]
    pub fn cached_manifest(&self, manifest_id: &str) -> Option<&AssetChunkManifest> {
        self.cached_manifests.get(manifest_id)
    }

    #[must_use]
    pub fn cached_count(&self) -> usize {
        self.cached_manifests.len()
    }

    #[must_use]
    pub fn staged_manifests(&self) -> &BTreeMap<String, AssetChunkManifest> {
        &self.staged_manifests
    }

    #[must_use]
    pub fn staged_count(&self) -> usize {
        self.staged_manifests.len()
    }

    pub fn stage_manifest(
        &mut self,
        manifest_id: impl Into<String>,
        manifest: AssetChunkManifest,
    ) -> Result<(), AssetPackPlannerError> {
        let id = manifest_id.into();
        if id.is_empty() {
            return Err(AssetPackPlannerError::EmptyManifestId);
        }
        manifest.validate()?;
        self.staged_manifests.insert(id, manifest);
        Ok(())
    }

    pub fn commit_staged(&mut self) -> usize {
        let staged = std::mem::take(&mut self.staged_manifests);
        let count = staged.len();
        for (id, manifest) in staged {
            self.cached_manifests.insert(id, manifest);
        }
        count
    }

    pub fn discard_staged(&mut self) {
        self.staged_manifests.clear();
    }

    pub fn plan_manifest(
        &self,
        assets: &[PackAssetInput],
        level_roots: &[LevelRootInput],
    ) -> Result<AssetChunkManifest, AssetPackPlannerError> {
        self.config.validate()?;

        let normalized_assets = normalize_and_validate_assets(assets)?;
        validate_acyclic_dependencies(&normalized_assets)?;
        let normalized_levels = normalize_and_validate_levels(level_roots, &normalized_assets)?;

        for (override_key, rule) in &self.overrides {
            rule.validate(override_key)?;
        }

        let mut asset_levels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut level_assets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (level_id, roots) in &normalized_levels {
            let closure = compute_transitive_closure(roots, &normalized_assets);
            for asset_key in &closure {
                asset_levels
                    .entry(asset_key.clone())
                    .or_default()
                    .insert(level_id.clone());
            }
            level_assets.insert(level_id.clone(), closure);
        }

        let mut base_items: Vec<PackableUnit> = Vec::new();
        let mut grouped_items: BTreeMap<String, Vec<PackableUnit>> = BTreeMap::new();
        let mut regular_items: Vec<PackableUnit> = Vec::new();
        let mut promoted_shared_assets: BTreeSet<String> = BTreeSet::new();
        let mut split_assets: BTreeSet<String> = BTreeSet::new();

        for (asset_key, input) in &normalized_assets {
            let shared_level_count = asset_levels.get(asset_key).map_or(0, BTreeSet::len);
            let override_rule = self.overrides.get(asset_key);

            let units = expand_asset_into_units(
                input,
                shared_level_count,
                &self.config,
                override_rule,
                &mut split_assets,
            )?;

            match override_rule {
                Some(AssetChunkOverride::PinToBaseChunk) => {
                    promoted_shared_assets.insert(asset_key.clone());
                    base_items.extend(units);
                }
                Some(AssetChunkOverride::PinToChunkGroup { group_id }) => {
                    grouped_items
                        .entry(group_id.clone())
                        .or_default()
                        .extend(units);
                }
                Some(AssetChunkOverride::ForceSplit { .. }) | None => {
                    if shared_level_count >= self.config.shared_promotion_threshold {
                        promoted_shared_assets.insert(asset_key.clone());
                        base_items.extend(units);
                    } else {
                        regular_items.extend(units);
                    }
                }
            }
        }

        let mut chunks: Vec<AssetChunkEntry> = Vec::new();

        if !base_items.is_empty() {
            let base_bins = pack_ffd(base_items, self.config.max_chunk_bytes);
            for (idx, entries) in base_bins.into_iter().enumerate() {
                let chunk_id = if idx == 0 {
                    self.config.base_chunk_id.clone()
                } else {
                    format!("{}_part_{idx:03}", self.config.base_chunk_id)
                };
                chunks.push(build_chunk_entry(
                    chunk_id,
                    true,
                    "base".to_owned(),
                    entries,
                ));
            }
        }

        for (group_id, items) in grouped_items {
            let group_bins = pack_ffd(items, self.config.max_chunk_bytes);
            let multi = group_bins.len() > 1;
            for (idx, entries) in group_bins.into_iter().enumerate() {
                let chunk_id = if multi {
                    format!("{group_id}_part_{idx:03}")
                } else {
                    group_id.clone()
                };
                chunks.push(build_chunk_entry(
                    chunk_id,
                    false,
                    format!("group:{group_id}"),
                    entries,
                ));
            }
        }

        if !regular_items.is_empty() {
            let regular_bins = pack_ffd(regular_items, self.config.max_chunk_bytes);
            for (idx, entries) in regular_bins.into_iter().enumerate() {
                let chunk_id = format!("chunk_{idx:04}");
                chunks.push(build_chunk_entry(
                    chunk_id,
                    false,
                    "ffd".to_owned(),
                    entries,
                ));
            }
        }

        let mut asset_to_chunks: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut total_bytes: u64 = 0;
        for chunk in &chunks {
            total_bytes = total_bytes.saturating_add(chunk.total_bytes);
            for rec in &chunk.entries {
                let list = asset_to_chunks.entry(rec.asset_key.clone()).or_default();
                if !list.iter().any(|existing| existing == &chunk.chunk_id) {
                    list.push(chunk.chunk_id.clone());
                }
            }
        }

        let mut level_chunks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (level_id, closure) in &level_assets {
            let mut required: BTreeSet<String> = BTreeSet::new();
            for asset_key in closure {
                if let Some(chunk_ids) = asset_to_chunks.get(asset_key) {
                    for chunk_id in chunk_ids {
                        required.insert(chunk_id.clone());
                    }
                }
            }
            level_chunks.insert(level_id.clone(), required);
        }

        let manifest = AssetChunkManifest {
            schema_version: ASSET_PACK_PLANNER_SCHEMA_VERSION,
            config: self.config.clone(),
            chunks,
            asset_to_chunks,
            level_chunks,
            promoted_shared_assets,
            split_assets,
            total_asset_count: normalized_assets.len(),
            total_bytes,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn plan_and_cache(
        &mut self,
        manifest_id: impl Into<String>,
        assets: &[PackAssetInput],
        level_roots: &[LevelRootInput],
    ) -> Result<AssetChunkManifest, AssetPackPlannerError> {
        let id = manifest_id.into();
        if id.is_empty() {
            return Err(AssetPackPlannerError::EmptyManifestId);
        }
        let manifest = self.plan_manifest(assets, level_roots)?;
        self.cached_manifests.insert(id, manifest.clone());
        Ok(manifest)
    }

    #[must_use]
    pub fn diff_manifests(old: &AssetChunkManifest, new: &AssetChunkManifest) -> AssetPackDiffPlan {
        diff_pack_manifests(old, new)
    }

    #[must_use]
    pub fn snapshot(&self) -> AssetPackPlannerSnapshot {
        AssetPackPlannerSnapshot {
            schema_version: self.schema_version,
            logical_tick: self.logical_tick,
            config: self.config.clone(),
            overrides: self.overrides.clone(),
            cached_manifests: self.cached_manifests.clone(),
            staged_manifests: self.staged_manifests.clone(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &AssetPackPlannerSnapshot) {
        self.schema_version = snapshot.schema_version;
        self.logical_tick = snapshot.logical_tick;
        self.config = snapshot.config.clone();
        self.overrides = snapshot.overrides.clone();
        self.cached_manifests = snapshot.cached_manifests.clone();
        self.staged_manifests = snapshot.staged_manifests.clone();
    }

    pub fn reset(&mut self) {
        self.logical_tick = 0;
        self.overrides.clear();
        self.cached_manifests.clear();
        self.staged_manifests.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_PACK_PLANNER_STATE_HASH_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.logical_tick.to_le_bytes());
        write_config_hash(&mut hasher, &self.config);

        let override_len = u64::try_from(self.overrides.len()).unwrap_or(u64::MAX);
        hasher.update(&override_len.to_le_bytes());
        for (asset_key, rule) in &self.overrides {
            write_len_prefixed_str(&mut hasher, asset_key);
            write_override_hash(&mut hasher, rule);
        }

        write_manifest_map_hash(&mut hasher, &self.cached_manifests);
        write_manifest_map_hash(&mut hasher, &self.staged_manifests);

        *hasher.finalize().as_bytes()
    }

    pub fn validate_integrity(&self) -> Result<(), AssetPackPlannerError> {
        if self.schema_version != ASSET_PACK_PLANNER_SCHEMA_VERSION {
            return Err(AssetPackPlannerError::UnsupportedSchemaVersion {
                expected: ASSET_PACK_PLANNER_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        self.config.validate()?;
        for (asset_key, rule) in &self.overrides {
            if asset_key.is_empty() {
                return Err(AssetPackPlannerError::EmptyAssetKey);
            }
            rule.validate(asset_key)?;
        }
        for (id, manifest) in &self.cached_manifests {
            if id.is_empty() {
                return Err(AssetPackPlannerError::EmptyManifestId);
            }
            manifest.validate()?;
        }
        for (id, manifest) in &self.staged_manifests {
            if id.is_empty() {
                return Err(AssetPackPlannerError::EmptyManifestId);
            }
            manifest.validate()?;
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, AssetPackPlannerError> {
        let snapshot = self.snapshot();
        let rendered =
            ron::ser::to_string_pretty(&snapshot, canonical_ron_config()).map_err(|err| {
                AssetPackPlannerError::Serialize {
                    detail: err.to_string(),
                }
            })?;
        Ok(normalize_lf_terminated(&rendered))
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let snapshot: AssetPackPlannerSnapshot =
            ron::from_str(raw).map_err(|err| AssetPackPlannerError::Deserialize {
                detail: err.to_string(),
            })?;
        Self::from_snapshot(snapshot)
    }

    #[must_use]
    pub fn to_json_canonical(&self) -> String {
        let snapshot = self.snapshot();
        let mut out = String::new();
        write_planner_snapshot_json(&snapshot, &mut out);
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, AssetPackPlannerError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let snapshot = parser.parse_planner_snapshot()?;
        parser.finish()?;
        Self::from_snapshot(snapshot)
    }

    fn from_snapshot(snapshot: AssetPackPlannerSnapshot) -> Result<Self, AssetPackPlannerError> {
        let planner = Self {
            schema_version: snapshot.schema_version,
            logical_tick: snapshot.logical_tick,
            config: snapshot.config,
            overrides: snapshot.overrides,
            cached_manifests: snapshot.cached_manifests,
            staged_manifests: snapshot.staged_manifests,
            pie_snapshot: None,
        };
        planner.validate_integrity()?;
        Ok(planner)
    }
}

impl PieParticipant for AssetPackPlanner {
    fn participant_name(&self) -> &'static str {
        "assets.asset_pack_planner"
    }

    fn capture_pie_snapshot(&mut self) {
        self.pie_snapshot = Some(self.snapshot());
    }

    fn reset_pie_state(&mut self) {
        self.reset();
    }

    fn restore_pie_snapshot(&mut self) {
        if let Some(snapshot) = self.pie_snapshot.take() {
            self.restore_snapshot(&snapshot);
        }
    }

    fn state_hash(&self) -> [u8; 32] {
        Self::state_hash(self)
    }
}

#[derive(Debug, Clone)]
struct PackableUnit {
    record: ChunkAssetRecord,
}

#[derive(Debug, Clone)]
struct ManifestAssetSummary {
    content_blake3: [u8; 32],
    size_bytes: u64,
    chunk_ids: Vec<String>,
}

fn collect_manifest_assets(
    manifest: &AssetChunkManifest,
) -> BTreeMap<String, ManifestAssetSummary> {
    let mut map: BTreeMap<String, ManifestAssetSummary> = BTreeMap::new();
    for chunk in &manifest.chunks {
        for rec in &chunk.entries {
            let entry = map
                .entry(rec.asset_key.clone())
                .or_insert_with(|| ManifestAssetSummary {
                    content_blake3: rec.content_blake3,
                    size_bytes: rec.asset_total_bytes,
                    chunk_ids: Vec::new(),
                });
            if !entry
                .chunk_ids
                .iter()
                .any(|existing| existing == &chunk.chunk_id)
            {
                entry.chunk_ids.push(chunk.chunk_id.clone());
            }
        }
    }
    map
}

fn expand_asset_into_units(
    input: &PackAssetInput,
    shared_level_count: usize,
    config: &AssetPackConfig,
    override_rule: Option<&AssetChunkOverride>,
    split_assets: &mut BTreeSet<String>,
) -> Result<Vec<PackableUnit>, AssetPackPlannerError> {
    let forced_part_limit = match override_rule {
        Some(AssetChunkOverride::ForceSplit { max_part_bytes }) => {
            Some((*max_part_bytes).min(config.max_chunk_bytes))
        }
        _ => None,
    };

    if let Some(part_limit) = forced_part_limit {
        if input.size_bytes > part_limit {
            split_assets.insert(input.asset_key.clone());
            return Ok(split_into_units(input, shared_level_count, part_limit));
        }
    } else if input.size_bytes > config.max_chunk_bytes {
        match config.oversized_policy {
            OversizedAssetPolicy::Reject => {
                return Err(AssetPackPlannerError::AssetExceedsMaxChunkBytes {
                    asset_key: input.asset_key.clone(),
                    size_bytes: input.size_bytes,
                    max_chunk_bytes: config.max_chunk_bytes,
                });
            }
            OversizedAssetPolicy::Split => {
                split_assets.insert(input.asset_key.clone());
                return Ok(split_into_units(
                    input,
                    shared_level_count,
                    config.max_chunk_bytes,
                ));
            }
        }
    }

    Ok(vec![PackableUnit {
        record: ChunkAssetRecord {
            asset_key: input.asset_key.clone(),
            content_blake3: input.content_blake3,
            asset_total_bytes: input.size_bytes,
            stored_bytes: input.size_bytes,
            split_part: None,
            shared_level_count,
        },
    }])
}

fn split_into_units(
    input: &PackAssetInput,
    shared_level_count: usize,
    max_part_bytes: u64,
) -> Vec<PackableUnit> {
    let total_parts_u64 = input.size_bytes.div_ceil(max_part_bytes).max(1);
    let total_parts = u32::try_from(total_parts_u64).unwrap_or(u32::MAX);
    let mut units = Vec::new();
    let mut offset: u64 = 0;
    let mut part_idx: u32 = 0;
    while offset < input.size_bytes {
        let remaining = input.size_bytes.saturating_sub(offset);
        let part_len = remaining.min(max_part_bytes);
        units.push(PackableUnit {
            record: ChunkAssetRecord {
                asset_key: input.asset_key.clone(),
                content_blake3: input.content_blake3,
                asset_total_bytes: input.size_bytes,
                stored_bytes: part_len,
                split_part: Some(AssetSplitPart {
                    part_index: part_idx,
                    total_parts,
                    byte_offset: offset,
                    byte_len: part_len,
                }),
                shared_level_count,
            },
        });
        offset = offset.saturating_add(part_len);
        part_idx = part_idx.saturating_add(1);
    }
    units
}

fn pack_ffd(mut units: Vec<PackableUnit>, max_chunk_bytes: u64) -> Vec<Vec<ChunkAssetRecord>> {
    units.sort_by(|a, b| {
        b.record
            .stored_bytes
            .cmp(&a.record.stored_bytes)
            .then_with(|| a.record.asset_key.cmp(&b.record.asset_key))
            .then_with(|| {
                let a_part = a.record.split_part.map_or(0, |p| p.part_index);
                let b_part = b.record.split_part.map_or(0, |p| p.part_index);
                a_part.cmp(&b_part)
            })
    });

    let mut bins: Vec<(u64, Vec<ChunkAssetRecord>)> = Vec::new();
    for unit in units {
        let item_size = unit.record.stored_bytes;
        let mut placed = false;
        for (used_bytes, bin_entries) in &mut bins {
            if let Some(next_used) = used_bytes.checked_add(item_size)
                && next_used <= max_chunk_bytes
            {
                *used_bytes = next_used;
                bin_entries.push(unit.record.clone());
                placed = true;
                break;
            }
        }
        if !placed {
            bins.push((item_size, vec![unit.record]));
        }
    }

    bins.into_iter()
        .map(|(_, mut entries)| {
            entries.sort_by(|a, b| {
                a.asset_key.cmp(&b.asset_key).then_with(|| {
                    let a_part = a.split_part.map_or(0, |p| p.part_index);
                    let b_part = b.split_part.map_or(0, |p| p.part_index);
                    a_part.cmp(&b_part)
                })
            });
            entries
        })
        .collect()
}

fn build_chunk_entry(
    chunk_id: String,
    is_base_chunk: bool,
    group_tag: String,
    entries: Vec<ChunkAssetRecord>,
) -> AssetChunkEntry {
    let total_bytes = entries
        .iter()
        .fold(0_u64, |acc, item| acc.saturating_add(item.stored_bytes));
    let has_split_assets = entries.iter().any(|item| item.split_part.is_some());
    let chunk_hash = compute_chunk_hash(
        &chunk_id,
        is_base_chunk,
        has_split_assets,
        &group_tag,
        total_bytes,
        &entries,
    );
    AssetChunkEntry {
        chunk_id,
        is_base_chunk,
        has_split_assets,
        group_tag,
        total_bytes,
        entries,
        chunk_hash,
    }
}

fn normalize_and_validate_assets(
    assets: &[PackAssetInput],
) -> Result<BTreeMap<String, PackAssetInput>, AssetPackPlannerError> {
    let mut normalized: BTreeMap<String, PackAssetInput> = BTreeMap::new();
    for input in assets {
        if input.asset_key.is_empty() {
            return Err(AssetPackPlannerError::EmptyAssetKey);
        }
        if normalized.contains_key(&input.asset_key) {
            return Err(AssetPackPlannerError::DuplicateAssetKey {
                asset_key: input.asset_key.clone(),
            });
        }
        let mut sorted_deps: BTreeSet<String> = BTreeSet::new();
        for dep in &input.dependencies {
            if dep.is_empty() {
                return Err(AssetPackPlannerError::EmptyDependencyKey {
                    asset_key: input.asset_key.clone(),
                });
            }
            if dep == &input.asset_key {
                return Err(AssetPackPlannerError::DependencyCycle {
                    cycle: vec![input.asset_key.clone(), input.asset_key.clone()],
                });
            }
            sorted_deps.insert(dep.clone());
        }
        normalized.insert(
            input.asset_key.clone(),
            PackAssetInput {
                asset_key: input.asset_key.clone(),
                content_blake3: input.content_blake3,
                size_bytes: input.size_bytes,
                dependencies: sorted_deps.into_iter().collect(),
            },
        );
    }

    for (asset_key, input) in &normalized {
        for dep in &input.dependencies {
            if !normalized.contains_key(dep) {
                return Err(AssetPackPlannerError::DanglingAssetKey {
                    owner: asset_key.clone(),
                    missing_asset_key: dep.clone(),
                });
            }
        }
    }

    Ok(normalized)
}

fn normalize_and_validate_levels(
    level_roots: &[LevelRootInput],
    normalized_assets: &BTreeMap<String, PackAssetInput>,
) -> Result<BTreeMap<String, Vec<String>>, AssetPackPlannerError> {
    let mut normalized: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for level in level_roots {
        if level.level_id.is_empty() {
            return Err(AssetPackPlannerError::EmptyLevelId);
        }
        if normalized.contains_key(&level.level_id) {
            return Err(AssetPackPlannerError::DuplicateLevelId {
                level_id: level.level_id.clone(),
            });
        }
        let mut sorted_roots: BTreeSet<String> = BTreeSet::new();
        for root in &level.root_assets {
            if root.is_empty() {
                return Err(AssetPackPlannerError::EmptyAssetKey);
            }
            if !normalized_assets.contains_key(root) {
                return Err(AssetPackPlannerError::DanglingAssetKey {
                    owner: format!("level:{}", level.level_id),
                    missing_asset_key: root.clone(),
                });
            }
            sorted_roots.insert(root.clone());
        }
        normalized.insert(level.level_id.clone(), sorted_roots.into_iter().collect());
    }
    Ok(normalized)
}

fn validate_acyclic_dependencies(
    normalized: &BTreeMap<String, PackAssetInput>,
) -> Result<(), AssetPackPlannerError> {
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for (asset_key, input) in normalized {
        in_degree.insert(asset_key.as_str(), input.dependencies.len());
        dependents.entry(asset_key.as_str()).or_default();
        for dep in &input.dependencies {
            dependents
                .entry(dep.as_str())
                .or_default()
                .push(asset_key.as_str());
        }
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&key, &deg)| if deg == 0 { Some(key) } else { None })
        .collect();
    let mut visited: usize = 0;

    while let Some(node) = ready.pop_first() {
        visited += 1;
        if let Some(children) = dependents.get(node) {
            for &child in children {
                if let Some(deg) = in_degree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if visited != normalized.len() {
        let cycle = find_deterministic_cycle(normalized);
        return Err(AssetPackPlannerError::DependencyCycle { cycle });
    }
    Ok(())
}

fn find_deterministic_cycle(normalized: &BTreeMap<String, PackAssetInput>) -> Vec<String> {
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<String> = Vec::new();
    for start in normalized.keys() {
        if state.get(start.as_str()).copied().unwrap_or(0) != 0 {
            continue;
        }
        if let Some(cycle) = dfs_cycle(start, normalized, &mut state, &mut stack) {
            return cycle;
        }
    }
    Vec::new()
}

fn dfs_cycle<'a>(
    node: &'a str,
    normalized: &'a BTreeMap<String, PackAssetInput>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<String>,
) -> Option<Vec<String>> {
    state.insert(node, 1);
    stack.push(node.to_owned());

    if let Some(input) = normalized.get(node) {
        for dep in &input.dependencies {
            let dep_state = state.get(dep.as_str()).copied().unwrap_or(0);
            if dep_state == 1 {
                if let Some(pos) = stack.iter().position(|item| item == dep) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(dep.clone());
                    return Some(cycle);
                }
            } else if dep_state == 0
                && let Some(cycle) = dfs_cycle(dep, normalized, state, stack)
            {
                return Some(cycle);
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
    None
}

fn compute_transitive_closure(
    roots: &[String],
    normalized: &BTreeMap<String, PackAssetInput>,
) -> BTreeSet<String> {
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut frontier: BTreeSet<String> = roots.iter().cloned().collect();
    while let Some(node) = frontier.pop_first() {
        if !visited.insert(node.clone()) {
            continue;
        }
        if let Some(input) = normalized.get(&node) {
            for dep in &input.dependencies {
                if !visited.contains(dep) {
                    frontier.insert(dep.clone());
                }
            }
        }
    }
    visited
}

fn compute_chunk_hash(
    chunk_id: &str,
    is_base_chunk: bool,
    has_split_assets: bool,
    group_tag: &str,
    total_bytes: u64,
    entries: &[ChunkAssetRecord],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ASSET_PACK_CHUNK_HASH_DOMAIN);
    write_len_prefixed_str(&mut hasher, chunk_id);
    hasher.update(&[u8::from(is_base_chunk), u8::from(has_split_assets)]);
    write_len_prefixed_str(&mut hasher, group_tag);
    hasher.update(&total_bytes.to_le_bytes());
    let entry_len = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    hasher.update(&entry_len.to_le_bytes());
    for entry in entries {
        write_len_prefixed_str(&mut hasher, &entry.asset_key);
        hasher.update(&entry.content_blake3);
        hasher.update(&entry.asset_total_bytes.to_le_bytes());
        hasher.update(&entry.stored_bytes.to_le_bytes());
        match entry.split_part {
            Some(part) => {
                hasher.update(&[1]);
                hasher.update(&part.part_index.to_le_bytes());
                hasher.update(&part.total_parts.to_le_bytes());
                hasher.update(&part.byte_offset.to_le_bytes());
                hasher.update(&part.byte_len.to_le_bytes());
            }
            None => {
                hasher.update(&[0]);
            }
        }
        let shared = u64::try_from(entry.shared_level_count).unwrap_or(u64::MAX);
        hasher.update(&shared.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

fn write_config_hash(hasher: &mut blake3::Hasher, config: &AssetPackConfig) {
    hasher.update(&config.max_chunk_bytes.to_le_bytes());
    let thresh = u64::try_from(config.shared_promotion_threshold).unwrap_or(u64::MAX);
    hasher.update(&thresh.to_le_bytes());
    write_len_prefixed_str(hasher, &config.base_chunk_id);
    hasher.update(&[config.oversized_policy.as_u8()]);
}

fn write_override_hash(hasher: &mut blake3::Hasher, rule: &AssetChunkOverride) {
    match rule {
        AssetChunkOverride::PinToBaseChunk => {
            hasher.update(&[0]);
        }
        AssetChunkOverride::PinToChunkGroup { group_id } => {
            hasher.update(&[1]);
            write_len_prefixed_str(hasher, group_id);
        }
        AssetChunkOverride::ForceSplit { max_part_bytes } => {
            hasher.update(&[2]);
            hasher.update(&max_part_bytes.to_le_bytes());
        }
    }
}

fn write_manifest_hash(hasher: &mut blake3::Hasher, manifest: &AssetChunkManifest) {
    hasher.update(&manifest.schema_version.to_le_bytes());
    write_config_hash(hasher, &manifest.config);

    let chunks_len = u64::try_from(manifest.chunks.len()).unwrap_or(u64::MAX);
    hasher.update(&chunks_len.to_le_bytes());
    for chunk in &manifest.chunks {
        write_len_prefixed_str(hasher, &chunk.chunk_id);
        hasher.update(&[
            u8::from(chunk.is_base_chunk),
            u8::from(chunk.has_split_assets),
        ]);
        write_len_prefixed_str(hasher, &chunk.group_tag);
        hasher.update(&chunk.total_bytes.to_le_bytes());
        hasher.update(&chunk.chunk_hash);
    }

    let map_len = u64::try_from(manifest.asset_to_chunks.len()).unwrap_or(u64::MAX);
    hasher.update(&map_len.to_le_bytes());
    for (asset_key, chunk_ids) in &manifest.asset_to_chunks {
        write_len_prefixed_str(hasher, asset_key);
        let ids_len = u64::try_from(chunk_ids.len()).unwrap_or(u64::MAX);
        hasher.update(&ids_len.to_le_bytes());
        for id in chunk_ids {
            write_len_prefixed_str(hasher, id);
        }
    }

    let levels_len = u64::try_from(manifest.level_chunks.len()).unwrap_or(u64::MAX);
    hasher.update(&levels_len.to_le_bytes());
    for (level_id, chunk_ids) in &manifest.level_chunks {
        write_len_prefixed_str(hasher, level_id);
        let ids_len = u64::try_from(chunk_ids.len()).unwrap_or(u64::MAX);
        hasher.update(&ids_len.to_le_bytes());
        for id in chunk_ids {
            write_len_prefixed_str(hasher, id);
        }
    }

    write_str_set_hash(hasher, &manifest.promoted_shared_assets);
    write_str_set_hash(hasher, &manifest.split_assets);
    let total_assets = u64::try_from(manifest.total_asset_count).unwrap_or(u64::MAX);
    hasher.update(&total_assets.to_le_bytes());
    hasher.update(&manifest.total_bytes.to_le_bytes());
}

fn write_manifest_map_hash(
    hasher: &mut blake3::Hasher,
    map: &BTreeMap<String, AssetChunkManifest>,
) {
    let len = u64::try_from(map.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for (id, manifest) in map {
        write_len_prefixed_str(hasher, id);
        hasher.update(&manifest.manifest_hash());
    }
}

fn write_chunk_diff_list_hash(hasher: &mut blake3::Hasher, items: &[ChunkDiffEntry]) {
    let len = u64::try_from(items.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for item in items {
        write_len_prefixed_str(hasher, &item.chunk_id);
        hasher.update(&[item.kind.as_u8()]);
        hasher.update(&item.old_bytes.to_le_bytes());
        hasher.update(&item.new_bytes.to_le_bytes());
        write_opt_digest_hash(hasher, item.old_chunk_hash);
        write_opt_digest_hash(hasher, item.new_chunk_hash);
    }
}

fn write_asset_diff_list_hash(hasher: &mut blake3::Hasher, items: &[AssetDiffEntry]) {
    let len = u64::try_from(items.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for item in items {
        write_len_prefixed_str(hasher, &item.asset_key);
        hasher.update(&[item.kind.as_u8(), u8::from(item.chunk_relocated)]);
        hasher.update(&item.old_size_bytes.to_le_bytes());
        hasher.update(&item.new_size_bytes.to_le_bytes());
        write_opt_digest_hash(hasher, item.old_content_blake3);
        write_opt_digest_hash(hasher, item.new_content_blake3);
        write_str_slice_hash(hasher, &item.old_chunks);
        write_str_slice_hash(hasher, &item.new_chunks);
    }
}

fn write_opt_digest_hash(hasher: &mut blake3::Hasher, digest: Option<[u8; 32]>) {
    match digest {
        Some(bytes) => {
            hasher.update(&[1]);
            hasher.update(&bytes);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn write_str_set_hash(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    let len = u64::try_from(set.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for item in set {
        write_len_prefixed_str(hasher, item);
    }
}

fn write_str_slice_hash(hasher: &mut blake3::Hasher, slice: &[String]) {
    let len = u64::try_from(slice.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for item in slice {
        write_len_prefixed_str(hasher, item);
    }
}

fn write_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
}

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
}

fn normalize_lf_terminated(rendered: &str) -> String {
    let mut out = String::with_capacity(rendered.len() + 1);
    for ch in rendered.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn check_payload_size(raw: &str) -> Result<(), AssetPackPlannerError> {
    if raw.len() > MAX_ASSET_PACK_PAYLOAD_BYTES {
        return Err(AssetPackPlannerError::PayloadTooLarge {
            max_bytes: MAX_ASSET_PACK_PAYLOAD_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

fn decode_hex_32(raw: &str) -> Result<[u8; 32], AssetPackPlannerError> {
    if raw.len() != 64 {
        return Err(AssetPackPlannerError::InvalidHexDigest {
            detail: format!("expected 64 hex chars, found {}", raw.len()),
        });
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for idx in 0..32 {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, AssetPackPlannerError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(AssetPackPlannerError::InvalidHexDigest {
            detail: format!("invalid hex byte 0x{other:02x}"),
        }),
    }
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_opt_hex_json(digest: Option<[u8; 32]>, out: &mut String) {
    match digest {
        Some(bytes) => push_json_str(out, &encode_hex_32(&bytes)),
        None => out.push_str("null"),
    }
}

fn write_str_list_json(items: &[String], out: &mut String, depth: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, item);
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_str_set_json(items: &BTreeSet<String>, out: &mut String, depth: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, item);
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_config_json(config: &AssetPackConfig, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"max_chunk_bytes\": {},\n", config.max_chunk_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!(
            "\"shared_promotion_threshold\": {},\n",
            config.shared_promotion_threshold
        ),
    );
    push_indent(out, depth + 1);
    out.push_str("\"base_chunk_id\": ");
    push_json_str(out, &config.base_chunk_id);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"oversized_policy\": ");
    push_json_str(out, config.oversized_policy.as_str());
    out.push('\n');
    push_indent(out, depth);
    out.push('}');
}

fn write_split_part_json(part: Option<AssetSplitPart>, out: &mut String, depth: usize) {
    let Some(part) = part else {
        out.push_str("null");
        return;
    };
    out.push_str("{\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(out, format_args!("\"part_index\": {},\n", part.part_index));
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"total_parts\": {},\n", part.total_parts),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"byte_offset\": {},\n", part.byte_offset),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(out, format_args!("\"byte_len\": {}\n", part.byte_len));
    push_indent(out, depth);
    out.push('}');
}

fn write_chunk_asset_record_json(record: &ChunkAssetRecord, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    out.push_str("\"asset_key\": ");
    push_json_str(out, &record.asset_key);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"content_blake3\": ");
    push_json_str(out, &encode_hex_32(&record.content_blake3));
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"asset_total_bytes\": {},\n", record.asset_total_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"stored_bytes\": {},\n", record.stored_bytes),
    );
    push_indent(out, depth + 1);
    out.push_str("\"split_part\": ");
    write_split_part_json(record.split_part, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"shared_level_count\": {}\n", record.shared_level_count),
    );
    push_indent(out, depth);
    out.push('}');
}

fn write_chunk_entry_json(chunk: &AssetChunkEntry, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    out.push_str("\"chunk_id\": ");
    push_json_str(out, &chunk.chunk_id);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"is_base_chunk\": {},\n", chunk.is_base_chunk),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"has_split_assets\": {},\n", chunk.has_split_assets),
    );
    push_indent(out, depth + 1);
    out.push_str("\"group_tag\": ");
    push_json_str(out, &chunk.group_tag);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"total_bytes\": {},\n", chunk.total_bytes),
    );
    push_indent(out, depth + 1);
    out.push_str("\"entries\": ");
    if chunk.entries.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, rec) in chunk.entries.iter().enumerate() {
            push_indent(out, depth + 2);
            write_chunk_asset_record_json(rec, out, depth + 2);
            if idx + 1 < chunk.entries.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, depth + 1);
        out.push(']');
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"chunk_hash\": ");
    push_json_str(out, &encode_hex_32(&chunk.chunk_hash));
    out.push('\n');
    push_indent(out, depth);
    out.push('}');
}

fn write_manifest_json(manifest: &AssetChunkManifest, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"schema_version\": {},\n", manifest.schema_version),
    );
    push_indent(out, depth + 1);
    out.push_str("\"config\": ");
    write_config_json(&manifest.config, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"chunks\": ");
    if manifest.chunks.is_empty() {
        out.push_str("[]");
    } else {
        out.push_str("[\n");
        for (idx, chunk) in manifest.chunks.iter().enumerate() {
            push_indent(out, depth + 2);
            write_chunk_entry_json(chunk, out, depth + 2);
            if idx + 1 < manifest.chunks.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, depth + 1);
        out.push(']');
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"asset_to_chunks\": ");
    if manifest.asset_to_chunks.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        for (idx, (key, ids)) in manifest.asset_to_chunks.iter().enumerate() {
            push_indent(out, depth + 2);
            push_json_str(out, key);
            out.push_str(": ");
            write_str_list_json(ids, out, depth + 2);
            if idx + 1 < manifest.asset_to_chunks.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, depth + 1);
        out.push('}');
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"level_chunks\": ");
    if manifest.level_chunks.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        for (idx, (level_id, ids)) in manifest.level_chunks.iter().enumerate() {
            push_indent(out, depth + 2);
            push_json_str(out, level_id);
            out.push_str(": ");
            write_str_set_json(ids, out, depth + 2);
            if idx + 1 < manifest.level_chunks.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, depth + 1);
        out.push('}');
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"promoted_shared_assets\": ");
    write_str_set_json(&manifest.promoted_shared_assets, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"split_assets\": ");
    write_str_set_json(&manifest.split_assets, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"total_asset_count\": {},\n", manifest.total_asset_count),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"total_bytes\": {}\n", manifest.total_bytes),
    );
    push_indent(out, depth);
    out.push('}');
}

fn write_chunk_diff_list_json(items: &[ChunkDiffEntry], out: &mut String, depth: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        push_indent(out, depth + 1);
        out.push_str("{\n");
        push_indent(out, depth + 2);
        out.push_str("\"chunk_id\": ");
        push_json_str(out, &item.chunk_id);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"kind\": ");
        push_json_str(out, item.kind.as_str());
        out.push_str(",\n");
        push_indent(out, depth + 2);
        let _ = fmt::Write::write_fmt(out, format_args!("\"old_bytes\": {},\n", item.old_bytes));
        push_indent(out, depth + 2);
        let _ = fmt::Write::write_fmt(out, format_args!("\"new_bytes\": {},\n", item.new_bytes));
        push_indent(out, depth + 2);
        out.push_str("\"old_chunk_hash\": ");
        write_opt_hex_json(item.old_chunk_hash, out);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"new_chunk_hash\": ");
        write_opt_hex_json(item.new_chunk_hash, out);
        out.push('\n');
        push_indent(out, depth + 1);
        out.push('}');
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_asset_diff_list_json(items: &[AssetDiffEntry], out: &mut String, depth: usize) {
    if items.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, item) in items.iter().enumerate() {
        push_indent(out, depth + 1);
        out.push_str("{\n");
        push_indent(out, depth + 2);
        out.push_str("\"asset_key\": ");
        push_json_str(out, &item.asset_key);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"kind\": ");
        push_json_str(out, item.kind.as_str());
        out.push_str(",\n");
        push_indent(out, depth + 2);
        let _ = fmt::Write::write_fmt(
            out,
            format_args!("\"old_size_bytes\": {},\n", item.old_size_bytes),
        );
        push_indent(out, depth + 2);
        let _ = fmt::Write::write_fmt(
            out,
            format_args!("\"new_size_bytes\": {},\n", item.new_size_bytes),
        );
        push_indent(out, depth + 2);
        out.push_str("\"old_content_blake3\": ");
        write_opt_hex_json(item.old_content_blake3, out);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"new_content_blake3\": ");
        write_opt_hex_json(item.new_content_blake3, out);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"old_chunks\": ");
        write_str_list_json(&item.old_chunks, out, depth + 2);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        out.push_str("\"new_chunks\": ");
        write_str_list_json(&item.new_chunks, out, depth + 2);
        out.push_str(",\n");
        push_indent(out, depth + 2);
        let _ = fmt::Write::write_fmt(
            out,
            format_args!("\"chunk_relocated\": {}\n", item.chunk_relocated),
        );
        push_indent(out, depth + 1);
        out.push('}');
        if idx + 1 < items.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_diff_json(diff: &AssetPackDiffPlan, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"schema_version\": {},\n", diff.schema_version),
    );
    push_indent(out, depth + 1);
    out.push_str("\"old_manifest_hash\": ");
    push_json_str(out, &encode_hex_32(&diff.old_manifest_hash));
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"new_manifest_hash\": ");
    push_json_str(out, &encode_hex_32(&diff.new_manifest_hash));
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"added_chunks\": ");
    write_chunk_diff_list_json(&diff.added_chunks, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"modified_chunks\": ");
    write_chunk_diff_list_json(&diff.modified_chunks, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"reused_chunks\": ");
    write_chunk_diff_list_json(&diff.reused_chunks, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"removed_chunks\": ");
    write_chunk_diff_list_json(&diff.removed_chunks, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"added_assets\": ");
    write_asset_diff_list_json(&diff.added_assets, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"modified_assets\": ");
    write_asset_diff_list_json(&diff.modified_assets, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"reused_assets\": ");
    write_asset_diff_list_json(&diff.reused_assets, out, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("\"removed_assets\": ");
    write_asset_diff_list_json(&diff.removed_assets, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"chunk_download_bytes\": {},\n", diff.chunk_download_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"chunk_reused_bytes\": {},\n", diff.chunk_reused_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"chunk_removed_bytes\": {},\n", diff.chunk_removed_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"asset_download_bytes\": {},\n", diff.asset_download_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"asset_reused_bytes\": {},\n", diff.asset_reused_bytes),
    );
    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"asset_removed_bytes\": {}\n", diff.asset_removed_bytes),
    );
    push_indent(out, depth);
    out.push('}');
}

fn write_override_json(rule: &AssetChunkOverride, out: &mut String, depth: usize) {
    out.push_str("{\n");
    match rule {
        AssetChunkOverride::PinToBaseChunk => {
            push_indent(out, depth + 1);
            out.push_str("\"kind\": \"PinToBaseChunk\"\n");
        }
        AssetChunkOverride::PinToChunkGroup { group_id } => {
            push_indent(out, depth + 1);
            out.push_str("\"kind\": \"PinToChunkGroup\",\n");
            push_indent(out, depth + 1);
            out.push_str("\"group_id\": ");
            push_json_str(out, group_id);
            out.push('\n');
        }
        AssetChunkOverride::ForceSplit { max_part_bytes } => {
            push_indent(out, depth + 1);
            out.push_str("\"kind\": \"ForceSplit\",\n");
            push_indent(out, depth + 1);
            let _ =
                fmt::Write::write_fmt(out, format_args!("\"max_part_bytes\": {max_part_bytes}\n"));
        }
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_manifest_map_json(
    map: &BTreeMap<String, AssetChunkManifest>,
    out: &mut String,
    depth: usize,
) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (idx, (id, manifest)) in map.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, id);
        out.push_str(": ");
        write_manifest_json(manifest, out, depth + 1);
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_planner_snapshot_json(snapshot: &AssetPackPlannerSnapshot, out: &mut String) {
    out.push_str("{\n");
    push_indent(out, 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"schema_version\": {},\n", snapshot.schema_version),
    );
    push_indent(out, 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"logical_tick\": {},\n", snapshot.logical_tick),
    );
    push_indent(out, 1);
    out.push_str("\"config\": ");
    write_config_json(&snapshot.config, out, 1);
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"overrides\": ");
    if snapshot.overrides.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        for (idx, (key, rule)) in snapshot.overrides.iter().enumerate() {
            push_indent(out, 2);
            push_json_str(out, key);
            out.push_str(": ");
            write_override_json(rule, out, 2);
            if idx + 1 < snapshot.overrides.len() {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, 1);
        out.push('}');
    }
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"cached_manifests\": ");
    write_manifest_map_json(&snapshot.cached_manifests, out, 1);
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"staged_manifests\": ");
    write_manifest_map_json(&snapshot.staged_manifests, out, 1);
    out.push('\n');
    out.push('}');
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

    fn err(&self, message: impl Into<String>) -> AssetPackPlannerError {
        AssetPackPlannerError::Deserialize {
            detail: format!("json error at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), AssetPackPlannerError> {
        self.skip_ws();
        match self.bytes.get(self.pos).copied() {
            Some(actual) if actual == expected => {
                self.pos += 1;
                Ok(())
            }
            Some(actual) => Err(self.err(format!(
                "expected '{}', found '{}'",
                char::from(expected),
                char::from(actual)
            ))),
            None => Err(self.err(format!(
                "unexpected EOF expecting '{}'",
                char::from(expected)
            ))),
        }
    }

    fn finish(&mut self) -> Result<(), AssetPackPlannerError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing characters after JSON document"));
        }
        Ok(())
    }

    fn consume_null(&mut self) -> bool {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, AssetPackPlannerError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .bytes
                        .get(self.pos)
                        .copied()
                        .ok_or_else(|| self.err("unterminated escape sequence"))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex_u16()?;
                            let ch = char::from_u32(u32::from(code))
                                .ok_or_else(|| self.err("invalid unicode scalar escape"))?;
                            out.push(ch);
                        }
                        other => {
                            return Err(self
                                .err(format!("invalid escape character '{}'", char::from(other))));
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    let start = self.pos - 1;
                    let slice = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|err| self.err(err.to_string()))?;
                    let ch = slice
                        .chars()
                        .next()
                        .ok_or_else(|| self.err("unexpected EOF in UTF-8 string"))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, AssetPackPlannerError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let mut val: u16 = 0;
        for _ in 0..4 {
            let nibble = decode_hex_nibble(self.bytes[self.pos])?;
            self.pos += 1;
            val = (val << 4) | u16::from(nibble);
        }
        Ok(val)
    }

    fn parse_u64(&mut self) -> Result<u64, AssetPackPlannerError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.err("expected unsigned integer"));
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|err| self.err(err.to_string()))?;
        text.parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 `{text}`: {err}")))
    }

    fn parse_u32(&mut self) -> Result<u32, AssetPackPlannerError> {
        let value = self.parse_u64()?;
        u32::try_from(value).map_err(|_| self.err(format!("u32 overflow: {value}")))
    }

    fn parse_usize(&mut self) -> Result<usize, AssetPackPlannerError> {
        let value = self.parse_u64()?;
        usize::try_from(value).map_err(|_| self.err(format!("usize overflow: {value}")))
    }

    fn parse_bool(&mut self) -> Result<bool, AssetPackPlannerError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean"))
        }
    }

    fn parse_opt_hex_32(&mut self) -> Result<Option<[u8; 32]>, AssetPackPlannerError> {
        if self.consume_null() {
            return Ok(None);
        }
        let raw = self.parse_string()?;
        decode_hex_32(&raw).map(Some)
    }

    fn parse_str_vec(&mut self) -> Result<Vec<String>, AssetPackPlannerError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        if self.peek() != Some(b']') {
            loop {
                items.push(self.parse_string()?);
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => break,
                    _ => return Err(self.err("expected ',' or ']' in string array")),
                }
            }
        }
        self.expect_byte(b']')?;
        Ok(items)
    }

    fn parse_str_set(&mut self) -> Result<BTreeSet<String>, AssetPackPlannerError> {
        Ok(self.parse_str_vec()?.into_iter().collect())
    }

    fn parse_config(&mut self) -> Result<AssetPackConfig, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut max_chunk_bytes = None;
        let mut shared_promotion_threshold = None;
        let mut base_chunk_id = None;
        let mut oversized_policy = None;
        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "max_chunk_bytes" => max_chunk_bytes = Some(self.parse_u64()?),
                    "shared_promotion_threshold" => {
                        shared_promotion_threshold = Some(self.parse_usize()?);
                    }
                    "base_chunk_id" => base_chunk_id = Some(self.parse_string()?),
                    "oversized_policy" => {
                        let raw = self.parse_string()?;
                        oversized_policy = Some(OversizedAssetPolicy::from_str_name(&raw)?);
                    }
                    other => return Err(self.err(format!("unknown config field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in config object")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(AssetPackConfig {
            max_chunk_bytes: max_chunk_bytes
                .ok_or_else(|| self.err("missing field `max_chunk_bytes`"))?,
            shared_promotion_threshold: shared_promotion_threshold
                .ok_or_else(|| self.err("missing field `shared_promotion_threshold`"))?,
            base_chunk_id: base_chunk_id
                .ok_or_else(|| self.err("missing field `base_chunk_id`"))?,
            oversized_policy: oversized_policy
                .ok_or_else(|| self.err("missing field `oversized_policy`"))?,
        })
    }

    fn parse_split_part(&mut self) -> Result<Option<AssetSplitPart>, AssetPackPlannerError> {
        if self.consume_null() {
            return Ok(None);
        }
        self.expect_byte(b'{')?;
        let mut part_index = None;
        let mut total_parts = None;
        let mut byte_offset = None;
        let mut byte_len = None;
        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "part_index" => part_index = Some(self.parse_u32()?),
                    "total_parts" => total_parts = Some(self.parse_u32()?),
                    "byte_offset" => byte_offset = Some(self.parse_u64()?),
                    "byte_len" => byte_len = Some(self.parse_u64()?),
                    other => return Err(self.err(format!("unknown split_part field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in split_part object")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(Some(AssetSplitPart {
            part_index: part_index.ok_or_else(|| self.err("missing field `part_index`"))?,
            total_parts: total_parts.ok_or_else(|| self.err("missing field `total_parts`"))?,
            byte_offset: byte_offset.ok_or_else(|| self.err("missing field `byte_offset`"))?,
            byte_len: byte_len.ok_or_else(|| self.err("missing field `byte_len`"))?,
        }))
    }

    fn parse_chunk_asset_record(&mut self) -> Result<ChunkAssetRecord, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut asset_key = None;
        let mut content_blake3 = None;
        let mut asset_total_bytes = None;
        let mut stored_bytes = None;
        let mut split_part = None;
        let mut shared_level_count = None;
        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "asset_key" => asset_key = Some(self.parse_string()?),
                    "content_blake3" => {
                        let raw = self.parse_string()?;
                        content_blake3 = Some(decode_hex_32(&raw)?);
                    }
                    "asset_total_bytes" => asset_total_bytes = Some(self.parse_u64()?),
                    "stored_bytes" => stored_bytes = Some(self.parse_u64()?),
                    "split_part" => split_part = Some(self.parse_split_part()?),
                    "shared_level_count" => shared_level_count = Some(self.parse_usize()?),
                    other => {
                        return Err(self.err(format!("unknown chunk asset field `{other}`")));
                    }
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in chunk asset record")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(ChunkAssetRecord {
            asset_key: asset_key.ok_or_else(|| self.err("missing field `asset_key`"))?,
            content_blake3: content_blake3
                .ok_or_else(|| self.err("missing field `content_blake3`"))?,
            asset_total_bytes: asset_total_bytes
                .ok_or_else(|| self.err("missing field `asset_total_bytes`"))?,
            stored_bytes: stored_bytes.ok_or_else(|| self.err("missing field `stored_bytes`"))?,
            split_part: split_part.ok_or_else(|| self.err("missing field `split_part`"))?,
            shared_level_count: shared_level_count
                .ok_or_else(|| self.err("missing field `shared_level_count`"))?,
        })
    }

    fn parse_chunk_entry(&mut self) -> Result<AssetChunkEntry, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut chunk_id = None;
        let mut is_base_chunk = None;
        let mut has_split_assets = None;
        let mut group_tag = None;
        let mut total_bytes = None;
        let mut entries = None;
        let mut chunk_hash = None;
        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "chunk_id" => chunk_id = Some(self.parse_string()?),
                    "is_base_chunk" => is_base_chunk = Some(self.parse_bool()?),
                    "has_split_assets" => has_split_assets = Some(self.parse_bool()?),
                    "group_tag" => group_tag = Some(self.parse_string()?),
                    "total_bytes" => total_bytes = Some(self.parse_u64()?),
                    "entries" => {
                        self.expect_byte(b'[')?;
                        let mut list = Vec::new();
                        if self.peek() != Some(b']') {
                            loop {
                                list.push(self.parse_chunk_asset_record()?);
                                match self.peek() {
                                    Some(b',') => self.pos += 1,
                                    Some(b']') => break,
                                    _ => {
                                        return Err(
                                            self.err("expected ',' or ']' in chunk entries")
                                        );
                                    }
                                }
                            }
                        }
                        self.expect_byte(b']')?;
                        entries = Some(list);
                    }
                    "chunk_hash" => {
                        let raw = self.parse_string()?;
                        chunk_hash = Some(decode_hex_32(&raw)?);
                    }
                    other => return Err(self.err(format!("unknown chunk field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in chunk object")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(AssetChunkEntry {
            chunk_id: chunk_id.ok_or_else(|| self.err("missing field `chunk_id`"))?,
            is_base_chunk: is_base_chunk
                .ok_or_else(|| self.err("missing field `is_base_chunk`"))?,
            has_split_assets: has_split_assets
                .ok_or_else(|| self.err("missing field `has_split_assets`"))?,
            group_tag: group_tag.ok_or_else(|| self.err("missing field `group_tag`"))?,
            total_bytes: total_bytes.ok_or_else(|| self.err("missing field `total_bytes`"))?,
            entries: entries.ok_or_else(|| self.err("missing field `entries`"))?,
            chunk_hash: chunk_hash.ok_or_else(|| self.err("missing field `chunk_hash`"))?,
        })
    }

    fn parse_manifest(&mut self) -> Result<AssetChunkManifest, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut schema_version = None;
        let mut config = None;
        let mut chunks = None;
        let mut asset_to_chunks = None;
        let mut level_chunks = None;
        let mut promoted_shared_assets = None;
        let mut split_assets = None;
        let mut total_asset_count = None;
        let mut total_bytes = None;

        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "schema_version" => schema_version = Some(self.parse_u32()?),
                    "config" => config = Some(self.parse_config()?),
                    "chunks" => {
                        self.expect_byte(b'[')?;
                        let mut list = Vec::new();
                        if self.peek() != Some(b']') {
                            loop {
                                list.push(self.parse_chunk_entry()?);
                                match self.peek() {
                                    Some(b',') => self.pos += 1,
                                    Some(b']') => break,
                                    _ => return Err(self.err("expected ',' or ']' in chunks")),
                                }
                            }
                        }
                        self.expect_byte(b']')?;
                        chunks = Some(list);
                    }
                    "asset_to_chunks" => {
                        self.expect_byte(b'{')?;
                        let mut map = BTreeMap::new();
                        if self.peek() != Some(b'}') {
                            loop {
                                let k = self.parse_string()?;
                                self.expect_byte(b':')?;
                                let v = self.parse_str_vec()?;
                                map.insert(k, v);
                                match self.peek() {
                                    Some(b',') => self.pos += 1,
                                    Some(b'}') => break,
                                    _ => {
                                        return Err(
                                            self.err("expected ',' or '}' in asset_to_chunks")
                                        );
                                    }
                                }
                            }
                        }
                        self.expect_byte(b'}')?;
                        asset_to_chunks = Some(map);
                    }
                    "level_chunks" => {
                        self.expect_byte(b'{')?;
                        let mut map = BTreeMap::new();
                        if self.peek() != Some(b'}') {
                            loop {
                                let k = self.parse_string()?;
                                self.expect_byte(b':')?;
                                let v = self.parse_str_set()?;
                                map.insert(k, v);
                                match self.peek() {
                                    Some(b',') => self.pos += 1,
                                    Some(b'}') => break,
                                    _ => {
                                        return Err(self.err("expected ',' or '}' in level_chunks"));
                                    }
                                }
                            }
                        }
                        self.expect_byte(b'}')?;
                        level_chunks = Some(map);
                    }
                    "promoted_shared_assets" => {
                        promoted_shared_assets = Some(self.parse_str_set()?);
                    }
                    "split_assets" => split_assets = Some(self.parse_str_set()?),
                    "total_asset_count" => total_asset_count = Some(self.parse_usize()?),
                    "total_bytes" => total_bytes = Some(self.parse_u64()?),
                    other => return Err(self.err(format!("unknown manifest field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in manifest object")),
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(AssetChunkManifest {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field `schema_version`"))?,
            config: config.ok_or_else(|| self.err("missing field `config`"))?,
            chunks: chunks.ok_or_else(|| self.err("missing field `chunks`"))?,
            asset_to_chunks: asset_to_chunks
                .ok_or_else(|| self.err("missing field `asset_to_chunks`"))?,
            level_chunks: level_chunks.ok_or_else(|| self.err("missing field `level_chunks`"))?,
            promoted_shared_assets: promoted_shared_assets
                .ok_or_else(|| self.err("missing field `promoted_shared_assets`"))?,
            split_assets: split_assets.ok_or_else(|| self.err("missing field `split_assets`"))?,
            total_asset_count: total_asset_count
                .ok_or_else(|| self.err("missing field `total_asset_count`"))?,
            total_bytes: total_bytes.ok_or_else(|| self.err("missing field `total_bytes`"))?,
        })
    }

    fn parse_chunk_diff_list(&mut self) -> Result<Vec<ChunkDiffEntry>, AssetPackPlannerError> {
        self.expect_byte(b'[')?;
        let mut list = Vec::new();
        if self.peek() != Some(b']') {
            loop {
                self.expect_byte(b'{')?;
                let mut chunk_id = None;
                let mut kind = None;
                let mut old_bytes = None;
                let mut new_bytes = None;
                let mut old_chunk_hash = None;
                let mut new_chunk_hash = None;
                if self.peek() != Some(b'}') {
                    loop {
                        let field = self.parse_string()?;
                        self.expect_byte(b':')?;
                        match field.as_str() {
                            "chunk_id" => chunk_id = Some(self.parse_string()?),
                            "kind" => {
                                let raw = self.parse_string()?;
                                kind = Some(ChunkDiffKind::from_str_name(&raw)?);
                            }
                            "old_bytes" => old_bytes = Some(self.parse_u64()?),
                            "new_bytes" => new_bytes = Some(self.parse_u64()?),
                            "old_chunk_hash" => old_chunk_hash = Some(self.parse_opt_hex_32()?),
                            "new_chunk_hash" => new_chunk_hash = Some(self.parse_opt_hex_32()?),
                            other => {
                                return Err(self.err(format!("unknown chunk diff field `{other}`")));
                            }
                        }
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b'}') => break,
                            _ => return Err(self.err("expected ',' or '}' in chunk diff entry")),
                        }
                    }
                }
                self.expect_byte(b'}')?;
                list.push(ChunkDiffEntry {
                    chunk_id: chunk_id.ok_or_else(|| self.err("missing field `chunk_id`"))?,
                    kind: kind.ok_or_else(|| self.err("missing field `kind`"))?,
                    old_bytes: old_bytes.ok_or_else(|| self.err("missing field `old_bytes`"))?,
                    new_bytes: new_bytes.ok_or_else(|| self.err("missing field `new_bytes`"))?,
                    old_chunk_hash: old_chunk_hash
                        .ok_or_else(|| self.err("missing field `old_chunk_hash`"))?,
                    new_chunk_hash: new_chunk_hash
                        .ok_or_else(|| self.err("missing field `new_chunk_hash`"))?,
                });
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => break,
                    _ => return Err(self.err("expected ',' or ']' in chunk diff list")),
                }
            }
        }
        self.expect_byte(b']')?;
        Ok(list)
    }

    fn parse_asset_diff_list(&mut self) -> Result<Vec<AssetDiffEntry>, AssetPackPlannerError> {
        self.expect_byte(b'[')?;
        let mut list = Vec::new();
        if self.peek() != Some(b']') {
            loop {
                self.expect_byte(b'{')?;
                let mut asset_key = None;
                let mut kind = None;
                let mut old_size_bytes = None;
                let mut new_size_bytes = None;
                let mut old_content_blake3 = None;
                let mut new_content_blake3 = None;
                let mut old_chunks = None;
                let mut new_chunks = None;
                let mut chunk_relocated = None;
                if self.peek() != Some(b'}') {
                    loop {
                        let field = self.parse_string()?;
                        self.expect_byte(b':')?;
                        match field.as_str() {
                            "asset_key" => asset_key = Some(self.parse_string()?),
                            "kind" => {
                                let raw = self.parse_string()?;
                                kind = Some(AssetDiffKind::from_str_name(&raw)?);
                            }
                            "old_size_bytes" => old_size_bytes = Some(self.parse_u64()?),
                            "new_size_bytes" => new_size_bytes = Some(self.parse_u64()?),
                            "old_content_blake3" => {
                                old_content_blake3 = Some(self.parse_opt_hex_32()?);
                            }
                            "new_content_blake3" => {
                                new_content_blake3 = Some(self.parse_opt_hex_32()?);
                            }
                            "old_chunks" => old_chunks = Some(self.parse_str_vec()?),
                            "new_chunks" => new_chunks = Some(self.parse_str_vec()?),
                            "chunk_relocated" => chunk_relocated = Some(self.parse_bool()?),
                            other => {
                                return Err(self.err(format!("unknown asset diff field `{other}`")));
                            }
                        }
                        match self.peek() {
                            Some(b',') => self.pos += 1,
                            Some(b'}') => break,
                            _ => return Err(self.err("expected ',' or '}' in asset diff entry")),
                        }
                    }
                }
                self.expect_byte(b'}')?;
                list.push(AssetDiffEntry {
                    asset_key: asset_key.ok_or_else(|| self.err("missing field `asset_key`"))?,
                    kind: kind.ok_or_else(|| self.err("missing field `kind`"))?,
                    old_size_bytes: old_size_bytes
                        .ok_or_else(|| self.err("missing field `old_size_bytes`"))?,
                    new_size_bytes: new_size_bytes
                        .ok_or_else(|| self.err("missing field `new_size_bytes`"))?,
                    old_content_blake3: old_content_blake3
                        .ok_or_else(|| self.err("missing field `old_content_blake3`"))?,
                    new_content_blake3: new_content_blake3
                        .ok_or_else(|| self.err("missing field `new_content_blake3`"))?,
                    old_chunks: old_chunks.ok_or_else(|| self.err("missing field `old_chunks`"))?,
                    new_chunks: new_chunks.ok_or_else(|| self.err("missing field `new_chunks`"))?,
                    chunk_relocated: chunk_relocated
                        .ok_or_else(|| self.err("missing field `chunk_relocated`"))?,
                });
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b']') => break,
                    _ => return Err(self.err("expected ',' or ']' in asset diff list")),
                }
            }
        }
        self.expect_byte(b']')?;
        Ok(list)
    }

    fn parse_diff_plan(&mut self) -> Result<AssetPackDiffPlan, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut schema_version = None;
        let mut old_manifest_hash = None;
        let mut new_manifest_hash = None;
        let mut added_chunks = None;
        let mut modified_chunks = None;
        let mut reused_chunks = None;
        let mut removed_chunks = None;
        let mut added_assets = None;
        let mut modified_assets = None;
        let mut reused_assets = None;
        let mut removed_assets = None;
        let mut chunk_download_bytes = None;
        let mut chunk_reused_bytes = None;
        let mut chunk_removed_bytes = None;
        let mut asset_download_bytes = None;
        let mut asset_reused_bytes = None;
        let mut asset_removed_bytes = None;

        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "schema_version" => schema_version = Some(self.parse_u32()?),
                    "old_manifest_hash" => {
                        let raw = self.parse_string()?;
                        old_manifest_hash = Some(decode_hex_32(&raw)?);
                    }
                    "new_manifest_hash" => {
                        let raw = self.parse_string()?;
                        new_manifest_hash = Some(decode_hex_32(&raw)?);
                    }
                    "added_chunks" => added_chunks = Some(self.parse_chunk_diff_list()?),
                    "modified_chunks" => modified_chunks = Some(self.parse_chunk_diff_list()?),
                    "reused_chunks" => reused_chunks = Some(self.parse_chunk_diff_list()?),
                    "removed_chunks" => removed_chunks = Some(self.parse_chunk_diff_list()?),
                    "added_assets" => added_assets = Some(self.parse_asset_diff_list()?),
                    "modified_assets" => modified_assets = Some(self.parse_asset_diff_list()?),
                    "reused_assets" => reused_assets = Some(self.parse_asset_diff_list()?),
                    "removed_assets" => removed_assets = Some(self.parse_asset_diff_list()?),
                    "chunk_download_bytes" => chunk_download_bytes = Some(self.parse_u64()?),
                    "chunk_reused_bytes" => chunk_reused_bytes = Some(self.parse_u64()?),
                    "chunk_removed_bytes" => chunk_removed_bytes = Some(self.parse_u64()?),
                    "asset_download_bytes" => asset_download_bytes = Some(self.parse_u64()?),
                    "asset_reused_bytes" => asset_reused_bytes = Some(self.parse_u64()?),
                    "asset_removed_bytes" => asset_removed_bytes = Some(self.parse_u64()?),
                    other => return Err(self.err(format!("unknown diff_plan field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in diff_plan object")),
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(AssetPackDiffPlan {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field `schema_version`"))?,
            old_manifest_hash: old_manifest_hash
                .ok_or_else(|| self.err("missing field `old_manifest_hash`"))?,
            new_manifest_hash: new_manifest_hash
                .ok_or_else(|| self.err("missing field `new_manifest_hash`"))?,
            added_chunks: added_chunks.ok_or_else(|| self.err("missing field `added_chunks`"))?,
            modified_chunks: modified_chunks
                .ok_or_else(|| self.err("missing field `modified_chunks`"))?,
            reused_chunks: reused_chunks
                .ok_or_else(|| self.err("missing field `reused_chunks`"))?,
            removed_chunks: removed_chunks
                .ok_or_else(|| self.err("missing field `removed_chunks`"))?,
            added_assets: added_assets.ok_or_else(|| self.err("missing field `added_assets`"))?,
            modified_assets: modified_assets
                .ok_or_else(|| self.err("missing field `modified_assets`"))?,
            reused_assets: reused_assets
                .ok_or_else(|| self.err("missing field `reused_assets`"))?,
            removed_assets: removed_assets
                .ok_or_else(|| self.err("missing field `removed_assets`"))?,
            chunk_download_bytes: chunk_download_bytes
                .ok_or_else(|| self.err("missing field `chunk_download_bytes`"))?,
            chunk_reused_bytes: chunk_reused_bytes
                .ok_or_else(|| self.err("missing field `chunk_reused_bytes`"))?,
            chunk_removed_bytes: chunk_removed_bytes
                .ok_or_else(|| self.err("missing field `chunk_removed_bytes`"))?,
            asset_download_bytes: asset_download_bytes
                .ok_or_else(|| self.err("missing field `asset_download_bytes`"))?,
            asset_reused_bytes: asset_reused_bytes
                .ok_or_else(|| self.err("missing field `asset_reused_bytes`"))?,
            asset_removed_bytes: asset_removed_bytes
                .ok_or_else(|| self.err("missing field `asset_removed_bytes`"))?,
        })
    }

    fn parse_override(&mut self) -> Result<AssetChunkOverride, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut kind = None;
        let mut group_id = None;
        let mut max_part_bytes = None;
        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "kind" => kind = Some(self.parse_string()?),
                    "group_id" => group_id = Some(self.parse_string()?),
                    "max_part_bytes" => max_part_bytes = Some(self.parse_u64()?),
                    other => return Err(self.err(format!("unknown override field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in override object")),
                }
            }
        }
        self.expect_byte(b'}')?;
        match kind.as_deref() {
            Some("PinToBaseChunk") => Ok(AssetChunkOverride::PinToBaseChunk),
            Some("PinToChunkGroup") => Ok(AssetChunkOverride::PinToChunkGroup {
                group_id: group_id.ok_or_else(|| self.err("missing field `group_id`"))?,
            }),
            Some("ForceSplit") => Ok(AssetChunkOverride::ForceSplit {
                max_part_bytes: max_part_bytes
                    .ok_or_else(|| self.err("missing field `max_part_bytes`"))?,
            }),
            Some(other) => Err(self.err(format!("unknown override kind `{other}`"))),
            None => Err(self.err("missing field `kind` in override")),
        }
    }

    fn parse_manifest_map(
        &mut self,
    ) -> Result<BTreeMap<String, AssetChunkManifest>, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() != Some(b'}') {
            loop {
                let id = self.parse_string()?;
                self.expect_byte(b':')?;
                let manifest = self.parse_manifest()?;
                map.insert(id, manifest);
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in manifest map")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(map)
    }

    fn parse_planner_snapshot(
        &mut self,
    ) -> Result<AssetPackPlannerSnapshot, AssetPackPlannerError> {
        self.expect_byte(b'{')?;
        let mut schema_version = None;
        let mut logical_tick = None;
        let mut config = None;
        let mut overrides = None;
        let mut cached_manifests = None;
        let mut staged_manifests = None;

        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "schema_version" => schema_version = Some(self.parse_u32()?),
                    "logical_tick" => logical_tick = Some(self.parse_u64()?),
                    "config" => config = Some(self.parse_config()?),
                    "overrides" => {
                        self.expect_byte(b'{')?;
                        let mut map = BTreeMap::new();
                        if self.peek() != Some(b'}') {
                            loop {
                                let k = self.parse_string()?;
                                self.expect_byte(b':')?;
                                let v = self.parse_override()?;
                                map.insert(k, v);
                                match self.peek() {
                                    Some(b',') => self.pos += 1,
                                    Some(b'}') => break,
                                    _ => {
                                        return Err(self.err("expected ',' or '}' in overrides"));
                                    }
                                }
                            }
                        }
                        self.expect_byte(b'}')?;
                        overrides = Some(map);
                    }
                    "cached_manifests" => cached_manifests = Some(self.parse_manifest_map()?),
                    "staged_manifests" => staged_manifests = Some(self.parse_manifest_map()?),
                    other => {
                        return Err(self.err(format!("unknown planner snapshot field `{other}`")));
                    }
                }
                match self.peek() {
                    Some(b',') => self.pos += 1,
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in planner snapshot")),
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(AssetPackPlannerSnapshot {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field `schema_version`"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing field `logical_tick`"))?,
            config: config.ok_or_else(|| self.err("missing field `config`"))?,
            overrides: overrides.ok_or_else(|| self.err("missing field `overrides`"))?,
            cached_manifests: cached_manifests
                .ok_or_else(|| self.err("missing field `cached_manifests`"))?,
            staged_manifests: staged_manifests
                .ok_or_else(|| self.err("missing field `staged_manifests`"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use unbound_engine_core::PieParticipant;

    use super::{
        AssetChunkOverride, AssetPackConfig, AssetPackPlanner, AssetPackPlannerError,
        LevelRootInput, OversizedAssetPolicy, PackAssetInput, diff_pack_manifests,
    };

    fn make_asset(key: &str, size_bytes: u64, deps: &[&str]) -> PackAssetInput {
        PackAssetInput::new(
            key,
            *blake3::hash(format!("{key}:{size_bytes}").as_bytes()).as_bytes(),
            size_bytes,
            deps.iter().map(|s| (*s).to_owned()).collect(),
        )
    }

    #[test]
    fn promotes_shared_assets_to_base_and_packs_rest_with_ffd() {
        let config = AssetPackConfig::new(1000, 2, "base");
        let planner = AssetPackPlanner::new(config).expect("valid config");

        let assets = vec![
            make_asset("shared/shader.spv", 300, &[]),
            make_asset("level1/scene.ron", 600, &["shared/shader.spv"]),
            make_asset("level2/scene.ron", 600, &["shared/shader.spv"]),
            make_asset("props/a.glb", 400, &[]),
            make_asset("props/b.glb", 400, &[]),
        ];
        let levels = vec![
            LevelRootInput::new("level_1", vec!["level1/scene.ron".to_owned()]),
            LevelRootInput::new("level_2", vec!["level2/scene.ron".to_owned()]),
        ];

        let manifest = planner
            .plan_manifest(&assets, &levels)
            .expect("plan manifest");

        assert!(
            manifest
                .promoted_shared_assets
                .contains("shared/shader.spv")
        );
        assert_eq!(manifest.chunks[0].chunk_id, "base");
        assert!(manifest.chunks[0].is_base_chunk);
        assert_eq!(manifest.chunks[0].total_bytes, 300);

        // Regular items: level1(600), level2(600), props/a(400), props/b(400)
        // FFD with limit 1000:
        // bin0: level1(600) + props/a(400) = 1000
        // bin1: level2(600) + props/b(400) = 1000
        assert_eq!(manifest.chunks.len(), 3);
        assert_eq!(manifest.chunks[1].total_bytes, 1000);
        assert_eq!(manifest.chunks[2].total_bytes, 1000);
        assert_eq!(manifest.total_bytes, 2300);
    }

    #[test]
    fn oversized_asset_rejects_or_splits_explicitly() {
        let assets = vec![make_asset("video/intro.mp4", 2500, &[])];

        let reject_planner =
            AssetPackPlanner::new(AssetPackConfig::new(1000, 2, "base")).expect("reject config");
        let err = reject_planner
            .plan_manifest(&assets, &[])
            .expect_err("must reject oversized asset");
        assert!(matches!(
            err,
            AssetPackPlannerError::AssetExceedsMaxChunkBytes {
                asset_key,
                size_bytes: 2500,
                max_chunk_bytes: 1000
            } if asset_key == "video/intro.mp4"
        ));

        let split_planner = AssetPackPlanner::new(
            AssetPackConfig::new(1000, 2, "base")
                .with_oversized_policy(OversizedAssetPolicy::Split),
        )
        .expect("split config");
        let manifest = split_planner
            .plan_manifest(&assets, &[])
            .expect("split manifest");
        assert!(manifest.split_assets.contains("video/intro.mp4"));
        assert_eq!(manifest.chunks.len(), 3);
        assert!(manifest.chunks.iter().all(|c| c.has_split_assets));
        assert_eq!(manifest.total_bytes, 2500);
    }

    #[test]
    fn diff_pack_manifests_tracks_chunk_and_asset_budgets() {
        let planner =
            AssetPackPlanner::new(AssetPackConfig::new(1000, 2, "base")).expect("planner");
        let v1_assets = vec![
            make_asset("a.bin", 400, &[]),
            make_asset("b.bin", 300, &[]),
            make_asset("c.bin", 900, &[]),
        ];
        let mut b_v2 = make_asset("b.bin", 350, &[]);
        b_v2.content_blake3 = *blake3::hash(b"b_v2_payload").as_bytes();
        let v2_assets = vec![
            make_asset("a.bin", 400, &[]),
            b_v2,
            make_asset("d.bin", 500, &[]),
        ];

        let m1 = planner.plan_manifest(&v1_assets, &[]).expect("m1");
        let m2 = planner.plan_manifest(&v2_assets, &[]).expect("m2");
        let diff = diff_pack_manifests(&m1, &m2);

        assert!(!diff.is_empty());
        assert_eq!(diff.added_assets.len(), 1);
        assert_eq!(diff.modified_assets.len(), 1);
        assert_eq!(diff.reused_assets.len(), 1);
        assert_eq!(diff.removed_assets.len(), 1);
        assert_eq!(diff.asset_download_bytes, 500 + 350);
        assert_eq!(diff.asset_reused_bytes, 400);
        assert_eq!(diff.asset_removed_bytes, 900);
    }

    #[test]
    fn pie_participant_clears_staged_manifests_and_overrides_on_restore() {
        let mut planner =
            AssetPackPlanner::new(AssetPackConfig::new(1024, 2, "base")).expect("planner");
        planner.set_logical_tick(7);
        let base_assets = vec![make_asset("core.bin", 256, &[])];
        let _ = planner
            .plan_and_cache("release_v1", &base_assets, &[])
            .expect("cache v1");

        let baseline_hash = PieParticipant::state_hash(&planner);
        planner.capture_pie_snapshot();

        planner.set_logical_tick(99);
        planner
            .set_override("core.bin", AssetChunkOverride::PinToBaseChunk)
            .expect("set override");
        let pie_manifest = planner
            .plan_manifest(&base_assets, &[])
            .expect("pie manifest");
        planner
            .stage_manifest("pie_temp", pie_manifest)
            .expect("stage pie manifest");
        assert_ne!(PieParticipant::state_hash(&planner), baseline_hash);
        assert_eq!(planner.override_count(), 1);
        assert_eq!(planner.staged_count(), 1);

        planner.reset_pie_state();
        assert_eq!(planner.cached_count(), 0);
        assert_eq!(planner.staged_count(), 0);
        assert_eq!(planner.override_count(), 0);

        planner.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&planner), baseline_hash);
        assert_eq!(planner.logical_tick(), 7);
        assert_eq!(planner.cached_count(), 1);
        assert_eq!(planner.staged_count(), 0);
        assert_eq!(planner.override_count(), 0);
    }
}
