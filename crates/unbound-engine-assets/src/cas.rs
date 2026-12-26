use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::dep_graph::AssetDependencyGraph;
use crate::error::AssetError;
use crate::patch_bundle::{
    ContentDigest, CookRecipeInput, PatchBundleError, compute_cook_recipe_hash,
    compute_cooked_payload_hash,
};
use crate::uid::{AssetKind, AssetUid};

pub const CAS_SCHEMA_VERSION: u32 = 2;
pub const CAS_RECIPE_HASH_DOMAIN: &[u8] = b"unbound-asset-recipe-v2:";
pub const CAS_DEPS_MERKLE_DOMAIN: &[u8] = b"unbound-asset-deps-merkle-v2:";
pub const CAS_COOKED_PAYLOAD_DOMAIN: &[u8] = b"unbound-cooked-payload-v2:";

const ENDIAN_LE_MARKER: u8 = 1;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasError {
    InvalidDigestHex {
        message: String,
    },
    Io {
        path: String,
        message: String,
    },
    Serialize {
        message: String,
    },
    CorruptedBlob {
        expected: CookedPayloadHash,
        actual: CookedPayloadHash,
        path: String,
    },
    DependencyCycle {
        chain: Vec<AssetUid>,
    },
    MissingDependencyHash {
        asset: AssetUid,
        dependency: AssetUid,
    },
    Asset(AssetError),
}

impl CasError {
    #[must_use]
    pub fn io(path: impl Into<String>, err: &std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            message: err.to_string(),
        }
    }
}

impl fmt::Display for CasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDigestHex { message } => write!(f, "invalid CAS digest hex: {message}"),
            Self::Io { path, message } => write!(f, "CAS I/O error at `{path}`: {message}"),
            Self::Serialize { message } => write!(f, "CAS serialization error: {message}"),
            Self::CorruptedBlob {
                expected,
                actual,
                path,
            } => write!(
                f,
                "corrupted CAS blob at `{path}`: expected {expected}, computed {actual}"
            ),
            Self::DependencyCycle { chain } => {
                let rendered: Vec<String> = chain.iter().map(ToString::to_string).collect();
                write!(
                    f,
                    "cyclic dependency prevented CAS Merkle root computation: {}",
                    rendered.join(" -> ")
                )
            }
            Self::MissingDependencyHash { asset, dependency } => write!(
                f,
                "missing cooked payload hash for dependency `{dependency}` of asset `{asset}`"
            ),
            Self::Asset(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CasError {}

impl From<PatchBundleError> for CasError {
    fn from(value: PatchBundleError) -> Self {
        match value {
            PatchBundleError::InvalidDigestHex { message } => Self::InvalidDigestHex { message },
            PatchBundleError::Asset(err) => Self::Asset(err),
            other => Self::Serialize {
                message: other.to_string(),
            },
        }
    }
}

impl From<AssetError> for CasError {
    fn from(value: AssetError) -> Self {
        match value {
            AssetError::DependencyCycle { chain } => Self::DependencyCycle { chain },
            other => Self::Asset(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CookRecipeHash(ContentDigest);

impl CookRecipeHash {
    pub const ZERO: Self = Self(ContentDigest::ZERO);

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(ContentDigest::from_bytes(bytes))
    }

    #[must_use]
    pub const fn from_digest(digest: ContentDigest) -> Self {
        Self(digest)
    }

    #[must_use]
    pub const fn to_digest(self) -> ContentDigest {
        self.0
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        self.0.to_hex()
    }

    pub fn from_hex(hex: &str) -> Result<Self, CasError> {
        ContentDigest::from_hex(hex).map(Self).map_err(Into::into)
    }

    #[must_use]
    pub fn compute(input: &CookRecipeInput) -> Self {
        Self(compute_cook_recipe_hash(input))
    }
}

impl fmt::Display for CookRecipeHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for CookRecipeHash {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for CookRecipeHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for CookRecipeHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CookedPayloadHash(ContentDigest);

impl CookedPayloadHash {
    pub const ZERO: Self = Self(ContentDigest::ZERO);

    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(ContentDigest::from_bytes(bytes))
    }

    #[must_use]
    pub const fn from_digest(digest: ContentDigest) -> Self {
        Self(digest)
    }

    #[must_use]
    pub const fn to_digest(self) -> ContentDigest {
        self.0
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        self.0.to_hex()
    }

    pub fn from_hex(hex: &str) -> Result<Self, CasError> {
        ContentDigest::from_hex(hex).map(Self).map_err(Into::into)
    }

    #[must_use]
    pub fn compute(payload: &[u8]) -> Self {
        Self(compute_cooked_payload_hash(payload))
    }
}

impl fmt::Display for CookedPayloadHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl FromStr for CookedPayloadHash {
    type Err = CasError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl Serialize for CookedPayloadHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for CookedPayloadHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct DepsMerkleRoot(ContentDigest);

impl DepsMerkleRoot {
    pub const ZERO: Self = Self(ContentDigest::ZERO);

    #[must_use]
    pub const fn from_digest(digest: ContentDigest) -> Self {
        Self(digest)
    }

    #[must_use]
    pub const fn to_digest(self) -> ContentDigest {
        self.0
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        self.0.to_hex()
    }

    #[must_use]
    pub fn empty() -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CAS_DEPS_MERKLE_DOMAIN);
        hasher.update(&0_u64.to_le_bytes());
        Self(ContentDigest::from_bytes(*hasher.finalize().as_bytes()))
    }

    #[must_use]
    pub fn compute(deps: &BTreeMap<AssetUid, CookedPayloadHash>) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CAS_DEPS_MERKLE_DOMAIN);
        let count = deps.len() as u64;
        hasher.update(&count.to_le_bytes());
        for (uid, cooked_hash) in deps {
            hasher.update(&uid.as_u128().to_be_bytes());
            hasher.update(cooked_hash.as_bytes());
        }
        Self(ContentDigest::from_bytes(*hasher.finalize().as_bytes()))
    }
}

impl fmt::Display for DepsMerkleRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[must_use]
pub fn hash_source_bytes(raw_bytes: &[u8]) -> ContentDigest {
    ContentDigest::from_bytes(*blake3::hash(raw_bytes).as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasCookProfile {
    pub cooker_id: String,
    pub cooker_schema_version: u32,
    pub target_profile: String,
}

impl CasCookProfile {
    #[must_use]
    pub fn new(
        cooker_id: impl Into<String>,
        cooker_schema_version: u32,
        target_profile: impl Into<String>,
    ) -> Self {
        Self {
            cooker_id: cooker_id.into(),
            cooker_schema_version,
            target_profile: target_profile.into(),
        }
    }

    #[must_use]
    pub fn build_recipe_hash(
        &self,
        source_bytes: &[u8],
        meta_version: u32,
        kind: AssetKind,
        import_settings: &BTreeMap<String, String>,
        deps_merkle_root: DepsMerkleRoot,
    ) -> CookRecipeHash {
        let source_blake3 = hash_source_bytes(source_bytes);
        let mut hasher = blake3::Hasher::new();
        hasher.update(CAS_RECIPE_HASH_DOMAIN);
        update_len_prefixed(&mut hasher, source_blake3.as_bytes());
        hasher.update(&meta_version.to_le_bytes());
        hasher.update(&asset_kind_discriminant(kind).to_le_bytes());

        let settings_count = import_settings.len() as u64;
        hasher.update(&settings_count.to_le_bytes());
        for (key, value) in import_settings {
            update_len_prefixed(&mut hasher, key.as_bytes());
            update_len_prefixed(&mut hasher, value.as_bytes());
        }

        update_len_prefixed(&mut hasher, self.cooker_id.as_bytes());
        hasher.update(&self.cooker_schema_version.to_le_bytes());
        update_len_prefixed(&mut hasher, self.target_profile.as_bytes());
        hasher.update(&[ENDIAN_LE_MARKER]);
        hasher.update(deps_merkle_root.as_bytes());
        CookRecipeHash::from_digest(ContentDigest::from_bytes(*hasher.finalize().as_bytes()))
    }
}

pub fn compute_graph_deps_merkle_roots(
    graph: &AssetDependencyGraph,
    cooked_hashes: &BTreeMap<AssetUid, CookedPayloadHash>,
) -> Result<BTreeMap<AssetUid, DepsMerkleRoot>, CasError> {
    let topo = graph.topological_order()?;
    let empty_root = DepsMerkleRoot::empty();
    let mut roots = BTreeMap::new();
    for uid in topo {
        let Some(deps) = graph.dependencies_set(uid) else {
            roots.insert(uid, empty_root);
            continue;
        };
        if deps.is_empty() {
            roots.insert(uid, empty_root);
            continue;
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(CAS_DEPS_MERKLE_DOMAIN);
        hasher.update(&(deps.len() as u64).to_le_bytes());
        for &dep_uid in deps {
            let dep_hash =
                cooked_hashes
                    .get(&dep_uid)
                    .copied()
                    .ok_or(CasError::MissingDependencyHash {
                        asset: uid,
                        dependency: dep_uid,
                    })?;
            hasher.update(&dep_uid.as_u128().to_be_bytes());
            hasher.update(dep_hash.as_bytes());
        }
        roots.insert(
            uid,
            DepsMerkleRoot::from_digest(ContentDigest::from_bytes(*hasher.finalize().as_bytes())),
        );
    }
    Ok(roots)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasRecipeRecord {
    pub schema_version: u32,
    pub recipe_hash: CookRecipeHash,
    pub cooked_hash: CookedPayloadHash,
    pub payload_len: u64,
    pub payload_crc32: u32,
}

impl CasRecipeRecord {
    pub fn to_canonical_ron(&self) -> Result<String, CasError> {
        let config = PrettyConfig::new()
            .struct_names(true)
            .new_line("\n")
            .indentor("  ");
        ron::ser::to_string_pretty(self, config).map_err(|err| CasError::Serialize {
            message: err.to_string(),
        })
    }

    pub fn from_ron(text: &str) -> Result<Self, String> {
        ron::from_str(text).map_err(|err| err.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CasLookupOutcome {
    Hit {
        record: CasRecipeRecord,
        payload: Vec<u8>,
    },
    Miss,
    Corrupted {
        recipe_hash: CookRecipeHash,
        reason: String,
    },
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CasVerificationReport {
    pub valid_recipes: usize,
    pub valid_blobs: usize,
    pub corrupted_entries: Vec<String>,
}

impl CasVerificationReport {
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.corrupted_entries.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct CasGcReport {
    pub removed_recipes: usize,
    pub removed_blobs: usize,
    pub kept_recipes: usize,
    pub kept_blobs: usize,
}

#[derive(Debug, Clone)]
pub struct LocalCasStore {
    root: PathBuf,
}

impl LocalCasStore {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn recipes_root(&self) -> PathBuf {
        self.root.join("v2").join("recipes")
    }

    #[must_use]
    pub fn blobs_root(&self) -> PathBuf {
        self.root.join("v2").join("blobs")
    }

    #[must_use]
    pub fn recipe_path(&self, recipe_hash: CookRecipeHash) -> PathBuf {
        let hex = recipe_hash.to_hex();
        self.recipes_root()
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{hex}.ron"))
    }

    #[must_use]
    pub fn blob_path(&self, cooked_hash: CookedPayloadHash) -> PathBuf {
        let hex = cooked_hash.to_hex();
        self.blobs_root()
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{hex}.blob"))
    }

    pub fn put(
        &self,
        recipe_hash: CookRecipeHash,
        payload: &[u8],
    ) -> Result<CasRecipeRecord, CasError> {
        let cooked_hash = CookedPayloadHash::compute(payload);
        let payload_crc32 = crc32fast::hash(payload);
        let record = CasRecipeRecord {
            schema_version: CAS_SCHEMA_VERSION,
            recipe_hash,
            cooked_hash,
            payload_len: payload.len() as u64,
            payload_crc32,
        };

        let blob_file = self.blob_path(cooked_hash);
        let need_write_blob = match fs::read(&blob_file) {
            Ok(existing) => {
                existing.len() != payload.len()
                    || CookedPayloadHash::compute(&existing) != cooked_hash
            }
            Err(_) => true,
        };
        if need_write_blob {
            write_file_atomic(&blob_file, payload)?;
        }

        let recipe_file = self.recipe_path(recipe_hash);
        let ron_text = record.to_canonical_ron()?;
        write_file_atomic(&recipe_file, ron_text.as_bytes())?;

        Ok(record)
    }

    pub fn get(&self, recipe_hash: CookRecipeHash) -> Result<CasLookupOutcome, CasError> {
        let recipe_file = self.recipe_path(recipe_hash);
        if !recipe_file.exists() {
            return Ok(CasLookupOutcome::Miss);
        }

        let raw_ron = fs::read(&recipe_file)
            .map_err(|err| CasError::io(recipe_file.display().to_string(), &err))?;
        let Ok(ron_text) = std::str::from_utf8(&raw_ron) else {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: String::from("CAS recipe record is not valid UTF-8"),
            });
        };
        let record = match CasRecipeRecord::from_ron(&ron_text) {
            Ok(rec) => rec,
            Err(err) => {
                return Ok(CasLookupOutcome::Corrupted {
                    recipe_hash,
                    reason: format!("failed to parse CAS recipe record: {err}"),
                });
            }
        };

        if record.schema_version != CAS_SCHEMA_VERSION {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!(
                    "unexpected CAS schema version: expected {CAS_SCHEMA_VERSION}, got {}",
                    record.schema_version
                ),
            });
        }
        if record.recipe_hash != recipe_hash {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!(
                    "recipe hash mismatch: filename={recipe_hash}, record={}",
                    record.recipe_hash
                ),
            });
        }

        let blob_file = self.blob_path(record.cooked_hash);
        if !blob_file.exists() {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!("referenced CAS blob `{}` is missing", record.cooked_hash),
            });
        }

        let payload = fs::read(&blob_file)
            .map_err(|err| CasError::io(blob_file.display().to_string(), &err))?;
        if payload.len() as u64 != record.payload_len {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!(
                    "CAS blob length mismatch: expected {}, got {}",
                    record.payload_len,
                    payload.len()
                ),
            });
        }

        let actual_crc = crc32fast::hash(&payload);
        if actual_crc != record.payload_crc32 {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!(
                    "CAS blob CRC32 mismatch: expected {:#010x}, got {actual_crc:#010x}",
                    record.payload_crc32
                ),
            });
        }

        let actual_cooked = CookedPayloadHash::compute(&payload);
        if actual_cooked != record.cooked_hash {
            return Ok(CasLookupOutcome::Corrupted {
                recipe_hash,
                reason: format!(
                    "CAS blob BLAKE3 mismatch: expected {}, got {actual_cooked}",
                    record.cooked_hash
                ),
            });
        }

        Ok(CasLookupOutcome::Hit { record, payload })
    }

    pub fn get_blob_verified(
        &self,
        cooked_hash: CookedPayloadHash,
    ) -> Result<Option<Vec<u8>>, CasError> {
        let blob_file = self.blob_path(cooked_hash);
        if !blob_file.exists() {
            return Ok(None);
        }
        let payload = fs::read(&blob_file)
            .map_err(|err| CasError::io(blob_file.display().to_string(), &err))?;
        let actual = CookedPayloadHash::compute(&payload);
        if actual != cooked_hash {
            return Err(CasError::CorruptedBlob {
                expected: cooked_hash,
                actual,
                path: blob_file.display().to_string(),
            });
        }
        Ok(Some(payload))
    }

    pub fn verify_all(&self) -> Result<CasVerificationReport, CasError> {
        let mut report = CasVerificationReport::default();

        let blobs = collect_files_sorted(&self.blobs_root(), "blob")?;
        for blob_file in blobs {
            let Some(stem) = blob_file.file_stem().and_then(|s| s.to_str()) else {
                report
                    .corrupted_entries
                    .push(format!("invalid blob filename: {}", blob_file.display()));
                continue;
            };
            let Ok(expected_hash) = CookedPayloadHash::from_hex(stem) else {
                report
                    .corrupted_entries
                    .push(format!("invalid blob hash stem: {}", blob_file.display()));
                continue;
            };
            let payload = fs::read(&blob_file)
                .map_err(|err| CasError::io(blob_file.display().to_string(), &err))?;
            let actual_hash = CookedPayloadHash::compute(&payload);
            if actual_hash != expected_hash {
                report.corrupted_entries.push(format!(
                    "blob hash mismatch at {}: expected {expected_hash}, got {actual_hash}",
                    blob_file.display()
                ));
            } else {
                report.valid_blobs += 1;
            }
        }

        let recipes = collect_files_sorted(&self.recipes_root(), "ron")?;
        for recipe_file in recipes {
            let Some(stem) = recipe_file.file_stem().and_then(|s| s.to_str()) else {
                report.corrupted_entries.push(format!(
                    "invalid recipe filename: {}",
                    recipe_file.display()
                ));
                continue;
            };
            let Ok(recipe_hash) = CookRecipeHash::from_hex(stem) else {
                report.corrupted_entries.push(format!(
                    "invalid recipe hash stem: {}",
                    recipe_file.display()
                ));
                continue;
            };
            match self.get(recipe_hash)? {
                CasLookupOutcome::Hit { .. } => report.valid_recipes += 1,
                CasLookupOutcome::Miss => {
                    report.corrupted_entries.push(format!(
                        "recipe vanished during verification: {recipe_hash}"
                    ));
                }
                CasLookupOutcome::Corrupted { reason, .. } => {
                    report
                        .corrupted_entries
                        .push(format!("recipe {recipe_hash}: {reason}"));
                }
            }
        }

        Ok(report)
    }

    pub fn gc_keep_reachable(
        &self,
        reachable_recipes: &BTreeSet<CookRecipeHash>,
        reachable_blobs: &BTreeSet<CookedPayloadHash>,
    ) -> Result<CasGcReport, CasError> {
        let mut report = CasGcReport::default();

        for recipe_file in collect_files_sorted(&self.recipes_root(), "ron")? {
            let keep = recipe_file
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|stem| CookRecipeHash::from_hex(stem).ok())
                .is_some_and(|hash| {
                    reachable_recipes.contains(&hash) && self.recipe_path(hash) == recipe_file
                });
            if keep {
                report.kept_recipes += 1;
            } else {
                fs::remove_file(&recipe_file)
                    .map_err(|err| CasError::io(recipe_file.display().to_string(), &err))?;
                report.removed_recipes += 1;
            }
        }

        for blob_file in collect_files_sorted(&self.blobs_root(), "blob")? {
            let keep = blob_file
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|stem| CookedPayloadHash::from_hex(stem).ok())
                .is_some_and(|hash| {
                    reachable_blobs.contains(&hash) && self.blob_path(hash) == blob_file
                });
            if keep {
                report.kept_blobs += 1;
            } else {
                fs::remove_file(&blob_file)
                    .map_err(|err| CasError::io(blob_file.display().to_string(), &err))?;
                report.removed_blobs += 1;
            }
        }

        Ok(report)
    }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CasError> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| CasError::io(parent.display().to_string(), &err))?;
    }
    let tmp_name = format!(
        "{}.tmp",
        target
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("cas_entry")
    );
    let tmp_path = target.with_file_name(tmp_name);
    if let Err(err) = fs::write(&tmp_path, bytes) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CasError::io(tmp_path.display().to_string(), &err));
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CasError::io(target.display().to_string(), &err));
    }
    Ok(())
}

fn collect_files_sorted(root: &Path, ext: &str) -> Result<Vec<PathBuf>, CasError> {
    if !root.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    collect_files_recursive(root, ext, &mut out)?;
    out.sort_unstable();
    Ok(out)
}

fn collect_files_recursive(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<(), CasError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| CasError::io(dir.display().to_string(), &err))? {
        let entry = entry.map_err(|err| CasError::io(dir.display().to_string(), &err))?;
        entries.push(entry.path());
    }
    entries.sort_unstable();

    for path in entries {
        if path.is_dir() {
            collect_files_recursive(&path, ext, out)?;
        } else if path.is_file()
            && path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s == ext)
        {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use super::{
        CasCookProfile, CasLookupOutcome, CookRecipeHash, CookedPayloadHash, DepsMerkleRoot,
        LocalCasStore, compute_graph_deps_merkle_roots,
    };
    use crate::dep_graph::AssetDependencyGraph;
    use crate::uid::{AssetKind, AssetUid};

    #[test]
    fn recipe_and_payload_hashes_are_domain_separated_and_config_sensitive() {
        let profile = CasCookProfile::new("unbound.tex.cooker", 1, "desktop-bc7");
        let payload = b"raw-texture-bytes";
        let cooked = CookedPayloadHash::compute(payload);
        let raw_blake3 = *blake3::hash(payload).as_bytes();
        assert_ne!(cooked.as_bytes(), &raw_blake3);

        let mut settings_a = BTreeMap::new();
        settings_a.insert(String::from("mipmaps"), String::from("true"));
        settings_a.insert(String::from("srgb"), String::from("true"));

        let mut settings_b = BTreeMap::new();
        settings_b.insert(String::from("srgb"), String::from("true"));
        settings_b.insert(String::from("mipmaps"), String::from("true"));

        let h1 = profile.build_recipe_hash(
            payload,
            1,
            AssetKind::Texture,
            &settings_a,
            DepsMerkleRoot::empty(),
        );
        let h2 = profile.build_recipe_hash(
            payload,
            1,
            AssetKind::Texture,
            &settings_b,
            DepsMerkleRoot::empty(),
        );
        assert_eq!(h1, h2);

        let profile_v2 = CasCookProfile::new("unbound.tex.cooker", 2, "desktop-bc7");
        let h_schema_v2 = profile_v2.build_recipe_hash(
            payload,
            1,
            AssetKind::Texture,
            &settings_a,
            DepsMerkleRoot::empty(),
        );
        assert_ne!(h1, h_schema_v2);

        let profile_mobile = CasCookProfile::new("unbound.tex.cooker", 1, "mobile-astc");
        let h_mobile = profile_mobile.build_recipe_hash(
            payload,
            1,
            AssetKind::Texture,
            &settings_a,
            DepsMerkleRoot::empty(),
        );
        assert_ne!(h1, h_mobile);
    }

    #[test]
    fn graph_deps_merkle_root_supports_early_cutoff() {
        let leaf = AssetUid::from_path("textures/albedo.png");
        let prefab = AssetUid::from_path("prefabs/hero.prefab.ron");
        let scene = AssetUid::from_path("scenes/arena.scene.ron");

        let mut graph = AssetDependencyGraph::new();
        graph.add_dependency(prefab, leaf);
        graph.add_dependency(scene, prefab);

        let mut cooked_v1 = BTreeMap::new();
        cooked_v1.insert(leaf, CookedPayloadHash::compute(b"leaf-v1"));
        cooked_v1.insert(prefab, CookedPayloadHash::compute(b"prefab-v1"));
        cooked_v1.insert(scene, CookedPayloadHash::compute(b"scene-v1"));

        let roots_v1 = compute_graph_deps_merkle_roots(&graph, &cooked_v1).expect("roots v1");

        // Same cooked payload -> identical Merkle root (Early-Cutoff).
        let roots_same = compute_graph_deps_merkle_roots(&graph, &cooked_v1).expect("roots same");
        assert_eq!(roots_v1, roots_same);

        // Leaf payload changes -> prefab's Merkle root changes, while leaf's own root stays empty.
        let mut cooked_v2 = cooked_v1.clone();
        cooked_v2.insert(leaf, CookedPayloadHash::compute(b"leaf-v2"));
        let roots_v2 = compute_graph_deps_merkle_roots(&graph, &cooked_v2).expect("roots v2");
        assert_eq!(roots_v1.get(&leaf), roots_v2.get(&leaf));
        assert_ne!(roots_v1.get(&prefab), roots_v2.get(&prefab));
        assert_eq!(roots_v1.get(&scene), roots_v2.get(&scene));
    }

    #[test]
    fn local_cas_store_roundtrips_detects_bitflip_and_runs_deterministic_gc() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = LocalCasStore::new(dir.path());
        let profile = CasCookProfile::new("unbound.ron.cooker", 1, "generic-v2");
        let recipe_a: CookRecipeHash = profile.build_recipe_hash(
            b"src-a",
            1,
            AssetKind::RonData,
            &BTreeMap::new(),
            DepsMerkleRoot::empty(),
        );
        let recipe_b: CookRecipeHash = profile.build_recipe_hash(
            b"src-b",
            1,
            AssetKind::RonData,
            &BTreeMap::new(),
            DepsMerkleRoot::empty(),
        );

        assert_eq!(store.get(recipe_a).expect("miss"), CasLookupOutcome::Miss);

        let rec_a = store.put(recipe_a, b"cooked-shared").expect("put a");
        let rec_b = store.put(recipe_b, b"cooked-shared").expect("put b");
        assert_eq!(rec_a.cooked_hash, rec_b.cooked_hash);

        let hit = store.get(recipe_a).expect("get a");
        assert!(matches!(
            hit,
            CasLookupOutcome::Hit { ref payload, .. } if payload == b"cooked-shared"
        ));
        assert!(store.verify_all().expect("verify").is_clean());

        // Corrupt blob on disk -> must be detected as Corrupted, never silently accepted.
        let blob_path = store.blob_path(rec_a.cooked_hash);
        fs::write(&blob_path, b"corrupted-xxx").expect("tamper blob");
        assert!(matches!(
            store.get(recipe_a).expect("corrupted"),
            CasLookupOutcome::Corrupted { .. }
        ));
        assert!(!store.verify_all().expect("verify tampered").is_clean());

        // Repair by re-putting recipe_a, then GC recipe_b.
        store.put(recipe_a, b"cooked-shared").expect("repair a");
        let mut keep_recipes = BTreeSet::new();
        keep_recipes.insert(recipe_a);
        let mut keep_blobs = BTreeSet::new();
        keep_blobs.insert(rec_a.cooked_hash);
        let gc = store
            .gc_keep_reachable(&keep_recipes, &keep_blobs)
            .expect("gc");
        assert_eq!(gc.removed_recipes, 1);
        assert_eq!(gc.kept_recipes, 1);
        assert_eq!(gc.removed_blobs, 0);
        assert_eq!(gc.kept_blobs, 1);
    }
}
