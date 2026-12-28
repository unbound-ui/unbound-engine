use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use unbound_engine_core::PieParticipant;

pub const ASSET_COOK_CACHE_SCHEMA_VERSION: u32 = 1;
pub const COOK_RECIPE_KEY_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.cook_recipe_key.v1:";
pub const COOK_PLAN_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.cook_plan.v1:";
pub const COOK_GC_PLAN_HASH_DOMAIN: &[u8] = b"unbound-engine-assets.cook_gc_plan.v1:";
pub const ASSET_COOK_CACHE_STATE_HASH_DOMAIN: &[u8] =
    b"unbound-engine-assets.asset_cook_cache.state.v1:";
pub const MAX_ASSET_COOK_CACHE_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetCookCacheError {
    EmptyAssetKey,
    DuplicateAssetKey {
        asset_key: String,
    },
    EmptyDependencyKey {
        asset_key: String,
    },
    MissingDependency {
        asset_key: String,
        dependency: String,
    },
    DependencyCycle {
        cycle: Vec<String>,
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

impl fmt::Display for AssetCookCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAssetKey => write!(f, "asset key must not be empty"),
            Self::DuplicateAssetKey { asset_key } => {
                write!(f, "duplicate asset key in cook input: `{asset_key}`")
            }
            Self::EmptyDependencyKey { asset_key } => {
                write!(f, "asset `{asset_key}` contains an empty dependency key")
            }
            Self::MissingDependency {
                asset_key,
                dependency,
            } => write!(
                f,
                "asset `{asset_key}` depends on missing asset `{dependency}`"
            ),
            Self::DependencyCycle { cycle } => {
                write!(f, "dependency cycle detected: {}", cycle.join(" -> "))
            }
            Self::InvalidHexDigest { detail } => write!(f, "invalid hex digest: {detail}"),
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "unsupported asset cook cache schema version: expected {expected}, found {found}"
            ),
            Self::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "asset cook cache payload exceeds limit ({actual_bytes} > {max_bytes} bytes)"
            ),
            Self::IntegrityViolation { detail } => {
                write!(f, "asset cook cache integrity violation: {detail}")
            }
            Self::Serialize { detail } => {
                write!(f, "asset cook cache serialization failed: {detail}")
            }
            Self::Deserialize { detail } => {
                write!(f, "asset cook cache deserialization failed: {detail}")
            }
        }
    }
}

impl std::error::Error for AssetCookCacheError {}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CookRecipeKey([u8; 32]);

impl CookRecipeKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex_32(&self.0)
    }

    pub fn from_hex(raw: &str) -> Result<Self, AssetCookCacheError> {
        decode_hex_32(raw).map(Self)
    }

    #[must_use]
    pub fn compute(
        asset_key: &str,
        source_blake3: [u8; 32],
        settings_hash: [u8; 32],
        cooker_version: u32,
        dep_digests: &[(&str, Self)],
    ) -> Self {
        let mut sorted_deps: BTreeMap<&str, Self> = BTreeMap::new();
        for &(dep_key, dep_recipe) in dep_digests {
            sorted_deps.insert(dep_key, dep_recipe);
        }
        compute_cook_recipe_key_from_map(
            asset_key,
            source_blake3,
            settings_hash,
            cooker_version,
            &sorted_deps,
        )
    }
}

impl fmt::Debug for CookRecipeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CookRecipeKey({})", self.to_hex())
    }
}

impl fmt::Display for CookRecipeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for CookRecipeKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for CookRecipeKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_hex(&raw).map_err(serde::de::Error::custom)
    }
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CookInvalidationReason {
    CacheHit,
    SourceChanged,
    SettingsChanged,
    CookerUpgraded,
    TransitiveDepChanged,
}

impl CookInvalidationReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::CacheHit => 0,
            Self::SourceChanged => 1,
            Self::SettingsChanged => 2,
            Self::CookerUpgraded => 3,
            Self::TransitiveDepChanged => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CacheHit => "CacheHit",
            Self::SourceChanged => "SourceChanged",
            Self::SettingsChanged => "SettingsChanged",
            Self::CookerUpgraded => "CookerUpgraded",
            Self::TransitiveDepChanged => "TransitiveDepChanged",
        }
    }

    pub fn from_str_name(raw: &str) -> Result<Self, AssetCookCacheError> {
        match raw {
            "CacheHit" => Ok(Self::CacheHit),
            "SourceChanged" => Ok(Self::SourceChanged),
            "SettingsChanged" => Ok(Self::SettingsChanged),
            "CookerUpgraded" => Ok(Self::CookerUpgraded),
            "TransitiveDepChanged" => Ok(Self::TransitiveDepChanged),
            other => Err(AssetCookCacheError::Deserialize {
                detail: format!("unknown CookInvalidationReason variant `{other}`"),
            }),
        }
    }

    #[must_use]
    pub const fn is_dirty(self) -> bool {
        !matches!(self, Self::CacheHit)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookAssetInput {
    pub asset_key: String,
    #[serde(with = "hex_digest_serde")]
    pub source_blake3: [u8; 32],
    #[serde(with = "hex_digest_serde")]
    pub settings_hash: [u8; 32],
    pub cooker_version: u32,
    pub dependencies: Vec<String>,
}

impl CookAssetInput {
    #[must_use]
    pub fn new(
        asset_key: impl Into<String>,
        source_blake3: [u8; 32],
        settings_hash: [u8; 32],
        cooker_version: u32,
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            source_blake3,
            settings_hash,
            cooker_version,
            dependencies,
        }
    }

    #[must_use]
    pub fn from_source_bytes(
        asset_key: impl Into<String>,
        source_bytes: &[u8],
        settings_bytes: &[u8],
        cooker_version: u32,
        dependencies: Vec<String>,
    ) -> Self {
        Self {
            asset_key: asset_key.into(),
            source_blake3: *blake3::hash(source_bytes).as_bytes(),
            settings_hash: *blake3::hash(settings_bytes).as_bytes(),
            cooker_version,
            dependencies,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookCacheEntry {
    pub asset_key: String,
    pub recipe_key: CookRecipeKey,
    #[serde(with = "hex_digest_serde")]
    pub source_blake3: [u8; 32],
    #[serde(with = "hex_digest_serde")]
    pub settings_hash: [u8; 32],
    pub cooker_version: u32,
    pub dependency_digests: BTreeMap<String, CookRecipeKey>,
    #[serde(with = "hex_digest_serde")]
    pub cooked_payload_blake3: [u8; 32],
    pub cooked_size_bytes: u64,
    pub last_used_tick: u64,
    pub pinned: bool,
}

impl CookCacheEntry {
    #[must_use]
    pub fn from_input(
        input: &CookAssetInput,
        dependency_digests: BTreeMap<String, CookRecipeKey>,
        cooked_payload_blake3: [u8; 32],
        cooked_size_bytes: u64,
        last_used_tick: u64,
        pinned: bool,
    ) -> Self {
        let recipe_key = compute_cook_recipe_key_from_owned_map(
            &input.asset_key,
            input.source_blake3,
            input.settings_hash,
            input.cooker_version,
            &dependency_digests,
        );
        Self {
            asset_key: input.asset_key.clone(),
            recipe_key,
            source_blake3: input.source_blake3,
            settings_hash: input.settings_hash,
            cooker_version: input.cooker_version,
            dependency_digests,
            cooked_payload_blake3,
            cooked_size_bytes,
            last_used_tick,
            pinned,
        }
    }

    pub fn validate(&self) -> Result<(), AssetCookCacheError> {
        if self.asset_key.is_empty() {
            return Err(AssetCookCacheError::EmptyAssetKey);
        }
        for dep_key in self.dependency_digests.keys() {
            if dep_key.is_empty() {
                return Err(AssetCookCacheError::EmptyDependencyKey {
                    asset_key: self.asset_key.clone(),
                });
            }
        }
        let expected_key = compute_cook_recipe_key_from_owned_map(
            &self.asset_key,
            self.source_blake3,
            self.settings_hash,
            self.cooker_version,
            &self.dependency_digests,
        );
        if expected_key != self.recipe_key {
            return Err(AssetCookCacheError::IntegrityViolation {
                detail: format!(
                    "recipe_key mismatch for `{}`: expected {}, found {}",
                    self.asset_key, expected_key, self.recipe_key
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookAssetEvaluation {
    pub asset_key: String,
    pub recipe_key: CookRecipeKey,
    pub previous_recipe_key: Option<CookRecipeKey>,
    pub reason: CookInvalidationReason,
    pub all_reasons: Vec<CookInvalidationReason>,
    pub is_new_asset: bool,
    pub topo_layer: u32,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookBuildStep {
    pub asset_key: String,
    pub recipe_key: CookRecipeKey,
    pub reason: CookInvalidationReason,
    pub all_reasons: Vec<CookInvalidationReason>,
    pub is_new_asset: bool,
    pub topo_layer: u32,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetCookPlan {
    pub steps: Vec<CookBuildStep>,
    pub cache_hits: Vec<String>,
    pub evaluations: BTreeMap<String, CookAssetEvaluation>,
    pub resolved_recipe_keys: BTreeMap<String, CookRecipeKey>,
    pub dirty_count: usize,
    pub hit_count: usize,
    #[serde(with = "hex_digest_serde")]
    pub plan_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CookGcCandidateReason {
    OrphanAsset,
    SupersededRecipe,
    OverBudgetLru,
}

impl CookGcCandidateReason {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::OrphanAsset => 1,
            Self::SupersededRecipe => 2,
            Self::OverBudgetLru => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookGcPolicy {
    pub min_age_ticks: u64,
    pub keep_recent_generations_per_asset: usize,
    pub max_total_bytes: Option<u64>,
    pub protected_asset_keys: BTreeSet<String>,
    pub protected_recipe_keys: BTreeSet<CookRecipeKey>,
}

impl CookGcPolicy {
    #[must_use]
    pub fn new(
        min_age_ticks: u64,
        keep_recent_generations_per_asset: usize,
        max_total_bytes: Option<u64>,
    ) -> Self {
        Self {
            min_age_ticks,
            keep_recent_generations_per_asset,
            max_total_bytes,
            protected_asset_keys: BTreeSet::new(),
            protected_recipe_keys: BTreeSet::new(),
        }
    }

    #[must_use]
    pub fn with_protected_asset(mut self, asset_key: impl Into<String>) -> Self {
        self.protected_asset_keys.insert(asset_key.into());
        self
    }

    #[must_use]
    pub fn with_protected_recipe(mut self, recipe_key: CookRecipeKey) -> Self {
        self.protected_recipe_keys.insert(recipe_key);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookGcCandidate {
    pub recipe_key: CookRecipeKey,
    pub asset_key: String,
    pub cooked_size_bytes: u64,
    pub last_used_tick: u64,
    pub reason: CookGcCandidateReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CookGcPlan {
    pub evict_entries: Vec<CookGcCandidate>,
    pub retained_recipe_keys: Vec<CookRecipeKey>,
    pub protected_skipped_count: usize,
    pub total_bytes_before: u64,
    pub reclaimable_bytes: u64,
    pub total_bytes_after: u64,
    #[serde(with = "hex_digest_serde")]
    pub plan_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetCookCacheSnapshot {
    pub schema_version: u32,
    pub logical_tick: u64,
    pub entries: BTreeMap<CookRecipeKey, CookCacheEntry>,
    pub latest_by_asset: BTreeMap<String, CookRecipeKey>,
    pub staged_entries: BTreeMap<CookRecipeKey, CookCacheEntry>,
    pub dirty_assets: BTreeMap<String, CookInvalidationReason>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetCookCacheIndex {
    schema_version: u32,
    logical_tick: u64,
    entries: BTreeMap<CookRecipeKey, CookCacheEntry>,
    latest_by_asset: BTreeMap<String, CookRecipeKey>,
    staged_entries: BTreeMap<CookRecipeKey, CookCacheEntry>,
    dirty_assets: BTreeMap<String, CookInvalidationReason>,
    pie_snapshot: Option<AssetCookCacheSnapshot>,
}

impl Default for AssetCookCacheIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl AssetCookCacheIndex {
    #[must_use]
    pub fn new() -> Self {
        Self {
            schema_version: ASSET_COOK_CACHE_SCHEMA_VERSION,
            logical_tick: 0,
            entries: BTreeMap::new(),
            latest_by_asset: BTreeMap::new(),
            staged_entries: BTreeMap::new(),
            dirty_assets: BTreeMap::new(),
            pie_snapshot: None,
        }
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
    pub fn entries(&self) -> &BTreeMap<CookRecipeKey, CookCacheEntry> {
        &self.entries
    }

    #[must_use]
    pub fn latest_by_asset(&self) -> &BTreeMap<String, CookRecipeKey> {
        &self.latest_by_asset
    }

    #[must_use]
    pub fn latest_for_asset(&self, asset_key: &str) -> Option<&CookCacheEntry> {
        let key = self.latest_by_asset.get(asset_key)?;
        self.entries.get(key)
    }

    #[must_use]
    pub fn staged_entries(&self) -> &BTreeMap<CookRecipeKey, CookCacheEntry> {
        &self.staged_entries
    }

    #[must_use]
    pub fn dirty_assets(&self) -> &BTreeMap<String, CookInvalidationReason> {
        &self.dirty_assets
    }

    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn staged_count(&self) -> usize {
        self.staged_entries.len()
    }

    #[must_use]
    pub fn dirty_count(&self) -> usize {
        self.dirty_assets.len()
    }

    pub fn record_cooked(&mut self, entry: CookCacheEntry) -> Result<(), AssetCookCacheError> {
        entry.validate()?;
        let asset_key = entry.asset_key.clone();
        let recipe_key = entry.recipe_key;
        self.entries.insert(recipe_key, entry);
        self.latest_by_asset.insert(asset_key.clone(), recipe_key);
        self.dirty_assets.remove(&asset_key);
        Ok(())
    }

    pub fn stage_cooked(&mut self, entry: CookCacheEntry) -> Result<(), AssetCookCacheError> {
        entry.validate()?;
        self.staged_entries.insert(entry.recipe_key, entry);
        Ok(())
    }

    pub fn commit_staged(&mut self) -> usize {
        let staged = std::mem::take(&mut self.staged_entries);
        let count = staged.len();
        for (recipe_key, entry) in staged {
            let asset_key = entry.asset_key.clone();
            self.entries.insert(recipe_key, entry);
            self.latest_by_asset.insert(asset_key.clone(), recipe_key);
            self.dirty_assets.remove(&asset_key);
        }
        count
    }

    pub fn discard_staged(&mut self) {
        self.staged_entries.clear();
        self.dirty_assets.clear();
    }

    pub fn mark_dirty(
        &mut self,
        asset_key: impl Into<String>,
        reason: CookInvalidationReason,
    ) -> Result<(), AssetCookCacheError> {
        let key = asset_key.into();
        if key.is_empty() {
            return Err(AssetCookCacheError::EmptyAssetKey);
        }
        if reason.is_dirty() {
            self.dirty_assets.insert(key, reason);
        } else {
            self.dirty_assets.remove(&key);
        }
        Ok(())
    }

    pub fn evaluate_incremental_cook(
        &self,
        inputs: &[CookAssetInput],
    ) -> Result<AssetCookPlan, AssetCookCacheError> {
        let normalized = normalize_and_validate_inputs(inputs)?;
        let topo_layers = compute_topological_layers(&normalized)?;

        let mut resolved_recipe_keys: BTreeMap<String, CookRecipeKey> = BTreeMap::new();
        let mut evaluations: BTreeMap<String, CookAssetEvaluation> = BTreeMap::new();
        let mut steps: Vec<CookBuildStep> = Vec::new();
        let mut cache_hits: Vec<String> = Vec::new();

        for (layer_idx, layer_assets) in topo_layers.iter().enumerate() {
            let topo_layer = u32::try_from(layer_idx).unwrap_or(u32::MAX);
            for asset_key in layer_assets {
                let input = &normalized[asset_key];
                let mut dep_digests: BTreeMap<String, CookRecipeKey> = BTreeMap::new();
                for dep_key in &input.dependencies {
                    if let Some(&dep_recipe) = resolved_recipe_keys.get(dep_key) {
                        dep_digests.insert(dep_key.clone(), dep_recipe);
                    }
                }

                let recipe_key = compute_cook_recipe_key_from_owned_map(
                    asset_key,
                    input.source_blake3,
                    input.settings_hash,
                    input.cooker_version,
                    &dep_digests,
                );
                resolved_recipe_keys.insert(asset_key.clone(), recipe_key);

                let previous_entry = self.latest_for_asset(asset_key);
                let (reason, all_reasons, is_new_asset, previous_recipe_key) =
                    classify_invalidation(previous_entry, input, &dep_digests, recipe_key);

                let evaluation = CookAssetEvaluation {
                    asset_key: asset_key.clone(),
                    recipe_key,
                    previous_recipe_key,
                    reason,
                    all_reasons: all_reasons.clone(),
                    is_new_asset,
                    topo_layer,
                    dependencies: input.dependencies.clone(),
                };
                evaluations.insert(asset_key.clone(), evaluation);

                if reason.is_dirty() {
                    steps.push(CookBuildStep {
                        asset_key: asset_key.clone(),
                        recipe_key,
                        reason,
                        all_reasons,
                        is_new_asset,
                        topo_layer,
                        dependencies: input.dependencies.clone(),
                    });
                } else {
                    cache_hits.push(asset_key.clone());
                }
            }
        }

        cache_hits.sort();
        let dirty_count = steps.len();
        let hit_count = cache_hits.len();
        let plan_hash = compute_cook_plan_hash(&steps, &cache_hits, &resolved_recipe_keys);

        Ok(AssetCookPlan {
            steps,
            cache_hits,
            evaluations,
            resolved_recipe_keys,
            dirty_count,
            hit_count,
            plan_hash,
        })
    }

    pub fn plan_incremental_cook(
        &mut self,
        inputs: &[CookAssetInput],
    ) -> Result<AssetCookPlan, AssetCookCacheError> {
        let plan = self.evaluate_incremental_cook(inputs)?;
        self.dirty_assets.clear();
        for step in &plan.steps {
            self.dirty_assets
                .insert(step.asset_key.clone(), step.reason);
        }
        Ok(plan)
    }

    #[must_use]
    pub fn plan_gc(
        &self,
        active_recipes: &BTreeMap<String, CookRecipeKey>,
        current_tick: u64,
        policy: &CookGcPolicy,
    ) -> CookGcPlan {
        let mut total_bytes_before: u64 = 0;
        let mut entries_by_asset: BTreeMap<&str, Vec<&CookCacheEntry>> = BTreeMap::new();
        for entry in self.entries.values() {
            total_bytes_before = total_bytes_before.saturating_add(entry.cooked_size_bytes);
            entries_by_asset
                .entry(entry.asset_key.as_str())
                .or_default()
                .push(entry);
        }

        let mut kept_generation_recipes: BTreeSet<CookRecipeKey> = BTreeSet::new();
        for (asset_key, active_recipe) in active_recipes {
            kept_generation_recipes.insert(*active_recipe);
            if let Some(asset_entries) = entries_by_asset.get(asset_key.as_str()) {
                let mut sorted = asset_entries.clone();
                sorted.sort_by(|a, b| {
                    b.last_used_tick
                        .cmp(&a.last_used_tick)
                        .then_with(|| a.recipe_key.cmp(&b.recipe_key))
                });
                for entry in sorted
                    .into_iter()
                    .take(policy.keep_recent_generations_per_asset)
                {
                    kept_generation_recipes.insert(entry.recipe_key);
                }
            }
        }

        let mut evict_map: BTreeMap<CookRecipeKey, CookGcCandidate> = BTreeMap::new();
        let mut protected_skipped_count: usize = 0;
        let mut budget_eligible: Vec<&CookCacheEntry> = Vec::new();

        for entry in self.entries.values() {
            let is_active_current = active_recipes
                .get(&entry.asset_key)
                .is_some_and(|&active_key| active_key == entry.recipe_key);
            let is_active_asset = active_recipes.contains_key(&entry.asset_key);
            let is_within_min_age =
                current_tick.saturating_sub(entry.last_used_tick) < policy.min_age_ticks;
            let is_protected = entry.pinned
                || is_active_current
                || is_within_min_age
                || policy.protected_asset_keys.contains(&entry.asset_key)
                || policy.protected_recipe_keys.contains(&entry.recipe_key);

            if !is_active_asset {
                if is_protected {
                    protected_skipped_count += 1;
                } else {
                    evict_map.insert(
                        entry.recipe_key,
                        CookGcCandidate {
                            recipe_key: entry.recipe_key,
                            asset_key: entry.asset_key.clone(),
                            cooked_size_bytes: entry.cooked_size_bytes,
                            last_used_tick: entry.last_used_tick,
                            reason: CookGcCandidateReason::OrphanAsset,
                        },
                    );
                }
            } else if !kept_generation_recipes.contains(&entry.recipe_key) {
                if is_protected {
                    protected_skipped_count += 1;
                } else {
                    evict_map.insert(
                        entry.recipe_key,
                        CookGcCandidate {
                            recipe_key: entry.recipe_key,
                            asset_key: entry.asset_key.clone(),
                            cooked_size_bytes: entry.cooked_size_bytes,
                            last_used_tick: entry.last_used_tick,
                            reason: CookGcCandidateReason::SupersededRecipe,
                        },
                    );
                }
            } else if !is_protected {
                budget_eligible.push(entry);
            }
        }

        let mut reclaimable_bytes: u64 = evict_map.values().fold(0_u64, |acc, item| {
            acc.saturating_add(item.cooked_size_bytes)
        });
        let mut remaining_bytes = total_bytes_before.saturating_sub(reclaimable_bytes);

        if let Some(max_bytes) = policy.max_total_bytes
            && remaining_bytes > max_bytes
        {
            budget_eligible.sort_by(|a, b| {
                a.last_used_tick
                    .cmp(&b.last_used_tick)
                    .then_with(|| a.asset_key.cmp(&b.asset_key))
                    .then_with(|| a.recipe_key.cmp(&b.recipe_key))
            });
            for entry in budget_eligible {
                if remaining_bytes <= max_bytes {
                    break;
                }
                reclaimable_bytes = reclaimable_bytes.saturating_add(entry.cooked_size_bytes);
                remaining_bytes = remaining_bytes.saturating_sub(entry.cooked_size_bytes);
                evict_map.insert(
                    entry.recipe_key,
                    CookGcCandidate {
                        recipe_key: entry.recipe_key,
                        asset_key: entry.asset_key.clone(),
                        cooked_size_bytes: entry.cooked_size_bytes,
                        last_used_tick: entry.last_used_tick,
                        reason: CookGcCandidateReason::OverBudgetLru,
                    },
                );
            }
        }

        let mut evict_entries: Vec<CookGcCandidate> = evict_map.into_values().collect();
        evict_entries.sort_by(|a, b| {
            a.reason
                .cmp(&b.reason)
                .then_with(|| a.last_used_tick.cmp(&b.last_used_tick))
                .then_with(|| a.asset_key.cmp(&b.asset_key))
                .then_with(|| a.recipe_key.cmp(&b.recipe_key))
        });

        let evicted_set: BTreeSet<CookRecipeKey> =
            evict_entries.iter().map(|item| item.recipe_key).collect();
        let retained_recipe_keys: Vec<CookRecipeKey> = self
            .entries
            .keys()
            .copied()
            .filter(|key| !evicted_set.contains(key))
            .collect();

        let total_bytes_after = total_bytes_before.saturating_sub(reclaimable_bytes);
        let plan_hash = compute_gc_plan_hash(
            &evict_entries,
            &retained_recipe_keys,
            protected_skipped_count,
            total_bytes_before,
            reclaimable_bytes,
            total_bytes_after,
        );

        CookGcPlan {
            evict_entries,
            retained_recipe_keys,
            protected_skipped_count,
            total_bytes_before,
            reclaimable_bytes,
            total_bytes_after,
            plan_hash,
        }
    }

    pub fn apply_gc_plan(&mut self, plan: &CookGcPlan) -> usize {
        let mut removed = 0usize;
        for candidate in &plan.evict_entries {
            if self.entries.remove(&candidate.recipe_key).is_some() {
                removed += 1;
            }
        }
        self.latest_by_asset
            .retain(|_, recipe_key| self.entries.contains_key(recipe_key));
        removed
    }

    #[must_use]
    pub fn snapshot(&self) -> AssetCookCacheSnapshot {
        AssetCookCacheSnapshot {
            schema_version: self.schema_version,
            logical_tick: self.logical_tick,
            entries: self.entries.clone(),
            latest_by_asset: self.latest_by_asset.clone(),
            staged_entries: self.staged_entries.clone(),
            dirty_assets: self.dirty_assets.clone(),
        }
    }

    pub fn restore_snapshot(&mut self, snapshot: &AssetCookCacheSnapshot) {
        self.schema_version = snapshot.schema_version;
        self.logical_tick = snapshot.logical_tick;
        self.entries = snapshot.entries.clone();
        self.latest_by_asset = snapshot.latest_by_asset.clone();
        self.staged_entries = snapshot.staged_entries.clone();
        self.dirty_assets = snapshot.dirty_assets.clone();
    }

    pub fn reset(&mut self) {
        self.logical_tick = 0;
        self.entries.clear();
        self.latest_by_asset.clear();
        self.staged_entries.clear();
        self.dirty_assets.clear();
    }

    #[must_use]
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ASSET_COOK_CACHE_STATE_HASH_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.logical_tick.to_le_bytes());

        write_entries_hash(&mut hasher, &self.entries);

        let latest_len = u64::try_from(self.latest_by_asset.len()).unwrap_or(u64::MAX);
        hasher.update(&latest_len.to_le_bytes());
        for (asset_key, recipe_key) in &self.latest_by_asset {
            write_len_prefixed_str(&mut hasher, asset_key);
            hasher.update(recipe_key.as_bytes());
        }

        write_entries_hash(&mut hasher, &self.staged_entries);

        let dirty_len = u64::try_from(self.dirty_assets.len()).unwrap_or(u64::MAX);
        hasher.update(&dirty_len.to_le_bytes());
        for (asset_key, reason) in &self.dirty_assets {
            write_len_prefixed_str(&mut hasher, asset_key);
            hasher.update(&[reason.as_u8()]);
        }

        *hasher.finalize().as_bytes()
    }

    pub fn validate_integrity(&self) -> Result<(), AssetCookCacheError> {
        if self.schema_version != ASSET_COOK_CACHE_SCHEMA_VERSION {
            return Err(AssetCookCacheError::UnsupportedSchemaVersion {
                expected: ASSET_COOK_CACHE_SCHEMA_VERSION,
                found: self.schema_version,
            });
        }
        for (key, entry) in &self.entries {
            entry.validate()?;
            if *key != entry.recipe_key {
                return Err(AssetCookCacheError::IntegrityViolation {
                    detail: format!(
                        "entries map key {key} does not match entry recipe_key {}",
                        entry.recipe_key
                    ),
                });
            }
        }
        for (asset_key, recipe_key) in &self.latest_by_asset {
            if asset_key.is_empty() {
                return Err(AssetCookCacheError::EmptyAssetKey);
            }
            let Some(entry) = self.entries.get(recipe_key) else {
                return Err(AssetCookCacheError::IntegrityViolation {
                    detail: format!(
                        "latest_by_asset points `{asset_key}` to missing recipe {recipe_key}"
                    ),
                });
            };
            if entry.asset_key != *asset_key {
                return Err(AssetCookCacheError::IntegrityViolation {
                    detail: format!(
                        "latest_by_asset `{asset_key}` points to entry owned by `{}`",
                        entry.asset_key
                    ),
                });
            }
        }
        for (key, entry) in &self.staged_entries {
            entry.validate()?;
            if *key != entry.recipe_key {
                return Err(AssetCookCacheError::IntegrityViolation {
                    detail: format!(
                        "staged_entries map key {key} does not match entry recipe_key {}",
                        entry.recipe_key
                    ),
                });
            }
        }
        for (asset_key, reason) in &self.dirty_assets {
            if asset_key.is_empty() {
                return Err(AssetCookCacheError::EmptyAssetKey);
            }
            if !reason.is_dirty() {
                return Err(AssetCookCacheError::IntegrityViolation {
                    detail: format!("dirty_assets contains CacheHit for `{asset_key}`"),
                });
            }
        }
        Ok(())
    }

    pub fn to_ron_canonical(&self) -> Result<String, AssetCookCacheError> {
        let snapshot = self.snapshot();
        let rendered =
            ron::ser::to_string_pretty(&snapshot, canonical_ron_config()).map_err(|err| {
                AssetCookCacheError::Serialize {
                    detail: err.to_string(),
                }
            })?;
        let mut out = String::with_capacity(rendered.len() + 1);
        for ch in rendered.chars() {
            if ch != '\r' {
                out.push(ch);
            }
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, AssetCookCacheError> {
        check_payload_size(raw)?;
        let snapshot: AssetCookCacheSnapshot =
            ron::from_str(raw).map_err(|err| AssetCookCacheError::Deserialize {
                detail: err.to_string(),
            })?;
        Self::from_snapshot(snapshot)
    }

    #[must_use]
    pub fn to_json_canonical(&self) -> String {
        let snapshot = self.snapshot();
        let mut out = String::new();
        write_snapshot_json(&snapshot, &mut out);
        out.push('\n');
        out
    }

    pub fn from_json_str(raw: &str) -> Result<Self, AssetCookCacheError> {
        check_payload_size(raw)?;
        let mut parser = JsonParser::new(raw);
        let snapshot = parser.parse_snapshot()?;
        parser.finish()?;
        Self::from_snapshot(snapshot)
    }

    fn from_snapshot(snapshot: AssetCookCacheSnapshot) -> Result<Self, AssetCookCacheError> {
        let index = Self {
            schema_version: snapshot.schema_version,
            logical_tick: snapshot.logical_tick,
            entries: snapshot.entries,
            latest_by_asset: snapshot.latest_by_asset,
            staged_entries: snapshot.staged_entries,
            dirty_assets: snapshot.dirty_assets,
            pie_snapshot: None,
        };
        index.validate_integrity()?;
        Ok(index)
    }
}

impl PieParticipant for AssetCookCacheIndex {
    fn participant_name(&self) -> &'static str {
        "assets.asset_cook_cache"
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

fn canonical_ron_config() -> PrettyConfig {
    PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
}

fn check_payload_size(raw: &str) -> Result<(), AssetCookCacheError> {
    if raw.len() > MAX_ASSET_COOK_CACHE_PAYLOAD_BYTES {
        return Err(AssetCookCacheError::PayloadTooLarge {
            max_bytes: MAX_ASSET_COOK_CACHE_PAYLOAD_BYTES,
            actual_bytes: raw.len(),
        });
    }
    Ok(())
}

fn normalize_and_validate_inputs(
    inputs: &[CookAssetInput],
) -> Result<BTreeMap<String, CookAssetInput>, AssetCookCacheError> {
    let mut normalized: BTreeMap<String, CookAssetInput> = BTreeMap::new();
    for input in inputs {
        if input.asset_key.is_empty() {
            return Err(AssetCookCacheError::EmptyAssetKey);
        }
        if normalized.contains_key(&input.asset_key) {
            return Err(AssetCookCacheError::DuplicateAssetKey {
                asset_key: input.asset_key.clone(),
            });
        }
        let mut sorted_deps: BTreeSet<String> = BTreeSet::new();
        for dep in &input.dependencies {
            if dep.is_empty() {
                return Err(AssetCookCacheError::EmptyDependencyKey {
                    asset_key: input.asset_key.clone(),
                });
            }
            if dep == &input.asset_key {
                return Err(AssetCookCacheError::DependencyCycle {
                    cycle: vec![input.asset_key.clone(), input.asset_key.clone()],
                });
            }
            sorted_deps.insert(dep.clone());
        }
        normalized.insert(
            input.asset_key.clone(),
            CookAssetInput {
                asset_key: input.asset_key.clone(),
                source_blake3: input.source_blake3,
                settings_hash: input.settings_hash,
                cooker_version: input.cooker_version,
                dependencies: sorted_deps.into_iter().collect(),
            },
        );
    }

    for (asset_key, input) in &normalized {
        for dep in &input.dependencies {
            if !normalized.contains_key(dep) {
                return Err(AssetCookCacheError::MissingDependency {
                    asset_key: asset_key.clone(),
                    dependency: dep.clone(),
                });
            }
        }
    }

    Ok(normalized)
}

fn compute_topological_layers(
    normalized: &BTreeMap<String, CookAssetInput>,
) -> Result<Vec<Vec<String>>, AssetCookCacheError> {
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (asset_key, input) in normalized {
        in_degree.insert(asset_key.clone(), input.dependencies.len());
        dependents.entry(asset_key.clone()).or_default();
        for dep in &input.dependencies {
            dependents
                .entry(dep.clone())
                .or_default()
                .push(asset_key.clone());
        }
    }
    for list in dependents.values_mut() {
        list.sort();
    }

    let mut current_layer: BTreeSet<String> = in_degree
        .iter()
        .filter_map(|(key, &deg)| if deg == 0 { Some(key.clone()) } else { None })
        .collect();

    let mut layers: Vec<Vec<String>> = Vec::new();
    let mut visited_count: usize = 0;

    while !current_layer.is_empty() {
        let layer_vec: Vec<String> = current_layer.into_iter().collect();
        let mut next_layer: BTreeSet<String> = BTreeSet::new();
        for asset_key in &layer_vec {
            visited_count += 1;
            if let Some(children) = dependents.get(asset_key) {
                for child in children {
                    if let Some(deg) = in_degree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            next_layer.insert(child.clone());
                        }
                    }
                }
            }
        }
        layers.push(layer_vec);
        current_layer = next_layer;
    }

    if visited_count != normalized.len() {
        let cycle = find_deterministic_cycle(normalized);
        return Err(AssetCookCacheError::DependencyCycle { cycle });
    }

    Ok(layers)
}

fn find_deterministic_cycle(normalized: &BTreeMap<String, CookAssetInput>) -> Vec<String> {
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
    normalized: &'a BTreeMap<String, CookAssetInput>,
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

fn classify_invalidation(
    previous_entry: Option<&CookCacheEntry>,
    input: &CookAssetInput,
    current_dep_digests: &BTreeMap<String, CookRecipeKey>,
    current_recipe_key: CookRecipeKey,
) -> (
    CookInvalidationReason,
    Vec<CookInvalidationReason>,
    bool,
    Option<CookRecipeKey>,
) {
    let Some(prev) = previous_entry else {
        return (
            CookInvalidationReason::SourceChanged,
            vec![CookInvalidationReason::SourceChanged],
            true,
            None,
        );
    };

    if prev.recipe_key == current_recipe_key {
        return (
            CookInvalidationReason::CacheHit,
            vec![CookInvalidationReason::CacheHit],
            false,
            Some(prev.recipe_key),
        );
    }

    let mut reasons: Vec<CookInvalidationReason> = Vec::new();
    if prev.cooker_version != input.cooker_version {
        reasons.push(CookInvalidationReason::CookerUpgraded);
    }
    if prev.source_blake3 != input.source_blake3 {
        reasons.push(CookInvalidationReason::SourceChanged);
    }
    if prev.settings_hash != input.settings_hash {
        reasons.push(CookInvalidationReason::SettingsChanged);
    }
    if prev.dependency_digests != *current_dep_digests {
        reasons.push(CookInvalidationReason::TransitiveDepChanged);
    }

    let primary = reasons
        .first()
        .copied()
        .unwrap_or(CookInvalidationReason::SourceChanged);
    if reasons.is_empty() {
        reasons.push(primary);
    }
    (primary, reasons, false, Some(prev.recipe_key))
}

fn compute_cook_recipe_key_from_map(
    asset_key: &str,
    source_blake3: [u8; 32],
    settings_hash: [u8; 32],
    cooker_version: u32,
    sorted_deps: &BTreeMap<&str, CookRecipeKey>,
) -> CookRecipeKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COOK_RECIPE_KEY_HASH_DOMAIN);
    write_len_prefixed_str(&mut hasher, asset_key);
    hasher.update(&source_blake3);
    hasher.update(&settings_hash);
    hasher.update(&cooker_version.to_le_bytes());
    let dep_count = u64::try_from(sorted_deps.len()).unwrap_or(u64::MAX);
    hasher.update(&dep_count.to_le_bytes());
    for (dep_key, dep_recipe) in sorted_deps {
        write_len_prefixed_str(&mut hasher, dep_key);
        hasher.update(dep_recipe.as_bytes());
    }
    CookRecipeKey::from_bytes(*hasher.finalize().as_bytes())
}

fn compute_cook_recipe_key_from_owned_map(
    asset_key: &str,
    source_blake3: [u8; 32],
    settings_hash: [u8; 32],
    cooker_version: u32,
    sorted_deps: &BTreeMap<String, CookRecipeKey>,
) -> CookRecipeKey {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COOK_RECIPE_KEY_HASH_DOMAIN);
    write_len_prefixed_str(&mut hasher, asset_key);
    hasher.update(&source_blake3);
    hasher.update(&settings_hash);
    hasher.update(&cooker_version.to_le_bytes());
    let dep_count = u64::try_from(sorted_deps.len()).unwrap_or(u64::MAX);
    hasher.update(&dep_count.to_le_bytes());
    for (dep_key, dep_recipe) in sorted_deps {
        write_len_prefixed_str(&mut hasher, dep_key);
        hasher.update(dep_recipe.as_bytes());
    }
    CookRecipeKey::from_bytes(*hasher.finalize().as_bytes())
}

fn compute_cook_plan_hash(
    steps: &[CookBuildStep],
    cache_hits: &[String],
    resolved_recipe_keys: &BTreeMap<String, CookRecipeKey>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COOK_PLAN_HASH_DOMAIN);

    let step_len = u64::try_from(steps.len()).unwrap_or(u64::MAX);
    hasher.update(&step_len.to_le_bytes());
    for step in steps {
        write_len_prefixed_str(&mut hasher, &step.asset_key);
        hasher.update(step.recipe_key.as_bytes());
        hasher.update(&[step.reason.as_u8(), u8::from(step.is_new_asset)]);
        hasher.update(&step.topo_layer.to_le_bytes());
        let reasons_len = u64::try_from(step.all_reasons.len()).unwrap_or(u64::MAX);
        hasher.update(&reasons_len.to_le_bytes());
        for reason in &step.all_reasons {
            hasher.update(&[reason.as_u8()]);
        }
        let dep_len = u64::try_from(step.dependencies.len()).unwrap_or(u64::MAX);
        hasher.update(&dep_len.to_le_bytes());
        for dep in &step.dependencies {
            write_len_prefixed_str(&mut hasher, dep);
        }
    }

    let hit_len = u64::try_from(cache_hits.len()).unwrap_or(u64::MAX);
    hasher.update(&hit_len.to_le_bytes());
    for hit in cache_hits {
        write_len_prefixed_str(&mut hasher, hit);
    }

    let resolved_len = u64::try_from(resolved_recipe_keys.len()).unwrap_or(u64::MAX);
    hasher.update(&resolved_len.to_le_bytes());
    for (asset_key, recipe_key) in resolved_recipe_keys {
        write_len_prefixed_str(&mut hasher, asset_key);
        hasher.update(recipe_key.as_bytes());
    }

    *hasher.finalize().as_bytes()
}

fn compute_gc_plan_hash(
    evict_entries: &[CookGcCandidate],
    retained_recipe_keys: &[CookRecipeKey],
    protected_skipped_count: usize,
    total_bytes_before: u64,
    reclaimable_bytes: u64,
    total_bytes_after: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(COOK_GC_PLAN_HASH_DOMAIN);

    let evict_len = u64::try_from(evict_entries.len()).unwrap_or(u64::MAX);
    hasher.update(&evict_len.to_le_bytes());
    for candidate in evict_entries {
        hasher.update(candidate.recipe_key.as_bytes());
        write_len_prefixed_str(&mut hasher, &candidate.asset_key);
        hasher.update(&candidate.cooked_size_bytes.to_le_bytes());
        hasher.update(&candidate.last_used_tick.to_le_bytes());
        hasher.update(&[candidate.reason.as_u8()]);
    }

    let retained_len = u64::try_from(retained_recipe_keys.len()).unwrap_or(u64::MAX);
    hasher.update(&retained_len.to_le_bytes());
    for recipe_key in retained_recipe_keys {
        hasher.update(recipe_key.as_bytes());
    }

    let skipped_u64 = u64::try_from(protected_skipped_count).unwrap_or(u64::MAX);
    hasher.update(&skipped_u64.to_le_bytes());
    hasher.update(&total_bytes_before.to_le_bytes());
    hasher.update(&reclaimable_bytes.to_le_bytes());
    hasher.update(&total_bytes_after.to_le_bytes());

    *hasher.finalize().as_bytes()
}

fn write_entries_hash(hasher: &mut blake3::Hasher, map: &BTreeMap<CookRecipeKey, CookCacheEntry>) {
    let len = u64::try_from(map.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for (recipe_key, entry) in map {
        hasher.update(recipe_key.as_bytes());
        write_len_prefixed_str(hasher, &entry.asset_key);
        hasher.update(entry.recipe_key.as_bytes());
        hasher.update(&entry.source_blake3);
        hasher.update(&entry.settings_hash);
        hasher.update(&entry.cooker_version.to_le_bytes());
        let dep_len = u64::try_from(entry.dependency_digests.len()).unwrap_or(u64::MAX);
        hasher.update(&dep_len.to_le_bytes());
        for (dep_key, dep_recipe) in &entry.dependency_digests {
            write_len_prefixed_str(hasher, dep_key);
            hasher.update(dep_recipe.as_bytes());
        }
        hasher.update(&entry.cooked_payload_blake3);
        hasher.update(&entry.cooked_size_bytes.to_le_bytes());
        hasher.update(&entry.last_used_tick.to_le_bytes());
        hasher.update(&[u8::from(entry.pinned)]);
    }
}

fn write_len_prefixed_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    hasher.update(value.as_bytes());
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

fn decode_hex_32(raw: &str) -> Result<[u8; 32], AssetCookCacheError> {
    if raw.len() != 64 {
        return Err(AssetCookCacheError::InvalidHexDigest {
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

fn decode_hex_nibble(byte: u8) -> Result<u8, AssetCookCacheError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(AssetCookCacheError::InvalidHexDigest {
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

fn write_snapshot_json(snapshot: &AssetCookCacheSnapshot, out: &mut String) {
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
    out.push_str("\"entries\": ");
    write_entries_map_json(&snapshot.entries, out, 1);
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"latest_by_asset\": ");
    write_str_recipe_map_json(&snapshot.latest_by_asset, out, 1);
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"staged_entries\": ");
    write_entries_map_json(&snapshot.staged_entries, out, 1);
    out.push_str(",\n");

    push_indent(out, 1);
    out.push_str("\"dirty_assets\": ");
    write_dirty_map_json(&snapshot.dirty_assets, out, 1);
    out.push('\n');
    out.push('}');
}

fn write_entries_map_json(
    map: &BTreeMap<CookRecipeKey, CookCacheEntry>,
    out: &mut String,
    depth: usize,
) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (idx, (recipe_key, entry)) in map.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, &recipe_key.to_hex());
        out.push_str(": ");
        write_entry_json(entry, out, depth + 1);
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_entry_json(entry: &CookCacheEntry, out: &mut String, depth: usize) {
    out.push_str("{\n");
    push_indent(out, depth + 1);
    out.push_str("\"asset_key\": ");
    push_json_str(out, &entry.asset_key);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"recipe_key\": ");
    push_json_str(out, &entry.recipe_key.to_hex());
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"source_blake3\": ");
    push_json_str(out, &encode_hex_32(&entry.source_blake3));
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"settings_hash\": ");
    push_json_str(out, &encode_hex_32(&entry.settings_hash));
    out.push_str(",\n");

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"cooker_version\": {},\n", entry.cooker_version),
    );

    push_indent(out, depth + 1);
    out.push_str("\"dependency_digests\": ");
    write_str_recipe_map_json(&entry.dependency_digests, out, depth + 1);
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("\"cooked_payload_blake3\": ");
    push_json_str(out, &encode_hex_32(&entry.cooked_payload_blake3));
    out.push_str(",\n");

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"cooked_size_bytes\": {},\n", entry.cooked_size_bytes),
    );

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(
        out,
        format_args!("\"last_used_tick\": {},\n", entry.last_used_tick),
    );

    push_indent(out, depth + 1);
    let _ = fmt::Write::write_fmt(out, format_args!("\"pinned\": {}\n", entry.pinned));

    push_indent(out, depth);
    out.push('}');
}

fn write_str_recipe_map_json(
    map: &BTreeMap<String, CookRecipeKey>,
    out: &mut String,
    depth: usize,
) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (idx, (key, recipe_key)) in map.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, key);
        out.push_str(": ");
        push_json_str(out, &recipe_key.to_hex());
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_dirty_map_json(
    map: &BTreeMap<String, CookInvalidationReason>,
    out: &mut String,
    depth: usize,
) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (idx, (key, reason)) in map.iter().enumerate() {
        push_indent(out, depth + 1);
        push_json_str(out, key);
        out.push_str(": ");
        push_json_str(out, reason.as_str());
        if idx + 1 < map.len() {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, depth);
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

    fn err(&self, message: impl Into<String>) -> AssetCookCacheError {
        AssetCookCacheError::Deserialize {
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

    fn expect_byte(&mut self, expected: u8) -> Result<(), AssetCookCacheError> {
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

    fn finish(&mut self) -> Result<(), AssetCookCacheError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing characters after JSON document"));
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, AssetCookCacheError> {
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

    fn parse_hex_u16(&mut self) -> Result<u16, AssetCookCacheError> {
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

    fn parse_u64(&mut self) -> Result<u64, AssetCookCacheError> {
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

    fn parse_u32(&mut self) -> Result<u32, AssetCookCacheError> {
        let value = self.parse_u64()?;
        u32::try_from(value).map_err(|_| self.err(format!("u32 overflow: {value}")))
    }

    fn parse_bool(&mut self) -> Result<bool, AssetCookCacheError> {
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

    fn parse_snapshot(&mut self) -> Result<AssetCookCacheSnapshot, AssetCookCacheError> {
        self.expect_byte(b'{')?;
        let mut schema_version: Option<u32> = None;
        let mut logical_tick: Option<u64> = None;
        let mut entries: Option<BTreeMap<CookRecipeKey, CookCacheEntry>> = None;
        let mut latest_by_asset: Option<BTreeMap<String, CookRecipeKey>> = None;
        let mut staged_entries: Option<BTreeMap<CookRecipeKey, CookCacheEntry>> = None;
        let mut dirty_assets: Option<BTreeMap<String, CookInvalidationReason>> = None;

        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "schema_version" => schema_version = Some(self.parse_u32()?),
                    "logical_tick" => logical_tick = Some(self.parse_u64()?),
                    "entries" => entries = Some(self.parse_entries_map()?),
                    "latest_by_asset" => latest_by_asset = Some(self.parse_str_recipe_map()?),
                    "staged_entries" => staged_entries = Some(self.parse_entries_map()?),
                    "dirty_assets" => dirty_assets = Some(self.parse_dirty_map()?),
                    other => {
                        return Err(self.err(format!("unknown snapshot field `{other}`")));
                    }
                }
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in snapshot object")),
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(AssetCookCacheSnapshot {
            schema_version: schema_version
                .ok_or_else(|| self.err("missing field `schema_version`"))?,
            logical_tick: logical_tick.ok_or_else(|| self.err("missing field `logical_tick`"))?,
            entries: entries.ok_or_else(|| self.err("missing field `entries`"))?,
            latest_by_asset: latest_by_asset
                .ok_or_else(|| self.err("missing field `latest_by_asset`"))?,
            staged_entries: staged_entries
                .ok_or_else(|| self.err("missing field `staged_entries`"))?,
            dirty_assets: dirty_assets.ok_or_else(|| self.err("missing field `dirty_assets`"))?,
        })
    }

    fn parse_entries_map(
        &mut self,
    ) -> Result<BTreeMap<CookRecipeKey, CookCacheEntry>, AssetCookCacheError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() != Some(b'}') {
            loop {
                let key_str = self.parse_string()?;
                let key = CookRecipeKey::from_hex(&key_str)?;
                self.expect_byte(b':')?;
                let entry = self.parse_entry()?;
                map.insert(key, entry);
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in entries map")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(map)
    }

    fn parse_entry(&mut self) -> Result<CookCacheEntry, AssetCookCacheError> {
        self.expect_byte(b'{')?;
        let mut asset_key: Option<String> = None;
        let mut recipe_key: Option<CookRecipeKey> = None;
        let mut source_blake3: Option<[u8; 32]> = None;
        let mut settings_hash: Option<[u8; 32]> = None;
        let mut cooker_version: Option<u32> = None;
        let mut dependency_digests: Option<BTreeMap<String, CookRecipeKey>> = None;
        let mut cooked_payload_blake3: Option<[u8; 32]> = None;
        let mut cooked_size_bytes: Option<u64> = None;
        let mut last_used_tick: Option<u64> = None;
        let mut pinned: Option<bool> = None;

        if self.peek() != Some(b'}') {
            loop {
                let field = self.parse_string()?;
                self.expect_byte(b':')?;
                match field.as_str() {
                    "asset_key" => asset_key = Some(self.parse_string()?),
                    "recipe_key" => {
                        let raw = self.parse_string()?;
                        recipe_key = Some(CookRecipeKey::from_hex(&raw)?);
                    }
                    "source_blake3" => {
                        let raw = self.parse_string()?;
                        source_blake3 = Some(decode_hex_32(&raw)?);
                    }
                    "settings_hash" => {
                        let raw = self.parse_string()?;
                        settings_hash = Some(decode_hex_32(&raw)?);
                    }
                    "cooker_version" => cooker_version = Some(self.parse_u32()?),
                    "dependency_digests" => {
                        dependency_digests = Some(self.parse_str_recipe_map()?);
                    }
                    "cooked_payload_blake3" => {
                        let raw = self.parse_string()?;
                        cooked_payload_blake3 = Some(decode_hex_32(&raw)?);
                    }
                    "cooked_size_bytes" => cooked_size_bytes = Some(self.parse_u64()?),
                    "last_used_tick" => last_used_tick = Some(self.parse_u64()?),
                    "pinned" => pinned = Some(self.parse_bool()?),
                    other => return Err(self.err(format!("unknown entry field `{other}`"))),
                }
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in entry object")),
                }
            }
        }
        self.expect_byte(b'}')?;

        Ok(CookCacheEntry {
            asset_key: asset_key.ok_or_else(|| self.err("missing field `asset_key`"))?,
            recipe_key: recipe_key.ok_or_else(|| self.err("missing field `recipe_key`"))?,
            source_blake3: source_blake3
                .ok_or_else(|| self.err("missing field `source_blake3`"))?,
            settings_hash: settings_hash
                .ok_or_else(|| self.err("missing field `settings_hash`"))?,
            cooker_version: cooker_version
                .ok_or_else(|| self.err("missing field `cooker_version`"))?,
            dependency_digests: dependency_digests
                .ok_or_else(|| self.err("missing field `dependency_digests`"))?,
            cooked_payload_blake3: cooked_payload_blake3
                .ok_or_else(|| self.err("missing field `cooked_payload_blake3`"))?,
            cooked_size_bytes: cooked_size_bytes
                .ok_or_else(|| self.err("missing field `cooked_size_bytes`"))?,
            last_used_tick: last_used_tick
                .ok_or_else(|| self.err("missing field `last_used_tick`"))?,
            pinned: pinned.ok_or_else(|| self.err("missing field `pinned`"))?,
        })
    }

    fn parse_str_recipe_map(
        &mut self,
    ) -> Result<BTreeMap<String, CookRecipeKey>, AssetCookCacheError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() != Some(b'}') {
            loop {
                let key = self.parse_string()?;
                self.expect_byte(b':')?;
                let val_str = self.parse_string()?;
                let recipe = CookRecipeKey::from_hex(&val_str)?;
                map.insert(key, recipe);
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in string-recipe map")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(map)
    }

    fn parse_dirty_map(
        &mut self,
    ) -> Result<BTreeMap<String, CookInvalidationReason>, AssetCookCacheError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        if self.peek() != Some(b'}') {
            loop {
                let key = self.parse_string()?;
                self.expect_byte(b':')?;
                let reason_str = self.parse_string()?;
                let reason = CookInvalidationReason::from_str_name(&reason_str)?;
                map.insert(key, reason);
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                    }
                    Some(b'}') => break,
                    _ => return Err(self.err("expected ',' or '}' in dirty_assets map")),
                }
            }
        }
        self.expect_byte(b'}')?;
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use unbound_engine_core::PieParticipant;

    use super::{
        AssetCookCacheError, AssetCookCacheIndex, CookAssetInput, CookCacheEntry,
        CookGcCandidateReason, CookGcPolicy, CookInvalidationReason, CookRecipeKey,
    };

    fn make_entry(
        input: &CookAssetInput,
        dep_digests: BTreeMap<String, CookRecipeKey>,
        size: u64,
        tick: u64,
        pinned: bool,
    ) -> CookCacheEntry {
        let payload_hash = *blake3::hash(input.asset_key.as_bytes()).as_bytes();
        CookCacheEntry::from_input(input, dep_digests, payload_hash, size, tick, pinned)
    }

    #[test]
    fn cook_recipe_key_is_deterministic_and_order_independent_for_deps() {
        let src = *blake3::hash(b"mesh_v1").as_bytes();
        let cfg = *blake3::hash(b"import_cfg_v1").as_bytes();
        let dep_a = CookRecipeKey::from_bytes(*blake3::hash(b"dep_a").as_bytes());
        let dep_b = CookRecipeKey::from_bytes(*blake3::hash(b"dep_b").as_bytes());

        let k1 = CookRecipeKey::compute(
            "meshes/hero.glb",
            src,
            cfg,
            1,
            &[("a", dep_a), ("b", dep_b)],
        );
        let k2 = CookRecipeKey::compute(
            "meshes/hero.glb",
            src,
            cfg,
            1,
            &[("b", dep_b), ("a", dep_a)],
        );
        assert_eq!(k1, k2);

        let k_diff_ver = CookRecipeKey::compute(
            "meshes/hero.glb",
            src,
            cfg,
            2,
            &[("a", dep_a), ("b", dep_b)],
        );
        assert_ne!(k1, k_diff_ver);

        let hex = k1.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(CookRecipeKey::from_hex(&hex).expect("valid hex"), k1);
    }

    #[test]
    fn distinguishes_all_five_invalidation_reasons() {
        let mut index = AssetCookCacheIndex::new();
        let tex =
            CookAssetInput::from_source_bytes("textures/albedo.png", b"px_v1", b"bc7", 1, vec![]);
        let mat = CookAssetInput::from_source_bytes(
            "materials/hero.mat",
            b"mat_v1",
            b"pbr",
            1,
            vec!["textures/albedo.png".to_owned()],
        );
        let mesh = CookAssetInput::from_source_bytes(
            "meshes/hero.glb",
            b"mesh_v1",
            b"lod0",
            1,
            vec!["materials/hero.mat".to_owned()],
        );
        let audio =
            CookAssetInput::from_source_bytes("audio/hit.wav", b"wav_v1", b"pcm", 1, vec![]);

        let initial = index
            .plan_incremental_cook(&[mesh.clone(), mat.clone(), tex.clone(), audio.clone()])
            .expect("initial plan");
        assert_eq!(initial.dirty_count, 4);
        assert_eq!(initial.hit_count, 0);

        let tex_key = initial.resolved_recipe_keys["textures/albedo.png"];
        let mat_key = initial.resolved_recipe_keys["materials/hero.mat"];
        index
            .record_cooked(make_entry(&tex, BTreeMap::new(), 1024, 1, false))
            .expect("record tex");
        index
            .record_cooked(make_entry(
                &mat,
                BTreeMap::from([("textures/albedo.png".to_owned(), tex_key)]),
                256,
                1,
                false,
            ))
            .expect("record mat");
        index
            .record_cooked(make_entry(
                &mesh,
                BTreeMap::from([("materials/hero.mat".to_owned(), mat_key)]),
                2048,
                1,
                false,
            ))
            .expect("record mesh");
        index
            .record_cooked(make_entry(&audio, BTreeMap::new(), 512, 1, false))
            .expect("record audio");

        let hit_plan = index
            .evaluate_incremental_cook(&[tex.clone(), mat.clone(), mesh.clone(), audio.clone()])
            .expect("hit plan");
        assert_eq!(hit_plan.dirty_count, 0);
        assert_eq!(hit_plan.hit_count, 4);
        assert_eq!(
            hit_plan.evaluations["textures/albedo.png"].reason,
            CookInvalidationReason::CacheHit
        );

        let tex_src_changed =
            CookAssetInput::from_source_bytes("textures/albedo.png", b"px_v2", b"bc7", 1, vec![]);
        let audio_settings_changed =
            CookAssetInput::from_source_bytes("audio/hit.wav", b"wav_v1", b"ogg_q8", 1, vec![]);
        let plan_a = index
            .evaluate_incremental_cook(&[
                tex_src_changed,
                mat.clone(),
                mesh.clone(),
                audio_settings_changed,
            ])
            .expect("plan_a");
        assert_eq!(
            plan_a.evaluations["textures/albedo.png"].reason,
            CookInvalidationReason::SourceChanged
        );
        assert_eq!(
            plan_a.evaluations["materials/hero.mat"].reason,
            CookInvalidationReason::TransitiveDepChanged
        );
        assert_eq!(
            plan_a.evaluations["meshes/hero.glb"].reason,
            CookInvalidationReason::TransitiveDepChanged
        );
        assert_eq!(
            plan_a.evaluations["audio/hit.wav"].reason,
            CookInvalidationReason::SettingsChanged
        );

        let audio_cooker_upgraded =
            CookAssetInput::from_source_bytes("audio/hit.wav", b"wav_v1", b"pcm", 2, vec![]);
        let plan_b = index
            .evaluate_incremental_cook(&[tex, mat, mesh, audio_cooker_upgraded])
            .expect("plan_b");
        assert_eq!(
            plan_b.evaluations["audio/hit.wav"].reason,
            CookInvalidationReason::CookerUpgraded
        );
        assert_eq!(
            plan_b.evaluations["meshes/hero.glb"].reason,
            CookInvalidationReason::CacheHit
        );
    }

    #[test]
    fn detects_dependency_cycles_without_panic() {
        let index = AssetCookCacheIndex::new();
        let a = CookAssetInput::from_source_bytes("a", b"1", b"s", 1, vec!["b".to_owned()]);
        let b = CookAssetInput::from_source_bytes("b", b"2", b"s", 1, vec!["c".to_owned()]);
        let c = CookAssetInput::from_source_bytes("c", b"3", b"s", 1, vec!["a".to_owned()]);

        let err = index
            .evaluate_incremental_cook(&[c, a, b])
            .expect_err("must detect cycle");
        match err {
            AssetCookCacheError::DependencyCycle { cycle } => {
                assert_eq!(cycle, vec!["a", "b", "c", "a"]);
            }
            other => panic!("expected DependencyCycle, got {other:?}"),
        }
    }

    #[test]
    fn pie_participant_leaves_zero_residue_after_restore() {
        let mut index = AssetCookCacheIndex::new();
        index.set_logical_tick(10);
        let base = CookAssetInput::from_source_bytes("textures/base.png", b"v1", b"s", 1, vec![]);
        index
            .record_cooked(make_entry(&base, BTreeMap::new(), 512, 10, true))
            .expect("record base");

        let baseline_hash = PieParticipant::state_hash(&index);
        index.capture_pie_snapshot();

        index.set_logical_tick(25);
        let transient =
            CookAssetInput::from_source_bytes("textures/pie_tmp.png", b"tmp", b"s", 1, vec![]);
        index
            .stage_cooked(make_entry(&transient, BTreeMap::new(), 256, 25, false))
            .expect("stage transient");
        index
            .mark_dirty("textures/base.png", CookInvalidationReason::SourceChanged)
            .expect("mark dirty");
        assert_ne!(PieParticipant::state_hash(&index), baseline_hash);
        assert_eq!(index.staged_count(), 1);
        assert_eq!(index.dirty_count(), 1);

        index.reset_pie_state();
        assert_eq!(index.entry_count(), 0);
        assert_eq!(index.staged_count(), 0);
        assert_eq!(index.dirty_count(), 0);

        index.restore_pie_snapshot();
        assert_eq!(PieParticipant::state_hash(&index), baseline_hash);
        assert_eq!(index.logical_tick(), 10);
        assert_eq!(index.entry_count(), 1);
        assert_eq!(index.staged_count(), 0);
        assert_eq!(index.dirty_count(), 0);
    }

    #[test]
    fn gc_plan_respects_protection_and_budget() {
        let mut index = AssetCookCacheIndex::new();
        let active_v1 = CookAssetInput::from_source_bytes("a.png", b"v1", b"s", 1, vec![]);
        let active_v2 = CookAssetInput::from_source_bytes("a.png", b"v2", b"s", 1, vec![]);
        let orphan_old = CookAssetInput::from_source_bytes("old.png", b"o1", b"s", 1, vec![]);
        let orphan_pinned = CookAssetInput::from_source_bytes("pin.png", b"p1", b"s", 1, vec![]);

        let e_v1 = make_entry(&active_v1, BTreeMap::new(), 1000, 1, false);
        let e_v2 = make_entry(&active_v2, BTreeMap::new(), 1000, 10, false);
        let e_old = make_entry(&orphan_old, BTreeMap::new(), 500, 2, false);
        let e_pin = make_entry(&orphan_pinned, BTreeMap::new(), 500, 2, true);

        let active_key = e_v2.recipe_key;
        index.record_cooked(e_v1).expect("v1");
        index.record_cooked(e_v2).expect("v2");
        index.record_cooked(e_old).expect("old");
        index.record_cooked(e_pin).expect("pin");

        let active = BTreeMap::from([("a.png".to_owned(), active_key)]);
        let policy = CookGcPolicy::new(5, 1, Some(1500));
        let gc = index.plan_gc(&active, 20, &policy);

        assert_eq!(gc.protected_skipped_count, 1);
        assert_eq!(gc.reclaimable_bytes, 1500);
        assert_eq!(gc.total_bytes_after, 1500);
        assert!(
            gc.evict_entries
                .iter()
                .any(|c| c.asset_key == "old.png" && c.reason == CookGcCandidateReason::OrphanAsset)
        );
        assert!(
            gc.evict_entries
                .iter()
                .any(|c| c.asset_key == "a.png"
                    && c.reason == CookGcCandidateReason::SupersededRecipe)
        );
    }
}
