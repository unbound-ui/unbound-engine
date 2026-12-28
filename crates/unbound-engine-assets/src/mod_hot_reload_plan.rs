use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::mod_manifest::{ModId, ModSemVer};
use crate::mod_overlay_diff::ModOverlaySnapshot;
use crate::mod_resolver::{ModLoadPlan, ModLoadPlanEntry};
use crate::uid::normalize_asset_path;

pub const MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION: u32 = 1;
pub const MOD_HOT_RELOAD_PLAN_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-plan:v1\0";
pub const MOD_HOT_RELOAD_CHECKPOINT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-assets:mod-hot-reload-checkpoint:v1\0";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModChangeEventKind {
    AssetFileChanged,
    ConfigPatchChanged,
    ManifestTopologyChanged,
}

impl ModChangeEventKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AssetFileChanged => "asset_file_changed",
            Self::ConfigPatchChanged => "config_patch_changed",
            Self::ManifestTopologyChanged => "manifest_topology_changed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::AssetFileChanged => 0,
            Self::ConfigPatchChanged => 1,
            Self::ManifestTopologyChanged => 2,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ModChangeEvent {
    pub mod_id: ModId,
    pub kind: ModChangeEventKind,
    pub virtual_path: Option<String>,
    pub config_key_path: Option<String>,
    pub new_content_blake3: Option<String>,
    pub reason: Option<String>,
}

impl ModChangeEvent {
    #[must_use]
    pub fn asset_file(mod_id: ModId, virtual_path: impl Into<String>) -> Self {
        let raw = virtual_path.into();
        let normalized = normalize_event_path(&raw);
        Self {
            mod_id,
            kind: ModChangeEventKind::AssetFileChanged,
            virtual_path: Some(normalized),
            config_key_path: None,
            new_content_blake3: None,
            reason: None,
        }
    }

    #[must_use]
    pub fn config_patch(
        mod_id: ModId,
        virtual_path: Option<String>,
        config_key_path: impl Into<String>,
    ) -> Self {
        Self {
            mod_id,
            kind: ModChangeEventKind::ConfigPatchChanged,
            virtual_path: virtual_path.map(|path| normalize_event_path(&path)),
            config_key_path: Some(config_key_path.into()),
            new_content_blake3: None,
            reason: None,
        }
    }

    #[must_use]
    pub fn manifest_topology(mod_id: ModId, reason: impl Into<String>) -> Self {
        Self {
            mod_id,
            kind: ModChangeEventKind::ManifestTopologyChanged,
            virtual_path: None,
            config_key_path: None,
            new_content_blake3: None,
            reason: Some(reason.into()),
        }
    }

    #[must_use]
    pub fn with_content_blake3(mut self, digest: impl Into<String>) -> Self {
        self.new_content_blake3 = Some(digest.into());
        self
    }

    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    #[must_use]
    pub fn with_virtual_path(mut self, path: impl Into<String>) -> Self {
        let raw = path.into();
        self.virtual_path = Some(normalize_event_path(&raw));
        self
    }

    fn normalized(&self) -> Self {
        Self {
            mod_id: self.mod_id.clone(),
            kind: self.kind,
            virtual_path: self
                .virtual_path
                .as_deref()
                .map(normalize_event_path)
                .filter(|path| !path.is_empty()),
            config_key_path: self
                .config_key_path
                .as_deref()
                .map(str::trim)
                .filter(|key| !key.is_empty())
                .map(str::to_owned),
            new_content_blake3: self
                .new_content_blake3
                .as_deref()
                .map(str::trim)
                .filter(|digest| !digest.is_empty())
                .map(str::to_owned),
            reason: self
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|reason| !reason.is_empty())
                .map(str::to_owned),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadStrategy {
    HotSwap,
    CascadeReload,
    ColdRestartRequired,
}

impl ModHotReloadStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotSwap => "hot_swap",
            Self::CascadeReload => "cascade_reload",
            Self::ColdRestartRequired => "cold_restart_required",
        }
    }

    #[must_use]
    pub const fn is_hot_reloadable(self) -> bool {
        !matches!(self, Self::ColdRestartRequired)
    }

    #[must_use]
    pub const fn requires_cold_restart(self) -> bool {
        matches!(self, Self::ColdRestartRequired)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::HotSwap => 0,
            Self::CascadeReload => 1,
            Self::ColdRestartRequired => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModImpactKind {
    Direct,
    TransitiveDependent,
}

impl ModImpactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::TransitiveDependent => "transitive_dependent",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Direct => 0,
            Self::TransitiveDependent => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedModRecord {
    pub mod_id: ModId,
    pub version: Option<ModSemVer>,
    pub load_index: Option<usize>,
    pub depth: usize,
    pub impact_kind: ModImpactKind,
    pub triggered_by: Vec<ModId>,
    pub event_kinds: Vec<ModChangeEventKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssetInvalidationReason {
    DirectAssetChange,
    ConfigPatchCascade,
    UpstreamModCascade,
    TopologyChangeInvalidation,
}

impl AssetInvalidationReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectAssetChange => "direct_asset_change",
            Self::ConfigPatchCascade => "config_patch_cascade",
            Self::UpstreamModCascade => "upstream_mod_cascade",
            Self::TopologyChangeInvalidation => "topology_change_invalidation",
        }
    }

    const fn severity_rank(self) -> u8 {
        match self {
            Self::UpstreamModCascade => 1,
            Self::ConfigPatchCascade => 2,
            Self::DirectAssetChange => 3,
            Self::TopologyChangeInvalidation => 4,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::DirectAssetChange => 0,
            Self::ConfigPatchCascade => 1,
            Self::UpstreamModCascade => 2,
            Self::TopologyChangeInvalidation => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationAssetEntry {
    pub path: String,
    pub owner_mod_id: Option<ModId>,
    pub owner_mount_id: Option<String>,
    pub reason: AssetInvalidationReason,
    pub dependency_depth: usize,
    pub previous_content_blake3: Option<String>,
    pub previous_byte_len: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ShadowedModChangeEvent {
    pub mod_id: ModId,
    pub path: String,
    pub winning_mount_id: String,
    pub winning_mod_id: Option<ModId>,
    pub winning_priority: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ColdRestartReason {
    pub mod_id: ModId,
    pub kind: ModChangeEventKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackAssetBaseline {
    pub path: String,
    pub mount_id: String,
    pub mod_id: Option<ModId>,
    pub content_blake3: String,
    pub byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackCheckpointSummary {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub baseline_load_plan_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub baseline_overlay_digest_blake3: [u8; 32],
    pub guarded_mods: Vec<ModId>,
    pub asset_baselines: Vec<RollbackAssetBaseline>,
    pub newly_added_paths: Vec<String>,
    #[serde(with = "hex32_serde")]
    pub checkpoint_digest_blake3: [u8; 32],
}

impl RollbackCheckpointSummary {
    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_HOT_RELOAD_CHECKPOINT_DIGEST_DOMAIN);
        encode_checkpoint_body(out, self);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn checkpoint_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.checkpoint_digest_blake3, &mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPlanOptions {
    pub cascade_on_config_patch: bool,
    pub propagate_ordered_after: bool,
    pub skip_shadowed_asset_invalidation: bool,
    pub cold_restart_on_unknown_mod: bool,
}

impl Default for ModHotReloadPlanOptions {
    fn default() -> Self {
        Self {
            cascade_on_config_patch: true,
            propagate_ordered_after: false,
            skip_shadowed_asset_invalidation: true,
            cold_restart_on_unknown_mod: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModHotReloadPlan {
    pub schema_version: u32,
    pub strategy: ModHotReloadStrategy,
    pub normalized_events: Vec<ModChangeEvent>,
    pub affected_mods: Vec<AffectedModRecord>,
    pub invalidation_assets: Vec<InvalidationAssetEntry>,
    pub shadowed_events: Vec<ShadowedModChangeEvent>,
    pub cold_restart_reasons: Vec<ColdRestartReason>,
    pub rollback_checkpoint: RollbackCheckpointSummary,
    #[serde(with = "hex32_serde")]
    pub plan_digest_blake3: [u8; 32],
}

impl ModHotReloadPlan {
    #[must_use]
    pub const fn is_hot_reloadable(&self) -> bool {
        self.strategy.is_hot_reloadable()
    }

    #[must_use]
    pub const fn requires_cold_restart(&self) -> bool {
        self.strategy.requires_cold_restart()
    }

    #[must_use]
    pub fn has_invalidations(&self) -> bool {
        !self.invalidation_assets.is_empty()
    }

    #[must_use]
    pub fn affected_mod_ids(&self) -> Vec<ModId> {
        self.affected_mods
            .iter()
            .map(|record| record.mod_id.clone())
            .collect()
    }

    #[must_use]
    pub fn invalidation_paths(&self) -> Vec<&str> {
        self.invalidation_assets
            .iter()
            .map(|entry| entry.path.as_str())
            .collect()
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_HOT_RELOAD_PLAN_DIGEST_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.push(self.strategy.tag());

        out.extend_from_slice(&(self.normalized_events.len() as u64).to_le_bytes());
        for event in &self.normalized_events {
            encode_change_event(out, event);
        }

        out.extend_from_slice(&(self.affected_mods.len() as u64).to_le_bytes());
        for record in &self.affected_mods {
            encode_affected_mod(out, record);
        }

        out.extend_from_slice(&(self.invalidation_assets.len() as u64).to_le_bytes());
        for asset in &self.invalidation_assets {
            encode_invalidation_asset(out, asset);
        }

        out.extend_from_slice(&(self.shadowed_events.len() as u64).to_le_bytes());
        for shadowed in &self.shadowed_events {
            write_len_prefixed_str(out, shadowed.mod_id.as_str());
            write_len_prefixed_str(out, &shadowed.path);
            write_len_prefixed_str(out, &shadowed.winning_mount_id);
            encode_opt_mod_id(out, shadowed.winning_mod_id.as_ref());
            out.extend_from_slice(&shadowed.winning_priority.to_le_bytes());
        }

        out.extend_from_slice(&(self.cold_restart_reasons.len() as u64).to_le_bytes());
        for reason in &self.cold_restart_reasons {
            write_len_prefixed_str(out, reason.mod_id.as_str());
            out.push(reason.kind.tag());
            write_len_prefixed_str(out, &reason.message);
        }

        encode_checkpoint_body(out, &self.rollback_checkpoint);
        out.extend_from_slice(&self.rollback_checkpoint.checkpoint_digest_blake3);
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn plan_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.plan_digest_blake3, &mut out);
        out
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
}

#[must_use]
pub fn plan_mod_hot_reload(
    load_plan: &ModLoadPlan,
    overlay_snapshot: &ModOverlaySnapshot,
    events: &[ModChangeEvent],
) -> ModHotReloadPlan {
    plan_mod_hot_reload_with_options(
        load_plan,
        overlay_snapshot,
        events,
        &ModHotReloadPlanOptions::default(),
    )
}

#[must_use]
pub fn plan_mod_hot_reload_with_options(
    load_plan: &ModLoadPlan,
    overlay_snapshot: &ModOverlaySnapshot,
    events: &[ModChangeEvent],
    options: &ModHotReloadPlanOptions,
) -> ModHotReloadPlan {
    let normalized_set: BTreeSet<ModChangeEvent> =
        events.iter().map(ModChangeEvent::normalized).collect();
    let normalized_events: Vec<ModChangeEvent> = normalized_set.into_iter().collect();

    let mut entry_by_id: BTreeMap<&ModId, &ModLoadPlanEntry> = BTreeMap::new();
    let mut dependents: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    for entry in &load_plan.entries {
        entry_by_id.insert(&entry.id, entry);
        for dep in &entry.depends_on {
            dependents
                .entry(dep.clone())
                .or_default()
                .insert(entry.id.clone());
        }
        if options.propagate_ordered_after {
            for dep in &entry.ordered_after {
                dependents
                    .entry(dep.clone())
                    .or_default()
                    .insert(entry.id.clone());
            }
        }
    }

    let mut direct_event_kinds: BTreeMap<ModId, BTreeSet<ModChangeEventKind>> = BTreeMap::new();
    let mut active_events: Vec<&ModChangeEvent> = Vec::new();
    let mut shadowed_set: BTreeSet<ShadowedModChangeEvent> = BTreeSet::new();
    let mut cold_restart_set: BTreeSet<ColdRestartReason> = BTreeSet::new();

    for event in &normalized_events {
        let mod_known = entry_by_id.contains_key(&event.mod_id);
        if !mod_known && options.cold_restart_on_unknown_mod {
            cold_restart_set.insert(ColdRestartReason {
                mod_id: event.mod_id.clone(),
                kind: event.kind,
                message: format!(
                    "mod `{}` is not present in the active load plan; cold restart required",
                    event.mod_id
                ),
            });
        }

        if event.kind == ModChangeEventKind::ManifestTopologyChanged {
            let detail = event
                .reason
                .as_deref()
                .unwrap_or("manifest version or dependency topology changed");
            cold_restart_set.insert(ColdRestartReason {
                mod_id: event.mod_id.clone(),
                kind: event.kind,
                message: detail.to_owned(),
            });
        }

        if event.kind == ModChangeEventKind::AssetFileChanged
            && options.skip_shadowed_asset_invalidation
            && let Some(path) = event.virtual_path.as_deref()
            && let Some(ownership) = overlay_snapshot.ownership_for(path)
            && ownership.winner.mod_id.as_ref() != Some(&event.mod_id)
        {
            shadowed_set.insert(ShadowedModChangeEvent {
                mod_id: event.mod_id.clone(),
                path: path.to_owned(),
                winning_mount_id: ownership.winner.mount_id.clone(),
                winning_mod_id: ownership.winner.mod_id.clone(),
                winning_priority: ownership.winner.priority,
            });
            continue;
        }

        direct_event_kinds
            .entry(event.mod_id.clone())
            .or_default()
            .insert(event.kind);
        active_events.push(event);
    }

    let direct_mods: BTreeSet<ModId> = direct_event_kinds.keys().cloned().collect();
    let mut depth_by_mod: BTreeMap<ModId, usize> = BTreeMap::new();
    let mut triggered_by_map: BTreeMap<ModId, BTreeSet<ModId>> = BTreeMap::new();
    let mut queue: VecDeque<ModId> = VecDeque::new();

    for mod_id in &direct_mods {
        depth_by_mod.insert(mod_id.clone(), 0);
        queue.push_back(mod_id.clone());
    }

    while let Some(current) = queue.pop_front() {
        let current_depth = depth_by_mod.get(&current).copied().unwrap_or(0);
        if let Some(children) = dependents.get(&current) {
            for child in children {
                triggered_by_map
                    .entry(child.clone())
                    .or_default()
                    .insert(current.clone());
                let next_depth = current_depth + 1;
                match depth_by_mod.get(child).copied() {
                    None => {
                        depth_by_mod.insert(child.clone(), next_depth);
                        queue.push_back(child.clone());
                    }
                    Some(existing_depth) if next_depth < existing_depth => {
                        depth_by_mod.insert(child.clone(), next_depth);
                        queue.push_back(child.clone());
                    }
                    Some(_) => {}
                }
            }
        }
    }

    let mut affected_mods: Vec<AffectedModRecord> = depth_by_mod
        .iter()
        .map(|(mod_id, &depth)| {
            let entry = entry_by_id.get(mod_id).copied();
            let impact_kind = if direct_mods.contains(mod_id) {
                ModImpactKind::Direct
            } else {
                ModImpactKind::TransitiveDependent
            };
            let triggered_by = triggered_by_map
                .get(mod_id)
                .map(|set| set.iter().cloned().collect())
                .unwrap_or_default();
            let event_kinds = direct_event_kinds
                .get(mod_id)
                .map(|set| set.iter().copied().collect())
                .unwrap_or_default();
            AffectedModRecord {
                mod_id: mod_id.clone(),
                version: entry.map(|item| item.version.clone()),
                load_index: entry.map(|item| item.index),
                depth,
                impact_kind,
                triggered_by,
                event_kinds,
            }
        })
        .collect();

    affected_mods.sort_by(|left, right| {
        left.load_index
            .unwrap_or(usize::MAX)
            .cmp(&right.load_index.unwrap_or(usize::MAX))
            .then_with(|| left.depth.cmp(&right.depth))
            .then_with(|| left.mod_id.cmp(&right.mod_id))
    });

    let mut owned_paths_by_mod: BTreeMap<ModId, Vec<&str>> = BTreeMap::new();
    for (path, ownership) in &overlay_snapshot.assets {
        if let Some(owner_mod) = &ownership.winner.mod_id {
            owned_paths_by_mod
                .entry(owner_mod.clone())
                .or_default()
                .push(path.as_str());
        }
    }

    let mut invalidation_map: BTreeMap<String, InvalidationAssetEntry> = BTreeMap::new();
    let mut has_active_config_patch = false;

    for event in &active_events {
        match event.kind {
            ModChangeEventKind::AssetFileChanged => {
                if let Some(path) = event.virtual_path.as_deref() {
                    record_invalidation(
                        &mut invalidation_map,
                        overlay_snapshot,
                        path,
                        Some(&event.mod_id),
                        AssetInvalidationReason::DirectAssetChange,
                        0,
                    );
                }
            }
            ModChangeEventKind::ConfigPatchChanged => {
                has_active_config_patch = true;
                if let Some(path) = event.virtual_path.as_deref() {
                    record_invalidation(
                        &mut invalidation_map,
                        overlay_snapshot,
                        path,
                        Some(&event.mod_id),
                        AssetInvalidationReason::ConfigPatchCascade,
                        0,
                    );
                }
                if options.cascade_on_config_patch
                    && let Some(paths) = owned_paths_by_mod.get(&event.mod_id)
                {
                    for &path in paths {
                        record_invalidation(
                            &mut invalidation_map,
                            overlay_snapshot,
                            path,
                            Some(&event.mod_id),
                            AssetInvalidationReason::ConfigPatchCascade,
                            0,
                        );
                    }
                }
            }
            ModChangeEventKind::ManifestTopologyChanged => {
                if let Some(path) = event.virtual_path.as_deref() {
                    record_invalidation(
                        &mut invalidation_map,
                        overlay_snapshot,
                        path,
                        Some(&event.mod_id),
                        AssetInvalidationReason::TopologyChangeInvalidation,
                        0,
                    );
                }
                if let Some(paths) = owned_paths_by_mod.get(&event.mod_id) {
                    for &path in paths {
                        record_invalidation(
                            &mut invalidation_map,
                            overlay_snapshot,
                            path,
                            Some(&event.mod_id),
                            AssetInvalidationReason::TopologyChangeInvalidation,
                            0,
                        );
                    }
                }
            }
        }
    }

    for record in &affected_mods {
        if record.impact_kind == ModImpactKind::TransitiveDependent
            && let Some(paths) = owned_paths_by_mod.get(&record.mod_id)
        {
            for &path in paths {
                record_invalidation(
                    &mut invalidation_map,
                    overlay_snapshot,
                    path,
                    Some(&record.mod_id),
                    AssetInvalidationReason::UpstreamModCascade,
                    record.depth,
                );
            }
        }
    }

    let mut invalidation_assets: Vec<InvalidationAssetEntry> =
        invalidation_map.into_values().collect();
    invalidation_assets.sort_by(|left, right| {
        left.dependency_depth
            .cmp(&right.dependency_depth)
            .then_with(|| left.path.cmp(&right.path))
    });

    let cold_restart_reasons: Vec<ColdRestartReason> = cold_restart_set.into_iter().collect();
    let shadowed_events: Vec<ShadowedModChangeEvent> = shadowed_set.into_iter().collect();

    let has_transitive_mod = affected_mods
        .iter()
        .any(|record| record.impact_kind == ModImpactKind::TransitiveDependent);
    let has_cascade_invalidation = invalidation_assets.iter().any(|entry| {
        matches!(
            entry.reason,
            AssetInvalidationReason::ConfigPatchCascade
                | AssetInvalidationReason::UpstreamModCascade
                | AssetInvalidationReason::TopologyChangeInvalidation
        )
    });

    let strategy = if !cold_restart_reasons.is_empty() {
        ModHotReloadStrategy::ColdRestartRequired
    } else if has_transitive_mod
        || (has_active_config_patch && options.cascade_on_config_patch)
        || has_cascade_invalidation
    {
        ModHotReloadStrategy::CascadeReload
    } else {
        ModHotReloadStrategy::HotSwap
    };

    let guarded_mods: Vec<ModId> = affected_mods
        .iter()
        .map(|record| record.mod_id.clone())
        .collect();
    let mut asset_baselines: Vec<RollbackAssetBaseline> = Vec::new();
    let mut newly_added_set: BTreeSet<String> = BTreeSet::new();

    for entry in &invalidation_assets {
        if let Some(ownership) = overlay_snapshot.ownership_for(&entry.path) {
            asset_baselines.push(RollbackAssetBaseline {
                path: entry.path.clone(),
                mount_id: ownership.winner.mount_id.clone(),
                mod_id: ownership.winner.mod_id.clone(),
                content_blake3: ownership.winning_content_blake3.clone(),
                byte_len: ownership.winning_byte_len,
            });
        } else {
            newly_added_set.insert(entry.path.clone());
        }
    }
    asset_baselines.sort_by(|left, right| left.path.cmp(&right.path));
    let newly_added_paths: Vec<String> = newly_added_set.into_iter().collect();

    let mut rollback_checkpoint = RollbackCheckpointSummary {
        schema_version: MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION,
        baseline_load_plan_digest_blake3: load_plan.plan_digest_blake3,
        baseline_overlay_digest_blake3: overlay_snapshot.audit_digest_blake3,
        guarded_mods,
        asset_baselines,
        newly_added_paths,
        checkpoint_digest_blake3: [0_u8; 32],
    };

    let mut scratch = Vec::with_capacity(512);
    rollback_checkpoint.checkpoint_digest_blake3 =
        rollback_checkpoint.compute_digest_blake3_into(&mut scratch);

    let mut plan = ModHotReloadPlan {
        schema_version: MOD_HOT_RELOAD_PLAN_SCHEMA_VERSION,
        strategy,
        normalized_events,
        affected_mods,
        invalidation_assets,
        shadowed_events,
        cold_restart_reasons,
        rollback_checkpoint,
        plan_digest_blake3: [0_u8; 32],
    };
    plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
    plan
}

fn record_invalidation(
    invalidation_map: &mut BTreeMap<String, InvalidationAssetEntry>,
    overlay_snapshot: &ModOverlaySnapshot,
    path: &str,
    fallback_mod_id: Option<&ModId>,
    reason: AssetInvalidationReason,
    dependency_depth: usize,
) {
    let ownership = overlay_snapshot.ownership_for(path);
    let candidate = InvalidationAssetEntry {
        path: path.to_owned(),
        owner_mod_id: ownership
            .and_then(|item| item.winner.mod_id.clone())
            .or_else(|| fallback_mod_id.cloned()),
        owner_mount_id: ownership
            .map(|item| item.winner.mount_id.clone())
            .or_else(|| fallback_mod_id.map(ModId::mount_id)),
        reason,
        dependency_depth,
        previous_content_blake3: ownership.map(|item| item.winning_content_blake3.clone()),
        previous_byte_len: ownership.map(|item| item.winning_byte_len),
    };

    match invalidation_map.get_mut(path) {
        Some(existing) => {
            if candidate.reason.severity_rank() > existing.reason.severity_rank() {
                existing.reason = candidate.reason;
            }
            if candidate.dependency_depth < existing.dependency_depth {
                existing.dependency_depth = candidate.dependency_depth;
            }
        }
        None => {
            invalidation_map.insert(path.to_owned(), candidate);
        }
    }
}

fn normalize_event_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    normalize_asset_path(trimmed).unwrap_or_else(|_| trimmed.replace('\\', "/"))
}

fn encode_change_event(out: &mut Vec<u8>, event: &ModChangeEvent) {
    write_len_prefixed_str(out, event.mod_id.as_str());
    out.push(event.kind.tag());
    encode_opt_str(out, event.virtual_path.as_deref());
    encode_opt_str(out, event.config_key_path.as_deref());
    encode_opt_str(out, event.new_content_blake3.as_deref());
    encode_opt_str(out, event.reason.as_deref());
}

fn encode_affected_mod(out: &mut Vec<u8>, record: &AffectedModRecord) {
    write_len_prefixed_str(out, record.mod_id.as_str());
    encode_opt_semver(out, record.version.as_ref());
    encode_opt_u64(out, record.load_index.map(|value| value as u64));
    out.extend_from_slice(&(record.depth as u64).to_le_bytes());
    out.push(record.impact_kind.tag());
    out.extend_from_slice(&(record.triggered_by.len() as u64).to_le_bytes());
    for trigger in &record.triggered_by {
        write_len_prefixed_str(out, trigger.as_str());
    }
    out.extend_from_slice(&(record.event_kinds.len() as u64).to_le_bytes());
    for kind in &record.event_kinds {
        out.push(kind.tag());
    }
}

fn encode_invalidation_asset(out: &mut Vec<u8>, asset: &InvalidationAssetEntry) {
    write_len_prefixed_str(out, &asset.path);
    encode_opt_mod_id(out, asset.owner_mod_id.as_ref());
    encode_opt_str(out, asset.owner_mount_id.as_deref());
    out.push(asset.reason.tag());
    out.extend_from_slice(&(asset.dependency_depth as u64).to_le_bytes());
    encode_opt_str(out, asset.previous_content_blake3.as_deref());
    encode_opt_u64(out, asset.previous_byte_len);
}

fn encode_checkpoint_body(out: &mut Vec<u8>, checkpoint: &RollbackCheckpointSummary) {
    out.extend_from_slice(&checkpoint.schema_version.to_le_bytes());
    out.extend_from_slice(&checkpoint.baseline_load_plan_digest_blake3);
    out.extend_from_slice(&checkpoint.baseline_overlay_digest_blake3);

    out.extend_from_slice(&(checkpoint.guarded_mods.len() as u64).to_le_bytes());
    for mod_id in &checkpoint.guarded_mods {
        write_len_prefixed_str(out, mod_id.as_str());
    }

    out.extend_from_slice(&(checkpoint.asset_baselines.len() as u64).to_le_bytes());
    for baseline in &checkpoint.asset_baselines {
        write_len_prefixed_str(out, &baseline.path);
        write_len_prefixed_str(out, &baseline.mount_id);
        encode_opt_mod_id(out, baseline.mod_id.as_ref());
        write_len_prefixed_str(out, &baseline.content_blake3);
        out.extend_from_slice(&baseline.byte_len.to_le_bytes());
    }

    out.extend_from_slice(&(checkpoint.newly_added_paths.len() as u64).to_le_bytes());
    for path in &checkpoint.newly_added_paths {
        write_len_prefixed_str(out, path);
    }
}

fn encode_opt_mod_id(out: &mut Vec<u8>, value: Option<&ModId>) {
    encode_opt_str(out, value.map(ModId::as_str));
}

fn encode_opt_semver(out: &mut Vec<u8>, value: Option<&ModSemVer>) {
    match value {
        Some(ver) => {
            out.push(1);
            out.extend_from_slice(&ver.major.to_le_bytes());
            out.extend_from_slice(&ver.minor.to_le_bytes());
            out.extend_from_slice(&ver.patch.to_le_bytes());
            encode_opt_str(out, ver.pre.as_deref());
        }
        None => out.push(0),
    }
}

fn encode_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(text) => {
            out.push(1);
            write_len_prefixed_str(out, text);
        }
        None => out.push(0),
    }
}

fn encode_opt_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
        }
        None => out.push(0),
    }
}

fn write_len_prefixed_str(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_lower_hex_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.clear();
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
}

fn decode_lower_hex_32(input: &str) -> Result<[u8; 32], String> {
    let raw = input.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64-char lowercase hex digest, got length {}",
            raw.len()
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_hex_nibble(chunk[0])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2))?;
        let lo = decode_lower_hex_nibble(chunk[1])
            .ok_or_else(|| format!("invalid lowercase hex byte at index {}", idx * 2 + 1))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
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

    fn write_usize(&mut self, value: usize) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_i32(&mut self, value: i32) {
        let _ = write!(self.buf, "{value}");
    }

    fn write_opt_usize(&mut self, value: Option<usize>) {
        match value {
            Some(v) => self.write_usize(v),
            None => self.buf.push_str("null"),
        }
    }

    fn write_opt_u64(&mut self, value: Option<u64>) {
        match value {
            Some(v) => self.write_u64(v),
            None => self.buf.push_str("null"),
        }
    }

    fn write_hex32(&mut self, bytes: &[u8; 32]) {
        let mut hex = String::with_capacity(64);
        encode_lower_hex_into(bytes, &mut hex);
        self.write_str(&hex);
    }
}

fn write_plan_json(writer: &mut JsonWriter<'_>, plan: &ModHotReloadPlan) {
    writer.begin_object();

    writer.field("schema_version", true);
    writer.write_u64(u64::from(plan.schema_version));

    writer.field("strategy", false);
    writer.write_str(plan.strategy.as_str());

    writer.field("normalized_events", false);
    writer.begin_array();
    for (idx, event) in plan.normalized_events.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_change_event_json(writer, event);
    }
    writer.end_array(plan.normalized_events.is_empty());

    writer.field("affected_mods", false);
    writer.begin_array();
    for (idx, record) in plan.affected_mods.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_affected_mod_json(writer, record);
    }
    writer.end_array(plan.affected_mods.is_empty());

    writer.field("invalidation_assets", false);
    writer.begin_array();
    for (idx, entry) in plan.invalidation_assets.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_invalidation_asset_json(writer, entry);
    }
    writer.end_array(plan.invalidation_assets.is_empty());

    writer.field("shadowed_events", false);
    writer.begin_array();
    for (idx, shadowed) in plan.shadowed_events.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_shadowed_event_json(writer, shadowed);
    }
    writer.end_array(plan.shadowed_events.is_empty());

    writer.field("cold_restart_reasons", false);
    writer.begin_array();
    for (idx, reason) in plan.cold_restart_reasons.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_cold_restart_reason_json(writer, reason);
    }
    writer.end_array(plan.cold_restart_reasons.is_empty());

    writer.field("rollback_checkpoint", false);
    write_checkpoint_json(writer, &plan.rollback_checkpoint);

    writer.field("plan_digest_blake3", false);
    writer.write_hex32(&plan.plan_digest_blake3);

    writer.end_object(false);
}

fn write_change_event_json(writer: &mut JsonWriter<'_>, event: &ModChangeEvent) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(event.mod_id.as_str());
    writer.field("kind", false);
    writer.write_str(event.kind.as_str());
    writer.field("virtual_path", false);
    writer.write_opt_str(event.virtual_path.as_deref());
    writer.field("config_key_path", false);
    writer.write_opt_str(event.config_key_path.as_deref());
    writer.field("new_content_blake3", false);
    writer.write_opt_str(event.new_content_blake3.as_deref());
    writer.field("reason", false);
    writer.write_opt_str(event.reason.as_deref());
    writer.end_object(false);
}

fn write_affected_mod_json(writer: &mut JsonWriter<'_>, record: &AffectedModRecord) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(record.mod_id.as_str());
    writer.field("version", false);
    match &record.version {
        Some(ver) => {
            let text = ver.to_string();
            writer.write_str(&text);
        }
        None => writer.write_opt_str(None),
    }
    writer.field("load_index", false);
    writer.write_opt_usize(record.load_index);
    writer.field("depth", false);
    writer.write_usize(record.depth);
    writer.field("impact_kind", false);
    writer.write_str(record.impact_kind.as_str());
    writer.field("triggered_by", false);
    writer.begin_array();
    for (idx, trigger) in record.triggered_by.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_str(trigger.as_str());
    }
    writer.end_array(record.triggered_by.is_empty());
    writer.field("event_kinds", false);
    writer.begin_array();
    for (idx, kind) in record.event_kinds.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_str(kind.as_str());
    }
    writer.end_array(record.event_kinds.is_empty());
    writer.end_object(false);
}

fn write_invalidation_asset_json(writer: &mut JsonWriter<'_>, entry: &InvalidationAssetEntry) {
    writer.begin_object();
    writer.field("path", true);
    writer.write_str(&entry.path);
    writer.field("owner_mod_id", false);
    writer.write_opt_str(entry.owner_mod_id.as_ref().map(ModId::as_str));
    writer.field("owner_mount_id", false);
    writer.write_opt_str(entry.owner_mount_id.as_deref());
    writer.field("reason", false);
    writer.write_str(entry.reason.as_str());
    writer.field("dependency_depth", false);
    writer.write_usize(entry.dependency_depth);
    writer.field("previous_content_blake3", false);
    writer.write_opt_str(entry.previous_content_blake3.as_deref());
    writer.field("previous_byte_len", false);
    writer.write_opt_u64(entry.previous_byte_len);
    writer.end_object(false);
}

fn write_shadowed_event_json(writer: &mut JsonWriter<'_>, shadowed: &ShadowedModChangeEvent) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(shadowed.mod_id.as_str());
    writer.field("path", false);
    writer.write_str(&shadowed.path);
    writer.field("winning_mount_id", false);
    writer.write_str(&shadowed.winning_mount_id);
    writer.field("winning_mod_id", false);
    writer.write_opt_str(shadowed.winning_mod_id.as_ref().map(ModId::as_str));
    writer.field("winning_priority", false);
    writer.write_i32(shadowed.winning_priority);
    writer.end_object(false);
}

fn write_cold_restart_reason_json(writer: &mut JsonWriter<'_>, reason: &ColdRestartReason) {
    writer.begin_object();
    writer.field("mod_id", true);
    writer.write_str(reason.mod_id.as_str());
    writer.field("kind", false);
    writer.write_str(reason.kind.as_str());
    writer.field("message", false);
    writer.write_str(&reason.message);
    writer.end_object(false);
}

fn write_checkpoint_json(writer: &mut JsonWriter<'_>, checkpoint: &RollbackCheckpointSummary) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(checkpoint.schema_version));
    writer.field("baseline_load_plan_digest_blake3", false);
    writer.write_hex32(&checkpoint.baseline_load_plan_digest_blake3);
    writer.field("baseline_overlay_digest_blake3", false);
    writer.write_hex32(&checkpoint.baseline_overlay_digest_blake3);

    writer.field("guarded_mods", false);
    writer.begin_array();
    for (idx, mod_id) in checkpoint.guarded_mods.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_str(mod_id.as_str());
    }
    writer.end_array(checkpoint.guarded_mods.is_empty());

    writer.field("asset_baselines", false);
    writer.begin_array();
    for (idx, baseline) in checkpoint.asset_baselines.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.begin_object();
        writer.field("path", true);
        writer.write_str(&baseline.path);
        writer.field("mount_id", false);
        writer.write_str(&baseline.mount_id);
        writer.field("mod_id", false);
        writer.write_opt_str(baseline.mod_id.as_ref().map(ModId::as_str));
        writer.field("content_blake3", false);
        writer.write_str(&baseline.content_blake3);
        writer.field("byte_len", false);
        writer.write_u64(baseline.byte_len);
        writer.end_object(false);
    }
    writer.end_array(checkpoint.asset_baselines.is_empty());

    writer.field("newly_added_paths", false);
    writer.begin_array();
    for (idx, path) in checkpoint.newly_added_paths.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_str(path);
    }
    writer.end_array(checkpoint.newly_added_paths.is_empty());

    writer.field("checkpoint_digest_blake3", false);
    writer.write_hex32(&checkpoint.checkpoint_digest_blake3);
    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mod_manifest::blake3_hex;
    use crate::mod_overlay_diff::audit_virtual_mount_stack;
    use crate::mod_resolver::MOD_RESOLVE_PLAN_SCHEMA_VERSION;
    use crate::virtual_mounts::{
        MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MemoryMount, VirtualMountStack,
    };

    fn make_mod_id(raw: &str) -> ModId {
        ModId::parse(raw).expect("valid mod id")
    }

    fn make_load_plan(entries: Vec<ModLoadPlanEntry>) -> ModLoadPlan {
        let mut plan = ModLoadPlan {
            schema_version: MOD_RESOLVE_PLAN_SCHEMA_VERSION,
            entries,
            applied_hard_edges: 0,
            applied_soft_edges: 0,
            dropped_soft_edges: 0,
            plan_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(128);
        plan.plan_digest_blake3 = plan.compute_digest_blake3_into(&mut scratch);
        plan
    }

    fn make_entry(index: usize, id: &str, deps: &[&str]) -> ModLoadPlanEntry {
        ModLoadPlanEntry {
            index,
            id: make_mod_id(id),
            version: ModSemVer::new(1, 0, 0),
            priority: MOUNT_PRIORITY_MOD + (index as i32),
            depends_on: deps.iter().map(|dep| make_mod_id(dep)).collect(),
            ordered_after: Vec::new(),
        }
    }

    fn build_sample_overlay() -> ModOverlaySnapshot {
        let mut stack = VirtualMountStack::new();

        let mut base = MemoryMount::new();
        base.insert("textures/hero.png", b"base-hero".to_vec())
            .expect("insert base");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");

        let mut core_mod = MemoryMount::new();
        core_mod
            .insert("textures/hero.png", b"core-hero".to_vec())
            .expect("insert core hero");
        core_mod
            .insert("data/core.ron", b"core-data".to_vec())
            .expect("insert core data");
        stack
            .mount_memory("mod:core_lib", MOUNT_PRIORITY_MOD, core_mod)
            .expect("mount core");

        let mut leaf_mod = MemoryMount::new();
        leaf_mod
            .insert("textures/sword.png", b"leaf-sword".to_vec())
            .expect("insert leaf sword");
        stack
            .mount_memory("mod:leaf_weapons", MOUNT_PRIORITY_MOD + 1, leaf_mod)
            .expect("mount leaf");

        audit_virtual_mount_stack(&stack).expect("audit snapshot")
    }

    #[test]
    fn leaf_single_asset_change_selects_hot_swap_with_checkpoint() {
        let load_plan = make_load_plan(vec![
            make_entry(0, "core_lib", &[]),
            make_entry(1, "leaf_weapons", &["core_lib"]),
        ]);
        let snapshot = build_sample_overlay();

        let event = ModChangeEvent::asset_file(make_mod_id("leaf_weapons"), "textures\\sword.png")
            .with_content_blake3(blake3_hex(b"leaf-sword-v2"));
        let plan = plan_mod_hot_reload(&load_plan, &snapshot, &[event]);

        assert_eq!(plan.strategy, ModHotReloadStrategy::HotSwap);
        assert!(plan.is_hot_reloadable());
        assert!(!plan.requires_cold_restart());
        assert_eq!(plan.affected_mod_ids(), vec![make_mod_id("leaf_weapons")]);
        assert_eq!(plan.invalidation_paths(), vec!["textures/sword.png"]);
        assert_eq!(plan.rollback_checkpoint.asset_baselines.len(), 1);
        assert_eq!(
            plan.rollback_checkpoint.asset_baselines[0].content_blake3,
            blake3_hex(b"leaf-sword")
        );
        assert!(plan.rollback_checkpoint.newly_added_paths.is_empty());
    }

    #[test]
    fn upstream_change_triggers_cascade_reload_closure() {
        let load_plan = make_load_plan(vec![
            make_entry(0, "core_lib", &[]),
            make_entry(1, "leaf_weapons", &["core_lib"]),
        ]);
        let snapshot = build_sample_overlay();

        let event = ModChangeEvent::asset_file(make_mod_id("core_lib"), "textures/hero.png");
        let plan = plan_mod_hot_reload(&load_plan, &snapshot, &[event]);

        assert_eq!(plan.strategy, ModHotReloadStrategy::CascadeReload);
        assert!(plan.is_hot_reloadable());
        assert_eq!(
            plan.affected_mod_ids(),
            vec![make_mod_id("core_lib"), make_mod_id("leaf_weapons")]
        );
        assert_eq!(plan.affected_mods[0].impact_kind, ModImpactKind::Direct);
        assert_eq!(
            plan.affected_mods[1].impact_kind,
            ModImpactKind::TransitiveDependent
        );
        assert_eq!(
            plan.affected_mods[1].triggered_by,
            vec![make_mod_id("core_lib")]
        );
        assert_eq!(
            plan.invalidation_paths(),
            vec!["textures/hero.png", "textures/sword.png"]
        );
    }

    #[test]
    fn manifest_topology_change_blocks_with_cold_restart() {
        let load_plan = make_load_plan(vec![
            make_entry(0, "core_lib", &[]),
            make_entry(1, "leaf_weapons", &["core_lib"]),
        ]);
        let snapshot = build_sample_overlay();

        let event = ModChangeEvent::manifest_topology(
            make_mod_id("core_lib"),
            "bumped major version 1.0.0 -> 2.0.0",
        );
        let plan = plan_mod_hot_reload(&load_plan, &snapshot, &[event]);

        assert_eq!(plan.strategy, ModHotReloadStrategy::ColdRestartRequired);
        assert!(!plan.is_hot_reloadable());
        assert!(plan.requires_cold_restart());
        assert_eq!(plan.cold_restart_reasons.len(), 1);
        assert_eq!(
            plan.affected_mod_ids(),
            vec![make_mod_id("core_lib"), make_mod_id("leaf_weapons")]
        );
    }

    #[test]
    fn event_order_and_reused_json_buffer_are_byte_identical() {
        let load_plan = make_load_plan(vec![
            make_entry(0, "core_lib", &[]),
            make_entry(1, "leaf_weapons", &["core_lib"]),
        ]);
        let snapshot = build_sample_overlay();

        let ev_a = ModChangeEvent::asset_file(make_mod_id("core_lib"), "textures/hero.png");
        let ev_b = ModChangeEvent::config_patch(
            make_mod_id("leaf_weapons"),
            Some(String::from("data/weapons.ron")),
            "combat.damage.sword",
        );

        let plan_ab = plan_mod_hot_reload(&load_plan, &snapshot, &[ev_a.clone(), ev_b.clone()]);
        let plan_ba = plan_mod_hot_reload(&load_plan, &snapshot, &[ev_b, ev_a.clone(), ev_a]);

        assert_eq!(plan_ab, plan_ba);
        assert_eq!(plan_ab.plan_digest_blake3, plan_ba.plan_digest_blake3);

        let fresh_pretty = plan_ab.to_deterministic_json(true);
        let mut reused = String::from("stale-buffer-content\r\n");
        plan_ba.to_deterministic_json_into(&mut reused, true);
        assert_eq!(fresh_pretty, reused);
        assert!(reused.ends_with('\n'));
        assert!(!reused.contains("\r\n"));
    }
}
