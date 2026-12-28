use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::AssetError;
use crate::mod_manifest::{ModId, ModSemVer};
use crate::mod_stack::{ActiveModRecord, ModStackSnapshot};
use crate::virtual_mounts::{MountLayerOrigin, MountLayerTier, VirtualMountStack};

pub const MOD_OVERLAY_AUDIT_SCHEMA_VERSION: u32 = 1;
pub const MOD_OVERLAY_DIFF_SCHEMA_VERSION: u32 = 1;
pub const MOD_OVERLAY_AUDIT_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-overlay-audit:v1\0";
pub const MOD_OVERLAY_DIFF_DIGEST_DOMAIN: &[u8] = b"unbound-engine-assets:mod-overlay-diff:v1\0";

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OverlayLayerKind {
    Base,
    Dlc,
    Mod,
    Patch,
}

impl OverlayLayerKind {
    #[must_use]
    pub const fn from_tier(tier: MountLayerTier) -> Self {
        match tier {
            MountLayerTier::Base => Self::Base,
            MountLayerTier::Dlc(_) => Self::Dlc,
            MountLayerTier::Mod(_) => Self::Mod,
            MountLayerTier::Patch(_) => Self::Patch,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Dlc => "dlc",
            Self::Mod => "mod",
            Self::Patch => "patch",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Base => 0,
            Self::Dlc => 1,
            Self::Mod => 2,
            Self::Patch => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct OverlayLayerRef {
    pub mount_id: String,
    pub kind: OverlayLayerKind,
    pub tier: MountLayerTier,
    pub priority: i32,
    pub mod_id: Option<ModId>,
    pub version: Option<ModSemVer>,
}

impl OverlayLayerRef {
    fn from_origin(
        origin: &MountLayerOrigin,
        active_by_mount: &BTreeMap<&str, &ActiveModRecord>,
    ) -> Self {
        let kind = OverlayLayerKind::from_tier(origin.tier);
        let (mod_id, version) = if let Some(active) = active_by_mount.get(origin.mount_id.as_str())
        {
            (Some(active.id.clone()), Some(active.version.clone()))
        } else if kind == OverlayLayerKind::Mod {
            let inferred = origin
                .mount_id
                .strip_prefix("mod:")
                .and_then(|raw| ModId::parse(raw).ok())
                .or_else(|| ModId::parse(&origin.mount_id).ok());
            (inferred, None)
        } else {
            (None, None)
        };

        Self {
            mount_id: origin.mount_id.clone(),
            kind,
            tier: origin.tier,
            priority: origin.priority,
            mod_id,
            version,
        }
    }

    const fn sort_rank(&self) -> (u8, i32) {
        match self.tier {
            MountLayerTier::Base => (0, self.priority),
            MountLayerTier::Dlc(p) => (1, p),
            MountLayerTier::Mod(p) => (2, p),
            MountLayerTier::Patch(p) => (3, p),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AssetShadowKind {
    Uncontested,
    DlcOverridesBase,
    ModOverridesBase,
    ModVsModConflict,
    SamePriorityModConflict,
    PatchOverridesMod,
    PatchOverridesBase,
    LayerOverride,
}

impl AssetShadowKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uncontested => "uncontested",
            Self::DlcOverridesBase => "dlc_overrides_base",
            Self::ModOverridesBase => "mod_overrides_base",
            Self::ModVsModConflict => "mod_vs_mod_conflict",
            Self::SamePriorityModConflict => "same_priority_mod_conflict",
            Self::PatchOverridesMod => "patch_overrides_mod",
            Self::PatchOverridesBase => "patch_overrides_base",
            Self::LayerOverride => "layer_override",
        }
    }

    #[must_use]
    pub const fn is_shadowed(self) -> bool {
        !matches!(self, Self::Uncontested)
    }

    #[must_use]
    pub const fn is_mod_conflict(self) -> bool {
        matches!(self, Self::ModVsModConflict | Self::SamePriorityModConflict)
    }

    #[must_use]
    pub const fn is_expected_mod_override(self) -> bool {
        matches!(self, Self::ModOverridesBase)
    }

    #[must_use]
    pub const fn is_patch_over_mod(self) -> bool {
        matches!(self, Self::PatchOverridesMod)
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Uncontested => 0,
            Self::DlcOverridesBase => 1,
            Self::ModOverridesBase => 2,
            Self::ModVsModConflict => 3,
            Self::SamePriorityModConflict => 4,
            Self::PatchOverridesMod => 5,
            Self::PatchOverridesBase => 6,
            Self::LayerOverride => 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetShadowConflict {
    pub path: String,
    pub kind: AssetShadowKind,
    pub winner: OverlayLayerRef,
    pub contending_mods: Vec<OverlayLayerRef>,
    pub same_priority_contenders: Vec<String>,
    pub shadowed_by_patch: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetOverlayOwnership {
    pub path: String,
    pub winner: OverlayLayerRef,
    pub shadowed: Vec<OverlayLayerRef>,
    pub kind: AssetShadowKind,
    pub winning_content_blake3: String,
    pub winning_byte_len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModOverlayStats {
    pub mount_id: String,
    pub mod_id: Option<ModId>,
    pub version: Option<ModSemVer>,
    pub priority: i32,
    pub total_asset_count: usize,
    pub effective_asset_count: usize,
    pub fully_shadowed_asset_count: usize,
    pub base_override_count: usize,
    pub conflict_hotspot_count: usize,
    pub shadowed_by_patch_count: usize,
    pub shadowed_by_mod_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModOverlaySnapshot {
    pub schema_version: u32,
    pub layers: Vec<OverlayLayerRef>,
    pub assets: BTreeMap<String, AssetOverlayOwnership>,
    pub conflicts: Vec<AssetShadowConflict>,
    pub mod_stats: BTreeMap<String, ModOverlayStats>,
    pub mod_overrides_base_count: usize,
    pub mod_vs_mod_conflict_count: usize,
    pub same_priority_mod_conflict_count: usize,
    pub patch_overrides_mod_count: usize,
    #[serde(with = "hex32_serde")]
    pub audit_digest_blake3: [u8; 32],
}

impl ModOverlaySnapshot {
    #[must_use]
    pub fn empty() -> Self {
        let mut snapshot = Self {
            schema_version: MOD_OVERLAY_AUDIT_SCHEMA_VERSION,
            layers: Vec::new(),
            assets: BTreeMap::new(),
            conflicts: Vec::new(),
            mod_stats: BTreeMap::new(),
            mod_overrides_base_count: 0,
            mod_vs_mod_conflict_count: 0,
            same_priority_mod_conflict_count: 0,
            patch_overrides_mod_count: 0,
            audit_digest_blake3: [0_u8; 32],
        };
        let mut scratch = Vec::with_capacity(128);
        snapshot.audit_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
        snapshot
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty() && self.assets.is_empty()
    }

    #[must_use]
    pub fn asset_count(&self) -> usize {
        self.assets.len()
    }

    #[must_use]
    pub fn has_mod_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    #[must_use]
    pub fn ownership_for(&self, normalized_path: &str) -> Option<&AssetOverlayOwnership> {
        self.assets.get(normalized_path)
    }

    #[must_use]
    pub fn conflict_for(&self, normalized_path: &str) -> Option<&AssetShadowConflict> {
        self.conflicts
            .iter()
            .find(|item| item.path == normalized_path)
    }

    #[must_use]
    pub fn stats_for_mount(&self, mount_id: &str) -> Option<&ModOverlayStats> {
        self.mod_stats.get(mount_id)
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_OVERLAY_AUDIT_DIGEST_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());

        out.extend_from_slice(&(self.layers.len() as u64).to_le_bytes());
        for layer in &self.layers {
            encode_layer_ref(out, layer);
        }

        out.extend_from_slice(&(self.assets.len() as u64).to_le_bytes());
        for ownership in self.assets.values() {
            write_len_prefixed_str(out, &ownership.path);
            encode_layer_ref(out, &ownership.winner);
            out.extend_from_slice(&(ownership.shadowed.len() as u64).to_le_bytes());
            for shadowed in &ownership.shadowed {
                encode_layer_ref(out, shadowed);
            }
            out.push(ownership.kind.tag());
            write_len_prefixed_str(out, &ownership.winning_content_blake3);
            out.extend_from_slice(&ownership.winning_byte_len.to_le_bytes());
        }

        out.extend_from_slice(&(self.conflicts.len() as u64).to_le_bytes());
        for conflict in &self.conflicts {
            encode_shadow_conflict(out, conflict);
        }

        out.extend_from_slice(&(self.mod_stats.len() as u64).to_le_bytes());
        for stats in self.mod_stats.values() {
            write_len_prefixed_str(out, &stats.mount_id);
            encode_opt_mod_id(out, stats.mod_id.as_ref());
            encode_opt_semver(out, stats.version.as_ref());
            out.extend_from_slice(&stats.priority.to_le_bytes());
            out.extend_from_slice(&(stats.total_asset_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.effective_asset_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.fully_shadowed_asset_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.base_override_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.conflict_hotspot_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.shadowed_by_patch_count as u64).to_le_bytes());
            out.extend_from_slice(&(stats.shadowed_by_mod_count as u64).to_le_bytes());
        }

        out.extend_from_slice(&(self.mod_overrides_base_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.mod_vs_mod_conflict_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.same_priority_mod_conflict_count as u64).to_le_bytes());
        out.extend_from_slice(&(self.patch_overrides_mod_count as u64).to_le_bytes());
    }

    pub fn compute_digest_blake3_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        self.encode_canonical_bytes_into(scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn audit_digest_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        encode_lower_hex_into(&self.audit_digest_blake3, &mut out);
        out
    }

    pub fn to_deterministic_json_into(&self, out: &mut String, pretty: bool) {
        out.clear();
        let mut writer = JsonWriter::new(out, pretty);
        write_snapshot_json(&mut writer, self);
        writer.finish_lf();
    }

    #[must_use]
    pub fn to_deterministic_json(&self, pretty: bool) -> String {
        let mut out = String::with_capacity(512);
        self.to_deterministic_json_into(&mut out, pretty);
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OverlayAssetChangeKind {
    Added,
    Removed,
    OwnerFlipped,
    OwnerFlippedAndContentChanged,
    ContentChanged,
}

impl OverlayAssetChangeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::OwnerFlipped => "owner_flipped",
            Self::OwnerFlippedAndContentChanged => "owner_flipped_and_content_changed",
            Self::ContentChanged => "content_changed",
        }
    }

    #[must_use]
    pub const fn is_owner_flip(self) -> bool {
        matches!(
            self,
            Self::OwnerFlipped | Self::OwnerFlippedAndContentChanged
        )
    }

    #[must_use]
    pub const fn is_content_changed(self) -> bool {
        matches!(
            self,
            Self::ContentChanged | Self::OwnerFlippedAndContentChanged
        )
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::OwnerFlipped => 2,
            Self::OwnerFlippedAndContentChanged => 3,
            Self::ContentChanged => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverlayAssetChange {
    pub path: String,
    pub kind: OverlayAssetChangeKind,
    pub before_winner: Option<OverlayLayerRef>,
    pub after_winner: Option<OverlayLayerRef>,
    pub before_content_blake3: Option<String>,
    pub after_content_blake3: Option<String>,
    pub before_byte_len: Option<u64>,
    pub after_byte_len: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModLayerDeltaKind {
    Added,
    Removed,
    PriorityChanged,
    VersionChanged,
    VersionAndPriorityChanged,
}

impl ModLayerDeltaKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::PriorityChanged => "priority_changed",
            Self::VersionChanged => "version_changed",
            Self::VersionAndPriorityChanged => "version_and_priority_changed",
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Removed => 1,
            Self::PriorityChanged => 2,
            Self::VersionChanged => 3,
            Self::VersionAndPriorityChanged => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLayerDelta {
    pub mount_id: String,
    pub mod_id: Option<ModId>,
    pub kind: ModLayerDeltaKind,
    pub before_priority: Option<i32>,
    pub after_priority: Option<i32>,
    pub before_version: Option<ModSemVer>,
    pub after_version: Option<ModSemVer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModOverlayDiffReport {
    pub schema_version: u32,
    #[serde(with = "hex32_serde")]
    pub before_audit_digest_blake3: [u8; 32],
    #[serde(with = "hex32_serde")]
    pub after_audit_digest_blake3: [u8; 32],
    pub layer_deltas: Vec<ModLayerDelta>,
    pub added_paths: Vec<OverlayAssetChange>,
    pub removed_paths: Vec<OverlayAssetChange>,
    pub owner_flips: Vec<OverlayAssetChange>,
    pub content_changes: Vec<OverlayAssetChange>,
    pub unchanged_path_count: usize,
    pub newly_introduced_conflicts: Vec<AssetShadowConflict>,
    pub resolved_conflicts: Vec<AssetShadowConflict>,
    #[serde(with = "hex32_serde")]
    pub diff_digest_blake3: [u8; 32],
}

impl ModOverlayDiffReport {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.layer_deltas.is_empty()
            && self.added_paths.is_empty()
            && self.removed_paths.is_empty()
            && self.owner_flips.is_empty()
            && self.content_changes.is_empty()
            && self.newly_introduced_conflicts.is_empty()
            && self.resolved_conflicts.is_empty()
    }

    #[must_use]
    pub fn total_changed_paths(&self) -> usize {
        self.added_paths.len()
            + self.removed_paths.len()
            + self.owner_flips.len()
            + self.content_changes.len()
    }

    #[must_use]
    pub fn total_content_digest_changes(&self) -> usize {
        let flips_with_content_change = self
            .owner_flips
            .iter()
            .filter(|entry| entry.kind == OverlayAssetChangeKind::OwnerFlippedAndContentChanged)
            .count();
        self.content_changes.len() + flips_with_content_change
    }

    pub fn encode_canonical_bytes_into(&self, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(MOD_OVERLAY_DIFF_DIGEST_DOMAIN);
        out.extend_from_slice(&self.schema_version.to_le_bytes());
        out.extend_from_slice(&self.before_audit_digest_blake3);
        out.extend_from_slice(&self.after_audit_digest_blake3);

        out.extend_from_slice(&(self.layer_deltas.len() as u64).to_le_bytes());
        for delta in &self.layer_deltas {
            write_len_prefixed_str(out, &delta.mount_id);
            encode_opt_mod_id(out, delta.mod_id.as_ref());
            out.push(delta.kind.tag());
            encode_opt_i32(out, delta.before_priority);
            encode_opt_i32(out, delta.after_priority);
            encode_opt_semver(out, delta.before_version.as_ref());
            encode_opt_semver(out, delta.after_version.as_ref());
        }

        encode_asset_change_list(out, &self.added_paths);
        encode_asset_change_list(out, &self.removed_paths);
        encode_asset_change_list(out, &self.owner_flips);
        encode_asset_change_list(out, &self.content_changes);
        out.extend_from_slice(&(self.unchanged_path_count as u64).to_le_bytes());

        out.extend_from_slice(&(self.newly_introduced_conflicts.len() as u64).to_le_bytes());
        for conflict in &self.newly_introduced_conflicts {
            encode_shadow_conflict(out, conflict);
        }
        out.extend_from_slice(&(self.resolved_conflicts.len() as u64).to_le_bytes());
        for conflict in &self.resolved_conflicts {
            encode_shadow_conflict(out, conflict);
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

pub fn audit_virtual_mount_stack(
    stack: &VirtualMountStack,
) -> Result<ModOverlaySnapshot, AssetError> {
    audit_mod_overlay_stack(stack, &[])
}

pub fn audit_mod_stack_snapshot(
    stack: &VirtualMountStack,
    snapshot: &ModStackSnapshot,
) -> Result<ModOverlaySnapshot, AssetError> {
    audit_mod_overlay_stack(stack, &snapshot.active_mods)
}

pub fn audit_mod_overlay_stack(
    stack: &VirtualMountStack,
    active_mods: &[ActiveModRecord],
) -> Result<ModOverlaySnapshot, AssetError> {
    let mut active_by_mount: BTreeMap<&str, &ActiveModRecord> = BTreeMap::new();
    for record in active_mods {
        active_by_mount.insert(record.mount_id.as_str(), record);
    }

    let layers: Vec<OverlayLayerRef> = stack
        .mount_origins()
        .iter()
        .map(|origin| OverlayLayerRef::from_origin(origin, &active_by_mount))
        .collect();

    let mut mod_stats: BTreeMap<String, ModOverlayStats> = BTreeMap::new();
    for layer in &layers {
        if layer.kind == OverlayLayerKind::Mod {
            mod_stats.insert(
                layer.mount_id.clone(),
                ModOverlayStats {
                    mount_id: layer.mount_id.clone(),
                    mod_id: layer.mod_id.clone(),
                    version: layer.version.clone(),
                    priority: layer.priority,
                    total_asset_count: 0,
                    effective_asset_count: 0,
                    fully_shadowed_asset_count: 0,
                    base_override_count: 0,
                    conflict_hotspot_count: 0,
                    shadowed_by_patch_count: 0,
                    shadowed_by_mod_count: 0,
                },
            );
        }
    }

    let mut assets: BTreeMap<String, AssetOverlayOwnership> = BTreeMap::new();
    let mut conflicts: Vec<AssetShadowConflict> = Vec::new();
    let mut mod_overrides_base_count = 0usize;
    let mut mod_vs_mod_conflict_count = 0usize;
    let mut same_priority_mod_conflict_count = 0usize;
    let mut patch_overrides_mod_count = 0usize;

    let mut hex_scratch = String::with_capacity(64);
    for file_entry in stack.list_all_files() {
        let chain_origins = stack.resolve_layer_chain(&file_entry.path)?;
        if chain_origins.is_empty() {
            continue;
        }
        let chain: Vec<OverlayLayerRef> = chain_origins
            .iter()
            .map(|origin| OverlayLayerRef::from_origin(origin, &active_by_mount))
            .collect();

        let winner = chain[0].clone();
        let shadowed = chain[1..].to_vec();
        let bytes = stack.read_bytes(&file_entry.path)?;
        let digest = blake3::hash(&bytes);
        encode_lower_hex_into(digest.as_bytes(), &mut hex_scratch);
        let winning_content_blake3 = hex_scratch.clone();
        let winning_byte_len = bytes.len() as u64;

        let (kind, conflict_opt) = classify_shadowing(&file_entry.path, &winner, &shadowed);

        match kind {
            AssetShadowKind::ModOverridesBase => mod_overrides_base_count += 1,
            AssetShadowKind::ModVsModConflict => mod_vs_mod_conflict_count += 1,
            AssetShadowKind::SamePriorityModConflict => {
                mod_vs_mod_conflict_count += 1;
                same_priority_mod_conflict_count += 1;
            }
            AssetShadowKind::PatchOverridesMod => patch_overrides_mod_count += 1,
            AssetShadowKind::Uncontested
            | AssetShadowKind::DlcOverridesBase
            | AssetShadowKind::PatchOverridesBase
            | AssetShadowKind::LayerOverride => {}
        }

        if winner.kind == OverlayLayerKind::Mod
            && let Some(stats) = mod_stats.get_mut(&winner.mount_id)
        {
            stats.total_asset_count += 1;
            stats.effective_asset_count += 1;
            if kind == AssetShadowKind::ModOverridesBase {
                stats.base_override_count += 1;
            }
        }

        for shadowed_layer in &shadowed {
            if shadowed_layer.kind == OverlayLayerKind::Mod
                && let Some(stats) = mod_stats.get_mut(&shadowed_layer.mount_id)
            {
                stats.total_asset_count += 1;
                stats.fully_shadowed_asset_count += 1;
                match winner.kind {
                    OverlayLayerKind::Patch => stats.shadowed_by_patch_count += 1,
                    OverlayLayerKind::Mod => stats.shadowed_by_mod_count += 1,
                    OverlayLayerKind::Base | OverlayLayerKind::Dlc => {}
                }
            }
        }

        if let Some(conflict) = conflict_opt {
            for contender in &conflict.contending_mods {
                if let Some(stats) = mod_stats.get_mut(&contender.mount_id) {
                    stats.conflict_hotspot_count += 1;
                }
            }
            conflicts.push(conflict);
        }

        assets.insert(
            file_entry.path.clone(),
            AssetOverlayOwnership {
                path: file_entry.path,
                winner,
                shadowed,
                kind,
                winning_content_blake3,
                winning_byte_len,
            },
        );
    }

    let mut snapshot = ModOverlaySnapshot {
        schema_version: MOD_OVERLAY_AUDIT_SCHEMA_VERSION,
        layers,
        assets,
        conflicts,
        mod_stats,
        mod_overrides_base_count,
        mod_vs_mod_conflict_count,
        same_priority_mod_conflict_count,
        patch_overrides_mod_count,
        audit_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    snapshot.audit_digest_blake3 = snapshot.compute_digest_blake3_into(&mut scratch);
    Ok(snapshot)
}

pub fn diff_mod_stacks(
    before: &ModOverlaySnapshot,
    after: &ModOverlaySnapshot,
) -> ModOverlayDiffReport {
    let mut before_mods: BTreeMap<&str, &OverlayLayerRef> = BTreeMap::new();
    for layer in &before.layers {
        if layer.kind == OverlayLayerKind::Mod {
            before_mods.insert(layer.mount_id.as_str(), layer);
        }
    }
    let mut after_mods: BTreeMap<&str, &OverlayLayerRef> = BTreeMap::new();
    for layer in &after.layers {
        if layer.kind == OverlayLayerKind::Mod {
            after_mods.insert(layer.mount_id.as_str(), layer);
        }
    }

    let mut all_mod_mounts: BTreeSet<&str> = BTreeSet::new();
    all_mod_mounts.extend(before_mods.keys().copied());
    all_mod_mounts.extend(after_mods.keys().copied());

    let mut layer_deltas: Vec<ModLayerDelta> = Vec::new();
    for mount_id in all_mod_mounts {
        match (before_mods.get(mount_id), after_mods.get(mount_id)) {
            (None, Some(after_layer)) => {
                layer_deltas.push(ModLayerDelta {
                    mount_id: mount_id.to_owned(),
                    mod_id: after_layer.mod_id.clone(),
                    kind: ModLayerDeltaKind::Added,
                    before_priority: None,
                    after_priority: Some(after_layer.priority),
                    before_version: None,
                    after_version: after_layer.version.clone(),
                });
            }
            (Some(before_layer), None) => {
                layer_deltas.push(ModLayerDelta {
                    mount_id: mount_id.to_owned(),
                    mod_id: before_layer.mod_id.clone(),
                    kind: ModLayerDeltaKind::Removed,
                    before_priority: Some(before_layer.priority),
                    after_priority: None,
                    before_version: before_layer.version.clone(),
                    after_version: None,
                });
            }
            (Some(before_layer), Some(after_layer)) => {
                let priority_changed = before_layer.priority != after_layer.priority;
                let version_changed = before_layer.version != after_layer.version;
                let kind = match (version_changed, priority_changed) {
                    (true, true) => Some(ModLayerDeltaKind::VersionAndPriorityChanged),
                    (true, false) => Some(ModLayerDeltaKind::VersionChanged),
                    (false, true) => Some(ModLayerDeltaKind::PriorityChanged),
                    (false, false) => None,
                };
                if let Some(kind) = kind {
                    layer_deltas.push(ModLayerDelta {
                        mount_id: mount_id.to_owned(),
                        mod_id: after_layer
                            .mod_id
                            .clone()
                            .or_else(|| before_layer.mod_id.clone()),
                        kind,
                        before_priority: Some(before_layer.priority),
                        after_priority: Some(after_layer.priority),
                        before_version: before_layer.version.clone(),
                        after_version: after_layer.version.clone(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    all_paths.extend(before.assets.keys().map(String::as_str));
    all_paths.extend(after.assets.keys().map(String::as_str));

    let mut added_paths = Vec::new();
    let mut removed_paths = Vec::new();
    let mut owner_flips = Vec::new();
    let mut content_changes = Vec::new();
    let mut unchanged_path_count = 0usize;

    for path in all_paths {
        match (before.assets.get(path), after.assets.get(path)) {
            (None, Some(after_asset)) => {
                added_paths.push(OverlayAssetChange {
                    path: path.to_owned(),
                    kind: OverlayAssetChangeKind::Added,
                    before_winner: None,
                    after_winner: Some(after_asset.winner.clone()),
                    before_content_blake3: None,
                    after_content_blake3: Some(after_asset.winning_content_blake3.clone()),
                    before_byte_len: None,
                    after_byte_len: Some(after_asset.winning_byte_len),
                });
            }
            (Some(before_asset), None) => {
                removed_paths.push(OverlayAssetChange {
                    path: path.to_owned(),
                    kind: OverlayAssetChangeKind::Removed,
                    before_winner: Some(before_asset.winner.clone()),
                    after_winner: None,
                    before_content_blake3: Some(before_asset.winning_content_blake3.clone()),
                    after_content_blake3: None,
                    before_byte_len: Some(before_asset.winning_byte_len),
                    after_byte_len: None,
                });
            }
            (Some(before_asset), Some(after_asset)) => {
                let owner_changed = before_asset.winner.mount_id != after_asset.winner.mount_id
                    || before_asset.winner.kind != after_asset.winner.kind;
                let content_changed =
                    before_asset.winning_content_blake3 != after_asset.winning_content_blake3;

                if owner_changed {
                    let kind = if content_changed {
                        OverlayAssetChangeKind::OwnerFlippedAndContentChanged
                    } else {
                        OverlayAssetChangeKind::OwnerFlipped
                    };
                    owner_flips.push(OverlayAssetChange {
                        path: path.to_owned(),
                        kind,
                        before_winner: Some(before_asset.winner.clone()),
                        after_winner: Some(after_asset.winner.clone()),
                        before_content_blake3: Some(before_asset.winning_content_blake3.clone()),
                        after_content_blake3: Some(after_asset.winning_content_blake3.clone()),
                        before_byte_len: Some(before_asset.winning_byte_len),
                        after_byte_len: Some(after_asset.winning_byte_len),
                    });
                } else if content_changed {
                    content_changes.push(OverlayAssetChange {
                        path: path.to_owned(),
                        kind: OverlayAssetChangeKind::ContentChanged,
                        before_winner: Some(before_asset.winner.clone()),
                        after_winner: Some(after_asset.winner.clone()),
                        before_content_blake3: Some(before_asset.winning_content_blake3.clone()),
                        after_content_blake3: Some(after_asset.winning_content_blake3.clone()),
                        before_byte_len: Some(before_asset.winning_byte_len),
                        after_byte_len: Some(after_asset.winning_byte_len),
                    });
                } else {
                    unchanged_path_count += 1;
                }
            }
            (None, None) => {}
        }
    }

    let before_conflict_map: BTreeMap<&str, &AssetShadowConflict> = before
        .conflicts
        .iter()
        .map(|item| (item.path.as_str(), item))
        .collect();
    let after_conflict_map: BTreeMap<&str, &AssetShadowConflict> = after
        .conflicts
        .iter()
        .map(|item| (item.path.as_str(), item))
        .collect();

    let mut newly_introduced_conflicts = Vec::new();
    for (path, conflict) in &after_conflict_map {
        if !before_conflict_map.contains_key(path) {
            newly_introduced_conflicts.push((*conflict).clone());
        }
    }

    let mut resolved_conflicts = Vec::new();
    for (path, conflict) in &before_conflict_map {
        if !after_conflict_map.contains_key(path) {
            resolved_conflicts.push((*conflict).clone());
        }
    }

    let mut report = ModOverlayDiffReport {
        schema_version: MOD_OVERLAY_DIFF_SCHEMA_VERSION,
        before_audit_digest_blake3: before.audit_digest_blake3,
        after_audit_digest_blake3: after.audit_digest_blake3,
        layer_deltas,
        added_paths,
        removed_paths,
        owner_flips,
        content_changes,
        unchanged_path_count,
        newly_introduced_conflicts,
        resolved_conflicts,
        diff_digest_blake3: [0_u8; 32],
    };
    let mut scratch = Vec::with_capacity(512);
    report.diff_digest_blake3 = report.compute_digest_blake3_into(&mut scratch);
    report
}

pub fn diff_virtual_mount_stacks(
    before: &VirtualMountStack,
    after: &VirtualMountStack,
) -> Result<ModOverlayDiffReport, AssetError> {
    let before_snapshot = audit_virtual_mount_stack(before)?;
    let after_snapshot = audit_virtual_mount_stack(after)?;
    Ok(diff_mod_stacks(&before_snapshot, &after_snapshot))
}

fn classify_shadowing(
    path: &str,
    winner: &OverlayLayerRef,
    shadowed: &[OverlayLayerRef],
) -> (AssetShadowKind, Option<AssetShadowConflict>) {
    if shadowed.is_empty() {
        return (AssetShadowKind::Uncontested, None);
    }

    let mut contending_mods: Vec<OverlayLayerRef> = Vec::new();
    if winner.kind == OverlayLayerKind::Mod {
        contending_mods.push(winner.clone());
    }
    for layer in shadowed {
        if layer.kind == OverlayLayerKind::Mod {
            contending_mods.push(layer.clone());
        }
    }

    let has_shadowed_mod = shadowed
        .iter()
        .any(|layer| layer.kind == OverlayLayerKind::Mod);

    if winner.kind == OverlayLayerKind::Patch {
        let kind = if has_shadowed_mod {
            AssetShadowKind::PatchOverridesMod
        } else {
            AssetShadowKind::PatchOverridesBase
        };
        let conflict = if contending_mods.len() >= 2 {
            let same_priority = find_same_priority_mod_contenders(&contending_mods);
            Some(AssetShadowConflict {
                path: path.to_owned(),
                kind,
                winner: winner.clone(),
                contending_mods,
                same_priority_contenders: same_priority,
                shadowed_by_patch: true,
            })
        } else {
            None
        };
        return (kind, conflict);
    }

    if winner.kind == OverlayLayerKind::Mod {
        if contending_mods.len() >= 2 {
            let same_priority = find_same_priority_mod_contenders(&contending_mods);
            let kind = if !same_priority.is_empty() {
                AssetShadowKind::SamePriorityModConflict
            } else {
                AssetShadowKind::ModVsModConflict
            };
            let conflict = AssetShadowConflict {
                path: path.to_owned(),
                kind,
                winner: winner.clone(),
                contending_mods,
                same_priority_contenders: same_priority,
                shadowed_by_patch: false,
            };
            return (kind, Some(conflict));
        }
        return (AssetShadowKind::ModOverridesBase, None);
    }

    if winner.kind == OverlayLayerKind::Dlc {
        return (AssetShadowKind::DlcOverridesBase, None);
    }

    (AssetShadowKind::LayerOverride, None)
}

fn find_same_priority_mod_contenders(mods: &[OverlayLayerRef]) -> Vec<String> {
    if mods.len() < 2 {
        return Vec::new();
    }
    let top_rank = mods[0].sort_rank();
    let mut contenders = Vec::new();
    for layer in &mods[1..] {
        if layer.sort_rank() == top_rank {
            contenders.push(layer.mount_id.clone());
        }
    }
    if contenders.is_empty() {
        return Vec::new();
    }
    let mut all = Vec::with_capacity(contenders.len() + 1);
    all.push(mods[0].mount_id.clone());
    all.extend(contenders);
    all
}

fn encode_layer_ref(out: &mut Vec<u8>, layer: &OverlayLayerRef) {
    write_len_prefixed_str(out, &layer.mount_id);
    out.push(layer.kind.tag());
    let (tier_tag, tier_sub) = match layer.tier {
        MountLayerTier::Base => (0_u8, 0_i32),
        MountLayerTier::Dlc(p) => (1_u8, p),
        MountLayerTier::Mod(p) => (2_u8, p),
        MountLayerTier::Patch(p) => (3_u8, p),
    };
    out.push(tier_tag);
    out.extend_from_slice(&tier_sub.to_le_bytes());
    out.extend_from_slice(&layer.priority.to_le_bytes());
    encode_opt_mod_id(out, layer.mod_id.as_ref());
    encode_opt_semver(out, layer.version.as_ref());
}

fn encode_opt_layer_ref(out: &mut Vec<u8>, layer: Option<&OverlayLayerRef>) {
    match layer {
        Some(value) => {
            out.push(1);
            encode_layer_ref(out, value);
        }
        None => out.push(0),
    }
}

fn encode_shadow_conflict(out: &mut Vec<u8>, conflict: &AssetShadowConflict) {
    write_len_prefixed_str(out, &conflict.path);
    out.push(conflict.kind.tag());
    encode_layer_ref(out, &conflict.winner);
    out.extend_from_slice(&(conflict.contending_mods.len() as u64).to_le_bytes());
    for layer in &conflict.contending_mods {
        encode_layer_ref(out, layer);
    }
    out.extend_from_slice(&(conflict.same_priority_contenders.len() as u64).to_le_bytes());
    for contender in &conflict.same_priority_contenders {
        write_len_prefixed_str(out, contender);
    }
    out.push(u8::from(conflict.shadowed_by_patch));
}

fn encode_asset_change_list(out: &mut Vec<u8>, changes: &[OverlayAssetChange]) {
    out.extend_from_slice(&(changes.len() as u64).to_le_bytes());
    for change in changes {
        write_len_prefixed_str(out, &change.path);
        out.push(change.kind.tag());
        encode_opt_layer_ref(out, change.before_winner.as_ref());
        encode_opt_layer_ref(out, change.after_winner.as_ref());
        encode_opt_str(out, change.before_content_blake3.as_deref());
        encode_opt_str(out, change.after_content_blake3.as_deref());
        encode_opt_u64(out, change.before_byte_len);
        encode_opt_u64(out, change.after_byte_len);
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

fn encode_opt_i32(out: &mut Vec<u8>, value: Option<i32>) {
    match value {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.to_le_bytes());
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

    fn write_bool(&mut self, value: bool) {
        self.buf.push_str(if value { "true" } else { "false" });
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

    fn write_opt_i32(&mut self, value: Option<i32>) {
        match value {
            Some(v) => self.write_i32(v),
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

fn write_layer_ref_json(writer: &mut JsonWriter<'_>, layer: &OverlayLayerRef) {
    writer.begin_object();
    writer.field("mount_id", true);
    writer.write_str(&layer.mount_id);
    writer.field("kind", false);
    writer.write_str(layer.kind.as_str());
    writer.field("priority", false);
    writer.write_i32(layer.priority);
    writer.field("mod_id", false);
    writer.write_opt_str(layer.mod_id.as_ref().map(ModId::as_str));
    writer.field("version", false);
    match &layer.version {
        Some(ver) => {
            let text = ver.to_string();
            writer.write_str(&text);
        }
        None => writer.write_opt_str(None),
    }
    writer.end_object(false);
}

fn write_opt_layer_ref_json(writer: &mut JsonWriter<'_>, layer: Option<&OverlayLayerRef>) {
    match layer {
        Some(value) => write_layer_ref_json(writer, value),
        None => writer.write_opt_str(None),
    }
}

fn write_shadow_conflict_json(writer: &mut JsonWriter<'_>, conflict: &AssetShadowConflict) {
    writer.begin_object();
    writer.field("path", true);
    writer.write_str(&conflict.path);
    writer.field("kind", false);
    writer.write_str(conflict.kind.as_str());
    writer.field("winner", false);
    write_layer_ref_json(writer, &conflict.winner);
    writer.field("contending_mods", false);
    writer.begin_array();
    for (idx, layer) in conflict.contending_mods.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_layer_ref_json(writer, layer);
    }
    writer.end_array(conflict.contending_mods.is_empty());
    writer.field("same_priority_contenders", false);
    writer.begin_array();
    for (idx, mount_id) in conflict.same_priority_contenders.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.write_str(mount_id);
    }
    writer.end_array(conflict.same_priority_contenders.is_empty());
    writer.field("shadowed_by_patch", false);
    writer.write_bool(conflict.shadowed_by_patch);
    writer.end_object(false);
}

fn write_snapshot_json(writer: &mut JsonWriter<'_>, snapshot: &ModOverlaySnapshot) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(snapshot.schema_version));
    writer.field("audit_digest_blake3", false);
    writer.write_hex32(&snapshot.audit_digest_blake3);
    writer.field("mod_overrides_base_count", false);
    writer.write_usize(snapshot.mod_overrides_base_count);
    writer.field("mod_vs_mod_conflict_count", false);
    writer.write_usize(snapshot.mod_vs_mod_conflict_count);
    writer.field("same_priority_mod_conflict_count", false);
    writer.write_usize(snapshot.same_priority_mod_conflict_count);
    writer.field("patch_overrides_mod_count", false);
    writer.write_usize(snapshot.patch_overrides_mod_count);

    writer.field("layers", false);
    writer.begin_array();
    for (idx, layer) in snapshot.layers.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_layer_ref_json(writer, layer);
    }
    writer.end_array(snapshot.layers.is_empty());

    writer.field("assets", false);
    writer.begin_array();
    for (idx, ownership) in snapshot.assets.values().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.begin_object();
        writer.field("path", true);
        writer.write_str(&ownership.path);
        writer.field("kind", false);
        writer.write_str(ownership.kind.as_str());
        writer.field("winner", false);
        write_layer_ref_json(writer, &ownership.winner);
        writer.field("shadowed", false);
        writer.begin_array();
        for (s_idx, shadowed_layer) in ownership.shadowed.iter().enumerate() {
            if s_idx > 0 {
                writer.buf.push(',');
            }
            writer.push_newline_indent();
            write_layer_ref_json(writer, shadowed_layer);
        }
        writer.end_array(ownership.shadowed.is_empty());
        writer.field("winning_content_blake3", false);
        writer.write_str(&ownership.winning_content_blake3);
        writer.field("winning_byte_len", false);
        writer.write_u64(ownership.winning_byte_len);
        writer.end_object(false);
    }
    writer.end_array(snapshot.assets.is_empty());

    writer.field("conflicts", false);
    writer.begin_array();
    for (idx, conflict) in snapshot.conflicts.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_shadow_conflict_json(writer, conflict);
    }
    writer.end_array(snapshot.conflicts.is_empty());

    writer.field("mod_stats", false);
    writer.begin_array();
    for (idx, stats) in snapshot.mod_stats.values().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.begin_object();
        writer.field("mount_id", true);
        writer.write_str(&stats.mount_id);
        writer.field("mod_id", false);
        writer.write_opt_str(stats.mod_id.as_ref().map(ModId::as_str));
        writer.field("version", false);
        match &stats.version {
            Some(ver) => {
                let text = ver.to_string();
                writer.write_str(&text);
            }
            None => writer.write_opt_str(None),
        }
        writer.field("priority", false);
        writer.write_i32(stats.priority);
        writer.field("total_asset_count", false);
        writer.write_usize(stats.total_asset_count);
        writer.field("effective_asset_count", false);
        writer.write_usize(stats.effective_asset_count);
        writer.field("fully_shadowed_asset_count", false);
        writer.write_usize(stats.fully_shadowed_asset_count);
        writer.field("base_override_count", false);
        writer.write_usize(stats.base_override_count);
        writer.field("conflict_hotspot_count", false);
        writer.write_usize(stats.conflict_hotspot_count);
        writer.field("shadowed_by_patch_count", false);
        writer.write_usize(stats.shadowed_by_patch_count);
        writer.field("shadowed_by_mod_count", false);
        writer.write_usize(stats.shadowed_by_mod_count);
        writer.end_object(false);
    }
    writer.end_array(snapshot.mod_stats.is_empty());
    writer.end_object(false);
}

fn write_asset_change_json(writer: &mut JsonWriter<'_>, change: &OverlayAssetChange) {
    writer.begin_object();
    writer.field("path", true);
    writer.write_str(&change.path);
    writer.field("kind", false);
    writer.write_str(change.kind.as_str());
    writer.field("before_winner", false);
    write_opt_layer_ref_json(writer, change.before_winner.as_ref());
    writer.field("after_winner", false);
    write_opt_layer_ref_json(writer, change.after_winner.as_ref());
    writer.field("before_content_blake3", false);
    writer.write_opt_str(change.before_content_blake3.as_deref());
    writer.field("after_content_blake3", false);
    writer.write_opt_str(change.after_content_blake3.as_deref());
    writer.field("before_byte_len", false);
    writer.write_opt_u64(change.before_byte_len);
    writer.field("after_byte_len", false);
    writer.write_opt_u64(change.after_byte_len);
    writer.end_object(false);
}

fn write_asset_change_array_json(writer: &mut JsonWriter<'_>, changes: &[OverlayAssetChange]) {
    writer.begin_array();
    for (idx, change) in changes.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_asset_change_json(writer, change);
    }
    writer.end_array(changes.is_empty());
}

fn write_diff_report_json(writer: &mut JsonWriter<'_>, report: &ModOverlayDiffReport) {
    writer.begin_object();
    writer.field("schema_version", true);
    writer.write_u64(u64::from(report.schema_version));
    writer.field("before_audit_digest_blake3", false);
    writer.write_hex32(&report.before_audit_digest_blake3);
    writer.field("after_audit_digest_blake3", false);
    writer.write_hex32(&report.after_audit_digest_blake3);
    writer.field("diff_digest_blake3", false);
    writer.write_hex32(&report.diff_digest_blake3);
    writer.field("unchanged_path_count", false);
    writer.write_usize(report.unchanged_path_count);

    writer.field("layer_deltas", false);
    writer.begin_array();
    for (idx, delta) in report.layer_deltas.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        writer.begin_object();
        writer.field("mount_id", true);
        writer.write_str(&delta.mount_id);
        writer.field("mod_id", false);
        writer.write_opt_str(delta.mod_id.as_ref().map(ModId::as_str));
        writer.field("kind", false);
        writer.write_str(delta.kind.as_str());
        writer.field("before_priority", false);
        writer.write_opt_i32(delta.before_priority);
        writer.field("after_priority", false);
        writer.write_opt_i32(delta.after_priority);
        writer.field("before_version", false);
        match &delta.before_version {
            Some(ver) => {
                let text = ver.to_string();
                writer.write_str(&text);
            }
            None => writer.write_opt_str(None),
        }
        writer.field("after_version", false);
        match &delta.after_version {
            Some(ver) => {
                let text = ver.to_string();
                writer.write_str(&text);
            }
            None => writer.write_opt_str(None),
        }
        writer.end_object(false);
    }
    writer.end_array(report.layer_deltas.is_empty());

    writer.field("added_paths", false);
    write_asset_change_array_json(writer, &report.added_paths);
    writer.field("removed_paths", false);
    write_asset_change_array_json(writer, &report.removed_paths);
    writer.field("owner_flips", false);
    write_asset_change_array_json(writer, &report.owner_flips);
    writer.field("content_changes", false);
    write_asset_change_array_json(writer, &report.content_changes);

    writer.field("newly_introduced_conflicts", false);
    writer.begin_array();
    for (idx, conflict) in report.newly_introduced_conflicts.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_shadow_conflict_json(writer, conflict);
    }
    writer.end_array(report.newly_introduced_conflicts.is_empty());

    writer.field("resolved_conflicts", false);
    writer.begin_array();
    for (idx, conflict) in report.resolved_conflicts.iter().enumerate() {
        if idx > 0 {
            writer.buf.push(',');
        }
        writer.push_newline_indent();
        write_shadow_conflict_json(writer, conflict);
    }
    writer.end_array(report.resolved_conflicts.is_empty());
    writer.end_object(false);
}

#[cfg(test)]
mod tests {
    use super::{
        AssetShadowKind, ModLayerDeltaKind, ModOverlaySnapshot, OverlayAssetChangeKind,
        OverlayLayerKind, audit_virtual_mount_stack, diff_mod_stacks, diff_virtual_mount_stacks,
    };
    use crate::virtual_mounts::{
        MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_PATCH, MemoryMount,
        VirtualMountStack,
    };

    #[test]
    fn empty_stacks_have_zero_diff_and_stable_digest() {
        let a = ModOverlaySnapshot::empty();
        let b = audit_virtual_mount_stack(&VirtualMountStack::new()).expect("empty audit");
        assert_eq!(a, b);
        assert!(a.is_empty());
        assert!(!a.has_mod_conflicts());

        let diff = diff_mod_stacks(&a, &b);
        assert!(diff.is_empty());
        assert_eq!(diff.unchanged_path_count, 0);
        assert_eq!(diff.total_changed_paths(), 0);
        assert_eq!(
            diff.before_audit_digest_blake3,
            diff.after_audit_digest_blake3
        );
    }

    #[test]
    fn classifies_base_mod_multi_mod_and_patch_shadowing() {
        let mut stack = VirtualMountStack::new();

        let mut base = MemoryMount::new();
        base.insert("textures/hero.png", b"base-hero".to_vec())
            .expect("base hero");
        base.insert("textures/sky.png", b"base-sky".to_vec())
            .expect("base sky");
        base.insert("config/combat.ron", b"base-combat".to_vec())
            .expect("base combat");
        base.insert("audio/theme.ogg", b"base-theme".to_vec())
            .expect("base theme");
        stack
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");

        let mut mod_a = MemoryMount::new();
        mod_a
            .insert("textures/hero.png", b"mod-a-hero".to_vec())
            .expect("mod a hero");
        mod_a
            .insert("textures/sky.png", b"mod-a-sky".to_vec())
            .expect("mod a sky");
        mod_a
            .insert("config/combat.ron", b"mod-a-combat".to_vec())
            .expect("mod a combat");
        stack
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_a)
            .expect("mount alpha");

        let mut mod_b = MemoryMount::new();
        mod_b
            .insert("textures/sky.png", b"mod-b-sky".to_vec())
            .expect("mod b sky");
        mod_b
            .insert("config/combat.ron", b"mod-b-combat".to_vec())
            .expect("mod b combat");
        stack
            .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 1, mod_b)
            .expect("mount beta");

        let mut patch = MemoryMount::new();
        patch
            .insert("config/combat.ron", b"patch-combat".to_vec())
            .expect("patch combat");
        stack
            .mount_memory("patch:hotfix", MOUNT_PRIORITY_PATCH, patch)
            .expect("mount patch");

        let audit = audit_virtual_mount_stack(&stack).expect("audit");
        assert_eq!(audit.asset_count(), 4);
        assert_eq!(audit.mod_overrides_base_count, 1);
        assert_eq!(audit.mod_vs_mod_conflict_count, 1);
        assert_eq!(audit.patch_overrides_mod_count, 1);
        assert_eq!(audit.conflicts.len(), 2);

        let hero = audit.ownership_for("textures/hero.png").expect("hero");
        assert_eq!(hero.kind, AssetShadowKind::ModOverridesBase);
        assert_eq!(hero.winner.mount_id, "mod:alpha");
        assert_eq!(hero.winner.kind, OverlayLayerKind::Mod);
        assert_eq!(hero.shadowed.len(), 1);

        let sky = audit.ownership_for("textures/sky.png").expect("sky");
        assert_eq!(sky.kind, AssetShadowKind::ModVsModConflict);
        assert_eq!(sky.winner.mount_id, "mod:beta");
        assert_eq!(sky.shadowed.len(), 2);

        let combat = audit.ownership_for("config/combat.ron").expect("combat");
        assert_eq!(combat.kind, AssetShadowKind::PatchOverridesMod);
        assert_eq!(combat.winner.mount_id, "patch:hotfix");
        assert_eq!(combat.shadowed.len(), 3);

        let alpha_stats = audit.stats_for_mount("mod:alpha").expect("alpha stats");
        assert_eq!(alpha_stats.total_asset_count, 3);
        assert_eq!(alpha_stats.effective_asset_count, 1);
        assert_eq!(alpha_stats.fully_shadowed_asset_count, 2);
        assert_eq!(alpha_stats.base_override_count, 1);
        assert_eq!(alpha_stats.conflict_hotspot_count, 2);
        assert_eq!(alpha_stats.shadowed_by_mod_count, 1);
        assert_eq!(alpha_stats.shadowed_by_patch_count, 1);
    }

    #[test]
    fn diff_detects_owner_flip_on_load_order_reversal() {
        let build_stack = |alpha_prio: i32, beta_prio: i32| {
            let mut stack = VirtualMountStack::new();
            let mut alpha = MemoryMount::new();
            alpha
                .insert("textures/sword.png", b"alpha-sword".to_vec())
                .expect("alpha sword");
            let mut beta = MemoryMount::new();
            beta.insert("textures/sword.png", b"beta-sword".to_vec())
                .expect("beta sword");
            stack
                .mount_memory("mod:alpha", alpha_prio, alpha)
                .expect("mount alpha");
            stack
                .mount_memory("mod:beta", beta_prio, beta)
                .expect("mount beta");
            stack
        };

        let before = build_stack(MOUNT_PRIORITY_MOD, MOUNT_PRIORITY_MOD + 1);
        let after = build_stack(MOUNT_PRIORITY_MOD + 1, MOUNT_PRIORITY_MOD);
        let report = diff_virtual_mount_stacks(&before, &after).expect("diff");

        assert_eq!(report.layer_deltas.len(), 2);
        assert!(
            report
                .layer_deltas
                .iter()
                .all(|d| d.kind == ModLayerDeltaKind::PriorityChanged)
        );
        assert_eq!(report.owner_flips.len(), 1);
        let flip = &report.owner_flips[0];
        assert_eq!(flip.path, "textures/sword.png");
        assert_eq!(
            flip.kind,
            OverlayAssetChangeKind::OwnerFlippedAndContentChanged
        );
        assert_eq!(
            flip.before_winner.as_ref().map(|l| l.mount_id.as_str()),
            Some("mod:beta")
        );
        assert_eq!(
            flip.after_winner.as_ref().map(|l| l.mount_id.as_str()),
            Some("mod:alpha")
        );

        let mut json_a = String::from("dirty-prefix");
        report.to_deterministic_json_into(&mut json_a, true);
        let json_b = report.to_deterministic_json(true);
        assert_eq!(json_a, json_b);
        assert!(!json_a.contains("\r\n"));
        assert!(json_a.ends_with('\n'));
    }
}
