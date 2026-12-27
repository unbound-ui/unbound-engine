use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::{
    ActiveModRecord, AssetConflictKind, AssetConflictRecord, ConfigPatchConflict,
    ConfigPatchConflictKind, ConfigPatchMergeReport, ConfigPatchOrigin, ConfigPatchValue,
    ModCapability, ModFingerprintEntry, ModId, ModManifest, ModSemVer, ModStackFingerprint,
    ModStackSnapshot, MountLayerOrigin, MountLayerTier, VirtualMountStack, normalize_virtual_path,
};

use crate::error::InspectorError;
use crate::protocol::deserialize_json;

pub const MOD_STACK_PANEL_SCHEMA_VERSION: u32 = 1;
pub const MOD_STACK_PANEL_DIGEST_DOMAIN: &[u8] = b"unbound-engine-inspector:mod-stack-panel:v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModConflictSeverity {
    Info,
    Warning,
    Error,
}

impl ModConflictSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModStackSortOrder {
    #[default]
    PriorityDescending,
    PriorityAscending,
    ModIdAscending,
    ConflictCountDescending,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackPanelFilter {
    pub mod_ids: BTreeSet<ModId>,
    pub mod_id_prefix: Option<String>,
    pub capabilities: BTreeSet<ModCapability>,
    pub require_all_capabilities: bool,
    pub min_severity: Option<ModConflictSeverity>,
    pub severities: BTreeSet<ModConflictSeverity>,
    pub path_prefix: Option<String>,
    pub only_mod_layers: bool,
    pub only_conflicting_layers: bool,
    pub sort_order: ModStackSortOrder,
}

impl ModStackPanelFilter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_mod_id(mut self, mod_id: ModId) -> Self {
        self.mod_ids.insert(mod_id);
        self
    }

    #[must_use]
    pub fn with_mod_id_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.mod_id_prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub fn with_capability(mut self, capability: ModCapability) -> Self {
        self.capabilities.insert(capability);
        self
    }

    #[must_use]
    pub const fn with_require_all_capabilities(mut self, require_all: bool) -> Self {
        self.require_all_capabilities = require_all;
        self
    }

    #[must_use]
    pub const fn with_min_severity(mut self, severity: ModConflictSeverity) -> Self {
        self.min_severity = Some(severity);
        self
    }

    #[must_use]
    pub fn with_severity(mut self, severity: ModConflictSeverity) -> Self {
        self.severities.insert(severity);
        self
    }

    #[must_use]
    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix = Some(prefix.into());
        self
    }

    #[must_use]
    pub const fn with_only_mod_layers(mut self, only_mod_layers: bool) -> Self {
        self.only_mod_layers = only_mod_layers;
        self
    }

    #[must_use]
    pub const fn with_only_conflicting_layers(mut self, only_conflicting_layers: bool) -> Self {
        self.only_conflicting_layers = only_conflicting_layers;
        self
    }

    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModStackSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mod_ids.is_empty()
            && self.mod_id_prefix.is_none()
            && self.capabilities.is_empty()
            && self.min_severity.is_none()
            && self.severities.is_empty()
            && self.path_prefix.is_none()
            && !self.only_mod_layers
            && !self.only_conflicting_layers
    }

    fn matches_severity(&self, severity: ModConflictSeverity) -> bool {
        if let Some(min) = self.min_severity
            && severity < min
        {
            return false;
        }
        if !self.severities.is_empty() && !self.severities.contains(&severity) {
            return false;
        }
        true
    }

    fn matches_capabilities(&self, caps: &BTreeSet<ModCapability>) -> bool {
        if self.capabilities.is_empty() {
            return true;
        }
        if self.require_all_capabilities {
            self.capabilities.iter().all(|cap| caps.contains(cap))
        } else {
            self.capabilities.iter().any(|cap| caps.contains(cap))
        }
    }

    fn normalized_mod_id_prefix(&self) -> Option<String> {
        self.mod_id_prefix
            .as_deref()
            .map(|raw| raw.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    }

    fn normalized_path_prefix(&self) -> Option<String> {
        self.path_prefix
            .as_deref()
            .map(normalize_filter_prefix)
            .filter(|s| !s.is_empty())
    }

    fn matches_mod_id_opt(&self, mod_id: Option<&ModId>, mount_id: Option<&str>) -> bool {
        if !self.mod_ids.is_empty() {
            let Some(id) = mod_id else {
                return false;
            };
            if !self.mod_ids.contains(id) {
                return false;
            }
        }
        if let Some(prefix) = self.normalized_mod_id_prefix() {
            let matched = mod_id
                .is_some_and(|id| id.as_str().to_ascii_lowercase().starts_with(&prefix))
                || mount_id.is_some_and(|m| m.to_ascii_lowercase().starts_with(&prefix));
            if !matched {
                return false;
            }
        }
        true
    }

    fn matches_any_mod_id(&self, mod_ids: &BTreeSet<ModId>, mount_ids: &[&str]) -> bool {
        if !self.mod_ids.is_empty() && !mod_ids.iter().any(|id| self.mod_ids.contains(id)) {
            return false;
        }
        if let Some(prefix) = self.normalized_mod_id_prefix() {
            let matched = mod_ids
                .iter()
                .any(|id| id.as_str().to_ascii_lowercase().starts_with(&prefix))
                || mount_ids
                    .iter()
                    .any(|m| m.to_ascii_lowercase().starts_with(&prefix));
            if !matched {
                return false;
            }
        }
        true
    }
}

#[derive(Default)]
pub struct ModStackPanelInput<'a> {
    pub mount_stack: Option<&'a VirtualMountStack>,
    pub active_mods: &'a [ActiveModRecord],
    pub manifests: &'a [ModManifest],
    pub fingerprint: Option<&'a ModStackFingerprint>,
    pub config_patch_reports: &'a [ConfigPatchMergeReport],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLayerEntry {
    pub mount_id: String,
    pub tier: MountLayerTier,
    pub priority: i32,
    pub mod_id: Option<ModId>,
    pub display_name: Option<String>,
    pub version: Option<ModSemVer>,
    pub manifest_sha256: Option<String>,
    pub content_blake3: Option<String>,
    pub capabilities: BTreeSet<ModCapability>,
    pub dependencies: BTreeSet<ModId>,
    pub declared_conflicts: BTreeSet<ModId>,
    pub file_count: usize,
    pub winning_file_count: usize,
    pub shadowed_file_count: usize,
    pub override_win_count: usize,
    pub patch_applied_count: usize,
    pub patch_conflict_count: usize,
    pub max_conflict_severity: Option<ModConflictSeverity>,
}

impl ModLayerEntry {
    #[must_use]
    pub const fn total_conflict_involvement(&self) -> usize {
        self.override_win_count
            .saturating_add(self.shadowed_file_count)
            .saturating_add(self.patch_conflict_count)
    }

    #[must_use]
    pub const fn is_mod_layer(&self) -> bool {
        self.tier.is_mod() || self.mod_id.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedLayerLink {
    pub mount_id: String,
    pub mod_id: Option<ModId>,
    pub tier: MountLayerTier,
    pub priority: i32,
    pub is_winner: bool,
    pub is_same_priority_contender: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetShadowChainEntry {
    pub path: String,
    pub kind: AssetConflictKind,
    pub severity: ModConflictSeverity,
    pub winner_mount_id: String,
    pub winner_mod_id: Option<ModId>,
    pub winner_tier: MountLayerTier,
    pub winner_priority: i32,
    pub chain: Vec<ShadowedLayerLink>,
    pub same_priority_contenders: Vec<String>,
    pub involved_mod_ids: BTreeSet<ModId>,
    pub involved_capabilities: BTreeSet<ModCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PatchConflictSource {
    pub is_base: bool,
    pub mod_id: Option<ModId>,
    pub patch_id: Option<String>,
    pub priority: Option<i32>,
}

impl PatchConflictSource {
    #[must_use]
    pub fn from_origin(origin: &ConfigPatchOrigin) -> Self {
        match origin {
            ConfigPatchOrigin::Base => Self {
                is_base: true,
                mod_id: None,
                patch_id: None,
                priority: None,
            },
            ConfigPatchOrigin::Mod {
                mod_id,
                patch_id,
                priority,
            } => Self {
                is_base: false,
                mod_id: Some(mod_id.clone()),
                patch_id: Some(patch_id.clone()),
                priority: Some(*priority),
            },
        }
    }

    #[must_use]
    pub fn label(&self) -> String {
        if self.is_base {
            return String::from("base");
        }
        match (&self.mod_id, &self.patch_id) {
            (Some(mod_id), Some(patch_id)) => format!("{mod_id}:{patch_id}"),
            (Some(mod_id), None) => mod_id.as_str().to_owned(),
            (None, Some(patch_id)) => patch_id.clone(),
            (None, None) => String::from("unknown"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchConflictEntry {
    pub target_config: String,
    pub path: String,
    pub full_key: String,
    pub kind: ConfigPatchConflictKind,
    pub severity: ModConflictSeverity,
    pub previous_origin: PatchConflictSource,
    pub previous_value_kind: Option<String>,
    pub previous_value: Option<ConfigPatchValue>,
    pub winning_mod_id: ModId,
    pub winning_patch_id: String,
    pub winning_priority: i32,
    pub winning_value_kind: Option<String>,
    pub winning_value: Option<ConfigPatchValue>,
    pub involved_mod_ids: BTreeSet<ModId>,
    pub involved_capabilities: BTreeSet<ModCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModPanelDiagnostic {
    pub code: String,
    pub severity: ModConflictSeverity,
    pub mod_id: Option<ModId>,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackPanelSummary {
    pub is_vanilla: bool,
    pub total_layer_count: usize,
    pub active_mod_count: usize,
    pub total_virtual_file_count: usize,
    pub total_asset_conflict_count: usize,
    pub same_priority_asset_conflict_count: usize,
    pub mod_vs_mod_asset_conflict_count: usize,
    pub total_config_report_count: usize,
    pub total_patch_conflict_count: usize,
    pub diagnostic_count: usize,
    pub severity_counts: BTreeMap<String, usize>,
    pub capability_counts: BTreeMap<String, usize>,
    pub highest_severity: Option<ModConflictSeverity>,
    pub health_status: String,
    pub one_line_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackPanelView {
    pub schema_version: u32,
    pub vfs_snapshot_blake3: Option<String>,
    pub stack_fingerprint_blake3: Option<String>,
    pub layers: Vec<ModLayerEntry>,
    pub asset_shadow_chains: Vec<AssetShadowChainEntry>,
    pub patch_conflicts: Vec<PatchConflictEntry>,
    pub config_report_digests: BTreeMap<String, String>,
    pub diagnostics: Vec<ModPanelDiagnostic>,
    pub summary: ModStackPanelSummary,
    pub state_hash_blake3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModStackPanelDiff {
    pub before_state_hash: String,
    pub after_state_hash: String,
    pub state_hash_changed: bool,
    pub added_layers: Vec<String>,
    pub removed_layers: Vec<String>,
    pub added_asset_conflicts: Vec<String>,
    pub resolved_asset_conflicts: Vec<String>,
    pub added_patch_conflicts: Vec<String>,
    pub resolved_patch_conflicts: Vec<String>,
}

impl ModStackPanelDiff {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.state_hash_changed
            && self.added_layers.is_empty()
            && self.removed_layers.is_empty()
            && self.added_asset_conflicts.is_empty()
            && self.resolved_asset_conflicts.is_empty()
            && self.added_patch_conflicts.is_empty()
            && self.resolved_patch_conflicts.is_empty()
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(256);
        serialize_pretty_lf_json_into(self, &mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }
}

#[must_use]
pub fn diff_mod_stack_panels(
    before: &ModStackPanelView,
    after: &ModStackPanelView,
) -> ModStackPanelDiff {
    let before_layers: BTreeSet<&str> = before.layers.iter().map(|l| l.mount_id.as_str()).collect();
    let after_layers: BTreeSet<&str> = after.layers.iter().map(|l| l.mount_id.as_str()).collect();
    let added_layers = after_layers
        .difference(&before_layers)
        .map(|s| (*s).to_owned())
        .collect();
    let removed_layers = before_layers
        .difference(&after_layers)
        .map(|s| (*s).to_owned())
        .collect();

    let before_assets: BTreeSet<&str> = before
        .asset_shadow_chains
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    let after_assets: BTreeSet<&str> = after
        .asset_shadow_chains
        .iter()
        .map(|c| c.path.as_str())
        .collect();
    let added_asset_conflicts = after_assets
        .difference(&before_assets)
        .map(|s| (*s).to_owned())
        .collect();
    let resolved_asset_conflicts = before_assets
        .difference(&after_assets)
        .map(|s| (*s).to_owned())
        .collect();

    let before_patches: BTreeSet<&str> = before
        .patch_conflicts
        .iter()
        .map(|c| c.full_key.as_str())
        .collect();
    let after_patches: BTreeSet<&str> = after
        .patch_conflicts
        .iter()
        .map(|c| c.full_key.as_str())
        .collect();
    let added_patch_conflicts = after_patches
        .difference(&before_patches)
        .map(|s| (*s).to_owned())
        .collect();
    let resolved_patch_conflicts = before_patches
        .difference(&after_patches)
        .map(|s| (*s).to_owned())
        .collect();

    ModStackPanelDiff {
        before_state_hash: before.state_hash_blake3.clone(),
        after_state_hash: after.state_hash_blake3.clone(),
        state_hash_changed: before.state_hash_blake3 != after.state_hash_blake3,
        added_layers,
        removed_layers,
        added_asset_conflicts,
        resolved_asset_conflicts,
        added_patch_conflicts,
        resolved_patch_conflicts,
    }
}

#[must_use]
pub const fn classify_asset_conflict_severity(kind: AssetConflictKind) -> ModConflictSeverity {
    match kind {
        AssetConflictKind::SamePriorityModConflict
        | AssetConflictKind::SamePriorityLayerConflict => ModConflictSeverity::Error,
        AssetConflictKind::ModOverridesMod
        | AssetConflictKind::ModOverridesDlc
        | AssetConflictKind::DlcOverridesDlc
        | AssetConflictKind::LayerOverride => ModConflictSeverity::Warning,
        AssetConflictKind::ModOverridesBase
        | AssetConflictKind::DlcOverridesBase
        | AssetConflictKind::PatchOverridesLayer => ModConflictSeverity::Info,
    }
}

#[must_use]
pub const fn classify_patch_conflict_severity(
    kind: ConfigPatchConflictKind,
    previous_origin: &ConfigPatchOrigin,
) -> ModConflictSeverity {
    match kind {
        ConfigPatchConflictKind::TypeReplaced => ModConflictSeverity::Error,
        ConfigPatchConflictKind::KeyRemoved => ModConflictSeverity::Warning,
        ConfigPatchConflictKind::ValueOverridden => match previous_origin {
            ConfigPatchOrigin::Base => ModConflictSeverity::Info,
            ConfigPatchOrigin::Mod { .. } => ModConflictSeverity::Warning,
        },
    }
}

impl ModStackPanelView {
    #[must_use]
    pub fn empty() -> Self {
        Self::from_input(&ModStackPanelInput::default())
    }

    #[must_use]
    pub fn from_snapshot_and_stack(
        snapshot: &ModStackSnapshot,
        mount_stack: &VirtualMountStack,
        manifests: &[ModManifest],
        config_patch_reports: &[ConfigPatchMergeReport],
    ) -> Self {
        let derived_fp = snapshot.to_fingerprint().ok();
        Self::from_input(&ModStackPanelInput {
            mount_stack: Some(mount_stack),
            active_mods: &snapshot.active_mods,
            manifests,
            fingerprint: derived_fp.as_ref(),
            config_patch_reports,
        })
    }

    #[must_use]
    pub fn from_input(input: &ModStackPanelInput<'_>) -> Self {
        let mut diagnostics: Vec<ModPanelDiagnostic> = Vec::new();

        let mut manifests_by_id: BTreeMap<ModId, &ModManifest> = BTreeMap::new();
        for manifest in input.manifests {
            if manifests_by_id
                .insert(manifest.id.clone(), manifest)
                .is_some()
            {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_DUPLICATE_MANIFEST"),
                    severity: ModConflictSeverity::Warning,
                    mod_id: Some(manifest.id.clone()),
                    path: None,
                    message: format!(
                        "duplicate manifest input for mod `{}`; latest entry retained deterministically",
                        manifest.id
                    ),
                });
            }
        }

        let mut active_by_id: BTreeMap<ModId, &ActiveModRecord> = BTreeMap::new();
        let mut active_by_mount: BTreeMap<String, &ActiveModRecord> = BTreeMap::new();
        for record in input.active_mods {
            if !record.id.is_valid() {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_INVALID_MOD_ID"),
                    severity: ModConflictSeverity::Error,
                    mod_id: None,
                    path: Some(record.mount_id.clone()),
                    message: format!(
                        "active mod record has invalid mod id `{}`",
                        record.id.as_str()
                    ),
                });
            }
            if active_by_id.insert(record.id.clone(), record).is_some() {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_DUPLICATE_ACTIVE_MOD"),
                    severity: ModConflictSeverity::Error,
                    mod_id: Some(record.id.clone()),
                    path: Some(record.mount_id.clone()),
                    message: format!("duplicate active mod record for `{}`", record.id),
                });
            }
            active_by_mount.insert(record.mount_id.clone(), record);
        }

        let mut fp_entries_by_id: BTreeMap<ModId, &ModFingerprintEntry> = BTreeMap::new();
        let mut stack_fingerprint_blake3: Option<String> = None;
        let mut fp_vfs_hex: Option<String> = None;
        if let Some(fp) = input.fingerprint {
            if let Err(err) = fp.validate() {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_FINGERPRINT_INVALID"),
                    severity: ModConflictSeverity::Error,
                    mod_id: None,
                    path: None,
                    message: format!("mod stack fingerprint validation failed: {err}"),
                });
            } else {
                stack_fingerprint_blake3 = Some(fp.stack_digest_hex());
            }
            fp_vfs_hex = Some(fp.vfs_snapshot_blake3_hex());
            for entry in &fp.active_mods {
                fp_entries_by_id.insert(entry.id.clone(), entry);
            }
        }

        let mut vfs_snapshot_bytes: Option<[u8; 32]> = None;
        let mut vfs_snapshot_blake3: Option<String> = None;
        let mut mount_origins: Vec<MountLayerOrigin> = Vec::new();
        let mut winning_files_by_mount: BTreeMap<String, usize> = BTreeMap::new();
        let mut total_virtual_file_count = 0usize;
        let mut raw_asset_conflicts: Vec<AssetConflictRecord> = Vec::new();

        if let Some(stack) = input.mount_stack {
            mount_origins = stack.mount_origins();
            let all_files = stack.list_all_files();
            total_virtual_file_count = all_files.len();
            for file in &all_files {
                *winning_files_by_mount
                    .entry(file.mount_id.clone())
                    .or_insert(0) += 1;
            }
            raw_asset_conflicts = stack.detect_conflicts().conflicts;
            match stack.snapshot_blake3() {
                Ok(hash) => {
                    vfs_snapshot_bytes = Some(hash);
                    vfs_snapshot_blake3 = Some(encode_lower_hex(&hash));
                }
                Err(err) => {
                    diagnostics.push(ModPanelDiagnostic {
                        code: String::from("MOD_PANEL_VFS_SNAPSHOT_ERROR"),
                        severity: ModConflictSeverity::Error,
                        mod_id: None,
                        path: None,
                        message: format!("failed to compute VFS snapshot blake3: {err}"),
                    });
                }
            }
        }

        if let (Some(actual_vfs), Some(expected_vfs)) = (&vfs_snapshot_blake3, &fp_vfs_hex)
            && actual_vfs != expected_vfs
        {
            diagnostics.push(ModPanelDiagnostic {
                code: String::from("MOD_PANEL_VFS_HASH_MISMATCH"),
                severity: ModConflictSeverity::Error,
                mod_id: None,
                path: None,
                message: format!(
                    "VFS snapshot blake3 `{actual_vfs}` does not match fingerprint `{expected_vfs}`"
                ),
            });
        }

        if vfs_snapshot_blake3.is_none() {
            vfs_snapshot_blake3 = fp_vfs_hex;
        }

        if stack_fingerprint_blake3.is_none()
            && input.fingerprint.is_none()
            && let Some(vfs_bytes) = vfs_snapshot_bytes
        {
            let active_vec: Vec<ActiveModRecord> =
                active_by_id.values().copied().cloned().collect();
            match ModStackFingerprint::from_active_mods(&active_vec, vfs_bytes) {
                Ok(fp) => {
                    stack_fingerprint_blake3 = Some(fp.stack_digest_hex());
                }
                Err(err) => {
                    diagnostics.push(ModPanelDiagnostic {
                        code: String::from("MOD_PANEL_FINGERPRINT_DERIVE_FAILED"),
                        severity: ModConflictSeverity::Error,
                        mod_id: None,
                        path: None,
                        message: format!("failed to derive mod stack fingerprint: {err}"),
                    });
                }
            }
        }

        let mut capabilities_by_mod: BTreeMap<ModId, BTreeSet<ModCapability>> = BTreeMap::new();
        for (mod_id, record) in &active_by_id {
            capabilities_by_mod
                .entry(mod_id.clone())
                .or_default()
                .extend(record.capabilities.iter().copied());
        }
        for (mod_id, manifest) in &manifests_by_id {
            capabilities_by_mod
                .entry(mod_id.clone())
                .or_default()
                .extend(manifest.capabilities.iter().copied());
        }

        let mut layers_by_mount: BTreeMap<String, ModLayerEntry> = BTreeMap::new();
        for origin in &mount_origins {
            let active = active_by_mount.get(&origin.mount_id).copied();
            let resolved_mod_id = active
                .map(|r| r.id.clone())
                .or_else(|| parse_mod_id_from_mount_id(&origin.mount_id));
            let manifest = resolved_mod_id
                .as_ref()
                .and_then(|id| manifests_by_id.get(id).copied());
            let fp_entry = resolved_mod_id
                .as_ref()
                .and_then(|id| fp_entries_by_id.get(id).copied());

            let capabilities = resolved_mod_id
                .as_ref()
                .and_then(|id| capabilities_by_mod.get(id).cloned())
                .unwrap_or_default();
            let dependencies = manifest
                .map(|m| m.dependencies.keys().cloned().collect())
                .unwrap_or_default();
            let declared_conflicts = manifest.map(|m| m.conflicts.clone()).unwrap_or_default();
            let winning_file_count = winning_files_by_mount
                .get(&origin.mount_id)
                .copied()
                .unwrap_or(0);

            layers_by_mount.insert(
                origin.mount_id.clone(),
                ModLayerEntry {
                    mount_id: origin.mount_id.clone(),
                    tier: origin.tier,
                    priority: origin.priority,
                    mod_id: resolved_mod_id,
                    display_name: manifest.map(|m| m.name.clone()),
                    version: active
                        .map(|r| r.version.clone())
                        .or_else(|| manifest.map(|m| m.version.clone()))
                        .or_else(|| fp_entry.map(|e| e.version.clone())),
                    manifest_sha256: active
                        .map(|r| r.manifest_sha256.clone())
                        .or_else(|| fp_entry.map(|e| e.manifest_sha256.clone())),
                    content_blake3: fp_entry.and_then(|e| e.content_blake3.clone()),
                    capabilities,
                    dependencies,
                    declared_conflicts,
                    file_count: winning_file_count,
                    winning_file_count,
                    shadowed_file_count: 0,
                    override_win_count: 0,
                    patch_applied_count: 0,
                    patch_conflict_count: 0,
                    max_conflict_severity: None,
                },
            );
        }

        for (mod_id, record) in &active_by_id {
            if !layers_by_mount.contains_key(&record.mount_id) {
                if input.mount_stack.is_some() {
                    diagnostics.push(ModPanelDiagnostic {
                        code: String::from("MOD_PANEL_UNMOUNTED_ACTIVE_MOD"),
                        severity: ModConflictSeverity::Warning,
                        mod_id: Some(mod_id.clone()),
                        path: Some(record.mount_id.clone()),
                        message: format!(
                            "active mod `{mod_id}` (mount `{}`) is not mounted in VirtualMountStack",
                            record.mount_id
                        ),
                    });
                }
                let manifest = manifests_by_id.get(mod_id).copied();
                let fp_entry = fp_entries_by_id.get(mod_id).copied();
                let capabilities = capabilities_by_mod
                    .get(mod_id)
                    .cloned()
                    .unwrap_or_else(|| record.capabilities.clone());
                layers_by_mount.insert(
                    record.mount_id.clone(),
                    ModLayerEntry {
                        mount_id: record.mount_id.clone(),
                        tier: MountLayerTier::from_raw_priority(record.priority),
                        priority: record.priority,
                        mod_id: Some(mod_id.clone()),
                        display_name: manifest.map(|m| m.name.clone()),
                        version: Some(record.version.clone()),
                        manifest_sha256: Some(record.manifest_sha256.clone()),
                        content_blake3: fp_entry.and_then(|e| e.content_blake3.clone()),
                        capabilities,
                        dependencies: manifest
                            .map(|m| m.dependencies.keys().cloned().collect())
                            .unwrap_or_default(),
                        declared_conflicts: manifest
                            .map(|m| m.conflicts.clone())
                            .unwrap_or_default(),
                        file_count: 0,
                        winning_file_count: 0,
                        shadowed_file_count: 0,
                        override_win_count: 0,
                        patch_applied_count: 0,
                        patch_conflict_count: 0,
                        max_conflict_severity: None,
                    },
                );
            }
        }

        let mut mount_id_by_mod: BTreeMap<ModId, String> = BTreeMap::new();
        for (mount_id, entry) in &layers_by_mount {
            if let Some(mod_id) = &entry.mod_id {
                mount_id_by_mod.insert(mod_id.clone(), mount_id.clone());
            }
        }

        let mut asset_shadow_chains: Vec<AssetShadowChainEntry> =
            Vec::with_capacity(raw_asset_conflicts.len());
        for record in raw_asset_conflicts {
            let severity = classify_asset_conflict_severity(record.kind);
            let mut same_priority_contenders = record.same_priority_contenders;
            same_priority_contenders.sort();
            same_priority_contenders.dedup();
            let contender_set: BTreeSet<&str> = same_priority_contenders
                .iter()
                .map(String::as_str)
                .collect();

            let mut chain: Vec<ShadowedLayerLink> = Vec::with_capacity(1 + record.shadowed.len());
            let mut involved_mod_ids: BTreeSet<ModId> = BTreeSet::new();
            let mut involved_capabilities: BTreeSet<ModCapability> = BTreeSet::new();

            let winner_mod_id = active_by_mount
                .get(&record.winner.mount_id)
                .map(|r| r.id.clone())
                .or_else(|| parse_mod_id_from_mount_id(&record.winner.mount_id));
            if let Some(id) = &winner_mod_id {
                involved_mod_ids.insert(id.clone());
                if let Some(caps) = capabilities_by_mod.get(id) {
                    involved_capabilities.extend(caps.iter().copied());
                }
            }
            if let Some(layer) = layers_by_mount.get_mut(&record.winner.mount_id) {
                layer.override_win_count = layer.override_win_count.saturating_add(1);
                bump_max_severity(&mut layer.max_conflict_severity, severity);
            }
            chain.push(ShadowedLayerLink {
                mount_id: record.winner.mount_id.clone(),
                mod_id: winner_mod_id.clone(),
                tier: record.winner.tier,
                priority: record.winner.priority,
                is_winner: true,
                is_same_priority_contender: contender_set.contains(record.winner.mount_id.as_str()),
            });

            for shadowed in &record.shadowed {
                let shadowed_mod_id = active_by_mount
                    .get(&shadowed.mount_id)
                    .map(|r| r.id.clone())
                    .or_else(|| parse_mod_id_from_mount_id(&shadowed.mount_id));
                if let Some(id) = &shadowed_mod_id {
                    involved_mod_ids.insert(id.clone());
                    if let Some(caps) = capabilities_by_mod.get(id) {
                        involved_capabilities.extend(caps.iter().copied());
                    }
                }
                if let Some(layer) = layers_by_mount.get_mut(&shadowed.mount_id) {
                    layer.shadowed_file_count = layer.shadowed_file_count.saturating_add(1);
                    layer.file_count = layer.file_count.saturating_add(1);
                    bump_max_severity(&mut layer.max_conflict_severity, severity);
                }
                chain.push(ShadowedLayerLink {
                    mount_id: shadowed.mount_id.clone(),
                    mod_id: shadowed_mod_id,
                    tier: shadowed.tier,
                    priority: shadowed.priority,
                    is_winner: false,
                    is_same_priority_contender: contender_set.contains(shadowed.mount_id.as_str()),
                });
            }

            if severity == ModConflictSeverity::Error {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_SAME_PRIORITY_CONFLICT"),
                    severity: ModConflictSeverity::Error,
                    mod_id: winner_mod_id.clone(),
                    path: Some(record.path.clone()),
                    message: format!(
                        "same-priority asset conflict on `{}` among [{}]; winner `{}`",
                        record.path,
                        same_priority_contenders.join(", "),
                        record.winner.mount_id
                    ),
                });
            }

            asset_shadow_chains.push(AssetShadowChainEntry {
                path: record.path,
                kind: record.kind,
                severity,
                winner_mount_id: record.winner.mount_id,
                winner_mod_id,
                winner_tier: record.winner.tier,
                winner_priority: record.winner.priority,
                chain,
                same_priority_contenders,
                involved_mod_ids,
                involved_capabilities,
            });
        }

        let mut config_report_digests: BTreeMap<String, String> = BTreeMap::new();
        let mut patch_conflicts: Vec<PatchConflictEntry> = Vec::new();
        let mut sorted_reports: Vec<&ConfigPatchMergeReport> =
            input.config_patch_reports.iter().collect();
        sorted_reports.sort_by(|lhs, rhs| {
            lhs.target_config
                .cmp(&rhs.target_config)
                .then_with(|| lhs.merged_digest_blake3.cmp(&rhs.merged_digest_blake3))
        });

        for report in sorted_reports {
            let digest_hex = report.merged_digest_hex();
            if let Some(prev_digest) =
                config_report_digests.insert(report.target_config.clone(), digest_hex.clone())
                && prev_digest != digest_hex
            {
                diagnostics.push(ModPanelDiagnostic {
                    code: String::from("MOD_PANEL_DUPLICATE_CONFIG_REPORT"),
                    severity: ModConflictSeverity::Warning,
                    mod_id: None,
                    path: Some(report.target_config.clone()),
                    message: format!(
                        "conflicting duplicate ConfigPatchMergeReport entries for `{}`",
                        report.target_config
                    ),
                });
            }

            for applied in &report.applied_order {
                if let Some(mount_id) = mount_id_by_mod.get(&applied.mod_id)
                    && let Some(layer) = layers_by_mount.get_mut(mount_id)
                {
                    layer.patch_applied_count = layer.patch_applied_count.saturating_add(1);
                } else if !active_by_id.is_empty() {
                    diagnostics.push(ModPanelDiagnostic {
                        code: String::from("MOD_PANEL_UNDECLARED_PATCH_MOD"),
                        severity: ModConflictSeverity::Warning,
                        mod_id: Some(applied.mod_id.clone()),
                        path: Some(report.target_config.clone()),
                        message: format!(
                            "config patch `{}` references mod `{}` not present in active stack",
                            applied.patch_id, applied.mod_id
                        ),
                    });
                }
            }

            for conflict in &report.conflicts {
                let entry = build_patch_conflict_entry(
                    conflict,
                    &capabilities_by_mod,
                    &mount_id_by_mod,
                    &mut layers_by_mount,
                    &mut diagnostics,
                );
                patch_conflicts.push(entry);
            }
        }

        asset_shadow_chains.sort_by(compare_asset_shadow_chains);
        patch_conflicts.sort_by(compare_patch_conflicts);
        patch_conflicts.dedup();
        diagnostics.sort_by(compare_diagnostics);
        diagnostics.dedup();

        let mut layers: Vec<ModLayerEntry> = layers_by_mount.into_values().collect();
        sort_layers(&mut layers, ModStackSortOrder::PriorityDescending);

        let mut view = Self {
            schema_version: MOD_STACK_PANEL_SCHEMA_VERSION,
            vfs_snapshot_blake3,
            stack_fingerprint_blake3,
            layers,
            asset_shadow_chains,
            patch_conflicts,
            config_report_digests,
            diagnostics,
            summary: ModStackPanelSummary {
                is_vanilla: true,
                total_layer_count: 0,
                active_mod_count: 0,
                total_virtual_file_count,
                total_asset_conflict_count: 0,
                same_priority_asset_conflict_count: 0,
                mod_vs_mod_asset_conflict_count: 0,
                total_config_report_count: 0,
                total_patch_conflict_count: 0,
                diagnostic_count: 0,
                severity_counts: BTreeMap::new(),
                capability_counts: BTreeMap::new(),
                highest_severity: None,
                health_status: String::from("clean"),
                one_line_summary: String::new(),
            },
            state_hash_blake3: String::new(),
        };
        view.recompute_summary_and_hash(total_virtual_file_count);
        view
    }

    #[must_use]
    pub fn filtered(&self, filter: &ModStackPanelFilter) -> Self {
        let path_prefix = filter.normalized_path_prefix();

        let mut layers: Vec<ModLayerEntry> = self
            .layers
            .iter()
            .filter(|layer| {
                if filter.only_mod_layers && !layer.is_mod_layer() {
                    return false;
                }
                if filter.only_conflicting_layers && layer.total_conflict_involvement() == 0 {
                    return false;
                }
                if !filter.matches_mod_id_opt(layer.mod_id.as_ref(), Some(&layer.mount_id)) {
                    return false;
                }
                if !filter.matches_capabilities(&layer.capabilities) {
                    return false;
                }
                if filter.min_severity.is_some() || !filter.severities.is_empty() {
                    let Some(sev) = layer.max_conflict_severity else {
                        return false;
                    };
                    if !filter.matches_severity(sev) {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        sort_layers(&mut layers, filter.sort_order);

        let mut asset_shadow_chains: Vec<AssetShadowChainEntry> = self
            .asset_shadow_chains
            .iter()
            .filter(|entry| {
                if !filter.matches_severity(entry.severity) {
                    return false;
                }
                if !filter.matches_capabilities(&entry.involved_capabilities) {
                    return false;
                }
                let mount_ids: Vec<&str> = entry
                    .chain
                    .iter()
                    .map(|link| link.mount_id.as_str())
                    .collect();
                if !filter.matches_any_mod_id(&entry.involved_mod_ids, &mount_ids) {
                    return false;
                }
                if let Some(prefix) = &path_prefix
                    && !matches_virtual_path_prefix(&entry.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        asset_shadow_chains.sort_by(compare_asset_shadow_chains);

        let mut patch_conflicts: Vec<PatchConflictEntry> = self
            .patch_conflicts
            .iter()
            .filter(|entry| {
                if !filter.matches_severity(entry.severity) {
                    return false;
                }
                if !filter.matches_capabilities(&entry.involved_capabilities) {
                    return false;
                }
                if !filter.matches_any_mod_id(&entry.involved_mod_ids, &[]) {
                    return false;
                }
                if let Some(prefix) = &path_prefix
                    && !matches_patch_path_prefix(&entry.target_config, &entry.path, prefix)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        patch_conflicts.sort_by(compare_patch_conflicts);

        let mut diagnostics: Vec<ModPanelDiagnostic> = self
            .diagnostics
            .iter()
            .filter(|diag| {
                if !filter.matches_severity(diag.severity) {
                    return false;
                }
                if (!filter.mod_ids.is_empty() || filter.normalized_mod_id_prefix().is_some())
                    && !filter.matches_mod_id_opt(diag.mod_id.as_ref(), None)
                {
                    return false;
                }
                if let Some(prefix) = &path_prefix {
                    let Some(path) = &diag.path else {
                        return false;
                    };
                    if !matches_virtual_path_prefix(path, prefix)
                        && !matches_dot_path_prefix(path, prefix)
                    {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        diagnostics.sort_by(compare_diagnostics);

        let config_report_digests: BTreeMap<String, String> = if let Some(prefix) = &path_prefix {
            self.config_report_digests
                .iter()
                .filter(|(target, _)| matches_virtual_path_prefix(target, prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            self.config_report_digests.clone()
        };

        let mut out = Self {
            schema_version: self.schema_version,
            vfs_snapshot_blake3: self.vfs_snapshot_blake3.clone(),
            stack_fingerprint_blake3: self.stack_fingerprint_blake3.clone(),
            layers,
            asset_shadow_chains,
            patch_conflicts,
            config_report_digests,
            diagnostics,
            summary: self.summary.clone(),
            state_hash_blake3: String::new(),
        };
        let total_files = self.summary.total_virtual_file_count;
        out.recompute_summary_and_hash(total_files);
        out
    }

    #[must_use]
    pub fn layer_by_mod_id(&self, mod_id: &ModId) -> Option<&ModLayerEntry> {
        self.layers
            .iter()
            .find(|layer| layer.mod_id.as_ref() == Some(mod_id))
    }

    #[must_use]
    pub fn layer_by_mount_id(&self, mount_id: &str) -> Option<&ModLayerEntry> {
        self.layers.iter().find(|layer| layer.mount_id == mount_id)
    }

    #[must_use]
    pub fn shadow_chain_for_path(&self, raw_path: &str) -> Option<&AssetShadowChainEntry> {
        let key = normalize_virtual_path(raw_path).unwrap_or_else(|_| raw_path.trim().to_owned());
        self.asset_shadow_chains
            .iter()
            .find(|entry| entry.path == key)
    }

    #[must_use]
    pub fn shadow_chains_under_prefix(&self, raw_prefix: &str) -> Vec<&AssetShadowChainEntry> {
        let prefix = normalize_filter_prefix(raw_prefix);
        self.asset_shadow_chains
            .iter()
            .filter(|entry| prefix.is_empty() || matches_virtual_path_prefix(&entry.path, &prefix))
            .collect()
    }

    #[must_use]
    pub fn patch_conflicts_for_path(
        &self,
        target_config: &str,
        key_prefix: &str,
    ) -> Vec<&PatchConflictEntry> {
        let normalized_target = normalize_virtual_path(target_config)
            .unwrap_or_else(|_| target_config.trim().to_owned());
        let trimmed_prefix = key_prefix.trim();
        self.patch_conflicts
            .iter()
            .filter(|entry| {
                entry.target_config == normalized_target
                    && (trimmed_prefix.is_empty()
                        || matches_dot_path_prefix(&entry.path, trimmed_prefix))
            })
            .collect()
    }

    #[must_use]
    pub fn conflicts_involving_mod(
        &self,
        mod_id: &ModId,
    ) -> (Vec<&AssetShadowChainEntry>, Vec<&PatchConflictEntry>) {
        let assets = self
            .asset_shadow_chains
            .iter()
            .filter(|entry| entry.involved_mod_ids.contains(mod_id))
            .collect();
        let patches = self
            .patch_conflicts
            .iter()
            .filter(|entry| entry.involved_mod_ids.contains(mod_id))
            .collect();
        (assets, patches)
    }

    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = writeln!(
            out,
            "Mod Stack Diagnostic Summary ({})",
            self.summary.health_status
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "vfs_snapshot_blake3: {}",
            self.vfs_snapshot_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(
            out,
            "stack_fingerprint_blake3: {}",
            self.stack_fingerprint_blake3.as_deref().unwrap_or("-")
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        let _ = writeln!(
            out,
            "layers={} active_mods={} asset_conflicts={} patch_conflicts={} diagnostics={}",
            self.summary.total_layer_count,
            self.summary.active_mod_count,
            self.summary.total_asset_conflict_count,
            self.summary.total_patch_conflict_count,
            self.summary.diagnostic_count
        );
        for chain in &self.asset_shadow_chains {
            let shadowed_ids: Vec<&str> = chain
                .chain
                .iter()
                .skip(1)
                .map(|link| link.mount_id.as_str())
                .collect();
            let _ = writeln!(
                out,
                "asset_shadow [{}] {} winner={} shadowed=[{}]",
                chain.severity.as_str(),
                chain.path,
                chain.winner_mount_id,
                shadowed_ids.join(",")
            );
        }
        for patch in &self.patch_conflicts {
            let _ = writeln!(
                out,
                "patch_conflict [{}] {} prev={} winner={}:{}",
                patch.severity.as_str(),
                patch.full_key,
                patch.previous_origin.label(),
                patch.winning_mod_id,
                patch.winning_patch_id
            );
        }
        for diag in &self.diagnostics {
            let _ = writeln!(
                out,
                "diagnostic [{}] {}: {}",
                diag.severity.as_str(),
                diag.code,
                diag.message
            );
        }
        out
    }

    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        encode_panel_canonical_bytes_into(self, scratch);
        *blake3::hash(scratch).as_bytes()
    }

    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    #[must_use]
    pub fn state_hash_hex(&self) -> String {
        self.state_hash_blake3.clone()
    }

    pub fn to_deterministic_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        serialize_pretty_lf_json_into(self, out)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = Vec::with_capacity(1024);
        self.to_deterministic_json_into(&mut buf)?;
        String::from_utf8(buf).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })
    }

    pub fn to_compact_json_into(&self, out: &mut Vec<u8>) -> Result<(), InspectorError> {
        out.clear();
        if let Err(err) = serde_json::to_writer(&mut *out, self) {
            out.clear();
            return Err(InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            });
        }
        Ok(())
    }

    pub fn from_json(input: &str) -> Result<Self, InspectorError> {
        deserialize_json(input)
    }

    fn recompute_summary_and_hash(&mut self, total_virtual_file_count: usize) {
        let active_mod_count = self.layers.iter().filter(|l| l.is_mod_layer()).count();
        let is_vanilla = active_mod_count == 0;

        let same_priority_asset_conflict_count = self
            .asset_shadow_chains
            .iter()
            .filter(|c| !c.same_priority_contenders.is_empty())
            .count();
        let mod_vs_mod_asset_conflict_count = self
            .asset_shadow_chains
            .iter()
            .filter(|c| {
                matches!(
                    c.kind,
                    AssetConflictKind::ModOverridesMod | AssetConflictKind::SamePriorityModConflict
                )
            })
            .count();

        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        severity_counts.insert(String::from("info"), 0);
        severity_counts.insert(String::from("warning"), 0);
        severity_counts.insert(String::from("error"), 0);

        let mut highest_severity: Option<ModConflictSeverity> = None;
        for chain in &self.asset_shadow_chains {
            *severity_counts
                .entry(chain.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, chain.severity);
        }
        for patch in &self.patch_conflicts {
            *severity_counts
                .entry(patch.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, patch.severity);
        }
        for diag in &self.diagnostics {
            *severity_counts
                .entry(diag.severity.as_str().to_owned())
                .or_insert(0) += 1;
            bump_max_severity(&mut highest_severity, diag.severity);
        }

        let mut capability_counts: BTreeMap<String, usize> = BTreeMap::new();
        for layer in &self.layers {
            for cap in &layer.capabilities {
                *capability_counts
                    .entry(cap.as_str().to_owned())
                    .or_insert(0) += 1;
            }
        }

        let health_status = match highest_severity {
            None => String::from("clean"),
            Some(ModConflictSeverity::Info) => String::from("advisory"),
            Some(ModConflictSeverity::Warning) => String::from("warning"),
            Some(ModConflictSeverity::Error) => String::from("error"),
        };

        let one_line_summary = format!(
            "status={health_status}; layers={}; mods={active_mod_count}; asset_conflicts={}; patch_conflicts={}; diagnostics={}",
            self.layers.len(),
            self.asset_shadow_chains.len(),
            self.patch_conflicts.len(),
            self.diagnostics.len()
        );

        self.summary = ModStackPanelSummary {
            is_vanilla,
            total_layer_count: self.layers.len(),
            active_mod_count,
            total_virtual_file_count,
            total_asset_conflict_count: self.asset_shadow_chains.len(),
            same_priority_asset_conflict_count,
            mod_vs_mod_asset_conflict_count,
            total_config_report_count: self.config_report_digests.len(),
            total_patch_conflict_count: self.patch_conflicts.len(),
            diagnostic_count: self.diagnostics.len(),
            severity_counts,
            capability_counts,
            highest_severity,
            health_status,
            one_line_summary,
        };

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

fn build_patch_conflict_entry(
    conflict: &ConfigPatchConflict,
    capabilities_by_mod: &BTreeMap<ModId, BTreeSet<ModCapability>>,
    mount_id_by_mod: &BTreeMap<ModId, String>,
    layers_by_mount: &mut BTreeMap<String, ModLayerEntry>,
    diagnostics: &mut Vec<ModPanelDiagnostic>,
) -> PatchConflictEntry {
    let severity = classify_patch_conflict_severity(conflict.kind, &conflict.previous_origin);
    let previous_origin = PatchConflictSource::from_origin(&conflict.previous_origin);
    let full_key = format!("{}::{}", conflict.target_config, conflict.path);

    let mut involved_mod_ids: BTreeSet<ModId> = BTreeSet::new();
    let mut involved_capabilities: BTreeSet<ModCapability> = BTreeSet::new();

    involved_mod_ids.insert(conflict.winning_mod_id.clone());
    if let Some(prev_mod_id) = &previous_origin.mod_id {
        involved_mod_ids.insert(prev_mod_id.clone());
    }

    for mod_id in &involved_mod_ids {
        if let Some(caps) = capabilities_by_mod.get(mod_id) {
            involved_capabilities.extend(caps.iter().copied());
        }
        if let Some(mount_id) = mount_id_by_mod.get(mod_id)
            && let Some(layer) = layers_by_mount.get_mut(mount_id)
        {
            layer.patch_conflict_count = layer.patch_conflict_count.saturating_add(1);
            bump_max_severity(&mut layer.max_conflict_severity, severity);
        }
    }

    if severity == ModConflictSeverity::Error {
        diagnostics.push(ModPanelDiagnostic {
            code: String::from("MOD_PANEL_PATCH_TYPE_REPLACED"),
            severity: ModConflictSeverity::Error,
            mod_id: Some(conflict.winning_mod_id.clone()),
            path: Some(full_key.clone()),
            message: format!(
                "config patch `{}:{}` replaced value type at `{full_key}` (previous origin: {})",
                conflict.winning_mod_id,
                conflict.winning_patch_id,
                previous_origin.label()
            ),
        });
    }

    PatchConflictEntry {
        target_config: conflict.target_config.clone(),
        path: conflict.path.clone(),
        full_key,
        kind: conflict.kind,
        severity,
        previous_origin,
        previous_value_kind: conflict
            .previous_value
            .as_ref()
            .map(|v| v.kind_name().to_owned()),
        previous_value: conflict.previous_value.clone(),
        winning_mod_id: conflict.winning_mod_id.clone(),
        winning_patch_id: conflict.winning_patch_id.clone(),
        winning_priority: conflict.winning_priority,
        winning_value_kind: conflict
            .winning_value
            .as_ref()
            .map(|v| v.kind_name().to_owned()),
        winning_value: conflict.winning_value.clone(),
        involved_mod_ids,
        involved_capabilities,
    }
}

fn parse_mod_id_from_mount_id(mount_id: &str) -> Option<ModId> {
    let raw = mount_id.strip_prefix("mod:")?;
    ModId::parse(raw).ok()
}

fn bump_max_severity(slot: &mut Option<ModConflictSeverity>, candidate: ModConflictSeverity) {
    match slot {
        Some(existing) if *existing >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

fn normalize_filter_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let replaced = trimmed.replace('\\', "/");
    let stripped = replaced.trim_start_matches("./").trim_matches('/');
    stripped.to_owned()
}

fn matches_virtual_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(prefix)
}

fn matches_dot_path_prefix(dot_path: &str, prefix: &str) -> bool {
    dot_path == prefix
        || dot_path.starts_with(&format!("{prefix}."))
        || dot_path.starts_with(prefix)
}

fn matches_patch_path_prefix(target_config: &str, dot_path: &str, prefix: &str) -> bool {
    matches_virtual_path_prefix(target_config, prefix)
        || matches_dot_path_prefix(dot_path, prefix)
        || format!("{target_config}::{dot_path}").starts_with(prefix)
}

fn sort_layers(layers: &mut [ModLayerEntry], order: ModStackSortOrder) {
    layers.sort_by(|lhs, rhs| match order {
        ModStackSortOrder::PriorityDescending => rhs
            .priority
            .cmp(&lhs.priority)
            .then_with(|| rhs.tier.cmp(&lhs.tier))
            .then_with(|| lhs.mount_id.cmp(&rhs.mount_id)),
        ModStackSortOrder::PriorityAscending => lhs
            .priority
            .cmp(&rhs.priority)
            .then_with(|| lhs.tier.cmp(&rhs.tier))
            .then_with(|| lhs.mount_id.cmp(&rhs.mount_id)),
        ModStackSortOrder::ModIdAscending => lhs
            .mod_id
            .as_ref()
            .map(ModId::as_str)
            .unwrap_or(lhs.mount_id.as_str())
            .cmp(
                rhs.mod_id
                    .as_ref()
                    .map(ModId::as_str)
                    .unwrap_or(rhs.mount_id.as_str()),
            )
            .then_with(|| lhs.mount_id.cmp(&rhs.mount_id)),
        ModStackSortOrder::ConflictCountDescending => rhs
            .total_conflict_involvement()
            .cmp(&lhs.total_conflict_involvement())
            .then_with(|| rhs.priority.cmp(&lhs.priority))
            .then_with(|| lhs.mount_id.cmp(&rhs.mount_id)),
    });
}

fn compare_asset_shadow_chains(
    lhs: &AssetShadowChainEntry,
    rhs: &AssetShadowChainEntry,
) -> Ordering {
    lhs.path
        .cmp(&rhs.path)
        .then_with(|| rhs.severity.cmp(&lhs.severity))
        .then_with(|| lhs.winner_mount_id.cmp(&rhs.winner_mount_id))
}

fn compare_patch_conflicts(lhs: &PatchConflictEntry, rhs: &PatchConflictEntry) -> Ordering {
    lhs.target_config
        .cmp(&rhs.target_config)
        .then_with(|| lhs.path.cmp(&rhs.path))
        .then_with(|| rhs.winning_priority.cmp(&lhs.winning_priority))
        .then_with(|| lhs.winning_mod_id.cmp(&rhs.winning_mod_id))
        .then_with(|| lhs.winning_patch_id.cmp(&rhs.winning_patch_id))
        .then_with(|| lhs.kind.cmp(&rhs.kind))
        .then_with(|| lhs.previous_origin.cmp(&rhs.previous_origin))
}

fn compare_diagnostics(lhs: &ModPanelDiagnostic, rhs: &ModPanelDiagnostic) -> Ordering {
    rhs.severity
        .cmp(&lhs.severity)
        .then_with(|| lhs.code.cmp(&rhs.code))
        .then_with(|| lhs.mod_id.cmp(&rhs.mod_id))
        .then_with(|| lhs.path.cmp(&rhs.path))
        .then_with(|| lhs.message.cmp(&rhs.message))
}

fn serialize_pretty_lf_json_into<T: Serialize>(
    value: &T,
    out: &mut Vec<u8>,
) -> Result<(), InspectorError> {
    out.clear();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"  ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut *out, formatter);
    if let Err(err) = value.serialize(&mut serializer) {
        out.clear();
        return Err(InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        });
    }
    out.push(b'\n');
    Ok(())
}

fn encode_panel_canonical_bytes_into(view: &ModStackPanelView, out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(MOD_STACK_PANEL_DIGEST_DOMAIN);
    out.extend_from_slice(&view.schema_version.to_le_bytes());
    write_opt_str(out, view.vfs_snapshot_blake3.as_deref());
    write_opt_str(out, view.stack_fingerprint_blake3.as_deref());

    out.extend_from_slice(&(view.layers.len() as u64).to_le_bytes());
    for layer in &view.layers {
        write_len_str(out, &layer.mount_id);
        write_tier(out, layer.tier);
        out.extend_from_slice(&layer.priority.to_le_bytes());
        write_opt_str(out, layer.mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, layer.display_name.as_deref());
        write_opt_semver(out, layer.version.as_ref());
        write_opt_str(out, layer.manifest_sha256.as_deref());
        write_opt_str(out, layer.content_blake3.as_deref());
        out.extend_from_slice(&(layer.capabilities.len() as u64).to_le_bytes());
        for cap in &layer.capabilities {
            write_len_str(out, cap.as_str());
        }
        out.extend_from_slice(&(layer.dependencies.len() as u64).to_le_bytes());
        for dep in &layer.dependencies {
            write_len_str(out, dep.as_str());
        }
        out.extend_from_slice(&(layer.declared_conflicts.len() as u64).to_le_bytes());
        for conf in &layer.declared_conflicts {
            write_len_str(out, conf.as_str());
        }
        out.extend_from_slice(&(layer.file_count as u64).to_le_bytes());
        out.extend_from_slice(&(layer.winning_file_count as u64).to_le_bytes());
        out.extend_from_slice(&(layer.shadowed_file_count as u64).to_le_bytes());
        out.extend_from_slice(&(layer.override_win_count as u64).to_le_bytes());
        out.extend_from_slice(&(layer.patch_applied_count as u64).to_le_bytes());
        out.extend_from_slice(&(layer.patch_conflict_count as u64).to_le_bytes());
        match layer.max_conflict_severity {
            Some(sev) => {
                out.push(1);
                out.push(sev.rank());
            }
            None => out.push(0),
        }
    }

    out.extend_from_slice(&(view.asset_shadow_chains.len() as u64).to_le_bytes());
    for chain in &view.asset_shadow_chains {
        write_len_str(out, &chain.path);
        out.push(asset_conflict_kind_tag(chain.kind));
        out.push(chain.severity.rank());
        write_len_str(out, &chain.winner_mount_id);
        write_opt_str(out, chain.winner_mod_id.as_ref().map(ModId::as_str));
        write_tier(out, chain.winner_tier);
        out.extend_from_slice(&chain.winner_priority.to_le_bytes());
        out.extend_from_slice(&(chain.chain.len() as u64).to_le_bytes());
        for link in &chain.chain {
            write_len_str(out, &link.mount_id);
            write_opt_str(out, link.mod_id.as_ref().map(ModId::as_str));
            write_tier(out, link.tier);
            out.extend_from_slice(&link.priority.to_le_bytes());
            out.push(u8::from(link.is_winner));
            out.push(u8::from(link.is_same_priority_contender));
        }
        out.extend_from_slice(&(chain.same_priority_contenders.len() as u64).to_le_bytes());
        for contender in &chain.same_priority_contenders {
            write_len_str(out, contender);
        }
    }

    out.extend_from_slice(&(view.patch_conflicts.len() as u64).to_le_bytes());
    for patch in &view.patch_conflicts {
        write_len_str(out, &patch.target_config);
        write_len_str(out, &patch.path);
        out.push(patch_conflict_kind_tag(patch.kind));
        out.push(patch.severity.rank());
        out.push(u8::from(patch.previous_origin.is_base));
        write_opt_str(
            out,
            patch.previous_origin.mod_id.as_ref().map(ModId::as_str),
        );
        write_opt_str(out, patch.previous_origin.patch_id.as_deref());
        match patch.previous_origin.priority {
            Some(p) => {
                out.push(1);
                out.extend_from_slice(&p.to_le_bytes());
            }
            None => out.push(0),
        }
        write_opt_patch_value(out, patch.previous_value.as_ref());
        write_len_str(out, patch.winning_mod_id.as_str());
        write_len_str(out, &patch.winning_patch_id);
        out.extend_from_slice(&patch.winning_priority.to_le_bytes());
        write_opt_patch_value(out, patch.winning_value.as_ref());
    }

    out.extend_from_slice(&(view.config_report_digests.len() as u64).to_le_bytes());
    for (target, digest) in &view.config_report_digests {
        write_len_str(out, target);
        write_len_str(out, digest);
    }

    out.extend_from_slice(&(view.diagnostics.len() as u64).to_le_bytes());
    for diag in &view.diagnostics {
        write_len_str(out, &diag.code);
        out.push(diag.severity.rank());
        write_opt_str(out, diag.mod_id.as_ref().map(ModId::as_str));
        write_opt_str(out, diag.path.as_deref());
        write_len_str(out, &diag.message);
    }
}

fn write_len_str(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, value: Option<&str>) {
    match value {
        Some(s) => {
            out.push(1);
            write_len_str(out, s);
        }
        None => out.push(0),
    }
}

fn write_opt_semver(out: &mut Vec<u8>, version: Option<&ModSemVer>) {
    match version {
        Some(v) => {
            out.push(1);
            out.extend_from_slice(&v.major.to_le_bytes());
            out.extend_from_slice(&v.minor.to_le_bytes());
            out.extend_from_slice(&v.patch.to_le_bytes());
            write_opt_str(out, v.pre.as_deref());
        }
        None => out.push(0),
    }
}

fn write_tier(out: &mut Vec<u8>, tier: MountLayerTier) {
    match tier {
        MountLayerTier::Base => {
            out.push(0);
            out.extend_from_slice(&0_i32.to_le_bytes());
        }
        MountLayerTier::Dlc(p) => {
            out.push(1);
            out.extend_from_slice(&p.to_le_bytes());
        }
        MountLayerTier::Mod(p) => {
            out.push(2);
            out.extend_from_slice(&p.to_le_bytes());
        }
        MountLayerTier::Patch(p) => {
            out.push(3);
            out.extend_from_slice(&p.to_le_bytes());
        }
    }
}

const fn asset_conflict_kind_tag(kind: AssetConflictKind) -> u8 {
    match kind {
        AssetConflictKind::DlcOverridesBase => 0,
        AssetConflictKind::DlcOverridesDlc => 1,
        AssetConflictKind::ModOverridesBase => 2,
        AssetConflictKind::ModOverridesDlc => 3,
        AssetConflictKind::ModOverridesMod => 4,
        AssetConflictKind::SamePriorityModConflict => 5,
        AssetConflictKind::PatchOverridesLayer => 6,
        AssetConflictKind::SamePriorityLayerConflict => 7,
        AssetConflictKind::LayerOverride => 8,
    }
}

const fn patch_conflict_kind_tag(kind: ConfigPatchConflictKind) -> u8 {
    match kind {
        ConfigPatchConflictKind::ValueOverridden => 0,
        ConfigPatchConflictKind::KeyRemoved => 1,
        ConfigPatchConflictKind::TypeReplaced => 2,
    }
}

fn write_opt_patch_value(out: &mut Vec<u8>, value: Option<&ConfigPatchValue>) {
    match value {
        Some(val) => {
            out.push(1);
            write_patch_value(out, val);
        }
        None => out.push(0),
    }
}

fn write_patch_value(out: &mut Vec<u8>, value: &ConfigPatchValue) {
    match value {
        ConfigPatchValue::Null => out.push(0),
        ConfigPatchValue::Bool(v) => {
            out.push(1);
            out.push(u8::from(*v));
        }
        ConfigPatchValue::Int(v) => {
            out.push(2);
            out.extend_from_slice(&v.to_le_bytes());
        }
        ConfigPatchValue::Uint(v) => {
            out.push(3);
            out.extend_from_slice(&v.to_le_bytes());
        }
        ConfigPatchValue::FloatBits(bits) => {
            out.push(4);
            out.extend_from_slice(&bits.to_le_bytes());
        }
        ConfigPatchValue::String(s) => {
            out.push(5);
            write_len_str(out, s);
        }
        ConfigPatchValue::List(items) => {
            out.push(6);
            out.extend_from_slice(&(items.len() as u64).to_le_bytes());
            for item in items {
                write_patch_value(out, item);
            }
        }
        ConfigPatchValue::Map(entries) => {
            out.push(7);
            out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
            for (k, v) in entries {
                write_len_str(out, k);
                write_patch_value(out, v);
            }
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_assets::{
        ActiveModRecord, AssetConflictKind, CONFIG_PATCH_SCHEMA_VERSION, ConfigPatchConflictKind,
        ConfigPatchOp, ConfigPatchValue, MOUNT_PRIORITY_BASE, MOUNT_PRIORITY_MOD, MemoryMount,
        ModCapability, ModConfigPatch, ModId, ModSemVer, ModStackFingerprint, VirtualMountStack,
        merge_mod_config_patches,
    };

    use super::{
        MOD_STACK_PANEL_SCHEMA_VERSION, ModConflictSeverity, ModStackPanelFilter,
        ModStackPanelInput, ModStackPanelView, ModStackSortOrder, diff_mod_stack_panels,
    };

    fn sample_sha(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn make_active_mod(
        id: &str,
        priority: i32,
        caps: &[ModCapability],
        sha_fill: char,
    ) -> ActiveModRecord {
        let mod_id = ModId::parse(id).expect("valid mod id");
        ActiveModRecord {
            mount_id: mod_id.mount_id(),
            id: mod_id,
            version: ModSemVer::new(1, 0, 0),
            manifest_sha256: sample_sha(sha_fill),
            priority,
            capabilities: caps.iter().copied().collect(),
        }
    }

    #[test]
    fn empty_stack_builds_clean_vanilla_view_and_stable_json() {
        let view = ModStackPanelView::empty();
        assert_eq!(view.schema_version, MOD_STACK_PANEL_SCHEMA_VERSION);
        assert!(view.summary.is_vanilla);
        assert_eq!(view.summary.health_status, "clean");
        assert_eq!(view.layers.len(), 0);
        assert_eq!(view.asset_shadow_chains.len(), 0);
        assert_eq!(view.patch_conflicts.len(), 0);
        assert_eq!(view.state_hash_blake3.len(), 64);

        let json_a = view.to_deterministic_json().expect("json a");
        assert!(!json_a.contains("\r\n"));
        assert!(json_a.ends_with('\n'));
        let parsed = ModStackPanelView::from_json(&json_a).expect("roundtrip");
        assert_eq!(parsed, view);
    }

    #[test]
    fn buffer_reuse_and_cross_order_inputs_are_bit_identical() {
        let mut stack_a = VirtualMountStack::new();
        let mut base = MemoryMount::new();
        base.insert("config/balance.ron", b"base".to_vec())
            .expect("base");
        stack_a
            .mount_memory("base", MOUNT_PRIORITY_BASE, base.clone())
            .expect("mount base");

        let mut mod_a_files = MemoryMount::new();
        mod_a_files
            .insert("config/balance.ron", b"mod-a".to_vec())
            .expect("mod a");
        let mut mod_b_files = MemoryMount::new();
        mod_b_files
            .insert("config/balance.ron", b"mod-b".to_vec())
            .expect("mod b");

        stack_a
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_a_files.clone())
            .expect("mount alpha");
        stack_a
            .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 1, mod_b_files.clone())
            .expect("mount beta");

        let mut stack_b = VirtualMountStack::new();
        stack_b
            .mount_memory("mod:beta", MOUNT_PRIORITY_MOD + 1, mod_b_files)
            .expect("mount beta");
        stack_b
            .mount_memory("base", MOUNT_PRIORITY_BASE, base)
            .expect("mount base");
        stack_b
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, mod_a_files)
            .expect("mount alpha");

        let rec_a = make_active_mod(
            "alpha",
            MOUNT_PRIORITY_MOD,
            &[ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
            'a',
        );
        let rec_b = make_active_mod(
            "beta",
            MOUNT_PRIORITY_MOD + 1,
            &[ModCapability::AssetsOverlay, ModCapability::ConfigPatch],
            'b',
        );

        let mut base_cfg = BTreeMap::new();
        base_cfg.insert(String::from("damage"), ConfigPatchValue::Int(10));
        let patch_a = ModConfigPatch {
            schema_version: CONFIG_PATCH_SCHEMA_VERSION,
            patch_id: String::from("alpha.balance"),
            mod_id: ModId::parse("alpha").expect("id"),
            priority: MOUNT_PRIORITY_MOD,
            target_config: String::from("config/balance.ron"),
            extends: BTreeSet::new(),
            ops: vec![ConfigPatchOp::Set {
                path: String::from("damage"),
                value: ConfigPatchValue::Int(20),
            }],
        };
        let patch_b = ModConfigPatch {
            schema_version: CONFIG_PATCH_SCHEMA_VERSION,
            patch_id: String::from("beta.balance"),
            mod_id: ModId::parse("beta").expect("id"),
            priority: MOUNT_PRIORITY_MOD + 1,
            target_config: String::from("config/balance.ron"),
            extends: BTreeSet::new(),
            ops: vec![ConfigPatchOp::Set {
                path: String::from("damage"),
                value: ConfigPatchValue::String(String::from("infinite")),
            }],
        };
        let report_1 = merge_mod_config_patches(
            "config/balance.ron",
            &base_cfg,
            &[patch_a.clone(), patch_b.clone()],
        )
        .expect("merge 1");
        let report_2 =
            merge_mod_config_patches("config/balance.ron", &base_cfg, &[patch_b, patch_a])
                .expect("merge 2");

        let view_a = ModStackPanelView::from_input(&ModStackPanelInput {
            mount_stack: Some(&stack_a),
            active_mods: &[rec_a.clone(), rec_b.clone()],
            manifests: &[],
            fingerprint: None,
            config_patch_reports: &[report_1],
        });
        let view_b = ModStackPanelView::from_input(&ModStackPanelInput {
            mount_stack: Some(&stack_b),
            active_mods: &[rec_b, rec_a],
            manifests: &[],
            fingerprint: None,
            config_patch_reports: &[report_2],
        });

        assert_eq!(view_a.state_hash_blake3, view_b.state_hash_blake3);
        assert_eq!(view_a, view_b);

        let mut reusable = vec![b'X'; 32];
        view_a
            .to_deterministic_json_into(&mut reusable)
            .expect("export 1");
        let first = reusable.clone();
        view_b
            .to_deterministic_json_into(&mut reusable)
            .expect("export 2");
        assert_eq!(first, reusable);
        assert!(!first.windows(2).any(|w| w == b"\r\n"));
    }

    #[test]
    fn fault_fingerprint_and_filtering_surface_structured_diagnostics() {
        let mut stack = VirtualMountStack::new();
        let mut m1 = MemoryMount::new();
        m1.insert("textures/hero.png", b"a".to_vec()).expect("m1");
        let mut m2 = MemoryMount::new();
        m2.insert("textures/hero.png", b"b".to_vec()).expect("m2");
        stack
            .mount_memory("mod:alpha", MOUNT_PRIORITY_MOD, m1)
            .expect("alpha");
        stack
            .mount_memory("mod:beta", MOUNT_PRIORITY_MOD, m2)
            .expect("beta");

        let mut tampered_fp = ModStackFingerprint::vanilla([0x11_u8; 32]);
        tampered_fp.stack_digest_blake3[0] ^= 0xff;

        let rec_a = make_active_mod(
            "alpha",
            MOUNT_PRIORITY_MOD,
            &[ModCapability::AssetsOverlay],
            'a',
        );
        let rec_b = make_active_mod("beta", MOUNT_PRIORITY_MOD, &[ModCapability::ScriptCha], 'b');

        let view = ModStackPanelView::from_input(&ModStackPanelInput {
            mount_stack: Some(&stack),
            active_mods: &[rec_a, rec_b],
            manifests: &[],
            fingerprint: Some(&tampered_fp),
            config_patch_reports: &[],
        });

        assert_eq!(view.summary.health_status, "error");
        assert!(
            view.diagnostics
                .iter()
                .any(|d| d.code == "MOD_PANEL_FINGERPRINT_INVALID")
        );
        assert!(
            view.diagnostics
                .iter()
                .any(|d| d.code == "MOD_PANEL_VFS_HASH_MISMATCH")
        );
        assert_eq!(view.asset_shadow_chains.len(), 1);
        assert_eq!(
            view.asset_shadow_chains[0].kind,
            AssetConflictKind::SamePriorityModConflict
        );
        assert_eq!(
            view.asset_shadow_chains[0].severity,
            ModConflictSeverity::Error
        );

        let filter = ModStackPanelFilter::new()
            .with_capability(ModCapability::ScriptCha)
            .with_min_severity(ModConflictSeverity::Error)
            .with_path_prefix("textures/")
            .with_sort_order(ModStackSortOrder::ModIdAscending);
        let filtered = view.filtered(&filter);
        assert_eq!(filtered.layers.len(), 1);
        assert_eq!(filtered.layers[0].mount_id, "mod:beta");
        assert_eq!(filtered.asset_shadow_chains.len(), 1);

        let diff = diff_mod_stack_panels(&ModStackPanelView::empty(), &view);
        assert!(!diff.is_empty());
        assert_eq!(diff.added_layers.len(), 2);
        assert_eq!(
            diff.added_asset_conflicts,
            vec![String::from("textures/hero.png")]
        );

        let text_summary = view.one_click_diagnostic_summary();
        assert!(text_summary.contains("MOD_PANEL_FINGERPRINT_INVALID"));
        assert!(!text_summary.contains("\r\n"));

        let _ = ConfigPatchConflictKind::TypeReplaced;
    }
}
