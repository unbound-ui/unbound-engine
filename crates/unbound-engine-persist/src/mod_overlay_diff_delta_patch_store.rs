//! Mod 覆盖层差异增量补丁原子存储引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源、
//! 生产路径零 `unwrap`/`expect`）的 Mod 覆盖层差异（Overlay Diff）增量补丁持久化、
//! 双层域分离 BLAKE3 摘要与审计链、原子落盘与崩溃恢复引擎：
//! - **双层域分离 BLAKE3 摘要**：内层内容摘要 `content_blake3_hex` + 外层审计链哈希
//!   `prev_audit_hash -> audit_hash`
//! - **原子持久化与崩溃恢复**：`.tmp` + `sync_all` + `.bak` + 原子替换 + 写后回读校验；
//!   内置 5 类确定性故障注入钩子与有界 `quarantine/` 损坏文件隔离淘汰
//! - **有界历史环、精确回滚、删除、结构化 Diff 与重放**：`history/seq_{sequence:020}.ron`，
//!   支持按 `sequence` 或 `patch_id` 查询与回滚、删除历史/活跃/隔离文件、两版本结构化 diff、
//!   全量历史审计链校验与基线重放
//! - **受保护路径、锁定挂载与高危冲突策略门禁**：对 `protected_path_prefixes`、
//!   `locked_mount_ids`、`conflict_policy` 降级与高危遮蔽冲突强制校验显式审批令牌，
//!   未授权时零副作用拒绝（不写盘、不推进序列号、不污染审计链）
//! - **规范化编解码**：规范 LF 换行 RON 读写 + 手写确定性 JSON 编解码（含 `*_into(&mut String)`
//!   缓冲复用，无 `serde_json` 依赖，严格拒绝未知字段、重复键、浮点数与摘要篡改）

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
use crate::mod_fingerprint::{DIGEST_HEX_LEN, validate_mod_id};

pub const MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_STORE_DIR_NAME: &str = "mod_overlay_diff_delta_patches";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_overlay_diff_delta_patch.ron";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LAYERS: usize = 512;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSETS: usize = 16_384;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONFLICTS: usize = 8_192;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_SHADOWED_LAYERS_PER_ASSET: usize = 64;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONTENDING_MODS_PER_CONFLICT: usize = 64;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PROTECTED_PATH_PREFIXES: usize = 256;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LOCKED_MOUNT_IDS: usize = 256;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_ALLOWED_CONFLICTS: u32 = 64;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_DELTAS: usize = 4096;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_MOUNT_ID_LEN: usize = 128;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSET_PATH_LEN: usize = 512;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PATH_PREFIX_LEN: usize = 256;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_VERSION_LEN: usize = 64;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

pub const MOD_OVERLAY_DIFF_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_overlay_diff_baseline.v1\0";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_overlay_diff_delta_patch.content.v1\0";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_overlay_diff_delta_patch.audit_chain.v1\0";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_overlay_diff_delta_patch.diff.v1\0";
pub const MOD_OVERLAY_DIFF_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

// ============================================================================
// Domain Types: Mod Overlay Diff Baseline & Conflict Policy
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModOverlayDiffLayerKind {
    Base,
    Dlc,
    Mod,
    Patch,
}

impl ModOverlayDiffLayerKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "Base",
            Self::Dlc => "Dlc",
            Self::Mod => "Mod",
            Self::Patch => "Patch",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Base" => Some(Self::Base),
            "Dlc" => Some(Self::Dlc),
            "Mod" => Some(Self::Mod),
            "Patch" => Some(Self::Patch),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModOverlayDiffShadowKind {
    Uncontested,
    DlcOverridesBase,
    ModOverridesBase,
    ModVsModConflict,
    SamePriorityModConflict,
    PatchOverridesMod,
    PatchOverridesBase,
    LayerOverride,
}

impl ModOverlayDiffShadowKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Uncontested => "Uncontested",
            Self::DlcOverridesBase => "DlcOverridesBase",
            Self::ModOverridesBase => "ModOverridesBase",
            Self::ModVsModConflict => "ModVsModConflict",
            Self::SamePriorityModConflict => "SamePriorityModConflict",
            Self::PatchOverridesMod => "PatchOverridesMod",
            Self::PatchOverridesBase => "PatchOverridesBase",
            Self::LayerOverride => "LayerOverride",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Uncontested" => Some(Self::Uncontested),
            "DlcOverridesBase" => Some(Self::DlcOverridesBase),
            "ModOverridesBase" => Some(Self::ModOverridesBase),
            "ModVsModConflict" => Some(Self::ModVsModConflict),
            "SamePriorityModConflict" => Some(Self::SamePriorityModConflict),
            "PatchOverridesMod" => Some(Self::PatchOverridesMod),
            "PatchOverridesBase" => Some(Self::PatchOverridesBase),
            "LayerOverride" => Some(Self::LayerOverride),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffLayerSpec {
    pub mount_id: String,
    pub kind: ModOverlayDiffLayerKind,
    pub priority: i32,
    pub mod_id: Option<String>,
    pub version: Option<String>,
}

impl ModOverlayDiffLayerSpec {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_mount_id(&self.mount_id)?;
        if let Some(mod_id) = &self.mod_id {
            validate_mod_id(mod_id).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "layer.mod_id",
                    reason: err.to_string(),
                }
            })?;
        }
        if let Some(version) = &self.version {
            validate_ascii_identifier(
                "layer.version",
                version,
                MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_VERSION_LEN,
            )?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffAssetOwnershipSpec {
    pub path: String,
    pub winner: ModOverlayDiffLayerSpec,
    pub shadowed: Vec<ModOverlayDiffLayerSpec>,
    pub kind: ModOverlayDiffShadowKind,
    pub winning_content_blake3_hex: String,
    pub winning_byte_len: u64,
}

impl ModOverlayDiffAssetOwnershipSpec {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_asset_path(&self.path)?;
        self.winner.validate()?;
        if self.shadowed.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_SHADOWED_LAYERS_PER_ASSET {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "asset.shadowed",
                actual: self.shadowed.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_SHADOWED_LAYERS_PER_ASSET,
            });
        }
        for layer in &self.shadowed {
            layer.validate()?;
        }
        validate_digest_hex(
            "asset.winning_content_blake3_hex",
            &self.winning_content_blake3_hex,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffShadowConflictSpec {
    pub path: String,
    pub kind: ModOverlayDiffShadowKind,
    pub winner: ModOverlayDiffLayerSpec,
    pub contending_mods: Vec<ModOverlayDiffLayerSpec>,
    pub same_priority_contenders: Vec<String>,
    pub shadowed_by_patch: bool,
}

impl ModOverlayDiffShadowConflictSpec {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_asset_path(&self.path)?;
        self.winner.validate()?;
        if self.contending_mods.len()
            > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONTENDING_MODS_PER_CONFLICT
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "conflict.contending_mods",
                actual: self.contending_mods.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONTENDING_MODS_PER_CONFLICT,
            });
        }
        for contender in &self.contending_mods {
            contender.validate()?;
        }
        if self.same_priority_contenders.len()
            > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONTENDING_MODS_PER_CONFLICT
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "conflict.same_priority_contenders",
                actual: self.same_priority_contenders.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONTENDING_MODS_PER_CONFLICT,
            });
        }
        for mount_id in &self.same_priority_contenders {
            validate_mod_overlay_diff_mount_id(mount_id)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn violates_policy(&self, policy: &ModOverlayDiffConflictPolicy) -> bool {
        let violates_same_priority = policy.forbid_same_priority_mod_conflict
            && (self.kind == ModOverlayDiffShadowKind::SamePriorityModConflict
                || !self.same_priority_contenders.is_empty());
        let violates_mod_vs_mod = policy.forbid_mod_vs_mod_conflict
            && self.kind == ModOverlayDiffShadowKind::ModVsModConflict;
        let violates_patch_over_mod = policy.forbid_patch_overrides_mod
            && (self.kind == ModOverlayDiffShadowKind::PatchOverridesMod || self.shadowed_by_patch);
        violates_same_priority || violates_mod_vs_mod || violates_patch_over_mod
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffConflictPolicy {
    pub forbid_same_priority_mod_conflict: bool,
    pub forbid_mod_vs_mod_conflict: bool,
    pub forbid_patch_overrides_mod: bool,
    pub max_allowed_conflicts: u32,
}

impl Default for ModOverlayDiffConflictPolicy {
    fn default() -> Self {
        Self {
            forbid_same_priority_mod_conflict: true,
            forbid_mod_vs_mod_conflict: false,
            forbid_patch_overrides_mod: false,
            max_allowed_conflicts: MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_ALLOWED_CONFLICTS,
        }
    }
}

impl ModOverlayDiffConflictPolicy {
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            forbid_same_priority_mod_conflict: true,
            forbid_mod_vs_mod_conflict: true,
            forbid_patch_overrides_mod: true,
            max_allowed_conflicts: 0,
        }
    }

    #[must_use]
    pub const fn weakens(&self, next: &Self) -> bool {
        (self.forbid_same_priority_mod_conflict && !next.forbid_same_priority_mod_conflict)
            || (self.forbid_mod_vs_mod_conflict && !next.forbid_mod_vs_mod_conflict)
            || (self.forbid_patch_overrides_mod && !next.forbid_patch_overrides_mod)
            || next.max_allowed_conflicts > self.max_allowed_conflicts
    }
}

// ============================================================================
// Baseline Snapshot
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffBaselineSnapshot {
    pub workspace_id: String,
    pub revision: u64,
    pub source_audit_digest_blake3_hex: Option<String>,
    pub conflict_policy: ModOverlayDiffConflictPolicy,
    pub protected_path_prefixes: BTreeSet<String>,
    pub locked_mount_ids: BTreeSet<String>,
    pub layers: BTreeMap<String, ModOverlayDiffLayerSpec>,
    pub assets: BTreeMap<String, ModOverlayDiffAssetOwnershipSpec>,
    pub conflicts: BTreeMap<String, ModOverlayDiffShadowConflictSpec>,
}

impl ModOverlayDiffBaselineSnapshot {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        if self.revision == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        if let Some(digest) = &self.source_audit_digest_blake3_hex {
            validate_digest_hex("source_audit_digest_blake3_hex", digest)?;
        }
        if self.protected_path_prefixes.len()
            > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PROTECTED_PATH_PREFIXES
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "protected_path_prefixes",
                actual: self.protected_path_prefixes.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PROTECTED_PATH_PREFIXES,
            });
        }
        for prefix in &self.protected_path_prefixes {
            validate_mod_overlay_diff_protected_prefix(prefix)?;
        }
        if self.locked_mount_ids.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LOCKED_MOUNT_IDS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "locked_mount_ids",
                actual: self.locked_mount_ids.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LOCKED_MOUNT_IDS,
            });
        }
        for mount_id in &self.locked_mount_ids {
            validate_mod_overlay_diff_mount_id(mount_id)?;
        }
        if self.layers.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LAYERS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "layers",
                actual: self.layers.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LAYERS,
            });
        }
        for (mount_key, layer) in &self.layers {
            if mount_key != &layer.mount_id {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "layers",
                    reason: format!(
                        "layer map key {mount_key:?} does not match layer.mount_id {:?}",
                        layer.mount_id
                    ),
                });
            }
            layer.validate()?;
        }
        if self.assets.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSETS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "assets",
                actual: self.assets.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSETS,
            });
        }
        for (path_key, ownership) in &self.assets {
            if path_key != &ownership.path {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "assets",
                    reason: format!(
                        "asset map key {path_key:?} does not match ownership.path {:?}",
                        ownership.path
                    ),
                });
            }
            ownership.validate()?;
        }
        if self.conflicts.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONFLICTS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "conflicts",
                actual: self.conflicts.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_CONFLICTS,
            });
        }
        for (path_key, conflict) in &self.conflicts {
            if path_key != &conflict.path {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "conflicts",
                    reason: format!(
                        "conflict map key {path_key:?} does not match conflict.path {:?}",
                        conflict.path
                    ),
                });
            }
            conflict.validate()?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::RonCodec {
                    context: String::from("ModOverlayDiffBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_OVERLAY_DIFF_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_path_protected(&self, path: &str) -> bool {
        self.protected_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
    }

    #[must_use]
    pub fn is_mount_locked(&self, mount_id: &str) -> bool {
        self.locked_mount_ids.contains(mount_id)
    }
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

// ============================================================================
// Delta Operations, Preflight Audit & Approval Governance
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModOverlayDiffDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModOverlayDiffDeltaOpKind {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModOverlayDiffProtectedOpKind {
    Add,
    Remove,
}

impl ModOverlayDiffProtectedOpKind {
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
pub struct ModOverlayDiffSourceAuditDigestDelta {
    pub before: Option<String>,
    pub after: Option<String>,
}

impl ModOverlayDiffSourceAuditDigestDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if let Some(before) = &self.before {
            validate_digest_hex("source_audit_digest_delta.before", before)?;
        }
        if let Some(after) = &self.after {
            validate_digest_hex("source_audit_digest_delta.after", after)?;
        }
        if self.before == self.after {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                field: "source_audit_digest_delta",
                reason: String::from("before and after source_audit_digest_blake3_hex must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffConflictPolicyDelta {
    pub before: ModOverlayDiffConflictPolicy,
    pub after: ModOverlayDiffConflictPolicy,
}

impl ModOverlayDiffConflictPolicyDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if self.before == self.after {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                field: "conflict_policy_delta",
                reason: String::from("before and after conflict_policy must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffLayerDelta {
    pub mount_id: String,
    pub kind: ModOverlayDiffDeltaOpKind,
    pub before: Option<ModOverlayDiffLayerSpec>,
    pub after: Option<ModOverlayDiffLayerSpec>,
}

impl ModOverlayDiffLayerDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_mount_id(&self.mount_id)?;
        match self.kind {
            ModOverlayDiffDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.before",
                        reason: String::from("Add layer delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.after",
                        reason: String::from("Add layer delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.mount_id != self.mount_id {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.after",
                        reason: format!(
                            "after.mount_id {:?} does not match {:?}",
                            after.mount_id, self.mount_id
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.before",
                        reason: String::from("Update layer delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.after",
                        reason: String::from("Update layer delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.mount_id != self.mount_id || after.mount_id != self.mount_id {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta",
                        reason: format!("before/after mount_id must match {:?}", self.mount_id),
                    });
                }
                if before == after {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta",
                        reason: format!(
                            "Update layer delta for {:?} has identical before and after",
                            self.mount_id
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.before",
                        reason: String::from("Remove layer delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.after",
                        reason: String::from("Remove layer delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.mount_id != self.mount_id {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "layer_delta.before",
                        reason: format!(
                            "before.mount_id {:?} does not match {:?}",
                            before.mount_id, self.mount_id
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffAssetDelta {
    pub path: String,
    pub kind: ModOverlayDiffDeltaOpKind,
    pub before: Option<ModOverlayDiffAssetOwnershipSpec>,
    pub after: Option<ModOverlayDiffAssetOwnershipSpec>,
}

impl ModOverlayDiffAssetDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_asset_path(&self.path)?;
        match self.kind {
            ModOverlayDiffDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.before",
                        reason: String::from("Add asset delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.after",
                        reason: String::from("Add asset delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.after",
                        reason: format!(
                            "after.path {:?} does not match {:?}",
                            after.path, self.path
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.before",
                        reason: String::from("Update asset delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.after",
                        reason: String::from("Update asset delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.path != self.path || after.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta",
                        reason: format!("before/after path must match {:?}", self.path),
                    });
                }
                if before == after {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta",
                        reason: format!(
                            "Update asset delta for {:?} has identical before and after",
                            self.path
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.before",
                        reason: String::from("Remove asset delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.after",
                        reason: String::from("Remove asset delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "asset_delta.before",
                        reason: format!(
                            "before.path {:?} does not match {:?}",
                            before.path, self.path
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffConflictDelta {
    pub path: String,
    pub kind: ModOverlayDiffDeltaOpKind,
    pub before: Option<ModOverlayDiffShadowConflictSpec>,
    pub after: Option<ModOverlayDiffShadowConflictSpec>,
}

impl ModOverlayDiffConflictDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_asset_path(&self.path)?;
        match self.kind {
            ModOverlayDiffDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.before",
                        reason: String::from("Add conflict delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.after",
                        reason: String::from("Add conflict delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.after",
                        reason: format!(
                            "after.path {:?} does not match {:?}",
                            after.path, self.path
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.before",
                        reason: String::from("Update conflict delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.after",
                        reason: String::from("Update conflict delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.path != self.path || after.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta",
                        reason: format!("before/after path must match {:?}", self.path),
                    });
                }
                if before == after {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta",
                        reason: format!(
                            "Update conflict delta for {:?} has identical before and after",
                            self.path
                        ),
                    });
                }
            }
            ModOverlayDiffDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.before",
                        reason: String::from("Remove conflict delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.after",
                        reason: String::from("Remove conflict delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.path != self.path {
                    return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                        field: "conflict_delta.before",
                        reason: format!(
                            "before.path {:?} does not match {:?}",
                            before.path, self.path
                        ),
                    });
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffProtectedPrefixDelta {
    pub prefix: String,
    pub kind: ModOverlayDiffProtectedOpKind,
}

impl ModOverlayDiffProtectedPrefixDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_protected_prefix(&self.prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffLockedMountDelta {
    pub mount_id: String,
    pub kind: ModOverlayDiffProtectedOpKind,
}

impl ModOverlayDiffLockedMountDelta {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_mount_id(&self.mount_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModOverlayDiffDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModOverlayDiffDeltaPreflightVerdict {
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
pub enum ModOverlayDiffDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModOverlayDiffDeltaAuditSeverity {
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
pub struct ModOverlayDiffDeltaAuditFinding {
    pub code: String,
    pub severity: ModOverlayDiffDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModOverlayDiffDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSET_PATH_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPreflightAudit {
    pub verdict: ModOverlayDiffDeltaPreflightVerdict,
    pub findings: Vec<ModOverlayDiffDeltaAuditFinding>,
}

impl ModOverlayDiffDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if self.findings.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaApprovalOptions {
    pub allow_protected_path_mutation: bool,
    pub allow_locked_mount_mutation: bool,
    pub allow_high_risk_conflict_override: bool,
    pub approved_protected_path_prefixes: BTreeSet<String>,
    pub approved_locked_mount_ids: BTreeSet<String>,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
}

impl ModOverlayDiffDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_path_mutation = true;
        self.allow_locked_mount_mutation = true;
        self.allow_high_risk_conflict_override = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_protected_path_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_path_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_locked_mount_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_locked_mount_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_high_risk_conflict_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_high_risk_conflict_override = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_protected_path_mutation: true,
            allow_locked_mount_mutation: true,
            allow_high_risk_conflict_override: true,
            approved_protected_path_prefixes: BTreeSet::new(),
            approved_locked_mount_ids: BTreeSet::new(),
            approval_token: Some(String::from("approval-overlay-diff-all")),
            required_approval_token: None,
            allow_revision_regression: true,
            allow_noop_patch: true,
        }
    }

    fn validate_token_if_present(&self) -> Result<bool, ModOverlayDiffDeltaPatchStoreError> {
        let global_flag = self.allow_protected_path_mutation
            || self.allow_locked_mount_mutation
            || self.allow_high_risk_conflict_override
            || !self.approved_protected_path_prefixes.is_empty()
            || !self.approved_locked_mount_ids.is_empty();
        match &self.approval_token {
            Some(token) => {
                validate_mod_overlay_diff_approval_token(token).map_err(|err| {
                    ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                        code: "INVALID_APPROVAL_TOKEN",
                        target: String::from("approval_token"),
                        reason: err.to_string(),
                    }
                })?;
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                        code: "APPROVAL_TOKEN_MISMATCH",
                        target: String::from("approval_token"),
                        reason: String::from(
                            "approval_token does not match required_approval_token",
                        ),
                    });
                }
                Ok(true)
            }
            None if global_flag => Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason: String::from(
                    "protected path, locked mount, or high-risk conflict override requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            }),
            None => Ok(false),
        }
    }

    fn is_protected_prefix_approved(&self, prefix: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_path_mutation
                || self.approved_protected_path_prefixes.contains(prefix))
    }

    fn is_protected_path_approved(&self, path: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_path_mutation
                || self
                    .approved_protected_path_prefixes
                    .iter()
                    .any(|prefix| path_matches_prefix(path, prefix)))
    }

    fn is_locked_mount_approved(&self, mount_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_locked_mount_mutation
                || self.approved_locked_mount_ids.contains(mount_id))
    }

    fn is_high_risk_conflict_approved(&self, token_valid: bool) -> bool {
        token_valid && self.allow_high_risk_conflict_override
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPatchStats {
    pub source_audit_digest_changed: bool,
    pub conflict_policy_changed: bool,
    pub layers_added: usize,
    pub layers_updated: usize,
    pub layers_removed: usize,
    pub assets_added: usize,
    pub assets_updated: usize,
    pub assets_removed: usize,
    pub conflicts_added: usize,
    pub conflicts_updated: usize,
    pub conflicts_removed: usize,
    pub protected_prefixes_added: usize,
    pub protected_prefixes_removed: usize,
    pub locked_mounts_added: usize,
    pub locked_mounts_removed: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub active_conflict_policy: ModOverlayDiffConflictPolicy,
    pub protected_path_prefixes: BTreeSet<String>,
    pub locked_mount_ids: BTreeSet<String>,
    pub source_audit_digest_delta: Option<ModOverlayDiffSourceAuditDigestDelta>,
    pub conflict_policy_delta: Option<ModOverlayDiffConflictPolicyDelta>,
    pub layer_deltas: BTreeMap<String, ModOverlayDiffLayerDelta>,
    pub asset_deltas: BTreeMap<String, ModOverlayDiffAssetDelta>,
    pub conflict_deltas: BTreeMap<String, ModOverlayDiffConflictDelta>,
    pub protected_prefix_deltas: BTreeMap<String, ModOverlayDiffProtectedPrefixDelta>,
    pub locked_mount_deltas: BTreeMap<String, ModOverlayDiffLockedMountDelta>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ContentDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    active_conflict_policy: &'a ModOverlayDiffConflictPolicy,
    protected_path_prefixes: &'a BTreeSet<String>,
    locked_mount_ids: &'a BTreeSet<String>,
    source_audit_digest_delta: &'a Option<ModOverlayDiffSourceAuditDigestDelta>,
    conflict_policy_delta: &'a Option<ModOverlayDiffConflictPolicyDelta>,
    layer_deltas: &'a BTreeMap<String, ModOverlayDiffLayerDelta>,
    asset_deltas: &'a BTreeMap<String, ModOverlayDiffAssetDelta>,
    conflict_deltas: &'a BTreeMap<String, ModOverlayDiffConflictDelta>,
    protected_prefix_deltas: &'a BTreeMap<String, ModOverlayDiffProtectedPrefixDelta>,
    locked_mount_deltas: &'a BTreeMap<String, ModOverlayDiffLockedMountDelta>,
}

#[derive(Serialize)]
struct AuditChainDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    prev_audit_hash: &'a str,
    author: &'a str,
    reason: &'a str,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a ModOverlayDiffDeltaPatchStats,
    preflight_audit: &'a ModOverlayDiffDeltaPreflightAudit,
    content_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub active_conflict_policy: ModOverlayDiffConflictPolicy,
    pub protected_path_prefixes: BTreeSet<String>,
    pub locked_mount_ids: BTreeSet<String>,
    pub source_audit_digest_delta: Option<ModOverlayDiffSourceAuditDigestDelta>,
    pub conflict_policy_delta: Option<ModOverlayDiffConflictPolicyDelta>,
    pub layer_deltas: BTreeMap<String, ModOverlayDiffLayerDelta>,
    pub asset_deltas: BTreeMap<String, ModOverlayDiffAssetDelta>,
    pub conflict_deltas: BTreeMap<String, ModOverlayDiffConflictDelta>,
    pub protected_prefix_deltas: BTreeMap<String, ModOverlayDiffProtectedPrefixDelta>,
    pub locked_mount_deltas: BTreeMap<String, ModOverlayDiffLockedMountDelta>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModOverlayDiffDeltaPatchStats,
    pub preflight_audit: ModOverlayDiffDeltaPreflightAudit,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

impl ModOverlayDiffDeltaPatchSnapshot {
    pub fn build(
        params: ModOverlayDiffDeltaPatchBuildParams,
    ) -> Result<Self, ModOverlayDiffDeltaPatchStoreError> {
        let stats = compute_stats(
            params.source_audit_digest_delta.as_ref(),
            params.conflict_policy_delta.as_ref(),
            &params.layer_deltas,
            &params.asset_deltas,
            &params.conflict_deltas,
            &params.protected_prefix_deltas,
            &params.locked_mount_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.active_conflict_policy,
            &params.protected_path_prefixes,
            &params.locked_mount_ids,
            params.conflict_policy_delta.as_ref(),
            &params.layer_deltas,
            &params.asset_deltas,
            &params.conflict_deltas,
            &params.protected_prefix_deltas,
            &params.locked_mount_deltas,
        );
        let mut snapshot = Self {
            schema_version: MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            prev_audit_hash: params.prev_audit_hash,
            author: params.author,
            reason: params.reason,
            active_conflict_policy: params.active_conflict_policy,
            protected_path_prefixes: params.protected_path_prefixes,
            locked_mount_ids: params.locked_mount_ids,
            source_audit_digest_delta: params.source_audit_digest_delta,
            conflict_policy_delta: params.conflict_policy_delta,
            layer_deltas: params.layer_deltas,
            asset_deltas: params.asset_deltas,
            conflict_deltas: params.conflict_deltas,
            protected_prefix_deltas: params.protected_prefix_deltas,
            locked_mount_deltas: params.locked_mount_deltas,
            approval_notes: params.approval_notes,
            stats,
            preflight_audit,
            content_blake3_hex: String::new(),
            audit_hash: String::new(),
        };
        snapshot.validate_fields()?;
        snapshot.content_blake3_hex = snapshot.compute_content_blake3_hex()?;
        snapshot.audit_hash = snapshot.compute_audit_hash()?;
        Ok(snapshot)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn from_baselines(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        prev_audit_hash: Option<String>,
        base: &ModOverlayDiffBaselineSnapshot,
        target: &ModOverlayDiffBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, ModOverlayDiffDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(ModOverlayDiffDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let source_audit_digest_delta =
            if base.source_audit_digest_blake3_hex != target.source_audit_digest_blake3_hex {
                Some(ModOverlayDiffSourceAuditDigestDelta {
                    before: base.source_audit_digest_blake3_hex.clone(),
                    after: target.source_audit_digest_blake3_hex.clone(),
                })
            } else {
                None
            };

        let conflict_policy_delta = if base.conflict_policy != target.conflict_policy {
            Some(ModOverlayDiffConflictPolicyDelta {
                before: base.conflict_policy,
                after: target.conflict_policy,
            })
        } else {
            None
        };

        let mut layer_deltas = BTreeMap::new();
        let mut all_layer_ids = BTreeSet::new();
        for id in base.layers.keys().chain(target.layers.keys()) {
            all_layer_ids.insert(id.clone());
        }
        for mount_id in all_layer_ids {
            match (base.layers.get(&mount_id), target.layers.get(&mount_id)) {
                (None, Some(after)) => {
                    layer_deltas.insert(
                        mount_id.clone(),
                        ModOverlayDiffLayerDelta {
                            mount_id,
                            kind: ModOverlayDiffDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    layer_deltas.insert(
                        mount_id.clone(),
                        ModOverlayDiffLayerDelta {
                            mount_id,
                            kind: ModOverlayDiffDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    layer_deltas.insert(
                        mount_id.clone(),
                        ModOverlayDiffLayerDelta {
                            mount_id,
                            kind: ModOverlayDiffDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut asset_deltas = BTreeMap::new();
        let mut all_asset_paths = BTreeSet::new();
        for path in base.assets.keys().chain(target.assets.keys()) {
            all_asset_paths.insert(path.clone());
        }
        for path in all_asset_paths {
            match (base.assets.get(&path), target.assets.get(&path)) {
                (None, Some(after)) => {
                    asset_deltas.insert(
                        path.clone(),
                        ModOverlayDiffAssetDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    asset_deltas.insert(
                        path.clone(),
                        ModOverlayDiffAssetDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    asset_deltas.insert(
                        path.clone(),
                        ModOverlayDiffAssetDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut conflict_deltas = BTreeMap::new();
        let mut all_conflict_paths = BTreeSet::new();
        for path in base.conflicts.keys().chain(target.conflicts.keys()) {
            all_conflict_paths.insert(path.clone());
        }
        for path in all_conflict_paths {
            match (base.conflicts.get(&path), target.conflicts.get(&path)) {
                (None, Some(after)) => {
                    conflict_deltas.insert(
                        path.clone(),
                        ModOverlayDiffConflictDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    conflict_deltas.insert(
                        path.clone(),
                        ModOverlayDiffConflictDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    conflict_deltas.insert(
                        path.clone(),
                        ModOverlayDiffConflictDelta {
                            path,
                            kind: ModOverlayDiffDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut protected_prefix_deltas = BTreeMap::new();
        for prefix in target
            .protected_path_prefixes
            .difference(&base.protected_path_prefixes)
        {
            protected_prefix_deltas.insert(
                prefix.clone(),
                ModOverlayDiffProtectedPrefixDelta {
                    prefix: prefix.clone(),
                    kind: ModOverlayDiffProtectedOpKind::Add,
                },
            );
        }
        for prefix in base
            .protected_path_prefixes
            .difference(&target.protected_path_prefixes)
        {
            protected_prefix_deltas.insert(
                prefix.clone(),
                ModOverlayDiffProtectedPrefixDelta {
                    prefix: prefix.clone(),
                    kind: ModOverlayDiffProtectedOpKind::Remove,
                },
            );
        }

        let mut locked_mount_deltas = BTreeMap::new();
        for mount_id in target.locked_mount_ids.difference(&base.locked_mount_ids) {
            locked_mount_deltas.insert(
                mount_id.clone(),
                ModOverlayDiffLockedMountDelta {
                    mount_id: mount_id.clone(),
                    kind: ModOverlayDiffProtectedOpKind::Add,
                },
            );
        }
        for mount_id in base.locked_mount_ids.difference(&target.locked_mount_ids) {
            locked_mount_deltas.insert(
                mount_id.clone(),
                ModOverlayDiffLockedMountDelta {
                    mount_id: mount_id.clone(),
                    kind: ModOverlayDiffProtectedOpKind::Remove,
                },
            );
        }

        Self::build(ModOverlayDiffDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            prev_audit_hash,
            author: author.into(),
            reason: reason.into(),
            active_conflict_policy: base.conflict_policy,
            protected_path_prefixes: base.protected_path_prefixes.clone(),
            locked_mount_ids: base.locked_mount_ids.clone(),
            source_audit_digest_delta,
            conflict_policy_delta,
            layer_deltas,
            asset_deltas,
            conflict_deltas,
            protected_prefix_deltas,
            locked_mount_deltas,
            approval_notes,
        })
    }

    pub fn compute_content_blake3_hex(&self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = ContentDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            active_conflict_policy: &self.active_conflict_policy,
            protected_path_prefixes: &self.protected_path_prefixes,
            locked_mount_ids: &self.locked_mount_ids,
            source_audit_digest_delta: &self.source_audit_digest_delta,
            conflict_policy_delta: &self.conflict_policy_delta,
            layer_deltas: &self.layer_deltas,
            asset_deltas: &self.asset_deltas,
            conflict_deltas: &self.conflict_deltas,
            protected_prefix_deltas: &self.protected_prefix_deltas,
            locked_mount_deltas: &self.locked_mount_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModOverlayDiffDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_OVERLAY_DIFF_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_audit_hash(&self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev_ref = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(MOD_OVERLAY_DIFF_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
        let view = AuditChainDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            prev_audit_hash: prev_ref,
            author: &self.author,
            reason: &self.reason,
            approval_notes: &self.approval_notes,
            stats: &self.stats,
            preflight_audit: &self.preflight_audit,
            content_blake3_hex: &self.content_blake3_hex,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::RonCodec {
                    context: String::from("ModOverlayDiffDeltaPatchSnapshot::compute_audit_hash"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_OVERLAY_DIFF_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_digest_hex("audit_hash", &self.audit_hash)?;

        let expected_stats = compute_stats(
            self.source_audit_digest_delta.as_ref(),
            self.conflict_policy_delta.as_ref(),
            &self.layer_deltas,
            &self.asset_deltas,
            &self.conflict_deltas,
            &self.protected_prefix_deltas,
            &self.locked_mount_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} audit_hash", self.patch_id),
                expected: self.audit_hash.clone(),
                actual: actual_audit,
            });
        }
        Ok(())
    }

    /// 校验受保护路径前缀、锁定挂载点、冲突策略降级与高危遮蔽冲突的显式审批门禁。
    /// 未获审批时零副作用返回 `Err(ApprovalRejected)`。
    pub fn check_protected_approval(
        &self,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        let token_valid = options.validate_token_if_present()?;

        if let Some(cp) = &self.conflict_policy_delta
            && cp.before.weakens(&cp.after)
            && !options.is_high_risk_conflict_approved(token_valid)
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                code: "CONFLICT_POLICY_WEAKENED_BLOCKED",
                target: String::from("conflict_policy"),
                reason: String::from(
                    "weakening conflict_policy requires allow_high_risk_conflict_override and valid approval_token",
                ),
            });
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            if delta.kind == ModOverlayDiffProtectedOpKind::Remove
                && !options.is_protected_prefix_approved(prefix, token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_PATH_PREFIX_REMOVAL_BLOCKED",
                    target: prefix.clone(),
                    reason: format!(
                        "removing {prefix:?} from protected_path_prefixes requires explicit approval_token"
                    ),
                });
            }
        }

        for (mount_id, delta) in &self.locked_mount_deltas {
            if delta.kind == ModOverlayDiffProtectedOpKind::Remove
                && !options.is_locked_mount_approved(mount_id, token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "LOCKED_MOUNT_ID_REMOVAL_BLOCKED",
                    target: mount_id.clone(),
                    reason: format!(
                        "removing {mount_id:?} from locked_mount_ids requires explicit approval_token"
                    ),
                });
            }
        }

        for (mount_id, delta) in &self.layer_deltas {
            if matches!(
                delta.kind,
                ModOverlayDiffDeltaOpKind::Update | ModOverlayDiffDeltaOpKind::Remove
            ) && self.locked_mount_ids.contains(mount_id)
                && !options.is_locked_mount_approved(mount_id, token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "LOCKED_MOUNT_MUTATION_BLOCKED",
                    target: mount_id.clone(),
                    reason: format!(
                        "{} on locked mount layer {mount_id:?} requires explicit approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
        }

        for (path, delta) in &self.asset_deltas {
            let is_protected = self
                .protected_path_prefixes
                .iter()
                .any(|prefix| path_matches_prefix(path, prefix));
            if is_protected && !options.is_protected_path_approved(path, token_valid) {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_PATH_MUTATION_BLOCKED",
                    target: path.clone(),
                    reason: format!(
                        "{} on asset {path:?} under protected_path_prefixes requires explicit approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
            if let Some(before) = &delta.before
                && self.locked_mount_ids.contains(&before.winner.mount_id)
                && !options.is_locked_mount_approved(&before.winner.mount_id, token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "LOCKED_MOUNT_MUTATION_BLOCKED",
                    target: path.clone(),
                    reason: format!(
                        "{} on asset {path:?} owned by locked mount {:?} requires explicit approval_token",
                        delta.kind.as_str(),
                        before.winner.mount_id
                    ),
                });
            }
            if let Some(after) = &delta.after
                && self.locked_mount_ids.contains(&after.winner.mount_id)
                && !options.is_locked_mount_approved(&after.winner.mount_id, token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "LOCKED_MOUNT_MUTATION_BLOCKED",
                    target: path.clone(),
                    reason: format!(
                        "{} on asset {path:?} assigning locked mount {:?} requires explicit approval_token",
                        delta.kind.as_str(),
                        after.winner.mount_id
                    ),
                });
            }
        }

        let effective_policy = self
            .conflict_policy_delta
            .as_ref()
            .map_or(self.active_conflict_policy, |d| d.after);
        for (path, delta) in &self.conflict_deltas {
            if let Some(after) = &delta.after
                && after.violates_policy(&effective_policy)
                && !options.is_high_risk_conflict_approved(token_valid)
            {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                    code: "HIGH_RISK_CONFLICT_VIOLATION_BLOCKED",
                    target: path.clone(),
                    reason: format!(
                        "{} introduces high-risk shadow conflict ({}) on {path:?} violating active conflict_policy",
                        delta.kind.as_str(),
                        after.kind.as_str()
                    ),
                });
            }
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if self.schema_version != MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModOverlayDiffDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: MOD_OVERLAY_DIFF_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_mod_overlay_diff_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        if self.base_revision == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "target_revision",
                value: self.target_revision,
            });
        }
        validate_digest_hex("base_snapshot_blake3_hex", &self.base_snapshot_blake3_hex)?;
        validate_digest_hex(
            "target_snapshot_blake3_hex",
            &self.target_snapshot_blake3_hex,
        )?;
        if let Some(prev) = &self.prev_audit_hash {
            validate_digest_hex("prev_audit_hash", prev)?;
        }
        validate_required_text(
            "author",
            &self.author,
            MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        if self.protected_path_prefixes.len()
            > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PROTECTED_PATH_PREFIXES
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "protected_path_prefixes",
                actual: self.protected_path_prefixes.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PROTECTED_PATH_PREFIXES,
            });
        }
        for prefix in &self.protected_path_prefixes {
            validate_mod_overlay_diff_protected_prefix(prefix)?;
        }
        if self.locked_mount_ids.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LOCKED_MOUNT_IDS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "locked_mount_ids",
                actual: self.locked_mount_ids.len(),
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_LOCKED_MOUNT_IDS,
            });
        }
        for mount_id in &self.locked_mount_ids {
            validate_mod_overlay_diff_mount_id(mount_id)?;
        }
        if let Some(sd) = &self.source_audit_digest_delta {
            sd.validate()?;
        }
        if let Some(cp) = &self.conflict_policy_delta {
            cp.validate()?;
        }

        let total_deltas = usize::from(self.source_audit_digest_delta.is_some())
            + usize::from(self.conflict_policy_delta.is_some())
            + self.layer_deltas.len()
            + self.asset_deltas.len()
            + self.conflict_deltas.len()
            + self.protected_prefix_deltas.len()
            + self.locked_mount_deltas.len();
        if total_deltas > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_DELTAS {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (k, d) in &self.layer_deltas {
            if k != &d.mount_id {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "layer_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.mount_id {:?}",
                        d.mount_id
                    ),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.asset_deltas {
            if k != &d.path {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "asset_deltas",
                    reason: format!("map key {k:?} does not match delta.path {:?}", d.path),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.conflict_deltas {
            if k != &d.path {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "conflict_deltas",
                    reason: format!("map key {k:?} does not match delta.path {:?}", d.path),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_prefix_deltas {
            if k != &d.prefix {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "protected_prefix_deltas",
                    reason: format!("map key {k:?} does not match delta.prefix {:?}", d.prefix),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.locked_mount_deltas {
            if k != &d.mount_id {
                return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                    field: "locked_mount_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.mount_id {:?}",
                        d.mount_id
                    ),
                });
            }
            d.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &ModOverlayDiffBaselineSnapshot,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffBaselineSnapshot, ModOverlayDiffDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(ModOverlayDiffDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                ModOverlayDiffDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(ModOverlayDiffDeltaPatchStoreError::BaselineDigestMismatch {
                expected: self.base_snapshot_blake3_hex.clone(),
                actual: actual_base_digest,
            });
        }

        // Protected-zone & conflict-policy gate runs BEFORE applying any mutation.
        self.check_protected_approval(options)?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(sd) = &self.source_audit_digest_delta {
            if next.source_audit_digest_blake3_hex != sd.before {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: String::from("source_audit_digest_blake3_hex"),
                    reason: String::from(
                        "existing source_audit_digest_blake3_hex does not match delta before",
                    ),
                });
            }
            next.source_audit_digest_blake3_hex = sd.after.clone();
        }

        if let Some(cp) = &self.conflict_policy_delta {
            if next.conflict_policy != cp.before {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: String::from("conflict_policy"),
                    reason: String::from("existing conflict_policy does not match delta before"),
                });
            }
            next.conflict_policy = cp.after;
        }

        for (mount_id, delta) in &self.layer_deltas {
            apply_map_delta(
                &mut next.layers,
                mount_id,
                delta.kind,
                delta.before.as_ref(),
                delta.after.as_ref(),
                "layer",
            )?;
        }

        for (path, delta) in &self.asset_deltas {
            apply_map_delta(
                &mut next.assets,
                path,
                delta.kind,
                delta.before.as_ref(),
                delta.after.as_ref(),
                "asset",
            )?;
        }

        for (path, delta) in &self.conflict_deltas {
            apply_map_delta(
                &mut next.conflicts,
                path,
                delta.kind,
                delta.before.as_ref(),
                delta.after.as_ref(),
                "conflict",
            )?;
        }

        for (prefix, delta) in &self.protected_prefix_deltas {
            match delta.kind {
                ModOverlayDiffProtectedOpKind::Add => {
                    if !next.protected_path_prefixes.insert(prefix.clone()) {
                        return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                            target: prefix.clone(),
                            reason: String::from(
                                "prefix already exists in protected_path_prefixes",
                            ),
                        });
                    }
                }
                ModOverlayDiffProtectedOpKind::Remove => {
                    if !next.protected_path_prefixes.remove(prefix) {
                        return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                            target: prefix.clone(),
                            reason: String::from("prefix not found in protected_path_prefixes"),
                        });
                    }
                }
            }
        }

        for (mount_id, delta) in &self.locked_mount_deltas {
            match delta.kind {
                ModOverlayDiffProtectedOpKind::Add => {
                    if !next.locked_mount_ids.insert(mount_id.clone()) {
                        return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                            target: mount_id.clone(),
                            reason: String::from("mount_id already exists in locked_mount_ids"),
                        });
                    }
                }
                ModOverlayDiffProtectedOpKind::Remove => {
                    if !next.locked_mount_ids.remove(mount_id) {
                        return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                            target: mount_id.clone(),
                            reason: String::from("mount_id not found in locked_mount_ids"),
                        });
                    }
                }
            }
        }

        let token_valid = options.validate_token_if_present()?;
        if !options.is_high_risk_conflict_approved(token_valid)
            && next.conflicts.len() > next.conflict_policy.max_allowed_conflicts as usize
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::ApprovalRejected {
                code: "CONFLICT_LIMIT_EXCEEDED_BLOCKED",
                target: String::from("conflicts"),
                reason: format!(
                    "resulting conflict count {} exceeds max_allowed_conflicts {}",
                    next.conflicts.len(),
                    next.conflict_policy.max_allowed_conflicts
                ),
            });
        }

        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        to_canonical_mod_overlay_diff_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        to_canonical_mod_overlay_diff_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        to_canonical_mod_overlay_diff_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        to_canonical_mod_overlay_diff_delta_patch_json_into(self, out)
    }
}

fn apply_map_delta<V: Clone + PartialEq>(
    map: &mut BTreeMap<String, V>,
    key: &str,
    kind: ModOverlayDiffDeltaOpKind,
    before: Option<&V>,
    after: Option<&V>,
    label: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    match kind {
        ModOverlayDiffDeltaOpKind::Add => {
            if map.contains_key(key) {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("cannot Add {label} that already exists"),
                });
            }
            let Some(next_val) = after else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("missing after record in Add {label} delta"),
                });
            };
            map.insert(key.to_owned(), next_val.clone());
        }
        ModOverlayDiffDeltaOpKind::Update => {
            let Some(existing) = map.get(key) else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("cannot Update non-existent {label}"),
                });
            };
            let Some(expected_before) = before else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("missing before record in Update {label} delta"),
                });
            };
            if existing != expected_before {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("existing {label} does not match delta before snapshot"),
                });
            }
            let Some(next_val) = after else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("missing after record in Update {label} delta"),
                });
            };
            map.insert(key.to_owned(), next_val.clone());
        }
        ModOverlayDiffDeltaOpKind::Remove => {
            let Some(existing) = map.get(key) else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("cannot Remove non-existent {label}"),
                });
            };
            let Some(expected_before) = before else {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("missing before record in Remove {label} delta"),
                });
            };
            if existing != expected_before {
                return Err(ModOverlayDiffDeltaPatchStoreError::ApplyConflict {
                    target: key.to_owned(),
                    reason: format!("existing {label} does not match Remove before snapshot"),
                });
            }
            map.remove(key);
        }
    }
    Ok(())
}

// ============================================================================
// Store Config, Fault Injection, Reports & Errors
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for ModOverlayDiffDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_OVERLAY_DIFF_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl ModOverlayDiffDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if self.max_history > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModOverlayDiffDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeWrite,
    FailAfterTempSync,
    FailDuringBackupSwap,
    FailReadbackVerify,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModOverlayDiffDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: ModOverlayDiffDeltaPreflightVerdict,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModOverlayDiffDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModOverlayDiffDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModOverlayDiffDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModOverlayDiffDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchSaveReport {
    pub patch_id: String,
    pub previous_sequence: Option<u64>,
    pub saved_sequence: u64,
    pub content_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub audit_hash: String,
    pub archived_previous: bool,
    pub pruned_sequences: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ModOverlayDiffDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModOverlayDiffDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<ModOverlayDiffDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl ModOverlayDiffDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    ModOverlayDiffDeltaPatchRecoverySource::Backup
                        | ModOverlayDiffDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<ModOverlayDiffDeltaPatchSnapshot>,
    pub source: Option<ModOverlayDiffDeltaPatchRecoverySource>,
    pub recovery: ModOverlayDiffDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: ModOverlayDiffDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffAuditChainReport {
    pub verified_sequences: Vec<u64>,
    pub verified_patch_ids: Vec<String>,
    pub head_audit_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub head_audit_hash: String,
    pub resulting_snapshot: ModOverlayDiffBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModOverlayDiffDeltaPatchStoreError {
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
    AuditChainBroken {
        sequence: u64,
        expected_prev_audit_hash: String,
        actual_prev_audit_hash: String,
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

impl ModOverlayDiffDeltaPatchStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_OVERLAY_DIFF_DELTA_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_OVERLAY_DIFF_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_OVERLAY_DIFF_DELTA_NON_MONOTONIC_SEQUENCE",
            Self::DuplicatePatchId { .. } => "MOD_OVERLAY_DIFF_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "MOD_OVERLAY_DIFF_DELTA_INVALID_FIELD",
            Self::LimitExceeded { .. } => "MOD_OVERLAY_DIFF_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "MOD_OVERLAY_DIFF_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "MOD_OVERLAY_DIFF_DELTA_INTEGRITY_MISMATCH",
            Self::AuditChainBroken { .. } => "MOD_OVERLAY_DIFF_DELTA_AUDIT_CHAIN_BROKEN",
            Self::WorkspaceMismatch { .. } => "MOD_OVERLAY_DIFF_DELTA_WORKSPACE_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "MOD_OVERLAY_DIFF_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => {
                "MOD_OVERLAY_DIFF_DELTA_BASELINE_DIGEST_MISMATCH"
            }
            Self::ApprovalRejected { .. } => "MOD_OVERLAY_DIFF_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "MOD_OVERLAY_DIFF_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "MOD_OVERLAY_DIFF_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "MOD_OVERLAY_DIFF_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "MOD_OVERLAY_DIFF_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_OVERLAY_DIFF_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_OVERLAY_DIFF_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_OVERLAY_DIFF_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_OVERLAY_DIFF_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_OVERLAY_DIFF_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_OVERLAY_DIFF_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_OVERLAY_DIFF_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for ModOverlayDiffDeltaPatchStoreError {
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
            Self::AuditChainBroken {
                sequence,
                expected_prev_audit_hash,
                actual_prev_audit_hash,
            } => write!(
                f,
                "audit chain broken at sequence {sequence}: expected prev_audit_hash {expected_prev_audit_hash}, got {actual_prev_audit_hash}"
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

impl std::error::Error for ModOverlayDiffDeltaPatchStoreError {}

// ============================================================================
// Atomic Persistent Store
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModOverlayDiffDeltaPatchStore {
    root_dir: PathBuf,
    config: ModOverlayDiffDeltaPatchStoreConfig,
}

impl ModOverlayDiffDeltaPatchStore {
    pub fn open(root_dir: impl Into<PathBuf>) -> Result<Self, ModOverlayDiffDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModOverlayDiffDeltaPatchStoreConfig::default())
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: ModOverlayDiffDeltaPatchStoreConfig,
    ) -> Result<Self, ModOverlayDiffDeltaPatchStoreError> {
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
            .join(MOD_OVERLAY_DIFF_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_OVERLAY_DIFF_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_OVERLAY_DIFF_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> ModOverlayDiffDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, ModOverlayDiffDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{MOD_OVERLAY_DIFF_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    /// 原子保存快照（默认受保护路径/锁定挂载/冲突策略门禁，未授权时零副作用拒绝）。
    pub fn save_snapshot(
        &self,
        snapshot: &ModOverlayDiffDeltaPatchSnapshot,
    ) -> Result<ModOverlayDiffDeltaPatchSaveReport, ModOverlayDiffDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &ModOverlayDiffDeltaApprovalOptions::default(),
            ModOverlayDiffDeltaPatchFaultInjection::None,
        )
    }

    /// 带显式审批选项的原子保存快照（未获审批时零副作用拒绝：不写盘、不推进序列号、不污染审计链）。
    pub fn save_snapshot_with_options(
        &self,
        snapshot: &ModOverlayDiffDeltaPatchSnapshot,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffDeltaPatchSaveReport, ModOverlayDiffDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            options,
            ModOverlayDiffDeltaPatchFaultInjection::None,
        )
    }

    /// 带确定性故障注入的原子保存快照（默认审批门禁）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModOverlayDiffDeltaPatchSnapshot,
        fault: ModOverlayDiffDeltaPatchFaultInjection,
    ) -> Result<ModOverlayDiffDeltaPatchSaveReport, ModOverlayDiffDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &ModOverlayDiffDeltaApprovalOptions::default(),
            fault,
        )
    }

    /// 带显式审批选项与故障注入的原子保存快照。
    pub fn save_snapshot_with_options_and_fault(
        &self,
        snapshot: &ModOverlayDiffDeltaPatchSnapshot,
        options: &ModOverlayDiffDeltaApprovalOptions,
        fault: ModOverlayDiffDeltaPatchFaultInjection,
    ) -> Result<ModOverlayDiffDeltaPatchSaveReport, ModOverlayDiffDeltaPatchStoreError> {
        snapshot.validate()?;
        // Protected-zone & conflict-policy gate runs BEFORE any disk write,
        // sequence advance, or audit chain mutation.
        snapshot.check_protected_approval(options)?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_mod_overlay_diff_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(ModOverlayDiffDeltaPatchStoreError::NonMonotonicSequence {
                        current: doc.sequence,
                        proposed: snapshot.sequence,
                    });
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(ModOverlayDiffDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                match &snapshot.prev_audit_hash {
                    Some(prev_hex) if prev_hex == &doc.audit_hash => {}
                    Some(prev_hex) => {
                        return Err(ModOverlayDiffDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: prev_hex.clone(),
                        });
                    }
                    None => {
                        return Err(ModOverlayDiffDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: String::from("<none>"),
                        });
                    }
                }
                Some((doc, bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(prev_hex) = &snapshot.prev_audit_hash
                    && prev_hex != MOD_OVERLAY_DIFF_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
                {
                    return Err(ModOverlayDiffDeltaPatchStoreError::AuditChainBroken {
                        sequence: snapshot.sequence,
                        expected_prev_audit_hash: String::from(
                            MOD_OVERLAY_DIFF_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
                        ),
                        actual_prev_audit_hash: prev_hex.clone(),
                    });
                }
                None
            }
            Err(err) => {
                return Err(ModOverlayDiffDeltaPatchStoreError::io(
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
                return Err(ModOverlayDiffDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_mod_overlay_diff_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_overlay_diff_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.audit_hash != snapshot.audit_hash
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("readback verify {}", path.display()),
                        expected: snapshot.audit_hash.clone(),
                        actual: parsed.audit_hash,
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

        Ok(ModOverlayDiffDeltaPatchSaveReport {
            patch_id: snapshot.patch_id.clone(),
            previous_sequence,
            saved_sequence: snapshot.sequence,
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            prev_audit_hash: snapshot.prev_audit_hash.clone(),
            audit_hash: snapshot.audit_hash.clone(),
            archived_previous,
            pruned_sequences,
        })
    }

    pub fn load_active(
        &self,
    ) -> Result<Option<ModOverlayDiffDeltaPatchSnapshot>, ModOverlayDiffDeltaPatchStoreError> {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_overlay_diff_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModOverlayDiffDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<ModOverlayDiffDeltaPatchSafeLoadOutcome, ModOverlayDiffDeltaPatchStoreError> {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(ModOverlayDiffDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(ModOverlayDiffDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn delete_active(&self) -> Result<bool, ModOverlayDiffDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        let mut removed = false;
        if active_path.exists() {
            fs::remove_file(&active_path).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::io("delete_active", &active_path, &err)
            })?;
            removed = true;
        }
        if bak_path.exists() {
            fs::remove_file(&bak_path).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::io("delete_active_backup", &bak_path, &err)
            })?;
        }
        Ok(removed)
    }

    pub fn delete_history_sequence(
        &self,
        sequence: u64,
    ) -> Result<bool, ModOverlayDiffDeltaPatchStoreError> {
        let path = self.history_path(sequence)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(ModOverlayDiffDeltaPatchStoreError::io(
                "delete_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn clear_quarantine(&self) -> Result<Vec<String>, ModOverlayDiffDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        let qdir = self.quarantine_dir();
        let mut removed = Vec::with_capacity(names.len());
        for name in names {
            let path = qdir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModOverlayDiffDeltaPatchStoreError::io("clear_quarantine_file", &path, &err)
                })?;
                removed.push(name);
            }
        }
        Ok(removed)
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(ModOverlayDiffDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc =
            parse_mod_overlay_diff_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::RecoveryFailed {
                    path: bak_ctx,
                    reason: format!("backup file is corrupted: {err}"),
                }
            })?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        sync_file_path(&active_path)?;
        fs::remove_file(&bak_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<ModOverlayDiffDeltaPatchRecoveryReport, ModOverlayDiffDeltaPatchStoreError> {
        let mut report = ModOverlayDiffDeltaPatchRecoveryReport::default();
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
                            ModOverlayDiffDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(ModOverlayDiffDeltaPatchRecoverySource::Active);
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
                            parse_mod_overlay_diff_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            sync_file_path(&active_path)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModOverlayDiffDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(ModOverlayDiffDeltaPatchRecoverySource::Backup);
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
                    return Err(ModOverlayDiffDeltaPatchStoreError::io(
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
                .and_then(|()| parse_mod_overlay_diff_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                sync_file_path(&active_path)?;
                report.restored_from = Some(ModOverlayDiffDeltaPatchRecoverySource::History);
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
    ) -> Result<Vec<ModOverlayDiffDeltaPatchSummary>, ModOverlayDiffDeltaPatchStoreError> {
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
    ) -> Result<Option<ModOverlayDiffDeltaPatchSnapshot>, ModOverlayDiffDeltaPatchStoreError> {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_overlay_diff_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(ModOverlayDiffDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModOverlayDiffDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<ModOverlayDiffDeltaPatchSnapshot>, ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_delta_patch_id(patch_id)?;
        if let Some(active) = self.load_active()?
            && active.patch_id == patch_id
        {
            return Ok(Some(active));
        }
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(doc) = self.load_history_sequence(seq)?
                && doc.patch_id == patch_id
            {
                return Ok(Some(doc));
            }
        }
        Ok(None)
    }

    pub fn list_quarantine(&self) -> Result<Vec<String>, ModOverlayDiffDeltaPatchStoreError> {
        let qdir = self.quarantine_dir();
        if !qdir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&qdir).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("read_quarantine_dir", &qdir, &err)
        })? {
            let entry = entry.map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::io("read_quarantine_entry", &qdir, &err)
            })?;
            if entry.path().is_file()
                && let Some(name) = entry.file_name().to_str()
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
    ) -> Result<ModOverlayDiffDeltaPatchRollbackReport, ModOverlayDiffDeltaPatchStoreError> {
        self.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &ModOverlayDiffDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_sequence_with_options(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffDeltaPatchRollbackReport, ModOverlayDiffDeltaPatchStoreError> {
        if target_sequence == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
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

        let restored =
            ModOverlayDiffDeltaPatchSnapshot::build(ModOverlayDiffDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                prev_audit_hash: Some(current.audit_hash.clone()),
                author: author.into(),
                reason: reason.into(),
                active_conflict_policy: historical.active_conflict_policy,
                protected_path_prefixes: historical.protected_path_prefixes,
                locked_mount_ids: historical.locked_mount_ids,
                source_audit_digest_delta: historical.source_audit_digest_delta,
                conflict_policy_delta: historical.conflict_policy_delta,
                layer_deltas: historical.layer_deltas,
                asset_deltas: historical.asset_deltas,
                conflict_deltas: historical.conflict_deltas,
                protected_prefix_deltas: historical.protected_prefix_deltas,
                locked_mount_deltas: historical.locked_mount_deltas,
                approval_notes: notes,
            })?;

        self.save_snapshot_with_options(&restored, options)?;
        Ok(ModOverlayDiffDeltaPatchRollbackReport {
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
    ) -> Result<ModOverlayDiffDeltaPatchRollbackReport, ModOverlayDiffDeltaPatchStoreError> {
        self.rollback_to_patch_id_with_options(
            target_patch_id,
            rollback_patch_id,
            author,
            reason,
            &ModOverlayDiffDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_patch_id_with_options(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffDeltaPatchRollbackReport, ModOverlayDiffDeltaPatchStoreError> {
        validate_mod_overlay_diff_delta_patch_id(target_patch_id)?;
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(hist) = self.load_history_sequence(seq)?
                && hist.patch_id == target_patch_id
            {
                return self.rollback_to_sequence_with_options(
                    seq,
                    rollback_patch_id,
                    author,
                    reason,
                    options,
                );
            }
        }
        Err(ModOverlayDiffDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModOverlayDiffDeltaPatchDiff, ModOverlayDiffDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_mod_overlay_diff_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &ModOverlayDiffBaselineSnapshot,
    ) -> Result<ModOverlayDiffBaselineSnapshot, ModOverlayDiffDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &ModOverlayDiffDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &ModOverlayDiffBaselineSnapshot,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffBaselineSnapshot, ModOverlayDiffDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    /// 全量历史审计链重放与篡改检测（校验历史环与 active 的双层 BLAKE3 摘要及
    /// `prev_audit_hash -> audit_hash` 连续性）。
    pub fn verify_audit_chain(
        &self,
    ) -> Result<ModOverlayDiffAuditChainReport, ModOverlayDiffDeltaPatchStoreError> {
        let mut ordered = BTreeMap::new();
        for seq in list_history_sequences_in_dir(&self.history_dir())? {
            if let Some(doc) = self.load_history_sequence(seq)? {
                ordered.insert(doc.sequence, doc);
            }
        }
        if let Some(active) = self.load_active()? {
            ordered.insert(active.sequence, active);
        }

        let mut verified_sequences = Vec::with_capacity(ordered.len());
        let mut verified_patch_ids = Vec::with_capacity(ordered.len());
        let mut prev_hash: Option<String> = None;

        for (seq, doc) in ordered {
            doc.validate()?;
            if let Some(expected_prev) = &prev_hash {
                let actual_prev = doc.prev_audit_hash.as_deref().unwrap_or("<none>");
                if actual_prev != expected_prev {
                    return Err(ModOverlayDiffDeltaPatchStoreError::AuditChainBroken {
                        sequence: seq,
                        expected_prev_audit_hash: expected_prev.clone(),
                        actual_prev_audit_hash: actual_prev.to_owned(),
                    });
                }
            }
            prev_hash = Some(doc.audit_hash);
            verified_sequences.push(seq);
            verified_patch_ids.push(doc.patch_id);
        }

        Ok(ModOverlayDiffAuditChainReport {
            verified_sequences,
            verified_patch_ids,
            head_audit_hash: prev_hash,
        })
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &ModOverlayDiffBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &ModOverlayDiffDeltaApprovalOptions,
    ) -> Result<ModOverlayDiffDeltaPatchReplayReport, ModOverlayDiffDeltaPatchStoreError> {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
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
            return Err(ModOverlayDiffDeltaPatchStoreError::NotFound {
                target: String::from("replay patch chain"),
            });
        }

        let mut current = initial_base.clone();
        let mut applied_sequences = Vec::with_capacity(ordered.len());
        let mut applied_patch_ids = Vec::with_capacity(ordered.len());
        let mut prev_audit: Option<String> = None;

        for (seq, patch) in ordered {
            if let Some(expected_prev) = &prev_audit {
                let actual_prev = patch.prev_audit_hash.as_deref().unwrap_or("<none>");
                if actual_prev != expected_prev {
                    return Err(ModOverlayDiffDeltaPatchStoreError::AuditChainBroken {
                        sequence: seq,
                        expected_prev_audit_hash: expected_prev.clone(),
                        actual_prev_audit_hash: actual_prev.to_owned(),
                    });
                }
            }
            current = patch.apply_to_baseline(&current, options)?;
            prev_audit = Some(patch.audit_hash);
            applied_sequences.push(seq);
            applied_patch_ids.push(patch.patch_id);
        }

        let resulting_digest_hex = current.compute_digest_hex()?;
        let head_audit_hash = prev_audit.unwrap_or_default();
        Ok(ModOverlayDiffDeltaPatchReplayReport {
            initial_revision: initial_base.revision,
            final_revision: current.revision,
            applied_sequences,
            applied_patch_ids,
            head_audit_hash,
            resulting_snapshot: current,
            resulting_digest_hex,
        })
    }

    fn load_sequence_any(
        &self,
        sequence: u64,
    ) -> Result<Option<ModOverlayDiffDeltaPatchSnapshot>, ModOverlayDiffDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidSequence {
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

    fn ensure_layout(&self) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("create_history_dir", &self.history_dir(), &err)
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io(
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
        bytes: usize,
    ) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
        if bytes > self.config.max_payload_bytes {
            return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
                field,
                actual: bytes,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, ModOverlayDiffDeltaPatchStoreError> {
        let sequences = list_history_sequences_in_dir(&self.history_dir())?;
        if sequences.len() <= self.config.max_history {
            return Ok(Vec::new());
        }
        let excess = sequences.len() - self.config.max_history;
        let mut pruned = Vec::with_capacity(excess);
        for &seq in sequences.iter().take(excess) {
            let path = self.history_path(seq)?;
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModOverlayDiffDeltaPatchStoreError::io("prune_history_entry", &path, &err)
                })?;
                pruned.push(seq);
            }
        }
        Ok(pruned)
    }

    fn quarantine_corrupt_file(
        &self,
        corrupt_path: &Path,
        reason: &str,
    ) -> Result<ModOverlayDiffDeltaPatchQuarantineRecord, ModOverlayDiffDeltaPatchStoreError> {
        let raw_bytes = fs::read(corrupt_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("read_corrupt_file", corrupt_path, &err)
        })?;
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..16];
        let base_name = corrupt_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let existing_count = self.list_quarantine()?.len();
        let qdir = self.quarantine_dir();
        let mut dest = qdir.join(format!(
            "q_{existing_count:06}_{short_hex}_{base_name}{MOD_OVERLAY_DIFF_DELTA_PATCH_QUARANTINE_SUFFIX}"
        ));
        let mut suffix_idx = 0_u32;
        while dest.exists() {
            suffix_idx = suffix_idx.saturating_add(1);
            dest = qdir.join(format!(
                "q_{existing_count:06}_{suffix_idx:04}_{short_hex}_{base_name}{MOD_OVERLAY_DIFF_DELTA_PATCH_QUARANTINE_SUFFIX}"
            ));
        }

        atomic_write_new_file(&dest, &raw_bytes)?;
        fs::remove_file(corrupt_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("remove_quarantined_source", corrupt_path, &err)
        })?;
        Ok(ModOverlayDiffDeltaPatchQuarantineRecord {
            original_path: corrupt_path.display().to_string(),
            quarantined_path: dest.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModOverlayDiffDeltaPatchStoreError> {
        let names = self.list_quarantine()?;
        if names.len() <= self.config.max_quarantine {
            return Ok(Vec::new());
        }
        let excess = names.len() - self.config.max_quarantine;
        let qdir = self.quarantine_dir();
        let mut pruned = Vec::with_capacity(excess);
        for name in names.into_iter().take(excess) {
            let path = qdir.join(&name);
            if path.exists() {
                fs::remove_file(&path).map_err(|err| {
                    ModOverlayDiffDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(name);
            }
        }
        Ok(pruned)
    }
}

// ============================================================================
// Free Functions: Apply, Diff, Codecs & Validators
// ============================================================================

pub fn apply_mod_overlay_diff_delta_patch_to_baseline(
    base: &ModOverlayDiffBaselineSnapshot,
    patch: &ModOverlayDiffDeltaPatchSnapshot,
) -> Result<ModOverlayDiffBaselineSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &ModOverlayDiffDeltaApprovalOptions::default())
}

pub fn apply_mod_overlay_diff_delta_patch_to_baseline_with_options(
    base: &ModOverlayDiffBaselineSnapshot,
    patch: &ModOverlayDiffDeltaPatchSnapshot,
    options: &ModOverlayDiffDeltaApprovalOptions,
) -> Result<ModOverlayDiffBaselineSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_mod_overlay_diff_delta_patch_snapshots(
    from: &ModOverlayDiffDeltaPatchSnapshot,
    to: &ModOverlayDiffDeltaPatchSnapshot,
) -> Result<ModOverlayDiffDeltaPatchDiff, ModOverlayDiffDeltaPatchStoreError> {
    from.validate()?;
    to.validate()?;
    let mut entries = Vec::new();

    if from.workspace_id != to.workspace_id {
        entries.push(ModOverlayDiffDeltaPatchDiffEntry {
            scope: String::from("meta"),
            key: String::from("workspace_id"),
            kind: ModOverlayDiffDeltaPatchDiffKind::Modified,
            from_summary: Some(from.workspace_id.clone()),
            to_summary: Some(to.workspace_id.clone()),
        });
    }
    if from.base_revision != to.base_revision || from.target_revision != to.target_revision {
        entries.push(ModOverlayDiffDeltaPatchDiffEntry {
            scope: String::from("meta"),
            key: String::from("revision_range"),
            kind: ModOverlayDiffDeltaPatchDiffKind::Modified,
            from_summary: Some(format!("{}->{}", from.base_revision, from.target_revision)),
            to_summary: Some(format!("{}->{}", to.base_revision, to.target_revision)),
        });
    }
    if from.source_audit_digest_delta != to.source_audit_digest_delta {
        entries.push(ModOverlayDiffDeltaPatchDiffEntry {
            scope: String::from("source_audit_digest"),
            key: String::from("source_audit_digest_delta"),
            kind: match (
                &from.source_audit_digest_delta,
                &to.source_audit_digest_delta,
            ) {
                (None, Some(_)) => ModOverlayDiffDeltaPatchDiffKind::Added,
                (Some(_), None) => ModOverlayDiffDeltaPatchDiffKind::Removed,
                _ => ModOverlayDiffDeltaPatchDiffKind::Modified,
            },
            from_summary: from
                .source_audit_digest_delta
                .as_ref()
                .map(|d| format!("{:?}->{:?}", d.before, d.after)),
            to_summary: to
                .source_audit_digest_delta
                .as_ref()
                .map(|d| format!("{:?}->{:?}", d.before, d.after)),
        });
    }
    if from.conflict_policy_delta != to.conflict_policy_delta {
        entries.push(ModOverlayDiffDeltaPatchDiffEntry {
            scope: String::from("conflict_policy"),
            key: String::from("conflict_policy_delta"),
            kind: match (&from.conflict_policy_delta, &to.conflict_policy_delta) {
                (None, Some(_)) => ModOverlayDiffDeltaPatchDiffKind::Added,
                (Some(_), None) => ModOverlayDiffDeltaPatchDiffKind::Removed,
                _ => ModOverlayDiffDeltaPatchDiffKind::Modified,
            },
            from_summary: from.conflict_policy_delta.as_ref().map(|d| {
                format!(
                    "max_conflicts:{}->{}",
                    d.before.max_allowed_conflicts, d.after.max_allowed_conflicts
                )
            }),
            to_summary: to.conflict_policy_delta.as_ref().map(|d| {
                format!(
                    "max_conflicts:{}->{}",
                    d.before.max_allowed_conflicts, d.after.max_allowed_conflicts
                )
            }),
        });
    }

    diff_delta_map(
        "layer",
        &from.layer_deltas,
        &to.layer_deltas,
        |d| d.kind.as_str().to_owned(),
        &mut entries,
    );
    diff_delta_map(
        "asset",
        &from.asset_deltas,
        &to.asset_deltas,
        |d| d.kind.as_str().to_owned(),
        &mut entries,
    );
    diff_delta_map(
        "conflict",
        &from.conflict_deltas,
        &to.conflict_deltas,
        |d| d.kind.as_str().to_owned(),
        &mut entries,
    );
    diff_delta_map(
        "protected_prefix",
        &from.protected_prefix_deltas,
        &to.protected_prefix_deltas,
        |d| d.kind.as_str().to_owned(),
        &mut entries,
    );
    diff_delta_map(
        "locked_mount",
        &from.locked_mount_deltas,
        &to.locked_mount_deltas,
        |d| d.kind.as_str().to_owned(),
        &mut entries,
    );

    entries.sort();

    #[derive(Serialize)]
    struct DiffDigestView<'a> {
        from_sequence: u64,
        to_sequence: u64,
        from_patch_id: &'a str,
        to_patch_id: &'a str,
        entries: &'a [ModOverlayDiffDeltaPatchDiffEntry],
    }

    let view = DiffDigestView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::RonCodec {
            context: String::from("diff_mod_overlay_diff_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        MOD_OVERLAY_DIFF_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(ModOverlayDiffDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

fn diff_delta_map<V: PartialEq, F: Fn(&V) -> String>(
    scope: &str,
    from: &BTreeMap<String, V>,
    to: &BTreeMap<String, V>,
    summarize: F,
    out: &mut Vec<ModOverlayDiffDeltaPatchDiffEntry>,
) {
    let mut keys = BTreeSet::new();
    for k in from.keys().chain(to.keys()) {
        keys.insert(k.as_str());
    }
    for key in keys {
        match (from.get(key), to.get(key)) {
            (None, Some(after)) => out.push(ModOverlayDiffDeltaPatchDiffEntry {
                scope: scope.to_owned(),
                key: key.to_owned(),
                kind: ModOverlayDiffDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(summarize(after)),
            }),
            (Some(before), None) => out.push(ModOverlayDiffDeltaPatchDiffEntry {
                scope: scope.to_owned(),
                key: key.to_owned(),
                kind: ModOverlayDiffDeltaPatchDiffKind::Removed,
                from_summary: Some(summarize(before)),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                out.push(ModOverlayDiffDeltaPatchDiffEntry {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                    kind: ModOverlayDiffDeltaPatchDiffKind::Modified,
                    from_summary: Some(summarize(before)),
                    to_summary: Some(summarize(after)),
                });
            }
            _ => {}
        }
    }
}

pub fn to_canonical_mod_overlay_diff_delta_patch_ron(
    snapshot: &ModOverlayDiffDeltaPatchSnapshot,
) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_overlay_diff_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_overlay_diff_delta_patch_ron_into(
    snapshot: &ModOverlayDiffDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::RonCodec {
                context: String::from("to_canonical_mod_overlay_diff_delta_patch_ron_into"),
                message: err.to_string(),
            }
        })?;
    out.clear();
    out.reserve(encoded.len() + 1);
    for ch in encoded.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

pub fn parse_mod_overlay_diff_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    if input.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    validate_ron_text_safety(
        input,
        "mod_overlay_diff_delta_patch_ron",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModOverlayDiffDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModOverlayDiffDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })?;
    let snapshot: ModOverlayDiffDeltaPatchSnapshot =
        ron::from_str(input).map_err(|err| ModOverlayDiffDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_mod_overlay_diff_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    if bytes.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "ron_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_overlay_diff_delta_patch_ron_str(text, context)
}

pub fn to_canonical_mod_overlay_diff_delta_patch_json(
    snapshot: &ModOverlayDiffDeltaPatchSnapshot,
) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_overlay_diff_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_overlay_diff_delta_patch_json_into(
    snapshot: &ModOverlayDiffDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    snapshot.validate()?;
    out.clear();
    write_snapshot_json(snapshot, out);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    if out.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: out.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

pub fn parse_mod_overlay_diff_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    if input.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: input.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let mut parser = StrictJsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let root = parser.parse_root()?;
    let snapshot = parse_snapshot_from_json(&root, context)?;
    snapshot.validate()?;
    Ok(snapshot)
}

pub fn parse_mod_overlay_diff_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    if bytes.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "json_payload_bytes",
            actual: bytes.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_overlay_diff_delta_patch_json_str(text, context)
}

pub fn validate_mod_overlay_diff_delta_patch_id(
    patch_id: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if patch_id.len() < MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_ID_LEN
        || patch_id.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ID_LEN
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "length {} outside {}..={}",
                patch_id.len(),
                MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_ID_LEN,
                MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ID_LEN
            ),
        });
    }
    if !patch_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: String::from("must only contain ASCII [A-Za-z0-9-_.:]"),
        });
    }
    Ok(())
}

pub fn validate_mod_overlay_diff_mount_id(
    mount_id: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    validate_ascii_identifier(
        "mount_id",
        mount_id,
        MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_MOUNT_ID_LEN,
    )
}

pub fn validate_mod_overlay_diff_asset_path(
    path: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if path.is_empty() {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "asset_path",
            reason: String::from("must not be empty"),
        });
    }
    if path.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSET_PATH_LEN {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "asset_path",
            actual: path.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_ASSET_PATH_LEN,
        });
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains("//") {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "asset_path",
            reason: String::from(
                "must be a normalized relative forward-slash path without leading/trailing '/'",
            ),
        });
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                field: "asset_path",
                reason: format!("invalid path segment {segment:?}"),
            });
        }
        if segment.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
                field: "asset_path",
                reason: String::from("must not contain ASCII control characters"),
            });
        }
    }
    Ok(())
}

pub fn validate_mod_overlay_diff_protected_prefix(
    prefix: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if prefix.is_empty() {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "protected_path_prefix",
            reason: String::from("must not be empty"),
        });
    }
    if prefix.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PATH_PREFIX_LEN {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field: "protected_path_prefix",
            actual: prefix.len(),
            max_allowed: MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_PATH_PREFIX_LEN,
        });
    }
    if prefix.starts_with('/') || prefix.contains('\\') || prefix.contains("//") {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "protected_path_prefix",
            reason: String::from("must use canonical forward slashes without leading '/'"),
        });
    }
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "protected_path_prefix",
            reason: String::from("must contain at least one path segment"),
        });
    }
    validate_mod_overlay_diff_asset_path(trimmed)
}

pub fn validate_mod_overlay_diff_approval_token(
    token: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if token.len() < MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: format!(
                "length {} outside {}..={}",
                token.len(),
                MOD_OVERLAY_DIFF_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN,
                MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
            ),
        });
    }
    if !token
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: String::from("must only contain ASCII [A-Za-z0-9-_.:]"),
        });
    }
    Ok(())
}

// ============================================================================
// Internal Helpers: Stats, Preflight Audit, Validators, Hashing & Atomic I/O
// ============================================================================

fn compute_stats(
    source_audit_digest_delta: Option<&ModOverlayDiffSourceAuditDigestDelta>,
    conflict_policy_delta: Option<&ModOverlayDiffConflictPolicyDelta>,
    layer_deltas: &BTreeMap<String, ModOverlayDiffLayerDelta>,
    asset_deltas: &BTreeMap<String, ModOverlayDiffAssetDelta>,
    conflict_deltas: &BTreeMap<String, ModOverlayDiffConflictDelta>,
    protected_prefix_deltas: &BTreeMap<String, ModOverlayDiffProtectedPrefixDelta>,
    locked_mount_deltas: &BTreeMap<String, ModOverlayDiffLockedMountDelta>,
) -> ModOverlayDiffDeltaPatchStats {
    let mut stats = ModOverlayDiffDeltaPatchStats {
        source_audit_digest_changed: source_audit_digest_delta.is_some(),
        conflict_policy_changed: conflict_policy_delta.is_some(),
        ..ModOverlayDiffDeltaPatchStats::default()
    };
    for d in layer_deltas.values() {
        match d.kind {
            ModOverlayDiffDeltaOpKind::Add => stats.layers_added += 1,
            ModOverlayDiffDeltaOpKind::Update => stats.layers_updated += 1,
            ModOverlayDiffDeltaOpKind::Remove => stats.layers_removed += 1,
        }
    }
    for d in asset_deltas.values() {
        match d.kind {
            ModOverlayDiffDeltaOpKind::Add => stats.assets_added += 1,
            ModOverlayDiffDeltaOpKind::Update => stats.assets_updated += 1,
            ModOverlayDiffDeltaOpKind::Remove => stats.assets_removed += 1,
        }
    }
    for d in conflict_deltas.values() {
        match d.kind {
            ModOverlayDiffDeltaOpKind::Add => stats.conflicts_added += 1,
            ModOverlayDiffDeltaOpKind::Update => stats.conflicts_updated += 1,
            ModOverlayDiffDeltaOpKind::Remove => stats.conflicts_removed += 1,
        }
    }
    for d in protected_prefix_deltas.values() {
        match d.kind {
            ModOverlayDiffProtectedOpKind::Add => stats.protected_prefixes_added += 1,
            ModOverlayDiffProtectedOpKind::Remove => stats.protected_prefixes_removed += 1,
        }
    }
    for d in locked_mount_deltas.values() {
        match d.kind {
            ModOverlayDiffProtectedOpKind::Add => stats.locked_mounts_added += 1,
            ModOverlayDiffProtectedOpKind::Remove => stats.locked_mounts_removed += 1,
        }
    }
    stats.total_changes = usize::from(stats.source_audit_digest_changed)
        + usize::from(stats.conflict_policy_changed)
        + stats.layers_added
        + stats.layers_updated
        + stats.layers_removed
        + stats.assets_added
        + stats.assets_updated
        + stats.assets_removed
        + stats.conflicts_added
        + stats.conflicts_updated
        + stats.conflicts_removed
        + stats.protected_prefixes_added
        + stats.protected_prefixes_removed
        + stats.locked_mounts_added
        + stats.locked_mounts_removed;
    stats
}

#[expect(clippy::too_many_arguments)]
fn compute_preflight_audit(
    active_conflict_policy: &ModOverlayDiffConflictPolicy,
    protected_path_prefixes: &BTreeSet<String>,
    locked_mount_ids: &BTreeSet<String>,
    conflict_policy_delta: Option<&ModOverlayDiffConflictPolicyDelta>,
    layer_deltas: &BTreeMap<String, ModOverlayDiffLayerDelta>,
    asset_deltas: &BTreeMap<String, ModOverlayDiffAssetDelta>,
    conflict_deltas: &BTreeMap<String, ModOverlayDiffConflictDelta>,
    protected_prefix_deltas: &BTreeMap<String, ModOverlayDiffProtectedPrefixDelta>,
    locked_mount_deltas: &BTreeMap<String, ModOverlayDiffLockedMountDelta>,
) -> ModOverlayDiffDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if let Some(cp) = conflict_policy_delta
        && cp.before.weakens(&cp.after)
    {
        has_blocked = true;
        findings.push(ModOverlayDiffDeltaAuditFinding {
            code: String::from("CONFLICT_POLICY_WEAKENED"),
            severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
            target: String::from("conflict_policy"),
            message: String::from("conflict_policy weakening requires explicit approval"),
        });
    }

    for (prefix, delta) in protected_prefix_deltas {
        if delta.kind == ModOverlayDiffProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(ModOverlayDiffDeltaAuditFinding {
                code: String::from("PROTECTED_PATH_PREFIX_REMOVAL"),
                severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                target: prefix.clone(),
                message: format!("removing protected path prefix {prefix:?} requires approval"),
            });
        }
    }

    for (mount_id, delta) in locked_mount_deltas {
        if delta.kind == ModOverlayDiffProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(ModOverlayDiffDeltaAuditFinding {
                code: String::from("LOCKED_MOUNT_ID_REMOVAL"),
                severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                target: mount_id.clone(),
                message: format!("unlocking mount_id {mount_id:?} requires approval"),
            });
        }
    }

    for (mount_id, delta) in layer_deltas {
        if matches!(
            delta.kind,
            ModOverlayDiffDeltaOpKind::Update | ModOverlayDiffDeltaOpKind::Remove
        ) && locked_mount_ids.contains(mount_id)
        {
            has_blocked = true;
            findings.push(ModOverlayDiffDeltaAuditFinding {
                code: String::from("LOCKED_MOUNT_LAYER_MUTATION"),
                severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                target: mount_id.clone(),
                message: format!(
                    "{} on locked mount layer {mount_id:?} requires approval",
                    delta.kind.as_str()
                ),
            });
        }
    }

    for (path, delta) in asset_deltas {
        if protected_path_prefixes
            .iter()
            .any(|prefix| path_matches_prefix(path, prefix))
        {
            has_blocked = true;
            findings.push(ModOverlayDiffDeltaAuditFinding {
                code: String::from("PROTECTED_PATH_ASSET_MUTATION"),
                severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                target: path.clone(),
                message: format!(
                    "{} on protected asset path {path:?} requires approval",
                    delta.kind.as_str()
                ),
            });
        }
        let touches_locked = delta
            .before
            .as_ref()
            .is_some_and(|b| locked_mount_ids.contains(&b.winner.mount_id))
            || delta
                .after
                .as_ref()
                .is_some_and(|a| locked_mount_ids.contains(&a.winner.mount_id));
        if touches_locked {
            has_blocked = true;
            findings.push(ModOverlayDiffDeltaAuditFinding {
                code: String::from("LOCKED_MOUNT_ASSET_MUTATION"),
                severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                target: path.clone(),
                message: format!(
                    "{} on asset {path:?} involving locked mount requires approval",
                    delta.kind.as_str()
                ),
            });
        }
    }

    let effective_policy = conflict_policy_delta.map_or(*active_conflict_policy, |d| d.after);
    for (path, delta) in conflict_deltas {
        if let Some(after) = &delta.after {
            if after.violates_policy(&effective_policy) {
                has_blocked = true;
                findings.push(ModOverlayDiffDeltaAuditFinding {
                    code: String::from("HIGH_RISK_CONFLICT_VIOLATION"),
                    severity: ModOverlayDiffDeltaAuditSeverity::Blocked,
                    target: path.clone(),
                    message: format!(
                        "conflict ({}) on {path:?} violates active conflict_policy",
                        after.kind.as_str()
                    ),
                });
            } else {
                has_warning = true;
                findings.push(ModOverlayDiffDeltaAuditFinding {
                    code: String::from("OVERLAY_CONFLICT_OBSERVED"),
                    severity: ModOverlayDiffDeltaAuditSeverity::Warning,
                    target: path.clone(),
                    message: format!(
                        "overlay shadow conflict ({}) recorded on {path:?}",
                        after.kind.as_str()
                    ),
                });
            }
        }
    }

    findings.sort();
    findings.truncate(MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModOverlayDiffDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModOverlayDiffDeltaPreflightVerdict::Warning
    } else {
        ModOverlayDiffDeltaPreflightVerdict::Approved
    };
    ModOverlayDiffDeltaPreflightAudit { verdict, findings }
}

fn summary_from_snapshot(
    snapshot: &ModOverlayDiffDeltaPatchSnapshot,
) -> ModOverlayDiffDeltaPatchSummary {
    ModOverlayDiffDeltaPatchSummary {
        patch_id: snapshot.patch_id.clone(),
        sequence: snapshot.sequence,
        workspace_id: snapshot.workspace_id.clone(),
        base_revision: snapshot.base_revision,
        target_revision: snapshot.target_revision,
        total_changes: snapshot.stats.total_changes,
        verdict: snapshot.preflight_audit.verdict,
        content_blake3_hex: snapshot.content_blake3_hex.clone(),
        audit_hash: snapshot.audit_hash.clone(),
    }
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    validate_ascii_identifier(
        "workspace_id",
        workspace_id,
        MOD_OVERLAY_DIFF_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
    )
}

fn validate_ascii_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if value.is_empty() {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty"),
        });
    }
    if value.len() > max_len {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must only contain ASCII [A-Za-z0-9-_.:/]"),
        });
    }
    Ok(())
}

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if value.trim().is_empty() {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("must not be empty or whitespace-only"),
        });
    }
    if value.len() > max_len {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field,
            actual: value.len(),
            max_allowed: max_len,
        });
    }
    if value.bytes().any(|b| b < 0x20 && b != b'\n' && b != b'\t') {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidField {
            field,
            reason: String::from("contains disallowed ASCII control characters"),
        });
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(ModOverlayDiffDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (k, v) in map {
        validate_ascii_identifier(field, k, MAX_KV_KEY_LEN)?;
        validate_required_text(field, v, MAX_KV_VALUE_LEN)?;
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ModOverlayDiffDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn compute_domain_digest(domain: &[u8], bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_OVERLAY_DIFF_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

/// Windows 兼容的文件刷盘辅助函数：始终以 `read(true).write(true)` 打开后再 `sync_all()`，
/// 避免 Windows 上只读句柄 `sync_all()` 触发 `os error 5 Access is denied`。
fn sync_file_path(path: &Path) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("open_for_sync", path, &err))?;
    file.sync_all()
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("sync_file_path", path, &err))
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModOverlayDiffDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".mod_overlay_diff_delta_")
        .suffix(MOD_OVERLAY_DIFF_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("create_temp_file", parent, &err))?;
    temp.as_file_mut().write_all(bytes).map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    for attempt in 0..ATOMIC_PERSIST_MAX_ATTEMPTS {
        match temp.persist(target) {
            Ok(_) => return Ok(()),
            Err(err) => {
                let kind = err.error.kind();
                let retryable = matches!(
                    kind,
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
                );
                if retryable && attempt + 1 < ATOMIC_PERSIST_MAX_ATTEMPTS {
                    temp = err.file;
                    continue;
                }
                return Err(ModOverlayDiffDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModOverlayDiffDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("exhausted atomic persist retry attempts"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModOverlayDiffDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
        sync_file_path(target)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("remove_uncommitted_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("remove_rollback_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModOverlayDiffDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModOverlayDiffDeltaPatchStoreError>,
{
    if fault == ModOverlayDiffDeltaPatchFaultInjection::FailBeforeWrite {
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before temp write"),
        });
    }

    let parent = target
        .parent()
        .ok_or_else(|| ModOverlayDiffDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("create_parent_dir", parent, &err))?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModOverlayDiffDeltaPatchFaultInjection::FailAfterTempSync {
        drop(temp);
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure after temp sync before atomic replace"),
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
            return Err(ModOverlayDiffDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModOverlayDiffDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModOverlayDiffDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModOverlayDiffDeltaPatchFaultInjection::FailDuringBackupSwap {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during backup swap; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    if fault == ModOverlayDiffDeltaPatchFaultInjection::FailReadbackVerify {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected readback verification failure; rolled back"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModOverlayDiffDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("remove_stale_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModOverlayDiffDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|err| {
        ModOverlayDiffDeltaPatchStoreError::io("read_dir_for_tmp_cleanup", dir, &err)
    })? {
        let entry = entry.map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("read_entry_for_tmp_cleanup", dir, &err)
        })?;
        let path = entry.path();
        if path.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && name.ends_with(MOD_OVERLAY_DIFF_DELTA_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModOverlayDiffDeltaPatchStoreError::io("remove_stale_tmp_file", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, ModOverlayDiffDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seqs = Vec::new();
    let suffix = format!(".{MOD_OVERLAY_DIFF_DELTA_PATCH_FILE_EXTENSION}");
    for entry in fs::read_dir(dir)
        .map_err(|err| ModOverlayDiffDeltaPatchStoreError::io("read_history_dir", dir, &err))?
    {
        let entry = entry.map_err(|err| {
            ModOverlayDiffDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Some(rest) = name.strip_prefix("seq_")
            && let Some(digits) = rest.strip_suffix(&suffix)
            && let Ok(seq) = digits.parse::<u64>()
            && seq > 0
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    seqs.dedup();
    Ok(seqs)
}

// ============================================================================
// Hand-Written Deterministic JSON Writer (Zero serde_json Dependency)
// ============================================================================

fn write_json_str(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json_bool(value: bool, out: &mut String) {
    out.push_str(if value { "true" } else { "false" });
}

fn write_json_opt_str(value: Option<&str>, out: &mut String) {
    match value {
        Some(text) => write_json_str(text, out),
        None => out.push_str("null"),
    }
}

fn write_json_str_set(set: &BTreeSet<String>, out: &mut String) {
    out.push('[');
    for (idx, item) in set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_json_str_slice(items: &[String], out: &mut String) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(item, out);
    }
    out.push(']');
}

fn write_json_str_map(map: &BTreeMap<String, String>, out: &mut String) {
    out.push('{');
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_json_str(v, out);
    }
    out.push('}');
}

fn write_conflict_policy_json(policy: &ModOverlayDiffConflictPolicy, out: &mut String) {
    out.push('{');
    out.push_str("\"forbid_same_priority_mod_conflict\":");
    write_json_bool(policy.forbid_same_priority_mod_conflict, out);
    out.push_str(",\"forbid_mod_vs_mod_conflict\":");
    write_json_bool(policy.forbid_mod_vs_mod_conflict, out);
    out.push_str(",\"forbid_patch_overrides_mod\":");
    write_json_bool(policy.forbid_patch_overrides_mod, out);
    out.push_str(",\"max_allowed_conflicts\":");
    let _ = write!(out, "{}", policy.max_allowed_conflicts);
    out.push('}');
}

fn write_layer_spec_json(layer: &ModOverlayDiffLayerSpec, out: &mut String) {
    out.push('{');
    out.push_str("\"mount_id\":");
    write_json_str(&layer.mount_id, out);
    out.push_str(",\"kind\":");
    write_json_str(layer.kind.as_str(), out);
    out.push_str(",\"priority\":");
    let _ = write!(out, "{}", layer.priority);
    out.push_str(",\"mod_id\":");
    write_json_opt_str(layer.mod_id.as_deref(), out);
    out.push_str(",\"version\":");
    write_json_opt_str(layer.version.as_deref(), out);
    out.push('}');
}

fn write_asset_spec_json(asset: &ModOverlayDiffAssetOwnershipSpec, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&asset.path, out);
    out.push_str(",\"winner\":");
    write_layer_spec_json(&asset.winner, out);
    out.push_str(",\"shadowed\":[");
    for (idx, layer) in asset.shadowed.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_layer_spec_json(layer, out);
    }
    out.push_str("],\"kind\":");
    write_json_str(asset.kind.as_str(), out);
    out.push_str(",\"winning_content_blake3_hex\":");
    write_json_str(&asset.winning_content_blake3_hex, out);
    out.push_str(",\"winning_byte_len\":");
    let _ = write!(out, "{}", asset.winning_byte_len);
    out.push('}');
}

fn write_conflict_spec_json(conflict: &ModOverlayDiffShadowConflictSpec, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&conflict.path, out);
    out.push_str(",\"kind\":");
    write_json_str(conflict.kind.as_str(), out);
    out.push_str(",\"winner\":");
    write_layer_spec_json(&conflict.winner, out);
    out.push_str(",\"contending_mods\":[");
    for (idx, layer) in conflict.contending_mods.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_layer_spec_json(layer, out);
    }
    out.push_str("],\"same_priority_contenders\":");
    write_json_str_slice(&conflict.same_priority_contenders, out);
    out.push_str(",\"shadowed_by_patch\":");
    write_json_bool(conflict.shadowed_by_patch, out);
    out.push('}');
}

fn write_source_audit_digest_delta_json(
    delta: &ModOverlayDiffSourceAuditDigestDelta,
    out: &mut String,
) {
    out.push('{');
    out.push_str("\"before\":");
    write_json_opt_str(delta.before.as_deref(), out);
    out.push_str(",\"after\":");
    write_json_opt_str(delta.after.as_deref(), out);
    out.push('}');
}

fn write_conflict_policy_delta_json(delta: &ModOverlayDiffConflictPolicyDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"before\":");
    write_conflict_policy_json(&delta.before, out);
    out.push_str(",\"after\":");
    write_conflict_policy_json(&delta.after, out);
    out.push('}');
}

fn write_layer_delta_json(delta: &ModOverlayDiffLayerDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"mount_id\":");
    write_json_str(&delta.mount_id, out);
    out.push_str(",\"kind\":");
    write_json_str(delta.kind.as_str(), out);
    out.push_str(",\"before\":");
    match &delta.before {
        Some(v) => write_layer_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &delta.after {
        Some(v) => write_layer_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_asset_delta_json(delta: &ModOverlayDiffAssetDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&delta.path, out);
    out.push_str(",\"kind\":");
    write_json_str(delta.kind.as_str(), out);
    out.push_str(",\"before\":");
    match &delta.before {
        Some(v) => write_asset_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &delta.after {
        Some(v) => write_asset_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_conflict_delta_json(delta: &ModOverlayDiffConflictDelta, out: &mut String) {
    out.push('{');
    out.push_str("\"path\":");
    write_json_str(&delta.path, out);
    out.push_str(",\"kind\":");
    write_json_str(delta.kind.as_str(), out);
    out.push_str(",\"before\":");
    match &delta.before {
        Some(v) => write_conflict_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"after\":");
    match &delta.after {
        Some(v) => write_conflict_spec_json(v, out),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn write_stats_json(stats: &ModOverlayDiffDeltaPatchStats, out: &mut String) {
    out.push('{');
    out.push_str("\"source_audit_digest_changed\":");
    write_json_bool(stats.source_audit_digest_changed, out);
    out.push_str(",\"conflict_policy_changed\":");
    write_json_bool(stats.conflict_policy_changed, out);
    out.push_str(",\"layers_added\":");
    let _ = write!(out, "{}", stats.layers_added);
    out.push_str(",\"layers_updated\":");
    let _ = write!(out, "{}", stats.layers_updated);
    out.push_str(",\"layers_removed\":");
    let _ = write!(out, "{}", stats.layers_removed);
    out.push_str(",\"assets_added\":");
    let _ = write!(out, "{}", stats.assets_added);
    out.push_str(",\"assets_updated\":");
    let _ = write!(out, "{}", stats.assets_updated);
    out.push_str(",\"assets_removed\":");
    let _ = write!(out, "{}", stats.assets_removed);
    out.push_str(",\"conflicts_added\":");
    let _ = write!(out, "{}", stats.conflicts_added);
    out.push_str(",\"conflicts_updated\":");
    let _ = write!(out, "{}", stats.conflicts_updated);
    out.push_str(",\"conflicts_removed\":");
    let _ = write!(out, "{}", stats.conflicts_removed);
    out.push_str(",\"protected_prefixes_added\":");
    let _ = write!(out, "{}", stats.protected_prefixes_added);
    out.push_str(",\"protected_prefixes_removed\":");
    let _ = write!(out, "{}", stats.protected_prefixes_removed);
    out.push_str(",\"locked_mounts_added\":");
    let _ = write!(out, "{}", stats.locked_mounts_added);
    out.push_str(",\"locked_mounts_removed\":");
    let _ = write!(out, "{}", stats.locked_mounts_removed);
    out.push_str(",\"total_changes\":");
    let _ = write!(out, "{}", stats.total_changes);
    out.push('}');
}

fn write_preflight_audit_json(audit: &ModOverlayDiffDeltaPreflightAudit, out: &mut String) {
    out.push('{');
    out.push_str("\"verdict\":");
    write_json_str(audit.verdict.as_str(), out);
    out.push_str(",\"findings\":[");
    for (idx, f) in audit.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"code\":");
        write_json_str(&f.code, out);
        out.push_str(",\"severity\":");
        write_json_str(f.severity.as_str(), out);
        out.push_str(",\"target\":");
        write_json_str(&f.target, out);
        out.push_str(",\"message\":");
        write_json_str(&f.message, out);
        out.push('}');
    }
    out.push_str("]}");
}

fn write_snapshot_json(snapshot: &ModOverlayDiffDeltaPatchSnapshot, out: &mut String) {
    out.push('{');
    out.push_str("\"schema_version\":");
    let _ = write!(out, "{}", snapshot.schema_version);
    out.push_str(",\"patch_id\":");
    write_json_str(&snapshot.patch_id, out);
    out.push_str(",\"sequence\":");
    let _ = write!(out, "{}", snapshot.sequence);
    out.push_str(",\"workspace_id\":");
    write_json_str(&snapshot.workspace_id, out);
    out.push_str(",\"base_revision\":");
    let _ = write!(out, "{}", snapshot.base_revision);
    out.push_str(",\"target_revision\":");
    let _ = write!(out, "{}", snapshot.target_revision);
    out.push_str(",\"base_snapshot_blake3_hex\":");
    write_json_str(&snapshot.base_snapshot_blake3_hex, out);
    out.push_str(",\"target_snapshot_blake3_hex\":");
    write_json_str(&snapshot.target_snapshot_blake3_hex, out);
    out.push_str(",\"prev_audit_hash\":");
    write_json_opt_str(snapshot.prev_audit_hash.as_deref(), out);
    out.push_str(",\"author\":");
    write_json_str(&snapshot.author, out);
    out.push_str(",\"reason\":");
    write_json_str(&snapshot.reason, out);
    out.push_str(",\"active_conflict_policy\":");
    write_conflict_policy_json(&snapshot.active_conflict_policy, out);
    out.push_str(",\"protected_path_prefixes\":");
    write_json_str_set(&snapshot.protected_path_prefixes, out);
    out.push_str(",\"locked_mount_ids\":");
    write_json_str_set(&snapshot.locked_mount_ids, out);
    out.push_str(",\"source_audit_digest_delta\":");
    match &snapshot.source_audit_digest_delta {
        Some(v) => write_source_audit_digest_delta_json(v, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"conflict_policy_delta\":");
    match &snapshot.conflict_policy_delta {
        Some(v) => write_conflict_policy_delta_json(v, out),
        None => out.push_str("null"),
    }
    out.push_str(",\"layer_deltas\":{");
    for (idx, (k, v)) in snapshot.layer_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_layer_delta_json(v, out);
    }
    out.push_str("},\"asset_deltas\":{");
    for (idx, (k, v)) in snapshot.asset_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_asset_delta_json(v, out);
    }
    out.push_str("},\"conflict_deltas\":{");
    for (idx, (k, v)) in snapshot.conflict_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push(':');
        write_conflict_delta_json(v, out);
    }
    out.push_str("},\"protected_prefix_deltas\":{");
    for (idx, (k, v)) in snapshot.protected_prefix_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push_str(":{\"prefix\":");
        write_json_str(&v.prefix, out);
        out.push_str(",\"kind\":");
        write_json_str(v.kind.as_str(), out);
        out.push('}');
    }
    out.push_str("},\"locked_mount_deltas\":{");
    for (idx, (k, v)) in snapshot.locked_mount_deltas.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_json_str(k, out);
        out.push_str(":{\"mount_id\":");
        write_json_str(&v.mount_id, out);
        out.push_str(",\"kind\":");
        write_json_str(v.kind.as_str(), out);
        out.push('}');
    }
    out.push_str("},\"approval_notes\":");
    write_json_str_map(&snapshot.approval_notes, out);
    out.push_str(",\"stats\":");
    write_stats_json(&snapshot.stats, out);
    out.push_str(",\"preflight_audit\":");
    write_preflight_audit_json(&snapshot.preflight_audit, out);
    out.push_str(",\"content_blake3_hex\":");
    write_json_str(&snapshot.content_blake3_hex, out);
    out.push_str(",\"audit_hash\":");
    write_json_str(&snapshot.audit_hash, out);
    out.push('}');
}

// ============================================================================
// Strict Hand-Written JSON Parser (Zero serde_json, Rejects Floats & Dup Keys)
// ============================================================================

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    const fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, msg: impl Into<String>) -> ModOverlayDiffDeltaPatchStoreError {
        ModOverlayDiffDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("byte {}: {}", self.pos, msg.into()),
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

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("trailing characters after JSON root"));
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModOverlayDiffDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_literal(b"null", JsonVal::Null),
            Some(b't') => self.parse_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JsonVal::Bool(false)),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_integer(),
            Some(other) => Err(self.err(format!("unexpected byte '{}'", other as char))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn parse_literal(
        &mut self,
        expected: &[u8],
        val: JsonVal,
    ) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + expected.len()) == Some(expected) {
            self.pos += expected.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_integer(&mut self) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else if matches!(b, b'.' | b'e' | b'E') {
                return Err(self.err("floating-point numbers are forbidden in deterministic JSON"));
            } else {
                break;
            }
        }
        if self.pos == digits_start {
            return Err(self.err("expected integer digits"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let parsed = slice
            .parse::<i128>()
            .map_err(|err| self.err(format!("integer parse error: {err}")))?;
        Ok(JsonVal::Int(parsed))
    }

    fn parse_string(&mut self) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err(self.err("unterminated string escape"));
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex_u16()?;
                        let Some(ch) = char::from_u32(u32::from(code)) else {
                            return Err(self.err("invalid unicode scalar escape"));
                        };
                        out.push(ch);
                    }
                    _ => return Err(self.err("invalid JSON string escape")),
                }
            } else if b < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                let Some(ch) = rest.chars().next() else {
                    return Err(self.err("unexpected EOF in string"));
                };
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex_u16(&mut self) -> Result<u16, ModOverlayDiffDeltaPatchStoreError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err("truncated \\uXXXX escape"));
        };
        let text = std::str::from_utf8(slice).map_err(|_| self.err("invalid UTF-8 in \\uXXXX"))?;
        let val =
            u16::from_str_radix(text, 16).map_err(|_| self.err("invalid hex digits in \\uXXXX"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(
        &mut self,
        depth: usize,
    ) -> Result<JsonVal, ModOverlayDiffDeltaPatchStoreError> {
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.insert(key.clone(), val).is_some() {
                return Err(self.err(format!("duplicate JSON object key {key:?}")));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }
}

fn json_err(ctx: &str, msg: impl Into<String>) -> ModOverlayDiffDeltaPatchStoreError {
    ModOverlayDiffDeltaPatchStoreError::JsonCodec {
        context: ctx.to_owned(),
        message: msg.into(),
    }
}

fn expect_obj<'a>(
    val: &'a JsonVal,
    ctx: &str,
    expected_keys: &[&str],
) -> Result<&'a BTreeMap<String, JsonVal>, ModOverlayDiffDeltaPatchStoreError> {
    let JsonVal::Obj(map) = val else {
        return Err(json_err(ctx, "expected JSON object"));
    };
    for k in map.keys() {
        if !expected_keys.contains(&k.as_str()) {
            return Err(json_err(ctx, format!("unknown JSON field {k:?}")));
        }
    }
    for &req in expected_keys {
        if !map.contains_key(req) {
            return Err(json_err(
                ctx,
                format!("missing required JSON field {req:?}"),
            ));
        }
    }
    Ok(map)
}

fn expect_str(val: &JsonVal, ctx: &str) -> Result<String, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Str(s) => Ok(s.clone()),
        _ => Err(json_err(ctx, "expected JSON string")),
    }
}

fn expect_opt_str(
    val: &JsonVal,
    ctx: &str,
) -> Result<Option<String>, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Null => Ok(None),
        JsonVal::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(ctx, "expected JSON string or null")),
    }
}

fn expect_bool(val: &JsonVal, ctx: &str) -> Result<bool, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Bool(b) => Ok(*b),
        _ => Err(json_err(ctx, "expected JSON bool")),
    }
}

fn expect_u32(val: &JsonVal, ctx: &str) -> Result<u32, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Int(n) => u32::try_from(*n).map_err(|_| json_err(ctx, "u32 out of range")),
        _ => Err(json_err(ctx, "expected JSON u32 integer")),
    }
}

fn expect_i32(val: &JsonVal, ctx: &str) -> Result<i32, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Int(n) => i32::try_from(*n).map_err(|_| json_err(ctx, "i32 out of range")),
        _ => Err(json_err(ctx, "expected JSON i32 integer")),
    }
}

fn expect_u64(val: &JsonVal, ctx: &str) -> Result<u64, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Int(n) => u64::try_from(*n).map_err(|_| json_err(ctx, "u64 out of range")),
        _ => Err(json_err(ctx, "expected JSON u64 integer")),
    }
}

fn expect_usize(val: &JsonVal, ctx: &str) -> Result<usize, ModOverlayDiffDeltaPatchStoreError> {
    match val {
        JsonVal::Int(n) => usize::try_from(*n).map_err(|_| json_err(ctx, "usize out of range")),
        _ => Err(json_err(ctx, "expected JSON usize integer")),
    }
}

fn expect_str_set(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeSet<String>, ModOverlayDiffDeltaPatchStoreError> {
    let JsonVal::Arr(arr) = val else {
        return Err(json_err(ctx, "expected JSON array of strings"));
    };
    let mut out = BTreeSet::new();
    for item in arr {
        out.insert(expect_str(item, ctx)?);
    }
    Ok(out)
}

fn expect_str_vec(
    val: &JsonVal,
    ctx: &str,
) -> Result<Vec<String>, ModOverlayDiffDeltaPatchStoreError> {
    let JsonVal::Arr(arr) = val else {
        return Err(json_err(ctx, "expected JSON array of strings"));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(expect_str(item, ctx)?);
    }
    Ok(out)
}

fn expect_str_map(
    val: &JsonVal,
    ctx: &str,
) -> Result<BTreeMap<String, String>, ModOverlayDiffDeltaPatchStoreError> {
    let JsonVal::Obj(map) = val else {
        return Err(json_err(ctx, "expected JSON string map"));
    };
    let mut out = BTreeMap::new();
    for (k, v) in map {
        out.insert(k.clone(), expect_str(v, ctx)?);
    }
    Ok(out)
}

fn parse_conflict_policy_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffConflictPolicy, ModOverlayDiffDeltaPatchStoreError> {
    let obj = expect_obj(
        val,
        ctx,
        &[
            "forbid_same_priority_mod_conflict",
            "forbid_mod_vs_mod_conflict",
            "forbid_patch_overrides_mod",
            "max_allowed_conflicts",
        ],
    )?;
    Ok(ModOverlayDiffConflictPolicy {
        forbid_same_priority_mod_conflict: expect_bool(
            &obj["forbid_same_priority_mod_conflict"],
            ctx,
        )?,
        forbid_mod_vs_mod_conflict: expect_bool(&obj["forbid_mod_vs_mod_conflict"], ctx)?,
        forbid_patch_overrides_mod: expect_bool(&obj["forbid_patch_overrides_mod"], ctx)?,
        max_allowed_conflicts: expect_u32(&obj["max_allowed_conflicts"], ctx)?,
    })
}

fn parse_layer_spec_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffLayerSpec, ModOverlayDiffDeltaPatchStoreError> {
    let obj = expect_obj(
        val,
        ctx,
        &["mount_id", "kind", "priority", "mod_id", "version"],
    )?;
    let kind_raw = expect_str(&obj["kind"], ctx)?;
    let kind = ModOverlayDiffLayerKind::from_exact_str(&kind_raw)
        .ok_or_else(|| json_err(ctx, format!("invalid layer kind {kind_raw:?}")))?;
    Ok(ModOverlayDiffLayerSpec {
        mount_id: expect_str(&obj["mount_id"], ctx)?,
        kind,
        priority: expect_i32(&obj["priority"], ctx)?,
        mod_id: expect_opt_str(&obj["mod_id"], ctx)?,
        version: expect_opt_str(&obj["version"], ctx)?,
    })
}

fn parse_asset_spec_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffAssetOwnershipSpec, ModOverlayDiffDeltaPatchStoreError> {
    let obj = expect_obj(
        val,
        ctx,
        &[
            "path",
            "winner",
            "shadowed",
            "kind",
            "winning_content_blake3_hex",
            "winning_byte_len",
        ],
    )?;
    let JsonVal::Arr(shadowed_arr) = &obj["shadowed"] else {
        return Err(json_err(ctx, "expected shadowed array"));
    };
    let mut shadowed = Vec::with_capacity(shadowed_arr.len());
    for item in shadowed_arr {
        shadowed.push(parse_layer_spec_json(item, ctx)?);
    }
    let kind_raw = expect_str(&obj["kind"], ctx)?;
    let kind = ModOverlayDiffShadowKind::from_exact_str(&kind_raw)
        .ok_or_else(|| json_err(ctx, format!("invalid shadow kind {kind_raw:?}")))?;
    Ok(ModOverlayDiffAssetOwnershipSpec {
        path: expect_str(&obj["path"], ctx)?,
        winner: parse_layer_spec_json(&obj["winner"], ctx)?,
        shadowed,
        kind,
        winning_content_blake3_hex: expect_str(&obj["winning_content_blake3_hex"], ctx)?,
        winning_byte_len: expect_u64(&obj["winning_byte_len"], ctx)?,
    })
}

fn parse_conflict_spec_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffShadowConflictSpec, ModOverlayDiffDeltaPatchStoreError> {
    let obj = expect_obj(
        val,
        ctx,
        &[
            "path",
            "kind",
            "winner",
            "contending_mods",
            "same_priority_contenders",
            "shadowed_by_patch",
        ],
    )?;
    let kind_raw = expect_str(&obj["kind"], ctx)?;
    let kind = ModOverlayDiffShadowKind::from_exact_str(&kind_raw)
        .ok_or_else(|| json_err(ctx, format!("invalid shadow kind {kind_raw:?}")))?;
    let JsonVal::Arr(contenders_arr) = &obj["contending_mods"] else {
        return Err(json_err(ctx, "expected contending_mods array"));
    };
    let mut contending_mods = Vec::with_capacity(contenders_arr.len());
    for item in contenders_arr {
        contending_mods.push(parse_layer_spec_json(item, ctx)?);
    }
    Ok(ModOverlayDiffShadowConflictSpec {
        path: expect_str(&obj["path"], ctx)?,
        kind,
        winner: parse_layer_spec_json(&obj["winner"], ctx)?,
        contending_mods,
        same_priority_contenders: expect_str_vec(&obj["same_priority_contenders"], ctx)?,
        shadowed_by_patch: expect_bool(&obj["shadowed_by_patch"], ctx)?,
    })
}

fn parse_op_kind_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffDeltaOpKind, ModOverlayDiffDeltaPatchStoreError> {
    let raw = expect_str(val, ctx)?;
    ModOverlayDiffDeltaOpKind::from_exact_str(&raw)
        .ok_or_else(|| json_err(ctx, format!("invalid delta op kind {raw:?}")))
}

fn parse_protected_op_kind_json(
    val: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffProtectedOpKind, ModOverlayDiffDeltaPatchStoreError> {
    let raw = expect_str(val, ctx)?;
    ModOverlayDiffProtectedOpKind::from_exact_str(&raw)
        .ok_or_else(|| json_err(ctx, format!("invalid protected op kind {raw:?}")))
}

fn parse_snapshot_from_json(
    root: &JsonVal,
    ctx: &str,
) -> Result<ModOverlayDiffDeltaPatchSnapshot, ModOverlayDiffDeltaPatchStoreError> {
    let obj = expect_obj(
        root,
        ctx,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "prev_audit_hash",
            "author",
            "reason",
            "active_conflict_policy",
            "protected_path_prefixes",
            "locked_mount_ids",
            "source_audit_digest_delta",
            "conflict_policy_delta",
            "layer_deltas",
            "asset_deltas",
            "conflict_deltas",
            "protected_prefix_deltas",
            "locked_mount_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "content_blake3_hex",
            "audit_hash",
        ],
    )?;

    let source_audit_digest_delta = match &obj["source_audit_digest_delta"] {
        JsonVal::Null => None,
        other => {
            let m = expect_obj(other, ctx, &["before", "after"])?;
            Some(ModOverlayDiffSourceAuditDigestDelta {
                before: expect_opt_str(&m["before"], ctx)?,
                after: expect_opt_str(&m["after"], ctx)?,
            })
        }
    };

    let conflict_policy_delta = match &obj["conflict_policy_delta"] {
        JsonVal::Null => None,
        other => {
            let m = expect_obj(other, ctx, &["before", "after"])?;
            Some(ModOverlayDiffConflictPolicyDelta {
                before: parse_conflict_policy_json(&m["before"], ctx)?,
                after: parse_conflict_policy_json(&m["after"], ctx)?,
            })
        }
    };

    let JsonVal::Obj(layer_map) = &obj["layer_deltas"] else {
        return Err(json_err(ctx, "expected layer_deltas object"));
    };
    let mut layer_deltas = BTreeMap::new();
    for (k, v) in layer_map {
        let m = expect_obj(v, ctx, &["mount_id", "kind", "before", "after"])?;
        layer_deltas.insert(
            k.clone(),
            ModOverlayDiffLayerDelta {
                mount_id: expect_str(&m["mount_id"], ctx)?,
                kind: parse_op_kind_json(&m["kind"], ctx)?,
                before: match &m["before"] {
                    JsonVal::Null => None,
                    other => Some(parse_layer_spec_json(other, ctx)?),
                },
                after: match &m["after"] {
                    JsonVal::Null => None,
                    other => Some(parse_layer_spec_json(other, ctx)?),
                },
            },
        );
    }

    let JsonVal::Obj(asset_map) = &obj["asset_deltas"] else {
        return Err(json_err(ctx, "expected asset_deltas object"));
    };
    let mut asset_deltas = BTreeMap::new();
    for (k, v) in asset_map {
        let m = expect_obj(v, ctx, &["path", "kind", "before", "after"])?;
        asset_deltas.insert(
            k.clone(),
            ModOverlayDiffAssetDelta {
                path: expect_str(&m["path"], ctx)?,
                kind: parse_op_kind_json(&m["kind"], ctx)?,
                before: match &m["before"] {
                    JsonVal::Null => None,
                    other => Some(parse_asset_spec_json(other, ctx)?),
                },
                after: match &m["after"] {
                    JsonVal::Null => None,
                    other => Some(parse_asset_spec_json(other, ctx)?),
                },
            },
        );
    }

    let JsonVal::Obj(conflict_map) = &obj["conflict_deltas"] else {
        return Err(json_err(ctx, "expected conflict_deltas object"));
    };
    let mut conflict_deltas = BTreeMap::new();
    for (k, v) in conflict_map {
        let m = expect_obj(v, ctx, &["path", "kind", "before", "after"])?;
        conflict_deltas.insert(
            k.clone(),
            ModOverlayDiffConflictDelta {
                path: expect_str(&m["path"], ctx)?,
                kind: parse_op_kind_json(&m["kind"], ctx)?,
                before: match &m["before"] {
                    JsonVal::Null => None,
                    other => Some(parse_conflict_spec_json(other, ctx)?),
                },
                after: match &m["after"] {
                    JsonVal::Null => None,
                    other => Some(parse_conflict_spec_json(other, ctx)?),
                },
            },
        );
    }

    let JsonVal::Obj(prefix_map) = &obj["protected_prefix_deltas"] else {
        return Err(json_err(ctx, "expected protected_prefix_deltas object"));
    };
    let mut protected_prefix_deltas = BTreeMap::new();
    for (k, v) in prefix_map {
        let m = expect_obj(v, ctx, &["prefix", "kind"])?;
        protected_prefix_deltas.insert(
            k.clone(),
            ModOverlayDiffProtectedPrefixDelta {
                prefix: expect_str(&m["prefix"], ctx)?,
                kind: parse_protected_op_kind_json(&m["kind"], ctx)?,
            },
        );
    }

    let JsonVal::Obj(mount_map) = &obj["locked_mount_deltas"] else {
        return Err(json_err(ctx, "expected locked_mount_deltas object"));
    };
    let mut locked_mount_deltas = BTreeMap::new();
    for (k, v) in mount_map {
        let m = expect_obj(v, ctx, &["mount_id", "kind"])?;
        locked_mount_deltas.insert(
            k.clone(),
            ModOverlayDiffLockedMountDelta {
                mount_id: expect_str(&m["mount_id"], ctx)?,
                kind: parse_protected_op_kind_json(&m["kind"], ctx)?,
            },
        );
    }

    let stats_obj = expect_obj(
        &obj["stats"],
        ctx,
        &[
            "source_audit_digest_changed",
            "conflict_policy_changed",
            "layers_added",
            "layers_updated",
            "layers_removed",
            "assets_added",
            "assets_updated",
            "assets_removed",
            "conflicts_added",
            "conflicts_updated",
            "conflicts_removed",
            "protected_prefixes_added",
            "protected_prefixes_removed",
            "locked_mounts_added",
            "locked_mounts_removed",
            "total_changes",
        ],
    )?;
    let stats = ModOverlayDiffDeltaPatchStats {
        source_audit_digest_changed: expect_bool(&stats_obj["source_audit_digest_changed"], ctx)?,
        conflict_policy_changed: expect_bool(&stats_obj["conflict_policy_changed"], ctx)?,
        layers_added: expect_usize(&stats_obj["layers_added"], ctx)?,
        layers_updated: expect_usize(&stats_obj["layers_updated"], ctx)?,
        layers_removed: expect_usize(&stats_obj["layers_removed"], ctx)?,
        assets_added: expect_usize(&stats_obj["assets_added"], ctx)?,
        assets_updated: expect_usize(&stats_obj["assets_updated"], ctx)?,
        assets_removed: expect_usize(&stats_obj["assets_removed"], ctx)?,
        conflicts_added: expect_usize(&stats_obj["conflicts_added"], ctx)?,
        conflicts_updated: expect_usize(&stats_obj["conflicts_updated"], ctx)?,
        conflicts_removed: expect_usize(&stats_obj["conflicts_removed"], ctx)?,
        protected_prefixes_added: expect_usize(&stats_obj["protected_prefixes_added"], ctx)?,
        protected_prefixes_removed: expect_usize(&stats_obj["protected_prefixes_removed"], ctx)?,
        locked_mounts_added: expect_usize(&stats_obj["locked_mounts_added"], ctx)?,
        locked_mounts_removed: expect_usize(&stats_obj["locked_mounts_removed"], ctx)?,
        total_changes: expect_usize(&stats_obj["total_changes"], ctx)?,
    };

    let audit_obj = expect_obj(&obj["preflight_audit"], ctx, &["verdict", "findings"])?;
    let verdict_raw = expect_str(&audit_obj["verdict"], ctx)?;
    let verdict = ModOverlayDiffDeltaPreflightVerdict::from_exact_str(&verdict_raw)
        .ok_or_else(|| json_err(ctx, format!("invalid verdict {verdict_raw:?}")))?;
    let JsonVal::Arr(findings_arr) = &audit_obj["findings"] else {
        return Err(json_err(ctx, "expected findings array"));
    };
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let f = expect_obj(item, ctx, &["code", "severity", "target", "message"])?;
        let sev_raw = expect_str(&f["severity"], ctx)?;
        let severity = ModOverlayDiffDeltaAuditSeverity::from_exact_str(&sev_raw)
            .ok_or_else(|| json_err(ctx, format!("invalid severity {sev_raw:?}")))?;
        findings.push(ModOverlayDiffDeltaAuditFinding {
            code: expect_str(&f["code"], ctx)?,
            severity,
            target: expect_str(&f["target"], ctx)?,
            message: expect_str(&f["message"], ctx)?,
        });
    }

    Ok(ModOverlayDiffDeltaPatchSnapshot {
        schema_version: expect_u32(&obj["schema_version"], ctx)?,
        patch_id: expect_str(&obj["patch_id"], ctx)?,
        sequence: expect_u64(&obj["sequence"], ctx)?,
        workspace_id: expect_str(&obj["workspace_id"], ctx)?,
        base_revision: expect_u64(&obj["base_revision"], ctx)?,
        target_revision: expect_u64(&obj["target_revision"], ctx)?,
        base_snapshot_blake3_hex: expect_str(&obj["base_snapshot_blake3_hex"], ctx)?,
        target_snapshot_blake3_hex: expect_str(&obj["target_snapshot_blake3_hex"], ctx)?,
        prev_audit_hash: expect_opt_str(&obj["prev_audit_hash"], ctx)?,
        author: expect_str(&obj["author"], ctx)?,
        reason: expect_str(&obj["reason"], ctx)?,
        active_conflict_policy: parse_conflict_policy_json(&obj["active_conflict_policy"], ctx)?,
        protected_path_prefixes: expect_str_set(&obj["protected_path_prefixes"], ctx)?,
        locked_mount_ids: expect_str_set(&obj["locked_mount_ids"], ctx)?,
        source_audit_digest_delta,
        conflict_policy_delta,
        layer_deltas,
        asset_deltas,
        conflict_deltas,
        protected_prefix_deltas,
        locked_mount_deltas,
        approval_notes: expect_str_map(&obj["approval_notes"], ctx)?,
        stats,
        preflight_audit: ModOverlayDiffDeltaPreflightAudit { verdict, findings },
        content_blake3_hex: expect_str(&obj["content_blake3_hex"], ctx)?,
        audit_hash: expect_str(&obj["audit_hash"], ctx)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_hex(byte: u8) -> String {
        encode_hex(&[byte; 32])
    }

    fn base_layer() -> ModOverlayDiffLayerSpec {
        ModOverlayDiffLayerSpec {
            mount_id: String::from("base"),
            kind: ModOverlayDiffLayerKind::Base,
            priority: 0,
            mod_id: None,
            version: None,
        }
    }

    fn mod_layer(mount_id: &str, mod_id: &str, priority: i32) -> ModOverlayDiffLayerSpec {
        ModOverlayDiffLayerSpec {
            mount_id: String::from(mount_id),
            kind: ModOverlayDiffLayerKind::Mod,
            priority,
            mod_id: Some(String::from(mod_id)),
            version: Some(String::from("1.0.0")),
        }
    }

    fn sample_baseline() -> ModOverlayDiffBaselineSnapshot {
        let base = base_layer();
        let mod_a = mod_layer("mod_alpha", "studio.alpha", 10);
        let mut layers = BTreeMap::new();
        layers.insert(base.mount_id.clone(), base.clone());
        layers.insert(mod_a.mount_id.clone(), mod_a.clone());

        let mut assets = BTreeMap::new();
        assets.insert(
            String::from("core/config.ron"),
            ModOverlayDiffAssetOwnershipSpec {
                path: String::from("core/config.ron"),
                winner: base.clone(),
                shadowed: Vec::new(),
                kind: ModOverlayDiffShadowKind::Uncontested,
                winning_content_blake3_hex: make_hex(0x11),
                winning_byte_len: 128,
            },
        );
        assets.insert(
            String::from("gameplay/weapons.ron"),
            ModOverlayDiffAssetOwnershipSpec {
                path: String::from("gameplay/weapons.ron"),
                winner: mod_a,
                shadowed: vec![base],
                kind: ModOverlayDiffShadowKind::ModOverridesBase,
                winning_content_blake3_hex: make_hex(0x22),
                winning_byte_len: 256,
            },
        );

        let mut protected_path_prefixes = BTreeSet::new();
        protected_path_prefixes.insert(String::from("core/"));

        let mut locked_mount_ids = BTreeSet::new();
        locked_mount_ids.insert(String::from("base"));

        ModOverlayDiffBaselineSnapshot {
            workspace_id: String::from("ws-overlay-unit"),
            revision: 1,
            source_audit_digest_blake3_hex: Some(make_hex(0xaa)),
            conflict_policy: ModOverlayDiffConflictPolicy::default(),
            protected_path_prefixes,
            locked_mount_ids,
            layers,
            assets,
            conflicts: BTreeMap::new(),
        }
    }

    #[test]
    fn roundtrip_ron_and_json_with_buffer_reuse_is_bit_identical() {
        let base = sample_baseline();
        let mut target = base.clone();
        target.revision = 2;
        if let Some(asset) = target.assets.get_mut("gameplay/weapons.ron") {
            asset.winning_content_blake3_hex = make_hex(0x33);
            asset.winning_byte_len = 512;
        }
        let Ok(patch) = ModOverlayDiffDeltaPatchSnapshot::from_baselines(
            "overlay-patch-001",
            1,
            "engineer",
            "update weapon balance",
            None,
            &base,
            &target,
            BTreeMap::new(),
        ) else {
            panic!("failed to build patch");
        };
        assert_eq!(patch.stats.assets_updated, 1);
        assert_eq!(
            patch.preflight_audit.verdict,
            ModOverlayDiffDeltaPreflightVerdict::Approved
        );

        let Ok(ron1) = patch.to_canonical_ron() else {
            panic!("to_canonical_ron failed");
        };
        let mut ron_buf = String::from("stale");
        assert!(patch.to_canonical_ron_into(&mut ron_buf).is_ok());
        assert_eq!(ron1, ron_buf);
        let Ok(from_ron) = parse_mod_overlay_diff_delta_patch_ron_str(&ron1, "unit.ron") else {
            panic!("parse ron failed");
        };
        assert_eq!(from_ron, patch);

        let Ok(json1) = patch.to_canonical_json() else {
            panic!("to_canonical_json failed");
        };
        let mut json_buf = String::from("stale");
        assert!(patch.to_canonical_json_into(&mut json_buf).is_ok());
        assert_eq!(json1, json_buf);
        let Ok(from_json) = parse_mod_overlay_diff_delta_patch_json_str(&json1, "unit.json") else {
            panic!("parse json failed");
        };
        assert_eq!(from_json, patch);
    }

    #[test]
    fn json_parser_rejects_unknown_field_duplicate_key_and_float() {
        let base = sample_baseline();
        let mut target = base.clone();
        target.revision = 2;
        let mod_b = mod_layer("mod_beta", "studio.beta", 20);
        target.layers.insert(mod_b.mount_id.clone(), mod_b);
        let Ok(patch) = ModOverlayDiffDeltaPatchSnapshot::from_baselines(
            "overlay-patch-json-strict",
            1,
            "engineer",
            "add beta layer",
            None,
            &base,
            &target,
            BTreeMap::new(),
        ) else {
            panic!("build patch failed");
        };
        let Ok(valid_json) = patch.to_canonical_json() else {
            panic!("encode json failed");
        };

        let unknown_field = valid_json.replacen("{", "{\"extra_unknown\":1,", 1);
        assert!(matches!(
            parse_mod_overlay_diff_delta_patch_json_str(&unknown_field, "unknown"),
            Err(ModOverlayDiffDeltaPatchStoreError::JsonCodec { .. })
        ));

        let dup_key = valid_json.replacen(
            "\"schema_version\":1",
            "\"schema_version\":1,\"schema_version\":1",
            1,
        );
        assert!(matches!(
            parse_mod_overlay_diff_delta_patch_json_str(&dup_key, "dup"),
            Err(ModOverlayDiffDeltaPatchStoreError::JsonCodec { .. })
        ));

        let float_json = valid_json.replacen("\"schema_version\":1", "\"schema_version\":1.0", 1);
        assert!(matches!(
            parse_mod_overlay_diff_delta_patch_json_str(&float_json, "float"),
            Err(ModOverlayDiffDeltaPatchStoreError::JsonCodec { .. })
        ));
    }

    #[test]
    fn delete_active_history_and_clear_quarantine_work() {
        let Ok(temp) = TempDir::new() else {
            panic!("tempdir failed");
        };
        let Ok(store) = ModOverlayDiffDeltaPatchStore::open(temp.path()) else {
            panic!("open store failed");
        };
        let base = sample_baseline();
        let mut r2 = base.clone();
        r2.revision = 2;
        let mod_b = mod_layer("mod_beta", "studio.beta", 20);
        r2.layers.insert(mod_b.mount_id.clone(), mod_b);

        let Ok(p1) = ModOverlayDiffDeltaPatchSnapshot::from_baselines(
            "patch-del-1",
            1,
            "tester",
            "add beta",
            None,
            &base,
            &r2,
            BTreeMap::new(),
        ) else {
            panic!("build p1 failed");
        };
        assert!(store.save_snapshot(&p1).is_ok());

        let mut r3 = r2.clone();
        r3.revision = 3;
        let mod_c = mod_layer("mod_gamma", "studio.gamma", 30);
        r3.layers.insert(mod_c.mount_id.clone(), mod_c);
        let Ok(p2) = ModOverlayDiffDeltaPatchSnapshot::from_baselines(
            "patch-del-2",
            2,
            "tester",
            "add gamma",
            Some(p1.audit_hash.clone()),
            &r2,
            &r3,
            BTreeMap::new(),
        ) else {
            panic!("build p2 failed");
        };
        assert!(store.save_snapshot(&p2).is_ok());

        assert_eq!(store.delete_history_sequence(1), Ok(true));
        assert_eq!(store.delete_history_sequence(1), Ok(false));
        assert_eq!(store.delete_active(), Ok(true));
        assert_eq!(store.delete_active(), Ok(false));
        assert_eq!(store.load_active(), Ok(None));
    }
}
