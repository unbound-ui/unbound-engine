//! Mod 热重载计划增量补丁原子存储引擎。
//!
//! 本模块提供零新增外部依赖、全量确定性（`BTreeMap`/`BTreeSet`、零浮点、零墙钟、零随机源）的
//! Mod 热重载计划增量补丁持久化、双层域分离 BLAKE3 摘要与审计链、原子落盘与崩溃恢复引擎：
//! - **双层域分离 BLAKE3 摘要**：内层内容摘要 `content_blake3_hex` + 外层审计链哈希
//!   `prev_audit_hash -> audit_hash`
//! - **原子持久化与崩溃恢复**：`.tmp` + `sync_all` + `.bak` + 原子替换 + 写后回读校验；
//!   内置 5 类确定性故障注入钩子与有界 `quarantine/` 损坏文件隔离淘汰
//! - **有界历史环、精确回滚与重放**：`history/seq_{sequence:020}.ron`，支持按 `sequence` 或
//!   `patch_id` 精确回滚、两版本结构化 diff、全量历史审计链校验与篡改检测
//! - **受保护区域零副作用审批门禁**：对受保护核心 Mod/阶段越权修改或删除、冷重启策略非法降级、
//!   原子检查点策略降级强制校验显式审批令牌，未授权时零副作用拒绝（不写盘、不推进序列号、不污染审计链）
//! - **规范化编解码**：规范 LF 换行 RON 读写 + 手写确定性 JSON 编解码（`*_into` 缓冲复用）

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

pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_DIR_NAME: &str =
    "mod_hot_reload_plan_delta_patches";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_hot_reload_plan_delta_patch.ron";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES: usize = 256;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE: usize = 512;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP: usize = 1024;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES: usize = 2048;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS: usize = 2048;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN: usize = 3;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN: usize = 64;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PLAN_ID_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGE_ID_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_ID_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_baseline.v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.content.v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.audit_chain.v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.diff.v1\0";
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_ASSET_PATH_LEN: usize = 256;
const ATOMIC_PERSIST_MAX_ATTEMPTS: usize = 8;

// ============================================================================
// Domain Types: Mod Hot Reload Plan Baseline & Execution Policy
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadPlanExecutionStrategy {
    HotSwap,
    StageRestart,
    ColdRestartRequired,
}

impl ModHotReloadPlanExecutionStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotSwap => "HotSwap",
            Self::StageRestart => "StageRestart",
            Self::ColdRestartRequired => "ColdRestartRequired",
        }
    }

    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::HotSwap => 1,
            Self::StageRestart => 2,
            Self::ColdRestartRequired => 3,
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

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "HotSwap" => Some(Self::HotSwap),
            "StageRestart" => Some(Self::StageRestart),
            "ColdRestartRequired" => Some(Self::ColdRestartRequired),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadPlanStagePhase {
    PreValidate,
    AssetInvalidate,
    ModRemount,
    ScriptRebind,
    PostCommit,
}

impl ModHotReloadPlanStagePhase {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreValidate => "PreValidate",
            Self::AssetInvalidate => "AssetInvalidate",
            Self::ModRemount => "ModRemount",
            Self::ScriptRebind => "ScriptRebind",
            Self::PostCommit => "PostCommit",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "PreValidate" => Some(Self::PreValidate),
            "AssetInvalidate" => Some(Self::AssetInvalidate),
            "ModRemount" => Some(Self::ModRemount),
            "ScriptRebind" => Some(Self::ScriptRebind),
            "PostCommit" => Some(Self::PostCommit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadPlanStepKind {
    InvalidateAssets,
    ReloadConfigPatch,
    RemountModLayer,
    RebindDependents,
    VerifyCheckpoint,
    ColdRestartBarrier,
}

impl ModHotReloadPlanStepKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidateAssets => "InvalidateAssets",
            Self::ReloadConfigPatch => "ReloadConfigPatch",
            Self::RemountModLayer => "RemountModLayer",
            Self::RebindDependents => "RebindDependents",
            Self::VerifyCheckpoint => "VerifyCheckpoint",
            Self::ColdRestartBarrier => "ColdRestartBarrier",
        }
    }

    fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "InvalidateAssets" => Some(Self::InvalidateAssets),
            "ReloadConfigPatch" => Some(Self::ReloadConfigPatch),
            "RemountModLayer" => Some(Self::RemountModLayer),
            "RebindDependents" => Some(Self::RebindDependents),
            "VerifyCheckpoint" => Some(Self::VerifyCheckpoint),
            "ColdRestartBarrier" => Some(Self::ColdRestartBarrier),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanStepSpec {
    pub step_id: String,
    pub stage_id: String,
    pub mod_id: String,
    pub kind: ModHotReloadPlanStepKind,
    pub strategy: ModHotReloadPlanExecutionStrategy,
    pub depends_on_steps: BTreeSet<String>,
    pub asset_paths: BTreeSet<String>,
    pub rollback_checkpoint_required: bool,
    pub protected: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModHotReloadPlanStepSpec {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_mod_hot_reload_plan_step_id(&self.step_id)?;
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "step.mod_id",
                reason: err.to_string(),
            }
        })?;
        if self.depends_on_steps.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "step.depends_on_steps",
                actual: self.depends_on_steps.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP,
            });
        }
        for dep in &self.depends_on_steps {
            validate_mod_hot_reload_plan_step_id(dep)?;
            if dep == &self.step_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::StepDependencyCycle {
                    cycle_steps: vec![self.step_id.clone()],
                    reason: format!("step {:?} cannot depend on itself", self.step_id),
                });
            }
        }
        if self.asset_paths.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "step.asset_paths",
                actual: self.asset_paths.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP,
            });
        }
        for path in &self.asset_paths {
            validate_asset_virtual_path("step.asset_paths", path)?;
        }
        validate_tags("step.tags", &self.tags)?;
        validate_metadata_map("step.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanStageSpec {
    pub stage_id: String,
    pub phase: ModHotReloadPlanStagePhase,
    pub order_index: u32,
    pub strategy: ModHotReloadPlanExecutionStrategy,
    pub atomic_checkpoint_barrier: bool,
    pub protected: bool,
    pub steps: BTreeMap<String, ModHotReloadPlanStepSpec>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

impl ModHotReloadPlanStageSpec {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        if self.steps.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "stage.steps",
                actual: self.steps.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE,
            });
        }
        for (step_key, step) in &self.steps {
            if step_key != &step.step_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "stage.steps",
                    reason: format!(
                        "step map key {step_key:?} does not match step.step_id {:?}",
                        step.step_id
                    ),
                });
            }
            if step.stage_id != self.stage_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "stage.steps.stage_id",
                    reason: format!(
                        "step {:?} belongs to stage {:?}, expected {:?}",
                        step.step_id, step.stage_id, self.stage_id
                    ),
                });
            }
            step.validate()?;
        }
        validate_tags("stage.tags", &self.tags)?;
        validate_metadata_map("stage.metadata", &self.metadata)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanMountEdge {
    pub edge_id: String,
    pub source_mod_id: String,
    pub target_mod_id: String,
    pub mount_id: String,
    pub asset_path: String,
    pub hard_dependency: bool,
}

impl ModHotReloadPlanMountEdge {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_ascii_identifier(
            "mount_edge.edge_id",
            &self.edge_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
        )?;
        validate_mod_id(&self.source_mod_id).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "mount_edge.source_mod_id",
                reason: err.to_string(),
            }
        })?;
        validate_mod_id(&self.target_mod_id).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "mount_edge.target_mod_id",
                reason: err.to_string(),
            }
        })?;
        validate_ascii_identifier(
            "mount_edge.mount_id",
            &self.mount_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_ID_LEN,
        )?;
        validate_asset_virtual_path("mount_edge.asset_path", &self.asset_path)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanCheckpointPolicy {
    pub require_atomic_checkpoint: bool,
    pub baseline_load_plan_digest_hex: String,
    pub baseline_overlay_digest_hex: String,
    pub expected_checkpoint_digest_hex: Option<String>,
    pub guarded_mod_ids: BTreeSet<String>,
    pub rollback_asset_digests: BTreeMap<String, String>,
}

impl ModHotReloadPlanCheckpointPolicy {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_digest_hex(
            "checkpoint_policy.baseline_load_plan_digest_hex",
            &self.baseline_load_plan_digest_hex,
        )?;
        validate_digest_hex(
            "checkpoint_policy.baseline_overlay_digest_hex",
            &self.baseline_overlay_digest_hex,
        )?;
        if let Some(expected) = &self.expected_checkpoint_digest_hex {
            validate_digest_hex("checkpoint_policy.expected_checkpoint_digest_hex", expected)?;
        }
        for mod_id in &self.guarded_mod_ids {
            validate_mod_id(mod_id).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "checkpoint_policy.guarded_mod_ids",
                    reason: err.to_string(),
                }
            })?;
        }
        for (path, digest) in &self.rollback_asset_digests {
            validate_asset_virtual_path("checkpoint_policy.rollback_asset_digests", path)?;
            validate_digest_hex("checkpoint_policy.rollback_asset_digests", digest)?;
        }
        Ok(())
    }
}

// ============================================================================
// Baseline Snapshot
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanBaselineSnapshot {
    pub workspace_id: String,
    pub plan_id: String,
    pub revision: u64,
    pub effective_strategy: ModHotReloadPlanExecutionStrategy,
    pub stages: BTreeMap<String, ModHotReloadPlanStageSpec>,
    pub mount_edges: BTreeMap<String, ModHotReloadPlanMountEdge>,
    pub checkpoint_policy: ModHotReloadPlanCheckpointPolicy,
    pub protected_mod_ids: BTreeSet<String>,
    pub protected_stage_ids: BTreeSet<String>,
}

impl ModHotReloadPlanBaselineSnapshot {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_workspace_id(&self.workspace_id)?;
        validate_mod_hot_reload_plan_id(&self.plan_id)?;
        if self.revision == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
                field: "revision",
                value: self.revision,
            });
        }
        self.checkpoint_policy.validate()?;

        if self.stages.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "stages",
                actual: self.stages.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES,
            });
        }

        let mut global_step_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (stage_key, stage) in &self.stages {
            if stage_key != &stage.stage_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "stages",
                    reason: format!(
                        "stage map key {stage_key:?} does not match stage.stage_id {:?}",
                        stage.stage_id
                    ),
                });
            }
            stage.validate()?;
            for (step_id, step) in &stage.steps {
                if global_step_deps
                    .insert(step_id.clone(), step.depends_on_steps.clone())
                    .is_some()
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stages.steps",
                        reason: format!("duplicate step_id {step_id:?} across stages"),
                    });
                }
            }
        }
        validate_step_dependency_graph(&global_step_deps)?;

        if self.mount_edges.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "mount_edges",
                actual: self.mount_edges.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES,
            });
        }
        for (edge_key, edge) in &self.mount_edges {
            if edge_key != &edge.edge_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "mount_edges",
                    reason: format!(
                        "mount_edge map key {edge_key:?} does not match edge.edge_id {:?}",
                        edge.edge_id
                    ),
                });
            }
            edge.validate()?;
        }

        for mod_id in &self.protected_mod_ids {
            validate_mod_id(mod_id).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "protected_mod_ids",
                    reason: err.to_string(),
                }
            })?;
        }
        for stage_id in &self.protected_stage_ids {
            validate_mod_hot_reload_plan_stage_id(stage_id)?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        self.validate()?;
        let encoded =
            ron::ser::to_string_pretty(self, canonical_pretty_config()).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::RonCodec {
                    context: String::from("ModHotReloadPlanBaselineSnapshot::compute_digest_hex"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    #[must_use]
    pub fn is_mod_protected(&self, mod_id: &str) -> bool {
        self.protected_mod_ids.contains(mod_id)
    }

    #[must_use]
    pub fn is_stage_protected(&self, stage_id: &str) -> bool {
        self.protected_stage_ids.contains(stage_id)
            || self.stages.get(stage_id).is_some_and(|s| s.protected)
    }
}

fn validate_step_dependency_graph(
    deps_map: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for step_id in deps_map.keys() {
        indegree.insert(step_id.as_str(), 0);
    }

    for (step_id, deps) in deps_map {
        for dep in deps {
            if !deps_map.contains_key(dep) {
                return Err(
                    ModHotReloadPlanDeltaPatchStoreError::DanglingStepDependency {
                        step_id: step_id.clone(),
                        dependency_step_id: dep.clone(),
                    },
                );
            }
            if let Some(deg) = indegree.get_mut(step_id.as_str()) {
                *deg += 1;
            }
            dependents
                .entry(dep.as_str())
                .or_default()
                .insert(step_id.as_str());
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&id, &deg)| if deg == 0 { Some(id) } else { None })
        .collect();
    let mut visited = 0usize;

    while let Some(current) = ready.pop_first() {
        visited += 1;
        if let Some(children) = dependents.get(current) {
            for &child in children {
                if let Some(deg) = indegree.get_mut(child) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(child);
                    }
                }
            }
        }
    }

    if visited != deps_map.len() {
        let cycle_steps: Vec<String> = indegree
            .into_iter()
            .filter_map(|(id, deg)| if deg > 0 { Some(id.to_owned()) } else { None })
            .collect();
        return Err(ModHotReloadPlanDeltaPatchStoreError::StepDependencyCycle {
            cycle_steps,
            reason: String::from("hot reload step dependency graph contains a cycle"),
        });
    }

    Ok(())
}

// ============================================================================
// Delta Operations, Preflight Audit & Approval Governance
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadPlanDeltaOpKind {
    Add,
    Update,
    Remove,
}

impl ModHotReloadPlanDeltaOpKind {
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
pub enum ModHotReloadPlanProtectedOpKind {
    Add,
    Remove,
}

impl ModHotReloadPlanProtectedOpKind {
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
pub struct ModHotReloadPlanStrategyDelta {
    pub before: ModHotReloadPlanExecutionStrategy,
    pub after: ModHotReloadPlanExecutionStrategy,
}

impl ModHotReloadPlanStrategyDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if self.before == self.after {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "strategy_delta",
                reason: String::from("before and after effective_strategy must differ"),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanCheckpointPolicyDelta {
    pub before: ModHotReloadPlanCheckpointPolicy,
    pub after: ModHotReloadPlanCheckpointPolicy,
}

impl ModHotReloadPlanCheckpointPolicyDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if self.before == self.after {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "checkpoint_policy_delta",
                reason: String::from("before and after checkpoint_policy must differ"),
            });
        }
        self.before.validate()?;
        self.after.validate()?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanStageDelta {
    pub stage_id: String,
    pub kind: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadPlanStageSpec>,
    pub after: Option<ModHotReloadPlanStageSpec>,
}

impl ModHotReloadPlanStageDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        match self.kind {
            ModHotReloadPlanDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.before",
                        reason: String::from("Add stage delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.after",
                        reason: String::from("Add stage delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.stage_id != self.stage_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.after",
                        reason: format!(
                            "after.stage_id {:?} does not match {:?}",
                            after.stage_id, self.stage_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.before",
                        reason: String::from("Update stage delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.after",
                        reason: String::from("Update stage delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.stage_id != self.stage_id || after.stage_id != self.stage_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta",
                        reason: format!("before/after stage_id must match {:?}", self.stage_id),
                    });
                }
                if before == after {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta",
                        reason: format!(
                            "Update stage delta for {:?} has identical before and after",
                            self.stage_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.before",
                        reason: String::from("Remove stage delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.after",
                        reason: String::from("Remove stage delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.stage_id != self.stage_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "stage_delta.before",
                        reason: format!(
                            "before.stage_id {:?} does not match {:?}",
                            before.stage_id, self.stage_id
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
pub struct ModHotReloadPlanMountEdgeDelta {
    pub edge_id: String,
    pub kind: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadPlanMountEdge>,
    pub after: Option<ModHotReloadPlanMountEdge>,
}

impl ModHotReloadPlanMountEdgeDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_ascii_identifier(
            "mount_edge_delta.edge_id",
            &self.edge_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
        )?;
        match self.kind {
            ModHotReloadPlanDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.before",
                        reason: String::from("Add mount edge delta must have before = None"),
                    });
                }
                let Some(after) = &self.after else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.after",
                        reason: String::from("Add mount edge delta must have after = Some"),
                    });
                };
                after.validate()?;
                if after.edge_id != self.edge_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.after",
                        reason: format!(
                            "after.edge_id {:?} does not match {:?}",
                            after.edge_id, self.edge_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.before",
                        reason: String::from("Update mount edge delta must have before = Some"),
                    });
                };
                let Some(after) = &self.after else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.after",
                        reason: String::from("Update mount edge delta must have after = Some"),
                    });
                };
                before.validate()?;
                after.validate()?;
                if before.edge_id != self.edge_id || after.edge_id != self.edge_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta",
                        reason: format!("before/after edge_id must match {:?}", self.edge_id),
                    });
                }
                if before == after {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta",
                        reason: format!(
                            "Update mount edge delta for {:?} has identical before and after",
                            self.edge_id
                        ),
                    });
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.before",
                        reason: String::from("Remove mount edge delta must have before = Some"),
                    });
                };
                if self.after.is_some() {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.after",
                        reason: String::from("Remove mount edge delta must have after = None"),
                    });
                }
                before.validate()?;
                if before.edge_id != self.edge_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                        field: "mount_edge_delta.before",
                        reason: format!(
                            "before.edge_id {:?} does not match {:?}",
                            before.edge_id, self.edge_id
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
pub struct ModHotReloadPlanProtectedModDelta {
    pub mod_id: String,
    pub kind: ModHotReloadPlanProtectedOpKind,
}

impl ModHotReloadPlanProtectedModDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_mod_id(&self.mod_id).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field: "protected_mod_delta.mod_id",
                reason: err.to_string(),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanProtectedStageDelta {
    pub stage_id: String,
    pub kind: ModHotReloadPlanProtectedOpKind,
}

impl ModHotReloadPlanProtectedStageDelta {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModHotReloadPlanDeltaPreflightVerdict {
    Approved,
    Warning,
    Blocked,
}

impl ModHotReloadPlanDeltaPreflightVerdict {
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
pub enum ModHotReloadPlanDeltaAuditSeverity {
    Info,
    Warning,
    Blocked,
}

impl ModHotReloadPlanDeltaAuditSeverity {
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
pub struct ModHotReloadPlanDeltaAuditFinding {
    pub code: String,
    pub severity: ModHotReloadPlanDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModHotReloadPlanDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        validate_required_text(
            "audit_finding.code",
            &self.code,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "audit_finding.target",
            &self.target,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGE_ID_LEN,
        )?;
        validate_required_text(
            "audit_finding.message",
            &self.message,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPreflightAudit {
    pub verdict: ModHotReloadPlanDeltaPreflightVerdict,
    pub findings: Vec<ModHotReloadPlanDeltaAuditFinding>,
}

impl ModHotReloadPlanDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if self.findings.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "preflight_audit.findings",
                actual: self.findings.len(),
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS,
            });
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaApprovalOptions {
    pub allow_protected_mutation: bool,
    pub allow_cold_restart_downgrade: bool,
    pub approved_protected_mod_ids: BTreeSet<String>,
    pub approved_protected_stage_ids: BTreeSet<String>,
    pub approval_token: Option<String>,
    pub required_approval_token: Option<String>,
    pub allow_revision_regression: bool,
    pub allow_noop_patch: bool,
}

impl ModHotReloadPlanDeltaApprovalOptions {
    #[must_use]
    pub fn with_approval_token(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_mutation = true;
        self.allow_cold_restart_downgrade = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_protected_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_protected_mutation = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn with_cold_restart_downgrade_approval(mut self, token: impl Into<String>) -> Self {
        self.allow_cold_restart_downgrade = true;
        self.approval_token = Some(token.into());
        self
    }

    #[must_use]
    pub fn allow_all() -> Self {
        Self {
            allow_protected_mutation: true,
            allow_cold_restart_downgrade: true,
            approved_protected_mod_ids: BTreeSet::new(),
            approved_protected_stage_ids: BTreeSet::new(),
            approval_token: Some(String::from("approval-hot-reload-all")),
            required_approval_token: None,
            allow_revision_regression: true,
            allow_noop_patch: true,
        }
    }

    fn validate_token_if_present(&self) -> Result<bool, ModHotReloadPlanDeltaPatchStoreError> {
        let global_flag = self.allow_protected_mutation || self.allow_cold_restart_downgrade;
        match &self.approval_token {
            Some(token) => {
                validate_mod_hot_reload_plan_approval_token(token).map_err(|err| {
                    ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                        code: "INVALID_APPROVAL_TOKEN",
                        target: String::from("approval_token"),
                        reason: err.to_string(),
                    }
                })?;
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                        code: "APPROVAL_TOKEN_MISMATCH",
                        target: String::from("approval_token"),
                        reason: String::from(
                            "approval_token does not match required_approval_token",
                        ),
                    });
                }
                Ok(true)
            }
            None if global_flag => Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "INVALID_APPROVAL_TOKEN",
                target: String::from("approval_token"),
                reason: String::from(
                    "protected mutation or cold-restart downgrade requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            }),
            None => Ok(false),
        }
    }

    fn is_protected_mod_approved(&self, mod_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_mutation || self.approved_protected_mod_ids.contains(mod_id))
    }

    fn is_protected_stage_approved(&self, stage_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_mutation
                || self.approved_protected_stage_ids.contains(stage_id))
    }

    fn is_cold_restart_downgrade_approved(&self, token_valid: bool) -> bool {
        self.allow_cold_restart_downgrade && token_valid
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchStats {
    pub strategy_changed: bool,
    pub checkpoint_policy_changed: bool,
    pub stages_added: usize,
    pub stages_updated: usize,
    pub stages_removed: usize,
    pub mount_edges_added: usize,
    pub mount_edges_updated: usize,
    pub mount_edges_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub protected_stages_added: usize,
    pub protected_stages_removed: usize,
    pub total_changes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchBuildParams {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub protected_mod_ids: BTreeSet<String>,
    pub protected_stage_ids: BTreeSet<String>,
    pub strategy_delta: Option<ModHotReloadPlanStrategyDelta>,
    pub checkpoint_policy_delta: Option<ModHotReloadPlanCheckpointPolicyDelta>,
    pub stage_deltas: BTreeMap<String, ModHotReloadPlanStageDelta>,
    pub mount_edge_deltas: BTreeMap<String, ModHotReloadPlanMountEdgeDelta>,
    pub protected_mod_deltas: BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    pub protected_stage_deltas: BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
    pub approval_notes: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct ContentDigestView<'a> {
    schema_version: u32,
    workspace_id: &'a str,
    plan_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    base_snapshot_blake3_hex: &'a str,
    target_snapshot_blake3_hex: &'a str,
    protected_mod_ids: &'a BTreeSet<String>,
    protected_stage_ids: &'a BTreeSet<String>,
    strategy_delta: &'a Option<ModHotReloadPlanStrategyDelta>,
    checkpoint_policy_delta: &'a Option<ModHotReloadPlanCheckpointPolicyDelta>,
    stage_deltas: &'a BTreeMap<String, ModHotReloadPlanStageDelta>,
    mount_edge_deltas: &'a BTreeMap<String, ModHotReloadPlanMountEdgeDelta>,
    protected_mod_deltas: &'a BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    protected_stage_deltas: &'a BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
}

#[derive(Serialize)]
struct AuditChainDigestView<'a> {
    schema_version: u32,
    patch_id: &'a str,
    sequence: u64,
    workspace_id: &'a str,
    plan_id: &'a str,
    base_revision: u64,
    target_revision: u64,
    prev_audit_hash: &'a str,
    author: &'a str,
    reason: &'a str,
    approval_notes: &'a BTreeMap<String, String>,
    stats: &'a ModHotReloadPlanDeltaPatchStats,
    preflight_audit: &'a ModHotReloadPlanDeltaPreflightAudit,
    content_blake3_hex: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchSnapshot {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub author: String,
    pub reason: String,
    pub protected_mod_ids: BTreeSet<String>,
    pub protected_stage_ids: BTreeSet<String>,
    pub strategy_delta: Option<ModHotReloadPlanStrategyDelta>,
    pub checkpoint_policy_delta: Option<ModHotReloadPlanCheckpointPolicyDelta>,
    pub stage_deltas: BTreeMap<String, ModHotReloadPlanStageDelta>,
    pub mount_edge_deltas: BTreeMap<String, ModHotReloadPlanMountEdgeDelta>,
    pub protected_mod_deltas: BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    pub protected_stage_deltas: BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
    pub approval_notes: BTreeMap<String, String>,
    pub stats: ModHotReloadPlanDeltaPatchStats,
    pub preflight_audit: ModHotReloadPlanDeltaPreflightAudit,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

impl ModHotReloadPlanDeltaPatchSnapshot {
    pub fn build(
        params: ModHotReloadPlanDeltaPatchBuildParams,
    ) -> Result<Self, ModHotReloadPlanDeltaPatchStoreError> {
        let stats = compute_stats(
            params.strategy_delta.as_ref(),
            params.checkpoint_policy_delta.as_ref(),
            &params.stage_deltas,
            &params.mount_edge_deltas,
            &params.protected_mod_deltas,
            &params.protected_stage_deltas,
        );
        let preflight_audit = compute_preflight_audit(
            &params.protected_mod_ids,
            &params.protected_stage_ids,
            params.strategy_delta.as_ref(),
            params.checkpoint_policy_delta.as_ref(),
            &params.stage_deltas,
            &params.protected_mod_deltas,
            &params.protected_stage_deltas,
        );
        let mut snapshot = Self {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION,
            patch_id: params.patch_id,
            sequence: params.sequence,
            workspace_id: params.workspace_id,
            plan_id: params.plan_id,
            base_revision: params.base_revision,
            target_revision: params.target_revision,
            base_snapshot_blake3_hex: params.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: params.target_snapshot_blake3_hex,
            prev_audit_hash: params.prev_audit_hash,
            author: params.author,
            reason: params.reason,
            protected_mod_ids: params.protected_mod_ids,
            protected_stage_ids: params.protected_stage_ids,
            strategy_delta: params.strategy_delta,
            checkpoint_policy_delta: params.checkpoint_policy_delta,
            stage_deltas: params.stage_deltas,
            mount_edge_deltas: params.mount_edge_deltas,
            protected_mod_deltas: params.protected_mod_deltas,
            protected_stage_deltas: params.protected_stage_deltas,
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
        base: &ModHotReloadPlanBaselineSnapshot,
        target: &ModHotReloadPlanBaselineSnapshot,
        approval_notes: BTreeMap<String, String>,
    ) -> Result<Self, ModHotReloadPlanDeltaPatchStoreError> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(ModHotReloadPlanDeltaPatchStoreError::WorkspaceMismatch {
                expected: base.workspace_id.clone(),
                actual: target.workspace_id.clone(),
            });
        }
        if base.plan_id != target.plan_id {
            return Err(ModHotReloadPlanDeltaPatchStoreError::PlanIdMismatch {
                expected: base.plan_id.clone(),
                actual: target.plan_id.clone(),
            });
        }
        let base_digest = base.compute_digest_hex()?;
        let target_digest = target.compute_digest_hex()?;

        let strategy_delta = if base.effective_strategy != target.effective_strategy {
            Some(ModHotReloadPlanStrategyDelta {
                before: base.effective_strategy,
                after: target.effective_strategy,
            })
        } else {
            None
        };

        let checkpoint_policy_delta = if base.checkpoint_policy != target.checkpoint_policy {
            Some(ModHotReloadPlanCheckpointPolicyDelta {
                before: base.checkpoint_policy.clone(),
                after: target.checkpoint_policy.clone(),
            })
        } else {
            None
        };

        let mut stage_deltas = BTreeMap::new();
        let mut all_stage_ids = BTreeSet::new();
        for id in base.stages.keys() {
            all_stage_ids.insert(id.clone());
        }
        for id in target.stages.keys() {
            all_stage_ids.insert(id.clone());
        }
        for stage_id in all_stage_ids {
            match (base.stages.get(&stage_id), target.stages.get(&stage_id)) {
                (None, Some(after)) => {
                    stage_deltas.insert(
                        stage_id.clone(),
                        ModHotReloadPlanStageDelta {
                            stage_id,
                            kind: ModHotReloadPlanDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    stage_deltas.insert(
                        stage_id.clone(),
                        ModHotReloadPlanStageDelta {
                            stage_id,
                            kind: ModHotReloadPlanDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    stage_deltas.insert(
                        stage_id.clone(),
                        ModHotReloadPlanStageDelta {
                            stage_id,
                            kind: ModHotReloadPlanDeltaOpKind::Update,
                            before: Some(before.clone()),
                            after: Some(after.clone()),
                        },
                    );
                }
                _ => {}
            }
        }

        let mut mount_edge_deltas = BTreeMap::new();
        let mut all_edge_ids = BTreeSet::new();
        for id in base.mount_edges.keys() {
            all_edge_ids.insert(id.clone());
        }
        for id in target.mount_edges.keys() {
            all_edge_ids.insert(id.clone());
        }
        for edge_id in all_edge_ids {
            match (
                base.mount_edges.get(&edge_id),
                target.mount_edges.get(&edge_id),
            ) {
                (None, Some(after)) => {
                    mount_edge_deltas.insert(
                        edge_id.clone(),
                        ModHotReloadPlanMountEdgeDelta {
                            edge_id,
                            kind: ModHotReloadPlanDeltaOpKind::Add,
                            before: None,
                            after: Some(after.clone()),
                        },
                    );
                }
                (Some(before), None) => {
                    mount_edge_deltas.insert(
                        edge_id.clone(),
                        ModHotReloadPlanMountEdgeDelta {
                            edge_id,
                            kind: ModHotReloadPlanDeltaOpKind::Remove,
                            before: Some(before.clone()),
                            after: None,
                        },
                    );
                }
                (Some(before), Some(after)) if before != after => {
                    mount_edge_deltas.insert(
                        edge_id.clone(),
                        ModHotReloadPlanMountEdgeDelta {
                            edge_id,
                            kind: ModHotReloadPlanDeltaOpKind::Update,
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
                ModHotReloadPlanProtectedModDelta {
                    mod_id: mod_id.clone(),
                    kind: ModHotReloadPlanProtectedOpKind::Add,
                },
            );
        }
        for mod_id in base.protected_mod_ids.difference(&target.protected_mod_ids) {
            protected_mod_deltas.insert(
                mod_id.clone(),
                ModHotReloadPlanProtectedModDelta {
                    mod_id: mod_id.clone(),
                    kind: ModHotReloadPlanProtectedOpKind::Remove,
                },
            );
        }

        let mut protected_stage_deltas = BTreeMap::new();
        for stage_id in target
            .protected_stage_ids
            .difference(&base.protected_stage_ids)
        {
            protected_stage_deltas.insert(
                stage_id.clone(),
                ModHotReloadPlanProtectedStageDelta {
                    stage_id: stage_id.clone(),
                    kind: ModHotReloadPlanProtectedOpKind::Add,
                },
            );
        }
        for stage_id in base
            .protected_stage_ids
            .difference(&target.protected_stage_ids)
        {
            protected_stage_deltas.insert(
                stage_id.clone(),
                ModHotReloadPlanProtectedStageDelta {
                    stage_id: stage_id.clone(),
                    kind: ModHotReloadPlanProtectedOpKind::Remove,
                },
            );
        }

        Self::build(ModHotReloadPlanDeltaPatchBuildParams {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: base.workspace_id.clone(),
            plan_id: base.plan_id.clone(),
            base_revision: base.revision,
            target_revision: target.revision,
            base_snapshot_blake3_hex: base_digest,
            target_snapshot_blake3_hex: target_digest,
            prev_audit_hash,
            author: author.into(),
            reason: reason.into(),
            protected_mod_ids: base.protected_mod_ids.clone(),
            protected_stage_ids: base.protected_stage_ids.clone(),
            strategy_delta,
            checkpoint_policy_delta,
            stage_deltas,
            mount_edge_deltas,
            protected_mod_deltas,
            protected_stage_deltas,
            approval_notes,
        })
    }

    pub fn compute_content_blake3_hex(
        &self,
    ) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        self.validate_fields()?;
        let view = ContentDigestView {
            schema_version: self.schema_version,
            workspace_id: &self.workspace_id,
            plan_id: &self.plan_id,
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            base_snapshot_blake3_hex: &self.base_snapshot_blake3_hex,
            target_snapshot_blake3_hex: &self.target_snapshot_blake3_hex,
            protected_mod_ids: &self.protected_mod_ids,
            protected_stage_ids: &self.protected_stage_ids,
            strategy_delta: &self.strategy_delta,
            checkpoint_policy_delta: &self.checkpoint_policy_delta,
            stage_deltas: &self.stage_deltas,
            mount_edge_deltas: &self.mount_edge_deltas,
            protected_mod_deltas: &self.protected_mod_deltas,
            protected_stage_deltas: &self.protected_stage_deltas,
        };
        let encoded =
            ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::RonCodec {
                    context: String::from(
                        "ModHotReloadPlanDeltaPatchSnapshot::compute_content_blake3_hex",
                    ),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn compute_audit_hash(&self) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let prev_ref = self
            .prev_audit_hash
            .as_deref()
            .unwrap_or(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
        let view = AuditChainDigestView {
            schema_version: self.schema_version,
            patch_id: &self.patch_id,
            sequence: self.sequence,
            workspace_id: &self.workspace_id,
            plan_id: &self.plan_id,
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
                ModHotReloadPlanDeltaPatchStoreError::RonCodec {
                    context: String::from("ModHotReloadPlanDeltaPatchSnapshot::compute_audit_hash"),
                    message: err.to_string(),
                }
            })?;
        let digest = compute_domain_digest(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        );
        Ok(encode_hex(&digest))
    }

    pub fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        validate_digest_hex("audit_hash", &self.audit_hash)?;

        let expected_stats = compute_stats(
            self.strategy_delta.as_ref(),
            self.checkpoint_policy_delta.as_ref(),
            &self.stage_deltas,
            &self.mount_edge_deltas,
            &self.protected_mod_deltas,
            &self.protected_stage_deltas,
        );
        if self.stats != expected_stats {
            return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} stats consistency", self.patch_id),
                expected: format!("{expected_stats:?}"),
                actual: format!("{:?}", self.stats),
            });
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} content_blake3_hex", self.patch_id),
                expected: self.content_blake3_hex.clone(),
                actual: actual_content,
            });
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
                context: format!("patch {:?} audit_hash", self.patch_id),
                expected: self.audit_hash.clone(),
                actual: actual_audit,
            });
        }
        Ok(())
    }

    /// 校验当前补丁的受保护区域门禁（受保护核心 Mod/阶段越权修改或删除、冷重启策略降级、
    /// 原子检查点策略降级）。未获审批时零副作用返回 `Err(ApprovalRejected)`。
    pub fn check_protected_approval(
        &self,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        let token_valid = options.validate_token_if_present()?;

        if let Some(sd) = &self.strategy_delta
            && sd.before.requires_cold_restart()
            && !sd.after.requires_cold_restart()
            && !options.is_cold_restart_downgrade_approved(token_valid)
        {
            return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "COLD_RESTART_DOWNGRADE_BLOCKED",
                target: String::from("effective_strategy"),
                reason: format!(
                    "downgrading effective_strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                    sd.before.as_str(),
                    sd.after.as_str()
                ),
            });
        }

        if let Some(cp) = &self.checkpoint_policy_delta
            && cp.before.require_atomic_checkpoint
            && !cp.after.require_atomic_checkpoint
            && !options.is_cold_restart_downgrade_approved(token_valid)
        {
            return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "ATOMIC_CHECKPOINT_DOWNGRADE_BLOCKED",
                target: String::from("checkpoint_policy.require_atomic_checkpoint"),
                reason: String::from(
                    "disabling require_atomic_checkpoint requires allow_cold_restart_downgrade and valid approval_token",
                ),
            });
        }

        for (mod_id, delta) in &self.protected_mod_deltas {
            if delta.kind == ModHotReloadPlanProtectedOpKind::Remove
                && !options.is_protected_mod_approved(mod_id, token_valid)
            {
                return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_MOD_SET_REMOVAL_BLOCKED",
                    target: mod_id.clone(),
                    reason: format!(
                        "removing {mod_id:?} from protected_mod_ids requires explicit approval_token"
                    ),
                });
            }
        }

        for (stage_id, delta) in &self.protected_stage_deltas {
            if delta.kind == ModHotReloadPlanProtectedOpKind::Remove
                && !options.is_protected_stage_approved(stage_id, token_valid)
            {
                return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                    code: "PROTECTED_STAGE_SET_REMOVAL_BLOCKED",
                    target: stage_id.clone(),
                    reason: format!(
                        "removing {stage_id:?} from protected_stage_ids requires explicit approval_token"
                    ),
                });
            }
        }

        for (stage_id, delta) in &self.stage_deltas {
            if matches!(
                delta.kind,
                ModHotReloadPlanDeltaOpKind::Update | ModHotReloadPlanDeltaOpKind::Remove
            ) && let Some(before) = &delta.before
            {
                let stage_is_protected =
                    before.protected || self.protected_stage_ids.contains(stage_id);
                if stage_is_protected && !options.is_protected_stage_approved(stage_id, token_valid)
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                        code: "PROTECTED_STAGE_MUTATION_BLOCKED",
                        target: stage_id.clone(),
                        reason: format!(
                            "{} on protected stage {stage_id:?} requires explicit approval_token",
                            delta.kind.as_str()
                        ),
                    });
                }

                if let Some(after) = &delta.after
                    && before.strategy.requires_cold_restart()
                    && !after.strategy.requires_cold_restart()
                    && !options.is_cold_restart_downgrade_approved(token_valid)
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                        code: "COLD_RESTART_DOWNGRADE_BLOCKED",
                        target: stage_id.clone(),
                        reason: format!(
                            "downgrading stage {stage_id:?} strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                            before.strategy.as_str(),
                            after.strategy.as_str()
                        ),
                    });
                }

                for (step_id, before_step) in &before.steps {
                    let after_step = delta.after.as_ref().and_then(|s| s.steps.get(step_id));
                    let step_changed = after_step != Some(before_step);
                    if !step_changed {
                        continue;
                    }
                    let step_is_protected = before_step.protected
                        || self.protected_mod_ids.contains(&before_step.mod_id);
                    if step_is_protected
                        && !options.is_protected_mod_approved(&before_step.mod_id, token_valid)
                    {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                            code: "PROTECTED_MOD_MUTATION_BLOCKED",
                            target: format!("{stage_id}/{step_id}"),
                            reason: format!(
                                "mutating/removing protected step {step_id:?} (mod {:?}) requires explicit approval_token",
                                before_step.mod_id
                            ),
                        });
                    }
                    if let Some(after_s) = after_step
                        && before_step.strategy.requires_cold_restart()
                        && !after_s.strategy.requires_cold_restart()
                        && !options.is_cold_restart_downgrade_approved(token_valid)
                    {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                            code: "COLD_RESTART_DOWNGRADE_BLOCKED",
                            target: format!("{stage_id}/{step_id}"),
                            reason: format!(
                                "downgrading step {step_id:?} strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                                before_step.strategy.as_str(),
                                after_s.strategy.as_str()
                            ),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_fields(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if self.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION {
            return Err(
                ModHotReloadPlanDeltaPatchStoreError::UnsupportedSchemaVersion {
                    found: self.schema_version,
                    expected: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION,
                },
            );
        }
        validate_mod_hot_reload_plan_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: self.sequence,
            });
        }
        validate_workspace_id(&self.workspace_id)?;
        validate_mod_hot_reload_plan_id(&self.plan_id)?;
        if self.base_revision == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
                field: "base_revision",
                value: self.base_revision,
            });
        }
        if self.target_revision == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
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
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ACTOR_LEN,
        )?;
        validate_required_text(
            "reason",
            &self.reason,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_TEXT_LEN,
        )?;
        for mod_id in &self.protected_mod_ids {
            validate_mod_id(mod_id).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "protected_mod_ids",
                    reason: err.to_string(),
                }
            })?;
        }
        for stage_id in &self.protected_stage_ids {
            validate_mod_hot_reload_plan_stage_id(stage_id)?;
        }
        if let Some(sd) = &self.strategy_delta {
            sd.validate()?;
        }
        if let Some(cp) = &self.checkpoint_policy_delta {
            cp.validate()?;
        }

        let total_deltas = usize::from(self.strategy_delta.is_some())
            + usize::from(self.checkpoint_policy_delta.is_some())
            + self.stage_deltas.len()
            + self.mount_edge_deltas.len()
            + self.protected_mod_deltas.len()
            + self.protected_stage_deltas.len();
        if total_deltas > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field: "total_deltas",
                actual: total_deltas,
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS,
            });
        }

        for (k, d) in &self.stage_deltas {
            if k != &d.stage_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "stage_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.stage_id {:?}",
                        d.stage_id
                    ),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.mount_edge_deltas {
            if k != &d.edge_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "mount_edge_deltas",
                    reason: format!("map key {k:?} does not match delta.edge_id {:?}", d.edge_id),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_mod_deltas {
            if k != &d.mod_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "protected_mod_deltas",
                    reason: format!("map key {k:?} does not match delta.mod_id {:?}", d.mod_id),
                });
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_stage_deltas {
            if k != &d.stage_id {
                return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                    field: "protected_stage_deltas",
                    reason: format!(
                        "map key {k:?} does not match delta.stage_id {:?}",
                        d.stage_id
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
        base: &ModHotReloadPlanBaselineSnapshot,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
        self.validate()?;
        base.validate()?;

        if self.workspace_id != base.workspace_id {
            return Err(ModHotReloadPlanDeltaPatchStoreError::WorkspaceMismatch {
                expected: self.workspace_id.clone(),
                actual: base.workspace_id.clone(),
            });
        }
        if self.plan_id != base.plan_id {
            return Err(ModHotReloadPlanDeltaPatchStoreError::PlanIdMismatch {
                expected: self.plan_id.clone(),
                actual: base.plan_id.clone(),
            });
        }
        if self.base_revision != base.revision {
            return Err(
                ModHotReloadPlanDeltaPatchStoreError::BaselineRevisionMismatch {
                    expected: self.base_revision,
                    actual: base.revision,
                },
            );
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }
        let actual_base_digest = base.compute_digest_hex()?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(
                ModHotReloadPlanDeltaPatchStoreError::BaselineDigestMismatch {
                    expected: self.base_snapshot_blake3_hex.clone(),
                    actual: actual_base_digest,
                },
            );
        }

        // Protected-zone & cold-restart downgrade gate (zero side effects on rejection).
        self.check_protected_approval(options)?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(sd) = &self.strategy_delta {
            if next.effective_strategy != sd.before {
                return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                    target: String::from("effective_strategy"),
                    reason: format!(
                        "expected effective_strategy {}, found {}",
                        sd.before.as_str(),
                        next.effective_strategy.as_str()
                    ),
                });
            }
            next.effective_strategy = sd.after;
        }

        if let Some(cp) = &self.checkpoint_policy_delta {
            if next.checkpoint_policy != cp.before {
                return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                    target: String::from("checkpoint_policy"),
                    reason: String::from(
                        "existing checkpoint_policy does not match delta before snapshot",
                    ),
                });
            }
            next.checkpoint_policy = cp.after.clone();
        }

        for (stage_id, delta) in &self.stage_deltas {
            match delta.kind {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if next.stages.contains_key(stage_id) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("cannot Add stage that already exists"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("missing after record in Add stage delta"),
                        });
                    };
                    next.stages.insert(stage_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let Some(existing) = next.stages.get(stage_id) else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("cannot Update non-existent stage"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("missing before record in Update stage delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from(
                                "existing stage does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("missing after record in Update stage delta"),
                        });
                    };
                    next.stages.insert(stage_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(existing) = next.stages.get(stage_id) else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("cannot Remove non-existent stage"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("missing before record in Remove stage delta"),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from(
                                "existing stage does not match Remove before snapshot",
                            ),
                        });
                    }
                    next.stages.remove(stage_id);
                }
            }
        }

        for (edge_id, delta) in &self.mount_edge_deltas {
            match delta.kind {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if next.mount_edges.contains_key(edge_id) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from("cannot Add mount edge that already exists"),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from("missing after record in Add mount edge delta"),
                        });
                    };
                    next.mount_edges.insert(edge_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let Some(existing) = next.mount_edges.get(edge_id) else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from("cannot Update non-existent mount edge"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from(
                                "missing before record in Update mount edge delta",
                            ),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from(
                                "existing mount edge does not match delta before snapshot",
                            ),
                        });
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from("missing after record in Update mount edge delta"),
                        });
                    };
                    next.mount_edges.insert(edge_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(existing) = next.mount_edges.get(edge_id) else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from("cannot Remove non-existent mount edge"),
                        });
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from(
                                "missing before record in Remove mount edge delta",
                            ),
                        });
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: edge_id.clone(),
                            reason: String::from(
                                "existing mount edge does not match Remove before snapshot",
                            ),
                        });
                    }
                    next.mount_edges.remove(edge_id);
                }
            }
        }

        for (mod_id, delta) in &self.protected_mod_deltas {
            match delta.kind {
                ModHotReloadPlanProtectedOpKind::Add => {
                    if !next.protected_mod_ids.insert(mod_id.clone()) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("mod_id already exists in protected_mod_ids"),
                        });
                    }
                }
                ModHotReloadPlanProtectedOpKind::Remove => {
                    if !next.protected_mod_ids.remove(mod_id) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: mod_id.clone(),
                            reason: String::from("mod_id not found in protected_mod_ids"),
                        });
                    }
                }
            }
        }

        for (stage_id, delta) in &self.protected_stage_deltas {
            match delta.kind {
                ModHotReloadPlanProtectedOpKind::Add => {
                    if !next.protected_stage_ids.insert(stage_id.clone()) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("stage_id already exists in protected_stage_ids"),
                        });
                    }
                }
                ModHotReloadPlanProtectedOpKind::Remove => {
                    if !next.protected_stage_ids.remove(stage_id) {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::ApplyConflict {
                            target: stage_id.clone(),
                            reason: String::from("stage_id not found in protected_stage_ids"),
                        });
                    }
                }
            }
        }

        next.validate()?;
        let actual_target_digest = next.compute_digest_hex()?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
                context: format!("apply patch {:?} target_snapshot_blake3_hex", self.patch_id),
                expected: self.target_snapshot_blake3_hex.clone(),
                actual: actual_target_digest,
            });
        }
        Ok(next)
    }

    pub fn to_canonical_ron(&self) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        to_canonical_mod_hot_reload_plan_delta_patch_ron(self)
    }

    pub fn to_canonical_ron_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        to_canonical_mod_hot_reload_plan_delta_patch_ron_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        to_canonical_mod_hot_reload_plan_delta_patch_json(self)
    }

    pub fn to_canonical_json_into(
        &self,
        out: &mut String,
    ) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        to_canonical_mod_hot_reload_plan_delta_patch_json_into(self, out)
    }
}

// ============================================================================
// Store Config, Fault Injection, Reports & Errors
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreConfig {
    pub max_history: usize,
    pub max_quarantine: usize,
    pub max_payload_bytes: usize,
}

impl Default for ModHotReloadPlanDeltaPatchStoreConfig {
    fn default() -> Self {
        Self {
            max_history: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_HISTORY,
            max_quarantine: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_QUARANTINE,
            max_payload_bytes: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES,
        }
    }
}

impl ModHotReloadPlanDeltaPatchStoreConfig {
    pub const fn validate(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if self.max_history > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidConfig {
                field: "max_history",
                value: self.max_history,
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT,
            });
        }
        if self.max_quarantine > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidConfig {
                field: "max_quarantine",
                value: self.max_quarantine,
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT,
            });
        }
        if self.max_payload_bytes == 0
            || self.max_payload_bytes > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES
        {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidConfig {
                field: "max_payload_bytes",
                value: self.max_payload_bytes,
                max_allowed: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ModHotReloadPlanDeltaPatchFaultInjection {
    #[default]
    None,
    FailBeforeWrite,
    FailAfterTempSync,
    FailDuringBackupSwap,
    FailReadbackVerify,
    SimulateHalfWriteCrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchRecoverySource {
    Active,
    Backup,
    History,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchQuarantineRecord {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchSummary {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub total_changes: usize,
    pub verdict: ModHotReloadPlanDeltaPreflightVerdict,
    pub content_blake3_hex: String,
    pub audit_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ModHotReloadPlanDeltaPatchDiffKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchDiffEntry {
    pub scope: String,
    pub key: String,
    pub kind: ModHotReloadPlanDeltaPatchDiffKind,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchDiff {
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entries: Vec<ModHotReloadPlanDeltaPatchDiffEntry>,
    pub diff_blake3_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchSaveReport {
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
pub struct ModHotReloadPlanDeltaPatchRecoveryReport {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModHotReloadPlanDeltaPatchQuarantineRecord>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<ModHotReloadPlanDeltaPatchRecoverySource>,
    pub active_sequence: Option<u64>,
}

impl ModHotReloadPlanDeltaPatchRecoveryReport {
    #[must_use]
    pub fn had_recovery_actions(&self) -> bool {
        !self.removed_temp_files.is_empty()
            || !self.cleaned_backups.is_empty()
            || !self.quarantined_files.is_empty()
            || !self.pruned_quarantine_files.is_empty()
            || matches!(
                self.restored_from,
                Some(
                    ModHotReloadPlanDeltaPatchRecoverySource::Backup
                        | ModHotReloadPlanDeltaPatchRecoverySource::History
                )
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchSafeLoadOutcome {
    pub snapshot: Option<ModHotReloadPlanDeltaPatchSnapshot>,
    pub source: Option<ModHotReloadPlanDeltaPatchRecoverySource>,
    pub recovery: ModHotReloadPlanDeltaPatchRecoveryReport,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchRollbackReport {
    pub previous_sequence: u64,
    pub restored_from_sequence: u64,
    pub restored_from_patch_id: String,
    pub new_sequence: u64,
    pub snapshot: ModHotReloadPlanDeltaPatchSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanAuditChainReport {
    pub verified_sequences: Vec<u64>,
    pub verified_patch_ids: Vec<String>,
    pub head_audit_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchReplayReport {
    pub initial_revision: u64,
    pub final_revision: u64,
    pub applied_sequences: Vec<u64>,
    pub applied_patch_ids: Vec<String>,
    pub head_audit_hash: String,
    pub resulting_snapshot: ModHotReloadPlanBaselineSnapshot,
    pub resulting_digest_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchStoreError {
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
    StepDependencyCycle {
        cycle_steps: Vec<String>,
        reason: String,
    },
    DanglingStepDependency {
        step_id: String,
        dependency_step_id: String,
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
    PlanIdMismatch {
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

impl ModHotReloadPlanDeltaPatchStoreError {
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
            Self::UnsupportedSchemaVersion { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_UNSUPPORTED_SCHEMA",
            Self::InvalidSequence { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INVALID_SEQUENCE",
            Self::NonMonotonicSequence { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_NON_MONOTONIC_SEQUENCE",
            Self::DuplicatePatchId { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_DUPLICATE_PATCH_ID",
            Self::InvalidField { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INVALID_FIELD",
            Self::StepDependencyCycle { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_STEP_DEPENDENCY_CYCLE",
            Self::DanglingStepDependency { .. } => {
                "MOD_HOT_RELOAD_PLAN_DELTA_DANGLING_STEP_DEPENDENCY"
            }
            Self::LimitExceeded { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_LIMIT_EXCEEDED",
            Self::InvalidDigestHex { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INVALID_DIGEST_HEX",
            Self::IntegrityMismatch { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INTEGRITY_MISMATCH",
            Self::AuditChainBroken { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_AUDIT_CHAIN_BROKEN",
            Self::WorkspaceMismatch { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_WORKSPACE_MISMATCH",
            Self::PlanIdMismatch { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_PLAN_ID_MISMATCH",
            Self::BaselineRevisionMismatch { .. } => {
                "MOD_HOT_RELOAD_PLAN_DELTA_BASELINE_REVISION_MISMATCH"
            }
            Self::BaselineDigestMismatch { .. } => {
                "MOD_HOT_RELOAD_PLAN_DELTA_BASELINE_DIGEST_MISMATCH"
            }
            Self::ApprovalRejected { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_APPROVAL_REJECTED",
            Self::ApplyConflict { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_APPLY_CONFLICT",
            Self::InvalidConfig { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INVALID_CONFIG",
            Self::NotFound { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_NOT_FOUND",
            Self::InvalidUtf8 { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_INVALID_UTF8",
            Self::NestingDepthExceeded { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_NESTING_DEPTH_EXCEEDED",
            Self::RonCodec { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_RON_CODEC_ERROR",
            Self::JsonCodec { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_JSON_CODEC_ERROR",
            Self::RolledBack { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_ROLLED_BACK",
            Self::CrashSimulated { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_CRASH_SIMULATED",
            Self::RecoveryFailed { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_RECOVERY_FAILED",
            Self::Io { .. } => "MOD_HOT_RELOAD_PLAN_DELTA_IO_ERROR",
        }
    }
}

impl fmt::Display for ModHotReloadPlanDeltaPatchStoreError {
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
            Self::StepDependencyCycle {
                cycle_steps,
                reason,
            } => write!(f, "step dependency cycle {cycle_steps:?}: {reason}"),
            Self::DanglingStepDependency {
                step_id,
                dependency_step_id,
            } => write!(
                f,
                "step {step_id:?} depends on missing step {dependency_step_id:?}"
            ),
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
            Self::PlanIdMismatch { expected, actual } => {
                write!(f, "plan_id mismatch: expected {expected:?}, got {actual:?}")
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

impl std::error::Error for ModHotReloadPlanDeltaPatchStoreError {}

// ============================================================================
// Atomic Persistent Store
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStore {
    root_dir: PathBuf,
    config: ModHotReloadPlanDeltaPatchStoreConfig,
}

impl ModHotReloadPlanDeltaPatchStore {
    pub fn open(
        root_dir: impl Into<PathBuf>,
    ) -> Result<Self, ModHotReloadPlanDeltaPatchStoreError> {
        Self::open_with_config(root_dir, ModHotReloadPlanDeltaPatchStoreConfig::default())
    }

    pub fn open_with_config(
        root_dir: impl Into<PathBuf>,
        config: ModHotReloadPlanDeltaPatchStoreConfig,
    ) -> Result<Self, ModHotReloadPlanDeltaPatchStoreError> {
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
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME)
    }

    #[must_use]
    pub fn active_backup_path(&self) -> PathBuf {
        backup_path_for(&self.active_path())
    }

    #[must_use]
    pub fn history_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
    }

    #[must_use]
    pub fn quarantine_dir(&self) -> PathBuf {
        self.root_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME)
    }

    #[must_use]
    pub const fn config(&self) -> ModHotReloadPlanDeltaPatchStoreConfig {
        self.config
    }

    pub fn history_path(
        &self,
        sequence: u64,
    ) -> Result<PathBuf, ModHotReloadPlanDeltaPatchStoreError> {
        if sequence == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
                field: "sequence",
                value: sequence,
            });
        }
        Ok(self.history_dir().join(format!(
            "seq_{sequence:020}.{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION}"
        )))
    }

    /// 原子保存快照（默认受保护区域与冷重启降级门禁，未授权时零副作用拒绝）。
    pub fn save_snapshot(
        &self,
        snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
    ) -> Result<ModHotReloadPlanDeltaPatchSaveReport, ModHotReloadPlanDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &ModHotReloadPlanDeltaApprovalOptions::default(),
            ModHotReloadPlanDeltaPatchFaultInjection::None,
        )
    }

    /// 带显式审批选项的原子保存快照（未获审批时零副作用拒绝：不写盘、不推进序列号、不污染审计链）。
    pub fn save_snapshot_with_options(
        &self,
        snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanDeltaPatchSaveReport, ModHotReloadPlanDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            options,
            ModHotReloadPlanDeltaPatchFaultInjection::None,
        )
    }

    /// 带确定性故障注入的原子保存快照（默认审批门禁）。
    pub fn save_snapshot_with_fault(
        &self,
        snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
        fault: ModHotReloadPlanDeltaPatchFaultInjection,
    ) -> Result<ModHotReloadPlanDeltaPatchSaveReport, ModHotReloadPlanDeltaPatchStoreError> {
        self.save_snapshot_with_options_and_fault(
            snapshot,
            &ModHotReloadPlanDeltaApprovalOptions::default(),
            fault,
        )
    }

    /// 带显式审批选项与故障注入的原子保存快照。
    pub fn save_snapshot_with_options_and_fault(
        &self,
        snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
        options: &ModHotReloadPlanDeltaApprovalOptions,
        fault: ModHotReloadPlanDeltaPatchFaultInjection,
    ) -> Result<ModHotReloadPlanDeltaPatchSaveReport, ModHotReloadPlanDeltaPatchStoreError> {
        snapshot.validate()?;
        // Protected-zone & cold-restart downgrade gate runs BEFORE any disk write,
        // sequence advance, or audit chain mutation.
        snapshot.check_protected_approval(options)?;
        self.ensure_layout()?;

        let active_path = self.active_path();
        let existing = match fs::read(&active_path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = active_path.display().to_string();
                let doc = parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bytes, &ctx)?;
                if snapshot.sequence <= doc.sequence {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::NonMonotonicSequence {
                        current: doc.sequence,
                        proposed: snapshot.sequence,
                    });
                }
                if doc.patch_id == snapshot.patch_id {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::DuplicatePatchId {
                        patch_id: snapshot.patch_id.clone(),
                    });
                }
                match &snapshot.prev_audit_hash {
                    Some(prev_hex) if prev_hex == &doc.audit_hash => {}
                    Some(prev_hex) => {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::AuditChainBroken {
                            sequence: snapshot.sequence,
                            expected_prev_audit_hash: doc.audit_hash.clone(),
                            actual_prev_audit_hash: prev_hex.clone(),
                        });
                    }
                    None => {
                        return Err(ModHotReloadPlanDeltaPatchStoreError::AuditChainBroken {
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
                    && prev_hex != MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::AuditChainBroken {
                        sequence: snapshot.sequence,
                        expected_prev_audit_hash: String::from(
                            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX,
                        ),
                        actual_prev_audit_hash: prev_hex.clone(),
                    });
                }
                None
            }
            Err(err) => {
                return Err(ModHotReloadPlanDeltaPatchStoreError::io(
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
                return Err(ModHotReloadPlanDeltaPatchStoreError::DuplicatePatchId {
                    patch_id: snapshot.patch_id.clone(),
                });
            }
        }

        let encoded = to_canonical_mod_hot_reload_plan_delta_patch_ron(snapshot)?;
        let encoded_bytes = encoded.as_bytes();
        self.check_payload_size("encoded_snapshot", encoded_bytes.len())?;

        atomic_replace_with_backup(
            &active_path,
            encoded_bytes,
            "save_snapshot",
            fault,
            |written_bytes, path| {
                let ctx = path.display().to_string();
                let parsed = parse_mod_hot_reload_plan_delta_patch_ron_bytes(written_bytes, &ctx)?;
                if parsed.content_blake3_hex != snapshot.content_blake3_hex
                    || parsed.audit_hash != snapshot.audit_hash
                    || parsed.sequence != snapshot.sequence
                {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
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

        Ok(ModHotReloadPlanDeltaPatchSaveReport {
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
    ) -> Result<Option<ModHotReloadPlanDeltaPatchSnapshot>, ModHotReloadPlanDeltaPatchStoreError>
    {
        let path = self.active_path();
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("active_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bytes, &ctx)?;
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModHotReloadPlanDeltaPatchStoreError::io(
                "read_active_snapshot",
                &path,
                &err,
            )),
        }
    }

    pub fn load_active_safe(
        &self,
    ) -> Result<ModHotReloadPlanDeltaPatchSafeLoadOutcome, ModHotReloadPlanDeltaPatchStoreError>
    {
        let recovery = self.recover()?;
        let snapshot = self.load_active()?;
        let source = if snapshot.is_some() {
            recovery
                .restored_from
                .or(Some(ModHotReloadPlanDeltaPatchRecoverySource::Active))
        } else {
            None
        };
        Ok(ModHotReloadPlanDeltaPatchSafeLoadOutcome {
            snapshot,
            source,
            recovery,
        })
    }

    pub fn recover_from_backup_strict(
        &self,
    ) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
        let active_path = self.active_path();
        let bak_path = self.active_backup_path();
        if !bak_path.exists() {
            return Err(ModHotReloadPlanDeltaPatchStoreError::RecoveryFailed {
                path: bak_path.display().to_string(),
                reason: String::from("backup file does not exist"),
            });
        }
        let bak_bytes = fs::read(&bak_path).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("read_backup_strict", &bak_path, &err)
        })?;
        self.check_payload_size("backup_snapshot", bak_bytes.len())?;
        let bak_ctx = bak_path.display().to_string();
        let doc = parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bak_bytes, &bak_ctx).map_err(
            |err| ModHotReloadPlanDeltaPatchStoreError::RecoveryFailed {
                path: bak_ctx,
                reason: format!("backup file is corrupted: {err}"),
            },
        )?;
        atomic_write_new_file(&active_path, &bak_bytes)?;
        fs::remove_file(&bak_path).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("remove_restored_backup", &bak_path, &err)
        })?;
        Ok(doc)
    }

    pub fn recover(
        &self,
    ) -> Result<ModHotReloadPlanDeltaPatchRecoveryReport, ModHotReloadPlanDeltaPatchStoreError>
    {
        let mut report = ModHotReloadPlanDeltaPatchRecoveryReport::default();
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
                            ModHotReloadPlanDeltaPatchStoreError::io(
                                "remove_stale_backup",
                                &bak_path,
                                &err,
                            )
                        })?;
                        report.cleaned_backups.push(bak_path.display().to_string());
                    }
                    report.restored_from = Some(ModHotReloadPlanDeltaPatchRecoverySource::Active);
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
                            parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bak_bytes, &bak_ctx)
                        }) {
                        Ok(doc) => {
                            atomic_write_new_file(&active_path, &bak_bytes)?;
                            fs::remove_file(&bak_path).map_err(|err| {
                                ModHotReloadPlanDeltaPatchStoreError::io(
                                    "remove_restored_backup",
                                    &bak_path,
                                    &err,
                                )
                            })?;
                            report.restored_from =
                                Some(ModHotReloadPlanDeltaPatchRecoverySource::Backup);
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
                    return Err(ModHotReloadPlanDeltaPatchStoreError::io(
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
                .and_then(|()| parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bytes, &ctx))
                .is_ok_and(|doc| doc.sequence == seq)
            {
                atomic_write_new_file(&active_path, &bytes)?;
                report.restored_from = Some(ModHotReloadPlanDeltaPatchRecoverySource::History);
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
    ) -> Result<Vec<ModHotReloadPlanDeltaPatchSummary>, ModHotReloadPlanDeltaPatchStoreError> {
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
    ) -> Result<Option<ModHotReloadPlanDeltaPatchSnapshot>, ModHotReloadPlanDeltaPatchStoreError>
    {
        let path = self.history_path(sequence)?;
        match fs::read(&path) {
            Ok(bytes) => {
                self.check_payload_size("history_snapshot", bytes.len())?;
                let ctx = path.display().to_string();
                let doc = parse_mod_hot_reload_plan_delta_patch_ron_bytes(&bytes, &ctx)?;
                if doc.sequence != sequence {
                    return Err(ModHotReloadPlanDeltaPatchStoreError::IntegrityMismatch {
                        context: format!("history sequence binding {}", path.display()),
                        expected: sequence.to_string(),
                        actual: doc.sequence.to_string(),
                    });
                }
                Ok(Some(doc))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ModHotReloadPlanDeltaPatchStoreError::io(
                "read_history_sequence",
                &path,
                &err,
            )),
        }
    }

    pub fn load_by_patch_id(
        &self,
        patch_id: &str,
    ) -> Result<Option<ModHotReloadPlanDeltaPatchSnapshot>, ModHotReloadPlanDeltaPatchStoreError>
    {
        validate_mod_hot_reload_plan_delta_patch_id(patch_id)?;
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

    pub fn list_quarantine(&self) -> Result<Vec<String>, ModHotReloadPlanDeltaPatchStoreError> {
        let dir = self.quarantine_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        let entries = fs::read_dir(&dir).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("read_quarantine_dir", &dir, &err)
        })?;
        for entry in entries {
            let entry = entry.map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::io("read_quarantine_entry", &dir, &err)
            })?;
            if let Some(name) = entry.file_name().to_str()
                && name.ends_with(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX)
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
    ) -> Result<ModHotReloadPlanDeltaPatchRollbackReport, ModHotReloadPlanDeltaPatchStoreError>
    {
        self.rollback_to_sequence_with_options(
            target_sequence,
            rollback_patch_id,
            author,
            reason,
            &ModHotReloadPlanDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_sequence_with_options(
        &self,
        target_sequence: u64,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanDeltaPatchRollbackReport, ModHotReloadPlanDeltaPatchStoreError>
    {
        if target_sequence == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
                field: "target_sequence",
                value: target_sequence,
            });
        }
        let Some(current) = self.load_active()? else {
            return Err(ModHotReloadPlanDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        let Some(historical) = self.load_history_sequence(target_sequence)? else {
            return Err(ModHotReloadPlanDeltaPatchStoreError::NotFound {
                target: format!("history sequence {target_sequence}"),
            });
        };
        let next_sequence = current.sequence.checked_add(1).ok_or(
            ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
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
            ModHotReloadPlanDeltaPatchSnapshot::build(ModHotReloadPlanDeltaPatchBuildParams {
                patch_id: rollback_patch_id.into(),
                sequence: next_sequence,
                workspace_id: historical.workspace_id,
                plan_id: historical.plan_id,
                base_revision: historical.base_revision,
                target_revision: historical.target_revision,
                base_snapshot_blake3_hex: historical.base_snapshot_blake3_hex,
                target_snapshot_blake3_hex: historical.target_snapshot_blake3_hex,
                prev_audit_hash: Some(current.audit_hash.clone()),
                author: author.into(),
                reason: reason.into(),
                protected_mod_ids: historical.protected_mod_ids,
                protected_stage_ids: historical.protected_stage_ids,
                strategy_delta: historical.strategy_delta,
                checkpoint_policy_delta: historical.checkpoint_policy_delta,
                stage_deltas: historical.stage_deltas,
                mount_edge_deltas: historical.mount_edge_deltas,
                protected_mod_deltas: historical.protected_mod_deltas,
                protected_stage_deltas: historical.protected_stage_deltas,
                approval_notes: notes,
            })?;

        self.save_snapshot_with_options(&restored, options)?;
        Ok(ModHotReloadPlanDeltaPatchRollbackReport {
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
    ) -> Result<ModHotReloadPlanDeltaPatchRollbackReport, ModHotReloadPlanDeltaPatchStoreError>
    {
        self.rollback_to_patch_id_with_options(
            target_patch_id,
            rollback_patch_id,
            author,
            reason,
            &ModHotReloadPlanDeltaApprovalOptions::allow_all(),
        )
    }

    pub fn rollback_to_patch_id_with_options(
        &self,
        target_patch_id: &str,
        rollback_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanDeltaPatchRollbackReport, ModHotReloadPlanDeltaPatchStoreError>
    {
        validate_mod_hot_reload_plan_delta_patch_id(target_patch_id)?;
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
        Err(ModHotReloadPlanDeltaPatchStoreError::NotFound {
            target: format!("history patch_id {target_patch_id:?}"),
        })
    }

    pub fn diff_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModHotReloadPlanDeltaPatchDiff, ModHotReloadPlanDeltaPatchStoreError> {
        let from_doc = self.load_sequence_any(from_sequence)?.ok_or_else(|| {
            ModHotReloadPlanDeltaPatchStoreError::NotFound {
                target: format!("sequence {from_sequence}"),
            }
        })?;
        let to_doc = self.load_sequence_any(to_sequence)?.ok_or_else(|| {
            ModHotReloadPlanDeltaPatchStoreError::NotFound {
                target: format!("sequence {to_sequence}"),
            }
        })?;
        diff_mod_hot_reload_plan_delta_patch_snapshots(&from_doc, &to_doc)
    }

    pub fn apply_active_to_baseline(
        &self,
        base: &ModHotReloadPlanBaselineSnapshot,
    ) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
        self.apply_active_to_baseline_with_options(
            base,
            &ModHotReloadPlanDeltaApprovalOptions::default(),
        )
    }

    pub fn apply_active_to_baseline_with_options(
        &self,
        base: &ModHotReloadPlanBaselineSnapshot,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
        let Some(active) = self.load_active()? else {
            return Err(ModHotReloadPlanDeltaPatchStoreError::NotFound {
                target: String::from("active_snapshot"),
            });
        };
        active.apply_to_baseline(base, options)
    }

    /// 全量历史审计链重放与篡改检测（校验历史环与 active 的双层 BLAKE3 摘要及
    /// `prev_audit_hash -> audit_hash` 连续性）。
    pub fn verify_audit_chain(
        &self,
    ) -> Result<ModHotReloadPlanAuditChainReport, ModHotReloadPlanDeltaPatchStoreError> {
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
                    return Err(ModHotReloadPlanDeltaPatchStoreError::AuditChainBroken {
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

        Ok(ModHotReloadPlanAuditChainReport {
            verified_sequences,
            verified_patch_ids,
            head_audit_hash: prev_hash,
        })
    }

    pub fn replay_history_onto_baseline(
        &self,
        initial_base: &ModHotReloadPlanBaselineSnapshot,
        up_to_sequence: Option<u64>,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanDeltaPatchReplayReport, ModHotReloadPlanDeltaPatchStoreError> {
        initial_base.validate()?;
        if let Some(limit) = up_to_sequence
            && limit == 0
        {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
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
            return Err(ModHotReloadPlanDeltaPatchStoreError::NotFound {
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
                    return Err(ModHotReloadPlanDeltaPatchStoreError::AuditChainBroken {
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
        Ok(ModHotReloadPlanDeltaPatchReplayReport {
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
    ) -> Result<Option<ModHotReloadPlanDeltaPatchSnapshot>, ModHotReloadPlanDeltaPatchStoreError>
    {
        if sequence == 0 {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidSequence {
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

    fn ensure_layout(&self) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("create_root_dir", &self.root_dir, &err)
        })?;
        fs::create_dir_all(self.history_dir()).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io(
                "create_history_dir",
                &self.history_dir(),
                &err,
            )
        })?;
        fs::create_dir_all(self.quarantine_dir()).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io(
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
    ) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
        if size > self.config.max_payload_bytes {
            return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
                field,
                actual: size,
                max_allowed: self.config.max_payload_bytes,
            });
        }
        Ok(())
    }

    fn prune_history(&self) -> Result<Vec<u64>, ModHotReloadPlanDeltaPatchStoreError> {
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
                    ModHotReloadPlanDeltaPatchStoreError::io("prune_history_file", &path, &err)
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
    ) -> Result<ModHotReloadPlanDeltaPatchQuarantineRecord, ModHotReloadPlanDeltaPatchStoreError>
    {
        let q_dir = self.quarantine_dir();
        fs::create_dir_all(&q_dir).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("create_quarantine_dir", &q_dir, &err)
        })?;

        let existing = self.list_quarantine()?;
        let next_idx = existing
            .iter()
            .filter_map(|name| {
                name.strip_prefix("q_")
                    .and_then(|rest| rest.split('_').next())
                    .and_then(|num| num.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        let raw_bytes = fs::read(path).unwrap_or_default();
        let digest = blake3::hash(&raw_bytes);
        let short_hex = &encode_hex(digest.as_bytes())[..12];
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown");
        let target_name = format!(
            "q_{next_idx:06}_{base_name}_{short_hex}{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX}"
        );
        let target_path = q_dir.join(target_name);
        if self.config.max_quarantine > 0 {
            fs::rename(path, &target_path).or_else(|_| {
                atomic_write_new_file(&target_path, &raw_bytes)?;
                fs::remove_file(path).map_err(|err| {
                    ModHotReloadPlanDeltaPatchStoreError::io(
                        "remove_quarantined_source",
                        path,
                        &err,
                    )
                })
            })?;
        } else {
            fs::remove_file(path).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::io("remove_corrupt_no_quarantine", path, &err)
            })?;
        }
        Ok(ModHotReloadPlanDeltaPatchQuarantineRecord {
            original_path: path.display().to_string(),
            quarantined_path: target_path.display().to_string(),
            reason: reason.to_owned(),
        })
    }

    fn prune_quarantine(&self) -> Result<Vec<String>, ModHotReloadPlanDeltaPatchStoreError> {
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
                    ModHotReloadPlanDeltaPatchStoreError::io("prune_quarantine_file", &path, &err)
                })?;
                pruned.push(path.display().to_string());
            }
        }
        pruned.sort();
        Ok(pruned)
    }
}

// ============================================================================
// Top-Level Apply, Diff, Canonical RON & Deterministic JSON Codecs
// ============================================================================

pub fn apply_mod_hot_reload_plan_delta_patch_to_baseline(
    base: &ModHotReloadPlanBaselineSnapshot,
    patch: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    patch.apply_to_baseline(base, &ModHotReloadPlanDeltaApprovalOptions::default())
}

pub fn apply_mod_hot_reload_plan_delta_patch_to_baseline_with_options(
    base: &ModHotReloadPlanBaselineSnapshot,
    patch: &ModHotReloadPlanDeltaPatchSnapshot,
    options: &ModHotReloadPlanDeltaApprovalOptions,
) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    patch.apply_to_baseline(base, options)
}

pub fn diff_mod_hot_reload_plan_delta_patch_snapshots(
    from: &ModHotReloadPlanDeltaPatchSnapshot,
    to: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<ModHotReloadPlanDeltaPatchDiff, ModHotReloadPlanDeltaPatchStoreError> {
    let mut entries = Vec::new();

    if from.strategy_delta != to.strategy_delta {
        let from_summary = from
            .strategy_delta
            .as_ref()
            .map(|sd| format!("{}->{}", sd.before.as_str(), sd.after.as_str()));
        let to_summary = to
            .strategy_delta
            .as_ref()
            .map(|sd| format!("{}->{}", sd.before.as_str(), sd.after.as_str()));
        let kind = match (&from_summary, &to_summary) {
            (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
            (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
            _ => ModHotReloadPlanDeltaPatchDiffKind::Modified,
        };
        entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
            scope: String::from("strategy_delta"),
            key: String::from("effective_strategy"),
            kind,
            from_summary,
            to_summary,
        });
    }

    if from.checkpoint_policy_delta != to.checkpoint_policy_delta {
        let from_summary = from.checkpoint_policy_delta.as_ref().map(|cp| {
            format!(
                "atomic:{}->{}",
                cp.before.require_atomic_checkpoint, cp.after.require_atomic_checkpoint
            )
        });
        let to_summary = to.checkpoint_policy_delta.as_ref().map(|cp| {
            format!(
                "atomic:{}->{}",
                cp.before.require_atomic_checkpoint, cp.after.require_atomic_checkpoint
            )
        });
        let kind = match (&from_summary, &to_summary) {
            (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
            (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
            _ => ModHotReloadPlanDeltaPatchDiffKind::Modified,
        };
        entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
            scope: String::from("checkpoint_policy_delta"),
            key: String::from("checkpoint_policy"),
            kind,
            from_summary,
            to_summary,
        });
    }

    let mut all_stages = BTreeSet::new();
    for k in from.stage_deltas.keys() {
        all_stages.insert(k.clone());
    }
    for k in to.stage_deltas.keys() {
        all_stages.insert(k.clone());
    }
    for key in all_stages {
        match (from.stage_deltas.get(&key), to.stage_deltas.get(&key)) {
            (None, Some(after)) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("stage_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("stage_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                    scope: String::from("stage_delta"),
                    key,
                    kind: ModHotReloadPlanDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_edges = BTreeSet::new();
    for k in from.mount_edge_deltas.keys() {
        all_edges.insert(k.clone());
    }
    for k in to.mount_edge_deltas.keys() {
        all_edges.insert(k.clone());
    }
    for key in all_edges {
        match (
            from.mount_edge_deltas.get(&key),
            to.mount_edge_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("mount_edge_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("mount_edge_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                    scope: String::from("mount_edge_delta"),
                    key,
                    kind: ModHotReloadPlanDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_prot_mods = BTreeSet::new();
    for k in from.protected_mod_deltas.keys() {
        all_prot_mods.insert(k.clone());
    }
    for k in to.protected_mod_deltas.keys() {
        all_prot_mods.insert(k.clone());
    }
    for key in all_prot_mods {
        match (
            from.protected_mod_deltas.get(&key),
            to.protected_mod_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("protected_mod_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                    scope: String::from("protected_mod_delta"),
                    key,
                    kind: ModHotReloadPlanDeltaPatchDiffKind::Modified,
                    from_summary: Some(before.kind.as_str().to_owned()),
                    to_summary: Some(after.kind.as_str().to_owned()),
                });
            }
            _ => {}
        }
    }

    let mut all_prot_stages = BTreeSet::new();
    for k in from.protected_stage_deltas.keys() {
        all_prot_stages.insert(k.clone());
    }
    for k in to.protected_stage_deltas.keys() {
        all_prot_stages.insert(k.clone());
    }
    for key in all_prot_stages {
        match (
            from.protected_stage_deltas.get(&key),
            to.protected_stage_deltas.get(&key),
        ) {
            (None, Some(after)) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("protected_stage_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Added,
                from_summary: None,
                to_summary: Some(after.kind.as_str().to_owned()),
            }),
            (Some(before), None) => entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                scope: String::from("protected_stage_delta"),
                key,
                kind: ModHotReloadPlanDeltaPatchDiffKind::Removed,
                from_summary: Some(before.kind.as_str().to_owned()),
                to_summary: None,
            }),
            (Some(before), Some(after)) if before != after => {
                entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                    scope: String::from("protected_stage_delta"),
                    key,
                    kind: ModHotReloadPlanDeltaPatchDiffKind::Modified,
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
        entries: &'a [ModHotReloadPlanDeltaPatchDiffEntry],
    }
    let view = DiffHashView {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: &from.patch_id,
        to_patch_id: &to.patch_id,
        entries: &entries,
    };
    let encoded = ron::ser::to_string_pretty(&view, canonical_pretty_config()).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::RonCodec {
            context: String::from("diff_mod_hot_reload_plan_delta_patch_snapshots"),
            message: err.to_string(),
        }
    })?;
    let digest = compute_domain_digest(
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        encoded.as_bytes(),
    );

    Ok(ModHotReloadPlanDeltaPatchDiff {
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entries,
        diff_blake3_hex: encode_hex(&digest),
    })
}

pub fn to_canonical_mod_hot_reload_plan_delta_patch_ron(
    snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_hot_reload_plan_delta_patch_ron_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_hot_reload_plan_delta_patch_ron_into(
    snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    snapshot.validate()?;
    let encoded =
        ron::ser::to_string_pretty(snapshot, canonical_pretty_config()).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::RonCodec {
                context: String::from("ModHotReloadPlanDeltaPatchSnapshot::to_canonical_ron"),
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

pub fn parse_mod_hot_reload_plan_delta_patch_ron_str(
    input: &str,
    context: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    validate_ron_safety(input, context)?;
    let normalized = if input.contains("\r\n") {
        std::borrow::Cow::Owned(input.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(input)
    };
    let doc: ModHotReloadPlanDeltaPatchSnapshot = ron::Options::default()
        .from_str(&normalized)
        .map_err(|err| ModHotReloadPlanDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: err.to_string(),
        })?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_hot_reload_plan_delta_patch_ron_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_hot_reload_plan_delta_patch_ron_str(text, context)
}

pub fn to_canonical_mod_hot_reload_plan_delta_patch_json(
    snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
    let mut out = String::new();
    to_canonical_mod_hot_reload_plan_delta_patch_json_into(snapshot, &mut out)?;
    Ok(out)
}

pub fn to_canonical_mod_hot_reload_plan_delta_patch_json_into(
    snapshot: &ModHotReloadPlanDeltaPatchSnapshot,
    out: &mut String,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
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
    out.push_str("  \"plan_id\": ");
    write_json_string(out, &snapshot.plan_id);
    out.push_str(",\n");
    let _ = writeln!(out, "  \"base_revision\": {},", snapshot.base_revision);
    let _ = writeln!(out, "  \"target_revision\": {},", snapshot.target_revision);
    out.push_str("  \"base_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.base_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"target_snapshot_blake3_hex\": ");
    write_json_string(out, &snapshot.target_snapshot_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"prev_audit_hash\": ");
    match &snapshot.prev_audit_hash {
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
    out.push_str("  \"protected_mod_ids\": ");
    write_string_set_json(out, &snapshot.protected_mod_ids, 2);
    out.push_str(",\n");
    out.push_str("  \"protected_stage_ids\": ");
    write_string_set_json(out, &snapshot.protected_stage_ids, 2);
    out.push_str(",\n");
    out.push_str("  \"strategy_delta\": ");
    match &snapshot.strategy_delta {
        Some(sd) => write_strategy_delta_json(out, sd, 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"checkpoint_policy_delta\": ");
    match &snapshot.checkpoint_policy_delta {
        Some(cp) => write_checkpoint_policy_delta_json(out, cp, 2),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    out.push_str("  \"stage_deltas\": ");
    write_stage_deltas_json(out, &snapshot.stage_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"mount_edge_deltas\": ");
    write_mount_edge_deltas_json(out, &snapshot.mount_edge_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"protected_mod_deltas\": ");
    write_protected_mod_deltas_json(out, &snapshot.protected_mod_deltas, 2);
    out.push_str(",\n");
    out.push_str("  \"protected_stage_deltas\": ");
    write_protected_stage_deltas_json(out, &snapshot.protected_stage_deltas, 2);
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
    out.push_str("  \"content_blake3_hex\": ");
    write_json_string(out, &snapshot.content_blake3_hex);
    out.push_str(",\n");
    out.push_str("  \"audit_hash\": ");
    write_json_string(out, &snapshot.audit_hash);
    out.push_str("\n}\n");
    Ok(())
}

pub fn parse_mod_hot_reload_plan_delta_patch_json_str(
    input: &str,
    context: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    let mut parser = JsonParser::new(input, context, DEFAULT_MAX_NESTING_DEPTH);
    let value = parser.parse_root()?;
    let doc = decode_snapshot_from_json(&value, context)?;
    doc.validate()?;
    Ok(doc)
}

pub fn parse_mod_hot_reload_plan_delta_patch_json_bytes(
    bytes: &[u8],
    context: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    let text = std::str::from_utf8(bytes).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::InvalidUtf8 {
            context: context.to_owned(),
            valid_up_to: err.valid_up_to(),
            message: err.to_string(),
        }
    })?;
    parse_mod_hot_reload_plan_delta_patch_json_str(text, context)
}

// ============================================================================
// Public Validators
// ============================================================================

pub fn validate_mod_hot_reload_plan_delta_patch_id(
    patch_id: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if patch_id.len() < MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN
        || patch_id.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN
        || !patch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || patch_id.starts_with('.')
        || patch_id.contains("..")
    {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
            field: "patch_id",
            reason: format!(
                "patch_id {patch_id:?} must be {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN}..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN} safe ASCII [A-Za-z0-9-_.] characters"
            ),
        });
    }
    Ok(())
}

pub fn validate_mod_hot_reload_plan_id(
    plan_id: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    validate_ascii_identifier(
        "plan_id",
        plan_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PLAN_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_stage_id(
    stage_id: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    validate_ascii_identifier(
        "stage_id",
        stage_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGE_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_step_id(
    step_id: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    validate_ascii_identifier(
        "step_id",
        step_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_approval_token(
    token: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if token.len() < MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
            field: "approval_token",
            reason: format!(
                "approval_token must be {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
            ),
        });
    }
    Ok(())
}

// ============================================================================
// Internal Helpers: Stats, Preflight Audit, Validation & Atomic File I/O
// ============================================================================

fn compute_stats(
    strategy_delta: Option<&ModHotReloadPlanStrategyDelta>,
    checkpoint_policy_delta: Option<&ModHotReloadPlanCheckpointPolicyDelta>,
    stage_deltas: &BTreeMap<String, ModHotReloadPlanStageDelta>,
    mount_edge_deltas: &BTreeMap<String, ModHotReloadPlanMountEdgeDelta>,
    protected_mod_deltas: &BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    protected_stage_deltas: &BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
) -> ModHotReloadPlanDeltaPatchStats {
    let mut stats = ModHotReloadPlanDeltaPatchStats {
        strategy_changed: strategy_delta.is_some(),
        checkpoint_policy_changed: checkpoint_policy_delta.is_some(),
        ..ModHotReloadPlanDeltaPatchStats::default()
    };
    for delta in stage_deltas.values() {
        match delta.kind {
            ModHotReloadPlanDeltaOpKind::Add => stats.stages_added += 1,
            ModHotReloadPlanDeltaOpKind::Update => stats.stages_updated += 1,
            ModHotReloadPlanDeltaOpKind::Remove => stats.stages_removed += 1,
        }
    }
    for delta in mount_edge_deltas.values() {
        match delta.kind {
            ModHotReloadPlanDeltaOpKind::Add => stats.mount_edges_added += 1,
            ModHotReloadPlanDeltaOpKind::Update => stats.mount_edges_updated += 1,
            ModHotReloadPlanDeltaOpKind::Remove => stats.mount_edges_removed += 1,
        }
    }
    for delta in protected_mod_deltas.values() {
        match delta.kind {
            ModHotReloadPlanProtectedOpKind::Add => stats.protected_mods_added += 1,
            ModHotReloadPlanProtectedOpKind::Remove => stats.protected_mods_removed += 1,
        }
    }
    for delta in protected_stage_deltas.values() {
        match delta.kind {
            ModHotReloadPlanProtectedOpKind::Add => stats.protected_stages_added += 1,
            ModHotReloadPlanProtectedOpKind::Remove => stats.protected_stages_removed += 1,
        }
    }
    stats.total_changes = usize::from(stats.strategy_changed)
        + usize::from(stats.checkpoint_policy_changed)
        + stage_deltas.len()
        + mount_edge_deltas.len()
        + protected_mod_deltas.len()
        + protected_stage_deltas.len();
    stats
}

fn compute_preflight_audit(
    protected_mod_ids: &BTreeSet<String>,
    protected_stage_ids: &BTreeSet<String>,
    strategy_delta: Option<&ModHotReloadPlanStrategyDelta>,
    checkpoint_policy_delta: Option<&ModHotReloadPlanCheckpointPolicyDelta>,
    stage_deltas: &BTreeMap<String, ModHotReloadPlanStageDelta>,
    protected_mod_deltas: &BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    protected_stage_deltas: &BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
) -> ModHotReloadPlanDeltaPreflightAudit {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if let Some(sd) = strategy_delta {
        if sd.before.requires_cold_restart() && !sd.after.requires_cold_restart() {
            has_blocked = true;
            findings.push(ModHotReloadPlanDeltaAuditFinding {
                code: String::from("COLD_RESTART_DOWNGRADE_REQUIRES_APPROVAL"),
                severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                target: String::from("effective_strategy"),
                message: format!(
                    "effective_strategy downgrade {} -> {} requires explicit approval_token",
                    sd.before.as_str(),
                    sd.after.as_str()
                ),
            });
        } else {
            has_warning = true;
            findings.push(ModHotReloadPlanDeltaAuditFinding {
                code: String::from("STRATEGY_ESCALATION"),
                severity: ModHotReloadPlanDeltaAuditSeverity::Warning,
                target: String::from("effective_strategy"),
                message: format!(
                    "effective_strategy changed {} -> {}",
                    sd.before.as_str(),
                    sd.after.as_str()
                ),
            });
        }
    }

    if let Some(cp) = checkpoint_policy_delta
        && cp.before.require_atomic_checkpoint
        && !cp.after.require_atomic_checkpoint
    {
        has_blocked = true;
        findings.push(ModHotReloadPlanDeltaAuditFinding {
            code: String::from("ATOMIC_CHECKPOINT_DOWNGRADE_REQUIRES_APPROVAL"),
            severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
            target: String::from("checkpoint_policy"),
            message: String::from(
                "disabling require_atomic_checkpoint requires explicit approval_token",
            ),
        });
    }

    for (mod_id, delta) in protected_mod_deltas {
        if delta.kind == ModHotReloadPlanProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(ModHotReloadPlanDeltaAuditFinding {
                code: String::from("PROTECTED_MOD_SET_REMOVAL_REQUIRES_APPROVAL"),
                severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                target: mod_id.clone(),
                message: format!(
                    "removing {mod_id:?} from protected_mod_ids requires explicit approval_token"
                ),
            });
        }
    }

    for (stage_id, delta) in protected_stage_deltas {
        if delta.kind == ModHotReloadPlanProtectedOpKind::Remove {
            has_blocked = true;
            findings.push(ModHotReloadPlanDeltaAuditFinding {
                code: String::from("PROTECTED_STAGE_SET_REMOVAL_REQUIRES_APPROVAL"),
                severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                target: stage_id.clone(),
                message: format!(
                    "removing {stage_id:?} from protected_stage_ids requires explicit approval_token"
                ),
            });
        }
    }

    for (stage_id, delta) in stage_deltas {
        if let Some(before) = &delta.before {
            if before.protected || protected_stage_ids.contains(stage_id) {
                has_blocked = true;
                findings.push(ModHotReloadPlanDeltaAuditFinding {
                    code: String::from("PROTECTED_STAGE_MUTATION_REQUIRES_APPROVAL"),
                    severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                    target: stage_id.clone(),
                    message: format!(
                        "{} on protected stage {stage_id:?} requires explicit approval_token",
                        delta.kind.as_str()
                    ),
                });
            }
            if let Some(after) = &delta.after
                && before.strategy.requires_cold_restart()
                && !after.strategy.requires_cold_restart()
            {
                has_blocked = true;
                findings.push(ModHotReloadPlanDeltaAuditFinding {
                    code: String::from("STAGE_COLD_RESTART_DOWNGRADE_REQUIRES_APPROVAL"),
                    severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                    target: stage_id.clone(),
                    message: format!(
                        "downgrading stage {stage_id:?} from ColdRestartRequired requires explicit approval_token"
                    ),
                });
            }
            for (step_id, before_step) in &before.steps {
                let after_step = delta.after.as_ref().and_then(|s| s.steps.get(step_id));
                if after_step == Some(before_step) {
                    continue;
                }
                if before_step.protected || protected_mod_ids.contains(&before_step.mod_id) {
                    has_blocked = true;
                    findings.push(ModHotReloadPlanDeltaAuditFinding {
                        code: String::from("PROTECTED_MOD_STEP_MUTATION_REQUIRES_APPROVAL"),
                        severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                        target: format!("{stage_id}/{step_id}"),
                        message: format!(
                            "mutating/removing protected step {step_id:?} (mod {:?}) requires explicit approval_token",
                            before_step.mod_id
                        ),
                    });
                }
                if let Some(after_s) = after_step
                    && before_step.strategy.requires_cold_restart()
                    && !after_s.strategy.requires_cold_restart()
                {
                    has_blocked = true;
                    findings.push(ModHotReloadPlanDeltaAuditFinding {
                        code: String::from("STEP_COLD_RESTART_DOWNGRADE_REQUIRES_APPROVAL"),
                        severity: ModHotReloadPlanDeltaAuditSeverity::Blocked,
                        target: format!("{stage_id}/{step_id}"),
                        message: format!(
                            "downgrading step {step_id:?} from ColdRestartRequired requires explicit approval_token"
                        ),
                    });
                }
            }
        }
    }

    findings.sort();
    findings.truncate(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS);
    let verdict = if has_blocked {
        ModHotReloadPlanDeltaPreflightVerdict::Blocked
    } else if has_warning {
        ModHotReloadPlanDeltaPreflightVerdict::Warning
    } else {
        ModHotReloadPlanDeltaPreflightVerdict::Approved
    };
    ModHotReloadPlanDeltaPreflightAudit { verdict, findings }
}

fn summary_from_snapshot(
    doc: &ModHotReloadPlanDeltaPatchSnapshot,
) -> ModHotReloadPlanDeltaPatchSummary {
    ModHotReloadPlanDeltaPatchSummary {
        patch_id: doc.patch_id.clone(),
        sequence: doc.sequence,
        workspace_id: doc.workspace_id.clone(),
        plan_id: doc.plan_id.clone(),
        base_revision: doc.base_revision,
        target_revision: doc.target_revision,
        total_changes: doc.stats.total_changes,
        verdict: doc.preflight_audit.verdict,
        content_blake3_hex: doc.content_blake3_hex.clone(),
        audit_hash: doc.audit_hash.clone(),
    }
}

fn compute_domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    validate_ascii_identifier(
        "workspace_id",
        workspace_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
    )
}

fn validate_ascii_identifier(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("{field} {value:?} must be 1..={max_len} ASCII [A-Za-z0-9-_.:]"),
        });
    }
    Ok(())
}

fn validate_digest_hex(
    field: &'static str,
    value: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidDigestHex {
            field,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn validate_required_text(
    field: &'static str,
    value: &str,
    max_len: usize,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if value.trim().is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
            field,
            reason: format!(
                "{field} must be non-empty, <= {max_len} bytes, and free of control characters"
            ),
        });
    }
    Ok(())
}

fn validate_asset_virtual_path(
    field: &'static str,
    path: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if path.is_empty()
        || path.len() > MAX_ASSET_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains("//")
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || path.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
            field,
            reason: format!("invalid normalized virtual asset path {path:?}"),
        });
    }
    Ok(())
}

fn validate_tags(
    field: &'static str,
    tags: &BTreeSet<String>,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
            field,
            actual: tags.len(),
            max_allowed: MAX_TAG_COUNT,
        });
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
        {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid tag {tag:?}"),
            });
        }
    }
    Ok(())
}

fn validate_metadata_map(
    field: &'static str,
    map: &BTreeMap<String, String>,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if map.len() > MAX_KV_COUNT {
        return Err(ModHotReloadPlanDeltaPatchStoreError::LimitExceeded {
            field,
            actual: map.len(),
            max_allowed: MAX_KV_COUNT,
        });
    }
    for (k, v) in map {
        validate_ascii_identifier(field, k, MAX_KV_KEY_LEN)?;
        if v.len() > MAX_KV_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(ModHotReloadPlanDeltaPatchStoreError::InvalidField {
                field,
                reason: format!("invalid metadata value for key {k:?}"),
            });
        }
    }
    Ok(())
}

fn validate_ron_safety(
    input: &str,
    context: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    validate_ron_text_safety(
        input,
        "mod_hot_reload_plan_delta_patch",
        DEFAULT_MAX_NESTING_DEPTH,
    )
    .map_err(|err| match err {
        PersistError::NestingDepthExceeded { depth, max_depth } => {
            ModHotReloadPlanDeltaPatchStoreError::NestingDepthExceeded { depth, max_depth }
        }
        other => ModHotReloadPlanDeltaPatchStoreError::RonCodec {
            context: context.to_owned(),
            message: other.to_string(),
        },
    })
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

fn list_history_sequences_in_dir(
    dir: &Path,
) -> Result<Vec<u64>, ModHotReloadPlanDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut seqs = Vec::new();
    let entries = fs::read_dir(dir)
        .map_err(|err| ModHotReloadPlanDeltaPatchStoreError::io("read_history_dir", dir, &err))?;
    let suffix = format!(".{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION}");
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("read_history_entry", dir, &err)
        })?;
        if let Some(name) = entry.file_name().to_str()
            && let Some(rest) = name.strip_prefix("seq_")
            && let Some(num_str) = rest.strip_suffix(&suffix)
            && num_str.len() == 20
            && let Ok(seq) = num_str.parse::<u64>()
            && seq > 0
        {
            seqs.push(seq);
        }
    }
    seqs.sort_unstable();
    Ok(seqs)
}

fn cleanup_temp_files_in_dir(
    dir: &Path,
    removed: &mut Vec<String>,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if !dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(dir)
        .map_err(|err| ModHotReloadPlanDeltaPatchStoreError::io("scan_temp_dir", dir, &err))?;
    for entry in entries {
        let entry = entry.map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("scan_temp_entry", dir, &err)
        })?;
        let path = entry.path();
        if let Some(name) = entry.file_name().to_str()
            && name.ends_with(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX)
        {
            fs::remove_file(&path).map_err(|err| {
                ModHotReloadPlanDeltaPatchStoreError::io("remove_stale_temp", &path, &err)
            })?;
            removed.push(path.display().to_string());
        }
    }
    Ok(())
}

fn create_temp_file_with_bytes(
    parent: &Path,
    bytes: &[u8],
) -> Result<NamedTempFile, ModHotReloadPlanDeltaPatchStoreError> {
    let mut temp = Builder::new()
        .prefix(".hot_reload_patch_")
        .suffix(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX)
        .tempfile_in(parent)
        .map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("create_temp_file", parent, &err)
        })?;
    temp.as_file_mut().write_all(bytes).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::io("write_temp_file", temp.path(), &err)
    })?;
    temp.as_file().sync_all().map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::io("sync_temp_file", temp.path(), &err)
    })?;
    Ok(temp)
}

fn persist_temp_file_atomic(
    mut temp: NamedTempFile,
    target: &Path,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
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
                return Err(ModHotReloadPlanDeltaPatchStoreError::io(
                    "persist_temp_file",
                    target,
                    &err.error,
                ));
            }
        }
    }
    Err(ModHotReloadPlanDeltaPatchStoreError::Io {
        operation: "persist_temp_file",
        path: target.display().to_string(),
        message: String::from("exhausted atomic persist retry attempts"),
    })
}

fn atomic_write_new_file(
    target: &Path,
    bytes: &[u8],
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    let parent = target
        .parent()
        .ok_or_else(|| ModHotReloadPlanDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;
    let temp = create_temp_file_with_bytes(parent, bytes)?;
    persist_temp_file_atomic(temp, target)
}

fn rollback_from_backup(
    target: &Path,
    bak_path: &Path,
    previous_bytes: Option<&[u8]>,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    if let Some(prev) = previous_bytes {
        atomic_write_new_file(target, prev)?;
    } else if target.exists() {
        fs::remove_file(target).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("remove_uncommitted_target", target, &err)
        })?;
    }
    if bak_path.exists() {
        fs::remove_file(bak_path).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("remove_rollback_backup", bak_path, &err)
        })?;
    }
    Ok(())
}

fn atomic_replace_with_backup<F>(
    target: &Path,
    new_bytes: &[u8],
    operation: &'static str,
    fault: ModHotReloadPlanDeltaPatchFaultInjection,
    verify_readback: F,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError>
where
    F: Fn(&[u8], &Path) -> Result<(), ModHotReloadPlanDeltaPatchStoreError>,
{
    if fault == ModHotReloadPlanDeltaPatchFaultInjection::FailBeforeWrite {
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure before temp write"),
        });
    }

    let parent = target
        .parent()
        .ok_or_else(|| ModHotReloadPlanDeltaPatchStoreError::Io {
            operation: "resolve_parent_dir",
            path: target.display().to_string(),
            message: String::from("target path has no parent directory"),
        })?;
    fs::create_dir_all(parent).map_err(|err| {
        ModHotReloadPlanDeltaPatchStoreError::io("create_parent_dir", parent, &err)
    })?;

    let temp = create_temp_file_with_bytes(parent, new_bytes)?;

    if fault == ModHotReloadPlanDeltaPatchFaultInjection::FailAfterTempSync {
        drop(temp);
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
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
            return Err(ModHotReloadPlanDeltaPatchStoreError::io(
                "read_previous_target",
                target,
                &err,
            ));
        }
    };

    if fault == ModHotReloadPlanDeltaPatchFaultInjection::SimulateHalfWriteCrash {
        let (_file, _kept_tmp) = temp.keep().map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("keep_simulated_tmp", parent, &err.error)
        })?;
        let half_len = (new_bytes.len() / 2).max(1).min(new_bytes.len());
        fs::write(target, &new_bytes[..half_len]).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("write_simulated_half_write", target, &err)
        })?;
        return Err(ModHotReloadPlanDeltaPatchStoreError::CrashSimulated {
            operation,
            path: target.display().to_string(),
            reason: String::from("simulated half-write crash with retained .bak and .tmp"),
        });
    }

    if fault == ModHotReloadPlanDeltaPatchFaultInjection::FailDuringBackupSwap {
        drop(temp);
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected failure during backup swap; restored from .bak"),
        });
    }

    if let Err(persist_err) = persist_temp_file_atomic(temp, target) {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("atomic replace failed and rolled back: {persist_err}"),
        });
    }

    if fault == ModHotReloadPlanDeltaPatchFaultInjection::FailReadbackVerify {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: String::from("injected readback verification failure; rolled back"),
        });
    }

    let readback = fs::read(target)
        .map_err(|err| ModHotReloadPlanDeltaPatchStoreError::io("readback_target", target, &err))
        .and_then(|bytes| verify_readback(&bytes, target));
    if let Err(verify_err) = readback {
        rollback_from_backup(target, &bak_path, previous_bytes.as_deref())?;
        return Err(ModHotReloadPlanDeltaPatchStoreError::RolledBack {
            operation,
            path: target.display().to_string(),
            reason: format!("readback verification failed and rolled back: {verify_err}"),
        });
    }

    if bak_path.exists() {
        fs::remove_file(&bak_path).map_err(|err| {
            ModHotReloadPlanDeltaPatchStoreError::io("remove_stale_backup", &bak_path, &err)
        })?;
    }
    Ok(())
}

// ============================================================================
// Hand-Written Deterministic JSON Writer (Zero serde_json Dependency)
// ============================================================================

fn push_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

fn write_string_set_json(out: &mut String, set: &BTreeSet<String>, indent: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    let len = set.len();
    for (idx, item) in set.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, item);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push(']');
}

fn write_string_map_json(out: &mut String, map: &BTreeMap<String, String>, indent: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = map.len();
    for (idx, (k, v)) in map.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": ");
        write_json_string(out, v);
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn write_strategy_delta_json(out: &mut String, sd: &ModHotReloadPlanStrategyDelta, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"before\": ");
    write_json_string(out, sd.before.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"after\": ");
    write_json_string(out, sd.after.as_str());
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn write_checkpoint_policy_json(
    out: &mut String,
    cp: &ModHotReloadPlanCheckpointPolicy,
    indent: usize,
) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"require_atomic_checkpoint\": {},",
        cp.require_atomic_checkpoint
    );
    push_indent(out, indent + 2);
    out.push_str("\"baseline_load_plan_digest_hex\": ");
    write_json_string(out, &cp.baseline_load_plan_digest_hex);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"baseline_overlay_digest_hex\": ");
    write_json_string(out, &cp.baseline_overlay_digest_hex);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"expected_checkpoint_digest_hex\": ");
    match &cp.expected_checkpoint_digest_hex {
        Some(hex) => write_json_string(out, hex),
        None => out.push_str("null"),
    }
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"guarded_mod_ids\": ");
    write_string_set_json(out, &cp.guarded_mod_ids, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"rollback_asset_digests\": ");
    write_string_map_json(out, &cp.rollback_asset_digests, indent + 2);
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn write_checkpoint_policy_delta_json(
    out: &mut String,
    delta: &ModHotReloadPlanCheckpointPolicyDelta,
    indent: usize,
) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"before\": ");
    write_checkpoint_policy_json(out, &delta.before, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"after\": ");
    write_checkpoint_policy_json(out, &delta.after, indent + 2);
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn write_step_spec_json(out: &mut String, step: &ModHotReloadPlanStepSpec, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"step_id\": ");
    write_json_string(out, &step.step_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"stage_id\": ");
    write_json_string(out, &step.stage_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"mod_id\": ");
    write_json_string(out, &step.mod_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"kind\": ");
    write_json_string(out, step.kind.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"strategy\": ");
    write_json_string(out, step.strategy.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"depends_on_steps\": ");
    write_string_set_json(out, &step.depends_on_steps, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"asset_paths\": ");
    write_string_set_json(out, &step.asset_paths, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"rollback_checkpoint_required\": {},",
        step.rollback_checkpoint_required
    );
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"protected\": {},", step.protected);
    push_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &step.tags, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &step.metadata, indent + 2);
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn write_stage_spec_json(out: &mut String, stage: &ModHotReloadPlanStageSpec, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"stage_id\": ");
    write_json_string(out, &stage.stage_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"phase\": ");
    write_json_string(out, stage.phase.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"order_index\": {},", stage.order_index);
    push_indent(out, indent + 2);
    out.push_str("\"strategy\": ");
    write_json_string(out, stage.strategy.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"atomic_checkpoint_barrier\": {},",
        stage.atomic_checkpoint_barrier
    );
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"protected\": {},", stage.protected);
    push_indent(out, indent + 2);
    out.push_str("\"steps\": ");
    if stage.steps.is_empty() {
        out.push_str("{}");
    } else {
        out.push_str("{\n");
        let len = stage.steps.len();
        for (idx, (k, step)) in stage.steps.iter().enumerate() {
            push_indent(out, indent + 4);
            write_json_string(out, k);
            out.push_str(": ");
            write_step_spec_json(out, step, indent + 4);
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent + 2);
        out.push('}');
    }
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"tags\": ");
    write_string_set_json(out, &stage.tags, indent + 2);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"metadata\": ");
    write_string_map_json(out, &stage.metadata, indent + 2);
    out.push('\n');
    push_indent(out, indent);
    out.push('}');
}

fn write_stage_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModHotReloadPlanStageDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = deltas.len();
    for (idx, (k, d)) in deltas.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": {\n");
        push_indent(out, indent + 4);
        out.push_str("\"stage_id\": ");
        write_json_string(out, &d.stage_id);
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, d.kind.as_str());
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &d.before {
            Some(s) => write_stage_spec_json(out, s, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &d.after {
            Some(s) => write_stage_spec_json(out, s, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        push_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn write_mount_edge_json(out: &mut String, edge: &ModHotReloadPlanMountEdge, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"edge_id\": ");
    write_json_string(out, &edge.edge_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"source_mod_id\": ");
    write_json_string(out, &edge.source_mod_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"target_mod_id\": ");
    write_json_string(out, &edge.target_mod_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"mount_id\": ");
    write_json_string(out, &edge.mount_id);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"asset_path\": ");
    write_json_string(out, &edge.asset_path);
    out.push_str(",\n");
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"hard_dependency\": {}", edge.hard_dependency);
    push_indent(out, indent);
    out.push('}');
}

fn write_mount_edge_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModHotReloadPlanMountEdgeDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = deltas.len();
    for (idx, (k, d)) in deltas.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": {\n");
        push_indent(out, indent + 4);
        out.push_str("\"edge_id\": ");
        write_json_string(out, &d.edge_id);
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, d.kind.as_str());
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"before\": ");
        match &d.before {
            Some(e) => write_mount_edge_json(out, e, indent + 4),
            None => out.push_str("null"),
        }
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"after\": ");
        match &d.after {
            Some(e) => write_mount_edge_json(out, e, indent + 4),
            None => out.push_str("null"),
        }
        out.push('\n');
        push_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn write_protected_mod_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModHotReloadPlanProtectedModDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = deltas.len();
    for (idx, (k, d)) in deltas.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": {\n");
        push_indent(out, indent + 4);
        out.push_str("\"mod_id\": ");
        write_json_string(out, &d.mod_id);
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, d.kind.as_str());
        out.push('\n');
        push_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn write_protected_stage_deltas_json(
    out: &mut String,
    deltas: &BTreeMap<String, ModHotReloadPlanProtectedStageDelta>,
    indent: usize,
) {
    if deltas.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    let len = deltas.len();
    for (idx, (k, d)) in deltas.iter().enumerate() {
        push_indent(out, indent + 2);
        write_json_string(out, k);
        out.push_str(": {\n");
        push_indent(out, indent + 4);
        out.push_str("\"stage_id\": ");
        write_json_string(out, &d.stage_id);
        out.push_str(",\n");
        push_indent(out, indent + 4);
        out.push_str("\"kind\": ");
        write_json_string(out, d.kind.as_str());
        out.push('\n');
        push_indent(out, indent + 2);
        out.push('}');
        if idx + 1 < len {
            out.push(',');
        }
        out.push('\n');
    }
    push_indent(out, indent);
    out.push('}');
}

fn write_stats_json(out: &mut String, stats: &ModHotReloadPlanDeltaPatchStats, indent: usize) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"strategy_changed\": {},", stats.strategy_changed);
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"checkpoint_policy_changed\": {},",
        stats.checkpoint_policy_changed
    );
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"stages_added\": {},", stats.stages_added);
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"stages_updated\": {},", stats.stages_updated);
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"stages_removed\": {},", stats.stages_removed);
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"mount_edges_added\": {},", stats.mount_edges_added);
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"mount_edges_updated\": {},",
        stats.mount_edges_updated
    );
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"mount_edges_removed\": {},",
        stats.mount_edges_removed
    );
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_mods_added\": {},",
        stats.protected_mods_added
    );
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_mods_removed\": {},",
        stats.protected_mods_removed
    );
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_stages_added\": {},",
        stats.protected_stages_added
    );
    push_indent(out, indent + 2);
    let _ = writeln!(
        out,
        "\"protected_stages_removed\": {},",
        stats.protected_stages_removed
    );
    push_indent(out, indent + 2);
    let _ = writeln!(out, "\"total_changes\": {}", stats.total_changes);
    push_indent(out, indent);
    out.push('}');
}

fn write_preflight_audit_json(
    out: &mut String,
    audit: &ModHotReloadPlanDeltaPreflightAudit,
    indent: usize,
) {
    out.push_str("{\n");
    push_indent(out, indent + 2);
    out.push_str("\"verdict\": ");
    write_json_string(out, audit.verdict.as_str());
    out.push_str(",\n");
    push_indent(out, indent + 2);
    out.push_str("\"findings\": ");
    if audit.findings.is_empty() {
        out.push_str("[]\n");
    } else {
        out.push_str("[\n");
        let len = audit.findings.len();
        for (idx, f) in audit.findings.iter().enumerate() {
            push_indent(out, indent + 4);
            out.push_str("{\n");
            push_indent(out, indent + 6);
            out.push_str("\"code\": ");
            write_json_string(out, &f.code);
            out.push_str(",\n");
            push_indent(out, indent + 6);
            out.push_str("\"severity\": ");
            write_json_string(out, f.severity.as_str());
            out.push_str(",\n");
            push_indent(out, indent + 6);
            out.push_str("\"target\": ");
            write_json_string(out, &f.target);
            out.push_str(",\n");
            push_indent(out, indent + 6);
            out.push_str("\"message\": ");
            write_json_string(out, &f.message);
            out.push('\n');
            push_indent(out, indent + 4);
            out.push('}');
            if idx + 1 < len {
                out.push(',');
            }
            out.push('\n');
        }
        push_indent(out, indent + 2);
        out.push_str("]\n");
    }
    push_indent(out, indent);
    out.push('}');
}

// ============================================================================
// Hand-Written Strict JSON Parser (Zero Floating-Point, Rejects Duplicate Keys)
// ============================================================================

enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    context: &'a str,
    max_depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str, context: &'a str, max_depth: usize) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            context,
            max_depth,
        }
    }

    fn err(&self, message: impl Into<String>) -> ModHotReloadPlanDeltaPatchStoreError {
        ModHotReloadPlanDeltaPatchStoreError::JsonCodec {
            context: self.context.to_owned(),
            message: format!("at byte {}: {}", self.pos, message.into()),
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(self.err("unexpected trailing characters after JSON root"));
        }
        Ok(val)
    }

    fn parse_value(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        if depth > self.max_depth {
            return Err(ModHotReloadPlanDeltaPatchStoreError::NestingDepthExceeded {
                depth,
                max_depth: self.max_depth,
            });
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => self.parse_null(),
            Some(b't') => self.parse_true(),
            Some(b'f') => self.parse_false(),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'0'..=b'9') => self.parse_uint(),
            Some(b'-') => Err(self.err("negative numbers are not permitted in this schema")),
            Some(other) => Err(self.err(format!("unexpected byte '{}'", char::from(other)))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(self.err("expected 'null'"))
        }
    }

    fn parse_true(&mut self) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else {
            Err(self.err("expected 'true'"))
        }
    }

    fn parse_false(&mut self) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err(self.err("expected 'false'"))
        }
    }

    fn parse_uint(&mut self) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("leading zeros are not allowed in JSON integers"));
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("floating-point numbers are not permitted in deterministic JSON"));
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in integer"))?;
        let val = slice
            .parse::<u64>()
            .map_err(|err| self.err(format!("invalid u64 integer {slice:?}: {err}")))?;
        Ok(JsonValue::Uint(val))
    }

    fn parse_string(&mut self) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
        if self.peek() != Some(b'"') {
            return Err(self.err("expected '\"'"));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err(self.err("unterminated escape sequence"));
                    };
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
                            let hex_bytes = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| self.err("truncated \\uXXXX escape"))?;
                            let hex_str = std::str::from_utf8(hex_bytes)
                                .map_err(|_| self.err("invalid \\uXXXX escape"))?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| self.err("invalid hex in \\uXXXX escape"))?;
                            let ch = char::from_u32(code)
                                .ok_or_else(|| self.err("invalid unicode scalar in \\uXXXX"))?;
                            out.push(ch);
                            self.pos += 4;
                        }
                        other => {
                            return Err(
                                self.err(format!("invalid escape '\\{}'", char::from(other)))
                            );
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    let Some(ch) = rest.chars().next() else {
                        return Err(self.err("unexpected EOF in JSON string"));
                    };
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_array(
        &mut self,
        depth: usize,
    ) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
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
    ) -> Result<JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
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
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
    }
}

fn json_err(context: &str, message: impl Into<String>) -> ModHotReloadPlanDeltaPatchStoreError {
    ModHotReloadPlanDeltaPatchStoreError::JsonCodec {
        context: context.to_owned(),
        message: message.into(),
    }
}

fn as_object<'a>(
    val: &'a JsonValue,
    context: &str,
    field: &str,
) -> Result<&'a BTreeMap<String, JsonValue>, ModHotReloadPlanDeltaPatchStoreError> {
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(json_err(context, format!("{field} must be a JSON object"))),
    }
}

fn check_allowed_keys(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    context: &str,
    struct_name: &str,
) -> Result<(), ModHotReloadPlanDeltaPatchStoreError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(json_err(
                context,
                format!("unknown field {key:?} in {struct_name}"),
            ));
        }
    }
    Ok(())
}

fn req_field<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<&'a JsonValue, ModHotReloadPlanDeltaPatchStoreError> {
    obj.get(key)
        .ok_or_else(|| json_err(context, format!("missing required field {key:?}")))
}

fn req_str(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<String, ModHotReloadPlanDeltaPatchStoreError> {
    match req_field(obj, key, context)? {
        JsonValue::Str(s) => Ok(s.clone()),
        _ => Err(json_err(context, format!("field {key:?} must be a string"))),
    }
}

fn opt_str(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<Option<String>, ModHotReloadPlanDeltaPatchStoreError> {
    match req_field(obj, key, context)? {
        JsonValue::Null => Ok(None),
        JsonValue::Str(s) => Ok(Some(s.clone())),
        _ => Err(json_err(
            context,
            format!("field {key:?} must be string or null"),
        )),
    }
}

fn req_bool(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<bool, ModHotReloadPlanDeltaPatchStoreError> {
    match req_field(obj, key, context)? {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(json_err(context, format!("field {key:?} must be a bool"))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u64, ModHotReloadPlanDeltaPatchStoreError> {
    match req_field(obj, key, context)? {
        JsonValue::Uint(v) => Ok(*v),
        _ => Err(json_err(
            context,
            format!("field {key:?} must be an unsigned integer"),
        )),
    }
}

fn req_u32(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<u32, ModHotReloadPlanDeltaPatchStoreError> {
    let v = req_u64(obj, key, context)?;
    u32::try_from(v).map_err(|_| json_err(context, format!("field {key:?} overflows u32")))
}

fn req_usize(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    context: &str,
) -> Result<usize, ModHotReloadPlanDeltaPatchStoreError> {
    let v = req_u64(obj, key, context)?;
    usize::try_from(v).map_err(|_| json_err(context, format!("field {key:?} overflows usize")))
}

fn decode_string_set(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeSet<String>, ModHotReloadPlanDeltaPatchStoreError> {
    let JsonValue::Array(items) = val else {
        return Err(json_err(context, format!("{field} must be a JSON array")));
    };
    let mut set = BTreeSet::new();
    for item in items {
        let JsonValue::Str(s) = item else {
            return Err(json_err(
                context,
                format!("{field} array elements must be strings"),
            ));
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn decode_string_map(
    val: &JsonValue,
    context: &str,
    field: &str,
) -> Result<BTreeMap<String, String>, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, field)?;
    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let JsonValue::Str(s) = v else {
            return Err(json_err(
                context,
                format!("{field}[{k:?}] must be a string"),
            ));
        };
        map.insert(k.clone(), s.clone());
    }
    Ok(map)
}

fn decode_strategy(
    raw: &str,
    context: &str,
    field: &str,
) -> Result<ModHotReloadPlanExecutionStrategy, ModHotReloadPlanDeltaPatchStoreError> {
    ModHotReloadPlanExecutionStrategy::from_exact_str(raw)
        .ok_or_else(|| json_err(context, format!("unknown {field} {raw:?}")))
}

fn decode_phase(
    raw: &str,
    context: &str,
) -> Result<ModHotReloadPlanStagePhase, ModHotReloadPlanDeltaPatchStoreError> {
    ModHotReloadPlanStagePhase::from_exact_str(raw)
        .ok_or_else(|| json_err(context, format!("unknown stage phase {raw:?}")))
}

fn decode_step_kind(
    raw: &str,
    context: &str,
) -> Result<ModHotReloadPlanStepKind, ModHotReloadPlanDeltaPatchStoreError> {
    ModHotReloadPlanStepKind::from_exact_str(raw)
        .ok_or_else(|| json_err(context, format!("unknown step kind {raw:?}")))
}

fn decode_op_kind(
    raw: &str,
    context: &str,
) -> Result<ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPatchStoreError> {
    ModHotReloadPlanDeltaOpKind::from_exact_str(raw)
        .ok_or_else(|| json_err(context, format!("unknown delta op kind {raw:?}")))
}

fn decode_protected_op_kind(
    raw: &str,
    context: &str,
) -> Result<ModHotReloadPlanProtectedOpKind, ModHotReloadPlanDeltaPatchStoreError> {
    ModHotReloadPlanProtectedOpKind::from_exact_str(raw)
        .ok_or_else(|| json_err(context, format!("unknown protected op kind {raw:?}")))
}

fn decode_checkpoint_policy(
    val: &JsonValue,
    context: &str,
) -> Result<ModHotReloadPlanCheckpointPolicy, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, "checkpoint_policy")?;
    check_allowed_keys(
        obj,
        &[
            "require_atomic_checkpoint",
            "baseline_load_plan_digest_hex",
            "baseline_overlay_digest_hex",
            "expected_checkpoint_digest_hex",
            "guarded_mod_ids",
            "rollback_asset_digests",
        ],
        context,
        "ModHotReloadPlanCheckpointPolicy",
    )?;
    Ok(ModHotReloadPlanCheckpointPolicy {
        require_atomic_checkpoint: req_bool(obj, "require_atomic_checkpoint", context)?,
        baseline_load_plan_digest_hex: req_str(obj, "baseline_load_plan_digest_hex", context)?,
        baseline_overlay_digest_hex: req_str(obj, "baseline_overlay_digest_hex", context)?,
        expected_checkpoint_digest_hex: opt_str(obj, "expected_checkpoint_digest_hex", context)?,
        guarded_mod_ids: decode_string_set(
            req_field(obj, "guarded_mod_ids", context)?,
            context,
            "guarded_mod_ids",
        )?,
        rollback_asset_digests: decode_string_map(
            req_field(obj, "rollback_asset_digests", context)?,
            context,
            "rollback_asset_digests",
        )?,
    })
}

fn decode_step_spec(
    val: &JsonValue,
    context: &str,
) -> Result<ModHotReloadPlanStepSpec, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, "step")?;
    check_allowed_keys(
        obj,
        &[
            "step_id",
            "stage_id",
            "mod_id",
            "kind",
            "strategy",
            "depends_on_steps",
            "asset_paths",
            "rollback_checkpoint_required",
            "protected",
            "tags",
            "metadata",
        ],
        context,
        "ModHotReloadPlanStepSpec",
    )?;
    Ok(ModHotReloadPlanStepSpec {
        step_id: req_str(obj, "step_id", context)?,
        stage_id: req_str(obj, "stage_id", context)?,
        mod_id: req_str(obj, "mod_id", context)?,
        kind: decode_step_kind(&req_str(obj, "kind", context)?, context)?,
        strategy: decode_strategy(
            &req_str(obj, "strategy", context)?,
            context,
            "step.strategy",
        )?,
        depends_on_steps: decode_string_set(
            req_field(obj, "depends_on_steps", context)?,
            context,
            "depends_on_steps",
        )?,
        asset_paths: decode_string_set(
            req_field(obj, "asset_paths", context)?,
            context,
            "asset_paths",
        )?,
        rollback_checkpoint_required: req_bool(obj, "rollback_checkpoint_required", context)?,
        protected: req_bool(obj, "protected", context)?,
        tags: decode_string_set(req_field(obj, "tags", context)?, context, "step.tags")?,
        metadata: decode_string_map(
            req_field(obj, "metadata", context)?,
            context,
            "step.metadata",
        )?,
    })
}

fn decode_stage_spec(
    val: &JsonValue,
    context: &str,
) -> Result<ModHotReloadPlanStageSpec, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, "stage")?;
    check_allowed_keys(
        obj,
        &[
            "stage_id",
            "phase",
            "order_index",
            "strategy",
            "atomic_checkpoint_barrier",
            "protected",
            "steps",
            "tags",
            "metadata",
        ],
        context,
        "ModHotReloadPlanStageSpec",
    )?;
    let steps_obj = as_object(req_field(obj, "steps", context)?, context, "stage.steps")?;
    let mut steps = BTreeMap::new();
    for (k, v) in steps_obj {
        steps.insert(k.clone(), decode_step_spec(v, context)?);
    }
    Ok(ModHotReloadPlanStageSpec {
        stage_id: req_str(obj, "stage_id", context)?,
        phase: decode_phase(&req_str(obj, "phase", context)?, context)?,
        order_index: req_u32(obj, "order_index", context)?,
        strategy: decode_strategy(
            &req_str(obj, "strategy", context)?,
            context,
            "stage.strategy",
        )?,
        atomic_checkpoint_barrier: req_bool(obj, "atomic_checkpoint_barrier", context)?,
        protected: req_bool(obj, "protected", context)?,
        steps,
        tags: decode_string_set(req_field(obj, "tags", context)?, context, "stage.tags")?,
        metadata: decode_string_map(
            req_field(obj, "metadata", context)?,
            context,
            "stage.metadata",
        )?,
    })
}

fn decode_mount_edge(
    val: &JsonValue,
    context: &str,
) -> Result<ModHotReloadPlanMountEdge, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, "mount_edge")?;
    check_allowed_keys(
        obj,
        &[
            "edge_id",
            "source_mod_id",
            "target_mod_id",
            "mount_id",
            "asset_path",
            "hard_dependency",
        ],
        context,
        "ModHotReloadPlanMountEdge",
    )?;
    Ok(ModHotReloadPlanMountEdge {
        edge_id: req_str(obj, "edge_id", context)?,
        source_mod_id: req_str(obj, "source_mod_id", context)?,
        target_mod_id: req_str(obj, "target_mod_id", context)?,
        mount_id: req_str(obj, "mount_id", context)?,
        asset_path: req_str(obj, "asset_path", context)?,
        hard_dependency: req_bool(obj, "hard_dependency", context)?,
    })
}

fn decode_snapshot_from_json(
    val: &JsonValue,
    context: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, ModHotReloadPlanDeltaPatchStoreError> {
    let obj = as_object(val, context, "root")?;
    check_allowed_keys(
        obj,
        &[
            "schema_version",
            "patch_id",
            "sequence",
            "workspace_id",
            "plan_id",
            "base_revision",
            "target_revision",
            "base_snapshot_blake3_hex",
            "target_snapshot_blake3_hex",
            "prev_audit_hash",
            "author",
            "reason",
            "protected_mod_ids",
            "protected_stage_ids",
            "strategy_delta",
            "checkpoint_policy_delta",
            "stage_deltas",
            "mount_edge_deltas",
            "protected_mod_deltas",
            "protected_stage_deltas",
            "approval_notes",
            "stats",
            "preflight_audit",
            "content_blake3_hex",
            "audit_hash",
        ],
        context,
        "ModHotReloadPlanDeltaPatchSnapshot",
    )?;

    let strategy_delta = match req_field(obj, "strategy_delta", context)? {
        JsonValue::Null => None,
        other => {
            let sd_obj = as_object(other, context, "strategy_delta")?;
            check_allowed_keys(
                sd_obj,
                &["before", "after"],
                context,
                "ModHotReloadPlanStrategyDelta",
            )?;
            Some(ModHotReloadPlanStrategyDelta {
                before: decode_strategy(
                    &req_str(sd_obj, "before", context)?,
                    context,
                    "strategy_delta.before",
                )?,
                after: decode_strategy(
                    &req_str(sd_obj, "after", context)?,
                    context,
                    "strategy_delta.after",
                )?,
            })
        }
    };

    let checkpoint_policy_delta = match req_field(obj, "checkpoint_policy_delta", context)? {
        JsonValue::Null => None,
        other => {
            let cp_obj = as_object(other, context, "checkpoint_policy_delta")?;
            check_allowed_keys(
                cp_obj,
                &["before", "after"],
                context,
                "ModHotReloadPlanCheckpointPolicyDelta",
            )?;
            Some(ModHotReloadPlanCheckpointPolicyDelta {
                before: decode_checkpoint_policy(req_field(cp_obj, "before", context)?, context)?,
                after: decode_checkpoint_policy(req_field(cp_obj, "after", context)?, context)?,
            })
        }
    };

    let stage_deltas_obj = as_object(
        req_field(obj, "stage_deltas", context)?,
        context,
        "stage_deltas",
    )?;
    let mut stage_deltas = BTreeMap::new();
    for (k, v) in stage_deltas_obj {
        let d_obj = as_object(v, context, "stage_delta")?;
        check_allowed_keys(
            d_obj,
            &["stage_id", "kind", "before", "after"],
            context,
            "ModHotReloadPlanStageDelta",
        )?;
        let before = match req_field(d_obj, "before", context)? {
            JsonValue::Null => None,
            val => Some(decode_stage_spec(val, context)?),
        };
        let after = match req_field(d_obj, "after", context)? {
            JsonValue::Null => None,
            val => Some(decode_stage_spec(val, context)?),
        };
        stage_deltas.insert(
            k.clone(),
            ModHotReloadPlanStageDelta {
                stage_id: req_str(d_obj, "stage_id", context)?,
                kind: decode_op_kind(&req_str(d_obj, "kind", context)?, context)?,
                before,
                after,
            },
        );
    }

    let edge_deltas_obj = as_object(
        req_field(obj, "mount_edge_deltas", context)?,
        context,
        "mount_edge_deltas",
    )?;
    let mut mount_edge_deltas = BTreeMap::new();
    for (k, v) in edge_deltas_obj {
        let d_obj = as_object(v, context, "mount_edge_delta")?;
        check_allowed_keys(
            d_obj,
            &["edge_id", "kind", "before", "after"],
            context,
            "ModHotReloadPlanMountEdgeDelta",
        )?;
        let before = match req_field(d_obj, "before", context)? {
            JsonValue::Null => None,
            val => Some(decode_mount_edge(val, context)?),
        };
        let after = match req_field(d_obj, "after", context)? {
            JsonValue::Null => None,
            val => Some(decode_mount_edge(val, context)?),
        };
        mount_edge_deltas.insert(
            k.clone(),
            ModHotReloadPlanMountEdgeDelta {
                edge_id: req_str(d_obj, "edge_id", context)?,
                kind: decode_op_kind(&req_str(d_obj, "kind", context)?, context)?,
                before,
                after,
            },
        );
    }

    let prot_mod_obj = as_object(
        req_field(obj, "protected_mod_deltas", context)?,
        context,
        "protected_mod_deltas",
    )?;
    let mut protected_mod_deltas = BTreeMap::new();
    for (k, v) in prot_mod_obj {
        let d_obj = as_object(v, context, "protected_mod_delta")?;
        check_allowed_keys(
            d_obj,
            &["mod_id", "kind"],
            context,
            "ModHotReloadPlanProtectedModDelta",
        )?;
        protected_mod_deltas.insert(
            k.clone(),
            ModHotReloadPlanProtectedModDelta {
                mod_id: req_str(d_obj, "mod_id", context)?,
                kind: decode_protected_op_kind(&req_str(d_obj, "kind", context)?, context)?,
            },
        );
    }

    let prot_stage_obj = as_object(
        req_field(obj, "protected_stage_deltas", context)?,
        context,
        "protected_stage_deltas",
    )?;
    let mut protected_stage_deltas = BTreeMap::new();
    for (k, v) in prot_stage_obj {
        let d_obj = as_object(v, context, "protected_stage_delta")?;
        check_allowed_keys(
            d_obj,
            &["stage_id", "kind"],
            context,
            "ModHotReloadPlanProtectedStageDelta",
        )?;
        protected_stage_deltas.insert(
            k.clone(),
            ModHotReloadPlanProtectedStageDelta {
                stage_id: req_str(d_obj, "stage_id", context)?,
                kind: decode_protected_op_kind(&req_str(d_obj, "kind", context)?, context)?,
            },
        );
    }

    let stats_obj = as_object(req_field(obj, "stats", context)?, context, "stats")?;
    check_allowed_keys(
        stats_obj,
        &[
            "strategy_changed",
            "checkpoint_policy_changed",
            "stages_added",
            "stages_updated",
            "stages_removed",
            "mount_edges_added",
            "mount_edges_updated",
            "mount_edges_removed",
            "protected_mods_added",
            "protected_mods_removed",
            "protected_stages_added",
            "protected_stages_removed",
            "total_changes",
        ],
        context,
        "ModHotReloadPlanDeltaPatchStats",
    )?;
    let stats = ModHotReloadPlanDeltaPatchStats {
        strategy_changed: req_bool(stats_obj, "strategy_changed", context)?,
        checkpoint_policy_changed: req_bool(stats_obj, "checkpoint_policy_changed", context)?,
        stages_added: req_usize(stats_obj, "stages_added", context)?,
        stages_updated: req_usize(stats_obj, "stages_updated", context)?,
        stages_removed: req_usize(stats_obj, "stages_removed", context)?,
        mount_edges_added: req_usize(stats_obj, "mount_edges_added", context)?,
        mount_edges_updated: req_usize(stats_obj, "mount_edges_updated", context)?,
        mount_edges_removed: req_usize(stats_obj, "mount_edges_removed", context)?,
        protected_mods_added: req_usize(stats_obj, "protected_mods_added", context)?,
        protected_mods_removed: req_usize(stats_obj, "protected_mods_removed", context)?,
        protected_stages_added: req_usize(stats_obj, "protected_stages_added", context)?,
        protected_stages_removed: req_usize(stats_obj, "protected_stages_removed", context)?,
        total_changes: req_usize(stats_obj, "total_changes", context)?,
    };

    let audit_obj = as_object(
        req_field(obj, "preflight_audit", context)?,
        context,
        "preflight_audit",
    )?;
    check_allowed_keys(
        audit_obj,
        &["verdict", "findings"],
        context,
        "ModHotReloadPlanDeltaPreflightAudit",
    )?;
    let verdict_raw = req_str(audit_obj, "verdict", context)?;
    let verdict =
        ModHotReloadPlanDeltaPreflightVerdict::from_exact_str(&verdict_raw).ok_or_else(|| {
            json_err(
                context,
                format!("unknown preflight verdict {verdict_raw:?}"),
            )
        })?;
    let JsonValue::Array(finding_items) = req_field(audit_obj, "findings", context)? else {
        return Err(json_err(
            context,
            "preflight_audit.findings must be an array",
        ));
    };
    let mut findings = Vec::with_capacity(finding_items.len());
    for item in finding_items {
        let f_obj = as_object(item, context, "audit_finding")?;
        check_allowed_keys(
            f_obj,
            &["code", "severity", "target", "message"],
            context,
            "ModHotReloadPlanDeltaAuditFinding",
        )?;
        let sev_raw = req_str(f_obj, "severity", context)?;
        let severity = ModHotReloadPlanDeltaAuditSeverity::from_exact_str(&sev_raw)
            .ok_or_else(|| json_err(context, format!("unknown audit severity {sev_raw:?}")))?;
        findings.push(ModHotReloadPlanDeltaAuditFinding {
            code: req_str(f_obj, "code", context)?,
            severity,
            target: req_str(f_obj, "target", context)?,
            message: req_str(f_obj, "message", context)?,
        });
    }

    Ok(ModHotReloadPlanDeltaPatchSnapshot {
        schema_version: req_u32(obj, "schema_version", context)?,
        patch_id: req_str(obj, "patch_id", context)?,
        sequence: req_u64(obj, "sequence", context)?,
        workspace_id: req_str(obj, "workspace_id", context)?,
        plan_id: req_str(obj, "plan_id", context)?,
        base_revision: req_u64(obj, "base_revision", context)?,
        target_revision: req_u64(obj, "target_revision", context)?,
        base_snapshot_blake3_hex: req_str(obj, "base_snapshot_blake3_hex", context)?,
        target_snapshot_blake3_hex: req_str(obj, "target_snapshot_blake3_hex", context)?,
        prev_audit_hash: opt_str(obj, "prev_audit_hash", context)?,
        author: req_str(obj, "author", context)?,
        reason: req_str(obj, "reason", context)?,
        protected_mod_ids: decode_string_set(
            req_field(obj, "protected_mod_ids", context)?,
            context,
            "protected_mod_ids",
        )?,
        protected_stage_ids: decode_string_set(
            req_field(obj, "protected_stage_ids", context)?,
            context,
            "protected_stage_ids",
        )?,
        strategy_delta,
        checkpoint_policy_delta,
        stage_deltas,
        mount_edge_deltas,
        protected_mod_deltas,
        protected_stage_deltas,
        approval_notes: decode_string_map(
            req_field(obj, "approval_notes", context)?,
            context,
            "approval_notes",
        )?,
        stats,
        preflight_audit: ModHotReloadPlanDeltaPreflightAudit { verdict, findings },
        content_blake3_hex: req_str(obj, "content_blake3_hex", context)?,
        audit_hash: req_str(obj, "audit_hash", context)?,
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_fill(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn make_step(
        step_id: &str,
        stage_id: &str,
        mod_id: &str,
        strategy: ModHotReloadPlanExecutionStrategy,
        protected: bool,
        deps: &[&str],
    ) -> ModHotReloadPlanStepSpec {
        ModHotReloadPlanStepSpec {
            step_id: String::from(step_id),
            stage_id: String::from(stage_id),
            mod_id: String::from(mod_id),
            kind: if strategy.requires_cold_restart() {
                ModHotReloadPlanStepKind::ColdRestartBarrier
            } else {
                ModHotReloadPlanStepKind::InvalidateAssets
            },
            strategy,
            depends_on_steps: deps.iter().map(|s| String::from(*s)).collect(),
            asset_paths: BTreeSet::from([format!("mods/{mod_id}/textures/albedo.png")]),
            rollback_checkpoint_required: true,
            protected,
            tags: BTreeSet::from([String::from("hot-reload")]),
            metadata: BTreeMap::from([(String::from("lane"), String::from("persist"))]),
        }
    }

    fn sample_baseline_v1() -> ModHotReloadPlanBaselineSnapshot {
        let mut core_steps = BTreeMap::new();
        core_steps.insert(
            String::from("step_core_barrier"),
            make_step(
                "step_core_barrier",
                "stage_core_kernel",
                "core_runtime",
                ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
                true,
                &[],
            ),
        );

        let mut mod_steps = BTreeMap::new();
        mod_steps.insert(
            String::from("step_weapon_reload"),
            make_step(
                "step_weapon_reload",
                "stage_content_reload",
                "weapon_pack",
                ModHotReloadPlanExecutionStrategy::HotSwap,
                false,
                &["step_core_barrier"],
            ),
        );

        let mut stages = BTreeMap::new();
        stages.insert(
            String::from("stage_core_kernel"),
            ModHotReloadPlanStageSpec {
                stage_id: String::from("stage_core_kernel"),
                phase: ModHotReloadPlanStagePhase::PreValidate,
                order_index: 0,
                strategy: ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
                atomic_checkpoint_barrier: true,
                protected: true,
                steps: core_steps,
                tags: BTreeSet::from([String::from("core")]),
                metadata: BTreeMap::new(),
            },
        );
        stages.insert(
            String::from("stage_content_reload"),
            ModHotReloadPlanStageSpec {
                stage_id: String::from("stage_content_reload"),
                phase: ModHotReloadPlanStagePhase::AssetInvalidate,
                order_index: 1,
                strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
                atomic_checkpoint_barrier: true,
                protected: false,
                steps: mod_steps,
                tags: BTreeSet::from([String::from("content")]),
                metadata: BTreeMap::new(),
            },
        );

        let mut mount_edges = BTreeMap::new();
        mount_edges.insert(
            String::from("edge_core_to_weapon"),
            ModHotReloadPlanMountEdge {
                edge_id: String::from("edge_core_to_weapon"),
                source_mod_id: String::from("core_runtime"),
                target_mod_id: String::from("weapon_pack"),
                mount_id: String::from("mount_weapon_pack"),
                asset_path: String::from("mods/weapon_pack/textures/albedo.png"),
                hard_dependency: true,
            },
        );

        ModHotReloadPlanBaselineSnapshot {
            workspace_id: String::from("ws-hot-reload-main"),
            plan_id: String::from("plan-combat-reload"),
            revision: 1,
            effective_strategy: ModHotReloadPlanExecutionStrategy::ColdRestartRequired,
            stages,
            mount_edges,
            checkpoint_policy: ModHotReloadPlanCheckpointPolicy {
                require_atomic_checkpoint: true,
                baseline_load_plan_digest_hex: hex_fill('a'),
                baseline_overlay_digest_hex: hex_fill('b'),
                expected_checkpoint_digest_hex: Some(hex_fill('c')),
                guarded_mod_ids: BTreeSet::from([String::from("core_runtime")]),
                rollback_asset_digests: BTreeMap::from([(
                    String::from("mods/weapon_pack/textures/albedo.png"),
                    hex_fill('d'),
                )]),
            },
            protected_mod_ids: BTreeSet::from([String::from("core_runtime")]),
            protected_stage_ids: BTreeSet::from([String::from("stage_core_kernel")]),
        }
    }

    #[test]
    fn baseline_dag_detects_cycle_and_dangling_dependency() {
        let mut base = sample_baseline_v1();
        if let Some(stage) = base.stages.get_mut("stage_content_reload") {
            stage.steps.insert(
                String::from("step_dangling"),
                make_step(
                    "step_dangling",
                    "stage_content_reload",
                    "weapon_pack",
                    ModHotReloadPlanExecutionStrategy::HotSwap,
                    false,
                    &["step_missing_target"],
                ),
            );
        }
        assert!(matches!(
            base.validate(),
            Err(ModHotReloadPlanDeltaPatchStoreError::DanglingStepDependency { .. })
        ));

        let mut cyclic = sample_baseline_v1();
        if let Some(stage) = cyclic.stages.get_mut("stage_content_reload") {
            stage.steps.insert(
                String::from("step_a"),
                make_step(
                    "step_a",
                    "stage_content_reload",
                    "weapon_pack",
                    ModHotReloadPlanExecutionStrategy::HotSwap,
                    false,
                    &["step_b"],
                ),
            );
            stage.steps.insert(
                String::from("step_b"),
                make_step(
                    "step_b",
                    "stage_content_reload",
                    "weapon_pack",
                    ModHotReloadPlanExecutionStrategy::HotSwap,
                    false,
                    &["step_a"],
                ),
            );
        }
        assert!(matches!(
            cyclic.validate(),
            Err(ModHotReloadPlanDeltaPatchStoreError::StepDependencyCycle { .. })
        ));
    }

    #[test]
    fn dual_layer_digest_and_codec_roundtrip_are_deterministic() {
        let b1 = sample_baseline_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        if let Some(stage) = b2.stages.get_mut("stage_content_reload") {
            stage.steps.insert(
                String::from("step_ui_rebind"),
                make_step(
                    "step_ui_rebind",
                    "stage_content_reload",
                    "hud_tweaks",
                    ModHotReloadPlanExecutionStrategy::StageRestart,
                    false,
                    &["step_weapon_reload"],
                ),
            );
        }

        let Ok(p1) = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
            "patch-hr-001",
            1,
            "persist-unit",
            "add hud rebind step",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        ) else {
            panic!("patch build should succeed");
        };
        assert_eq!(
            p1.preflight_audit.verdict,
            ModHotReloadPlanDeltaPreflightVerdict::Approved
        );
        assert_eq!(p1.stats.stages_updated, 1);

        let Ok(ron_a) = p1.to_canonical_ron() else {
            panic!("to_canonical_ron failed");
        };
        let mut ron_buf = String::from("stale");
        assert!(p1.to_canonical_ron_into(&mut ron_buf).is_ok());
        assert_eq!(ron_a, ron_buf);
        assert!(!ron_a.contains("\r\n"));

        let Ok(parsed_ron) = parse_mod_hot_reload_plan_delta_patch_ron_str(&ron_a, "unit.ron")
        else {
            panic!("parse_ron failed");
        };
        assert_eq!(parsed_ron, p1);

        let Ok(json_a) = p1.to_canonical_json() else {
            panic!("to_canonical_json failed");
        };
        let mut json_buf = String::from("stale");
        assert!(p1.to_canonical_json_into(&mut json_buf).is_ok());
        assert_eq!(json_a, json_buf);
        assert!(!json_a.contains("\r\n"));

        let Ok(parsed_json) = parse_mod_hot_reload_plan_delta_patch_json_str(&json_a, "unit.json")
        else {
            panic!("parse_json failed");
        };
        assert_eq!(parsed_json, p1);

        let Ok(applied) = apply_mod_hot_reload_plan_delta_patch_to_baseline(&b1, &p1) else {
            panic!("apply should succeed");
        };
        assert_eq!(applied, b2);
    }

    #[test]
    fn cold_restart_downgrade_and_protected_stage_gate_block_without_approval() {
        let b1 = sample_baseline_v1();
        let mut b2 = b1.clone();
        b2.revision = 2;
        b2.effective_strategy = ModHotReloadPlanExecutionStrategy::HotSwap;

        let Ok(patch) = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
            "patch-hr-downgrade",
            1,
            "persist-unit",
            "attempt downgrade",
            None,
            &b1,
            &b2,
            BTreeMap::new(),
        ) else {
            panic!("patch build failed");
        };
        assert_eq!(
            patch.preflight_audit.verdict,
            ModHotReloadPlanDeltaPreflightVerdict::Blocked
        );

        assert!(matches!(
            apply_mod_hot_reload_plan_delta_patch_to_baseline(&b1, &patch),
            Err(ModHotReloadPlanDeltaPatchStoreError::ApprovalRejected {
                code: "COLD_RESTART_DOWNGRADE_BLOCKED",
                ..
            })
        ));

        let opts = ModHotReloadPlanDeltaApprovalOptions::default()
            .with_cold_restart_downgrade_approval("apr-cold-downgrade-01");
        let Ok(applied) =
            apply_mod_hot_reload_plan_delta_patch_to_baseline_with_options(&b1, &patch, &opts)
        else {
            panic!("approved downgrade should succeed");
        };
        assert_eq!(applied, b2);
    }
}
