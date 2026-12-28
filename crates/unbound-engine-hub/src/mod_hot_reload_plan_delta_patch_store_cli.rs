//! Mod 热重载计划增量补丁存储（`ModHotReloadPlanDeltaPatchStore`）离线运维 CLI 模块（Spec #293 · Hub 轨道）。
//!
//! 严格遵循 Hub 轨道非渲染离线边界：
//! - 零新增依赖：不依赖 `unbound-engine-persist`，采用纯离线 RON/JSON 镜像解析与序列化；
//! - 与 Persist 层 `mod_hot_reload_plan_delta_patch_store.rs`（PR #614）的数据契约、双层域隔离 BLAKE3 摘要
//!   （`baseline` / `content` / `audit_chain` / `diff`）、DAG 环与悬空依赖检查、受保护核心 Mod/阶段与
//!   `ColdRestartRequired` 降级保护、`require_atomic_checkpoint` 审批令牌门禁语义、历史文件命名
//!   （`seq_{sequence:020}.ron`）及隔离区策略逐字节对齐；
//! - 确定性：零浮点运算、零系统时钟/随机数、全量 `BTreeMap` / `BTreeSet` 字典序输出；
//! - 完整覆盖离线存储运维闭环：`inspect` / `verify` / `diff` / `audit` / `replay` / `rollback` / `quarantine`，
//!   支持 `text | json | ron` 三格式确定性输出与 `--out <path>` 原子 LF 写入（Windows 兼容 `read+write` `sync_all`）。
//!
//! ## 专属退出码约定（独占 `156` / `157` / `158`）
//! - `0`（`EXIT_OK`）：操作成功且全部校验与门禁通过；
//! - `156`（`EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED`）：校验/完整性/双层 BLAKE3/审计链失败；
//! - `157`（`EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION`）：预检/受保护核心 Mod 或关键阶段违规、
//!   `ColdRestartRequired` 非法降级、`require_atomic_checkpoint` 审批令牌门禁违规、DAG 环或悬空依赖等策略违规；
//! - `158`（`EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR`）：IO/参数/格式/存储读写错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use unbound_engine_core::{Blake3Hasher, hash_to_hex};

use crate::doctor::normalize_display_path;
use crate::json::ParsedJson;
use crate::{
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED, EXIT_OK, HubError,
};

/// Hub 离线 Mod 热重载计划增量补丁存储 CLI JSON 输出协议版本。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION: u32 = 1;

/// Mod 热重载计划增量补丁快照 Schema 版本（与 Persist PR #614 对齐）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION: u32 = 1;

/// 默认存储目录名。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_DIR_NAME: &str =
    "mod_hot_reload_plan_delta_patches";
/// 当前生效补丁文件名。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME: &str =
    "active_mod_hot_reload_plan_delta_patch.ron";
/// 历史补丁子目录名。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME: &str = "history";
/// 隔离区子目录名。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME: &str = "quarantine";
/// 补丁文件扩展名。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION: &str = "ron";
/// 临时文件后缀。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX: &str = ".tmp";
/// 备份文件后缀。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX: &str = ".bak";
/// 隔离损坏文件后缀。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX: &str = ".corrupt";

/// 默认历史保留数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_HISTORY: usize = 32;
/// 历史保留上限。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT: usize = 512;
/// 默认隔离保留数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_QUARANTINE: usize = 32;
/// 隔离保留上限。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT: usize = 256;
/// 单个补丁文件最大允许字节数（4 MiB）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// 基线最大阶段数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES: usize = 256;
/// 单阶段最大步骤数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE: usize = 512;
/// 单步骤最大依赖数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP: usize = 128;
/// 单步骤最大资产路径数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP: usize = 1024;
/// 最大挂载依赖边数量。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES: usize = 2048;
/// 单次补丁最大增量变更总数。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS: usize = 2048;
/// 单次补丁最大预检审计条目数。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS: usize = 256;
/// 补丁标识符最小长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN: usize = 3;
/// 补丁标识符最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN: usize = 64;
/// 工作区标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_WORKSPACE_ID_LEN: usize = 128;
/// 计划标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PLAN_ID_LEN: usize = 128;
/// 阶段标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGE_ID_LEN: usize = 128;
/// 步骤标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN: usize = 128;
/// 挂载标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_ID_LEN: usize = 128;
/// 操作者标识最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ACTOR_LEN: usize = 128;
/// 文本说明最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_TEXT_LEN: usize = 512;
/// 审批令牌最小长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN: usize = 8;
/// 审批令牌最大长度。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN: usize = 128;

const MOD_ID_MIN_LEN: usize = 3;
const MOD_ID_MAX_LEN: usize = 64;
const DIGEST_HEX_LEN: usize = 64;
const MAX_TAG_COUNT: usize = 32;
const MAX_TAG_LEN: usize = 64;
const MAX_KV_COUNT: usize = 64;
const MAX_KV_KEY_LEN: usize = 64;
const MAX_KV_VALUE_LEN: usize = 256;
const MAX_ASSET_PATH_LEN: usize = 256;
const MAX_RON_NESTING_DEPTH: usize = 64;

/// 基线快照 BLAKE3 域隔离前缀（与 Persist PR #614 对齐）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BASELINE_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_baseline.v1\0";
/// 补丁内容载荷 BLAKE3 域隔离前缀（与 Persist PR #614 对齐）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_CONTENT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.content.v1\0";
/// 补丁审计链 BLAKE3 域隔离前缀（与 Persist PR #614 对齐）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.audit_chain.v1\0";
/// 补丁差异 BLAKE3 域隔离前缀（与 Persist PR #614 对齐）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.persist.mod_hot_reload_plan_delta_patch.diff.v1\0";
/// 创世审计链哈希（全零 64 位小写十六进制）。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

// ============================================================================
// Domain Types (Persist PR #614 Offline Mirror)
// ============================================================================

/// Mod 热重载计划执行策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "HotSwap" => Some(Self::HotSwap),
            "StageRestart" => Some(Self::StageRestart),
            "ColdRestartRequired" => Some(Self::ColdRestartRequired),
            _ => None,
        }
    }
}

/// 热重载阶段所属生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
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

/// 热重载步骤动作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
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

/// 热重载计划步骤规格。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_hot_reload_plan_step_id(&self.step_id)?;
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        validate_mod_id(&self.mod_id).map_err(|e| format!("step.mod_id: {e}"))?;
        if self.depends_on_steps.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP {
            return Err(format!(
                "step.depends_on_steps length {} exceeds limit {}",
                self.depends_on_steps.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DEPS_PER_STEP
            ));
        }
        for dep in &self.depends_on_steps {
            validate_mod_hot_reload_plan_step_id(dep)?;
            if dep == &self.step_id {
                return Err(format!(
                    "DAG_CYCLE: step {:?} cannot depend on itself",
                    self.step_id
                ));
            }
        }
        if self.asset_paths.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP {
            return Err(format!(
                "step.asset_paths length {} exceeds limit {}",
                self.asset_paths.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ASSETS_PER_STEP
            ));
        }
        for path in &self.asset_paths {
            validate_asset_virtual_path("step.asset_paths", path)?;
        }
        validate_tags("step.tags", &self.tags)?;
        validate_metadata_map("step.metadata", &self.metadata)?;
        Ok(())
    }
}

/// 热重载计划阶段规格。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        if self.steps.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE {
            return Err(format!(
                "stage.steps length {} exceeds limit {}",
                self.steps.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEPS_PER_STAGE
            ));
        }
        for (step_key, step) in &self.steps {
            if step_key != &step.step_id {
                return Err(format!(
                    "stage.steps key {step_key:?} does not match step.step_id {:?}",
                    step.step_id
                ));
            }
            if step.stage_id != self.stage_id {
                return Err(format!(
                    "step {:?} belongs to stage {:?}, expected {:?}",
                    step.step_id, step.stage_id, self.stage_id
                ));
            }
            step.validate()?;
        }
        validate_tags("stage.tags", &self.tags)?;
        validate_metadata_map("stage.metadata", &self.metadata)?;
        Ok(())
    }
}

/// 挂载依赖边规格。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanMountEdge {
    pub edge_id: String,
    pub source_mod_id: String,
    pub target_mod_id: String,
    pub mount_id: String,
    pub asset_path: String,
    pub hard_dependency: bool,
}

impl ModHotReloadPlanMountEdge {
    pub fn validate(&self) -> Result<(), String> {
        validate_ascii_identifier(
            "mount_edge.edge_id",
            &self.edge_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
        )?;
        validate_mod_id(&self.source_mod_id)
            .map_err(|e| format!("mount_edge.source_mod_id: {e}"))?;
        validate_mod_id(&self.target_mod_id)
            .map_err(|e| format!("mount_edge.target_mod_id: {e}"))?;
        validate_ascii_identifier(
            "mount_edge.mount_id",
            &self.mount_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_ID_LEN,
        )?;
        validate_asset_virtual_path("mount_edge.asset_path", &self.asset_path)?;
        Ok(())
    }
}

/// 原子检查点回滚策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanCheckpointPolicy {
    pub require_atomic_checkpoint: bool,
    pub baseline_load_plan_digest_hex: String,
    pub baseline_overlay_digest_hex: String,
    pub expected_checkpoint_digest_hex: Option<String>,
    pub guarded_mod_ids: BTreeSet<String>,
    pub rollback_asset_digests: BTreeMap<String, String>,
}

impl ModHotReloadPlanCheckpointPolicy {
    pub fn validate(&self) -> Result<(), String> {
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
            validate_mod_id(mod_id)
                .map_err(|e| format!("checkpoint_policy.guarded_mod_ids: {e}"))?;
        }
        for (path, digest) in &self.rollback_asset_digests {
            validate_asset_virtual_path("checkpoint_policy.rollback_asset_digests", path)?;
            validate_digest_hex("checkpoint_policy.rollback_asset_digests", digest)?;
        }
        Ok(())
    }
}

/// Mod 热重载计划基线快照。
#[derive(Debug, Clone, PartialEq, Eq)]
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
    pub fn validate(&self) -> Result<(), String> {
        validate_workspace_id(&self.workspace_id)?;
        validate_mod_hot_reload_plan_id(&self.plan_id)?;
        if self.revision == 0 {
            return Err(String::from("revision must be >= 1"));
        }
        self.checkpoint_policy.validate()?;
        if self.stages.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES {
            return Err(format!(
                "stages length {} exceeds limit {}",
                self.stages.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGES
            ));
        }

        let mut global_step_deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (stage_key, stage) in &self.stages {
            if stage_key != &stage.stage_id {
                return Err(format!(
                    "stage map key {stage_key:?} does not match stage.stage_id {:?}",
                    stage.stage_id
                ));
            }
            stage.validate()?;
            for (step_id, step) in &stage.steps {
                if global_step_deps
                    .insert(step_id.clone(), step.depends_on_steps.clone())
                    .is_some()
                {
                    return Err(format!("duplicate step_id {step_id:?} across stages"));
                }
            }
        }
        validate_step_dependency_graph(&global_step_deps).map_err(|err| err.to_message())?;

        if self.mount_edges.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES {
            return Err(format!(
                "mount_edges length {} exceeds limit {}",
                self.mount_edges.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_MOUNT_EDGES
            ));
        }
        for (edge_key, edge) in &self.mount_edges {
            if edge_key != &edge.edge_id {
                return Err(format!(
                    "mount_edge map key {edge_key:?} does not match edge.edge_id {:?}",
                    edge.edge_id
                ));
            }
            edge.validate()?;
        }
        for mod_id in &self.protected_mod_ids {
            validate_mod_id(mod_id).map_err(|e| format!("protected_mod_ids: {e}"))?;
        }
        for stage_id in &self.protected_stage_ids {
            validate_mod_hot_reload_plan_stage_id(stage_id)?;
        }
        Ok(())
    }

    pub fn compute_digest_hex(&self) -> Result<String, String> {
        self.validate()?;
        let mut encoded = String::new();
        write_baseline_ron(&mut encoded, self, 0);
        Ok(compute_domain_digest_hex(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BASELINE_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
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

/// DAG 校验错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepDagError {
    DanglingStepDependency {
        step_id: String,
        dependency_step_id: String,
    },
    StepDependencyCycle {
        cycle_steps: Vec<String>,
        reason: String,
    },
}

impl StepDagError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::DanglingStepDependency { .. } => "DAG_DANGLING_DEPENDENCY",
            Self::StepDependencyCycle { .. } => "DAG_CYCLE",
        }
    }

    #[must_use]
    pub fn to_message(&self) -> String {
        match self {
            Self::DanglingStepDependency {
                step_id,
                dependency_step_id,
            } => format!(
                "DAG_DANGLING_DEPENDENCY: step {step_id:?} depends on missing step {dependency_step_id:?}"
            ),
            Self::StepDependencyCycle {
                cycle_steps,
                reason,
            } => format!("DAG_CYCLE: {reason} (steps: {})", cycle_steps.join(", ")),
        }
    }
}

/// 校验步骤依赖图是否存在悬空依赖或环（Kahn 算法 + `BTreeSet` 确定性就绪队列）。
pub fn validate_step_dependency_graph(
    deps_map: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), StepDagError> {
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for step_id in deps_map.keys() {
        indegree.insert(step_id.as_str(), 0);
    }

    for (step_id, deps) in deps_map {
        for dep in deps {
            if !deps_map.contains_key(dep) {
                return Err(StepDagError::DanglingStepDependency {
                    step_id: step_id.clone(),
                    dependency_step_id: dep.clone(),
                });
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
        return Err(StepDagError::StepDependencyCycle {
            cycle_steps,
            reason: String::from("hot reload step dependency graph contains a cycle"),
        });
    }
    Ok(())
}

/// 增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Update" => Some(Self::Update),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 受保护集合增量操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Add" => Some(Self::Add),
            "Remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

/// 顶层执行策略增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanStrategyDelta {
    pub before: ModHotReloadPlanExecutionStrategy,
    pub after: ModHotReloadPlanExecutionStrategy,
}

impl ModHotReloadPlanStrategyDelta {
    pub fn validate(&self) -> Result<(), String> {
        if self.before == self.after {
            return Err(String::from(
                "strategy_delta: before and after effective_strategy must differ",
            ));
        }
        Ok(())
    }
}

/// 原子检查点策略增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanCheckpointPolicyDelta {
    pub before: ModHotReloadPlanCheckpointPolicy,
    pub after: ModHotReloadPlanCheckpointPolicy,
}

impl ModHotReloadPlanCheckpointPolicyDelta {
    pub fn validate(&self) -> Result<(), String> {
        if self.before == self.after {
            return Err(String::from(
                "checkpoint_policy_delta: before and after checkpoint_policy must differ",
            ));
        }
        self.before.validate()?;
        self.after.validate()?;
        Ok(())
    }
}

/// 阶段增量条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanStageDelta {
    pub stage_id: String,
    pub kind: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadPlanStageSpec>,
    pub after: Option<ModHotReloadPlanStageSpec>,
}

impl ModHotReloadPlanStageDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)?;
        match self.kind {
            ModHotReloadPlanDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from("stage_delta.before must be None for Add"));
                }
                let Some(after) = &self.after else {
                    return Err(String::from("stage_delta.after must be Some for Add"));
                };
                after.validate()?;
                if after.stage_id != self.stage_id {
                    return Err(format!(
                        "stage_delta.after.stage_id {:?} does not match {:?}",
                        after.stage_id, self.stage_id
                    ));
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from("stage_delta.before must be Some for Update"));
                };
                let Some(after) = &self.after else {
                    return Err(String::from("stage_delta.after must be Some for Update"));
                };
                before.validate()?;
                after.validate()?;
                if before.stage_id != self.stage_id || after.stage_id != self.stage_id {
                    return Err(format!(
                        "stage_delta before/after stage_id must match {:?}",
                        self.stage_id
                    ));
                }
                if before == after {
                    return Err(format!(
                        "Update stage_delta for {:?} has identical before and after",
                        self.stage_id
                    ));
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from("stage_delta.before must be Some for Remove"));
                };
                if self.after.is_some() {
                    return Err(String::from("stage_delta.after must be None for Remove"));
                }
                before.validate()?;
                if before.stage_id != self.stage_id {
                    return Err(format!(
                        "stage_delta.before.stage_id {:?} does not match {:?}",
                        before.stage_id, self.stage_id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 挂载依赖边增量条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanMountEdgeDelta {
    pub edge_id: String,
    pub kind: ModHotReloadPlanDeltaOpKind,
    pub before: Option<ModHotReloadPlanMountEdge>,
    pub after: Option<ModHotReloadPlanMountEdge>,
}

impl ModHotReloadPlanMountEdgeDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_ascii_identifier(
            "mount_edge_delta.edge_id",
            &self.edge_id,
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
        )?;
        match self.kind {
            ModHotReloadPlanDeltaOpKind::Add => {
                if self.before.is_some() {
                    return Err(String::from("mount_edge_delta.before must be None for Add"));
                }
                let Some(after) = &self.after else {
                    return Err(String::from("mount_edge_delta.after must be Some for Add"));
                };
                after.validate()?;
                if after.edge_id != self.edge_id {
                    return Err(format!(
                        "mount_edge_delta.after.edge_id {:?} does not match {:?}",
                        after.edge_id, self.edge_id
                    ));
                }
            }
            ModHotReloadPlanDeltaOpKind::Update => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "mount_edge_delta.before must be Some for Update",
                    ));
                };
                let Some(after) = &self.after else {
                    return Err(String::from(
                        "mount_edge_delta.after must be Some for Update",
                    ));
                };
                before.validate()?;
                after.validate()?;
                if before.edge_id != self.edge_id || after.edge_id != self.edge_id {
                    return Err(format!(
                        "mount_edge_delta before/after edge_id must match {:?}",
                        self.edge_id
                    ));
                }
                if before == after {
                    return Err(format!(
                        "Update mount_edge_delta for {:?} has identical before and after",
                        self.edge_id
                    ));
                }
            }
            ModHotReloadPlanDeltaOpKind::Remove => {
                let Some(before) = &self.before else {
                    return Err(String::from(
                        "mount_edge_delta.before must be Some for Remove",
                    ));
                };
                if self.after.is_some() {
                    return Err(String::from(
                        "mount_edge_delta.after must be None for Remove",
                    ));
                }
                before.validate()?;
                if before.edge_id != self.edge_id {
                    return Err(format!(
                        "mount_edge_delta.before.edge_id {:?} does not match {:?}",
                        before.edge_id, self.edge_id
                    ));
                }
            }
        }
        Ok(())
    }
}

/// 受保护 Mod 集合增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanProtectedModDelta {
    pub mod_id: String,
    pub kind: ModHotReloadPlanProtectedOpKind,
}

impl ModHotReloadPlanProtectedModDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_id(&self.mod_id).map_err(|e| format!("protected_mod_delta.mod_id: {e}"))
    }
}

/// 受保护阶段集合增量。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanProtectedStageDelta {
    pub stage_id: String,
    pub kind: ModHotReloadPlanProtectedOpKind,
}

impl ModHotReloadPlanProtectedStageDelta {
    pub fn validate(&self) -> Result<(), String> {
        validate_mod_hot_reload_plan_stage_id(&self.stage_id)
    }
}

/// 预检审计结论。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Approved" => Some(Self::Approved),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审计发现严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

    #[must_use]
    pub fn from_exact_str(raw: &str) -> Option<Self> {
        match raw {
            "Info" => Some(Self::Info),
            "Warning" => Some(Self::Warning),
            "Blocked" => Some(Self::Blocked),
            _ => None,
        }
    }
}

/// 审计发现条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModHotReloadPlanDeltaAuditFinding {
    pub code: String,
    pub severity: ModHotReloadPlanDeltaAuditSeverity,
    pub target: String,
    pub message: String,
}

impl ModHotReloadPlanDeltaAuditFinding {
    pub fn validate(&self) -> Result<(), String> {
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

/// 预检审计结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPreflightAudit {
    pub verdict: ModHotReloadPlanDeltaPreflightVerdict,
    pub findings: Vec<ModHotReloadPlanDeltaAuditFinding>,
}

impl ModHotReloadPlanDeltaPreflightAudit {
    pub fn validate(&self) -> Result<(), String> {
        if self.findings.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS {
            return Err(format!(
                "preflight_audit.findings length {} exceeds limit {}",
                self.findings.len(),
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_AUDIT_FINDINGS
            ));
        }
        for finding in &self.findings {
            finding.validate()?;
        }
        Ok(())
    }
}

/// 审批门禁选项。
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

    pub fn validate_token_if_present(&self) -> Result<bool, (&'static str, String, String)> {
        let global_flag = self.allow_protected_mutation
            || self.allow_cold_restart_downgrade
            || !self.approved_protected_mod_ids.is_empty()
            || !self.approved_protected_stage_ids.is_empty();
        match &self.approval_token {
            Some(token) => {
                validate_mod_hot_reload_plan_approval_token(token).map_err(|err| {
                    (
                        "INVALID_APPROVAL_TOKEN",
                        String::from("approval_token"),
                        err,
                    )
                })?;
                if let Some(required) = &self.required_approval_token
                    && token != required
                {
                    return Err((
                        "APPROVAL_TOKEN_MISMATCH",
                        String::from("approval_token"),
                        String::from("approval_token does not match required_approval_token"),
                    ));
                }
                Ok(true)
            }
            None if global_flag => Err((
                "INVALID_APPROVAL_TOKEN",
                String::from("approval_token"),
                String::from(
                    "protected mutation or cold-restart downgrade requires a valid approval_token (8..=128 ASCII [A-Za-z0-9-_:.])",
                ),
            )),
            None => Ok(false),
        }
    }

    #[must_use]
    fn is_protected_mod_approved(&self, mod_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_mutation || self.approved_protected_mod_ids.contains(mod_id))
    }

    #[must_use]
    fn is_protected_stage_approved(&self, stage_id: &str, token_valid: bool) -> bool {
        token_valid
            && (self.allow_protected_mutation
                || self.approved_protected_stage_ids.contains(stage_id))
    }

    #[must_use]
    fn is_cold_restart_downgrade_approved(&self, token_valid: bool) -> bool {
        self.allow_cold_restart_downgrade && token_valid
    }
}

/// 补丁统计摘要。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

/// 构造补丁快照的参数包。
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

/// Mod 热重载计划增量补丁快照（Persist PR #614 镜像）。
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// 应用补丁到基线的错误分类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModHotReloadPlanApplyError {
    Integrity(String),
    PolicyViolation {
        code: &'static str,
        target: String,
        reason: String,
    },
    Conflict(String),
}

impl ModHotReloadPlanApplyError {
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Integrity(msg) | Self::Conflict(msg) => msg.clone(),
            Self::PolicyViolation {
                code,
                target,
                reason,
            } => format!("{code} ({target}): {reason}"),
        }
    }
}

/// 补丁摘要信息。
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

impl ModHotReloadPlanDeltaPatchSnapshot {
    pub fn build(params: ModHotReloadPlanDeltaPatchBuildParams) -> Result<Self, String> {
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
    ) -> Result<Self, String> {
        base.validate()?;
        target.validate()?;
        if base.workspace_id != target.workspace_id {
            return Err(format!(
                "workspace_id mismatch: base={:?}, target={:?}",
                base.workspace_id, target.workspace_id
            ));
        }
        if base.plan_id != target.plan_id {
            return Err(format!(
                "plan_id mismatch: base={:?}, target={:?}",
                base.plan_id, target.plan_id
            ));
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
        for id in base.stages.keys().chain(target.stages.keys()) {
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
        for id in base.mount_edges.keys().chain(target.mount_edges.keys()) {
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

    #[must_use]
    pub fn summary(&self) -> ModHotReloadPlanDeltaPatchSummary {
        ModHotReloadPlanDeltaPatchSummary {
            patch_id: self.patch_id.clone(),
            sequence: self.sequence,
            workspace_id: self.workspace_id.clone(),
            plan_id: self.plan_id.clone(),
            base_revision: self.base_revision,
            target_revision: self.target_revision,
            total_changes: self.stats.total_changes,
            verdict: self.preflight_audit.verdict,
            content_blake3_hex: self.content_blake3_hex.clone(),
            audit_hash: self.audit_hash.clone(),
        }
    }

    pub fn compute_content_blake3_hex(&self) -> Result<String, String> {
        self.validate_fields()?;
        let mut encoded = String::new();
        write_content_digest_view_ron(&mut encoded, self, 0);
        Ok(compute_domain_digest_hex(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_CONTENT_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    pub fn compute_audit_hash(&self) -> Result<String, String> {
        self.validate_fields()?;
        validate_digest_hex("content_blake3_hex", &self.content_blake3_hex)?;
        let mut encoded = String::new();
        write_audit_chain_digest_view_ron(&mut encoded, self, 0);
        Ok(compute_domain_digest_hex(
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_AUDIT_CHAIN_DIGEST_DOMAIN,
            encoded.as_bytes(),
        ))
    }

    pub fn validate_fields(&self) -> Result<(), String> {
        if self.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {}, expected {}",
                self.schema_version, MOD_HOT_RELOAD_PLAN_DELTA_PATCH_SCHEMA_VERSION
            ));
        }
        validate_mod_hot_reload_plan_delta_patch_id(&self.patch_id)?;
        if self.sequence == 0 {
            return Err(String::from("sequence must be >= 1"));
        }
        validate_workspace_id(&self.workspace_id)?;
        validate_mod_hot_reload_plan_id(&self.plan_id)?;
        if self.base_revision == 0 {
            return Err(String::from("base_revision must be >= 1"));
        }
        if self.target_revision == 0 {
            return Err(String::from("target_revision must be >= 1"));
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
            validate_mod_id(mod_id).map_err(|e| format!("protected_mod_ids: {e}"))?;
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
            return Err(format!(
                "total_deltas {total_deltas} exceeds limit {}",
                MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_DELTAS
            ));
        }

        for (k, d) in &self.stage_deltas {
            if k != &d.stage_id {
                return Err(format!(
                    "stage_deltas map key {k:?} does not match delta.stage_id {:?}",
                    d.stage_id
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.mount_edge_deltas {
            if k != &d.edge_id {
                return Err(format!(
                    "mount_edge_deltas map key {k:?} does not match delta.edge_id {:?}",
                    d.edge_id
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_mod_deltas {
            if k != &d.mod_id {
                return Err(format!(
                    "protected_mod_deltas map key {k:?} does not match delta.mod_id {:?}",
                    d.mod_id
                ));
            }
            d.validate()?;
        }
        for (k, d) in &self.protected_stage_deltas {
            if k != &d.stage_id {
                return Err(format!(
                    "protected_stage_deltas map key {k:?} does not match delta.stage_id {:?}",
                    d.stage_id
                ));
            }
            d.validate()?;
        }
        validate_metadata_map("approval_notes", &self.approval_notes)?;
        self.preflight_audit.validate()?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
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
            return Err(format!(
                "patch {:?} stats mismatch: expected {expected_stats:?}, actual {:?}",
                self.patch_id, self.stats
            ));
        }

        let actual_content = self.compute_content_blake3_hex()?;
        if actual_content != self.content_blake3_hex {
            return Err(format!(
                "patch {:?} content_blake3_hex mismatch: expected {}, actual {}",
                self.patch_id, self.content_blake3_hex, actual_content
            ));
        }

        let actual_audit = self.compute_audit_hash()?;
        if actual_audit != self.audit_hash {
            return Err(format!(
                "patch {:?} audit_hash mismatch: expected {}, actual {}",
                self.patch_id, self.audit_hash, actual_audit
            ));
        }
        Ok(())
    }

    pub fn check_protected_approval(
        &self,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<(), (&'static str, String, String)> {
        let token_valid = options.validate_token_if_present()?;

        if let Some(sd) = &self.strategy_delta
            && sd.before.requires_cold_restart()
            && !sd.after.requires_cold_restart()
            && !options.is_cold_restart_downgrade_approved(token_valid)
        {
            return Err((
                "COLD_RESTART_DOWNGRADE_BLOCKED",
                String::from("effective_strategy"),
                format!(
                    "downgrading effective_strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                    sd.before.as_str(),
                    sd.after.as_str()
                ),
            ));
        }

        if let Some(cp) = &self.checkpoint_policy_delta
            && cp.before.require_atomic_checkpoint
            && !cp.after.require_atomic_checkpoint
            && !options.is_cold_restart_downgrade_approved(token_valid)
        {
            return Err((
                "ATOMIC_CHECKPOINT_DOWNGRADE_BLOCKED",
                String::from("checkpoint_policy.require_atomic_checkpoint"),
                String::from(
                    "disabling require_atomic_checkpoint requires allow_cold_restart_downgrade and valid approval_token",
                ),
            ));
        }

        for (mod_id, delta) in &self.protected_mod_deltas {
            if delta.kind == ModHotReloadPlanProtectedOpKind::Remove
                && !options.is_protected_mod_approved(mod_id, token_valid)
            {
                return Err((
                    "PROTECTED_MOD_SET_REMOVAL_BLOCKED",
                    mod_id.clone(),
                    format!(
                        "removing {mod_id:?} from protected_mod_ids requires explicit approval_token"
                    ),
                ));
            }
        }

        for (stage_id, delta) in &self.protected_stage_deltas {
            if delta.kind == ModHotReloadPlanProtectedOpKind::Remove
                && !options.is_protected_stage_approved(stage_id, token_valid)
            {
                return Err((
                    "PROTECTED_STAGE_SET_REMOVAL_BLOCKED",
                    stage_id.clone(),
                    format!(
                        "removing {stage_id:?} from protected_stage_ids requires explicit approval_token"
                    ),
                ));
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
                    return Err((
                        "PROTECTED_STAGE_MUTATION_BLOCKED",
                        stage_id.clone(),
                        format!(
                            "{} on protected stage {stage_id:?} requires explicit approval_token",
                            delta.kind.as_str()
                        ),
                    ));
                }

                if let Some(after) = &delta.after
                    && before.strategy.requires_cold_restart()
                    && !after.strategy.requires_cold_restart()
                    && !options.is_cold_restart_downgrade_approved(token_valid)
                {
                    return Err((
                        "COLD_RESTART_DOWNGRADE_BLOCKED",
                        stage_id.clone(),
                        format!(
                            "downgrading stage {stage_id:?} strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                            before.strategy.as_str(),
                            after.strategy.as_str()
                        ),
                    ));
                }

                for (step_id, before_step) in &before.steps {
                    let after_step = delta.after.as_ref().and_then(|s| s.steps.get(step_id));
                    if after_step == Some(before_step) {
                        continue;
                    }
                    let step_is_protected = before_step.protected
                        || self.protected_mod_ids.contains(&before_step.mod_id);
                    if step_is_protected
                        && !options.is_protected_mod_approved(&before_step.mod_id, token_valid)
                    {
                        return Err((
                            "PROTECTED_MOD_MUTATION_BLOCKED",
                            format!("{stage_id}/{step_id}"),
                            format!(
                                "mutating/removing protected step {step_id:?} (mod {:?}) requires explicit approval_token",
                                before_step.mod_id
                            ),
                        ));
                    }
                    if let Some(after_s) = after_step
                        && before_step.strategy.requires_cold_restart()
                        && !after_s.strategy.requires_cold_restart()
                        && !options.is_cold_restart_downgrade_approved(token_valid)
                    {
                        return Err((
                            "COLD_RESTART_DOWNGRADE_BLOCKED",
                            format!("{stage_id}/{step_id}"),
                            format!(
                                "downgrading step {step_id:?} strategy {} -> {} requires allow_cold_restart_downgrade and valid approval_token",
                                before_step.strategy.as_str(),
                                after_s.strategy.as_str()
                            ),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn apply_to_baseline(
        &self,
        base: &ModHotReloadPlanBaselineSnapshot,
        options: &ModHotReloadPlanDeltaApprovalOptions,
    ) -> Result<ModHotReloadPlanBaselineSnapshot, ModHotReloadPlanApplyError> {
        self.validate()
            .map_err(ModHotReloadPlanApplyError::Integrity)?;
        base.validate().map_err(|err| {
            if err.starts_with("DAG_CYCLE:") || err.starts_with("DAG_DANGLING_DEPENDENCY:") {
                ModHotReloadPlanApplyError::PolicyViolation {
                    code: if err.starts_with("DAG_CYCLE:") {
                        "DAG_CYCLE"
                    } else {
                        "DAG_DANGLING_DEPENDENCY"
                    },
                    target: base.plan_id.clone(),
                    reason: err,
                }
            } else {
                ModHotReloadPlanApplyError::Integrity(err)
            }
        })?;

        if self.workspace_id != base.workspace_id {
            return Err(ModHotReloadPlanApplyError::Conflict(format!(
                "workspace_id mismatch: patch={:?}, baseline={:?}",
                self.workspace_id, base.workspace_id
            )));
        }
        if self.plan_id != base.plan_id {
            return Err(ModHotReloadPlanApplyError::Conflict(format!(
                "plan_id mismatch: patch={:?}, baseline={:?}",
                self.plan_id, base.plan_id
            )));
        }
        if self.base_revision != base.revision {
            return Err(ModHotReloadPlanApplyError::Conflict(format!(
                "baseline revision mismatch: expected {}, actual {}",
                self.base_revision, base.revision
            )));
        }
        if self.target_revision <= self.base_revision && !options.allow_revision_regression {
            return Err(ModHotReloadPlanApplyError::PolicyViolation {
                code: "REVISION_REGRESSION_BLOCKED",
                target: self.patch_id.clone(),
                reason: format!(
                    "target_revision {} is not greater than base_revision {}",
                    self.target_revision, self.base_revision
                ),
            });
        }
        if self.stats.total_changes == 0 && !options.allow_noop_patch {
            return Err(ModHotReloadPlanApplyError::PolicyViolation {
                code: "NOOP_PATCH_BLOCKED",
                target: self.patch_id.clone(),
                reason: String::from("patch contains zero delta operations"),
            });
        }

        let actual_base_digest = base
            .compute_digest_hex()
            .map_err(ModHotReloadPlanApplyError::Integrity)?;
        if actual_base_digest != self.base_snapshot_blake3_hex {
            return Err(ModHotReloadPlanApplyError::Integrity(format!(
                "baseline digest mismatch: expected {}, actual {}",
                self.base_snapshot_blake3_hex, actual_base_digest
            )));
        }

        self.check_protected_approval(options)
            .map_err(
                |(code, target, reason)| ModHotReloadPlanApplyError::PolicyViolation {
                    code,
                    target,
                    reason,
                },
            )?;

        let mut next = base.clone();
        next.revision = self.target_revision;

        if let Some(sd) = &self.strategy_delta {
            if next.effective_strategy != sd.before {
                return Err(ModHotReloadPlanApplyError::Conflict(format!(
                    "expected effective_strategy {}, found {}",
                    sd.before.as_str(),
                    next.effective_strategy.as_str()
                )));
            }
            next.effective_strategy = sd.after;
        }

        if let Some(cp) = &self.checkpoint_policy_delta {
            if next.checkpoint_policy != cp.before {
                return Err(ModHotReloadPlanApplyError::Conflict(String::from(
                    "existing checkpoint_policy does not match delta before snapshot",
                )));
            }
            next.checkpoint_policy = cp.after.clone();
        }

        for (stage_id, delta) in &self.stage_deltas {
            match delta.kind {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if next.stages.contains_key(stage_id) {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Add stage {stage_id:?} that already exists"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing after record in Add stage delta {stage_id:?}"
                        )));
                    };
                    next.stages.insert(stage_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let Some(existing) = next.stages.get(stage_id) else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Update non-existent stage {stage_id:?}"
                        )));
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing before record in Update stage delta {stage_id:?}"
                        )));
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "existing stage {stage_id:?} does not match delta before snapshot"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing after record in Update stage delta {stage_id:?}"
                        )));
                    };
                    next.stages.insert(stage_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(existing) = next.stages.get(stage_id) else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Remove non-existent stage {stage_id:?}"
                        )));
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing before record in Remove stage delta {stage_id:?}"
                        )));
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "existing stage {stage_id:?} does not match delta before snapshot"
                        )));
                    }
                    next.stages.remove(stage_id);
                }
            }
        }

        for (edge_id, delta) in &self.mount_edge_deltas {
            match delta.kind {
                ModHotReloadPlanDeltaOpKind::Add => {
                    if next.mount_edges.contains_key(edge_id) {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Add mount_edge {edge_id:?} that already exists"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing after record in Add mount_edge delta {edge_id:?}"
                        )));
                    };
                    next.mount_edges.insert(edge_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Update => {
                    let Some(existing) = next.mount_edges.get(edge_id) else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Update non-existent mount_edge {edge_id:?}"
                        )));
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing before record in Update mount_edge delta {edge_id:?}"
                        )));
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "existing mount_edge {edge_id:?} does not match delta before snapshot"
                        )));
                    }
                    let Some(after) = &delta.after else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing after record in Update mount_edge delta {edge_id:?}"
                        )));
                    };
                    next.mount_edges.insert(edge_id.clone(), after.clone());
                }
                ModHotReloadPlanDeltaOpKind::Remove => {
                    let Some(existing) = next.mount_edges.get(edge_id) else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "cannot Remove non-existent mount_edge {edge_id:?}"
                        )));
                    };
                    let Some(expected_before) = &delta.before else {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "missing before record in Remove mount_edge delta {edge_id:?}"
                        )));
                    };
                    if existing != expected_before {
                        return Err(ModHotReloadPlanApplyError::Conflict(format!(
                            "existing mount_edge {edge_id:?} does not match delta before snapshot"
                        )));
                    }
                    next.mount_edges.remove(edge_id);
                }
            }
        }

        for (mod_id, delta) in &self.protected_mod_deltas {
            match delta.kind {
                ModHotReloadPlanProtectedOpKind::Add => {
                    next.protected_mod_ids.insert(mod_id.clone());
                }
                ModHotReloadPlanProtectedOpKind::Remove => {
                    next.protected_mod_ids.remove(mod_id);
                }
            }
        }

        for (stage_id, delta) in &self.protected_stage_deltas {
            match delta.kind {
                ModHotReloadPlanProtectedOpKind::Add => {
                    next.protected_stage_ids.insert(stage_id.clone());
                }
                ModHotReloadPlanProtectedOpKind::Remove => {
                    next.protected_stage_ids.remove(stage_id);
                }
            }
        }

        next.validate().map_err(|err| {
            if err.starts_with("DAG_CYCLE:") || err.starts_with("DAG_DANGLING_DEPENDENCY:") {
                ModHotReloadPlanApplyError::PolicyViolation {
                    code: if err.starts_with("DAG_CYCLE:") {
                        "DAG_CYCLE"
                    } else {
                        "DAG_DANGLING_DEPENDENCY"
                    },
                    target: next.plan_id.clone(),
                    reason: err,
                }
            } else {
                ModHotReloadPlanApplyError::Integrity(err)
            }
        })?;

        let actual_target_digest = next
            .compute_digest_hex()
            .map_err(ModHotReloadPlanApplyError::Integrity)?;
        if actual_target_digest != self.target_snapshot_blake3_hex {
            return Err(ModHotReloadPlanApplyError::Integrity(format!(
                "target snapshot digest mismatch after apply: expected {}, actual {}",
                self.target_snapshot_blake3_hex, actual_target_digest
            )));
        }

        Ok(next)
    }
}

// ============================================================================
// Stats, Preflight Audit & Validators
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

fn compute_domain_digest_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = Blake3Hasher::new();
    hasher.write_bytes(domain);
    hasher.write_bytes(payload);
    hash_to_hex(&hasher.finalize())
}

#[must_use]
pub fn mod_hot_reload_plan_delta_patch_history_file_name(sequence: u64) -> String {
    format!("seq_{sequence:020}.{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_FILE_EXTENSION}")
}

#[must_use]
pub fn parse_mod_hot_reload_plan_delta_patch_history_sequence(file_name: &str) -> Option<u64> {
    let rest = file_name.strip_prefix("seq_")?;
    let digits = rest.strip_suffix(".ron")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok().filter(|&v| v > 0)
}

pub fn validate_mod_hot_reload_plan_delta_patch_id(patch_id: &str) -> Result<(), String> {
    if patch_id.len() < MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN
        || patch_id.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN
        || !patch_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || patch_id.starts_with('.')
        || patch_id.contains("..")
    {
        return Err(format!(
            "patch_id {patch_id:?} must be {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_ID_LEN}..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_ID_LEN} safe ASCII [A-Za-z0-9-_.] characters"
        ));
    }
    Ok(())
}

pub fn validate_mod_hot_reload_plan_id(plan_id: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "plan_id",
        plan_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PLAN_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_stage_id(stage_id: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "stage_id",
        stage_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STAGE_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_step_id(step_id: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "step_id",
        step_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_STEP_ID_LEN,
    )
}

pub fn validate_mod_hot_reload_plan_approval_token(token: &str) -> Result<(), String> {
    if token.len() < MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN
        || token.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
    {
        return Err(format!(
            "approval_token must be {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MIN_APPROVAL_TOKEN_LEN}..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_APPROVAL_TOKEN_LEN} ASCII [A-Za-z0-9-_:.] characters"
        ));
    }
    Ok(())
}

pub fn validate_mod_id(id: &str) -> Result<(), String> {
    let bytes = id.as_bytes();
    if bytes.len() < MOD_ID_MIN_LEN || bytes.len() > MOD_ID_MAX_LEN {
        return Err(format!(
            "mod id {id:?} length must be within {MOD_ID_MIN_LEN}..={MOD_ID_MAX_LEN}"
        ));
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9') {
        return Err(format!(
            "mod id {id:?} must start with lowercase ASCII alphanumeric character"
        ));
    }
    if !bytes[1..]
        .iter()
        .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "mod id {id:?} contains unsupported character (allowed: [a-z0-9._-])"
        ));
    }
    Ok(())
}

fn validate_workspace_id(workspace_id: &str) -> Result<(), String> {
    validate_ascii_identifier(
        "workspace_id",
        workspace_id,
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_WORKSPACE_ID_LEN,
    )
}

fn validate_ascii_identifier(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.is_empty()
        || value.len() > max_len
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(format!(
            "{field} {value:?} must be 1..={max_len} ASCII [A-Za-z0-9-_.:]"
        ));
    }
    Ok(())
}

fn validate_digest_hex(field: &str, value: &str) -> Result<(), String> {
    if value.len() != DIGEST_HEX_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "invalid 64-char lowercase BLAKE3 hex digest for {field}: {value:?}"
        ));
    }
    Ok(())
}

fn validate_required_text(field: &str, value: &str, max_len: usize) -> Result<(), String> {
    if value.trim().is_empty() || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(format!(
            "{field} must be non-empty, <= {max_len} bytes, and free of control characters"
        ));
    }
    Ok(())
}

fn validate_asset_virtual_path(field: &str, path: &str) -> Result<(), String> {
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
        return Err(format!(
            "{field}: invalid normalized virtual asset path {path:?}"
        ));
    }
    Ok(())
}

fn validate_tags(field: &str, tags: &BTreeSet<String>) -> Result<(), String> {
    if tags.len() > MAX_TAG_COUNT {
        return Err(format!(
            "{field} length {} exceeds limit {MAX_TAG_COUNT}",
            tags.len()
        ));
    }
    for tag in tags {
        if tag.is_empty()
            || tag.len() > MAX_TAG_LEN
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
        {
            return Err(format!("{field}: invalid tag {tag:?}"));
        }
    }
    Ok(())
}

fn validate_metadata_map(field: &str, map: &BTreeMap<String, String>) -> Result<(), String> {
    if map.len() > MAX_KV_COUNT {
        return Err(format!(
            "{field} length {} exceeds limit {MAX_KV_COUNT}",
            map.len()
        ));
    }
    for (k, v) in map {
        validate_ascii_identifier(field, k, MAX_KV_KEY_LEN)?;
        if v.len() > MAX_KV_VALUE_LEN || v.chars().any(char::is_control) {
            return Err(format!("{field}: invalid metadata value for key {k:?}"));
        }
    }
    Ok(())
}

// ============================================================================
// Windows-Compatible Atomic LF Writer & Store Save Helper
// ============================================================================

/// 原子 LF 写入文件（同目录临时文件 + Windows 兼容 `read+write` `sync_all` + `rename`）。
pub fn write_mod_hot_reload_plan_delta_patch_atomic_lf(
    path: &Path,
    content: &str,
) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory `{}`: {err}", parent.display()))?;
    }
    let normalized = if content.contains("\r\n") {
        content.replace("\r\n", "\n")
    } else {
        content.to_owned()
    };
    let final_content = if normalized.ends_with('\n') {
        normalized
    } else {
        format!("{normalized}\n")
    };
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let tmp_name = format!(
        ".{file_name}.{}.{seq}{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX}",
        std::process::id()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };
    {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|err| format!("failed to create temp file `{}`: {err}", tmp_path.display()))?;
        file.write_all(final_content.as_bytes())
            .map_err(|err| format!("failed to write temp file `{}`: {err}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|err| format!("failed to sync temp file `{}`: {err}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).map_err(|err| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to atomically rename `{}` -> `{}`: {err}",
            tmp_path.display(),
            path.display()
        )
    })?;
    Ok(())
}

/// 将补丁快照按 Persist PR #614 目录契约写入存储目录（写 `history/seq_{seq:020}.ron` + 备份 + 原子更新 `active`）。
pub fn save_mod_hot_reload_plan_delta_patch_snapshot(
    store_dir: &Path,
    snap: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<(), String> {
    snap.validate()?;
    let encoded = serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(snap)?;
    let history_dir = store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
    let quarantine_dir = store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME);
    fs::create_dir_all(&history_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", history_dir.display()))?;
    fs::create_dir_all(&quarantine_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", quarantine_dir.display()))?;

    let history_path = history_dir.join(mod_hot_reload_plan_delta_patch_history_file_name(
        snap.sequence,
    ));
    write_mod_hot_reload_plan_delta_patch_atomic_lf(&history_path, &encoded)?;

    let active_path = store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
    if active_path.is_file() {
        let bak_path = backup_path_for_active(&active_path);
        if let Ok(prev) = fs::read_to_string(&active_path) {
            write_mod_hot_reload_plan_delta_patch_atomic_lf(&bak_path, &prev)?;
        }
    }
    write_mod_hot_reload_plan_delta_patch_atomic_lf(&active_path, &encoded)?;
    Ok(())
}

fn backup_path_for_active(active_path: &Path) -> PathBuf {
    let mut os = active_path.as_os_str().to_os_string();
    os.push(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_BACKUP_SUFFIX);
    PathBuf::from(os)
}

// ============================================================================
// Canonical RON Serialization (Exact Match to Persist canonical_pretty_config)
// ============================================================================

/// 将补丁快照序列化为规范 LF RON 文本。
pub fn serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(
    snap: &ModHotReloadPlanDeltaPatchSnapshot,
) -> Result<String, String> {
    snap.validate()?;
    let mut out = String::new();
    write_snapshot_ron(&mut out, snap, 0);
    out.push('\n');
    Ok(out)
}

/// 将基线快照序列化为规范 LF RON 文本。
pub fn serialize_mod_hot_reload_plan_baseline_to_canonical_ron(
    base: &ModHotReloadPlanBaselineSnapshot,
) -> Result<String, String> {
    base.validate()?;
    let mut out = String::new();
    write_baseline_ron(&mut out, base, 0);
    out.push('\n');
    Ok(out)
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("    ");
    }
}

fn ron_escape_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn write_string_set_ron(out: &mut String, set: &BTreeSet<String>, depth: usize) {
    if set.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for item in set {
        push_indent(out, depth + 1);
        out.push_str(&ron_escape_str(item));
        out.push_str(",\n");
    }
    push_indent(out, depth);
    out.push(']');
}

fn write_string_map_ron(out: &mut String, map: &BTreeMap<String, String>, depth: usize) {
    if map.is_empty() {
        out.push_str("{}");
        return;
    }
    out.push_str("{\n");
    for (k, v) in map {
        push_indent(out, depth + 1);
        out.push_str(&ron_escape_str(k));
        out.push_str(": ");
        out.push_str(&ron_escape_str(v));
        out.push_str(",\n");
    }
    push_indent(out, depth);
    out.push('}');
}

fn write_opt_string_ron(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => {
            out.push_str("Some(");
            out.push_str(&ron_escape_str(s));
            out.push(')');
        }
        None => out.push_str("None"),
    }
}

fn write_step_spec_ron(out: &mut String, s: &ModHotReloadPlanStepSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "step_id: {},", ron_escape_str(&s.step_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stage_id: {},", ron_escape_str(&s.stage_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mod_id: {},", ron_escape_str(&s.mod_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", s.kind.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "strategy: {},", s.strategy.as_str());
    push_indent(out, depth + 1);
    out.push_str("depends_on_steps: ");
    write_string_set_ron(out, &s.depends_on_steps, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("asset_paths: ");
    write_string_set_ron(out, &s.asset_paths, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "rollback_checkpoint_required: {},",
        s.rollback_checkpoint_required
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected: {},", s.protected);
    push_indent(out, depth + 1);
    out.push_str("tags: ");
    write_string_set_ron(out, &s.tags, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("metadata: ");
    write_string_map_ron(out, &s.metadata, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_stage_spec_ron(out: &mut String, s: &ModHotReloadPlanStageSpec, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stage_id: {},", ron_escape_str(&s.stage_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "phase: {},", s.phase.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "order_index: {},", s.order_index);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "strategy: {},", s.strategy.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "atomic_checkpoint_barrier: {},",
        s.atomic_checkpoint_barrier
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected: {},", s.protected);
    push_indent(out, depth + 1);
    out.push_str("steps: ");
    if s.steps.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, step) in &s.steps {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_step_spec_ron(out, step, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    out.push_str("tags: ");
    write_string_set_ron(out, &s.tags, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("metadata: ");
    write_string_map_ron(out, &s.metadata, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_mount_edge_ron(out: &mut String, e: &ModHotReloadPlanMountEdge, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "edge_id: {},", ron_escape_str(&e.edge_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "source_mod_id: {},", ron_escape_str(&e.source_mod_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_mod_id: {},", ron_escape_str(&e.target_mod_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mount_id: {},", ron_escape_str(&e.mount_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "asset_path: {},", ron_escape_str(&e.asset_path));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "hard_dependency: {},", e.hard_dependency);
    push_indent(out, depth);
    out.push(')');
}

fn write_checkpoint_policy_ron(
    out: &mut String,
    cp: &ModHotReloadPlanCheckpointPolicy,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "require_atomic_checkpoint: {},",
        cp.require_atomic_checkpoint
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "baseline_load_plan_digest_hex: {},",
        ron_escape_str(&cp.baseline_load_plan_digest_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "baseline_overlay_digest_hex: {},",
        ron_escape_str(&cp.baseline_overlay_digest_hex)
    );
    push_indent(out, depth + 1);
    out.push_str("expected_checkpoint_digest_hex: ");
    write_opt_string_ron(out, cp.expected_checkpoint_digest_hex.as_deref());
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("guarded_mod_ids: ");
    write_string_set_ron(out, &cp.guarded_mod_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("rollback_asset_digests: ");
    write_string_map_ron(out, &cp.rollback_asset_digests, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_baseline_ron(out: &mut String, b: &ModHotReloadPlanBaselineSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&b.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plan_id: {},", ron_escape_str(&b.plan_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "revision: {},", b.revision);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "effective_strategy: {},",
        b.effective_strategy.as_str()
    );
    push_indent(out, depth + 1);
    out.push_str("stages: ");
    if b.stages.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, st) in &b.stages {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_stage_spec_ron(out, st, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    out.push_str("mount_edges: ");
    if b.mount_edges.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, e) in &b.mount_edges {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_mount_edge_ron(out, e, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
    push_indent(out, depth + 1);
    out.push_str("checkpoint_policy: ");
    write_checkpoint_policy_ron(out, &b.checkpoint_policy, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("protected_mod_ids: ");
    write_string_set_ron(out, &b.protected_mod_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("protected_stage_ids: ");
    write_string_set_ron(out, &b.protected_stage_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_strategy_delta_ron(out: &mut String, d: &ModHotReloadPlanStrategyDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "before: {},", d.before.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "after: {},", d.after.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_checkpoint_policy_delta_ron(
    out: &mut String,
    d: &ModHotReloadPlanCheckpointPolicyDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    out.push_str("before: ");
    write_checkpoint_policy_ron(out, &d.before, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    write_checkpoint_policy_ron(out, &d.after, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_stage_delta_ron(out: &mut String, d: &ModHotReloadPlanStageDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stage_id: {},", ron_escape_str(&d.stage_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    match &d.before {
        Some(st) => {
            out.push_str("Some(");
            write_stage_spec_ron(out, st, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    match &d.after {
        Some(st) => {
            out.push_str("Some(");
            write_stage_spec_ron(out, st, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_mount_edge_delta_ron(out: &mut String, d: &ModHotReloadPlanMountEdgeDelta, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "edge_id: {},", ron_escape_str(&d.edge_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth + 1);
    out.push_str("before: ");
    match &d.before {
        Some(e) => {
            out.push_str("Some(");
            write_mount_edge_ron(out, e, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("after: ");
    match &d.after {
        Some(e) => {
            out.push_str("Some(");
            write_mount_edge_ron(out, e, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");
    push_indent(out, depth);
    out.push(')');
}

fn write_protected_mod_delta_ron(
    out: &mut String,
    d: &ModHotReloadPlanProtectedModDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mod_id: {},", ron_escape_str(&d.mod_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_protected_stage_delta_ron(
    out: &mut String,
    d: &ModHotReloadPlanProtectedStageDelta,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stage_id: {},", ron_escape_str(&d.stage_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "kind: {},", d.kind.as_str());
    push_indent(out, depth);
    out.push(')');
}

fn write_stats_ron(out: &mut String, st: &ModHotReloadPlanDeltaPatchStats, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "strategy_changed: {},", st.strategy_changed);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "checkpoint_policy_changed: {},",
        st.checkpoint_policy_changed
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stages_added: {},", st.stages_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stages_updated: {},", st.stages_updated);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "stages_removed: {},", st.stages_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mount_edges_added: {},", st.mount_edges_added);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mount_edges_updated: {},", st.mount_edges_updated);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "mount_edges_removed: {},", st.mount_edges_removed);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "protected_mods_added: {},", st.protected_mods_added);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_mods_removed: {},",
        st.protected_mods_removed
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_stages_added: {},",
        st.protected_stages_added
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "protected_stages_removed: {},",
        st.protected_stages_removed
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "total_changes: {},", st.total_changes);
    push_indent(out, depth);
    out.push(')');
}

fn write_audit_finding_ron(out: &mut String, f: &ModHotReloadPlanDeltaAuditFinding, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "code: {},", ron_escape_str(&f.code));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "severity: {},", f.severity.as_str());
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target: {},", ron_escape_str(&f.target));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "message: {},", ron_escape_str(&f.message));
    push_indent(out, depth);
    out.push(')');
}

fn write_preflight_audit_ron(
    out: &mut String,
    a: &ModHotReloadPlanDeltaPreflightAudit,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "verdict: {},", a.verdict.as_str());
    push_indent(out, depth + 1);
    out.push_str("findings: ");
    if a.findings.is_empty() {
        out.push_str("[],\n");
    } else {
        out.push_str("[\n");
        for f in &a.findings {
            push_indent(out, depth + 2);
            write_audit_finding_ron(out, f, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("],\n");
    }
    push_indent(out, depth);
    out.push(')');
}

fn write_delta_maps_ron(out: &mut String, s: &ModHotReloadPlanDeltaPatchSnapshot, depth: usize) {
    push_indent(out, depth + 1);
    out.push_str("strategy_delta: ");
    match &s.strategy_delta {
        Some(sd) => {
            out.push_str("Some(");
            write_strategy_delta_ron(out, sd, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("checkpoint_policy_delta: ");
    match &s.checkpoint_policy_delta {
        Some(cp) => {
            out.push_str("Some(");
            write_checkpoint_policy_delta_ron(out, cp, depth + 1);
            out.push(')');
        }
        None => out.push_str("None"),
    }
    out.push_str(",\n");

    push_indent(out, depth + 1);
    out.push_str("stage_deltas: ");
    if s.stage_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in &s.stage_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_stage_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }

    push_indent(out, depth + 1);
    out.push_str("mount_edge_deltas: ");
    if s.mount_edge_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in &s.mount_edge_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_mount_edge_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }

    push_indent(out, depth + 1);
    out.push_str("protected_mod_deltas: ");
    if s.protected_mod_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in &s.protected_mod_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_protected_mod_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }

    push_indent(out, depth + 1);
    out.push_str("protected_stage_deltas: ");
    if s.protected_stage_deltas.is_empty() {
        out.push_str("{},\n");
    } else {
        out.push_str("{\n");
        for (k, d) in &s.protected_stage_deltas {
            push_indent(out, depth + 2);
            out.push_str(&ron_escape_str(k));
            out.push_str(": ");
            write_protected_stage_delta_ron(out, d, depth + 2);
            out.push_str(",\n");
        }
        push_indent(out, depth + 1);
        out.push_str("},\n");
    }
}

fn write_content_digest_view_ron(
    out: &mut String,
    s: &ModHotReloadPlanDeltaPatchSnapshot,
    depth: usize,
) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plan_id: {},", ron_escape_str(&s.plan_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "base_snapshot_blake3_hex: {},",
        ron_escape_str(&s.base_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "target_snapshot_blake3_hex: {},",
        ron_escape_str(&s.target_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    out.push_str("protected_mod_ids: ");
    write_string_set_ron(out, &s.protected_mod_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("protected_stage_ids: ");
    write_string_set_ron(out, &s.protected_stage_ids, depth + 1);
    out.push_str(",\n");
    write_delta_maps_ron(out, s, depth);
    push_indent(out, depth);
    out.push(')');
}

fn write_audit_chain_digest_view_ron(
    out: &mut String,
    s: &ModHotReloadPlanDeltaPatchSnapshot,
    depth: usize,
) {
    let prev_ref = s
        .prev_audit_hash
        .as_deref()
        .unwrap_or(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_GENESIS_AUDIT_HASH_HEX);
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "patch_id: {},", ron_escape_str(&s.patch_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plan_id: {},", ron_escape_str(&s.plan_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "prev_audit_hash: {},", ron_escape_str(prev_ref));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "author: {},", ron_escape_str(&s.author));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "reason: {},", ron_escape_str(&s.reason));
    push_indent(out, depth + 1);
    out.push_str("approval_notes: ");
    write_string_map_ron(out, &s.approval_notes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("stats: ");
    write_stats_ron(out, &s.stats, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("preflight_audit: ");
    write_preflight_audit_ron(out, &s.preflight_audit, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&s.content_blake3_hex)
    );
    push_indent(out, depth);
    out.push(')');
}

fn write_snapshot_ron(out: &mut String, s: &ModHotReloadPlanDeltaPatchSnapshot, depth: usize) {
    out.push_str("(\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "schema_version: {},", s.schema_version);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "patch_id: {},", ron_escape_str(&s.patch_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "sequence: {},", s.sequence);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "workspace_id: {},", ron_escape_str(&s.workspace_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "plan_id: {},", ron_escape_str(&s.plan_id));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "base_revision: {},", s.base_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(out, "target_revision: {},", s.target_revision);
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "base_snapshot_blake3_hex: {},",
        ron_escape_str(&s.base_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "target_snapshot_blake3_hex: {},",
        ron_escape_str(&s.target_snapshot_blake3_hex)
    );
    push_indent(out, depth + 1);
    out.push_str("prev_audit_hash: ");
    write_opt_string_ron(out, s.prev_audit_hash.as_deref());
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(out, "author: {},", ron_escape_str(&s.author));
    push_indent(out, depth + 1);
    let _ = writeln!(out, "reason: {},", ron_escape_str(&s.reason));
    push_indent(out, depth + 1);
    out.push_str("protected_mod_ids: ");
    write_string_set_ron(out, &s.protected_mod_ids, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("protected_stage_ids: ");
    write_string_set_ron(out, &s.protected_stage_ids, depth + 1);
    out.push_str(",\n");
    write_delta_maps_ron(out, s, depth);
    push_indent(out, depth + 1);
    out.push_str("approval_notes: ");
    write_string_map_ron(out, &s.approval_notes, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("stats: ");
    write_stats_ron(out, &s.stats, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    out.push_str("preflight_audit: ");
    write_preflight_audit_ron(out, &s.preflight_audit, depth + 1);
    out.push_str(",\n");
    push_indent(out, depth + 1);
    let _ = writeln!(
        out,
        "content_blake3_hex: {},",
        ron_escape_str(&s.content_blake3_hex)
    );
    push_indent(out, depth + 1);
    let _ = writeln!(out, "audit_hash: {},", ron_escape_str(&s.audit_hash));
    push_indent(out, depth);
    out.push(')');
}

// ============================================================================
// Pure Offline Strict RON Parser (Zero External Dependencies)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum RonValue {
    Bool(bool),
    U64(u64),
    Str(String),
    Ident(String),
    Option(Option<Box<Self>>),
    List(Vec<Self>),
    Map(Vec<(String, Self)>),
    Struct(BTreeMap<String, Self>),
}

struct RonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> RonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        loop {
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.bytes.len() && self.bytes[self.pos] == b'/' {
                if self.bytes[self.pos + 1] == b'/' {
                    self.pos += 2;
                    while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                        self.pos += 1;
                    }
                    continue;
                }
                if self.bytes[self.pos + 1] == b'*' {
                    self.pos += 2;
                    let mut depth = 1usize;
                    while self.pos < self.bytes.len() && depth > 0 {
                        if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'/'
                            && self.bytes[self.pos + 1] == b'*'
                        {
                            depth += 1;
                            self.pos += 2;
                        } else if self.pos + 1 < self.bytes.len()
                            && self.bytes[self.pos] == b'*'
                            && self.bytes[self.pos + 1] == b'/'
                        {
                            depth -= 1;
                            self.pos += 2;
                        } else {
                            self.pos += 1;
                        }
                    }
                    if depth != 0 {
                        return Err(String::from("unterminated block comment in RON"));
                    }
                    continue;
                }
            }
            break;
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn enter_nesting(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > MAX_RON_NESTING_DEPTH {
            return Err(format!(
                "RON nesting depth {} exceeds limit {MAX_RON_NESTING_DEPTH}",
                self.depth
            ));
        }
        Ok(())
    }

    fn leave_nesting(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_value(&mut self) -> Result<RonValue, String> {
        self.skip_ws_and_comments()?;
        let Some(b) = self.peek() else {
            return Err(String::from("unexpected EOF in RON"));
        };
        match b {
            b'"' => self.parse_string().map(RonValue::Str),
            b'(' => self.parse_struct(),
            b'[' => self.parse_list(),
            b'{' => self.parse_map(),
            b'0'..=b'9' => self.parse_u64().map(RonValue::U64),
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let ident = self.parse_ident()?;
                if ident.eq_ignore_ascii_case("nan")
                    || ident.eq_ignore_ascii_case("inf")
                    || ident.eq_ignore_ascii_case("infinity")
                {
                    return Err(format!("non-finite float literal `{ident}` is forbidden"));
                }
                match ident.as_str() {
                    "true" => Ok(RonValue::Bool(true)),
                    "false" => Ok(RonValue::Bool(false)),
                    "None" => Ok(RonValue::Option(None)),
                    "Some" => {
                        self.skip_ws_and_comments()?;
                        if self.peek() != Some(b'(') {
                            return Err(String::from("expected '(' after Some in RON"));
                        }
                        self.pos += 1;
                        self.enter_nesting()?;
                        let inner = self.parse_value()?;
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b',') {
                            self.pos += 1;
                            self.skip_ws_and_comments()?;
                        }
                        if self.peek() != Some(b')') {
                            return Err(String::from("expected ')' closing Some(...) in RON"));
                        }
                        self.pos += 1;
                        self.leave_nesting();
                        Ok(RonValue::Option(Some(Box::new(inner))))
                    }
                    _ => {
                        self.skip_ws_and_comments()?;
                        if self.peek() == Some(b'(') {
                            // Named struct syntax: StructName(...)
                            self.parse_struct()
                        } else {
                            Ok(RonValue::Ident(ident))
                        }
                    }
                }
            }
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {} in RON",
                self.pos
            )),
        }
    }

    fn parse_ident(&mut self) -> Result<String, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_alphanumeric() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!("expected identifier at offset {}", self.pos));
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .map(ToOwned::to_owned)
            .map_err(|e| format!("invalid UTF-8 identifier: {e}"))
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'_')
        {
            self.pos += 1;
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            return Err(format!(
                "floating-point literals are not supported at offset {}",
                self.pos
            ));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| format!("invalid UTF-8 integer: {e}"))?
            .replace('_', "");
        raw.parse::<u64>()
            .map_err(|e| format!("invalid u64 `{raw}`: {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err(String::from("unterminated escape sequence in RON string"));
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        if self.peek() != Some(b'{') {
                            return Err(String::from("expected '{' in \\u{...} escape"));
                        }
                        self.pos += 1;
                        let hex_start = self.pos;
                        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'}' {
                            self.pos += 1;
                        }
                        if self.peek() != Some(b'}') {
                            return Err(String::from("unterminated \\u{...} escape"));
                        }
                        let hex = std::str::from_utf8(&self.bytes[hex_start..self.pos])
                            .map_err(|e| format!("invalid utf-8 in unicode escape: {e}"))?;
                        self.pos += 1;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|e| format!("invalid hex in \\u{{{hex}}}: {e}"))?;
                        let ch = char::from_u32(cp)
                            .ok_or_else(|| format!("invalid unicode scalar 0x{cp:x}"))?;
                        out.push(ch);
                    }
                    other => {
                        return Err(format!("unsupported escape \\x{other:02x} in RON string"));
                    }
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|e| format!("invalid UTF-8 in RON string: {e}"))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| String::from("unexpected EOF in RON string"))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(String::from("unterminated string literal in RON"))
    }

    fn parse_list(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '['
        self.enter_nesting()?;
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b']') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::List(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::List(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_map(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '{'
        self.enter_nesting()?;
        let mut entries = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b'}') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::Map(entries));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after map key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::Map(entries));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_struct(&mut self) -> Result<RonValue, String> {
        self.pos += 1; // '('
        self.enter_nesting()?;
        let mut fields = BTreeMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.peek() == Some(b')') {
                self.pos += 1;
                self.leave_nesting();
                return Ok(RonValue::Struct(fields));
            }
            let name = self.parse_ident()?;
            self.skip_ws_and_comments()?;
            if self.peek() != Some(b':') {
                return Err(format!(
                    "expected ':' after struct field `{name}` at offset {}",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if fields.insert(name.clone(), val).is_some() {
                return Err(format!("duplicate struct field `{name}` in RON"));
            }
            self.skip_ws_and_comments()?;
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b')') => {
                    self.pos += 1;
                    self.leave_nesting();
                    return Ok(RonValue::Struct(fields));
                }
                _ => return Err(format!("expected ',' or ')' at offset {}", self.pos)),
            }
        }
    }
}

fn parse_ron_root(input: &str) -> Result<RonValue, String> {
    if input.len() > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES {
        return Err(format!(
            "RON payload size {} exceeds limit {}",
            input.len(),
            MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_PAYLOAD_BYTES
        ));
    }
    let mut parser = RonParser::new(input);
    let val = parser.parse_value()?;
    parser.skip_ws_and_comments()?;
    if parser.pos != parser.bytes.len() {
        return Err(format!(
            "unexpected trailing characters at offset {} in RON",
            parser.pos
        ));
    }
    Ok(val)
}

fn expect_struct<'a>(
    val: &'a RonValue,
    ctx: &str,
) -> Result<&'a BTreeMap<String, RonValue>, String> {
    match val {
        RonValue::Struct(m) => Ok(m),
        _ => Err(format!("{ctx}: expected RON struct")),
    }
}

fn deny_unknown_fields(
    map: &BTreeMap<String, RonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<(), String> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("{ctx}: unknown field `{key}`"));
        }
    }
    Ok(())
}

fn req_field<'a>(
    map: &'a BTreeMap<String, RonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a RonValue, String> {
    map.get(field)
        .ok_or_else(|| format!("{ctx}: missing required field `{field}`"))
}

fn ron_str(val: &RonValue, ctx: &str) -> Result<String, String> {
    match val {
        RonValue::Str(s) => Ok(s.clone()),
        _ => Err(format!("{ctx}: expected string")),
    }
}

fn ron_bool(val: &RonValue, ctx: &str) -> Result<bool, String> {
    match val {
        RonValue::Bool(b) => Ok(*b),
        _ => Err(format!("{ctx}: expected bool")),
    }
}

fn ron_u64(val: &RonValue, ctx: &str) -> Result<u64, String> {
    match val {
        RonValue::U64(n) => Ok(*n),
        _ => Err(format!("{ctx}: expected u64")),
    }
}

fn ron_u32(val: &RonValue, ctx: &str) -> Result<u32, String> {
    let n = ron_u64(val, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: value {n} exceeds u32::MAX"))
}

fn ron_usize(val: &RonValue, ctx: &str) -> Result<usize, String> {
    let n = ron_u64(val, ctx)?;
    usize::try_from(n).map_err(|_| format!("{ctx}: value {n} exceeds usize::MAX"))
}

fn ron_ident<'a>(val: &'a RonValue, ctx: &str) -> Result<&'a str, String> {
    match val {
        RonValue::Ident(s) => Ok(s.as_str()),
        _ => Err(format!("{ctx}: expected enum variant identifier")),
    }
}

fn ron_opt_str(val: &RonValue, ctx: &str) -> Result<Option<String>, String> {
    match val {
        RonValue::Option(None) => Ok(None),
        RonValue::Option(Some(inner)) => ron_str(inner, ctx).map(Some),
        _ => Err(format!("{ctx}: expected Option<String>")),
    }
}

fn ron_string_set(val: &RonValue, ctx: &str) -> Result<BTreeSet<String>, String> {
    let RonValue::List(items) = val else {
        return Err(format!("{ctx}: expected list of strings"));
    };
    let mut set = BTreeSet::new();
    for item in items {
        set.insert(ron_str(item, ctx)?);
    }
    Ok(set)
}

fn ron_string_map(val: &RonValue, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let RonValue::Map(entries) = val else {
        return Err(format!("{ctx}: expected map of strings"));
    };
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        if map.insert(k.clone(), ron_str(v, ctx)?).is_some() {
            return Err(format!("{ctx}: duplicate map key `{k}`"));
        }
    }
    Ok(map)
}

fn decode_strategy_ron(
    val: &RonValue,
    ctx: &str,
) -> Result<ModHotReloadPlanExecutionStrategy, String> {
    let ident = ron_ident(val, ctx)?;
    ModHotReloadPlanExecutionStrategy::from_exact_str(ident)
        .ok_or_else(|| format!("{ctx}: unknown ModHotReloadPlanExecutionStrategy `{ident}`"))
}

fn decode_phase_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanStagePhase, String> {
    let ident = ron_ident(val, ctx)?;
    ModHotReloadPlanStagePhase::from_exact_str(ident)
        .ok_or_else(|| format!("{ctx}: unknown ModHotReloadPlanStagePhase `{ident}`"))
}

fn decode_step_kind_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanStepKind, String> {
    let ident = ron_ident(val, ctx)?;
    ModHotReloadPlanStepKind::from_exact_str(ident)
        .ok_or_else(|| format!("{ctx}: unknown ModHotReloadPlanStepKind `{ident}`"))
}

fn decode_op_kind_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanDeltaOpKind, String> {
    let ident = ron_ident(val, ctx)?;
    ModHotReloadPlanDeltaOpKind::from_exact_str(ident)
        .ok_or_else(|| format!("{ctx}: unknown ModHotReloadPlanDeltaOpKind `{ident}`"))
}

fn decode_protected_op_kind_ron(
    val: &RonValue,
    ctx: &str,
) -> Result<ModHotReloadPlanProtectedOpKind, String> {
    let ident = ron_ident(val, ctx)?;
    ModHotReloadPlanProtectedOpKind::from_exact_str(ident)
        .ok_or_else(|| format!("{ctx}: unknown ModHotReloadPlanProtectedOpKind `{ident}`"))
}

fn decode_step_spec_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanStepSpec, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_fields(
        m,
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
        ctx,
    )?;
    Ok(ModHotReloadPlanStepSpec {
        step_id: ron_str(req_field(m, "step_id", ctx)?, "step.step_id")?,
        stage_id: ron_str(req_field(m, "stage_id", ctx)?, "step.stage_id")?,
        mod_id: ron_str(req_field(m, "mod_id", ctx)?, "step.mod_id")?,
        kind: decode_step_kind_ron(req_field(m, "kind", ctx)?, "step.kind")?,
        strategy: decode_strategy_ron(req_field(m, "strategy", ctx)?, "step.strategy")?,
        depends_on_steps: ron_string_set(
            req_field(m, "depends_on_steps", ctx)?,
            "step.depends_on_steps",
        )?,
        asset_paths: ron_string_set(req_field(m, "asset_paths", ctx)?, "step.asset_paths")?,
        rollback_checkpoint_required: ron_bool(
            req_field(m, "rollback_checkpoint_required", ctx)?,
            "step.rollback_checkpoint_required",
        )?,
        protected: ron_bool(req_field(m, "protected", ctx)?, "step.protected")?,
        tags: ron_string_set(req_field(m, "tags", ctx)?, "step.tags")?,
        metadata: ron_string_map(req_field(m, "metadata", ctx)?, "step.metadata")?,
    })
}

fn decode_stage_spec_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanStageSpec, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_fields(
        m,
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
        ctx,
    )?;
    let RonValue::Map(step_entries) = req_field(m, "steps", ctx)? else {
        return Err(format!("{ctx}.steps: expected map"));
    };
    let mut steps = BTreeMap::new();
    for (k, v) in step_entries {
        if steps
            .insert(k.clone(), decode_step_spec_ron(v, "stage.steps")?)
            .is_some()
        {
            return Err(format!("{ctx}.steps: duplicate key `{k}`"));
        }
    }
    Ok(ModHotReloadPlanStageSpec {
        stage_id: ron_str(req_field(m, "stage_id", ctx)?, "stage.stage_id")?,
        phase: decode_phase_ron(req_field(m, "phase", ctx)?, "stage.phase")?,
        order_index: ron_u32(req_field(m, "order_index", ctx)?, "stage.order_index")?,
        strategy: decode_strategy_ron(req_field(m, "strategy", ctx)?, "stage.strategy")?,
        atomic_checkpoint_barrier: ron_bool(
            req_field(m, "atomic_checkpoint_barrier", ctx)?,
            "stage.atomic_checkpoint_barrier",
        )?,
        protected: ron_bool(req_field(m, "protected", ctx)?, "stage.protected")?,
        steps,
        tags: ron_string_set(req_field(m, "tags", ctx)?, "stage.tags")?,
        metadata: ron_string_map(req_field(m, "metadata", ctx)?, "stage.metadata")?,
    })
}

fn decode_mount_edge_ron(val: &RonValue, ctx: &str) -> Result<ModHotReloadPlanMountEdge, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_fields(
        m,
        &[
            "edge_id",
            "source_mod_id",
            "target_mod_id",
            "mount_id",
            "asset_path",
            "hard_dependency",
        ],
        ctx,
    )?;
    Ok(ModHotReloadPlanMountEdge {
        edge_id: ron_str(req_field(m, "edge_id", ctx)?, "mount_edge.edge_id")?,
        source_mod_id: ron_str(
            req_field(m, "source_mod_id", ctx)?,
            "mount_edge.source_mod_id",
        )?,
        target_mod_id: ron_str(
            req_field(m, "target_mod_id", ctx)?,
            "mount_edge.target_mod_id",
        )?,
        mount_id: ron_str(req_field(m, "mount_id", ctx)?, "mount_edge.mount_id")?,
        asset_path: ron_str(req_field(m, "asset_path", ctx)?, "mount_edge.asset_path")?,
        hard_dependency: ron_bool(
            req_field(m, "hard_dependency", ctx)?,
            "mount_edge.hard_dependency",
        )?,
    })
}

fn decode_checkpoint_policy_ron(
    val: &RonValue,
    ctx: &str,
) -> Result<ModHotReloadPlanCheckpointPolicy, String> {
    let m = expect_struct(val, ctx)?;
    deny_unknown_fields(
        m,
        &[
            "require_atomic_checkpoint",
            "baseline_load_plan_digest_hex",
            "baseline_overlay_digest_hex",
            "expected_checkpoint_digest_hex",
            "guarded_mod_ids",
            "rollback_asset_digests",
        ],
        ctx,
    )?;
    Ok(ModHotReloadPlanCheckpointPolicy {
        require_atomic_checkpoint: ron_bool(
            req_field(m, "require_atomic_checkpoint", ctx)?,
            "checkpoint_policy.require_atomic_checkpoint",
        )?,
        baseline_load_plan_digest_hex: ron_str(
            req_field(m, "baseline_load_plan_digest_hex", ctx)?,
            "checkpoint_policy.baseline_load_plan_digest_hex",
        )?,
        baseline_overlay_digest_hex: ron_str(
            req_field(m, "baseline_overlay_digest_hex", ctx)?,
            "checkpoint_policy.baseline_overlay_digest_hex",
        )?,
        expected_checkpoint_digest_hex: ron_opt_str(
            req_field(m, "expected_checkpoint_digest_hex", ctx)?,
            "checkpoint_policy.expected_checkpoint_digest_hex",
        )?,
        guarded_mod_ids: ron_string_set(
            req_field(m, "guarded_mod_ids", ctx)?,
            "checkpoint_policy.guarded_mod_ids",
        )?,
        rollback_asset_digests: ron_string_map(
            req_field(m, "rollback_asset_digests", ctx)?,
            "checkpoint_policy.rollback_asset_digests",
        )?,
    })
}

/// 从规范 RON 文本解析基线快照。
pub fn parse_mod_hot_reload_plan_baseline_from_ron(
    input: &str,
) -> Result<ModHotReloadPlanBaselineSnapshot, String> {
    let root = parse_ron_root(input)?;
    let ctx = "ModHotReloadPlanBaselineSnapshot";
    let m = expect_struct(&root, ctx)?;
    deny_unknown_fields(
        m,
        &[
            "workspace_id",
            "plan_id",
            "revision",
            "effective_strategy",
            "stages",
            "mount_edges",
            "checkpoint_policy",
            "protected_mod_ids",
            "protected_stage_ids",
        ],
        ctx,
    )?;
    let RonValue::Map(stage_entries) = req_field(m, "stages", ctx)? else {
        return Err(String::from("baseline.stages: expected map"));
    };
    let mut stages = BTreeMap::new();
    for (k, v) in stage_entries {
        if stages
            .insert(k.clone(), decode_stage_spec_ron(v, "baseline.stages")?)
            .is_some()
        {
            return Err(format!("baseline.stages: duplicate key `{k}`"));
        }
    }
    let RonValue::Map(edge_entries) = req_field(m, "mount_edges", ctx)? else {
        return Err(String::from("baseline.mount_edges: expected map"));
    };
    let mut mount_edges = BTreeMap::new();
    for (k, v) in edge_entries {
        if mount_edges
            .insert(k.clone(), decode_mount_edge_ron(v, "baseline.mount_edges")?)
            .is_some()
        {
            return Err(format!("baseline.mount_edges: duplicate key `{k}`"));
        }
    }
    Ok(ModHotReloadPlanBaselineSnapshot {
        workspace_id: ron_str(req_field(m, "workspace_id", ctx)?, "baseline.workspace_id")?,
        plan_id: ron_str(req_field(m, "plan_id", ctx)?, "baseline.plan_id")?,
        revision: ron_u64(req_field(m, "revision", ctx)?, "baseline.revision")?,
        effective_strategy: decode_strategy_ron(
            req_field(m, "effective_strategy", ctx)?,
            "baseline.effective_strategy",
        )?,
        stages,
        mount_edges,
        checkpoint_policy: decode_checkpoint_policy_ron(
            req_field(m, "checkpoint_policy", ctx)?,
            "baseline.checkpoint_policy",
        )?,
        protected_mod_ids: ron_string_set(
            req_field(m, "protected_mod_ids", ctx)?,
            "baseline.protected_mod_ids",
        )?,
        protected_stage_ids: ron_string_set(
            req_field(m, "protected_stage_ids", ctx)?,
            "baseline.protected_stage_ids",
        )?,
    })
}

/// 从规范 RON 文本解析补丁快照（严格拒绝未知字段）。
pub fn parse_mod_hot_reload_plan_snapshot_from_ron(
    input: &str,
) -> Result<ModHotReloadPlanDeltaPatchSnapshot, String> {
    let root = parse_ron_root(input)?;
    let ctx = "ModHotReloadPlanDeltaPatchSnapshot";
    let m = expect_struct(&root, ctx)?;
    deny_unknown_fields(
        m,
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
        ctx,
    )?;

    let strategy_delta = match req_field(m, "strategy_delta", ctx)? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => {
            let sm = expect_struct(inner, "strategy_delta")?;
            deny_unknown_fields(sm, &["before", "after"], "strategy_delta")?;
            Some(ModHotReloadPlanStrategyDelta {
                before: decode_strategy_ron(
                    req_field(sm, "before", "strategy_delta")?,
                    "strategy_delta.before",
                )?,
                after: decode_strategy_ron(
                    req_field(sm, "after", "strategy_delta")?,
                    "strategy_delta.after",
                )?,
            })
        }
        _ => return Err(String::from("strategy_delta: expected Option")),
    };

    let checkpoint_policy_delta = match req_field(m, "checkpoint_policy_delta", ctx)? {
        RonValue::Option(None) => None,
        RonValue::Option(Some(inner)) => {
            let cm = expect_struct(inner, "checkpoint_policy_delta")?;
            deny_unknown_fields(cm, &["before", "after"], "checkpoint_policy_delta")?;
            Some(ModHotReloadPlanCheckpointPolicyDelta {
                before: decode_checkpoint_policy_ron(
                    req_field(cm, "before", "checkpoint_policy_delta")?,
                    "checkpoint_policy_delta.before",
                )?,
                after: decode_checkpoint_policy_ron(
                    req_field(cm, "after", "checkpoint_policy_delta")?,
                    "checkpoint_policy_delta.after",
                )?,
            })
        }
        _ => return Err(String::from("checkpoint_policy_delta: expected Option")),
    };

    let RonValue::Map(stage_delta_entries) = req_field(m, "stage_deltas", ctx)? else {
        return Err(String::from("stage_deltas: expected map"));
    };
    let mut stage_deltas = BTreeMap::new();
    for (k, v) in stage_delta_entries {
        let dm = expect_struct(v, "stage_delta")?;
        deny_unknown_fields(dm, &["stage_id", "kind", "before", "after"], "stage_delta")?;
        let before = match req_field(dm, "before", "stage_delta")? {
            RonValue::Option(None) => None,
            RonValue::Option(Some(inner)) => {
                Some(decode_stage_spec_ron(inner, "stage_delta.before")?)
            }
            _ => return Err(String::from("stage_delta.before: expected Option")),
        };
        let after = match req_field(dm, "after", "stage_delta")? {
            RonValue::Option(None) => None,
            RonValue::Option(Some(inner)) => {
                Some(decode_stage_spec_ron(inner, "stage_delta.after")?)
            }
            _ => return Err(String::from("stage_delta.after: expected Option")),
        };
        let delta = ModHotReloadPlanStageDelta {
            stage_id: ron_str(
                req_field(dm, "stage_id", "stage_delta")?,
                "stage_delta.stage_id",
            )?,
            kind: decode_op_kind_ron(req_field(dm, "kind", "stage_delta")?, "stage_delta.kind")?,
            before,
            after,
        };
        if stage_deltas.insert(k.clone(), delta).is_some() {
            return Err(format!("stage_deltas: duplicate key `{k}`"));
        }
    }

    let RonValue::Map(edge_delta_entries) = req_field(m, "mount_edge_deltas", ctx)? else {
        return Err(String::from("mount_edge_deltas: expected map"));
    };
    let mut mount_edge_deltas = BTreeMap::new();
    for (k, v) in edge_delta_entries {
        let dm = expect_struct(v, "mount_edge_delta")?;
        deny_unknown_fields(
            dm,
            &["edge_id", "kind", "before", "after"],
            "mount_edge_delta",
        )?;
        let before = match req_field(dm, "before", "mount_edge_delta")? {
            RonValue::Option(None) => None,
            RonValue::Option(Some(inner)) => {
                Some(decode_mount_edge_ron(inner, "mount_edge_delta.before")?)
            }
            _ => return Err(String::from("mount_edge_delta.before: expected Option")),
        };
        let after = match req_field(dm, "after", "mount_edge_delta")? {
            RonValue::Option(None) => None,
            RonValue::Option(Some(inner)) => {
                Some(decode_mount_edge_ron(inner, "mount_edge_delta.after")?)
            }
            _ => return Err(String::from("mount_edge_delta.after: expected Option")),
        };
        let delta = ModHotReloadPlanMountEdgeDelta {
            edge_id: ron_str(
                req_field(dm, "edge_id", "mount_edge_delta")?,
                "mount_edge_delta.edge_id",
            )?,
            kind: decode_op_kind_ron(
                req_field(dm, "kind", "mount_edge_delta")?,
                "mount_edge_delta.kind",
            )?,
            before,
            after,
        };
        if mount_edge_deltas.insert(k.clone(), delta).is_some() {
            return Err(format!("mount_edge_deltas: duplicate key `{k}`"));
        }
    }

    let RonValue::Map(pm_entries) = req_field(m, "protected_mod_deltas", ctx)? else {
        return Err(String::from("protected_mod_deltas: expected map"));
    };
    let mut protected_mod_deltas = BTreeMap::new();
    for (k, v) in pm_entries {
        let dm = expect_struct(v, "protected_mod_delta")?;
        deny_unknown_fields(dm, &["mod_id", "kind"], "protected_mod_delta")?;
        let delta = ModHotReloadPlanProtectedModDelta {
            mod_id: ron_str(
                req_field(dm, "mod_id", "protected_mod_delta")?,
                "protected_mod_delta.mod_id",
            )?,
            kind: decode_protected_op_kind_ron(
                req_field(dm, "kind", "protected_mod_delta")?,
                "protected_mod_delta.kind",
            )?,
        };
        if protected_mod_deltas.insert(k.clone(), delta).is_some() {
            return Err(format!("protected_mod_deltas: duplicate key `{k}`"));
        }
    }

    let RonValue::Map(ps_entries) = req_field(m, "protected_stage_deltas", ctx)? else {
        return Err(String::from("protected_stage_deltas: expected map"));
    };
    let mut protected_stage_deltas = BTreeMap::new();
    for (k, v) in ps_entries {
        let dm = expect_struct(v, "protected_stage_delta")?;
        deny_unknown_fields(dm, &["stage_id", "kind"], "protected_stage_delta")?;
        let delta = ModHotReloadPlanProtectedStageDelta {
            stage_id: ron_str(
                req_field(dm, "stage_id", "protected_stage_delta")?,
                "protected_stage_delta.stage_id",
            )?,
            kind: decode_protected_op_kind_ron(
                req_field(dm, "kind", "protected_stage_delta")?,
                "protected_stage_delta.kind",
            )?,
        };
        if protected_stage_deltas.insert(k.clone(), delta).is_some() {
            return Err(format!("protected_stage_deltas: duplicate key `{k}`"));
        }
    }

    let sm = expect_struct(req_field(m, "stats", ctx)?, "stats")?;
    deny_unknown_fields(
        sm,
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
        "stats",
    )?;
    let stats = ModHotReloadPlanDeltaPatchStats {
        strategy_changed: ron_bool(req_field(sm, "strategy_changed", "stats")?, "stats")?,
        checkpoint_policy_changed: ron_bool(
            req_field(sm, "checkpoint_policy_changed", "stats")?,
            "stats",
        )?,
        stages_added: ron_usize(req_field(sm, "stages_added", "stats")?, "stats")?,
        stages_updated: ron_usize(req_field(sm, "stages_updated", "stats")?, "stats")?,
        stages_removed: ron_usize(req_field(sm, "stages_removed", "stats")?, "stats")?,
        mount_edges_added: ron_usize(req_field(sm, "mount_edges_added", "stats")?, "stats")?,
        mount_edges_updated: ron_usize(req_field(sm, "mount_edges_updated", "stats")?, "stats")?,
        mount_edges_removed: ron_usize(req_field(sm, "mount_edges_removed", "stats")?, "stats")?,
        protected_mods_added: ron_usize(req_field(sm, "protected_mods_added", "stats")?, "stats")?,
        protected_mods_removed: ron_usize(
            req_field(sm, "protected_mods_removed", "stats")?,
            "stats",
        )?,
        protected_stages_added: ron_usize(
            req_field(sm, "protected_stages_added", "stats")?,
            "stats",
        )?,
        protected_stages_removed: ron_usize(
            req_field(sm, "protected_stages_removed", "stats")?,
            "stats",
        )?,
        total_changes: ron_usize(req_field(sm, "total_changes", "stats")?, "stats")?,
    };

    let am = expect_struct(req_field(m, "preflight_audit", ctx)?, "preflight_audit")?;
    deny_unknown_fields(am, &["verdict", "findings"], "preflight_audit")?;
    let verdict_ident = ron_ident(
        req_field(am, "verdict", "preflight_audit")?,
        "preflight_audit.verdict",
    )?;
    let verdict = ModHotReloadPlanDeltaPreflightVerdict::from_exact_str(verdict_ident)
        .ok_or_else(|| format!("unknown verdict `{verdict_ident}`"))?;
    let RonValue::List(finding_vals) = req_field(am, "findings", "preflight_audit")? else {
        return Err(String::from("preflight_audit.findings: expected list"));
    };
    let mut findings = Vec::with_capacity(finding_vals.len());
    for fv in finding_vals {
        let fm = expect_struct(fv, "audit_finding")?;
        deny_unknown_fields(
            fm,
            &["code", "severity", "target", "message"],
            "audit_finding",
        )?;
        let sev_ident = ron_ident(
            req_field(fm, "severity", "audit_finding")?,
            "audit_finding.severity",
        )?;
        let severity = ModHotReloadPlanDeltaAuditSeverity::from_exact_str(sev_ident)
            .ok_or_else(|| format!("unknown severity `{sev_ident}`"))?;
        findings.push(ModHotReloadPlanDeltaAuditFinding {
            code: ron_str(
                req_field(fm, "code", "audit_finding")?,
                "audit_finding.code",
            )?,
            severity,
            target: ron_str(
                req_field(fm, "target", "audit_finding")?,
                "audit_finding.target",
            )?,
            message: ron_str(
                req_field(fm, "message", "audit_finding")?,
                "audit_finding.message",
            )?,
        });
    }

    Ok(ModHotReloadPlanDeltaPatchSnapshot {
        schema_version: ron_u32(req_field(m, "schema_version", ctx)?, "schema_version")?,
        patch_id: ron_str(req_field(m, "patch_id", ctx)?, "patch_id")?,
        sequence: ron_u64(req_field(m, "sequence", ctx)?, "sequence")?,
        workspace_id: ron_str(req_field(m, "workspace_id", ctx)?, "workspace_id")?,
        plan_id: ron_str(req_field(m, "plan_id", ctx)?, "plan_id")?,
        base_revision: ron_u64(req_field(m, "base_revision", ctx)?, "base_revision")?,
        target_revision: ron_u64(req_field(m, "target_revision", ctx)?, "target_revision")?,
        base_snapshot_blake3_hex: ron_str(
            req_field(m, "base_snapshot_blake3_hex", ctx)?,
            "base_snapshot_blake3_hex",
        )?,
        target_snapshot_blake3_hex: ron_str(
            req_field(m, "target_snapshot_blake3_hex", ctx)?,
            "target_snapshot_blake3_hex",
        )?,
        prev_audit_hash: ron_opt_str(req_field(m, "prev_audit_hash", ctx)?, "prev_audit_hash")?,
        author: ron_str(req_field(m, "author", ctx)?, "author")?,
        reason: ron_str(req_field(m, "reason", ctx)?, "reason")?,
        protected_mod_ids: ron_string_set(
            req_field(m, "protected_mod_ids", ctx)?,
            "protected_mod_ids",
        )?,
        protected_stage_ids: ron_string_set(
            req_field(m, "protected_stage_ids", ctx)?,
            "protected_stage_ids",
        )?,
        strategy_delta,
        checkpoint_policy_delta,
        stage_deltas,
        mount_edge_deltas,
        protected_mod_deltas,
        protected_stage_deltas,
        approval_notes: ron_string_map(req_field(m, "approval_notes", ctx)?, "approval_notes")?,
        stats,
        preflight_audit: ModHotReloadPlanDeltaPreflightAudit { verdict, findings },
        content_blake3_hex: ron_str(
            req_field(m, "content_blake3_hex", ctx)?,
            "content_blake3_hex",
        )?,
        audit_hash: ron_str(req_field(m, "audit_hash", ctx)?, "audit_hash")?,
    })
}

/// 自动识别 RON 或 JSON 格式并解析基线快照。
pub fn parse_mod_hot_reload_plan_baseline_auto_str(
    input: &str,
) -> Result<ModHotReloadPlanBaselineSnapshot, String> {
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') {
        parse_baseline_from_json(trimmed)
    } else {
        parse_mod_hot_reload_plan_baseline_from_ron(input)
    }
}

fn json_req<'a>(
    obj: &'a BTreeMap<String, ParsedJson>,
    key: &str,
    ctx: &str,
) -> Result<&'a ParsedJson, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing JSON field `{key}`"))
}

fn json_str(v: &ParsedJson, ctx: &str) -> Result<String, String> {
    v.as_str()
        .map(ToOwned::to_owned)
        .map_err(|err| format!("{ctx}: expected JSON string ({err})"))
}

fn json_bool(v: &ParsedJson, ctx: &str) -> Result<bool, String> {
    v.as_bool()
        .map_err(|err| format!("{ctx}: expected JSON bool ({err})"))
}

fn json_u64(v: &ParsedJson, ctx: &str) -> Result<u64, String> {
    v.as_u64()
        .map_err(|err| format!("{ctx}: expected JSON u64 ({err})"))
}

fn json_u32(v: &ParsedJson, ctx: &str) -> Result<u32, String> {
    let n = json_u64(v, ctx)?;
    u32::try_from(n).map_err(|_| format!("{ctx}: value {n} exceeds u32::MAX"))
}

fn json_string_set(v: &ParsedJson, ctx: &str) -> Result<BTreeSet<String>, String> {
    let arr = v
        .as_array()
        .map_err(|err| format!("{ctx}: expected JSON array ({err})"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        set.insert(json_str(item, ctx)?);
    }
    Ok(set)
}

fn json_string_map(v: &ParsedJson, ctx: &str) -> Result<BTreeMap<String, String>, String> {
    let obj = v
        .as_object()
        .map_err(|err| format!("{ctx}: expected JSON object ({err})"))?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        map.insert(k.clone(), json_str(val, ctx)?);
    }
    Ok(map)
}

fn parse_baseline_from_json(input: &str) -> Result<ModHotReloadPlanBaselineSnapshot, String> {
    let parsed = ParsedJson::parse(input).map_err(|e| format!("invalid baseline JSON: {e}"))?;
    let obj = parsed
        .as_object()
        .map_err(|err| format!("baseline JSON root must be object ({err})"))?;
    let ctx = "baseline";
    let strategy_str = json_str(
        json_req(obj, "effective_strategy", ctx)?,
        "effective_strategy",
    )?;
    let effective_strategy = ModHotReloadPlanExecutionStrategy::from_exact_str(&strategy_str)
        .ok_or_else(|| format!("unknown effective_strategy `{strategy_str}`"))?;

    let stages_obj = json_req(obj, "stages", ctx)?
        .as_object()
        .map_err(|err| format!("baseline.stages must be object ({err})"))?;
    let mut stages = BTreeMap::new();
    for (sk, sv) in stages_obj {
        let so = sv
            .as_object()
            .map_err(|err| format!("stage `{sk}` must be object ({err})"))?;
        let phase_s = json_str(json_req(so, "phase", "stage")?, "stage.phase")?;
        let phase = ModHotReloadPlanStagePhase::from_exact_str(&phase_s)
            .ok_or_else(|| format!("unknown stage phase `{phase_s}`"))?;
        let st_s = json_str(json_req(so, "strategy", "stage")?, "stage.strategy")?;
        let strategy = ModHotReloadPlanExecutionStrategy::from_exact_str(&st_s)
            .ok_or_else(|| format!("unknown stage strategy `{st_s}`"))?;
        let steps_obj = json_req(so, "steps", "stage")?
            .as_object()
            .map_err(|err| format!("stage `{sk}`.steps must be object ({err})"))?;
        let mut steps = BTreeMap::new();
        for (stk, stv) in steps_obj {
            let sto = stv
                .as_object()
                .map_err(|err| format!("step `{stk}` must be object ({err})"))?;
            let kind_s = json_str(json_req(sto, "kind", "step")?, "step.kind")?;
            let kind = ModHotReloadPlanStepKind::from_exact_str(&kind_s)
                .ok_or_else(|| format!("unknown step kind `{kind_s}`"))?;
            let sst_s = json_str(json_req(sto, "strategy", "step")?, "step.strategy")?;
            let sst = ModHotReloadPlanExecutionStrategy::from_exact_str(&sst_s)
                .ok_or_else(|| format!("unknown step strategy `{sst_s}`"))?;
            steps.insert(
                stk.clone(),
                ModHotReloadPlanStepSpec {
                    step_id: json_str(json_req(sto, "step_id", "step")?, "step.step_id")?,
                    stage_id: json_str(json_req(sto, "stage_id", "step")?, "step.stage_id")?,
                    mod_id: json_str(json_req(sto, "mod_id", "step")?, "step.mod_id")?,
                    kind,
                    strategy: sst,
                    depends_on_steps: json_string_set(
                        json_req(sto, "depends_on_steps", "step")?,
                        "step.depends_on_steps",
                    )?,
                    asset_paths: json_string_set(
                        json_req(sto, "asset_paths", "step")?,
                        "step.asset_paths",
                    )?,
                    rollback_checkpoint_required: json_bool(
                        json_req(sto, "rollback_checkpoint_required", "step")?,
                        "step.rollback_checkpoint_required",
                    )?,
                    protected: json_bool(json_req(sto, "protected", "step")?, "step.protected")?,
                    tags: json_string_set(json_req(sto, "tags", "step")?, "step.tags")?,
                    metadata: json_string_map(json_req(sto, "metadata", "step")?, "step.metadata")?,
                },
            );
        }
        stages.insert(
            sk.clone(),
            ModHotReloadPlanStageSpec {
                stage_id: json_str(json_req(so, "stage_id", "stage")?, "stage.stage_id")?,
                phase,
                order_index: json_u32(json_req(so, "order_index", "stage")?, "stage.order_index")?,
                strategy,
                atomic_checkpoint_barrier: json_bool(
                    json_req(so, "atomic_checkpoint_barrier", "stage")?,
                    "stage.atomic_checkpoint_barrier",
                )?,
                protected: json_bool(json_req(so, "protected", "stage")?, "stage.protected")?,
                steps,
                tags: json_string_set(json_req(so, "tags", "stage")?, "stage.tags")?,
                metadata: json_string_map(json_req(so, "metadata", "stage")?, "stage.metadata")?,
            },
        );
    }

    let edges_obj = json_req(obj, "mount_edges", ctx)?
        .as_object()
        .map_err(|err| format!("baseline.mount_edges must be object ({err})"))?;
    let mut mount_edges = BTreeMap::new();
    for (ek, ev) in edges_obj {
        let eo = ev
            .as_object()
            .map_err(|err| format!("mount_edge `{ek}` must be object ({err})"))?;
        mount_edges.insert(
            ek.clone(),
            ModHotReloadPlanMountEdge {
                edge_id: json_str(json_req(eo, "edge_id", "edge")?, "edge.edge_id")?,
                source_mod_id: json_str(
                    json_req(eo, "source_mod_id", "edge")?,
                    "edge.source_mod_id",
                )?,
                target_mod_id: json_str(
                    json_req(eo, "target_mod_id", "edge")?,
                    "edge.target_mod_id",
                )?,
                mount_id: json_str(json_req(eo, "mount_id", "edge")?, "edge.mount_id")?,
                asset_path: json_str(json_req(eo, "asset_path", "edge")?, "edge.asset_path")?,
                hard_dependency: json_bool(
                    json_req(eo, "hard_dependency", "edge")?,
                    "edge.hard_dependency",
                )?,
            },
        );
    }

    let cpo = json_req(obj, "checkpoint_policy", ctx)?
        .as_object()
        .map_err(|err| format!("baseline.checkpoint_policy must be object ({err})"))?;
    let expected_cp = match json_req(cpo, "expected_checkpoint_digest_hex", "checkpoint_policy")? {
        ParsedJson::Null => None,
        other => Some(json_str(other, "expected_checkpoint_digest_hex")?),
    };
    let checkpoint_policy = ModHotReloadPlanCheckpointPolicy {
        require_atomic_checkpoint: json_bool(
            json_req(cpo, "require_atomic_checkpoint", "checkpoint_policy")?,
            "require_atomic_checkpoint",
        )?,
        baseline_load_plan_digest_hex: json_str(
            json_req(cpo, "baseline_load_plan_digest_hex", "checkpoint_policy")?,
            "baseline_load_plan_digest_hex",
        )?,
        baseline_overlay_digest_hex: json_str(
            json_req(cpo, "baseline_overlay_digest_hex", "checkpoint_policy")?,
            "baseline_overlay_digest_hex",
        )?,
        expected_checkpoint_digest_hex: expected_cp,
        guarded_mod_ids: json_string_set(
            json_req(cpo, "guarded_mod_ids", "checkpoint_policy")?,
            "guarded_mod_ids",
        )?,
        rollback_asset_digests: json_string_map(
            json_req(cpo, "rollback_asset_digests", "checkpoint_policy")?,
            "rollback_asset_digests",
        )?,
    };

    Ok(ModHotReloadPlanBaselineSnapshot {
        workspace_id: json_str(json_req(obj, "workspace_id", ctx)?, "workspace_id")?,
        plan_id: json_str(json_req(obj, "plan_id", ctx)?, "plan_id")?,
        revision: json_u64(json_req(obj, "revision", ctx)?, "revision")?,
        effective_strategy,
        stages,
        mount_edges,
        checkpoint_policy,
        protected_mod_ids: json_string_set(
            json_req(obj, "protected_mod_ids", ctx)?,
            "protected_mod_ids",
        )?,
        protected_stage_ids: json_string_set(
            json_req(obj, "protected_stage_ids", ctx)?,
            "protected_stage_ids",
        )?,
    })
}

// ============================================================================
// CLI Output Formats, Options & Report Structs
// ============================================================================

/// 输出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchStoreOutputFormat {
    Text,
    Json,
    Ron,
}

impl ModHotReloadPlanDeltaPatchStoreOutputFormat {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            "ron" => Ok(Self::Ron),
            other => Err(format!(
                "unsupported output format `{other}` (expected text|json|ron)"
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Ron => "ron",
        }
    }
}

/// 单个存储文件完整性状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModHotReloadPlanDeltaPatchStoreIntegrityStatus {
    Valid,
    Missing,
    Corrupted,
    DigestMismatch,
    AuditChainBroken,
    SchemaInvalid,
}

impl ModHotReloadPlanDeltaPatchStoreIntegrityStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Missing => "missing",
            Self::Corrupted => "corrupted",
            Self::DigestMismatch => "digest_mismatch",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::SchemaInvalid => "schema_invalid",
        }
    }
}

/// 单个文件检查明细。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreFileCheck {
    pub role: String,
    pub path: String,
    pub sequence: Option<u64>,
    pub patch_id: Option<String>,
    pub status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus,
    pub content_blake3_hex: Option<String>,
    pub audit_hash: Option<String>,
    pub message: String,
}

/// `inspect` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreInspectOptions {
    pub store_dir: PathBuf,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `inspect` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreInspectReport {
    pub store_dir: String,
    pub active_status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus,
    pub active_summary: Option<ModHotReloadPlanDeltaPatchSummary>,
    pub backup_exists: bool,
    pub history_count: usize,
    pub history_sequences: Vec<u64>,
    pub quarantine_files: Vec<String>,
    pub temp_files: Vec<String>,
    pub audit_chain_valid: bool,
    pub audit_chain_issues: Vec<String>,
}

/// `verify` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreVerifyOptions {
    pub store_dir: PathBuf,
    pub strict: bool,
    pub target_seq: Option<u64>,
    pub check_audit_chain: bool,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `verify` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreVerifyReport {
    pub store_dir: String,
    pub passed: bool,
    pub strict: bool,
    pub checked_files: Vec<ModHotReloadPlanDeltaPatchStoreFileCheck>,
    pub audit_chain_valid: bool,
    pub issues: Vec<String>,
}

/// Diff 变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModHotReloadPlanDeltaPatchDiffKind {
    Added,
    Updated,
    Removed,
}

impl ModHotReloadPlanDeltaPatchDiffKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Updated => "Updated",
            Self::Removed => "Removed",
        }
    }
}

/// Diff 条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModHotReloadPlanDeltaPatchDiffEntry {
    pub category: String,
    pub target: String,
    pub kind: ModHotReloadPlanDeltaPatchDiffKind,
    pub protected_impact: bool,
    pub detail: String,
}

/// `diff` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreDiffOptions {
    pub store_dir: PathBuf,
    pub from_seq: u64,
    pub to_seq: u64,
    pub fail_on_change: bool,
    pub fail_on_removed: bool,
    pub fail_on_protected_change: bool,
    pub fail_on_strategy_change: bool,
    pub fail_on_checkpoint_policy_change: bool,
    pub fail_on_audit_regression: bool,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `diff` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreDiffReport {
    pub store_dir: String,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub diff_blake3_hex: String,
    pub entries: Vec<ModHotReloadPlanDeltaPatchDiffEntry>,
    pub audit_regression: bool,
    pub gate_violations: Vec<String>,
    pub passed: bool,
}

/// `audit` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreAuditOptions {
    pub store_dir: PathBuf,
    pub target_seq: Option<u64>,
    pub baseline_path: Option<PathBuf>,
    pub fail_on_blocked: bool,
    pub fail_on_warnings: bool,
    pub require_clean: bool,
    pub disallow_cold_restart_downgrade: bool,
    pub disallow_atomic_checkpoint_downgrade: bool,
    pub disallow_protected_mod_change: bool,
    pub disallow_protected_stage_change: bool,
    pub max_findings: Option<usize>,
    pub approval: ModHotReloadPlanDeltaApprovalOptions,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `audit` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreAuditReport {
    pub store_dir: String,
    pub sequence: u64,
    pub patch_id: String,
    pub verdict: ModHotReloadPlanDeltaPreflightVerdict,
    pub findings: Vec<ModHotReloadPlanDeltaAuditFinding>,
    pub dag_valid: bool,
    pub approval_satisfied: bool,
    pub gate_violations: Vec<String>,
    pub passed: bool,
}

/// `replay` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreReplayOptions {
    pub store_dir: PathBuf,
    pub baseline_path: Option<PathBuf>,
    pub approval: ModHotReloadPlanDeltaApprovalOptions,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `replay` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreReplayReport {
    pub store_dir: String,
    pub replayed_sequences: Vec<u64>,
    pub baseline_applied: bool,
    pub final_revision: Option<u64>,
    pub final_baseline_blake3_hex: Option<String>,
    pub final_audit_hash: Option<String>,
    pub passed: bool,
    pub issues: Vec<String>,
}

/// `rollback` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreRollbackOptions {
    pub store_dir: PathBuf,
    pub target_seq: Option<u64>,
    pub target_patch_id: Option<String>,
    pub dry_run: bool,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `rollback` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreRollbackReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub previous_sequence: Option<u64>,
    pub target_sequence: u64,
    pub target_patch_id: String,
    pub target_audit_hash: String,
    pub applied: bool,
}

/// `quarantine` 选项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreQuarantineOptions {
    pub store_dir: PathBuf,
    pub recover: bool,
    pub prune: bool,
    pub clean_tmp: bool,
    pub dry_run: bool,
    pub max_history: usize,
    pub max_quarantine: usize,
    pub format: ModHotReloadPlanDeltaPatchStoreOutputFormat,
    pub out_path: Option<PathBuf>,
}

/// `quarantine` 报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModHotReloadPlanDeltaPatchStoreQuarantineReport {
    pub store_dir: String,
    pub dry_run: bool,
    pub quarantined_files: Vec<String>,
    pub recovered_active_from: Option<String>,
    pub cleaned_tmp_files: Vec<String>,
    pub pruned_history_files: Vec<String>,
    pub pruned_quarantine_files: Vec<String>,
}

// ============================================================================
// Internal Store Scanning & Integrity Helpers
// ============================================================================

fn collect_sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries = BTreeMap::new();
    let rd = fs::read_dir(dir)
        .map_err(|err| format!("failed to read directory `{}`: {err}", dir.display()))?;
    for entry in rd {
        let entry = entry
            .map_err(|err| format!("failed to iterate directory `{}`: {err}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.insert(name, entry.path());
    }
    Ok(entries.into_iter().collect())
}

fn load_and_verify_snapshot_file(
    path: &Path,
    role: &str,
    expected_seq: Option<u64>,
) -> (
    Option<ModHotReloadPlanDeltaPatchSnapshot>,
    ModHotReloadPlanDeltaPatchStoreFileCheck,
) {
    let display_path = normalize_display_path(path);
    if !path.is_file() {
        return (
            None,
            ModHotReloadPlanDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: expected_seq,
                patch_id: None,
                status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Missing,
                content_blake3_hex: None,
                audit_hash: None,
                message: String::from("file does not exist"),
            },
        );
    }
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            return (
                None,
                ModHotReloadPlanDeltaPatchStoreFileCheck {
                    role: role.to_owned(),
                    path: display_path,
                    sequence: expected_seq,
                    patch_id: None,
                    status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Corrupted,
                    content_blake3_hex: None,
                    audit_hash: None,
                    message: format!("failed to read UTF-8 file: {err}"),
                },
            );
        }
    };
    let snap = match parse_mod_hot_reload_plan_snapshot_from_ron(&raw) {
        Ok(s) => s,
        Err(err) => {
            return (
                None,
                ModHotReloadPlanDeltaPatchStoreFileCheck {
                    role: role.to_owned(),
                    path: display_path,
                    sequence: expected_seq,
                    patch_id: None,
                    status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Corrupted,
                    content_blake3_hex: None,
                    audit_hash: None,
                    message: format!("RON decode failed: {err}"),
                },
            );
        }
    };
    if let Some(exp) = expected_seq
        && snap.sequence != exp
    {
        return (
            Some(snap.clone()),
            ModHotReloadPlanDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: Some(snap.sequence),
                patch_id: Some(snap.patch_id),
                status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus::SchemaInvalid,
                content_blake3_hex: Some(snap.content_blake3_hex),
                audit_hash: Some(snap.audit_hash),
                message: format!(
                    "filename sequence {exp} does not match snapshot.sequence {}",
                    snap.sequence
                ),
            },
        );
    }
    if let Err(err) = snap.validate() {
        let status =
            if err.contains("blake3") || err.contains("audit_hash") || err.contains("stats") {
                ModHotReloadPlanDeltaPatchStoreIntegrityStatus::DigestMismatch
            } else {
                ModHotReloadPlanDeltaPatchStoreIntegrityStatus::SchemaInvalid
            };
        return (
            Some(snap.clone()),
            ModHotReloadPlanDeltaPatchStoreFileCheck {
                role: role.to_owned(),
                path: display_path,
                sequence: Some(snap.sequence),
                patch_id: Some(snap.patch_id),
                status,
                content_blake3_hex: Some(snap.content_blake3_hex),
                audit_hash: Some(snap.audit_hash),
                message: err,
            },
        );
    }
    let check = ModHotReloadPlanDeltaPatchStoreFileCheck {
        role: role.to_owned(),
        path: display_path,
        sequence: Some(snap.sequence),
        patch_id: Some(snap.patch_id.clone()),
        status: ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid,
        content_blake3_hex: Some(snap.content_blake3_hex.clone()),
        audit_hash: Some(snap.audit_hash.clone()),
        message: String::from("ok"),
    };
    (Some(snap), check)
}

fn verify_audit_chain(history: &BTreeMap<u64, ModHotReloadPlanDeltaPatchSnapshot>) -> Vec<String> {
    let mut issues = Vec::new();
    let mut prev: Option<&ModHotReloadPlanDeltaPatchSnapshot> = None;
    for (&seq, snap) in history {
        if let Some(p) = prev {
            if seq == p.sequence + 1 {
                if snap.prev_audit_hash.as_deref() != Some(p.audit_hash.as_str()) {
                    issues.push(format!(
                        "audit chain broken between seq {} and seq {}: expected prev_audit_hash {}, got {:?}",
                        p.sequence, seq, p.audit_hash, snap.prev_audit_hash
                    ));
                }
            } else {
                issues.push(format!(
                    "history sequence gap detected between seq {} and seq {}",
                    p.sequence, seq
                ));
            }
        } else if seq == 1 && snap.prev_audit_hash.is_some() {
            issues.push(format!(
                "genesis seq 1 must have prev_audit_hash = None, got {:?}",
                snap.prev_audit_hash
            ));
        }
        prev = Some(snap);
    }
    issues
}

fn load_history_map(
    store_dir: &Path,
) -> Result<BTreeMap<u64, (PathBuf, ModHotReloadPlanDeltaPatchSnapshot)>, String> {
    let history_dir = store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut map = BTreeMap::new();
    for (name, path) in collect_sorted_dir_entries(&history_dir)? {
        if let Some(seq) = parse_mod_hot_reload_plan_delta_patch_history_sequence(&name) {
            let (snap_opt, check) = load_and_verify_snapshot_file(&path, "history", Some(seq));
            if check.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
                return Err(format!(
                    "history file `{}` failed verification ({}): {}",
                    check.path,
                    check.status.as_str(),
                    check.message
                ));
            }
            if let Some(snap) = snap_opt {
                map.insert(seq, (path, snap));
            }
        }
    }
    Ok(map)
}

fn collect_temp_files(store_dir: &Path) -> Result<Vec<String>, String> {
    let mut temps = BTreeSet::new();
    for dir in [
        store_dir.to_path_buf(),
        store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME),
        store_dir.join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME),
    ] {
        for (name, path) in collect_sorted_dir_entries(&dir)? {
            if name.ends_with(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX) {
                temps.insert(normalize_display_path(&path));
            }
        }
    }
    Ok(temps.into_iter().collect())
}

// ============================================================================
// Core CLI Operations: inspect, verify, diff, audit, replay, rollback, quarantine
// ============================================================================

/// 执行 `inspect`。
pub fn inspect_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreInspectOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreInspectReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let active_path = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
    let (active_snap, active_check) = load_and_verify_snapshot_file(&active_path, "active", None);
    let backup_exists = backup_path_for_active(&active_path).is_file();

    let history_dir = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut history_sequences = Vec::new();
    let mut valid_history = BTreeMap::new();
    let mut audit_chain_issues = Vec::new();

    for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &err,
            opts.format,
        )
    })? {
        if let Some(seq) = parse_mod_hot_reload_plan_delta_patch_history_sequence(&name) {
            history_sequences.push(seq);
            let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq));
            if chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid
                && let Some(s) = snap_opt
            {
                valid_history.insert(seq, s);
            } else {
                audit_chain_issues.push(format!(
                    "history seq {seq} invalid ({}): {}",
                    chk.status.as_str(),
                    chk.message
                ));
            }
        }
    }
    audit_chain_issues.extend(verify_audit_chain(&valid_history));

    let quarantine_dir = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let quarantine_files: Vec<String> = collect_sorted_dir_entries(&quarantine_dir)
        .map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?
        .into_iter()
        .map(|(name, _)| name)
        .collect();

    let temp_files = collect_temp_files(&opts.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "IO_ERROR",
            &err,
            opts.format,
        )
    })?;

    Ok(ModHotReloadPlanDeltaPatchStoreInspectReport {
        store_dir: normalize_display_path(&opts.store_dir),
        active_status: active_check.status,
        active_summary: active_snap.map(|s| s.summary()),
        backup_exists,
        history_count: history_sequences.len(),
        history_sequences,
        quarantine_files,
        temp_files,
        audit_chain_valid: audit_chain_issues.is_empty(),
        audit_chain_issues,
    })
}

/// 执行 `verify`。
pub fn verify_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreVerifyOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreVerifyReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }

    let mut checked_files = Vec::new();
    let mut issues = Vec::new();
    let mut valid_history = BTreeMap::new();

    if let Some(seq) = opts.target_seq {
        let path = opts
            .store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_hot_reload_plan_delta_patch_history_file_name(seq));
        let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq));
        if chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
            issues.push(format!(
                "history seq {seq} failed ({}): {}",
                chk.status.as_str(),
                chk.message
            ));
        } else if let Some(s) = snap_opt {
            valid_history.insert(seq, s);
        }
        checked_files.push(chk);
    } else {
        let active_path = opts
            .store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
        let (active_snap, active_chk) = load_and_verify_snapshot_file(&active_path, "active", None);
        if active_chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
            issues.push(format!(
                "active snapshot failed ({}): {}",
                active_chk.status.as_str(),
                active_chk.message
            ));
        }
        checked_files.push(active_chk);

        let history_dir = opts
            .store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
        for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })? {
            if let Some(seq) = parse_mod_hot_reload_plan_delta_patch_history_sequence(&name) {
                let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq));
                if chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
                    issues.push(format!(
                        "history seq {seq} failed ({}): {}",
                        chk.status.as_str(),
                        chk.message
                    ));
                } else if let Some(s) = snap_opt {
                    valid_history.insert(seq, s);
                }
                checked_files.push(chk);
            } else if opts.strict {
                issues.push(format!("unexpected file in history/: {name}"));
            }
        }

        if let Some(active) = &active_snap
            && let Some(hist) = valid_history.get(&active.sequence)
            && hist.audit_hash != active.audit_hash
        {
            issues.push(format!(
                "active snapshot audit_hash {} does not match history seq {} audit_hash {}",
                active.audit_hash, active.sequence, hist.audit_hash
            ));
        }

        if opts.strict {
            let temps = collect_temp_files(&opts.store_dir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            for t in temps {
                issues.push(format!("strict mode: lingering temp file `{t}`"));
            }
            let qdir = opts
                .store_dir
                .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME);
            for (name, _) in collect_sorted_dir_entries(&qdir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })? {
                issues.push(format!("strict mode: quarantined file present `{name}`"));
            }
        }
    }

    let mut audit_chain_valid = true;
    if opts.check_audit_chain && opts.target_seq.is_none() {
        let chain_issues = verify_audit_chain(&valid_history);
        if !chain_issues.is_empty() {
            audit_chain_valid = false;
            issues.extend(chain_issues);
        }
    }

    let report = ModHotReloadPlanDeltaPatchStoreVerifyReport {
        store_dir: normalize_display_path(&opts.store_dir),
        passed: issues.is_empty(),
        strict: opts.strict,
        checked_files,
        audit_chain_valid,
        issues,
    };
    Ok(report)
}

/// 计算两个快照之间的确定性结构化差异与域隔离 BLAKE3 摘要。
#[must_use]
pub fn compute_mod_hot_reload_plan_delta_patch_diff(
    from: &ModHotReloadPlanDeltaPatchSnapshot,
    to: &ModHotReloadPlanDeltaPatchSnapshot,
) -> (Vec<ModHotReloadPlanDeltaPatchDiffEntry>, String) {
    let mut entries = Vec::new();

    if from.strategy_delta != to.strategy_delta {
        let kind = match (&from.strategy_delta, &to.strategy_delta) {
            (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
            (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
            _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
        };
        let protected_impact = to.strategy_delta.as_ref().is_some_and(|sd| {
            sd.before.requires_cold_restart() && !sd.after.requires_cold_restart()
        });
        entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
            category: String::from("strategy_delta"),
            target: String::from("effective_strategy"),
            kind,
            protected_impact,
            detail: format!("{:?} -> {:?}", from.strategy_delta, to.strategy_delta),
        });
    }

    if from.checkpoint_policy_delta != to.checkpoint_policy_delta {
        let kind = match (&from.checkpoint_policy_delta, &to.checkpoint_policy_delta) {
            (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
            (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
            _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
        };
        let protected_impact = to.checkpoint_policy_delta.as_ref().is_some_and(|cp| {
            cp.before.require_atomic_checkpoint && !cp.after.require_atomic_checkpoint
        });
        entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
            category: String::from("checkpoint_policy_delta"),
            target: String::from("checkpoint_policy"),
            kind,
            protected_impact,
            detail: String::from("checkpoint_policy_delta changed"),
        });
    }

    let all_stages: BTreeSet<&str> = from
        .stage_deltas
        .keys()
        .chain(to.stage_deltas.keys())
        .map(String::as_str)
        .collect();
    for stage_id in all_stages {
        let a = from.stage_deltas.get(stage_id);
        let b = to.stage_deltas.get(stage_id);
        if a != b {
            let kind = match (a, b) {
                (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
                (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
                _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
            };
            let protected_impact = from.protected_stage_ids.contains(stage_id)
                || to.protected_stage_ids.contains(stage_id)
                || a.and_then(|d| d.before.as_ref())
                    .is_some_and(|s| s.protected)
                || b.and_then(|d| d.before.as_ref())
                    .is_some_and(|s| s.protected);
            entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                category: String::from("stage_deltas"),
                target: stage_id.to_owned(),
                kind,
                protected_impact,
                detail: format!(
                    "{} -> {}",
                    a.map_or("None", |d| d.kind.as_str()),
                    b.map_or("None", |d| d.kind.as_str())
                ),
            });
        }
    }

    let all_edges: BTreeSet<&str> = from
        .mount_edge_deltas
        .keys()
        .chain(to.mount_edge_deltas.keys())
        .map(String::as_str)
        .collect();
    for edge_id in all_edges {
        let a = from.mount_edge_deltas.get(edge_id);
        let b = to.mount_edge_deltas.get(edge_id);
        if a != b {
            let kind = match (a, b) {
                (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
                (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
                _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
            };
            entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                category: String::from("mount_edge_deltas"),
                target: edge_id.to_owned(),
                kind,
                protected_impact: false,
                detail: format!(
                    "{} -> {}",
                    a.map_or("None", |d| d.kind.as_str()),
                    b.map_or("None", |d| d.kind.as_str())
                ),
            });
        }
    }

    let all_pm: BTreeSet<&str> = from
        .protected_mod_deltas
        .keys()
        .chain(to.protected_mod_deltas.keys())
        .map(String::as_str)
        .collect();
    for mod_id in all_pm {
        let a = from.protected_mod_deltas.get(mod_id);
        let b = to.protected_mod_deltas.get(mod_id);
        if a != b {
            let kind = match (a, b) {
                (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
                (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
                _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
            };
            entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                category: String::from("protected_mod_deltas"),
                target: mod_id.to_owned(),
                kind,
                protected_impact: true,
                detail: format!(
                    "{} -> {}",
                    a.map_or("None", |d| d.kind.as_str()),
                    b.map_or("None", |d| d.kind.as_str())
                ),
            });
        }
    }

    let all_ps: BTreeSet<&str> = from
        .protected_stage_deltas
        .keys()
        .chain(to.protected_stage_deltas.keys())
        .map(String::as_str)
        .collect();
    for stage_id in all_ps {
        let a = from.protected_stage_deltas.get(stage_id);
        let b = to.protected_stage_deltas.get(stage_id);
        if a != b {
            let kind = match (a, b) {
                (None, Some(_)) => ModHotReloadPlanDeltaPatchDiffKind::Added,
                (Some(_), None) => ModHotReloadPlanDeltaPatchDiffKind::Removed,
                _ => ModHotReloadPlanDeltaPatchDiffKind::Updated,
            };
            entries.push(ModHotReloadPlanDeltaPatchDiffEntry {
                category: String::from("protected_stage_deltas"),
                target: stage_id.to_owned(),
                kind,
                protected_impact: true,
                detail: format!(
                    "{} -> {}",
                    a.map_or("None", |d| d.kind.as_str()),
                    b.map_or("None", |d| d.kind.as_str())
                ),
            });
        }
    }

    entries.sort();
    let mut payload = String::new();
    let _ = writeln!(payload, "from={}:{}", from.sequence, from.audit_hash);
    let _ = writeln!(payload, "to={}:{}", to.sequence, to.audit_hash);
    for e in &entries {
        let _ = writeln!(
            payload,
            "{}|{}|{}|{}|{}",
            e.category,
            e.target,
            e.kind.as_str(),
            e.protected_impact,
            e.detail
        );
    }
    let digest = compute_domain_digest_hex(
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
        payload.as_bytes(),
    );
    (entries, digest)
}

/// 执行 `diff`。
pub fn diff_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreDiffOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreDiffReport, HubError> {
    let from_path = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_hot_reload_plan_delta_patch_history_file_name(
            opts.from_seq,
        ));
    let to_path = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
        .join(mod_hot_reload_plan_delta_patch_history_file_name(
            opts.to_seq,
        ));

    let (from_opt, from_chk) =
        load_and_verify_snapshot_file(&from_path, "from", Some(opts.from_seq));
    if from_chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Missing {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SEQUENCE_NOT_FOUND",
            &format!("from sequence {} not found", opts.from_seq),
            opts.format,
        ));
    }
    if from_chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            &format!(
                "from sequence {} invalid: {}",
                opts.from_seq, from_chk.message
            ),
            opts.format,
        ));
    }

    let (to_opt, to_chk) = load_and_verify_snapshot_file(&to_path, "to", Some(opts.to_seq));
    if to_chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Missing {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SEQUENCE_NOT_FOUND",
            &format!("to sequence {} not found", opts.to_seq),
            opts.format,
        ));
    }
    if to_chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            &format!("to sequence {} invalid: {}", opts.to_seq, to_chk.message),
            opts.format,
        ));
    }

    let (Some(from_snap), Some(to_snap)) = (from_opt, to_opt) else {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            "failed to load verified diff snapshots",
            opts.format,
        ));
    };

    let (entries, diff_blake3_hex) =
        compute_mod_hot_reload_plan_delta_patch_diff(&from_snap, &to_snap);
    let audit_regression = to_snap.preflight_audit.verdict.severity_rank()
        > from_snap.preflight_audit.verdict.severity_rank();

    let mut gate_violations = Vec::new();
    if opts.fail_on_change && !entries.is_empty() {
        gate_violations.push(format!(
            "FAIL_ON_CHANGE: {} diff entries detected",
            entries.len()
        ));
    }
    if opts.fail_on_removed
        && entries
            .iter()
            .any(|e| e.kind == ModHotReloadPlanDeltaPatchDiffKind::Removed)
    {
        gate_violations.push(String::from("FAIL_ON_REMOVED: removed entries detected"));
    }
    if opts.fail_on_protected_change && entries.iter().any(|e| e.protected_impact) {
        gate_violations.push(String::from(
            "FAIL_ON_PROTECTED_CHANGE: protected mod/stage/policy impact detected",
        ));
    }
    if opts.fail_on_strategy_change && entries.iter().any(|e| e.category == "strategy_delta") {
        gate_violations.push(String::from(
            "FAIL_ON_STRATEGY_CHANGE: strategy_delta changed between snapshots",
        ));
    }
    if opts.fail_on_checkpoint_policy_change
        && entries
            .iter()
            .any(|e| e.category == "checkpoint_policy_delta")
    {
        gate_violations.push(String::from(
            "FAIL_ON_CHECKPOINT_POLICY_CHANGE: checkpoint_policy_delta changed between snapshots",
        ));
    }
    if opts.fail_on_audit_regression && audit_regression {
        gate_violations.push(format!(
            "FAIL_ON_AUDIT_REGRESSION: verdict regressed {} -> {}",
            from_snap.preflight_audit.verdict.as_str(),
            to_snap.preflight_audit.verdict.as_str()
        ));
    }

    Ok(ModHotReloadPlanDeltaPatchStoreDiffReport {
        store_dir: normalize_display_path(&opts.store_dir),
        from_sequence: opts.from_seq,
        to_sequence: opts.to_seq,
        from_patch_id: from_snap.patch_id,
        to_patch_id: to_snap.patch_id,
        diff_blake3_hex,
        entries,
        audit_regression,
        passed: gate_violations.is_empty(),
        gate_violations,
    })
}

/// 检查补丁内阶段步骤依赖图（与可选基线合并）是否存在 DAG 环或悬空依赖。
fn check_snapshot_step_dag(
    snap: &ModHotReloadPlanDeltaPatchSnapshot,
    baseline: Option<&ModHotReloadPlanBaselineSnapshot>,
) -> Result<(), StepDagError> {
    let mut deps_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    if let Some(base) = baseline {
        for (stage_id, stage) in &base.stages {
            if let Some(delta) = snap.stage_deltas.get(stage_id) {
                if let Some(after) = &delta.after {
                    for (step_id, step) in &after.steps {
                        deps_map.insert(step_id.clone(), step.depends_on_steps.clone());
                    }
                }
            } else {
                for (step_id, step) in &stage.steps {
                    deps_map.insert(step_id.clone(), step.depends_on_steps.clone());
                }
            }
        }
        for (stage_id, delta) in &snap.stage_deltas {
            if !base.stages.contains_key(stage_id)
                && let Some(after) = &delta.after
            {
                for (step_id, step) in &after.steps {
                    deps_map.insert(step_id.clone(), step.depends_on_steps.clone());
                }
            }
        }
        validate_step_dependency_graph(&deps_map)
    } else {
        // Without a baseline, check all `after` stages in the patch together for cycles;
        // also flag dangling dependencies when all stages are self-contained (`Add`-only or explicit steps).
        let mut all_after_steps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut has_only_adds = !snap.stage_deltas.is_empty();
        for delta in snap.stage_deltas.values() {
            if delta.kind != ModHotReloadPlanDeltaOpKind::Add {
                has_only_adds = false;
            }
            if let Some(after) = &delta.after {
                for (step_id, step) in &after.steps {
                    all_after_steps.insert(step_id.clone(), step.depends_on_steps.clone());
                }
            }
        }
        if has_only_adds {
            validate_step_dependency_graph(&all_after_steps)
        } else {
            // Filter external deps to check internal cycles among present steps
            let filtered: BTreeMap<String, BTreeSet<String>> = all_after_steps
                .iter()
                .map(|(k, deps)| {
                    let internal = deps
                        .iter()
                        .filter(|d| all_after_steps.contains_key(*d))
                        .cloned()
                        .collect();
                    (k.clone(), internal)
                })
                .collect();
            validate_step_dependency_graph(&filtered)
        }
    }
}

/// 执行 `audit`。
pub fn audit_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreAuditOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreAuditReport, HubError> {
    let target_path = match opts.target_seq {
        Some(seq) => opts
            .store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME)
            .join(mod_hot_reload_plan_delta_patch_history_file_name(seq)),
        None => opts
            .store_dir
            .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME),
    };
    let (snap_opt, chk) =
        load_and_verify_snapshot_file(&target_path, "audit_target", opts.target_seq);
    if chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Missing {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "SNAPSHOT_NOT_FOUND",
            &format!("target snapshot `{}` not found", chk.path),
            opts.format,
        ));
    }
    if chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            &format!(
                "target snapshot invalid ({}): {}",
                chk.status.as_str(),
                chk.message
            ),
            opts.format,
        ));
    }
    let Some(snap) = snap_opt else {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "SNAPSHOT_VERIFY_FAILED",
            "failed to load target snapshot",
            opts.format,
        ));
    };

    let baseline = match &opts.baseline_path {
        Some(bp) => {
            let raw = fs::read_to_string(bp).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BASELINE_READ_ERROR",
                    &format!("failed to read baseline `{}`: {err}", bp.display()),
                    opts.format,
                )
            })?;
            let b = parse_mod_hot_reload_plan_baseline_auto_str(&raw).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BASELINE_PARSE_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            Some(b)
        }
        None => None,
    };

    let recomputed = compute_preflight_audit(
        &snap.protected_mod_ids,
        &snap.protected_stage_ids,
        snap.strategy_delta.as_ref(),
        snap.checkpoint_policy_delta.as_ref(),
        &snap.stage_deltas,
        &snap.protected_mod_deltas,
        &snap.protected_stage_deltas,
    );

    let mut gate_violations = Vec::new();

    // DAG validation
    let mut dag_valid = true;
    if let Some(base) = &baseline
        && let Err(err) = base.validate()
        && (err.starts_with("DAG_CYCLE:") || err.starts_with("DAG_DANGLING_DEPENDENCY:"))
    {
        dag_valid = false;
        gate_violations.push(err);
    }
    if let Err(dag_err) = check_snapshot_step_dag(&snap, baseline.as_ref()) {
        dag_valid = false;
        gate_violations.push(dag_err.to_message());
    }

    // Protected & approval token gate
    let approval_satisfied = match snap.check_protected_approval(&opts.approval) {
        Ok(()) => true,
        Err((code, target, reason)) => {
            gate_violations.push(format!("{code} ({target}): {reason}"));
            false
        }
    };

    if opts.fail_on_blocked && recomputed.verdict == ModHotReloadPlanDeltaPreflightVerdict::Blocked
    {
        gate_violations.push(String::from(
            "FAIL_ON_BLOCKED: preflight verdict is Blocked",
        ));
    }
    if opts.fail_on_warnings
        && matches!(
            recomputed.verdict,
            ModHotReloadPlanDeltaPreflightVerdict::Warning
                | ModHotReloadPlanDeltaPreflightVerdict::Blocked
        )
    {
        gate_violations.push(format!(
            "FAIL_ON_WARNINGS: preflight verdict is {}",
            recomputed.verdict.as_str()
        ));
    }
    if opts.require_clean && !recomputed.findings.is_empty() {
        gate_violations.push(format!(
            "REQUIRE_CLEAN: {} preflight findings present",
            recomputed.findings.len()
        ));
    }
    if opts.disallow_cold_restart_downgrade
        && recomputed
            .findings
            .iter()
            .any(|f| f.code.contains("COLD_RESTART_DOWNGRADE"))
    {
        gate_violations.push(String::from(
            "DISALLOW_COLD_RESTART_DOWNGRADE: ColdRestartRequired downgrade detected",
        ));
    }
    if opts.disallow_atomic_checkpoint_downgrade
        && recomputed
            .findings
            .iter()
            .any(|f| f.code == "ATOMIC_CHECKPOINT_DOWNGRADE_REQUIRES_APPROVAL")
    {
        gate_violations.push(String::from(
            "DISALLOW_ATOMIC_CHECKPOINT_DOWNGRADE: disabling require_atomic_checkpoint detected",
        ));
    }
    if opts.disallow_protected_mod_change
        && recomputed
            .findings
            .iter()
            .any(|f| f.code.contains("PROTECTED_MOD"))
    {
        gate_violations.push(String::from(
            "DISALLOW_PROTECTED_MOD_CHANGE: protected mod mutation detected",
        ));
    }
    if opts.disallow_protected_stage_change
        && recomputed
            .findings
            .iter()
            .any(|f| f.code.contains("PROTECTED_STAGE"))
    {
        gate_violations.push(String::from(
            "DISALLOW_PROTECTED_STAGE_CHANGE: protected stage mutation detected",
        ));
    }
    if let Some(max_f) = opts.max_findings
        && recomputed.findings.len() > max_f
    {
        gate_violations.push(format!(
            "MAX_FINDINGS_EXCEEDED: {} > {max_f}",
            recomputed.findings.len()
        ));
    }

    Ok(ModHotReloadPlanDeltaPatchStoreAuditReport {
        store_dir: normalize_display_path(&opts.store_dir),
        sequence: snap.sequence,
        patch_id: snap.patch_id,
        verdict: recomputed.verdict,
        findings: recomputed.findings,
        dag_valid,
        approval_satisfied,
        passed: gate_violations.is_empty(),
        gate_violations,
    })
}

/// 执行 `replay`。
pub fn replay_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreReplayOptions,
) -> Result<(ModHotReloadPlanDeltaPatchStoreReplayReport, u8), HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    let history = load_history_map(&opts.store_dir).map_err(|err| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
            "HISTORY_VERIFY_FAILED",
            &err,
            opts.format,
        )
    })?;
    if history.is_empty() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "EMPTY_HISTORY",
            "no history snapshots available to replay",
            opts.format,
        ));
    }

    let snap_map: BTreeMap<u64, ModHotReloadPlanDeltaPatchSnapshot> = history
        .iter()
        .map(|(&seq, (_, s))| (seq, s.clone()))
        .collect();
    let chain_issues = verify_audit_chain(&snap_map);
    if !chain_issues.is_empty() {
        let report = ModHotReloadPlanDeltaPatchStoreReplayReport {
            store_dir: normalize_display_path(&opts.store_dir),
            replayed_sequences: snap_map.keys().copied().collect(),
            baseline_applied: false,
            final_revision: None,
            final_baseline_blake3_hex: None,
            final_audit_hash: None,
            passed: false,
            issues: chain_issues,
        };
        return Ok((
            report,
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
        ));
    }

    let mut current_baseline = match &opts.baseline_path {
        Some(bp) => {
            let raw = fs::read_to_string(bp).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BASELINE_READ_ERROR",
                    &format!("failed to read baseline `{}`: {err}", bp.display()),
                    opts.format,
                )
            })?;
            let b = parse_mod_hot_reload_plan_baseline_auto_str(&raw).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "BASELINE_PARSE_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            Some(b)
        }
        None => None,
    };

    let mut replayed_sequences = Vec::new();
    let mut final_audit_hash = None;
    let baseline_applied = current_baseline.is_some();

    for (&seq, snap) in &snap_map {
        if let Some(base) = current_baseline.take() {
            match snap.apply_to_baseline(&base, &opts.approval) {
                Ok(next) => {
                    current_baseline = Some(next);
                }
                Err(err) => {
                    let exit_code = match err {
                        ModHotReloadPlanApplyError::PolicyViolation { .. } => {
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
                        }
                        ModHotReloadPlanApplyError::Integrity(_)
                        | ModHotReloadPlanApplyError::Conflict(_) => {
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED
                        }
                    };
                    let report = ModHotReloadPlanDeltaPatchStoreReplayReport {
                        store_dir: normalize_display_path(&opts.store_dir),
                        replayed_sequences,
                        baseline_applied,
                        final_revision: None,
                        final_baseline_blake3_hex: None,
                        final_audit_hash,
                        passed: false,
                        issues: vec![format!("seq {seq} apply failed: {}", err.message())],
                    };
                    return Ok((report, exit_code));
                }
            }
        } else if let Err((code, target, reason)) = snap.check_protected_approval(&opts.approval) {
            let report = ModHotReloadPlanDeltaPatchStoreReplayReport {
                store_dir: normalize_display_path(&opts.store_dir),
                replayed_sequences,
                baseline_applied: false,
                final_revision: None,
                final_baseline_blake3_hex: None,
                final_audit_hash,
                passed: false,
                issues: vec![format!(
                    "seq {seq} policy blocked: {code} ({target}): {reason}"
                )],
            };
            return Ok((
                report,
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
            ));
        }
        replayed_sequences.push(seq);
        final_audit_hash = Some(snap.audit_hash.clone());
    }

    let (final_revision, final_baseline_blake3_hex) = match &current_baseline {
        Some(b) => {
            let d = b.compute_digest_hex().map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "BASELINE_DIGEST_ERROR",
                    &err,
                    opts.format,
                )
            })?;
            (Some(b.revision), Some(d))
        }
        None => (None, None),
    };

    Ok((
        ModHotReloadPlanDeltaPatchStoreReplayReport {
            store_dir: normalize_display_path(&opts.store_dir),
            replayed_sequences,
            baseline_applied,
            final_revision,
            final_baseline_blake3_hex,
            final_audit_hash,
            passed: true,
            issues: Vec::new(),
        },
        EXIT_OK,
    ))
}

/// 执行 `rollback`。
pub fn rollback_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreRollbackOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreRollbackReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    if opts.target_seq.is_none() && opts.target_patch_id.is_none() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_ROLLBACK_TARGET",
            "rollback requires either --seq <n> or --patch-id <id>",
            opts.format,
        ));
    }

    let active_path = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);
    let (active_snap, _) = load_and_verify_snapshot_file(&active_path, "active", None);
    let previous_sequence = active_snap.as_ref().map(|s| s.sequence);

    let history_dir = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
    let mut matched: Option<ModHotReloadPlanDeltaPatchSnapshot> = None;

    if let Some(seq) = opts.target_seq {
        let p = history_dir.join(mod_hot_reload_plan_delta_patch_history_file_name(seq));
        let (snap_opt, chk) = load_and_verify_snapshot_file(&p, "rollback_target", Some(seq));
        if chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Missing {
            return Err(make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "ROLLBACK_TARGET_NOT_FOUND",
                &format!("history sequence {seq} not found"),
                opts.format,
            ));
        }
        if chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
            return Err(make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
                "ROLLBACK_TARGET_CORRUPTED",
                &format!(
                    "history sequence {seq} failed verification: {}",
                    chk.message
                ),
                opts.format,
            ));
        }
        matched = snap_opt;
    } else if let Some(pid) = &opts.target_patch_id {
        for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })? {
            if let Some(seq) = parse_mod_hot_reload_plan_delta_patch_history_sequence(&name) {
                let (snap_opt, chk) = load_and_verify_snapshot_file(&path, "history", Some(seq));
                if chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid
                    && let Some(s) = snap_opt
                    && s.patch_id == *pid
                {
                    matched = Some(s);
                    break;
                }
            }
        }
    }

    let Some(target) = matched else {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "ROLLBACK_TARGET_NOT_FOUND",
            "no verified history snapshot matched rollback target",
            opts.format,
        ));
    };

    if !opts.dry_run {
        let encoded =
            serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(&target).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "SERIALIZE_ERROR",
                    &err,
                    opts.format,
                )
            })?;
        if active_path.is_file()
            && let Ok(prev) = fs::read_to_string(&active_path)
        {
            let bak_path = backup_path_for_active(&active_path);
            write_mod_hot_reload_plan_delta_patch_atomic_lf(&bak_path, &prev).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?;
        }
        write_mod_hot_reload_plan_delta_patch_atomic_lf(&active_path, &encoded).map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?;
    }

    Ok(ModHotReloadPlanDeltaPatchStoreRollbackReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        previous_sequence,
        target_sequence: target.sequence,
        target_patch_id: target.patch_id,
        target_audit_hash: target.audit_hash,
        applied: !opts.dry_run,
    })
}

/// 执行 `quarantine`（隔离损坏文件、恢复 active、清理 `.tmp`、有界裁剪 history/quarantine）。
pub fn quarantine_mod_hot_reload_plan_delta_patch_store_cli(
    opts: &ModHotReloadPlanDeltaPatchStoreQuarantineOptions,
) -> Result<ModHotReloadPlanDeltaPatchStoreQuarantineReport, HubError> {
    if !opts.store_dir.is_dir() {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "STORE_DIR_NOT_FOUND",
            &format!(
                "store directory `{}` does not exist",
                opts.store_dir.display()
            ),
            opts.format,
        ));
    }
    if opts.max_history == 0 || opts.max_history > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT
    {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_LIMIT",
            &format!("max_history must be 1..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_HISTORY_LIMIT}"),
            opts.format,
        ));
    }
    if opts.max_quarantine == 0
        || opts.max_quarantine > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT
    {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_LIMIT",
            &format!(
                "max_quarantine must be 1..={MOD_HOT_RELOAD_PLAN_DELTA_PATCH_MAX_QUARANTINE_LIMIT}"
            ),
            opts.format,
        ));
    }

    let quarantine_dir = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_DIR_NAME);
    let history_dir = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_HISTORY_DIR_NAME);
    let active_path = opts
        .store_dir
        .join(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME);

    let mut quarantined_files = Vec::new();
    let mut recovered_active_from = None;
    let mut cleaned_tmp_files = Vec::new();
    let mut pruned_history_files = Vec::new();
    let mut pruned_quarantine_files = Vec::new();

    if opts.recover {
        if !opts.dry_run {
            fs::create_dir_all(&quarantine_dir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &format!("failed to create quarantine dir: {err}"),
                    opts.format,
                )
            })?;
        }
        let (_, active_chk) = load_and_verify_snapshot_file(&active_path, "active", None);
        if active_chk.status != ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid {
            if active_path.is_file() {
                let qname = format!(
                    "{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_ACTIVE_FILE_NAME}{MOD_HOT_RELOAD_PLAN_DELTA_PATCH_QUARANTINE_SUFFIX}"
                );
                let qpath = quarantine_dir.join(&qname);
                if !opts.dry_run {
                    fs::rename(&active_path, &qpath).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!("failed to quarantine active file: {err}"),
                            opts.format,
                        )
                    })?;
                }
                quarantined_files.push(qname);
            }

            // Try .bak first, then newest valid history
            let bak_path = backup_path_for_active(&active_path);
            let (bak_snap, bak_chk) = load_and_verify_snapshot_file(&bak_path, "backup", None);
            if bak_chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid
                && let Some(snap) = bak_snap
            {
                if !opts.dry_run {
                    let encoded = serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(&snap)
                        .map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "SERIALIZE_ERROR",
                                &err,
                                opts.format,
                            )
                        })?;
                    write_mod_hot_reload_plan_delta_patch_atomic_lf(&active_path, &encoded)
                        .map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "IO_ERROR",
                                &err,
                                opts.format,
                            )
                        })?;
                }
                recovered_active_from = Some(String::from("backup"));
            } else {
                let mut newest_valid: Option<(u64, ModHotReloadPlanDeltaPatchSnapshot)> = None;
                for (name, path) in collect_sorted_dir_entries(&history_dir).map_err(|err| {
                    make_hub_error(
                        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                        "IO_ERROR",
                        &err,
                        opts.format,
                    )
                })? {
                    if let Some(seq) = parse_mod_hot_reload_plan_delta_patch_history_sequence(&name)
                    {
                        let (snap_opt, chk) =
                            load_and_verify_snapshot_file(&path, "history", Some(seq));
                        if chk.status == ModHotReloadPlanDeltaPatchStoreIntegrityStatus::Valid
                            && let Some(s) = snap_opt
                        {
                            newest_valid = Some((seq, s));
                        }
                    }
                }
                if let Some((seq, snap)) = newest_valid {
                    if !opts.dry_run {
                        let encoded =
                            serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(&snap)
                                .map_err(|err| {
                                    make_hub_error(
                                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "SERIALIZE_ERROR",
                                &err,
                                opts.format,
                            )
                                })?;
                        write_mod_hot_reload_plan_delta_patch_atomic_lf(&active_path, &encoded)
                            .map_err(|err| {
                                make_hub_error(
                                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                    "IO_ERROR",
                                    &err,
                                    opts.format,
                                )
                            })?;
                    }
                    recovered_active_from = Some(format!("history:seq_{seq:020}"));
                }
            }
        }
    }

    if opts.clean_tmp {
        for dir in [
            opts.store_dir.clone(),
            history_dir.clone(),
            quarantine_dir.clone(),
        ] {
            for (name, path) in collect_sorted_dir_entries(&dir).map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })? {
                if name.ends_with(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_TEMP_SUFFIX) {
                    if !opts.dry_run {
                        fs::remove_file(&path).map_err(|err| {
                            make_hub_error(
                                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                                "IO_ERROR",
                                &format!("failed to remove temp file `{}`: {err}", path.display()),
                                opts.format,
                            )
                        })?;
                    }
                    cleaned_tmp_files.push(normalize_display_path(&path));
                }
            }
        }
    }

    if opts.prune {
        let history_entries: Vec<(u64, String, PathBuf)> = collect_sorted_dir_entries(&history_dir)
            .map_err(|err| {
                make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "IO_ERROR",
                    &err,
                    opts.format,
                )
            })?
            .into_iter()
            .filter_map(|(name, path)| {
                parse_mod_hot_reload_plan_delta_patch_history_sequence(&name)
                    .map(|seq| (seq, name, path))
            })
            .collect();
        if history_entries.len() > opts.max_history {
            let remove_count = history_entries.len() - opts.max_history;
            for (_, name, path) in history_entries.into_iter().take(remove_count) {
                if !opts.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!("failed to prune history `{}`: {err}", path.display()),
                            opts.format,
                        )
                    })?;
                }
                pruned_history_files.push(name);
            }
        }

        let q_entries = collect_sorted_dir_entries(&quarantine_dir).map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "IO_ERROR",
                &err,
                opts.format,
            )
        })?;
        if q_entries.len() > opts.max_quarantine {
            let remove_count = q_entries.len() - opts.max_quarantine;
            for (name, path) in q_entries.into_iter().take(remove_count) {
                if !opts.dry_run {
                    fs::remove_file(&path).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "IO_ERROR",
                            &format!("failed to prune quarantine `{}`: {err}", path.display()),
                            opts.format,
                        )
                    })?;
                }
                pruned_quarantine_files.push(name);
            }
        }
    }

    Ok(ModHotReloadPlanDeltaPatchStoreQuarantineReport {
        store_dir: normalize_display_path(&opts.store_dir),
        dry_run: opts.dry_run,
        quarantined_files,
        recovered_active_from,
        cleaned_tmp_files,
        pruned_history_files,
        pruned_quarantine_files,
    })
}

// ============================================================================
// Error Builders, Atomic Out Writer & Deterministic Renderers (text|json|ron)
// ============================================================================

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(items: &[String]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

fn json_u64_array(items: &[u64]) -> String {
    if items.is_empty() {
        return String::from("[]");
    }
    let inner: Vec<String> = items.iter().map(u64::to_string).collect();
    format!("[{}]", inner.join(", "))
}

fn make_hub_error(
    exit_code: u8,
    code: &'static str,
    message: &str,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> HubError {
    let report = match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => format!(
            "{{\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"error_code\": {},\n  \"exit_code\": {exit_code},\n  \"message\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"failed\"\n}}",
            json_escape(code),
            json_escape(message)
        ),
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    error_code: {},\n    exit_code: {exit_code},\n    message: {},\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"failed\",\n)",
            ron_escape_str(code),
            ron_escape_str(message)
        ),
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            format!(
                "mod-hot-reload-plan-delta-patch-store: status=failed code={code} message={message}"
            )
        }
    };
    wrap_hub_error_with_report(exit_code, code, report)
}

fn wrap_hub_error_with_report(exit_code: u8, code: &'static str, report: String) -> HubError {
    if exit_code == EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED {
        HubError::ModHotReloadPlanDeltaPatchStoreVerifyFailed { code, report }
    } else if exit_code == EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION {
        HubError::ModHotReloadPlanDeltaPatchStoreAuditViolation { code, report }
    } else {
        HubError::ModHotReloadPlanDeltaPatchStoreIoOrFormatError { code, report }
    }
}

fn maybe_write_out(
    out_path: Option<&Path>,
    rendered: &str,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> Result<(), HubError> {
    if let Some(path) = out_path {
        write_mod_hot_reload_plan_delta_patch_atomic_lf(path, rendered).map_err(|err| {
            make_hub_error(
                EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                "OUT_WRITE_FAILED",
                &err,
                fmt,
            )
        })?;
    }
    Ok(())
}

fn render_inspect_report(
    r: &ModHotReloadPlanDeltaPatchStoreInspectReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-hot-reload-plan-delta-patch-store inspect: store_dir={} active={} backup={} history={} quarantine={} tmp={} audit_chain_valid={}",
                r.store_dir,
                r.active_status.as_str(),
                r.backup_exists,
                r.history_count,
                r.quarantine_files.len(),
                r.temp_files.len(),
                r.audit_chain_valid
            );
            if let Some(s) = &r.active_summary {
                let _ = writeln!(
                    out,
                    "  active_patch: seq={} patch_id={} plan_id={} rev={}->{} changes={} verdict={} audit_hash={}",
                    s.sequence,
                    s.patch_id,
                    s.plan_id,
                    s.base_revision,
                    s.target_revision,
                    s.total_changes,
                    s.verdict.as_str(),
                    s.audit_hash
                );
            }
            for issue in &r.audit_chain_issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let active_patch_json = match &r.active_summary {
                Some(s) => format!(
                    "{{\"audit_hash\": {}, \"base_revision\": {}, \"content_blake3_hex\": {}, \"patch_id\": {}, \"plan_id\": {}, \"sequence\": {}, \"target_revision\": {}, \"total_changes\": {}, \"verdict\": {}, \"workspace_id\": {}}}",
                    json_escape(&s.audit_hash),
                    s.base_revision,
                    json_escape(&s.content_blake3_hex),
                    json_escape(&s.patch_id),
                    json_escape(&s.plan_id),
                    s.sequence,
                    s.target_revision,
                    s.total_changes,
                    json_escape(s.verdict.as_str()),
                    json_escape(&s.workspace_id)
                ),
                None => String::from("null"),
            };
            format!(
                "{{\n  \"action\": \"inspect\",\n  \"active_status\": {},\n  \"active_summary\": {active_patch_json},\n  \"audit_chain_issues\": {},\n  \"audit_chain_valid\": {},\n  \"backup_exists\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"history_count\": {},\n  \"history_sequences\": {},\n  \"quarantine_files\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {},\n  \"temp_files\": {}\n}}",
                json_escape(r.active_status.as_str()),
                json_string_array(&r.audit_chain_issues),
                r.audit_chain_valid,
                r.backup_exists,
                r.history_count,
                json_u64_array(&r.history_sequences),
                json_string_array(&r.quarantine_files),
                json_escape(&r.store_dir),
                json_string_array(&r.temp_files)
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let seqs: Vec<String> = r.history_sequences.iter().map(u64::to_string).collect();
            let qfiles: Vec<String> = r
                .quarantine_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let tfiles: Vec<String> = r.temp_files.iter().map(|s| ron_escape_str(s)).collect();
            let issues: Vec<String> = r
                .audit_chain_issues
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"inspect\",\n    active_status: {},\n    audit_chain_issues: [{}],\n    audit_chain_valid: {},\n    backup_exists: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    history_count: {},\n    history_sequences: [{}],\n    quarantine_files: [{}],\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n    temp_files: [{}],\n)",
                ron_escape_str(r.active_status.as_str()),
                issues.join(", "),
                r.audit_chain_valid,
                r.backup_exists,
                r.history_count,
                seqs.join(", "),
                qfiles.join(", "),
                ron_escape_str(&r.store_dir),
                tfiles.join(", ")
            )
        }
    }
}

fn render_verify_report(
    r: &ModHotReloadPlanDeltaPatchStoreVerifyReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    let exit_code = if r.passed {
        EXIT_OK
    } else {
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED
    };
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-hot-reload-plan-delta-patch-store verify: status={status} strict={} checked={} audit_chain_valid={} issues={}",
                r.strict,
                r.checked_files.len(),
                r.audit_chain_valid,
                r.issues.len()
            );
            for chk in &r.checked_files {
                let _ = writeln!(
                    out,
                    "  [{}] role={} path={} status={} msg={}",
                    chk.sequence
                        .map_or_else(|| String::from("-"), |s| s.to_string()),
                    chk.role,
                    chk.path,
                    chk.status.as_str(),
                    chk.message
                );
            }
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let files_json: Vec<String> = r
                .checked_files
                .iter()
                .map(|c| {
                    format!(
                        "{{\"message\": {}, \"path\": {}, \"role\": {}, \"status\": {}}}",
                        json_escape(&c.message),
                        json_escape(&c.path),
                        json_escape(&c.role),
                        json_escape(c.status.as_str())
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"verify\",\n  \"audit_chain_valid\": {},\n  \"checked_files\": [{}],\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"issues\": {},\n  \"passed\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"strict\": {}\n}}",
                r.audit_chain_valid,
                files_json.join(", "),
                json_string_array(&r.issues),
                r.passed,
                json_escape(&r.store_dir),
                r.strict
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let issues: Vec<String> = r.issues.iter().map(|s| ron_escape_str(s)).collect();
            format!(
                "(\n    action: \"verify\",\n    audit_chain_valid: {},\n    checked_count: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    exit_code: {exit_code},\n    issues: [{}],\n    passed: {},\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    strict: {},\n)",
                r.audit_chain_valid,
                r.checked_files.len(),
                issues.join(", "),
                r.passed,
                ron_escape_str(&r.store_dir),
                r.strict
            )
        }
    }
}

fn render_diff_report(
    r: &ModHotReloadPlanDeltaPatchStoreDiffReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    let exit_code = if r.passed {
        EXIT_OK
    } else {
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-hot-reload-plan-delta-patch-store diff: status={status} from={}({}) to={}({}) entries={} audit_regression={} diff_blake3={}",
                r.from_sequence,
                r.from_patch_id,
                r.to_sequence,
                r.to_patch_id,
                r.entries.len(),
                r.audit_regression,
                r.diff_blake3_hex
            );
            for e in &r.entries {
                let _ = writeln!(
                    out,
                    "  [{}] {}:{} protected={} ({})",
                    e.kind.as_str(),
                    e.category,
                    e.target,
                    e.protected_impact,
                    e.detail
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "  gate_violation: {v}");
            }
            out.trim_end().to_owned()
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let entries_json: Vec<String> = r
                .entries
                .iter()
                .map(|e| {
                    format!(
                        "{{\"category\": {}, \"detail\": {}, \"kind\": {}, \"protected_impact\": {}, \"target\": {}}}",
                        json_escape(&e.category),
                        json_escape(&e.detail),
                        json_escape(e.kind.as_str()),
                        e.protected_impact,
                        json_escape(&e.target)
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"diff\",\n  \"audit_regression\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"diff_blake3_hex\": {},\n  \"entries\": [{}],\n  \"exit_code\": {exit_code},\n  \"from_patch_id\": {},\n  \"from_sequence\": {},\n  \"gate_violations\": {},\n  \"passed\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"to_patch_id\": {},\n  \"to_sequence\": {}\n}}",
                r.audit_regression,
                json_escape(&r.diff_blake3_hex),
                entries_json.join(", "),
                json_escape(&r.from_patch_id),
                r.from_sequence,
                json_string_array(&r.gate_violations),
                r.passed,
                json_escape(&r.store_dir),
                json_escape(&r.to_patch_id),
                r.to_sequence
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let gv: Vec<String> = r
                .gate_violations
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"diff\",\n    audit_regression: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    diff_blake3_hex: {},\n    entry_count: {},\n    exit_code: {exit_code},\n    from_patch_id: {},\n    from_sequence: {},\n    gate_violations: [{}],\n    passed: {},\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n    to_patch_id: {},\n    to_sequence: {},\n)",
                r.audit_regression,
                ron_escape_str(&r.diff_blake3_hex),
                r.entries.len(),
                ron_escape_str(&r.from_patch_id),
                r.from_sequence,
                gv.join(", "),
                r.passed,
                ron_escape_str(&r.store_dir),
                ron_escape_str(&r.to_patch_id),
                r.to_sequence
            )
        }
    }
}

fn render_audit_report(
    r: &ModHotReloadPlanDeltaPatchStoreAuditReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    let exit_code = if r.passed {
        EXIT_OK
    } else {
        EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION
    };
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-hot-reload-plan-delta-patch-store audit: status={status} seq={} patch_id={} verdict={} dag_valid={} approval_satisfied={} findings={} violations={}",
                r.sequence,
                r.patch_id,
                r.verdict.as_str(),
                r.dag_valid,
                r.approval_satisfied,
                r.findings.len(),
                r.gate_violations.len()
            );
            for f in &r.findings {
                let _ = writeln!(
                    out,
                    "  finding [{}] {} ({}): {}",
                    f.severity.as_str(),
                    f.code,
                    f.target,
                    f.message
                );
            }
            for v in &r.gate_violations {
                let _ = writeln!(out, "  gate_violation: {v}");
            }
            out.trim_end().to_owned()
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let findings_json: Vec<String> = r
                .findings
                .iter()
                .map(|f| {
                    format!(
                        "{{\"code\": {}, \"message\": {}, \"severity\": {}, \"target\": {}}}",
                        json_escape(&f.code),
                        json_escape(&f.message),
                        json_escape(f.severity.as_str()),
                        json_escape(&f.target)
                    )
                })
                .collect();
            format!(
                "{{\n  \"action\": \"audit\",\n  \"approval_satisfied\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"dag_valid\": {},\n  \"exit_code\": {exit_code},\n  \"findings\": [{}],\n  \"gate_violations\": {},\n  \"passed\": {},\n  \"patch_id\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"sequence\": {},\n  \"status\": \"{status}\",\n  \"store_dir\": {},\n  \"verdict\": {}\n}}",
                r.approval_satisfied,
                r.dag_valid,
                findings_json.join(", "),
                json_string_array(&r.gate_violations),
                r.passed,
                json_escape(&r.patch_id),
                r.sequence,
                json_escape(&r.store_dir),
                json_escape(r.verdict.as_str())
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let gv: Vec<String> = r
                .gate_violations
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"audit\",\n    approval_satisfied: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    dag_valid: {},\n    exit_code: {exit_code},\n    finding_count: {},\n    gate_violations: [{}],\n    passed: {},\n    patch_id: {},\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    sequence: {},\n    status: \"{status}\",\n    store_dir: {},\n    verdict: {},\n)",
                r.approval_satisfied,
                r.dag_valid,
                r.findings.len(),
                gv.join(", "),
                r.passed,
                ron_escape_str(&r.patch_id),
                r.sequence,
                ron_escape_str(&r.store_dir),
                ron_escape_str(r.verdict.as_str())
            )
        }
    }
}

fn render_replay_report(
    r: &ModHotReloadPlanDeltaPatchStoreReplayReport,
    exit_code: u8,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    let status = if r.passed { "ok" } else { "failed" };
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "mod-hot-reload-plan-delta-patch-store replay: status={status} replayed={} baseline_applied={} final_rev={} final_audit_hash={}",
                r.replayed_sequences.len(),
                r.baseline_applied,
                r.final_revision
                    .map_or_else(|| String::from("-"), |v| v.to_string()),
                r.final_audit_hash.as_deref().unwrap_or("-")
            );
            for issue in &r.issues {
                let _ = writeln!(out, "  issue: {issue}");
            }
            out.trim_end().to_owned()
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let rev_json = r
                .final_revision
                .map_or_else(|| String::from("null"), |v| v.to_string());
            let bd_json = r
                .final_baseline_blake3_hex
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            let ah_json = r
                .final_audit_hash
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            format!(
                "{{\n  \"action\": \"replay\",\n  \"baseline_applied\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"exit_code\": {exit_code},\n  \"final_audit_hash\": {ah_json},\n  \"final_baseline_blake3_hex\": {bd_json},\n  \"final_revision\": {rev_json},\n  \"issues\": {},\n  \"passed\": {},\n  \"replayed_sequences\": {},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"{status}\",\n  \"store_dir\": {}\n}}",
                r.baseline_applied,
                json_string_array(&r.issues),
                r.passed,
                json_u64_array(&r.replayed_sequences),
                json_escape(&r.store_dir)
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let seqs: Vec<String> = r.replayed_sequences.iter().map(u64::to_string).collect();
            let issues: Vec<String> = r.issues.iter().map(|s| ron_escape_str(s)).collect();
            format!(
                "(\n    action: \"replay\",\n    baseline_applied: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    exit_code: {exit_code},\n    issues: [{}],\n    passed: {},\n    replayed_sequences: [{}],\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"{status}\",\n    store_dir: {},\n)",
                r.baseline_applied,
                issues.join(", "),
                r.passed,
                seqs.join(", "),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

fn render_rollback_report(
    r: &ModHotReloadPlanDeltaPatchStoreRollbackReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => format!(
            "mod-hot-reload-plan-delta-patch-store rollback: status=ok dry_run={} applied={} prev_seq={} target_seq={} patch_id={} audit_hash={}",
            r.dry_run,
            r.applied,
            r.previous_sequence
                .map_or_else(|| String::from("-"), |s| s.to_string()),
            r.target_sequence,
            r.target_patch_id,
            r.target_audit_hash
        ),
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let prev = r
                .previous_sequence
                .map_or_else(|| String::from("null"), |s| s.to_string());
            format!(
                "{{\n  \"action\": \"rollback\",\n  \"applied\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"dry_run\": {},\n  \"previous_sequence\": {prev},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {},\n  \"target_audit_hash\": {},\n  \"target_patch_id\": {},\n  \"target_sequence\": {}\n}}",
                r.applied,
                r.dry_run,
                json_escape(&r.store_dir),
                json_escape(&r.target_audit_hash),
                json_escape(&r.target_patch_id),
                r.target_sequence
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => format!(
            "(\n    action: \"rollback\",\n    applied: {},\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    dry_run: {},\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n    target_audit_hash: {},\n    target_patch_id: {},\n    target_sequence: {},\n)",
            r.applied,
            r.dry_run,
            ron_escape_str(&r.store_dir),
            ron_escape_str(&r.target_audit_hash),
            ron_escape_str(&r.target_patch_id),
            r.target_sequence
        ),
    }
}

fn render_quarantine_report(
    r: &ModHotReloadPlanDeltaPatchStoreQuarantineReport,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> String {
    match fmt {
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Text => format!(
            "mod-hot-reload-plan-delta-patch-store quarantine: status=ok dry_run={} quarantined={} recovered_from={} cleaned_tmp={} pruned_history={} pruned_quarantine={}",
            r.dry_run,
            r.quarantined_files.len(),
            r.recovered_active_from.as_deref().unwrap_or("-"),
            r.cleaned_tmp_files.len(),
            r.pruned_history_files.len(),
            r.pruned_quarantine_files.len()
        ),
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Json => {
            let rec = r
                .recovered_active_from
                .as_deref()
                .map_or_else(|| String::from("null"), json_escape);
            format!(
                "{{\n  \"action\": \"quarantine\",\n  \"cleaned_tmp_files\": {},\n  \"command\": \"mod-hot-reload-plan-delta-patch-store\",\n  \"dry_run\": {},\n  \"pruned_history_files\": {},\n  \"pruned_quarantine_files\": {},\n  \"quarantined_files\": {},\n  \"recovered_active_from\": {rec},\n  \"schema_version\": {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n  \"status\": \"ok\",\n  \"store_dir\": {}\n}}",
                json_string_array(&r.cleaned_tmp_files),
                r.dry_run,
                json_string_array(&r.pruned_history_files),
                json_string_array(&r.pruned_quarantine_files),
                json_string_array(&r.quarantined_files),
                json_escape(&r.store_dir)
            )
        }
        ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron => {
            let qf: Vec<String> = r
                .quarantined_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let ct: Vec<String> = r
                .cleaned_tmp_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let ph: Vec<String> = r
                .pruned_history_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            let pq: Vec<String> = r
                .pruned_quarantine_files
                .iter()
                .map(|s| ron_escape_str(s))
                .collect();
            format!(
                "(\n    action: \"quarantine\",\n    cleaned_tmp_files: [{}],\n    command: \"mod-hot-reload-plan-delta-patch-store\",\n    dry_run: {},\n    pruned_history_files: [{}],\n    pruned_quarantine_files: [{}],\n    quarantined_files: [{}],\n    schema_version: {MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_CLI_JSON_SCHEMA_VERSION},\n    status: \"ok\",\n    store_dir: {},\n)",
                ct.join(", "),
                r.dry_run,
                ph.join(", "),
                pq.join(", "),
                qf.join(", "),
                ron_escape_str(&r.store_dir)
            )
        }
    }
}

// ============================================================================
// CLI Usage & Argument Dispatcher
// ============================================================================

/// 返回 `mod-hot-reload-plan-delta-patch-store` 子命令帮助文本。
#[must_use]
pub fn mod_hot_reload_plan_delta_patch_store_usage_text() -> &'static str {
    "Usage:
  unbound-engine-hub mod-hot-reload-plan-delta-patch-store <action> [store_dir] [options]

Actions:
  inspect      Inspect store layout, active/backup/history/quarantine status & audit chain
  verify       Verify schema, unknown fields, dual-layer BLAKE3 digests & audit chain (--strict, --seq <n>)
  diff         Compare two history snapshots (--from <n> --to <n> + gate flags)
  audit        Run preflight, DAG cycle/dangling, protected mod/stage, ColdRestart & checkpoint policy audit
  replay       Dry-run replay patch history chain with optional --baseline <path> & approval flags
  rollback     Atomically roll back active snapshot to verified history (--seq <n> | --patch-id <id>, --dry-run)
  quarantine   Inspect, recover corrupted files, clean .tmp & prune bounded history/quarantine

Common Options:
  --store <dir>            Target store directory (alternative to positional <store_dir>)
  --format <text|json|ron> Output format (default: text)
  --json                   Shorthand for --format json
  --ron                    Shorthand for --format ron
  --out <path>             Atomically write LF output report to <path>
  -h, --help               Show this help text"
}

fn detect_requested_format(args: &[String]) -> ModHotReloadPlanDeltaPatchStoreOutputFormat {
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => return ModHotReloadPlanDeltaPatchStoreOutputFormat::Json,
            "--ron" => return ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron,
            "--format" => {
                if let Some(val) = args.get(i + 1)
                    && let Ok(fmt) = ModHotReloadPlanDeltaPatchStoreOutputFormat::parse(val)
                {
                    return fmt;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    ModHotReloadPlanDeltaPatchStoreOutputFormat::Text
}

fn next_arg_value<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> Result<&'a str, HubError> {
    *idx += 1;
    args.get(*idx).map(String::as_str).ok_or_else(|| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_FLAG_VALUE",
            &format!("flag `{flag}` requires a value"),
            fmt,
        )
    })
}

fn parse_u64_flag(
    raw: &str,
    flag: &str,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> Result<u64, HubError> {
    raw.parse::<u64>().map_err(|_| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects an unsigned integer, got `{raw}`"),
            fmt,
        )
    })
}

fn parse_usize_flag(
    raw: &str,
    flag: &str,
    fmt: ModHotReloadPlanDeltaPatchStoreOutputFormat,
) -> Result<usize, HubError> {
    raw.parse::<usize>().map_err(|_| {
        make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "INVALID_INTEGER_ARG",
            &format!("flag `{flag}` expects a non-negative integer, got `{raw}`"),
            fmt,
        )
    })
}

/// 分发并执行 `unbound-engine-hub mod-hot-reload-plan-delta-patch-store` 子命令。
pub fn run_mod_hot_reload_plan_delta_patch_store_subcommand(
    args: &[String],
) -> Result<String, HubError> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(mod_hot_reload_plan_delta_patch_store_usage_text().to_owned());
    }
    let action = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(mod_hot_reload_plan_delta_patch_store_usage_text().to_owned());
    }
    let fallback_fmt = detect_requested_format(rest);

    let mut store_dir: Option<PathBuf> = None;
    let mut format = ModHotReloadPlanDeltaPatchStoreOutputFormat::Text;
    let mut out_path: Option<PathBuf> = None;
    let mut strict = false;
    let mut target_seq: Option<u64> = None;
    let mut check_audit_chain = true;
    let mut from_seq: Option<u64> = None;
    let mut to_seq: Option<u64> = None;
    let mut fail_on_change = false;
    let mut fail_on_removed = false;
    let mut fail_on_protected_change = false;
    let mut fail_on_strategy_change = false;
    let mut fail_on_checkpoint_policy_change = false;
    let mut fail_on_audit_regression = false;
    let mut fail_on_blocked = false;
    let mut fail_on_warnings = false;
    let mut require_clean = false;
    let mut disallow_cold_restart_downgrade = false;
    let mut disallow_atomic_checkpoint_downgrade = false;
    let mut disallow_protected_mod_change = false;
    let mut disallow_protected_stage_change = false;
    let mut max_findings: Option<usize> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut target_patch_id: Option<String> = None;
    let mut approval = ModHotReloadPlanDeltaApprovalOptions::default();
    let mut dry_run = false;
    let mut recover = false;
    let mut prune = false;
    let mut clean_tmp = false;
    let mut max_history = MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_HISTORY;
    let mut max_quarantine = MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DEFAULT_MAX_QUARANTINE;

    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        match arg {
            "--store" => {
                store_dir = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--store",
                    fallback_fmt,
                )?));
            }
            "--format" => {
                let raw = next_arg_value(rest, &mut i, "--format", fallback_fmt)?;
                format =
                    ModHotReloadPlanDeltaPatchStoreOutputFormat::parse(raw).map_err(|err| {
                        make_hub_error(
                            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                            "INVALID_FORMAT",
                            &err,
                            fallback_fmt,
                        )
                    })?;
            }
            "--json" => format = ModHotReloadPlanDeltaPatchStoreOutputFormat::Json,
            "--ron" => format = ModHotReloadPlanDeltaPatchStoreOutputFormat::Ron,
            "--out" => {
                out_path = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--out",
                    fallback_fmt,
                )?));
            }
            "--strict" => strict = true,
            "--no-audit-chain" => check_audit_chain = false,
            "--seq" => {
                let raw = next_arg_value(rest, &mut i, "--seq", fallback_fmt)?;
                target_seq = Some(parse_u64_flag(raw, "--seq", fallback_fmt)?);
            }
            "--from" => {
                let raw = next_arg_value(rest, &mut i, "--from", fallback_fmt)?;
                from_seq = Some(parse_u64_flag(raw, "--from", fallback_fmt)?);
            }
            "--to" => {
                let raw = next_arg_value(rest, &mut i, "--to", fallback_fmt)?;
                to_seq = Some(parse_u64_flag(raw, "--to", fallback_fmt)?);
            }
            "--fail-on-change" => fail_on_change = true,
            "--fail-on-removed" => fail_on_removed = true,
            "--fail-on-protected-change" => fail_on_protected_change = true,
            "--fail-on-strategy-change" => fail_on_strategy_change = true,
            "--fail-on-checkpoint-policy-change" => fail_on_checkpoint_policy_change = true,
            "--fail-on-audit-regression" => fail_on_audit_regression = true,
            "--fail-on-blocked" => fail_on_blocked = true,
            "--fail-on-warnings" => fail_on_warnings = true,
            "--require-clean" => require_clean = true,
            "--disallow-cold-restart-downgrade" => disallow_cold_restart_downgrade = true,
            "--disallow-atomic-checkpoint-downgrade" => disallow_atomic_checkpoint_downgrade = true,
            "--disallow-protected-mod-change" => disallow_protected_mod_change = true,
            "--disallow-protected-stage-change" => disallow_protected_stage_change = true,
            "--max-findings" => {
                let raw = next_arg_value(rest, &mut i, "--max-findings", fallback_fmt)?;
                max_findings = Some(parse_usize_flag(raw, "--max-findings", fallback_fmt)?);
            }
            "--baseline" => {
                baseline_path = Some(PathBuf::from(next_arg_value(
                    rest,
                    &mut i,
                    "--baseline",
                    fallback_fmt,
                )?));
            }
            "--patch-id" => {
                target_patch_id =
                    Some(next_arg_value(rest, &mut i, "--patch-id", fallback_fmt)?.to_owned());
            }
            "--allow-protected-mutation" => approval.allow_protected_mutation = true,
            "--allow-cold-restart-downgrade" => approval.allow_cold_restart_downgrade = true,
            "--approve-mod" => {
                let m = next_arg_value(rest, &mut i, "--approve-mod", fallback_fmt)?;
                approval.approved_protected_mod_ids.insert(m.to_owned());
            }
            "--approve-stage" => {
                let st = next_arg_value(rest, &mut i, "--approve-stage", fallback_fmt)?;
                approval.approved_protected_stage_ids.insert(st.to_owned());
            }
            "--approval-token" => {
                let tok = next_arg_value(rest, &mut i, "--approval-token", fallback_fmt)?;
                approval.approval_token = Some(tok.to_owned());
            }
            "--required-approval-token" => {
                let tok = next_arg_value(rest, &mut i, "--required-approval-token", fallback_fmt)?;
                approval.required_approval_token = Some(tok.to_owned());
            }
            "--allow-revision-regression" => approval.allow_revision_regression = true,
            "--allow-noop-patch" => approval.allow_noop_patch = true,
            "--dry-run" => dry_run = true,
            "--recover" => recover = true,
            "--prune" => prune = true,
            "--clean-tmp" => clean_tmp = true,
            "--max-history" => {
                let raw = next_arg_value(rest, &mut i, "--max-history", fallback_fmt)?;
                max_history = parse_usize_flag(raw, "--max-history", fallback_fmt)?;
            }
            "--max-quarantine" => {
                let raw = next_arg_value(rest, &mut i, "--max-quarantine", fallback_fmt)?;
                max_quarantine = parse_usize_flag(raw, "--max-quarantine", fallback_fmt)?;
            }
            other if !other.starts_with('-') && store_dir.is_none() => {
                store_dir = Some(PathBuf::from(other));
            }
            other => {
                return Err(make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "UNKNOWN_ARGUMENT",
                    &format!("unknown argument `{other}` for action `{action}`"),
                    fallback_fmt,
                ));
            }
        }
        i += 1;
    }

    let Some(store_dir) = store_dir else {
        return Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "MISSING_STORE_DIR",
            "missing required <store_dir> (or --store <dir>)",
            format,
        ));
    };

    match action {
        "inspect" => {
            let opts = ModHotReloadPlanDeltaPatchStoreInspectOptions {
                store_dir,
                format,
                out_path: out_path.clone(),
            };
            let report = inspect_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_inspect_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            Ok(rendered)
        }
        "verify" => {
            let opts = ModHotReloadPlanDeltaPatchStoreVerifyOptions {
                store_dir,
                strict,
                target_seq,
                check_audit_chain,
                format,
                out_path: out_path.clone(),
            };
            let report = verify_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_verify_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(wrap_hub_error_with_report(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_VERIFY_FAILED,
                    "VERIFY_FAILED",
                    rendered,
                ))
            }
        }
        "diff" => {
            let Some(from_seq) = from_seq else {
                return Err(make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "MISSING_FROM_SEQ",
                    "diff requires --from <seq>",
                    format,
                ));
            };
            let Some(to_seq) = to_seq else {
                return Err(make_hub_error(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
                    "MISSING_TO_SEQ",
                    "diff requires --to <seq>",
                    format,
                ));
            };
            let opts = ModHotReloadPlanDeltaPatchStoreDiffOptions {
                store_dir,
                from_seq,
                to_seq,
                fail_on_change,
                fail_on_removed,
                fail_on_protected_change,
                fail_on_strategy_change,
                fail_on_checkpoint_policy_change,
                fail_on_audit_regression,
                format,
                out_path: out_path.clone(),
            };
            let report = diff_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_diff_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(wrap_hub_error_with_report(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                    "DIFF_GATE_VIOLATION",
                    rendered,
                ))
            }
        }
        "audit" => {
            let opts = ModHotReloadPlanDeltaPatchStoreAuditOptions {
                store_dir,
                target_seq,
                baseline_path,
                fail_on_blocked,
                fail_on_warnings,
                require_clean,
                disallow_cold_restart_downgrade,
                disallow_atomic_checkpoint_downgrade,
                disallow_protected_mod_change,
                disallow_protected_stage_change,
                max_findings,
                approval,
                format,
                out_path: out_path.clone(),
            };
            let report = audit_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_audit_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            if report.passed {
                Ok(rendered)
            } else {
                Err(wrap_hub_error_with_report(
                    EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION,
                    "AUDIT_VIOLATION",
                    rendered,
                ))
            }
        }
        "replay" => {
            let opts = ModHotReloadPlanDeltaPatchStoreReplayOptions {
                store_dir,
                baseline_path,
                approval,
                format,
                out_path: out_path.clone(),
            };
            let (report, exit_code) = replay_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_replay_report(&report, exit_code, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            if report.passed {
                Ok(rendered)
            } else {
                let code =
                    if exit_code == EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_AUDIT_VIOLATION {
                        "REPLAY_POLICY_VIOLATION"
                    } else {
                        "REPLAY_VERIFY_FAILED"
                    };
                Err(wrap_hub_error_with_report(exit_code, code, rendered))
            }
        }
        "rollback" => {
            let opts = ModHotReloadPlanDeltaPatchStoreRollbackOptions {
                store_dir,
                target_seq,
                target_patch_id,
                dry_run,
                format,
                out_path: out_path.clone(),
            };
            let report = rollback_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_rollback_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            Ok(rendered)
        }
        "quarantine" | "prune" => {
            let opts = ModHotReloadPlanDeltaPatchStoreQuarantineOptions {
                store_dir,
                recover,
                prune: prune || action == "prune",
                clean_tmp,
                dry_run,
                max_history,
                max_quarantine,
                format,
                out_path: out_path.clone(),
            };
            let report = quarantine_mod_hot_reload_plan_delta_patch_store_cli(&opts)?;
            let rendered = render_quarantine_report(&report, format);
            maybe_write_out(out_path.as_deref(), &rendered, format)?;
            Ok(rendered)
        }
        other => Err(make_hub_error(
            EXIT_MOD_HOT_RELOAD_PLAN_DELTA_PATCH_STORE_IO_OR_FORMAT_ERROR,
            "UNKNOWN_ACTION",
            &format!("unknown action `{other}`"),
            format,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_digest(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_step(step_id: &str, stage_id: &str, mod_id: &str) -> ModHotReloadPlanStepSpec {
        ModHotReloadPlanStepSpec {
            step_id: step_id.to_owned(),
            stage_id: stage_id.to_owned(),
            mod_id: mod_id.to_owned(),
            kind: ModHotReloadPlanStepKind::ReloadConfigPatch,
            strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
            depends_on_steps: BTreeSet::new(),
            asset_paths: BTreeSet::from([String::from("mods/gameplay/config.ron")]),
            rollback_checkpoint_required: true,
            protected: false,
            tags: BTreeSet::from([String::from("hot-reload")]),
            metadata: BTreeMap::from([(String::from("owner"), String::from("gameplay"))]),
        }
    }

    fn sample_baseline() -> ModHotReloadPlanBaselineSnapshot {
        let mut steps = BTreeMap::new();
        let s1 = sample_step("step_a", "stage_gameplay", "gameplay.balance");
        let mut s2 = sample_step("step_b", "stage_gameplay", "gameplay.balance");
        s2.depends_on_steps.insert(String::from("step_a"));
        steps.insert(s1.step_id.clone(), s1);
        steps.insert(s2.step_id.clone(), s2);

        let stage = ModHotReloadPlanStageSpec {
            stage_id: String::from("stage_gameplay"),
            phase: ModHotReloadPlanStagePhase::ModRemount,
            order_index: 1,
            strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
            atomic_checkpoint_barrier: true,
            protected: false,
            steps,
            tags: BTreeSet::from([String::from("gameplay")]),
            metadata: BTreeMap::new(),
        };

        ModHotReloadPlanBaselineSnapshot {
            workspace_id: String::from("ws_mod_01"),
            plan_id: String::from("plan_hot_reload_01"),
            revision: 1,
            effective_strategy: ModHotReloadPlanExecutionStrategy::HotSwap,
            stages: BTreeMap::from([(stage.stage_id.clone(), stage)]),
            mount_edges: BTreeMap::new(),
            checkpoint_policy: ModHotReloadPlanCheckpointPolicy {
                require_atomic_checkpoint: true,
                baseline_load_plan_digest_hex: sample_digest('a'),
                baseline_overlay_digest_hex: sample_digest('b'),
                expected_checkpoint_digest_hex: Some(sample_digest('c')),
                guarded_mod_ids: BTreeSet::from([String::from("core.kernel")]),
                rollback_asset_digests: BTreeMap::from([(
                    String::from("mods/gameplay/config.ron"),
                    sample_digest('d'),
                )]),
            },
            protected_mod_ids: BTreeSet::from([String::from("core.kernel")]),
            protected_stage_ids: BTreeSet::from([String::from("stage_core_kernel")]),
        }
    }

    #[test]
    fn ron_roundtrip_and_dual_layer_blake3_are_deterministic() {
        let base = sample_baseline();
        let mut target = base.clone();
        target.revision = 2;
        if let Some(st) = target.stages.get_mut("stage_gameplay") {
            st.tags.insert(String::from("rev2"));
        }

        let snap = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
            "patch-001",
            1,
            "ops",
            "tag update",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build snapshot");
        assert!(snap.validate().is_ok());

        let ron_text = serialize_mod_hot_reload_plan_snapshot_to_canonical_ron(&snap)
            .expect("serialize snapshot");
        let parsed = parse_mod_hot_reload_plan_snapshot_from_ron(&ron_text).expect("parse ron");
        assert_eq!(snap, parsed);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn dag_validator_detects_cycle_and_dangling_dependency() {
        let mut cycle_map = BTreeMap::new();
        cycle_map.insert(String::from("s1"), BTreeSet::from([String::from("s2")]));
        cycle_map.insert(String::from("s2"), BTreeSet::from([String::from("s1")]));
        assert!(matches!(
            validate_step_dependency_graph(&cycle_map),
            Err(StepDagError::StepDependencyCycle { .. })
        ));

        let mut dangling_map = BTreeMap::new();
        dangling_map.insert(
            String::from("s1"),
            BTreeSet::from([String::from("missing_step")]),
        );
        assert!(matches!(
            validate_step_dependency_graph(&dangling_map),
            Err(StepDagError::DanglingStepDependency { .. })
        ));
    }

    #[test]
    fn cold_restart_and_atomic_checkpoint_downgrade_require_approval_token() {
        let mut base = sample_baseline();
        base.effective_strategy = ModHotReloadPlanExecutionStrategy::ColdRestartRequired;
        let mut target = base.clone();
        target.revision = 2;
        target.effective_strategy = ModHotReloadPlanExecutionStrategy::HotSwap;
        target.checkpoint_policy.require_atomic_checkpoint = false;

        let snap = ModHotReloadPlanDeltaPatchSnapshot::from_baselines(
            "patch-downgrade",
            1,
            "ops",
            "downgrade test",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build downgrade snapshot");

        assert_eq!(
            snap.preflight_audit.verdict,
            ModHotReloadPlanDeltaPreflightVerdict::Blocked
        );
        assert!(
            snap.check_protected_approval(&ModHotReloadPlanDeltaApprovalOptions::default())
                .is_err()
        );

        let approved = ModHotReloadPlanDeltaApprovalOptions {
            allow_cold_restart_downgrade: true,
            approval_token: Some(String::from("token-ops-2026")),
            required_approval_token: Some(String::from("token-ops-2026")),
            ..ModHotReloadPlanDeltaApprovalOptions::default()
        };
        assert!(snap.check_protected_approval(&approved).is_ok());

        let applied = snap
            .apply_to_baseline(&base, &approved)
            .expect("approved apply should succeed");
        assert_eq!(applied, target);
    }
}
