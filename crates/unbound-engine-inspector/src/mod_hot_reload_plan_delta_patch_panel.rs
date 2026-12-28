//! Mod 热重载计划增量补丁无头调试面板（Spec #293）。
//!
//! 为 `unbound_engine_assets::mod_hot_reload_plan_delta_patch` 与
//! `unbound_engine_persist::mod_hot_reload_plan_delta_patch_store` 提供零 UI 依赖的
//! 纯 Rust 无头检查模型，支持快照构建、多维变更筛选/排序/分页、冲突与回滚诊断视图、
//! 受保护区域与冷重启降级风险审计、零副作用应用与回滚演练（`simulate_apply_and_rollback`）、
//! 跨序列版本差异分析、域分离 BLAKE3 完整性校验，以及确定性 JSON / Markdown / 文本摘要 / RON 导出。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::mod_hot_reload_plan_delta_patch::{
    MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION, ModHotReloadExecutionStrategy,
    ModHotReloadPlanConflictKind, ModHotReloadPlanConflictReport,
    ModHotReloadPlanDeltaDiagnosticCode, ModHotReloadPlanDeltaDiagnosticSeverity,
    ModHotReloadPlanDeltaOpKind, ModHotReloadPlanDeltaPatch, ModHotReloadPlanDeltaPreflightOptions,
    ModHotReloadPlanSnapshot, ModHotReloadStagePhase, ModHotReloadStepKind,
    apply_mod_hot_reload_plan_delta_cloned_with_options,
    apply_mod_hot_reload_plan_delta_rollback_cloned, build_mod_hot_reload_plan_rollback_plan,
    detect_mod_hot_reload_plan_patch_conflicts, diagnose_mod_hot_reload_plan_delta_with_options,
};
#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::mod_hot_reload_plan_delta_patch_store::{
    ModHotReloadPlanDeltaAuditFinding as PersistAuditFinding,
    ModHotReloadPlanDeltaAuditSeverity as PersistAuditSeverity,
    ModHotReloadPlanDeltaOpKind as PersistOpKind,
    ModHotReloadPlanDeltaPatchRecoveryReport as PersistRecoveryReport,
    ModHotReloadPlanDeltaPatchRecoverySource as PersistRecoverySource,
    ModHotReloadPlanDeltaPatchSnapshot as PersistPatchSnapshot,
    ModHotReloadPlanDeltaPatchStore as PersistPatchStore,
    ModHotReloadPlanDeltaPreflightVerdict as PersistPreflightVerdict,
    ModHotReloadPlanExecutionStrategy as PersistExecutionStrategy,
    ModHotReloadPlanProtectedOpKind as PersistProtectedOpKind,
    ModHotReloadPlanStagePhase as PersistStagePhase,
};

use crate::error::InspectorError;

/// Mod 热重载计划增量补丁无头调试面板 Schema 版本。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 整数基点缩放常数（`10_000 = 100.00%`），避免浮点不确定性。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// 面板状态快照域分离 BLAKE3 摘要域标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-hot-reload-plan-delta-patch-panel:v1";

/// 跨版本差异对象域分离 BLAKE3 摘要域标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-hot-reload-plan-delta-patch-diff:v1";

/// 验证报表域分离 BLAKE3 摘要域标签。
pub const MOD_HOT_RELOAD_PLAN_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-hot-reload-plan-delta-patch-report:v1";

const GENESIS_AUDIT_HASH_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// 返回上游 `unbound_engine_assets::mod_hot_reload_plan_delta_patch` 的 Schema 版本号。
#[must_use]
pub const fn upstream_mod_hot_reload_plan_delta_schema_version() -> u32 {
    MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
}

// ============================================================================
// Decoupled View Enums
// ============================================================================

/// 热重载执行策略视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadExecutionStrategyView {
    HotSwap,
    StageRestart,
    ColdRestartRequired,
}

impl ModHotReloadExecutionStrategyView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HotSwap => "hot_swap",
            Self::StageRestart => "stage_restart",
            Self::ColdRestartRequired => "cold_restart_required",
        }
    }

    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::HotSwap => 0,
            Self::StageRestart => 1,
            Self::ColdRestartRequired => 2,
        }
    }

    #[must_use]
    pub const fn is_cold_restart_downgrade_to(self, after: Self) -> bool {
        matches!(self, Self::ColdRestartRequired) && !matches!(after, Self::ColdRestartRequired)
    }
}

impl From<ModHotReloadExecutionStrategy> for ModHotReloadExecutionStrategyView {
    fn from(value: ModHotReloadExecutionStrategy) -> Self {
        match value {
            ModHotReloadExecutionStrategy::HotSwap => Self::HotSwap,
            ModHotReloadExecutionStrategy::StageRestart => Self::StageRestart,
            ModHotReloadExecutionStrategy::ColdRestartRequired => Self::ColdRestartRequired,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistExecutionStrategy> for ModHotReloadExecutionStrategyView {
    fn from(value: PersistExecutionStrategy) -> Self {
        match value {
            PersistExecutionStrategy::HotSwap => Self::HotSwap,
            PersistExecutionStrategy::StageRestart => Self::StageRestart,
            PersistExecutionStrategy::ColdRestartRequired => Self::ColdRestartRequired,
        }
    }
}

/// 热重载阶段生命周期相位视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadStagePhaseView {
    PreValidate,
    AssetInvalidate,
    ModRemount,
    ScriptRebind,
    PostCommit,
}

impl ModHotReloadStagePhaseView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreValidate => "pre_validate",
            Self::AssetInvalidate => "asset_invalidate",
            Self::ModRemount => "mod_remount",
            Self::ScriptRebind => "script_rebind",
            Self::PostCommit => "post_commit",
        }
    }
}

impl From<ModHotReloadStagePhase> for ModHotReloadStagePhaseView {
    fn from(value: ModHotReloadStagePhase) -> Self {
        match value {
            ModHotReloadStagePhase::PreValidate => Self::PreValidate,
            ModHotReloadStagePhase::AssetInvalidate => Self::AssetInvalidate,
            ModHotReloadStagePhase::ModRemount => Self::ModRemount,
            ModHotReloadStagePhase::ScriptRebind => Self::ScriptRebind,
            ModHotReloadStagePhase::PostCommit => Self::PostCommit,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistStagePhase> for ModHotReloadStagePhaseView {
    fn from(value: PersistStagePhase) -> Self {
        match value {
            PersistStagePhase::PreValidate => Self::PreValidate,
            PersistStagePhase::AssetInvalidate => Self::AssetInvalidate,
            PersistStagePhase::ModRemount => Self::ModRemount,
            PersistStagePhase::ScriptRebind => Self::ScriptRebind,
            PersistStagePhase::PostCommit => Self::PostCommit,
        }
    }
}

/// 热重载步骤类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadStepKindView {
    InvalidateAssets,
    ReloadConfigPatch,
    RemountModLayer,
    RebindDependents,
    VerifyCheckpoint,
    ColdRestartBarrier,
}

impl ModHotReloadStepKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidateAssets => "invalidate_assets",
            Self::ReloadConfigPatch => "reload_config_patch",
            Self::RemountModLayer => "remount_mod_layer",
            Self::RebindDependents => "rebind_dependents",
            Self::VerifyCheckpoint => "verify_checkpoint",
            Self::ColdRestartBarrier => "cold_restart_barrier",
        }
    }
}

impl From<ModHotReloadStepKind> for ModHotReloadStepKindView {
    fn from(value: ModHotReloadStepKind) -> Self {
        match value {
            ModHotReloadStepKind::InvalidateAssets => Self::InvalidateAssets,
            ModHotReloadStepKind::ReloadConfigPatch => Self::ReloadConfigPatch,
            ModHotReloadStepKind::RemountModLayer => Self::RemountModLayer,
            ModHotReloadStepKind::RebindDependents => Self::RebindDependents,
            ModHotReloadStepKind::VerifyCheckpoint => Self::VerifyCheckpoint,
            ModHotReloadStepKind::ColdRestartBarrier => Self::ColdRestartBarrier,
        }
    }
}

/// 增量补丁操作类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaOpKindView {
    Add,
    Update,
    Remove,
}

impl ModHotReloadPlanDeltaOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }
}

impl From<ModHotReloadPlanDeltaOpKind> for ModHotReloadPlanDeltaOpKindView {
    fn from(value: ModHotReloadPlanDeltaOpKind) -> Self {
        match value {
            ModHotReloadPlanDeltaOpKind::Add => Self::Add,
            ModHotReloadPlanDeltaOpKind::Update => Self::Update,
            ModHotReloadPlanDeltaOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistOpKind> for ModHotReloadPlanDeltaOpKindView {
    fn from(value: PersistOpKind) -> Self {
        match value {
            PersistOpKind::Add => Self::Add,
            PersistOpKind::Update => Self::Update,
            PersistOpKind::Remove => Self::Remove,
        }
    }
}

/// 受保护集合增量操作类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanProtectedOpKindView {
    Add,
    Remove,
}

impl ModHotReloadPlanProtectedOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }

    #[must_use]
    pub const fn to_delta_op(self) -> ModHotReloadPlanDeltaOpKindView {
        match self {
            Self::Add => ModHotReloadPlanDeltaOpKindView::Add,
            Self::Remove => ModHotReloadPlanDeltaOpKindView::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectedOpKind> for ModHotReloadPlanProtectedOpKindView {
    fn from(value: PersistProtectedOpKind) -> Self {
        match value {
            PersistProtectedOpKind::Add => Self::Add,
            PersistProtectedOpKind::Remove => Self::Remove,
        }
    }
}

/// 变更条目作用域视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaEntryScopeView {
    Strategy,
    CheckpointPolicy,
    Stage,
    MountEdge,
    ProtectedMod,
    ProtectedStage,
}

impl ModHotReloadPlanDeltaEntryScopeView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strategy => "strategy",
            Self::CheckpointPolicy => "checkpoint_policy",
            Self::Stage => "stage",
            Self::MountEdge => "mount_edge",
            Self::ProtectedMod => "protected_mod",
            Self::ProtectedStage => "protected_stage",
        }
    }
}

/// 预检审计裁决视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPreflightVerdictView {
    Approved,
    Warning,
    Blocked,
}

impl ModHotReloadPlanDeltaPreflightVerdictView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistPreflightVerdict> for ModHotReloadPlanDeltaPreflightVerdictView {
    fn from(value: PersistPreflightVerdict) -> Self {
        match value {
            PersistPreflightVerdict::Approved => Self::Approved,
            PersistPreflightVerdict::Warning => Self::Warning,
            PersistPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

/// 审计发现严重度视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaAuditSeverityView {
    Info,
    Warning,
    Blocked,
}

impl ModHotReloadPlanDeltaAuditSeverityView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }
}

impl From<ModHotReloadPlanDeltaDiagnosticSeverity> for ModHotReloadPlanDeltaAuditSeverityView {
    fn from(value: ModHotReloadPlanDeltaDiagnosticSeverity) -> Self {
        match value {
            ModHotReloadPlanDeltaDiagnosticSeverity::Info => Self::Info,
            ModHotReloadPlanDeltaDiagnosticSeverity::Warning => Self::Warning,
            ModHotReloadPlanDeltaDiagnosticSeverity::Error => Self::Blocked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistAuditSeverity> for ModHotReloadPlanDeltaAuditSeverityView {
    fn from(value: PersistAuditSeverity) -> Self {
        match value {
            PersistAuditSeverity::Info => Self::Info,
            PersistAuditSeverity::Warning => Self::Warning,
            PersistAuditSeverity::Blocked => Self::Blocked,
        }
    }
}

/// 回滚就绪度评估状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaRollbackReadiness {
    Ready,
    RequiresApproval,
    Blocked,
}

impl ModHotReloadPlanDeltaRollbackReadiness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::RequiresApproval => "requires_approval",
            Self::Blocked => "blocked",
        }
    }
}

/// 面板统一严重度等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPatchSeverity {
    Ok,
    Warning,
    Critical,
}

impl ModHotReloadPlanDeltaPatchSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Warning => 1,
            Self::Critical => 2,
        }
    }

    #[must_use]
    pub const fn max_of(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPatchHealthStatus {
    Healthy,
    Warning,
    Critical,
}

impl ModHotReloadPlanDeltaPatchHealthStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// 持久化恢复来源视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPatchRecoverySourceView {
    Active,
    Backup,
    History,
}

impl ModHotReloadPlanDeltaPatchRecoverySourceView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Backup => "backup",
            Self::History => "history",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistRecoverySource> for ModHotReloadPlanDeltaPatchRecoverySourceView {
    fn from(value: PersistRecoverySource) -> Self {
        match value {
            PersistRecoverySource::Active => Self::Active,
            PersistRecoverySource::Backup => Self::Backup,
            PersistRecoverySource::History => Self::History,
        }
    }
}

/// 并发补丁冲突类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaConflictKindView {
    WorkspaceMismatch,
    PlanIdMismatch,
    BaselineDivergence,
    StrategyConflict,
    CheckpointPolicyConflict,
    StageConcurrentMutation,
    MountEdgeConcurrentMutation,
    ProtectedModConcurrentMutation,
    ProtectedStageConcurrentMutation,
}

impl ModHotReloadPlanDeltaConflictKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceMismatch => "workspace_mismatch",
            Self::PlanIdMismatch => "plan_id_mismatch",
            Self::BaselineDivergence => "baseline_divergence",
            Self::StrategyConflict => "strategy_conflict",
            Self::CheckpointPolicyConflict => "checkpoint_policy_conflict",
            Self::StageConcurrentMutation => "stage_concurrent_mutation",
            Self::MountEdgeConcurrentMutation => "mount_edge_concurrent_mutation",
            Self::ProtectedModConcurrentMutation => "protected_mod_concurrent_mutation",
            Self::ProtectedStageConcurrentMutation => "protected_stage_concurrent_mutation",
        }
    }
}

impl From<ModHotReloadPlanConflictKind> for ModHotReloadPlanDeltaConflictKindView {
    fn from(value: ModHotReloadPlanConflictKind) -> Self {
        match value {
            ModHotReloadPlanConflictKind::WorkspaceMismatch => Self::WorkspaceMismatch,
            ModHotReloadPlanConflictKind::PlanIdMismatch => Self::PlanIdMismatch,
            ModHotReloadPlanConflictKind::BaselineDivergence => Self::BaselineDivergence,
            ModHotReloadPlanConflictKind::StrategyConflict => Self::StrategyConflict,
            ModHotReloadPlanConflictKind::CheckpointPolicyConflict => {
                Self::CheckpointPolicyConflict
            }
            ModHotReloadPlanConflictKind::StageConcurrentMutation => Self::StageConcurrentMutation,
            ModHotReloadPlanConflictKind::MountEdgeConcurrentMutation => {
                Self::MountEdgeConcurrentMutation
            }
            ModHotReloadPlanConflictKind::ProtectedModConcurrentMutation => {
                Self::ProtectedModConcurrentMutation
            }
            ModHotReloadPlanConflictKind::ProtectedStageConcurrentMutation => {
                Self::ProtectedStageConcurrentMutation
            }
        }
    }
}

/// 面板诊断告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPatchAlertKind {
    BlockedPreflight,
    ProtectedModMutation,
    ProtectedStageMutation,
    ColdRestartDowngrade,
    AtomicCheckpointDisabled,
    RollbackBlocked,
    ConflictDetected,
    AuditChainBroken,
    ContentDigestTampered,
    QuarantinePresent,
    RecoveryFallback,
    SchemaVersionMismatch,
}

impl ModHotReloadPlanDeltaPatchAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedPreflight => "blocked_preflight",
            Self::ProtectedModMutation => "protected_mod_mutation",
            Self::ProtectedStageMutation => "protected_stage_mutation",
            Self::ColdRestartDowngrade => "cold_restart_downgrade",
            Self::AtomicCheckpointDisabled => "atomic_checkpoint_disabled",
            Self::RollbackBlocked => "rollback_blocked",
            Self::ConflictDetected => "conflict_detected",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::QuarantinePresent => "quarantine_present",
            Self::RecoveryFallback => "recovery_fallback",
            Self::SchemaVersionMismatch => "schema_version_mismatch",
        }
    }
}

/// 补丁列表排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaPatchSortOrder {
    #[default]
    SequenceDesc,
    SequenceAsc,
    RiskDesc,
    OperationsDesc,
    PatchIdAsc,
}

/// 变更条目排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaEntrySortOrder {
    #[default]
    ScopeThenKeyAsc,
    RiskDesc,
    OpKindThenKeyAsc,
}

/// 跨版本差异类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaDiffKindView {
    Added,
    Removed,
    Modified,
}

impl ModHotReloadPlanDeltaDiffKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// 跨版本风险跃迁类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModHotReloadPlanDeltaRiskTransitionKind {
    ColdRestartDowngraded,
    ColdRestartRestored,
    AtomicCheckpointRelaxed,
    AtomicCheckpointTightened,
    ProtectedZoneReduced,
    ProtectedZoneExpanded,
    RollbackDegraded,
    RollbackRecovered,
    ConflictsIntroduced,
    ConflictsResolved,
}

impl ModHotReloadPlanDeltaRiskTransitionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ColdRestartDowngraded => "cold_restart_downgraded",
            Self::ColdRestartRestored => "cold_restart_restored",
            Self::AtomicCheckpointRelaxed => "atomic_checkpoint_relaxed",
            Self::AtomicCheckpointTightened => "atomic_checkpoint_tightened",
            Self::ProtectedZoneReduced => "protected_zone_reduced",
            Self::ProtectedZoneExpanded => "protected_zone_expanded",
            Self::RollbackDegraded => "rollback_degraded",
            Self::RollbackRecovered => "rollback_recovered",
            Self::ConflictsIntroduced => "conflicts_introduced",
            Self::ConflictsResolved => "conflicts_resolved",
        }
    }
}

// ============================================================================
// Pure Const Severity Classifiers
// ============================================================================

/// 根据预检裁决映射面板严重度。
#[must_use]
pub const fn classify_mod_hot_reload_plan_delta_verdict_severity(
    verdict: ModHotReloadPlanDeltaPreflightVerdictView,
) -> ModHotReloadPlanDeltaPatchSeverity {
    match verdict {
        ModHotReloadPlanDeltaPreflightVerdictView::Approved => {
            ModHotReloadPlanDeltaPatchSeverity::Ok
        }
        ModHotReloadPlanDeltaPreflightVerdictView::Warning => {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        }
        ModHotReloadPlanDeltaPreflightVerdictView::Blocked => {
            ModHotReloadPlanDeltaPatchSeverity::Critical
        }
    }
}

/// 根据单条审计发现严重度映射面板严重度。
#[must_use]
pub const fn classify_mod_hot_reload_plan_delta_audit_severity(
    severity: ModHotReloadPlanDeltaAuditSeverityView,
) -> ModHotReloadPlanDeltaPatchSeverity {
    match severity {
        ModHotReloadPlanDeltaAuditSeverityView::Info => ModHotReloadPlanDeltaPatchSeverity::Ok,
        ModHotReloadPlanDeltaAuditSeverityView::Warning => {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        }
        ModHotReloadPlanDeltaAuditSeverityView::Blocked => {
            ModHotReloadPlanDeltaPatchSeverity::Critical
        }
    }
}

/// 根据回滚就绪度映射面板严重度。
#[must_use]
pub const fn classify_mod_hot_reload_plan_delta_rollback_severity(
    readiness: ModHotReloadPlanDeltaRollbackReadiness,
) -> ModHotReloadPlanDeltaPatchSeverity {
    match readiness {
        ModHotReloadPlanDeltaRollbackReadiness::Ready => ModHotReloadPlanDeltaPatchSeverity::Ok,
        ModHotReloadPlanDeltaRollbackReadiness::RequiresApproval => {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        }
        ModHotReloadPlanDeltaRollbackReadiness::Blocked => {
            ModHotReloadPlanDeltaPatchSeverity::Critical
        }
    }
}

/// 根据恢复来源与隔离文件数映射面板严重度。
#[must_use]
pub const fn classify_mod_hot_reload_plan_delta_recovery_severity(
    source: Option<ModHotReloadPlanDeltaPatchRecoverySourceView>,
    quarantined_count: usize,
) -> ModHotReloadPlanDeltaPatchSeverity {
    if quarantined_count > 0 {
        return ModHotReloadPlanDeltaPatchSeverity::Critical;
    }
    match source {
        None | Some(ModHotReloadPlanDeltaPatchRecoverySourceView::Active) => {
            ModHotReloadPlanDeltaPatchSeverity::Ok
        }
        Some(ModHotReloadPlanDeltaPatchRecoverySourceView::Backup)
        | Some(ModHotReloadPlanDeltaPatchRecoverySourceView::History) => {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        }
    }
}

/// 根据告警类别映射面板严重度。
#[must_use]
pub const fn classify_mod_hot_reload_plan_delta_alert_severity(
    kind: ModHotReloadPlanDeltaPatchAlertKind,
) -> ModHotReloadPlanDeltaPatchSeverity {
    match kind {
        ModHotReloadPlanDeltaPatchAlertKind::BlockedPreflight
        | ModHotReloadPlanDeltaPatchAlertKind::ColdRestartDowngrade
        | ModHotReloadPlanDeltaPatchAlertKind::AtomicCheckpointDisabled
        | ModHotReloadPlanDeltaPatchAlertKind::RollbackBlocked
        | ModHotReloadPlanDeltaPatchAlertKind::ConflictDetected
        | ModHotReloadPlanDeltaPatchAlertKind::AuditChainBroken
        | ModHotReloadPlanDeltaPatchAlertKind::ContentDigestTampered
        | ModHotReloadPlanDeltaPatchAlertKind::SchemaVersionMismatch => {
            ModHotReloadPlanDeltaPatchSeverity::Critical
        }
        ModHotReloadPlanDeltaPatchAlertKind::ProtectedModMutation
        | ModHotReloadPlanDeltaPatchAlertKind::ProtectedStageMutation
        | ModHotReloadPlanDeltaPatchAlertKind::QuarantinePresent
        | ModHotReloadPlanDeltaPatchAlertKind::RecoveryFallback => {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        }
    }
}

// ============================================================================
// Input Structures (Decoupled from Persist / UI)
// ============================================================================

/// 策略变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanStrategyDeltaInput {
    pub before: ModHotReloadExecutionStrategyView,
    pub after: ModHotReloadExecutionStrategyView,
}

/// 原子检查点策略变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanCheckpointPolicyDeltaInput {
    pub before_require_atomic_checkpoint: bool,
    pub after_require_atomic_checkpoint: bool,
    pub before_guarded_mod_count: usize,
    pub after_guarded_mod_count: usize,
    pub before_rollback_asset_count: usize,
    pub after_rollback_asset_count: usize,
    pub baseline_load_plan_digest_hex: String,
    pub baseline_overlay_digest_hex: String,
}

/// 阶段变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanStageDeltaInput {
    pub stage_id: String,
    pub op: ModHotReloadPlanDeltaOpKindView,
    pub phase: Option<ModHotReloadStagePhaseView>,
    pub order_index: Option<u32>,
    pub before_strategy: Option<ModHotReloadExecutionStrategyView>,
    pub after_strategy: Option<ModHotReloadExecutionStrategyView>,
    pub before_atomic_barrier: Option<bool>,
    pub after_atomic_barrier: Option<bool>,
    pub protected_stage: bool,
    pub before_step_count: usize,
    pub after_step_count: usize,
    pub affected_mods: BTreeSet<String>,
}

/// 挂载依赖边变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanMountEdgeDeltaInput {
    pub edge_id: String,
    pub op: ModHotReloadPlanDeltaOpKindView,
    pub source_mod_id: String,
    pub target_mod_id: String,
    pub mount_id: String,
    pub asset_path: String,
    pub before_hard_dependency: Option<bool>,
    pub after_hard_dependency: Option<bool>,
    pub touches_protected_mod: bool,
}

/// 受保护 Mod / Stage 变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanProtectedDeltaInput {
    pub target_id: String,
    pub op: ModHotReloadPlanProtectedOpKindView,
}

/// 审计发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaAuditFindingInput {
    pub code: String,
    pub severity: ModHotReloadPlanDeltaAuditSeverityView,
    pub subject: String,
    pub message: String,
}

/// 并发补丁冲突输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaConflictInput {
    pub kind: ModHotReloadPlanDeltaConflictKindView,
    pub subject: String,
    pub message: String,
    pub counterpart_patch_id: Option<String>,
}

/// 单个补丁快照输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchSnapshotInput {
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
    pub content_blake3_hex: String,
    pub audit_hash: String,
    pub author: String,
    pub reason: String,
    pub protected_mod_ids: BTreeSet<String>,
    pub protected_stage_ids: BTreeSet<String>,
    pub strategy_delta: Option<ModHotReloadPlanStrategyDeltaInput>,
    pub checkpoint_policy_delta: Option<ModHotReloadPlanCheckpointPolicyDeltaInput>,
    pub stage_deltas: Vec<ModHotReloadPlanStageDeltaInput>,
    pub mount_edge_deltas: Vec<ModHotReloadPlanMountEdgeDeltaInput>,
    pub protected_mod_deltas: Vec<ModHotReloadPlanProtectedDeltaInput>,
    pub protected_stage_deltas: Vec<ModHotReloadPlanProtectedDeltaInput>,
    pub verdict: ModHotReloadPlanDeltaPreflightVerdictView,
    pub approval_token_present: bool,
    pub audit_findings: Vec<ModHotReloadPlanDeltaAuditFindingInput>,
    pub conflicts: Vec<ModHotReloadPlanDeltaConflictInput>,
    pub rollback_plan_available: bool,
    pub expected_content_blake3_hex: Option<String>,
}

impl ModHotReloadPlanDeltaPatchSnapshotInput {
    /// 直接从 `unbound_engine_assets::mod_hot_reload_plan_delta_patch` 的补丁与基线快照构建输入。
    #[must_use]
    pub fn from_assets_patch(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        baseline: &ModHotReloadPlanSnapshot,
        patch: &ModHotReloadPlanDeltaPatch,
        options: &ModHotReloadPlanDeltaPreflightOptions,
    ) -> Self {
        Self::from_assets_patch_with_conflicts(
            patch_id, sequence, author, reason, baseline, patch, options, None,
        )
    }

    /// 从 assets 补丁、基线与可选并发冲突报告构建输入。
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_assets_patch_with_conflicts(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        baseline: &ModHotReloadPlanSnapshot,
        patch: &ModHotReloadPlanDeltaPatch,
        options: &ModHotReloadPlanDeltaPreflightOptions,
        conflict_report: Option<&ModHotReloadPlanConflictReport>,
    ) -> Self {
        let diag_report = diagnose_mod_hot_reload_plan_delta_with_options(baseline, patch, options);
        let verdict = if !diag_report.passed || diag_report.summary.error_count > 0 {
            ModHotReloadPlanDeltaPreflightVerdictView::Blocked
        } else if diag_report.summary.warning_count > 0 {
            ModHotReloadPlanDeltaPreflightVerdictView::Warning
        } else {
            ModHotReloadPlanDeltaPreflightVerdictView::Approved
        };

        let protected_mod_ids: BTreeSet<String> = baseline
            .protected_mod_ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .collect();
        let protected_stage_ids = baseline.protected_stage_ids.clone();

        let strategy_delta =
            patch
                .strategy_delta
                .as_ref()
                .map(|sd| ModHotReloadPlanStrategyDeltaInput {
                    before: sd.before.into(),
                    after: sd.after.into(),
                });

        let checkpoint_policy_delta = patch.checkpoint_policy_delta.as_ref().map(|cpd| {
            ModHotReloadPlanCheckpointPolicyDeltaInput {
                before_require_atomic_checkpoint: cpd.before.require_atomic_checkpoint,
                after_require_atomic_checkpoint: cpd.after.require_atomic_checkpoint,
                before_guarded_mod_count: cpd.before.guarded_mod_ids.len(),
                after_guarded_mod_count: cpd.after.guarded_mod_ids.len(),
                before_rollback_asset_count: cpd.before.rollback_asset_digests.len(),
                after_rollback_asset_count: cpd.after.rollback_asset_digests.len(),
                baseline_load_plan_digest_hex: cpd.after.baseline_load_plan_digest_hex.clone(),
                baseline_overlay_digest_hex: cpd.after.baseline_overlay_digest_hex.clone(),
            }
        });

        let mut stage_deltas = Vec::with_capacity(patch.stage_deltas.len());
        for sd in &patch.stage_deltas {
            let mut affected_mods = BTreeSet::new();
            if let Some(before) = &sd.before {
                for step in before.steps.values() {
                    affected_mods.insert(step.mod_id.as_str().to_owned());
                }
            }
            if let Some(after) = &sd.after {
                for step in after.steps.values() {
                    affected_mods.insert(step.mod_id.as_str().to_owned());
                }
            }
            let protected_stage = protected_stage_ids.contains(&sd.stage_id)
                || sd.before.as_ref().is_some_and(|s| s.protected)
                || sd.after.as_ref().is_some_and(|s| s.protected);
            stage_deltas.push(ModHotReloadPlanStageDeltaInput {
                stage_id: sd.stage_id.clone(),
                op: sd.op.into(),
                phase: sd
                    .after
                    .as_ref()
                    .or(sd.before.as_ref())
                    .map(|s| s.phase.into()),
                order_index: sd
                    .after
                    .as_ref()
                    .or(sd.before.as_ref())
                    .map(|s| s.order_index),
                before_strategy: sd.before.as_ref().map(|s| s.strategy.into()),
                after_strategy: sd.after.as_ref().map(|s| s.strategy.into()),
                before_atomic_barrier: sd.before.as_ref().map(|s| s.atomic_checkpoint_barrier),
                after_atomic_barrier: sd.after.as_ref().map(|s| s.atomic_checkpoint_barrier),
                protected_stage,
                before_step_count: sd.before.as_ref().map_or(0, |s| s.steps.len()),
                after_step_count: sd.after.as_ref().map_or(0, |s| s.steps.len()),
                affected_mods,
            });
        }

        let mut mount_edge_deltas = Vec::with_capacity(patch.mount_edge_deltas.len());
        for md in &patch.mount_edge_deltas {
            let spec = md.after.as_ref().or(md.before.as_ref());
            let (source_mod_id, target_mod_id, mount_id, asset_path) = match spec {
                Some(edge) => (
                    edge.source_mod_id.as_str().to_owned(),
                    edge.target_mod_id.as_str().to_owned(),
                    edge.mount_id.clone(),
                    edge.asset_path.clone(),
                ),
                None => (String::new(), String::new(), String::new(), String::new()),
            };
            let touches_protected_mod = protected_mod_ids.contains(&source_mod_id)
                || protected_mod_ids.contains(&target_mod_id);
            mount_edge_deltas.push(ModHotReloadPlanMountEdgeDeltaInput {
                edge_id: md.edge_id.clone(),
                op: md.op.into(),
                source_mod_id,
                target_mod_id,
                mount_id,
                asset_path,
                before_hard_dependency: md.before.as_ref().map(|e| e.hard_dependency),
                after_hard_dependency: md.after.as_ref().map(|e| e.hard_dependency),
                touches_protected_mod,
            });
        }

        let protected_mod_deltas = patch
            .protected_mod_deltas
            .iter()
            .filter_map(|d| {
                let op = match d.op {
                    ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanProtectedOpKindView::Add,
                    ModHotReloadPlanDeltaOpKind::Remove => {
                        ModHotReloadPlanProtectedOpKindView::Remove
                    }
                    ModHotReloadPlanDeltaOpKind::Update => return None,
                };
                Some(ModHotReloadPlanProtectedDeltaInput {
                    target_id: d.mod_id.as_str().to_owned(),
                    op,
                })
            })
            .collect();

        let protected_stage_deltas = patch
            .protected_stage_deltas
            .iter()
            .filter_map(|d| {
                let op = match d.op {
                    ModHotReloadPlanDeltaOpKind::Add => ModHotReloadPlanProtectedOpKindView::Add,
                    ModHotReloadPlanDeltaOpKind::Remove => {
                        ModHotReloadPlanProtectedOpKindView::Remove
                    }
                    ModHotReloadPlanDeltaOpKind::Update => return None,
                };
                Some(ModHotReloadPlanProtectedDeltaInput {
                    target_id: d.stage_id.clone(),
                    op,
                })
            })
            .collect();

        let audit_findings = diag_report
            .diagnostics
            .iter()
            .map(|d| ModHotReloadPlanDeltaAuditFindingInput {
                code: diagnostic_code_as_str(d.code).to_owned(),
                severity: d.severity.into(),
                subject: d.subject.clone(),
                message: d.message.clone(),
            })
            .collect();

        let conflicts = conflict_report
            .map(|report| {
                let counterpart = Some(encode_hex32(&report.right_patch_digest_blake3));
                report
                    .conflicts
                    .iter()
                    .map(|item| ModHotReloadPlanDeltaConflictInput {
                        kind: item.kind.into(),
                        subject: item.subject.clone(),
                        message: item.message.clone(),
                        counterpart_patch_id: counterpart.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let rollback_plan_available =
            build_mod_hot_reload_plan_rollback_plan(baseline, patch).is_ok();
        let patch_digest_hex = encode_hex32(&patch.patch_digest_blake3);
        let mut scratch = Vec::new();
        let expected_digest = Some(encode_hex32(
            &patch.compute_patch_digest_blake3_into(&mut scratch),
        ));

        Self {
            schema_version: patch.schema_version,
            patch_id: patch_id.into(),
            sequence,
            workspace_id: patch.workspace_id.clone(),
            plan_id: patch.plan_id.clone(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_snapshot_blake3_hex: encode_hex32(&patch.base_digest_blake3),
            target_snapshot_blake3_hex: encode_hex32(&patch.target_digest_blake3),
            prev_audit_hash: None,
            content_blake3_hex: patch_digest_hex.clone(),
            audit_hash: patch_digest_hex,
            author: author.into(),
            reason: reason.into(),
            protected_mod_ids,
            protected_stage_ids,
            strategy_delta,
            checkpoint_policy_delta,
            stage_deltas,
            mount_edge_deltas,
            protected_mod_deltas,
            protected_stage_deltas,
            verdict,
            approval_token_present: options
                .approval_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty()),
            audit_findings,
            conflicts,
            rollback_plan_available,
            expected_content_blake3_hex: expected_digest,
        }
    }

    #[cfg(feature = "debug-overlay")]
    fn from_persist_snapshot(snapshot: &PersistPatchSnapshot) -> Self {
        let protected_mod_ids = snapshot.protected_mod_ids.clone();
        let protected_stage_ids = snapshot.protected_stage_ids.clone();

        let strategy_delta =
            snapshot
                .strategy_delta
                .as_ref()
                .map(|sd| ModHotReloadPlanStrategyDeltaInput {
                    before: sd.before.into(),
                    after: sd.after.into(),
                });

        let checkpoint_policy_delta = snapshot.checkpoint_policy_delta.as_ref().map(|cpd| {
            ModHotReloadPlanCheckpointPolicyDeltaInput {
                before_require_atomic_checkpoint: cpd.before.require_atomic_checkpoint,
                after_require_atomic_checkpoint: cpd.after.require_atomic_checkpoint,
                before_guarded_mod_count: cpd.before.guarded_mod_ids.len(),
                after_guarded_mod_count: cpd.after.guarded_mod_ids.len(),
                before_rollback_asset_count: cpd.before.rollback_asset_digests.len(),
                after_rollback_asset_count: cpd.after.rollback_asset_digests.len(),
                baseline_load_plan_digest_hex: cpd.after.baseline_load_plan_digest_hex.clone(),
                baseline_overlay_digest_hex: cpd.after.baseline_overlay_digest_hex.clone(),
            }
        });

        let mut stage_deltas = Vec::with_capacity(snapshot.stage_deltas.len());
        for sd in snapshot.stage_deltas.values() {
            let mut affected_mods = BTreeSet::new();
            if let Some(before) = &sd.before {
                for step in before.steps.values() {
                    affected_mods.insert(step.mod_id.clone());
                }
            }
            if let Some(after) = &sd.after {
                for step in after.steps.values() {
                    affected_mods.insert(step.mod_id.clone());
                }
            }
            let protected_stage = protected_stage_ids.contains(&sd.stage_id)
                || sd.before.as_ref().is_some_and(|s| s.protected)
                || sd.after.as_ref().is_some_and(|s| s.protected);
            stage_deltas.push(ModHotReloadPlanStageDeltaInput {
                stage_id: sd.stage_id.clone(),
                op: sd.kind.into(),
                phase: sd
                    .after
                    .as_ref()
                    .or(sd.before.as_ref())
                    .map(|s| s.phase.into()),
                order_index: sd
                    .after
                    .as_ref()
                    .or(sd.before.as_ref())
                    .map(|s| s.order_index),
                before_strategy: sd.before.as_ref().map(|s| s.strategy.into()),
                after_strategy: sd.after.as_ref().map(|s| s.strategy.into()),
                before_atomic_barrier: sd.before.as_ref().map(|s| s.atomic_checkpoint_barrier),
                after_atomic_barrier: sd.after.as_ref().map(|s| s.atomic_checkpoint_barrier),
                protected_stage,
                before_step_count: sd.before.as_ref().map_or(0, |s| s.steps.len()),
                after_step_count: sd.after.as_ref().map_or(0, |s| s.steps.len()),
                affected_mods,
            });
        }

        let mut mount_edge_deltas = Vec::with_capacity(snapshot.mount_edge_deltas.len());
        for md in snapshot.mount_edge_deltas.values() {
            let spec = md.after.as_ref().or(md.before.as_ref());
            let (source_mod_id, target_mod_id, mount_id, asset_path) = match spec {
                Some(edge) => (
                    edge.source_mod_id.clone(),
                    edge.target_mod_id.clone(),
                    edge.mount_id.clone(),
                    edge.asset_path.clone(),
                ),
                None => (String::new(), String::new(), String::new(), String::new()),
            };
            let touches_protected_mod = protected_mod_ids.contains(&source_mod_id)
                || protected_mod_ids.contains(&target_mod_id);
            mount_edge_deltas.push(ModHotReloadPlanMountEdgeDeltaInput {
                edge_id: md.edge_id.clone(),
                op: md.kind.into(),
                source_mod_id,
                target_mod_id,
                mount_id,
                asset_path,
                before_hard_dependency: md.before.as_ref().map(|e| e.hard_dependency),
                after_hard_dependency: md.after.as_ref().map(|e| e.hard_dependency),
                touches_protected_mod,
            });
        }

        let protected_mod_deltas = snapshot
            .protected_mod_deltas
            .values()
            .map(|d| ModHotReloadPlanProtectedDeltaInput {
                target_id: d.mod_id.clone(),
                op: d.kind.into(),
            })
            .collect();

        let protected_stage_deltas = snapshot
            .protected_stage_deltas
            .values()
            .map(|d| ModHotReloadPlanProtectedDeltaInput {
                target_id: d.stage_id.clone(),
                op: d.kind.into(),
            })
            .collect();

        let audit_findings = snapshot
            .preflight_audit
            .findings
            .iter()
            .map(
                |f: &PersistAuditFinding| ModHotReloadPlanDeltaAuditFindingInput {
                    code: f.code.clone(),
                    severity: f.severity.into(),
                    subject: f.target.clone(),
                    message: f.message.clone(),
                },
            )
            .collect();

        let expected_content = snapshot.compute_content_blake3_hex().ok();

        Self {
            schema_version: snapshot.schema_version,
            patch_id: snapshot.patch_id.clone(),
            sequence: snapshot.sequence,
            workspace_id: snapshot.workspace_id.clone(),
            plan_id: snapshot.plan_id.clone(),
            base_revision: snapshot.base_revision,
            target_revision: snapshot.target_revision,
            base_snapshot_blake3_hex: snapshot.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: snapshot.target_snapshot_blake3_hex.clone(),
            prev_audit_hash: snapshot.prev_audit_hash.clone(),
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            audit_hash: snapshot.audit_hash.clone(),
            author: snapshot.author.clone(),
            reason: snapshot.reason.clone(),
            protected_mod_ids,
            protected_stage_ids,
            strategy_delta,
            checkpoint_policy_delta,
            stage_deltas,
            mount_edge_deltas,
            protected_mod_deltas,
            protected_stage_deltas,
            verdict: snapshot.preflight_audit.verdict.into(),
            approval_token_present: snapshot.approval_notes.contains_key("approval_token"),
            audit_findings,
            conflicts: Vec::new(),
            rollback_plan_available: snapshot.preflight_audit.verdict
                != PersistPreflightVerdict::Blocked,
            expected_content_blake3_hex: expected_content,
        }
    }
}

/// 隔离区损坏文件输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchQuarantineInput {
    pub file_name: String,
    pub reason: String,
}

/// 存储恢复报告输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchRecoveryInput {
    pub restored_from: Option<ModHotReloadPlanDeltaPatchRecoverySourceView>,
    pub active_sequence: Option<u64>,
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModHotReloadPlanDeltaPatchQuarantineInput>,
    pub pruned_quarantine_files: Vec<String>,
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistRecoveryReport> for ModHotReloadPlanDeltaPatchRecoveryInput {
    fn from(report: &PersistRecoveryReport) -> Self {
        Self {
            restored_from: report.restored_from.map(Into::into),
            active_sequence: report.active_sequence,
            removed_temp_files: report.removed_temp_files.clone(),
            cleaned_backups: report.cleaned_backups.clone(),
            quarantined_files: report
                .quarantined_files
                .iter()
                .map(|q| ModHotReloadPlanDeltaPatchQuarantineInput {
                    file_name: q.quarantined_path.clone(),
                    reason: q.reason.clone(),
                })
                .collect(),
            pruned_quarantine_files: report.pruned_quarantine_files.clone(),
        }
    }
}

/// 面板顶层输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchPanelInput {
    pub active_sequence: Option<u64>,
    pub snapshots: Vec<ModHotReloadPlanDeltaPatchSnapshotInput>,
    pub recovery: Option<ModHotReloadPlanDeltaPatchRecoveryInput>,
    pub extra_quarantine_files: Vec<ModHotReloadPlanDeltaPatchQuarantineInput>,
}

// ============================================================================
// Filter & Pagination
// ============================================================================

/// 面板多维过滤、排序与分页配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchFilter {
    pub workspace_id: Option<String>,
    pub plan_id: Option<String>,
    pub patch_id_contains: Option<String>,
    pub author_contains: Option<String>,
    pub scope: Option<ModHotReloadPlanDeltaEntryScopeView>,
    pub op_kind: Option<ModHotReloadPlanDeltaOpKindView>,
    pub min_severity: Option<ModHotReloadPlanDeltaPatchSeverity>,
    pub verdict: Option<ModHotReloadPlanDeltaPreflightVerdictView>,
    pub only_protected: bool,
    pub only_with_conflicts: bool,
    pub only_cold_restart_downgrade: bool,
    pub only_rollback_blocked: bool,
    pub patch_sort: ModHotReloadPlanDeltaPatchSortOrder,
    pub entry_sort: ModHotReloadPlanDeltaEntrySortOrder,
    /// 0-based 页码。
    pub page_index: usize,
    /// 每页最大补丁数；`None` 或 `Some(0)` 表示返回全部匹配项。
    pub page_size: Option<usize>,
}

/// 分页元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPaginationMeta {
    pub page_index: usize,
    pub page_size: Option<usize>,
    pub total_matched_patches: usize,
    pub total_pages: usize,
    pub returned_patches: usize,
    pub has_prev_page: bool,
    pub has_next_page: bool,
}

// ============================================================================
// Snapshot Rows, Diagnostics & Summary
// ============================================================================

/// 单条规范化变更行（统一承载策略/检查点/阶段/挂载边/受保护集合变更）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaChangeRow {
    pub scope: ModHotReloadPlanDeltaEntryScopeView,
    pub key: String,
    pub op: ModHotReloadPlanDeltaOpKindView,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub protected_zone: bool,
    pub cold_restart_downgrade: bool,
    pub atomic_checkpoint_relaxed: bool,
    pub before_summary: Option<String>,
    pub after_summary: Option<String>,
    pub affected_mods: BTreeSet<String>,
}

/// 审计发现行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaAuditFindingRow {
    pub code: String,
    pub severity: ModHotReloadPlanDeltaAuditSeverityView,
    pub panel_severity: ModHotReloadPlanDeltaPatchSeverity,
    pub subject: String,
    pub message: String,
}

/// 并发补丁冲突诊断行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaConflictRow {
    pub kind: ModHotReloadPlanDeltaConflictKindView,
    pub subject: String,
    pub message: String,
    pub counterpart_patch_id: Option<String>,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
}

/// 单个补丁的回滚诊断视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaRollbackDiagnostics {
    pub readiness: ModHotReloadPlanDeltaRollbackReadiness,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub rollback_plan_available: bool,
    pub requires_protected_approval: bool,
    pub requires_cold_restart_downgrade_approval: bool,
    pub atomic_checkpoint_relaxed: bool,
    pub blocking_reasons: Vec<String>,
}

/// 单个补丁快照的规范化面板行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchSnapshotRow {
    pub schema_version: u32,
    pub patch_id: String,
    pub sequence: u64,
    pub is_active: bool,
    pub workspace_id: String,
    pub plan_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub prev_audit_hash: Option<String>,
    pub content_blake3_hex: String,
    pub audit_hash: String,
    pub author: String,
    pub reason: String,
    pub verdict: ModHotReloadPlanDeltaPreflightVerdictView,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub risk_score: u32,
    pub approval_token_present: bool,
    pub content_digest_verified: bool,
    pub audit_chain_valid: bool,
    pub cold_restart_downgrade_detected: bool,
    pub atomic_checkpoint_relaxed: bool,
    pub protected_zone_touched: bool,
    pub total_operations: usize,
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
    pub changes: Vec<ModHotReloadPlanDeltaChangeRow>,
    pub audit_findings: Vec<ModHotReloadPlanDeltaAuditFindingRow>,
    pub conflicts: Vec<ModHotReloadPlanDeltaConflictRow>,
    pub rollback_diagnostics: ModHotReloadPlanDeltaRollbackDiagnostics,
}

/// 隔离区文件行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchQuarantineRow {
    pub file_name: String,
    pub reason: String,
}

/// 面板诊断告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchAlert {
    pub kind: ModHotReloadPlanDeltaPatchAlertKind,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub sequence: Option<u64>,
    pub patch_id: Option<String>,
    pub subject: String,
    pub message: String,
}

/// 面板统计汇总（纯整数 + BPS 比率）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchSummary {
    pub total_patches: usize,
    pub matched_patches: usize,
    pub returned_patches: usize,
    pub active_sequence: Option<u64>,
    pub health_status: ModHotReloadPlanDeltaPatchHealthStatus,
    pub approved_count: usize,
    pub warning_count: usize,
    pub blocked_count: usize,
    pub rollback_ready_count: usize,
    pub rollback_approval_required_count: usize,
    pub rollback_blocked_count: usize,
    pub protected_touch_count: usize,
    pub cold_restart_downgrade_count: usize,
    pub atomic_checkpoint_relaxed_count: usize,
    pub total_operations: usize,
    pub total_conflicts: usize,
    pub patches_with_conflicts: usize,
    pub audit_chain_broken_count: usize,
    pub tampered_digest_count: usize,
    pub quarantine_count: usize,
    pub alert_count: usize,
    pub critical_alert_count: usize,
    pub warning_alert_count: usize,
    pub approved_ratio_bps: u32,
    pub rollback_ready_ratio_bps: u32,
    pub protected_touch_ratio_bps: u32,
    pub conflict_ratio_bps: u32,
}

// ============================================================================
// Zero-Side-Effect Apply & Rollback Simulation
// ============================================================================

/// 零副作用应用与回滚演练结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaSimulationOutcome {
    pub workspace_id: String,
    pub plan_id: String,
    pub baseline_revision: u64,
    pub baseline_digest_hex: String,
    pub preflight_passed: bool,
    pub idempotent_replay: bool,
    pub forward_apply_succeeded: bool,
    pub applied_revision: Option<u64>,
    pub applied_digest_hex: Option<String>,
    pub rollback_plan_built: bool,
    pub rollback_apply_succeeded: bool,
    pub rollback_restored_baseline_digest: bool,
    pub rollback_digest_hex: Option<String>,
    pub rollback_readiness: ModHotReloadPlanDeltaRollbackReadiness,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub diagnostic_findings: Vec<ModHotReloadPlanDeltaAuditFindingRow>,
    pub failure_reason: Option<String>,
}

/// 对给定基线快照与补丁执行零副作用沙盒应用与回滚演练。
#[must_use]
pub fn simulate_mod_hot_reload_plan_delta_apply_and_rollback(
    baseline: &ModHotReloadPlanSnapshot,
    patch: &ModHotReloadPlanDeltaPatch,
    options: &ModHotReloadPlanDeltaPreflightOptions,
) -> ModHotReloadPlanDeltaSimulationOutcome {
    let baseline_digest_hex = encode_hex32(&baseline.snapshot_digest_blake3);
    let diag = diagnose_mod_hot_reload_plan_delta_with_options(baseline, patch, options);
    let diagnostic_findings: Vec<ModHotReloadPlanDeltaAuditFindingRow> = diag
        .diagnostics
        .iter()
        .map(|d| {
            let sev: ModHotReloadPlanDeltaAuditSeverityView = d.severity.into();
            ModHotReloadPlanDeltaAuditFindingRow {
                code: diagnostic_code_as_str(d.code).to_owned(),
                severity: sev,
                panel_severity: classify_mod_hot_reload_plan_delta_audit_severity(sev),
                subject: d.subject.clone(),
                message: d.message.clone(),
            }
        })
        .collect();

    let (
        forward_apply_succeeded,
        applied_revision,
        applied_digest_hex,
        rollback_plan_built,
        rollback_apply_succeeded,
        rollback_restored_baseline_digest,
        rollback_digest_hex,
        failure_reason,
    ) = match apply_mod_hot_reload_plan_delta_cloned_with_options(baseline, patch, options) {
        Ok((applied_snapshot, outcome)) => {
            let applied_hex = encode_hex32(&applied_snapshot.snapshot_digest_blake3);
            match build_mod_hot_reload_plan_rollback_plan(baseline, patch) {
                Ok(rollback_plan) => {
                    match apply_mod_hot_reload_plan_delta_rollback_cloned(
                        &applied_snapshot,
                        &rollback_plan,
                    ) {
                        Ok((rolled_back, _)) => {
                            let rb_hex = encode_hex32(&rolled_back.snapshot_digest_blake3);
                            let restored = rb_hex == baseline_digest_hex
                                && rolled_back.revision == baseline.revision;
                            let fail = if restored {
                                None
                            } else {
                                Some(
                                    "rollback digest or revision did not match baseline".to_owned(),
                                )
                            };
                            (
                                true,
                                Some(outcome.new_revision),
                                Some(applied_hex),
                                true,
                                true,
                                restored,
                                Some(rb_hex),
                                fail,
                            )
                        }
                        Err(err) => (
                            true,
                            Some(outcome.new_revision),
                            Some(applied_hex),
                            true,
                            false,
                            false,
                            None,
                            Some(format!("rollback apply failed: {err}")),
                        ),
                    }
                }
                Err(err) => (
                    true,
                    Some(outcome.new_revision),
                    Some(applied_hex),
                    false,
                    false,
                    false,
                    None,
                    Some(format!("rollback plan build failed: {err}")),
                ),
            }
        }
        Err(err) => (
            false,
            None,
            None,
            build_mod_hot_reload_plan_rollback_plan(baseline, patch).is_ok(),
            false,
            false,
            None,
            Some(format!("forward apply failed: {err}")),
        ),
    };

    let rollback_readiness = if forward_apply_succeeded && rollback_restored_baseline_digest {
        ModHotReloadPlanDeltaRollbackReadiness::Ready
    } else if rollback_plan_built && !forward_apply_succeeded {
        ModHotReloadPlanDeltaRollbackReadiness::RequiresApproval
    } else {
        ModHotReloadPlanDeltaRollbackReadiness::Blocked
    };

    let severity = if !diag.passed || !forward_apply_succeeded || !rollback_restored_baseline_digest
    {
        ModHotReloadPlanDeltaPatchSeverity::Critical
    } else if diag.summary.warning_count > 0 {
        ModHotReloadPlanDeltaPatchSeverity::Warning
    } else {
        ModHotReloadPlanDeltaPatchSeverity::Ok
    };

    ModHotReloadPlanDeltaSimulationOutcome {
        workspace_id: baseline.workspace_id.clone(),
        plan_id: baseline.plan_id.clone(),
        baseline_revision: baseline.revision,
        baseline_digest_hex,
        preflight_passed: diag.passed,
        idempotent_replay: diag.idempotent_replay,
        forward_apply_succeeded,
        applied_revision,
        applied_digest_hex,
        rollback_plan_built,
        rollback_apply_succeeded,
        rollback_restored_baseline_digest,
        rollback_digest_hex,
        rollback_readiness,
        severity,
        diagnostic_findings,
        failure_reason,
    }
}

/// 检测两个 assets 补丁之间的并发冲突，返回面板冲突诊断行。
#[must_use]
pub fn inspect_mod_hot_reload_plan_patch_conflicts(
    left: &ModHotReloadPlanDeltaPatch,
    right: &ModHotReloadPlanDeltaPatch,
) -> Vec<ModHotReloadPlanDeltaConflictRow> {
    let Ok(report) = detect_mod_hot_reload_plan_patch_conflicts(left, right) else {
        return Vec::new();
    };
    let counterpart = Some(encode_hex32(&report.right_patch_digest_blake3));
    let mut rows: Vec<ModHotReloadPlanDeltaConflictRow> = report
        .conflicts
        .iter()
        .map(|item| ModHotReloadPlanDeltaConflictRow {
            kind: item.kind.into(),
            subject: item.subject.clone(),
            message: item.message.clone(),
            counterpart_patch_id: counterpart.clone(),
            severity: ModHotReloadPlanDeltaPatchSeverity::Critical,
        })
        .collect();
    rows.sort_by(|a, b| (a.kind, &a.subject, &a.message).cmp(&(b.kind, &b.subject, &b.message)));
    rows
}

// ============================================================================
// Cross-Sequence Version Diff
// ============================================================================

/// 变更条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaEntryDiffRow {
    pub scope: ModHotReloadPlanDeltaEntryScopeView,
    pub key: String,
    pub diff_kind: ModHotReloadPlanDeltaDiffKindView,
    pub from_op: Option<ModHotReloadPlanDeltaOpKindView>,
    pub to_op: Option<ModHotReloadPlanDeltaOpKindView>,
    pub from_summary: Option<String>,
    pub to_summary: Option<String>,
}

/// 跨版本风险跃迁行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaRiskTransitionRow {
    pub kind: ModHotReloadPlanDeltaRiskTransitionKind,
    pub severity: ModHotReloadPlanDeltaPatchSeverity,
    pub detail: String,
}

/// 两个补丁快照之间的确定性版本差异。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchVersionDiff {
    pub schema_version: u32,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub from_verdict: ModHotReloadPlanDeltaPreflightVerdictView,
    pub to_verdict: ModHotReloadPlanDeltaPreflightVerdictView,
    pub from_rollback_readiness: ModHotReloadPlanDeltaRollbackReadiness,
    pub to_rollback_readiness: ModHotReloadPlanDeltaRollbackReadiness,
    pub operation_count_delta: i64,
    pub conflict_count_delta: i64,
    pub entry_diffs: Vec<ModHotReloadPlanDeltaEntryDiffRow>,
    pub risk_transitions: Vec<ModHotReloadPlanDeltaRiskTransitionRow>,
    pub diff_digest_blake3_hex: String,
}

impl ModHotReloadPlanDeltaPatchVersionDiff {
    #[must_use]
    pub fn compute_diff_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.from_sequence.to_le_bytes());
        hasher.update(&self.to_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.from_patch_id);
        hash_str(&mut hasher, &self.to_patch_id);
        hash_str(&mut hasher, self.from_verdict.as_str());
        hash_str(&mut hasher, self.to_verdict.as_str());
        hash_str(&mut hasher, self.from_rollback_readiness.as_str());
        hash_str(&mut hasher, self.to_rollback_readiness.as_str());
        hasher.update(&self.operation_count_delta.to_le_bytes());
        hasher.update(&self.conflict_count_delta.to_le_bytes());
        hasher.update(&(self.entry_diffs.len() as u64).to_le_bytes());
        for d in &self.entry_diffs {
            hash_str(&mut hasher, d.scope.as_str());
            hash_str(&mut hasher, &d.key);
            hash_str(&mut hasher, d.diff_kind.as_str());
            hash_opt_str(&mut hasher, d.from_op.map(|o| o.as_str()));
            hash_opt_str(&mut hasher, d.to_op.map(|o| o.as_str()));
            hash_opt_str(&mut hasher, d.from_summary.as_deref());
            hash_opt_str(&mut hasher, d.to_summary.as_deref());
        }
        hasher.update(&(self.risk_transitions.len() as u64).to_le_bytes());
        for t in &self.risk_transitions {
            hash_str(&mut hasher, t.kind.as_str());
            hash_str(&mut hasher, t.severity.as_str());
            hash_str(&mut hasher, &t.detail);
        }
        hasher.finalize().to_hex().to_string()
    }

    #[must_use]
    pub fn verify_diff_digest(&self) -> bool {
        self.compute_diff_digest() == self.diff_digest_blake3_hex
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_ron_lf_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_json_lf_into(self, buf)
    }
}

/// 比较两个补丁快照行，生成确定性差异与风险跃迁分析。
#[must_use]
pub fn diff_mod_hot_reload_plan_delta_patch_snapshots(
    from: &ModHotReloadPlanDeltaPatchSnapshotRow,
    to: &ModHotReloadPlanDeltaPatchSnapshotRow,
) -> ModHotReloadPlanDeltaPatchVersionDiff {
    let mut from_map: BTreeMap<
        (ModHotReloadPlanDeltaEntryScopeView, String),
        &ModHotReloadPlanDeltaChangeRow,
    > = BTreeMap::new();
    for row in &from.changes {
        from_map.insert((row.scope, row.key.clone()), row);
    }

    let mut to_map: BTreeMap<
        (ModHotReloadPlanDeltaEntryScopeView, String),
        &ModHotReloadPlanDeltaChangeRow,
    > = BTreeMap::new();
    for row in &to.changes {
        to_map.insert((row.scope, row.key.clone()), row);
    }

    let mut all_keys: BTreeSet<(ModHotReloadPlanDeltaEntryScopeView, String)> = BTreeSet::new();
    for k in from_map.keys() {
        all_keys.insert(k.clone());
    }
    for k in to_map.keys() {
        all_keys.insert(k.clone());
    }

    let mut entry_diffs = Vec::new();
    for (scope, key) in all_keys {
        match (
            from_map.get(&(scope, key.clone())),
            to_map.get(&(scope, key.clone())),
        ) {
            (None, Some(after)) => entry_diffs.push(ModHotReloadPlanDeltaEntryDiffRow {
                scope,
                key,
                diff_kind: ModHotReloadPlanDeltaDiffKindView::Added,
                from_op: None,
                to_op: Some(after.op),
                from_summary: None,
                to_summary: after
                    .after_summary
                    .clone()
                    .or_else(|| after.before_summary.clone()),
            }),
            (Some(before), None) => entry_diffs.push(ModHotReloadPlanDeltaEntryDiffRow {
                scope,
                key,
                diff_kind: ModHotReloadPlanDeltaDiffKindView::Removed,
                from_op: Some(before.op),
                to_op: None,
                from_summary: before
                    .after_summary
                    .clone()
                    .or_else(|| before.before_summary.clone()),
                to_summary: None,
            }),
            (Some(before), Some(after)) => {
                if before.op != after.op
                    || before.before_summary != after.before_summary
                    || before.after_summary != after.after_summary
                    || before.severity != after.severity
                {
                    entry_diffs.push(ModHotReloadPlanDeltaEntryDiffRow {
                        scope,
                        key,
                        diff_kind: ModHotReloadPlanDeltaDiffKindView::Modified,
                        from_op: Some(before.op),
                        to_op: Some(after.op),
                        from_summary: before
                            .after_summary
                            .clone()
                            .or_else(|| before.before_summary.clone()),
                        to_summary: after
                            .after_summary
                            .clone()
                            .or_else(|| after.before_summary.clone()),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut risk_transitions = Vec::new();
    if !from.cold_restart_downgrade_detected && to.cold_restart_downgrade_detected {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ColdRestartDowngraded,
            severity: ModHotReloadPlanDeltaPatchSeverity::Critical,
            detail: format!(
                "seq {} introduced ColdRestartRequired downgrade",
                to.sequence
            ),
        });
    } else if from.cold_restart_downgrade_detected && !to.cold_restart_downgrade_detected {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ColdRestartRestored,
            severity: ModHotReloadPlanDeltaPatchSeverity::Ok,
            detail: format!("seq {} cleared ColdRestartRequired downgrade", to.sequence),
        });
    }

    if !from.atomic_checkpoint_relaxed && to.atomic_checkpoint_relaxed {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::AtomicCheckpointRelaxed,
            severity: ModHotReloadPlanDeltaPatchSeverity::Critical,
            detail: format!(
                "seq {} relaxed atomic checkpoint barrier/policy",
                to.sequence
            ),
        });
    } else if from.atomic_checkpoint_relaxed && !to.atomic_checkpoint_relaxed {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::AtomicCheckpointTightened,
            severity: ModHotReloadPlanDeltaPatchSeverity::Ok,
            detail: format!(
                "seq {} restored atomic checkpoint barrier/policy",
                to.sequence
            ),
        });
    }

    if (to.protected_mods_removed + to.protected_stages_removed)
        > (from.protected_mods_removed + from.protected_stages_removed)
    {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ProtectedZoneReduced,
            severity: ModHotReloadPlanDeltaPatchSeverity::Warning,
            detail: format!(
                "protected removals increased from {} to {}",
                from.protected_mods_removed + from.protected_stages_removed,
                to.protected_mods_removed + to.protected_stages_removed
            ),
        });
    } else if (to.protected_mods_added + to.protected_stages_added)
        > (from.protected_mods_added + from.protected_stages_added)
    {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ProtectedZoneExpanded,
            severity: ModHotReloadPlanDeltaPatchSeverity::Ok,
            detail: format!(
                "protected additions increased from {} to {}",
                from.protected_mods_added + from.protected_stages_added,
                to.protected_mods_added + to.protected_stages_added
            ),
        });
    }

    let from_rb = from.rollback_diagnostics.readiness;
    let to_rb = to.rollback_diagnostics.readiness;
    if to_rb > from_rb {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::RollbackDegraded,
            severity: classify_mod_hot_reload_plan_delta_rollback_severity(to_rb),
            detail: format!(
                "rollback readiness degraded: {} -> {}",
                from_rb.as_str(),
                to_rb.as_str()
            ),
        });
    } else if to_rb < from_rb {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::RollbackRecovered,
            severity: ModHotReloadPlanDeltaPatchSeverity::Ok,
            detail: format!(
                "rollback readiness improved: {} -> {}",
                from_rb.as_str(),
                to_rb.as_str()
            ),
        });
    }

    if to.conflicts.len() > from.conflicts.len() {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ConflictsIntroduced,
            severity: ModHotReloadPlanDeltaPatchSeverity::Critical,
            detail: format!(
                "conflict count increased from {} to {}",
                from.conflicts.len(),
                to.conflicts.len()
            ),
        });
    } else if to.conflicts.len() < from.conflicts.len() {
        risk_transitions.push(ModHotReloadPlanDeltaRiskTransitionRow {
            kind: ModHotReloadPlanDeltaRiskTransitionKind::ConflictsResolved,
            severity: ModHotReloadPlanDeltaPatchSeverity::Ok,
            detail: format!(
                "conflict count decreased from {} to {}",
                from.conflicts.len(),
                to.conflicts.len()
            ),
        });
    }

    let mut diff = ModHotReloadPlanDeltaPatchVersionDiff {
        schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_verdict: from.verdict,
        to_verdict: to.verdict,
        from_rollback_readiness: from_rb,
        to_rollback_readiness: to_rb,
        operation_count_delta: (to.total_operations as i64) - (from.total_operations as i64),
        conflict_count_delta: (to.conflicts.len() as i64) - (from.conflicts.len() as i64),
        entry_diffs,
        risk_transitions,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_diff_digest();
    diff
}

// ============================================================================
// Validation Report
// ============================================================================

/// 确定性校验报表（支持 JSON / Markdown / 文本摘要 / RON 导出与摘要验签）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchValidationReport {
    pub schema_version: u32,
    pub upstream_delta_schema_version: u32,
    pub panel_state_hash: String,
    pub health_status: ModHotReloadPlanDeltaPatchHealthStatus,
    pub passed: bool,
    pub summary: ModHotReloadPlanDeltaPatchSummary,
    pub alerts: Vec<ModHotReloadPlanDeltaPatchAlert>,
    pub report_digest_blake3_hex: String,
}

impl ModHotReloadPlanDeltaPatchValidationReport {
    #[must_use]
    pub fn compute_report_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.upstream_delta_schema_version.to_le_bytes());
        hash_str(&mut hasher, &self.panel_state_hash);
        hash_str(&mut hasher, self.health_status.as_str());
        hasher.update(&[u8::from(self.passed)]);
        hasher.update(&(self.summary.total_patches as u64).to_le_bytes());
        hasher.update(&(self.summary.blocked_count as u64).to_le_bytes());
        hasher.update(&(self.summary.total_conflicts as u64).to_le_bytes());
        hasher.update(&(self.summary.audit_chain_broken_count as u64).to_le_bytes());
        hasher.update(&(self.summary.tampered_digest_count as u64).to_le_bytes());
        hasher.update(&(self.alerts.len() as u64).to_le_bytes());
        for alert in &self.alerts {
            hash_str(&mut hasher, alert.kind.as_str());
            hash_str(&mut hasher, alert.severity.as_str());
            hash_opt_u64(&mut hasher, alert.sequence);
            hash_opt_str(&mut hasher, alert.patch_id.as_deref());
            hash_str(&mut hasher, &alert.subject);
            hash_str(&mut hasher, &alert.message);
        }
        hasher.finalize().to_hex().to_string()
    }

    #[must_use]
    pub fn verify_report_digest(&self) -> bool {
        self.compute_report_digest() == self.report_digest_blake3_hex
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_ron_lf_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_json_lf_into(self, buf)
    }

    /// 导出结构化 Markdown 校验报表。
    #[must_use]
    pub fn to_markdown_report(&self) -> String {
        let mut buf = String::new();
        self.to_markdown_report_into(&mut buf);
        buf
    }

    /// 将 Markdown 校验报表写入复用缓冲。
    pub fn to_markdown_report_into(&self, buf: &mut String) {
        buf.clear();
        let _ = writeln!(buf, "# Mod Hot Reload Plan Delta Patch Validation Report");
        let _ = writeln!(buf);
        let _ = writeln!(buf, "- **Schema Version**: {}", self.schema_version);
        let _ = writeln!(
            buf,
            "- **Upstream Delta Schema**: {}",
            self.upstream_delta_schema_version
        );
        let _ = writeln!(buf, "- **Health**: `{}`", self.health_status.as_str());
        let _ = writeln!(buf, "- **Passed**: `{}`", self.passed);
        let _ = writeln!(buf, "- **Panel State Hash**: `{}`", self.panel_state_hash);
        let _ = writeln!(
            buf,
            "- **Report Digest**: `{}`",
            self.report_digest_blake3_hex
        );
        let _ = writeln!(buf);
        let _ = writeln!(buf, "## Summary");
        let _ = writeln!(buf);
        let _ = writeln!(buf, "| Metric | Value |");
        let _ = writeln!(buf, "| --- | ---: |");
        let _ = writeln!(buf, "| Total Patches | {} |", self.summary.total_patches);
        let _ = writeln!(
            buf,
            "| Approved / Warning / Blocked | {} / {} / {} |",
            self.summary.approved_count, self.summary.warning_count, self.summary.blocked_count
        );
        let _ = writeln!(
            buf,
            "| Rollback Ready / Approval / Blocked | {} / {} / {} |",
            self.summary.rollback_ready_count,
            self.summary.rollback_approval_required_count,
            self.summary.rollback_blocked_count
        );
        let _ = writeln!(
            buf,
            "| Total Operations | {} |",
            self.summary.total_operations
        );
        let _ = writeln!(
            buf,
            "| Conflicts (Patches) | {} ({}) |",
            self.summary.total_conflicts, self.summary.patches_with_conflicts
        );
        let _ = writeln!(
            buf,
            "| Protected Touches | {} |",
            self.summary.protected_touch_count
        );
        let _ = writeln!(
            buf,
            "| Cold Restart Downgrades | {} |",
            self.summary.cold_restart_downgrade_count
        );
        let _ = writeln!(
            buf,
            "| Approved Ratio (bps) | {} |",
            self.summary.approved_ratio_bps
        );
        let _ = writeln!(
            buf,
            "| Rollback Ready Ratio (bps) | {} |",
            self.summary.rollback_ready_ratio_bps
        );
        if !self.alerts.is_empty() {
            let _ = writeln!(buf);
            let _ = writeln!(buf, "## Alerts ({})", self.alerts.len());
            let _ = writeln!(buf);
            for alert in &self.alerts {
                let seq_tag = alert
                    .sequence
                    .map_or_else(|| "-".to_owned(), |s| format!("seq#{s}"));
                let _ = writeln!(
                    buf,
                    "- `[{}]` `{}` ({seq_tag}, `{}`): {}",
                    alert.severity.as_str(),
                    alert.kind.as_str(),
                    alert.subject,
                    alert.message
                );
            }
        }
    }

    /// 导出简洁单段文本摘要。
    #[must_use]
    pub fn to_text_summary(&self) -> String {
        format!(
            "health={} passed={} patches={}/{} approved={} warning={} blocked={} rollback_ready={} conflicts={} alerts={} digest={}",
            self.health_status.as_str(),
            self.passed,
            self.summary.returned_patches,
            self.summary.total_patches,
            self.summary.approved_count,
            self.summary.warning_count,
            self.summary.blocked_count,
            self.summary.rollback_ready_count,
            self.summary.total_conflicts,
            self.summary.alert_count,
            &self.report_digest_blake3_hex[..16.min(self.report_digest_blake3_hex.len())]
        )
    }
}

// ============================================================================
// Panel Snapshot
// ============================================================================

/// 面板完整只读状态快照（含域分离 BLAKE3 状态摘要）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModHotReloadPlanDeltaPatchPanelSnapshot {
    pub schema_version: u32,
    pub upstream_delta_schema_version: u32,
    pub active_sequence: Option<u64>,
    pub recovery_source: Option<ModHotReloadPlanDeltaPatchRecoverySourceView>,
    pub recovery_removed_temp_count: usize,
    pub recovery_cleaned_backup_count: usize,
    pub pagination: ModHotReloadPlanDeltaPaginationMeta,
    pub summary: ModHotReloadPlanDeltaPatchSummary,
    pub patches: Vec<ModHotReloadPlanDeltaPatchSnapshotRow>,
    pub quarantine: Vec<ModHotReloadPlanDeltaPatchQuarantineRow>,
    pub alerts: Vec<ModHotReloadPlanDeltaPatchAlert>,
    pub state_hash_blake3_hex: String,
}

impl ModHotReloadPlanDeltaPatchPanelSnapshot {
    /// 从解耦输入构建规范化、已验证的面板快照。
    #[must_use]
    pub fn from_input(input: &ModHotReloadPlanDeltaPatchPanelInput) -> Self {
        let mut sorted_inputs: Vec<&ModHotReloadPlanDeltaPatchSnapshotInput> =
            input.snapshots.iter().collect();
        sorted_inputs.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        });

        let active_seq = input
            .active_sequence
            .or_else(|| input.recovery.as_ref().and_then(|r| r.active_sequence))
            .or_else(|| sorted_inputs.last().map(|s| s.sequence));

        let mut audit_chain_prev: Option<String> = None;
        let mut patches = Vec::with_capacity(sorted_inputs.len());
        let mut alerts = Vec::new();

        for (idx, snap) in sorted_inputs.iter().enumerate() {
            let audit_chain_valid = match (&snap.prev_audit_hash, &audit_chain_prev) {
                (None, None) => true,
                (Some(prev), None) => idx == 0 && prev == GENESIS_AUDIT_HASH_HEX,
                (Some(prev), Some(expected)) => prev == expected,
                (None, Some(_)) => false,
            };
            audit_chain_prev = Some(snap.audit_hash.clone());

            let content_digest_verified = snap
                .expected_content_blake3_hex
                .as_ref()
                .is_none_or(|expected| expected == &snap.content_blake3_hex);

            let row = build_snapshot_row(
                snap,
                active_seq == Some(snap.sequence),
                audit_chain_valid,
                content_digest_verified,
            );
            collect_patch_alerts(&row, &mut alerts);
            patches.push(row);
        }

        // 默认按序列号降序展示最新补丁在前。
        sort_patch_rows(
            &mut patches,
            ModHotReloadPlanDeltaPatchSortOrder::SequenceDesc,
        );

        let mut quarantine_map: BTreeMap<String, String> = BTreeMap::new();
        if let Some(rec) = &input.recovery {
            for q in &rec.quarantined_files {
                quarantine_map.insert(q.file_name.clone(), q.reason.clone());
            }
        }
        for q in &input.extra_quarantine_files {
            quarantine_map.insert(q.file_name.clone(), q.reason.clone());
        }
        let quarantine: Vec<ModHotReloadPlanDeltaPatchQuarantineRow> = quarantine_map
            .into_iter()
            .map(
                |(file_name, reason)| ModHotReloadPlanDeltaPatchQuarantineRow { file_name, reason },
            )
            .collect();

        let recovery_source = input.recovery.as_ref().and_then(|r| r.restored_from);
        if let Some(src) = recovery_source
            && matches!(
                src,
                ModHotReloadPlanDeltaPatchRecoverySourceView::Backup
                    | ModHotReloadPlanDeltaPatchRecoverySourceView::History
            )
        {
            alerts.push(ModHotReloadPlanDeltaPatchAlert {
                kind: ModHotReloadPlanDeltaPatchAlertKind::RecoveryFallback,
                severity: classify_mod_hot_reload_plan_delta_alert_severity(
                    ModHotReloadPlanDeltaPatchAlertKind::RecoveryFallback,
                ),
                sequence: active_seq,
                patch_id: None,
                subject: format!("recovery:{}", src.as_str()),
                message: format!("store recovered from fallback source `{}`", src.as_str()),
            });
        }

        for q in &quarantine {
            alerts.push(ModHotReloadPlanDeltaPatchAlert {
                kind: ModHotReloadPlanDeltaPatchAlertKind::QuarantinePresent,
                severity: classify_mod_hot_reload_plan_delta_alert_severity(
                    ModHotReloadPlanDeltaPatchAlertKind::QuarantinePresent,
                ),
                sequence: None,
                patch_id: None,
                subject: q.file_name.clone(),
                message: q.reason.clone(),
            });
        }

        sort_alerts(&mut alerts);

        let total_patches = patches.len();
        let pagination = ModHotReloadPlanDeltaPaginationMeta {
            page_index: 0,
            page_size: None,
            total_matched_patches: total_patches,
            total_pages: usize::from(total_patches > 0),
            returned_patches: total_patches,
            has_prev_page: false,
            has_next_page: false,
        };

        let summary = compute_summary(
            total_patches,
            total_patches,
            active_seq,
            recovery_source,
            &patches,
            &quarantine,
            &alerts,
        );

        let mut snapshot = Self {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            upstream_delta_schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
            active_sequence: active_seq,
            recovery_source,
            recovery_removed_temp_count: input
                .recovery
                .as_ref()
                .map_or(0, |r| r.removed_temp_files.len()),
            recovery_cleaned_backup_count: input
                .recovery
                .as_ref()
                .map_or(0, |r| r.cleaned_backups.len()),
            pagination,
            summary,
            patches,
            quarantine,
            alerts,
            state_hash_blake3_hex: String::new(),
        };
        snapshot.state_hash_blake3_hex = snapshot.compute_state_hash();
        snapshot
    }

    /// 应用多维过滤、排序与分页，生成新的带摘要快照。
    #[must_use]
    pub fn apply_filter(&self, filter: &ModHotReloadPlanDeltaPatchFilter) -> Self {
        let mut matched: Vec<ModHotReloadPlanDeltaPatchSnapshotRow> = self
            .patches
            .iter()
            .filter_map(|row| filter_patch_row(row, filter))
            .collect();

        sort_patch_rows(&mut matched, filter.patch_sort);
        for row in &mut matched {
            sort_change_rows(&mut row.changes, filter.entry_sort);
        }

        let total_matched = matched.len();
        let (paged, pagination) = paginate_rows(matched, filter.page_index, filter.page_size);

        let returned_sequences: BTreeSet<u64> = paged.iter().map(|p| p.sequence).collect();
        let mut filtered_alerts: Vec<ModHotReloadPlanDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|a| match a.sequence {
                Some(seq) => returned_sequences.contains(&seq),
                None => true,
            })
            .filter(|a| {
                filter
                    .min_severity
                    .is_none_or(|min_sev| a.severity.rank() >= min_sev.rank())
            })
            .cloned()
            .collect();
        sort_alerts(&mut filtered_alerts);

        let summary = compute_summary(
            self.summary.total_patches,
            total_matched,
            self.active_sequence,
            self.recovery_source,
            &paged,
            &self.quarantine,
            &filtered_alerts,
        );

        let mut next = Self {
            schema_version: self.schema_version,
            upstream_delta_schema_version: self.upstream_delta_schema_version,
            active_sequence: self.active_sequence,
            recovery_source: self.recovery_source,
            recovery_removed_temp_count: self.recovery_removed_temp_count,
            recovery_cleaned_backup_count: self.recovery_cleaned_backup_count,
            pagination,
            summary,
            patches: paged,
            quarantine: self.quarantine.clone(),
            alerts: filtered_alerts,
            state_hash_blake3_hex: String::new(),
        };
        next.state_hash_blake3_hex = next.compute_state_hash();
        next
    }

    /// 计算域分离 BLAKE3 状态哈希。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.upstream_delta_schema_version.to_le_bytes());
        hash_opt_u64(&mut hasher, self.active_sequence);
        hash_opt_str(&mut hasher, self.recovery_source.map(|s| s.as_str()));
        hasher.update(&(self.recovery_removed_temp_count as u64).to_le_bytes());
        hasher.update(&(self.recovery_cleaned_backup_count as u64).to_le_bytes());
        hasher.update(&(self.pagination.page_index as u64).to_le_bytes());
        hash_opt_u64(&mut hasher, self.pagination.page_size.map(|v| v as u64));
        hasher.update(&(self.pagination.total_matched_patches as u64).to_le_bytes());
        hash_str(&mut hasher, self.summary.health_status.as_str());
        hasher.update(&(self.patches.len() as u64).to_le_bytes());
        for p in &self.patches {
            hasher.update(&p.schema_version.to_le_bytes());
            hash_str(&mut hasher, &p.patch_id);
            hasher.update(&p.sequence.to_le_bytes());
            hasher.update(&[u8::from(p.is_active)]);
            hash_str(&mut hasher, &p.workspace_id);
            hash_str(&mut hasher, &p.plan_id);
            hasher.update(&p.base_revision.to_le_bytes());
            hasher.update(&p.target_revision.to_le_bytes());
            hash_str(&mut hasher, &p.base_snapshot_blake3_hex);
            hash_str(&mut hasher, &p.target_snapshot_blake3_hex);
            hash_str(&mut hasher, &p.content_blake3_hex);
            hash_str(&mut hasher, &p.audit_hash);
            hash_str(&mut hasher, p.verdict.as_str());
            hash_str(&mut hasher, p.severity.as_str());
            hasher.update(&p.risk_score.to_le_bytes());
            hasher.update(&[
                u8::from(p.content_digest_verified),
                u8::from(p.audit_chain_valid),
                u8::from(p.cold_restart_downgrade_detected),
                u8::from(p.atomic_checkpoint_relaxed),
                u8::from(p.protected_zone_touched),
            ]);
            hash_str(&mut hasher, p.rollback_diagnostics.readiness.as_str());
            hasher.update(&(p.changes.len() as u64).to_le_bytes());
            for c in &p.changes {
                hash_str(&mut hasher, c.scope.as_str());
                hash_str(&mut hasher, &c.key);
                hash_str(&mut hasher, c.op.as_str());
                hash_str(&mut hasher, c.severity.as_str());
            }
            hasher.update(&(p.conflicts.len() as u64).to_le_bytes());
            for cf in &p.conflicts {
                hash_str(&mut hasher, cf.kind.as_str());
                hash_str(&mut hasher, &cf.subject);
                hash_str(&mut hasher, &cf.message);
            }
        }
        hasher.update(&(self.quarantine.len() as u64).to_le_bytes());
        for q in &self.quarantine {
            hash_str(&mut hasher, &q.file_name);
            hash_str(&mut hasher, &q.reason);
        }
        hasher.update(&(self.alerts.len() as u64).to_le_bytes());
        for a in &self.alerts {
            hash_str(&mut hasher, a.kind.as_str());
            hash_str(&mut hasher, a.severity.as_str());
            hash_opt_u64(&mut hasher, a.sequence);
            hash_opt_str(&mut hasher, a.patch_id.as_deref());
            hash_str(&mut hasher, &a.subject);
            hash_str(&mut hasher, &a.message);
        }
        hasher.finalize().to_hex().to_string()
    }

    /// 校验当前快照状态哈希是否未被篡改。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.compute_state_hash() == self.state_hash_blake3_hex
    }

    /// 导出带域分离摘要的校验报表。
    #[must_use]
    pub fn export_validation_report(&self) -> ModHotReloadPlanDeltaPatchValidationReport {
        let passed = self.verify_state_hash()
            && self.summary.health_status != ModHotReloadPlanDeltaPatchHealthStatus::Critical
            && self.summary.blocked_count == 0
            && self.summary.total_conflicts == 0
            && self.summary.audit_chain_broken_count == 0
            && self.summary.tampered_digest_count == 0;
        let mut report = ModHotReloadPlanDeltaPatchValidationReport {
            schema_version: self.schema_version,
            upstream_delta_schema_version: self.upstream_delta_schema_version,
            panel_state_hash: self.state_hash_blake3_hex.clone(),
            health_status: self.summary.health_status,
            passed,
            summary: self.summary.clone(),
            alerts: self.alerts.clone(),
            report_digest_blake3_hex: String::new(),
        };
        report.report_digest_blake3_hex = report.compute_report_digest();
        report
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_canonical_ron_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_ron_lf_into(self, buf)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut buf = String::new();
        self.to_deterministic_json_into(&mut buf)?;
        Ok(buf)
    }

    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_json_lf_into(self, buf)
    }

    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json()
    }

    pub fn to_canonical_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(buf)
    }

    /// 导出完整 Markdown 诊断报表。
    #[must_use]
    pub fn to_markdown_report(&self) -> String {
        let mut buf = String::new();
        self.to_markdown_report_into(&mut buf);
        buf
    }

    /// 将 Markdown 诊断报表写入复用缓冲。
    pub fn to_markdown_report_into(&self, buf: &mut String) {
        buf.clear();
        let _ = writeln!(buf, "# Mod Hot Reload Plan Delta Patch Debug Panel");
        let _ = writeln!(buf);
        let _ = writeln!(
            buf,
            "- **Health**: `{}` | **Active Sequence**: `{}` | **State Hash**: `{}`",
            self.summary.health_status.as_str(),
            self.active_sequence
                .map_or_else(|| "none".to_owned(), |s| s.to_string()),
            self.state_hash_blake3_hex
        );
        let _ = writeln!(
            buf,
            "- **Pagination**: page {}/{} (returned {} of {} matched, {} total)",
            self.pagination.page_index + 1,
            self.pagination.total_pages.max(1),
            self.pagination.returned_patches,
            self.pagination.total_matched_patches,
            self.summary.total_patches
        );
        let _ = writeln!(buf);
        let _ = writeln!(buf, "## Patches");
        let _ = writeln!(buf);
        let _ = writeln!(
            buf,
            "| Seq | Patch ID | Plan | Rev | Verdict | Rollback | Ops | Conflicts | Risk |"
        );
        let _ = writeln!(
            buf,
            "| ---: | --- | --- | --- | --- | --- | ---: | ---: | ---: |"
        );
        for p in &self.patches {
            let _ = writeln!(
                buf,
                "| {} | `{}` | `{}` | {}->{} | `{}` | `{}` | {} | {} | {} |",
                p.sequence,
                p.patch_id,
                p.plan_id,
                p.base_revision,
                p.target_revision,
                p.verdict.as_str(),
                p.rollback_diagnostics.readiness.as_str(),
                p.total_operations,
                p.conflicts.len(),
                p.risk_score
            );
        }
        if !self.alerts.is_empty() {
            let _ = writeln!(buf);
            let _ = writeln!(buf, "## Alerts ({})", self.alerts.len());
            let _ = writeln!(buf);
            for a in &self.alerts {
                let _ = writeln!(
                    buf,
                    "- `[{}]` `{}` (`{}`): {}",
                    a.severity.as_str(),
                    a.kind.as_str(),
                    a.subject,
                    a.message
                );
            }
        }
    }

    /// 生成一键诊断文本摘要。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut buf = String::new();
        self.one_click_diagnostic_summary_into(&mut buf);
        buf
    }

    /// 将一键诊断文本摘要写入复用缓冲。
    pub fn one_click_diagnostic_summary_into(&self, buf: &mut String) {
        buf.clear();
        let _ = write!(
            buf,
            "[ModHotReloadPlanDeltaPatchPanel] health={} active_seq={} patches={}/{}/{} approved={} warning={} blocked={} rollback_ready={} rollback_blocked={} conflicts={} protected_touches={} cold_downgrades={} alerts={}(crit={},warn={}) hash={}",
            self.summary.health_status.as_str(),
            self.active_sequence
                .map_or_else(|| "none".to_owned(), |s| s.to_string()),
            self.summary.returned_patches,
            self.summary.matched_patches,
            self.summary.total_patches,
            self.summary.approved_count,
            self.summary.warning_count,
            self.summary.blocked_count,
            self.summary.rollback_ready_count,
            self.summary.rollback_blocked_count,
            self.summary.total_conflicts,
            self.summary.protected_touch_count,
            self.summary.cold_restart_downgrade_count,
            self.summary.alert_count,
            self.summary.critical_alert_count,
            self.summary.warning_alert_count,
            &self.state_hash_blake3_hex[..16.min(self.state_hash_blake3_hex.len())]
        );
    }
}

// ============================================================================
// Panel Controller
// ============================================================================

/// Mod 热重载计划增量补丁无头调试面板控制器。
#[derive(Debug, Clone)]
pub struct ModHotReloadPlanDeltaPatchPanel {
    unfiltered: ModHotReloadPlanDeltaPatchPanelSnapshot,
    filtered: ModHotReloadPlanDeltaPatchPanelSnapshot,
    filter: ModHotReloadPlanDeltaPatchFilter,
}

impl ModHotReloadPlanDeltaPatchPanel {
    /// 从解耦输入构建调试面板。
    #[must_use]
    pub fn from_input(input: &ModHotReloadPlanDeltaPatchPanelInput) -> Self {
        let unfiltered = ModHotReloadPlanDeltaPatchPanelSnapshot::from_input(input);
        let filtered = unfiltered.clone();
        Self {
            unfiltered,
            filtered,
            filter: ModHotReloadPlanDeltaPatchFilter::default(),
        }
    }

    /// 直接从单个 `unbound_engine_assets` 补丁构建调试面板。
    #[must_use]
    pub fn from_assets_patch(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        baseline: &ModHotReloadPlanSnapshot,
        patch: &ModHotReloadPlanDeltaPatch,
        options: &ModHotReloadPlanDeltaPreflightOptions,
    ) -> Self {
        let snap = ModHotReloadPlanDeltaPatchSnapshotInput::from_assets_patch(
            patch_id, sequence, author, reason, baseline, patch, options,
        );
        Self::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
            active_sequence: Some(sequence),
            snapshots: vec![snap],
            recovery: None,
            extra_quarantine_files: Vec::new(),
        })
    }

    /// 从一对并发 `unbound_engine_assets` 补丁构建包含冲突诊断的面板。
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_assets_patch_pair_with_conflicts(
        left_patch_id: impl Into<String>,
        right_patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        baseline: &ModHotReloadPlanSnapshot,
        left_patch: &ModHotReloadPlanDeltaPatch,
        right_patch: &ModHotReloadPlanDeltaPatch,
        options: &ModHotReloadPlanDeltaPreflightOptions,
    ) -> Self {
        let author_str = author.into();
        let reason_str = reason.into();
        let left_report = detect_mod_hot_reload_plan_patch_conflicts(left_patch, right_patch).ok();
        let right_report = detect_mod_hot_reload_plan_patch_conflicts(right_patch, left_patch).ok();
        let left_snap = ModHotReloadPlanDeltaPatchSnapshotInput::from_assets_patch_with_conflicts(
            left_patch_id,
            1,
            author_str.clone(),
            reason_str.clone(),
            baseline,
            left_patch,
            options,
            left_report.as_ref(),
        );
        let right_snap = ModHotReloadPlanDeltaPatchSnapshotInput::from_assets_patch_with_conflicts(
            right_patch_id,
            2,
            author_str,
            reason_str,
            baseline,
            right_patch,
            options,
            right_report.as_ref(),
        );
        Self::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
            active_sequence: Some(2),
            snapshots: vec![left_snap, right_snap],
            recovery: None,
            extra_quarantine_files: Vec::new(),
        })
    }

    /// 在 `debug-overlay` 特性下从持久化存储只读构建面板。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(store: &PersistPatchStore) -> Result<Self, InspectorError> {
        Self::from_persist_store_with_recovery_readonly(store, None)
    }

    /// 在 `debug-overlay` 特性下从持久化存储与可选恢复报告只读构建面板。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_with_recovery_readonly(
        store: &PersistPatchStore,
        recovery: Option<&PersistRecoveryReport>,
    ) -> Result<Self, InspectorError> {
        let active = store
            .load_active()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let history_entries = store
            .list_history()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;

        let mut by_seq: BTreeMap<u64, ModHotReloadPlanDeltaPatchSnapshotInput> = BTreeMap::new();
        for entry in history_entries {
            if let Some(hist) = store
                .load_history_sequence(entry.sequence)
                .map_err(|err| InspectorError::Asset(err.to_string()))?
            {
                by_seq.insert(
                    hist.sequence,
                    ModHotReloadPlanDeltaPatchSnapshotInput::from_persist_snapshot(&hist),
                );
            }
        }
        let active_seq = active.as_ref().map(|a| a.sequence);
        if let Some(act) = active {
            by_seq.insert(
                act.sequence,
                ModHotReloadPlanDeltaPatchSnapshotInput::from_persist_snapshot(&act),
            );
        }

        let extra_quarantine_files = store
            .list_quarantine()
            .map_err(|err| InspectorError::Asset(err.to_string()))?
            .into_iter()
            .map(|file_name| ModHotReloadPlanDeltaPatchQuarantineInput {
                file_name,
                reason: "quarantined store artifact".to_owned(),
            })
            .collect();

        Ok(Self::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
            active_sequence: active_seq,
            snapshots: by_seq.into_values().collect(),
            recovery: recovery.map(Into::into),
            extra_quarantine_files,
        }))
    }

    /// 执行零副作用应用与回滚演练。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        baseline: &ModHotReloadPlanSnapshot,
        patch: &ModHotReloadPlanDeltaPatch,
        options: &ModHotReloadPlanDeltaPreflightOptions,
    ) -> ModHotReloadPlanDeltaSimulationOutcome {
        simulate_mod_hot_reload_plan_delta_apply_and_rollback(baseline, patch, options)
    }

    /// 设置过滤、排序与分页条件并刷新视图快照。
    pub fn set_filter(&mut self, filter: ModHotReloadPlanDeltaPatchFilter) {
        self.filtered = self.unfiltered.apply_filter(&filter);
        self.filter = filter;
    }

    /// 重置过滤器。
    pub fn reset_filter(&mut self) {
        self.filter = ModHotReloadPlanDeltaPatchFilter::default();
        self.filtered = self.unfiltered.clone();
    }

    #[must_use]
    pub fn filter(&self) -> &ModHotReloadPlanDeltaPatchFilter {
        &self.filter
    }

    #[must_use]
    pub fn unfiltered_snapshot(&self) -> &ModHotReloadPlanDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    #[must_use]
    pub fn snapshot(&self) -> &ModHotReloadPlanDeltaPatchPanelSnapshot {
        &self.filtered
    }

    /// 比较面板中任意两个序列号的补丁差异。
    #[must_use]
    pub fn compare_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Option<ModHotReloadPlanDeltaPatchVersionDiff> {
        let from = self
            .unfiltered
            .patches
            .iter()
            .find(|p| p.sequence == from_sequence)?;
        let to = self
            .unfiltered
            .patches
            .iter()
            .find(|p| p.sequence == to_sequence)?;
        Some(diff_mod_hot_reload_plan_delta_patch_snapshots(from, to))
    }

    #[must_use]
    pub fn export_validation_report(&self) -> ModHotReloadPlanDeltaPatchValidationReport {
        self.filtered.export_validation_report()
    }

    pub fn export_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_canonical_ron_into(buf)
    }

    pub fn export_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_deterministic_json_into(buf)
    }

    pub fn export_markdown_into(&self, buf: &mut String) {
        self.filtered.to_markdown_report_into(buf);
    }

    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.filtered.one_click_diagnostic_summary()
    }
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn build_snapshot_row(
    snap: &ModHotReloadPlanDeltaPatchSnapshotInput,
    is_active: bool,
    audit_chain_valid: bool,
    content_digest_verified: bool,
) -> ModHotReloadPlanDeltaPatchSnapshotRow {
    let mut changes = Vec::new();
    let mut cold_restart_downgrade = false;
    let mut atomic_checkpoint_relaxed = false;
    let mut protected_zone_touched = false;

    if let Some(sd) = &snap.strategy_delta {
        let is_downgrade = sd.before.is_cold_restart_downgrade_to(sd.after);
        if is_downgrade {
            cold_restart_downgrade = true;
        }
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::Strategy,
            key: "effective_strategy".to_owned(),
            op: ModHotReloadPlanDeltaOpKindView::Update,
            severity: if is_downgrade {
                ModHotReloadPlanDeltaPatchSeverity::Critical
            } else {
                ModHotReloadPlanDeltaPatchSeverity::Ok
            },
            protected_zone: false,
            cold_restart_downgrade: is_downgrade,
            atomic_checkpoint_relaxed: false,
            before_summary: Some(sd.before.as_str().to_owned()),
            after_summary: Some(sd.after.as_str().to_owned()),
            affected_mods: BTreeSet::new(),
        });
    }

    if let Some(cpd) = &snap.checkpoint_policy_delta {
        let relaxed = cpd.before_require_atomic_checkpoint && !cpd.after_require_atomic_checkpoint;
        if relaxed {
            atomic_checkpoint_relaxed = true;
        }
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::CheckpointPolicy,
            key: "checkpoint_policy".to_owned(),
            op: ModHotReloadPlanDeltaOpKindView::Update,
            severity: if relaxed {
                ModHotReloadPlanDeltaPatchSeverity::Critical
            } else {
                ModHotReloadPlanDeltaPatchSeverity::Ok
            },
            protected_zone: false,
            cold_restart_downgrade: false,
            atomic_checkpoint_relaxed: relaxed,
            before_summary: Some(format!(
                "atomic={} guarded_mods={} rollback_assets={}",
                cpd.before_require_atomic_checkpoint,
                cpd.before_guarded_mod_count,
                cpd.before_rollback_asset_count
            )),
            after_summary: Some(format!(
                "atomic={} guarded_mods={} rollback_assets={}",
                cpd.after_require_atomic_checkpoint,
                cpd.after_guarded_mod_count,
                cpd.after_rollback_asset_count
            )),
            affected_mods: BTreeSet::new(),
        });
    }

    let mut stages_added = 0usize;
    let mut stages_updated = 0usize;
    let mut stages_removed = 0usize;
    for sd in &snap.stage_deltas {
        match sd.op {
            ModHotReloadPlanDeltaOpKindView::Add => stages_added += 1,
            ModHotReloadPlanDeltaOpKindView::Update => stages_updated += 1,
            ModHotReloadPlanDeltaOpKindView::Remove => stages_removed += 1,
        }
        let stage_downgrade = match (sd.before_strategy, sd.after_strategy) {
            (Some(b), Some(a)) => b.is_cold_restart_downgrade_to(a),
            (Some(ModHotReloadExecutionStrategyView::ColdRestartRequired), None) => true,
            _ => false,
        };
        let barrier_relaxed = matches!(
            (sd.before_atomic_barrier, sd.after_atomic_barrier),
            (Some(true), Some(false))
        );
        let touches_protected_mod = sd
            .affected_mods
            .iter()
            .any(|m| snap.protected_mod_ids.contains(m));
        let protected = sd.protected_stage
            || snap.protected_stage_ids.contains(&sd.stage_id)
            || touches_protected_mod;
        if stage_downgrade {
            cold_restart_downgrade = true;
        }
        if barrier_relaxed {
            atomic_checkpoint_relaxed = true;
        }
        if protected {
            protected_zone_touched = true;
        }
        let sev = if stage_downgrade || barrier_relaxed {
            ModHotReloadPlanDeltaPatchSeverity::Critical
        } else if protected {
            ModHotReloadPlanDeltaPatchSeverity::Warning
        } else {
            ModHotReloadPlanDeltaPatchSeverity::Ok
        };
        let phase_str = sd.phase.map_or("unknown", |p| p.as_str());
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::Stage,
            key: sd.stage_id.clone(),
            op: sd.op,
            severity: sev,
            protected_zone: protected,
            cold_restart_downgrade: stage_downgrade,
            atomic_checkpoint_relaxed: barrier_relaxed,
            before_summary: sd.before_strategy.map(|s| {
                format!(
                    "phase={phase_str} strategy={} steps={}",
                    s.as_str(),
                    sd.before_step_count
                )
            }),
            after_summary: sd.after_strategy.map(|s| {
                format!(
                    "phase={phase_str} strategy={} steps={}",
                    s.as_str(),
                    sd.after_step_count
                )
            }),
            affected_mods: sd.affected_mods.clone(),
        });
    }

    let mut mount_edges_added = 0usize;
    let mut mount_edges_updated = 0usize;
    let mut mount_edges_removed = 0usize;
    for md in &snap.mount_edge_deltas {
        match md.op {
            ModHotReloadPlanDeltaOpKindView::Add => mount_edges_added += 1,
            ModHotReloadPlanDeltaOpKindView::Update => mount_edges_updated += 1,
            ModHotReloadPlanDeltaOpKindView::Remove => mount_edges_removed += 1,
        }
        let protected = md.touches_protected_mod
            || snap.protected_mod_ids.contains(&md.source_mod_id)
            || snap.protected_mod_ids.contains(&md.target_mod_id);
        if protected {
            protected_zone_touched = true;
        }
        let mut affected = BTreeSet::new();
        if !md.source_mod_id.is_empty() {
            affected.insert(md.source_mod_id.clone());
        }
        if !md.target_mod_id.is_empty() {
            affected.insert(md.target_mod_id.clone());
        }
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::MountEdge,
            key: md.edge_id.clone(),
            op: md.op,
            severity: if protected {
                ModHotReloadPlanDeltaPatchSeverity::Warning
            } else {
                ModHotReloadPlanDeltaPatchSeverity::Ok
            },
            protected_zone: protected,
            cold_restart_downgrade: false,
            atomic_checkpoint_relaxed: false,
            before_summary: md.before_hard_dependency.map(|hard| {
                format!(
                    "{}->{} mount={} hard={hard}",
                    md.source_mod_id, md.target_mod_id, md.mount_id
                )
            }),
            after_summary: md.after_hard_dependency.map(|hard| {
                format!(
                    "{}->{} mount={} hard={hard}",
                    md.source_mod_id, md.target_mod_id, md.mount_id
                )
            }),
            affected_mods: affected,
        });
    }

    let mut protected_mods_added = 0usize;
    let mut protected_mods_removed = 0usize;
    for pmd in &snap.protected_mod_deltas {
        match pmd.op {
            ModHotReloadPlanProtectedOpKindView::Add => protected_mods_added += 1,
            ModHotReloadPlanProtectedOpKindView::Remove => {
                protected_mods_removed += 1;
                protected_zone_touched = true;
            }
        }
        let mut affected = BTreeSet::new();
        affected.insert(pmd.target_id.clone());
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::ProtectedMod,
            key: pmd.target_id.clone(),
            op: pmd.op.to_delta_op(),
            severity: if pmd.op == ModHotReloadPlanProtectedOpKindView::Remove {
                ModHotReloadPlanDeltaPatchSeverity::Warning
            } else {
                ModHotReloadPlanDeltaPatchSeverity::Ok
            },
            protected_zone: true,
            cold_restart_downgrade: false,
            atomic_checkpoint_relaxed: false,
            before_summary: None,
            after_summary: Some(format!("protected_mod:{}", pmd.op.as_str())),
            affected_mods: affected,
        });
    }

    let mut protected_stages_added = 0usize;
    let mut protected_stages_removed = 0usize;
    for psd in &snap.protected_stage_deltas {
        match psd.op {
            ModHotReloadPlanProtectedOpKindView::Add => protected_stages_added += 1,
            ModHotReloadPlanProtectedOpKindView::Remove => {
                protected_stages_removed += 1;
                protected_zone_touched = true;
            }
        }
        changes.push(ModHotReloadPlanDeltaChangeRow {
            scope: ModHotReloadPlanDeltaEntryScopeView::ProtectedStage,
            key: psd.target_id.clone(),
            op: psd.op.to_delta_op(),
            severity: if psd.op == ModHotReloadPlanProtectedOpKindView::Remove {
                ModHotReloadPlanDeltaPatchSeverity::Warning
            } else {
                ModHotReloadPlanDeltaPatchSeverity::Ok
            },
            protected_zone: true,
            cold_restart_downgrade: false,
            atomic_checkpoint_relaxed: false,
            before_summary: None,
            after_summary: Some(format!("protected_stage:{}", psd.op.as_str())),
            affected_mods: BTreeSet::new(),
        });
    }

    sort_change_rows(
        &mut changes,
        ModHotReloadPlanDeltaEntrySortOrder::ScopeThenKeyAsc,
    );

    let mut audit_findings: Vec<ModHotReloadPlanDeltaAuditFindingRow> = snap
        .audit_findings
        .iter()
        .map(|f| ModHotReloadPlanDeltaAuditFindingRow {
            code: f.code.clone(),
            severity: f.severity,
            panel_severity: classify_mod_hot_reload_plan_delta_audit_severity(f.severity),
            subject: f.subject.clone(),
            message: f.message.clone(),
        })
        .collect();
    audit_findings.sort_by(|a, b| {
        b.panel_severity
            .rank()
            .cmp(&a.panel_severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.subject.cmp(&b.subject))
    });

    let mut conflicts: Vec<ModHotReloadPlanDeltaConflictRow> = snap
        .conflicts
        .iter()
        .map(|c| ModHotReloadPlanDeltaConflictRow {
            kind: c.kind,
            subject: c.subject.clone(),
            message: c.message.clone(),
            counterpart_patch_id: c.counterpart_patch_id.clone(),
            severity: ModHotReloadPlanDeltaPatchSeverity::Critical,
        })
        .collect();
    conflicts
        .sort_by(|a, b| (a.kind, &a.subject, &a.message).cmp(&(b.kind, &b.subject, &b.message)));

    let mut blocking_reasons = Vec::new();
    if !snap.rollback_plan_available {
        blocking_reasons.push("rollback plan unavailable for this patch".to_owned());
    }
    if !content_digest_verified {
        blocking_reasons.push("patch content BLAKE3 digest mismatch".to_owned());
    }
    if !audit_chain_valid {
        blocking_reasons.push("audit hash chain discontinuity detected".to_owned());
    }
    if !conflicts.is_empty() {
        blocking_reasons.push(format!(
            "{} concurrent patch conflict(s) unresolved",
            conflicts.len()
        ));
    }
    if atomic_checkpoint_relaxed {
        blocking_reasons.push("atomic checkpoint barrier/policy was relaxed".to_owned());
    }

    let requires_protected_approval = protected_zone_touched && !snap.approval_token_present;
    let requires_cold_restart_downgrade_approval =
        cold_restart_downgrade && !snap.approval_token_present;

    let rollback_readiness = if !blocking_reasons.is_empty()
        || snap.verdict == ModHotReloadPlanDeltaPreflightVerdictView::Blocked
    {
        ModHotReloadPlanDeltaRollbackReadiness::Blocked
    } else if requires_protected_approval || requires_cold_restart_downgrade_approval {
        ModHotReloadPlanDeltaRollbackReadiness::RequiresApproval
    } else {
        ModHotReloadPlanDeltaRollbackReadiness::Ready
    };

    let rollback_diagnostics = ModHotReloadPlanDeltaRollbackDiagnostics {
        readiness: rollback_readiness,
        severity: classify_mod_hot_reload_plan_delta_rollback_severity(rollback_readiness),
        rollback_plan_available: snap.rollback_plan_available,
        requires_protected_approval,
        requires_cold_restart_downgrade_approval,
        atomic_checkpoint_relaxed,
        blocking_reasons,
    };

    let mut severity = classify_mod_hot_reload_plan_delta_verdict_severity(snap.verdict);
    severity = severity.max_of(rollback_diagnostics.severity);
    if !content_digest_verified
        || !audit_chain_valid
        || !conflicts.is_empty()
        || cold_restart_downgrade
        || atomic_checkpoint_relaxed
        || snap.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
    {
        severity = ModHotReloadPlanDeltaPatchSeverity::Critical;
    } else if protected_zone_touched {
        severity = severity.max_of(ModHotReloadPlanDeltaPatchSeverity::Warning);
    }
    for f in &audit_findings {
        severity = severity.max_of(f.panel_severity);
    }

    let mut risk_score: u32 = 0;
    if snap.verdict == ModHotReloadPlanDeltaPreflightVerdictView::Blocked {
        risk_score = risk_score.saturating_add(40);
    } else if snap.verdict == ModHotReloadPlanDeltaPreflightVerdictView::Warning {
        risk_score = risk_score.saturating_add(15);
    }
    if cold_restart_downgrade {
        risk_score = risk_score.saturating_add(30);
    }
    if atomic_checkpoint_relaxed {
        risk_score = risk_score.saturating_add(25);
    }
    if protected_zone_touched {
        risk_score = risk_score.saturating_add(15);
    }
    if !content_digest_verified {
        risk_score = risk_score.saturating_add(50);
    }
    if !audit_chain_valid {
        risk_score = risk_score.saturating_add(40);
    }
    risk_score = risk_score.saturating_add((conflicts.len() as u32).saturating_mul(20));
    risk_score = risk_score.min(100);

    let total_operations = changes.len();

    ModHotReloadPlanDeltaPatchSnapshotRow {
        schema_version: snap.schema_version,
        patch_id: snap.patch_id.clone(),
        sequence: snap.sequence,
        is_active,
        workspace_id: snap.workspace_id.clone(),
        plan_id: snap.plan_id.clone(),
        base_revision: snap.base_revision,
        target_revision: snap.target_revision,
        base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
        target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
        prev_audit_hash: snap.prev_audit_hash.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        audit_hash: snap.audit_hash.clone(),
        author: snap.author.clone(),
        reason: snap.reason.clone(),
        verdict: snap.verdict,
        severity,
        risk_score,
        approval_token_present: snap.approval_token_present,
        content_digest_verified,
        audit_chain_valid,
        cold_restart_downgrade_detected: cold_restart_downgrade,
        atomic_checkpoint_relaxed,
        protected_zone_touched,
        total_operations,
        stages_added,
        stages_updated,
        stages_removed,
        mount_edges_added,
        mount_edges_updated,
        mount_edges_removed,
        protected_mods_added,
        protected_mods_removed,
        protected_stages_added,
        protected_stages_removed,
        changes,
        audit_findings,
        conflicts,
        rollback_diagnostics,
    }
}

fn collect_patch_alerts(
    row: &ModHotReloadPlanDeltaPatchSnapshotRow,
    alerts: &mut Vec<ModHotReloadPlanDeltaPatchAlert>,
) {
    let push = |alerts: &mut Vec<ModHotReloadPlanDeltaPatchAlert>,
                kind: ModHotReloadPlanDeltaPatchAlertKind,
                subject: String,
                message: String| {
        alerts.push(ModHotReloadPlanDeltaPatchAlert {
            kind,
            severity: classify_mod_hot_reload_plan_delta_alert_severity(kind),
            sequence: Some(row.sequence),
            patch_id: Some(row.patch_id.clone()),
            subject,
            message,
        });
    };

    if row.schema_version != MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::SchemaVersionMismatch,
            row.patch_id.clone(),
            format!(
                "schema_version={} expected={}",
                row.schema_version, MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
            ),
        );
    }
    if !row.content_digest_verified {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::ContentDigestTampered,
            row.patch_id.clone(),
            "content BLAKE3 digest mismatch detected".to_owned(),
        );
    }
    if !row.audit_chain_valid {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::AuditChainBroken,
            row.patch_id.clone(),
            "prev_audit_hash does not match preceding sequence audit_hash".to_owned(),
        );
    }
    if row.verdict == ModHotReloadPlanDeltaPreflightVerdictView::Blocked {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::BlockedPreflight,
            row.patch_id.clone(),
            format!(
                "preflight blocked with {} finding(s)",
                row.audit_findings.len()
            ),
        );
    }
    if row.cold_restart_downgrade_detected {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::ColdRestartDowngrade,
            row.plan_id.clone(),
            "ColdRestartRequired execution strategy downgrade detected".to_owned(),
        );
    }
    if row.atomic_checkpoint_relaxed {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::AtomicCheckpointDisabled,
            row.plan_id.clone(),
            "atomic checkpoint policy or stage barrier was disabled".to_owned(),
        );
    }
    if row.protected_mods_removed > 0 {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::ProtectedModMutation,
            row.plan_id.clone(),
            format!(
                "{} protected mod(s) removed from protection set",
                row.protected_mods_removed
            ),
        );
    }
    if row.protected_stages_removed > 0 {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::ProtectedStageMutation,
            row.plan_id.clone(),
            format!(
                "{} protected stage(s) removed from protection set",
                row.protected_stages_removed
            ),
        );
    }
    if row.rollback_diagnostics.readiness == ModHotReloadPlanDeltaRollbackReadiness::Blocked {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::RollbackBlocked,
            row.patch_id.clone(),
            row.rollback_diagnostics.blocking_reasons.join("; "),
        );
    }
    for cf in &row.conflicts {
        push(
            alerts,
            ModHotReloadPlanDeltaPatchAlertKind::ConflictDetected,
            cf.subject.clone(),
            format!("[{}] {}", cf.kind.as_str(), cf.message),
        );
    }
}

fn filter_patch_row(
    row: &ModHotReloadPlanDeltaPatchSnapshotRow,
    filter: &ModHotReloadPlanDeltaPatchFilter,
) -> Option<ModHotReloadPlanDeltaPatchSnapshotRow> {
    if let Some(ws) = &filter.workspace_id
        && &row.workspace_id != ws
    {
        return None;
    }
    if let Some(plan) = &filter.plan_id
        && &row.plan_id != plan
    {
        return None;
    }
    if let Some(needle) = &filter.patch_id_contains
        && !row.patch_id.contains(needle.as_str())
    {
        return None;
    }
    if let Some(author) = &filter.author_contains
        && !row.author.contains(author.as_str())
    {
        return None;
    }
    if let Some(min_sev) = filter.min_severity
        && row.severity.rank() < min_sev.rank()
    {
        return None;
    }
    if let Some(verdict) = filter.verdict
        && row.verdict != verdict
    {
        return None;
    }
    if filter.only_protected && !row.protected_zone_touched {
        return None;
    }
    if filter.only_with_conflicts && row.conflicts.is_empty() {
        return None;
    }
    if filter.only_cold_restart_downgrade && !row.cold_restart_downgrade_detected {
        return None;
    }
    if filter.only_rollback_blocked
        && row.rollback_diagnostics.readiness != ModHotReloadPlanDeltaRollbackReadiness::Blocked
    {
        return None;
    }

    let mut cloned = row.clone();
    if filter.scope.is_some() || filter.op_kind.is_some() || filter.only_protected {
        cloned.changes.retain(|c| {
            let scope_ok = filter.scope.is_none_or(|s| c.scope == s);
            let op_ok = filter.op_kind.is_none_or(|o| c.op == o);
            let prot_ok = !filter.only_protected || c.protected_zone;
            scope_ok && op_ok && prot_ok
        });
        if (filter.scope.is_some() || filter.op_kind.is_some()) && cloned.changes.is_empty() {
            return None;
        }
    }
    Some(cloned)
}

fn paginate_rows(
    rows: Vec<ModHotReloadPlanDeltaPatchSnapshotRow>,
    page_index: usize,
    page_size: Option<usize>,
) -> (
    Vec<ModHotReloadPlanDeltaPatchSnapshotRow>,
    ModHotReloadPlanDeltaPaginationMeta,
) {
    let total_matched = rows.len();
    match page_size {
        Some(size) if size > 0 => {
            let total_pages = total_matched.div_ceil(size);
            let start = page_index.saturating_mul(size);
            let paged: Vec<ModHotReloadPlanDeltaPatchSnapshotRow> = if start >= total_matched {
                Vec::new()
            } else {
                rows.into_iter().skip(start).take(size).collect()
            };
            let returned = paged.len();
            let meta = ModHotReloadPlanDeltaPaginationMeta {
                page_index,
                page_size: Some(size),
                total_matched_patches: total_matched,
                total_pages,
                returned_patches: returned,
                has_prev_page: page_index > 0 && total_pages > 0,
                has_next_page: page_index + 1 < total_pages,
            };
            (paged, meta)
        }
        _ => {
            let meta = ModHotReloadPlanDeltaPaginationMeta {
                page_index: 0,
                page_size: None,
                total_matched_patches: total_matched,
                total_pages: usize::from(total_matched > 0),
                returned_patches: total_matched,
                has_prev_page: false,
                has_next_page: false,
            };
            (rows, meta)
        }
    }
}

fn sort_patch_rows(
    rows: &mut [ModHotReloadPlanDeltaPatchSnapshotRow],
    order: ModHotReloadPlanDeltaPatchSortOrder,
) {
    match order {
        ModHotReloadPlanDeltaPatchSortOrder::SequenceDesc => rows.sort_by(|a, b| {
            b.sequence
                .cmp(&a.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        }),
        ModHotReloadPlanDeltaPatchSortOrder::SequenceAsc => rows.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        }),
        ModHotReloadPlanDeltaPatchSortOrder::RiskDesc => rows.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| b.severity.rank().cmp(&a.severity.rank()))
                .then_with(|| b.sequence.cmp(&a.sequence))
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        }),
        ModHotReloadPlanDeltaPatchSortOrder::OperationsDesc => rows.sort_by(|a, b| {
            b.total_operations
                .cmp(&a.total_operations)
                .then_with(|| b.sequence.cmp(&a.sequence))
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        }),
        ModHotReloadPlanDeltaPatchSortOrder::PatchIdAsc => rows.sort_by(|a, b| {
            a.patch_id
                .cmp(&b.patch_id)
                .then_with(|| a.sequence.cmp(&b.sequence))
        }),
    }
}

fn sort_change_rows(
    rows: &mut [ModHotReloadPlanDeltaChangeRow],
    order: ModHotReloadPlanDeltaEntrySortOrder,
) {
    match order {
        ModHotReloadPlanDeltaEntrySortOrder::ScopeThenKeyAsc => {
            rows.sort_by(|a, b| (a.scope, &a.key, a.op).cmp(&(b.scope, &b.key, b.op)));
        }
        ModHotReloadPlanDeltaEntrySortOrder::RiskDesc => {
            rows.sort_by(|a, b| {
                b.severity
                    .rank()
                    .cmp(&a.severity.rank())
                    .then_with(|| b.cold_restart_downgrade.cmp(&a.cold_restart_downgrade))
                    .then_with(|| {
                        b.atomic_checkpoint_relaxed
                            .cmp(&a.atomic_checkpoint_relaxed)
                    })
                    .then_with(|| b.protected_zone.cmp(&a.protected_zone))
                    .then_with(|| a.scope.cmp(&b.scope))
                    .then_with(|| a.key.cmp(&b.key))
            });
        }
        ModHotReloadPlanDeltaEntrySortOrder::OpKindThenKeyAsc => {
            rows.sort_by(|a, b| (a.op, a.scope, &a.key).cmp(&(b.op, b.scope, &b.key)));
        }
    }
}

fn sort_alerts(alerts: &mut [ModHotReloadPlanDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| b.sequence.cmp(&a.sequence))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn compute_summary(
    total_patches: usize,
    matched_patches: usize,
    active_sequence: Option<u64>,
    recovery_source: Option<ModHotReloadPlanDeltaPatchRecoverySourceView>,
    patches: &[ModHotReloadPlanDeltaPatchSnapshotRow],
    quarantine: &[ModHotReloadPlanDeltaPatchQuarantineRow],
    alerts: &[ModHotReloadPlanDeltaPatchAlert],
) -> ModHotReloadPlanDeltaPatchSummary {
    let returned = patches.len();
    let mut approved_count = 0usize;
    let mut warning_count = 0usize;
    let mut blocked_count = 0usize;
    let mut rollback_ready_count = 0usize;
    let mut rollback_approval_required_count = 0usize;
    let mut rollback_blocked_count = 0usize;
    let mut protected_touch_count = 0usize;
    let mut cold_restart_downgrade_count = 0usize;
    let mut atomic_checkpoint_relaxed_count = 0usize;
    let mut total_operations = 0usize;
    let mut total_conflicts = 0usize;
    let mut patches_with_conflicts = 0usize;
    let mut audit_chain_broken_count = 0usize;
    let mut tampered_digest_count = 0usize;

    let mut worst =
        classify_mod_hot_reload_plan_delta_recovery_severity(recovery_source, quarantine.len());

    for p in patches {
        worst = worst.max_of(p.severity);
        match p.verdict {
            ModHotReloadPlanDeltaPreflightVerdictView::Approved => approved_count += 1,
            ModHotReloadPlanDeltaPreflightVerdictView::Warning => warning_count += 1,
            ModHotReloadPlanDeltaPreflightVerdictView::Blocked => blocked_count += 1,
        }
        match p.rollback_diagnostics.readiness {
            ModHotReloadPlanDeltaRollbackReadiness::Ready => rollback_ready_count += 1,
            ModHotReloadPlanDeltaRollbackReadiness::RequiresApproval => {
                rollback_approval_required_count += 1
            }
            ModHotReloadPlanDeltaRollbackReadiness::Blocked => rollback_blocked_count += 1,
        }
        if p.protected_zone_touched {
            protected_touch_count += 1;
        }
        if p.cold_restart_downgrade_detected {
            cold_restart_downgrade_count += 1;
        }
        if p.atomic_checkpoint_relaxed {
            atomic_checkpoint_relaxed_count += 1;
        }
        total_operations = total_operations.saturating_add(p.total_operations);
        if !p.conflicts.is_empty() {
            patches_with_conflicts += 1;
            total_conflicts = total_conflicts.saturating_add(p.conflicts.len());
        }
        if !p.audit_chain_valid {
            audit_chain_broken_count += 1;
        }
        if !p.content_digest_verified {
            tampered_digest_count += 1;
        }
    }

    let mut critical_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    for a in alerts {
        worst = worst.max_of(a.severity);
        match a.severity {
            ModHotReloadPlanDeltaPatchSeverity::Critical => critical_alert_count += 1,
            ModHotReloadPlanDeltaPatchSeverity::Warning => warning_alert_count += 1,
            ModHotReloadPlanDeltaPatchSeverity::Ok => {}
        }
    }

    let health_status = match worst {
        ModHotReloadPlanDeltaPatchSeverity::Ok => ModHotReloadPlanDeltaPatchHealthStatus::Healthy,
        ModHotReloadPlanDeltaPatchSeverity::Warning => {
            ModHotReloadPlanDeltaPatchHealthStatus::Warning
        }
        ModHotReloadPlanDeltaPatchSeverity::Critical => {
            ModHotReloadPlanDeltaPatchHealthStatus::Critical
        }
    };

    ModHotReloadPlanDeltaPatchSummary {
        total_patches,
        matched_patches,
        returned_patches: returned,
        active_sequence,
        health_status,
        approved_count,
        warning_count,
        blocked_count,
        rollback_ready_count,
        rollback_approval_required_count,
        rollback_blocked_count,
        protected_touch_count,
        cold_restart_downgrade_count,
        atomic_checkpoint_relaxed_count,
        total_operations,
        total_conflicts,
        patches_with_conflicts,
        audit_chain_broken_count,
        tampered_digest_count,
        quarantine_count: quarantine.len(),
        alert_count: alerts.len(),
        critical_alert_count,
        warning_alert_count,
        approved_ratio_bps: ratio_bps(approved_count, returned),
        rollback_ready_ratio_bps: ratio_bps(rollback_ready_count, returned),
        protected_touch_ratio_bps: ratio_bps(protected_touch_count, returned),
        conflict_ratio_bps: ratio_bps(patches_with_conflicts, returned),
    }
}

const fn ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (numerator as u128)
        .saturating_mul(MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE as u128)
        / (denominator as u128);
    if scaled > MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE as u128 {
        MOD_HOT_RELOAD_PLAN_DELTA_PATCH_PANEL_BPS_SCALE
    } else {
        scaled as u32
    }
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, v: Option<u64>) {
    match v {
        Some(n) => {
            hasher.update(&[1]);
            hasher.update(&n.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn normalize_lf_trailing(raw: String, buf: &mut String) {
    buf.clear();
    buf.push_str(&raw.replace("\r\n", "\n"));
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
}

fn serialize_ron_lf_into<T: Serialize>(value: &T, buf: &mut String) -> Result<(), InspectorError> {
    let config = ron::ser::PrettyConfig::new()
        .depth_limit(16)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
        .indentor("  ".to_owned());
    let rendered =
        ron::ser::to_string_pretty(value, config).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
    normalize_lf_trailing(rendered, buf);
    Ok(())
}

fn serialize_json_lf_into<T: Serialize>(value: &T, buf: &mut String) -> Result<(), InspectorError> {
    let rendered =
        serde_json::to_string_pretty(value).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
    normalize_lf_trailing(rendered, buf);
    Ok(())
}

const fn diagnostic_code_as_str(code: ModHotReloadPlanDeltaDiagnosticCode) -> &'static str {
    match code {
        ModHotReloadPlanDeltaDiagnosticCode::SchemaVersionMismatch => "schema_version_mismatch",
        ModHotReloadPlanDeltaDiagnosticCode::WorkspaceIdMismatch => "workspace_id_mismatch",
        ModHotReloadPlanDeltaDiagnosticCode::PlanIdMismatch => "plan_id_mismatch",
        ModHotReloadPlanDeltaDiagnosticCode::SnapshotDigestTampered => "snapshot_digest_tampered",
        ModHotReloadPlanDeltaDiagnosticCode::PayloadDigestTampered => "payload_digest_tampered",
        ModHotReloadPlanDeltaDiagnosticCode::PatchDigestTampered => "patch_digest_tampered",
        ModHotReloadPlanDeltaDiagnosticCode::BaselineDigestDrift => "baseline_digest_drift",
        ModHotReloadPlanDeltaDiagnosticCode::RevisionConflict => "revision_conflict",
        ModHotReloadPlanDeltaDiagnosticCode::IdempotentReplayDetected => {
            "idempotent_replay_detected"
        }
        ModHotReloadPlanDeltaDiagnosticCode::EntryPreconditionMismatch => {
            "entry_precondition_mismatch"
        }
        ModHotReloadPlanDeltaDiagnosticCode::StepDependencyCycleDetected => {
            "step_dependency_cycle_detected"
        }
        ModHotReloadPlanDeltaDiagnosticCode::DanglingStepDependencyReference => {
            "dangling_step_dependency_reference"
        }
        ModHotReloadPlanDeltaDiagnosticCode::ProtectedModMutationDenied => {
            "protected_mod_mutation_denied"
        }
        ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageMutationDenied => {
            "protected_stage_mutation_denied"
        }
        ModHotReloadPlanDeltaDiagnosticCode::ProtectedModSetRemovalDenied => {
            "protected_mod_set_removal_denied"
        }
        ModHotReloadPlanDeltaDiagnosticCode::ProtectedStageSetRemovalDenied => {
            "protected_stage_set_removal_denied"
        }
        ModHotReloadPlanDeltaDiagnosticCode::ColdRestartDowngradeDenied => {
            "cold_restart_downgrade_denied"
        }
        ModHotReloadPlanDeltaDiagnosticCode::AtomicCheckpointPolicyViolation => {
            "atomic_checkpoint_policy_violation"
        }
        ModHotReloadPlanDeltaDiagnosticCode::InvalidApprovalToken => "invalid_approval_token",
        ModHotReloadPlanDeltaDiagnosticCode::TargetDigestMismatch => "target_digest_mismatch",
        ModHotReloadPlanDeltaDiagnosticCode::PatchIntegrityInvalid => "patch_integrity_invalid",
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_digest(fill: char) -> String {
        std::iter::repeat_n(fill, 64).collect()
    }

    fn sample_snapshot_input(
        seq: u64,
        patch_id: &str,
        verdict: ModHotReloadPlanDeltaPreflightVerdictView,
    ) -> ModHotReloadPlanDeltaPatchSnapshotInput {
        ModHotReloadPlanDeltaPatchSnapshotInput {
            schema_version: MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION,
            patch_id: patch_id.to_owned(),
            sequence: seq,
            workspace_id: "ws_main".to_owned(),
            plan_id: "plan_survival".to_owned(),
            base_revision: seq,
            target_revision: seq + 1,
            base_snapshot_blake3_hex: hex_digest('a'),
            target_snapshot_blake3_hex: hex_digest('b'),
            prev_audit_hash: if seq == 1 {
                Some(GENESIS_AUDIT_HASH_HEX.to_owned())
            } else {
                Some(hex_digest('1'))
            },
            content_blake3_hex: hex_digest('c'),
            audit_hash: hex_digest('1'),
            author: "dev_alpha".to_owned(),
            reason: "update hot reload stage".to_owned(),
            protected_mod_ids: BTreeSet::from(["core.base".to_owned()]),
            protected_stage_ids: BTreeSet::from(["stage_core".to_owned()]),
            strategy_delta: None,
            checkpoint_policy_delta: None,
            stage_deltas: vec![ModHotReloadPlanStageDeltaInput {
                stage_id: "stage_gameplay".to_owned(),
                op: ModHotReloadPlanDeltaOpKindView::Update,
                phase: Some(ModHotReloadStagePhaseView::AssetInvalidate),
                order_index: Some(1),
                before_strategy: Some(ModHotReloadExecutionStrategyView::HotSwap),
                after_strategy: Some(ModHotReloadExecutionStrategyView::StageRestart),
                before_atomic_barrier: Some(true),
                after_atomic_barrier: Some(true),
                protected_stage: false,
                before_step_count: 1,
                after_step_count: 2,
                affected_mods: BTreeSet::from(["mod.weapons".to_owned()]),
            }],
            mount_edge_deltas: Vec::new(),
            protected_mod_deltas: Vec::new(),
            protected_stage_deltas: Vec::new(),
            verdict,
            approval_token_present: false,
            audit_findings: Vec::new(),
            conflicts: Vec::new(),
            rollback_plan_available: true,
            expected_content_blake3_hex: Some(hex_digest('c')),
        }
    }

    #[test]
    fn classifiers_and_schema_version_are_consistent() {
        assert_eq!(
            upstream_mod_hot_reload_plan_delta_schema_version(),
            MOD_HOT_RELOAD_PLAN_DELTA_SCHEMA_VERSION
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_verdict_severity(
                ModHotReloadPlanDeltaPreflightVerdictView::Approved
            ),
            ModHotReloadPlanDeltaPatchSeverity::Ok
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_verdict_severity(
                ModHotReloadPlanDeltaPreflightVerdictView::Warning
            ),
            ModHotReloadPlanDeltaPatchSeverity::Warning
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_verdict_severity(
                ModHotReloadPlanDeltaPreflightVerdictView::Blocked
            ),
            ModHotReloadPlanDeltaPatchSeverity::Critical
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_rollback_severity(
                ModHotReloadPlanDeltaRollbackReadiness::Ready
            ),
            ModHotReloadPlanDeltaPatchSeverity::Ok
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_rollback_severity(
                ModHotReloadPlanDeltaRollbackReadiness::RequiresApproval
            ),
            ModHotReloadPlanDeltaPatchSeverity::Warning
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_rollback_severity(
                ModHotReloadPlanDeltaRollbackReadiness::Blocked
            ),
            ModHotReloadPlanDeltaPatchSeverity::Critical
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_recovery_severity(
                Some(ModHotReloadPlanDeltaPatchRecoverySourceView::Backup),
                0
            ),
            ModHotReloadPlanDeltaPatchSeverity::Warning
        );
        assert_eq!(
            classify_mod_hot_reload_plan_delta_recovery_severity(
                Some(ModHotReloadPlanDeltaPatchRecoverySourceView::Active),
                1
            ),
            ModHotReloadPlanDeltaPatchSeverity::Critical
        );
    }

    #[test]
    fn snapshot_filtering_pagination_and_digest_verification_are_deterministic() {
        let s1 = sample_snapshot_input(
            1,
            "patch_001",
            ModHotReloadPlanDeltaPreflightVerdictView::Approved,
        );
        let mut s2 = sample_snapshot_input(
            2,
            "patch_002",
            ModHotReloadPlanDeltaPreflightVerdictView::Warning,
        );
        s2.author = "dev_beta".to_owned();
        s2.audit_hash = hex_digest('2');
        s2.protected_mod_deltas
            .push(ModHotReloadPlanProtectedDeltaInput {
                target_id: "core.base".to_owned(),
                op: ModHotReloadPlanProtectedOpKindView::Remove,
            });
        let mut s3 = sample_snapshot_input(
            3,
            "patch_003",
            ModHotReloadPlanDeltaPreflightVerdictView::Blocked,
        );
        s3.prev_audit_hash = Some(hex_digest('2'));
        s3.audit_hash = hex_digest('3');
        s3.strategy_delta = Some(ModHotReloadPlanStrategyDeltaInput {
            before: ModHotReloadExecutionStrategyView::ColdRestartRequired,
            after: ModHotReloadExecutionStrategyView::HotSwap,
        });
        s3.conflicts.push(ModHotReloadPlanDeltaConflictInput {
            kind: ModHotReloadPlanDeltaConflictKindView::StrategyConflict,
            subject: "effective_strategy".to_owned(),
            message: "concurrent strategy mutation".to_owned(),
            counterpart_patch_id: Some("patch_002".to_owned()),
        });

        let mut panel =
            ModHotReloadPlanDeltaPatchPanel::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
                active_sequence: Some(3),
                snapshots: vec![s1, s2, s3],
                recovery: None,
                extra_quarantine_files: Vec::new(),
            });
        assert!(panel.snapshot().verify_state_hash());
        assert_eq!(panel.snapshot().summary.total_patches, 3);
        assert_eq!(panel.snapshot().summary.total_conflicts, 1);
        assert_eq!(panel.snapshot().summary.cold_restart_downgrade_count, 1);
        assert_eq!(
            panel.snapshot().summary.health_status,
            ModHotReloadPlanDeltaPatchHealthStatus::Critical
        );

        // 分页测试
        panel.set_filter(ModHotReloadPlanDeltaPatchFilter {
            patch_sort: ModHotReloadPlanDeltaPatchSortOrder::SequenceAsc,
            page_index: 0,
            page_size: Some(2),
            ..Default::default()
        });
        assert_eq!(panel.snapshot().pagination.total_matched_patches, 3);
        assert_eq!(panel.snapshot().pagination.total_pages, 2);
        assert_eq!(panel.snapshot().patches.len(), 2);
        assert!(panel.snapshot().pagination.has_next_page);
        assert!(!panel.snapshot().pagination.has_prev_page);

        panel.set_filter(ModHotReloadPlanDeltaPatchFilter {
            patch_sort: ModHotReloadPlanDeltaPatchSortOrder::SequenceAsc,
            page_index: 1,
            page_size: Some(2),
            ..Default::default()
        });
        assert_eq!(panel.snapshot().patches.len(), 1);
        assert_eq!(panel.snapshot().patches[0].sequence, 3);
        assert!(panel.snapshot().pagination.has_prev_page);
        assert!(!panel.snapshot().pagination.has_next_page);

        // 冲突筛选
        panel.set_filter(ModHotReloadPlanDeltaPatchFilter {
            only_with_conflicts: true,
            ..Default::default()
        });
        assert_eq!(panel.snapshot().patches.len(), 1);
        assert_eq!(panel.snapshot().patches[0].patch_id, "patch_003");

        // 跨版本 diff + 篡改检测
        let mut diff = panel.compare_sequences(1, 3).expect("diff 1->3");
        assert!(diff.verify_diff_digest());
        assert!(
            diff.risk_transitions.iter().any(|t| {
                t.kind == ModHotReloadPlanDeltaRiskTransitionKind::ColdRestartDowngraded
            })
        );
        assert!(
            diff.risk_transitions.iter().any(|t| {
                t.kind == ModHotReloadPlanDeltaRiskTransitionKind::ConflictsIntroduced
            })
        );
        diff.to_patch_id = "tampered".to_owned();
        assert!(!diff.verify_diff_digest());

        // 报表与导出确定性
        panel.reset_filter();
        let report = panel.export_validation_report();
        assert!(report.verify_report_digest());
        assert!(!report.passed);
        assert!(
            report
                .to_markdown_report()
                .contains("# Mod Hot Reload Plan Delta Patch Validation Report")
        );
        assert!(report.to_text_summary().contains("health=critical"));

        let json_a = panel.snapshot().to_deterministic_json().expect("json a");
        let json_b = panel.snapshot().to_deterministic_json().expect("json b");
        assert_eq!(json_a, json_b);
        assert!(!json_a.contains('\r'));

        let md_a = panel.snapshot().to_markdown_report();
        let md_b = panel.snapshot().to_markdown_report();
        assert_eq!(md_a, md_b);
        assert!(panel.one_click_diagnostic_summary().contains("conflicts=1"));
    }

    #[test]
    fn tamper_and_audit_chain_break_trigger_critical_alerts() {
        let mut s1 = sample_snapshot_input(
            1,
            "patch_tamper",
            ModHotReloadPlanDeltaPreflightVerdictView::Approved,
        );
        s1.expected_content_blake3_hex = Some(hex_digest('f'));
        s1.prev_audit_hash = Some(hex_digest('9'));

        let panel =
            ModHotReloadPlanDeltaPatchPanel::from_input(&ModHotReloadPlanDeltaPatchPanelInput {
                active_sequence: Some(1),
                snapshots: vec![s1],
                recovery: None,
                extra_quarantine_files: Vec::new(),
            });
        assert_eq!(panel.snapshot().summary.tampered_digest_count, 1);
        assert_eq!(panel.snapshot().summary.audit_chain_broken_count, 1);
        assert!(
            panel
                .snapshot()
                .alerts
                .iter()
                .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::ContentDigestTampered })
        );
        assert!(
            panel
                .snapshot()
                .alerts
                .iter()
                .any(|a| { a.kind == ModHotReloadPlanDeltaPatchAlertKind::AuditChainBroken })
        );
        assert_eq!(
            panel.snapshot().patches[0].rollback_diagnostics.readiness,
            ModHotReloadPlanDeltaRollbackReadiness::Blocked
        );
    }
}
