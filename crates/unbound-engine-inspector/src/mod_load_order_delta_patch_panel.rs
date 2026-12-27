//! Mod 加载顺序增量补丁审计无头检视面板（Spec #293 Inspector 轨道）。
//!
//! 面向 `mod_load_order_delta_patch_store` 与 `mod_load_order_delta_patch` 的独立、自包含无头检视数据模型：
//! - 严格确定性：全量使用 `BTreeMap`/`BTreeSet`、整数与基点（bps，分母 10_000）及逻辑序号，零浮点、零墙钟、零随机；
//! - 健康概览与基点投影：汇总补丁批次、条目数、加载优先级/依赖约束覆盖率、审批通过率、高危重排暴露率及按变更动作/风险级别/审批状态的分组统计；
//! - 审计告警分级与防篡改检测（`Info` / `Warning` / `Blocking`）：自动检测循环依赖/前置依赖倒置、核心/锁定 Mod 越权移动或禁用、冲突组同时启用、基线摘要漂移、未审批高危加载顺序变更、双层 BLAKE3 摘要篡改与 SafeRecover 隔离恢复事件；
//! - 多维确定性筛选、稳定排序与跨版本对比：支持按 Mod ID、变更动作、优先级层级、锁定策略、审批状态、严重度与阻断/冲突/篡改开关筛选，以及任意两版补丁快照的结构化差异对比与风险跃迁检测；
//! - 规范化序列化与防篡改往返：输入顺序无关的域分离 BLAKE3 状态指纹、规范 LF RON / 确定性 JSON 往返、`*_into(&mut String)` 缓冲复用与反序列化防篡改校验；
//! - 在 `#[cfg(feature = "debug-overlay")]` 特性下提供对 `ModLoadOrderDeltaPatchStore` 的只读状态投影桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Mod 加载顺序增量补丁审计无头检视面板快照 schema 版本。
pub const MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// Mod 加载顺序增量补丁审计面板快照 BLAKE3 状态哈希域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-load-order-delta-patch-panel.v1";

/// Mod 加载顺序增量补丁跨版本差异 BLAKE3 摘要域分隔前缀。
pub const MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-load-order-delta-patch-diff.v1";

/// 基点百分比定点数分母（10_000 = 100.00%）。
pub const MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// 优先级层级边界：核心基础层最大槽位（含）。
const CORE_TIER_MAX_SLOT: u32 = 99;
/// 优先级层级边界：框架层最大槽位（含）。
const FRAMEWORK_TIER_MAX_SLOT: u32 = 999;
/// 优先级层级边界：内容层最大槽位（含）。
const CONTENT_TIER_MAX_SLOT: u32 = 9_999;

/// Mod 加载顺序增量变更动作检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaActionView {
    /// 启用 Mod。
    Enable,
    /// 禁用 Mod。
    Disable,
    /// 置顶加载优先级。
    PinTop,
    /// 置底加载优先级。
    PinBottom,
    /// 插入新 Mod 条目。
    Insert,
    /// 移动/重排优先级槽位。
    Move,
    /// 锁定 Mod 槽位。
    Lock,
    /// 解锁 Mod 槽位。
    Unlock,
    /// 移除 Mod 条目。
    Remove,
    /// 冲突覆盖域裁决。
    ConflictOverride,
}

impl ModLoadOrderDeltaActionView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::PinTop => "pin_top",
            Self::PinBottom => "pin_bottom",
            Self::Insert => "insert",
            Self::Move => "move",
            Self::Lock => "lock",
            Self::Unlock => "unlock",
            Self::Remove => "remove",
            Self::ConflictOverride => "conflict_override",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Insert => 0,
            Self::Enable => 1,
            Self::Move => 2,
            Self::PinTop => 3,
            Self::PinBottom => 4,
            Self::Lock => 5,
            Self::Unlock => 6,
            Self::Disable => 7,
            Self::Remove => 8,
            Self::ConflictOverride => 9,
        }
    }

    /// 判断该动作是否属于高危加载顺序重排/变更动作。
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(
            self,
            Self::PinTop
                | Self::PinBottom
                | Self::Disable
                | Self::Unlock
                | Self::Remove
                | Self::ConflictOverride
        )
    }
}

/// 加载优先级层级检视枚举（由优先级槽位确定性推导）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderPriorityTierView {
    /// 核心基础层（0..=99）。
    Core,
    /// 框架依赖层（100..=999）。
    Framework,
    /// 内容扩展层（1000..=9999）。
    Content,
    /// 末位覆盖层（10000+）。
    Override,
}

impl ModLoadOrderPriorityTierView {
    /// 根据优先级槽位确定性推导优先级层级。
    #[must_use]
    pub const fn from_priority_slot(slot: u32) -> Self {
        if slot <= CORE_TIER_MAX_SLOT {
            Self::Core
        } else if slot <= FRAMEWORK_TIER_MAX_SLOT {
            Self::Framework
        } else if slot <= CONTENT_TIER_MAX_SLOT {
            Self::Content
        } else {
            Self::Override
        }
    }

    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Framework => "framework",
            Self::Content => "content",
            Self::Override => "override",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Core => 0,
            Self::Framework => 1,
            Self::Content => 2,
            Self::Override => 3,
        }
    }
}

/// Mod 锁定策略检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderLockPolicyView {
    /// 未锁定，允许常规重排。
    Unpinned,
    /// 槽位顺序锁定（需审批方可重排或禁用）。
    PinnedOrder,
    /// 核心基座强锁定（受保护核心 Mod）。
    CoreBaseLocked,
}

impl ModLoadOrderLockPolicyView {
    /// 判断该锁定策略是否受保护。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::PinnedOrder | Self::CoreBaseLocked)
    }

    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpinned => "unpinned",
            Self::PinnedOrder => "pinned_order",
            Self::CoreBaseLocked => "core_base_locked",
        }
    }

    /// 返回用于确定性排序的数值等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::CoreBaseLocked => 0,
            Self::PinnedOrder => 1,
            Self::Unpinned => 2,
        }
    }
}

/// Mod 加载顺序预检风险级别检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderRiskLevelView {
    /// 无风险冲突。
    Clean,
    /// 提示级告警（无阻断）。
    Advisory,
    /// 冲突已通过显式覆盖裁决消解。
    ConflictResolved,
    /// 存在阻断级冲突或违规。
    Blocked,
}

impl ModLoadOrderRiskLevelView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Advisory => "advisory",
            Self::ConflictResolved => "conflict_resolved",
            Self::Blocked => "blocked",
        }
    }

    /// 返回风险升序等级（值越大风险越高）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Advisory => 1,
            Self::ConflictResolved => 2,
            Self::Blocked => 3,
        }
    }
}

/// Mod 加载顺序补丁审批状态检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderApprovalStatusView {
    /// 已审批通过。
    Approved,
    /// 已审批通过（附带显式冲突覆盖授权）。
    ApprovedWithConflictOverride,
    /// 待人工复核。
    PendingReview,
    /// 已拒绝。
    Rejected,
}

impl ModLoadOrderApprovalStatusView {
    /// 是否视为已通过审批。
    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved | Self::ApprovedWithConflictOverride)
    }

    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedWithConflictOverride => "approved_with_conflict_override",
            Self::PendingReview => "pending_review",
            Self::Rejected => "rejected",
        }
    }

    /// 返回审批风险升序等级（值越大风险越高）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::ApprovedWithConflictOverride => 1,
            Self::PendingReview => 2,
            Self::Rejected => 3,
        }
    }
}

/// 冲突发现类别检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderConflictKindView {
    /// 循环依赖。
    CircularDependency,
    /// 缺失或倒置前置依赖。
    MissingPrerequisite,
    /// 核心/锁定 Mod 槽位被越权篡改。
    LockedSlotTampered,
    /// 冲突组或覆盖域同时启用冲突。
    OverrideDomainConflict,
}

impl ModLoadOrderConflictKindView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CircularDependency => "circular_dependency",
            Self::MissingPrerequisite => "missing_prerequisite",
            Self::LockedSlotTampered => "locked_slot_tampered",
            Self::OverrideDomainConflict => "override_domain_conflict",
        }
    }
}

/// 审计告警严重度分级（`Info` / `Warning` / `Blocking`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaPatchSeverity {
    /// 信息级提示。
    Info,
    /// 警告级风险。
    Warning,
    /// 阻断级违规/篡改。
    Blocking,
}

impl ModLoadOrderDeltaPatchSeverity {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 返回升序严重度等级（值越大越严重）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }
}

/// 审计告警分类枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaPatchAlertKind {
    /// 检测到循环依赖。
    CircularDependency,
    /// 检测到前置依赖倒置或缺失。
    PrerequisiteInversion,
    /// 核心或锁定 Mod 越权移动、解锁、禁用或移除。
    LockedModUnauthorizedMutation,
    /// 同一冲突组或覆盖域下多个 Mod 同时启用且未获裁决。
    ConflictGroupSimultaneousEnable,
    /// 相邻快照基线摘要漂移或摘要缺失。
    BaselineDigestDrift,
    /// 未审批的高危加载顺序变更。
    UnapprovedHighRiskChange,
    /// 载荷层 BLAKE3 摘要篡改或格式非法。
    PayloadDigestTampered,
    /// 封套层 BLAKE3 摘要篡改或格式非法。
    ContentDigestTampered,
    /// 同一快照内存在重复优先级槽位。
    DuplicatePrioritySlot,
    /// SafeRecover 触发隔离恢复事件。
    SafeRecoverTriggered,
    /// 检测到隔离区损坏文件。
    QuarantineFileDetected,
    /// 预检阻断性发现。
    PreflightBlockingFinding,
    /// 预检警告发现。
    PreflightWarning,
    /// 历史/隔离保留数量接近上限。
    RetentionNearLimit,
}

impl ModLoadOrderDeltaPatchAlertKind {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CircularDependency => "circular_dependency",
            Self::PrerequisiteInversion => "prerequisite_inversion",
            Self::LockedModUnauthorizedMutation => "locked_mod_unauthorized_mutation",
            Self::ConflictGroupSimultaneousEnable => "conflict_group_simultaneous_enable",
            Self::BaselineDigestDrift => "baseline_digest_drift",
            Self::UnapprovedHighRiskChange => "unapproved_high_risk_change",
            Self::PayloadDigestTampered => "payload_digest_tampered",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::DuplicatePrioritySlot => "duplicate_priority_slot",
            Self::SafeRecoverTriggered => "safe_recover_triggered",
            Self::QuarantineFileDetected => "quarantine_file_detected",
            Self::PreflightBlockingFinding => "preflight_blocking_finding",
            Self::PreflightWarning => "preflight_warning",
            Self::RetentionNearLimit => "retention_near_limit",
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaPatchHealthStatus {
    /// 空存储（尚无补丁快照）。
    Empty,
    /// 健康（无告警或仅 Info）。
    Healthy,
    /// 存在 Warning 级风险或恢复事件。
    Degraded,
    /// 存在 Blocking 级阻断或篡改。
    Blocked,
}

impl ModLoadOrderDeltaPatchHealthStatus {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Blocked => "blocked",
        }
    }
}

/// 持久化存储 SafeRecover 恢复来源检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaPatchRecoverySourceView {
    /// 存储为空。
    Empty,
    /// 主活跃文件完整有效。
    PrimaryIntact,
    /// 从 `.bak` 备份文件恢复。
    BackupFile,
    /// 回退至最近一份有效历史快照。
    LatestValidHistory,
    /// 全部损坏并降级为空状态。
    DegradedToEmpty,
}

impl ModLoadOrderDeltaPatchRecoverySourceView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::PrimaryIntact => "primary_intact",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// 是否表示触发了降级/异常恢复。
    #[must_use]
    pub const fn is_fallback_recovery(self) -> bool {
        matches!(
            self,
            Self::BackupFile | Self::LatestValidHistory | Self::DegradedToEmpty
        )
    }
}

/// 跨版本结构化差异条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModLoadOrderDeltaPatchDiffKindView {
    /// 新增条目或操作。
    Added,
    /// 移除条目或操作。
    Removed,
    /// 修改条目或操作。
    Modified,
}

impl ModLoadOrderDeltaPatchDiffKindView {
    /// 返回稳定机器可读标识符。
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
pub enum ModLoadOrderRiskTransitionKind {
    /// 风险等级与阻断态无变化。
    Unchanged,
    /// 风险降级（仍无新增阻断）。
    Improved,
    /// 风险升级（尚未产生新增阻断）。
    Escalated,
    /// 出现新增阻断项或跃迁至阻断态。
    NewBlocking,
    /// 原有阻断全部清除。
    BlockingCleared,
}

impl ModLoadOrderRiskTransitionKind {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Improved => "improved",
            Self::Escalated => "escalated",
            Self::NewBlocking => "new_blocking",
            Self::BlockingCleared => "blocking_cleared",
        }
    }

    /// 是否属于风险回退（升级或新增阻断）。
    #[must_use]
    pub const fn is_regression(self) -> bool {
        matches!(self, Self::Escalated | Self::NewBlocking)
    }
}

/// 快照列表稳定排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModLoadOrderDeltaPatchSortOrder {
    /// 按快照逻辑序号降序（默认）。
    #[default]
    SequenceDesc,
    /// 按快照逻辑序号升序。
    SequenceAsc,
    /// 按风险级别与阻断数降序。
    RiskDesc,
    /// 按阻断告警数量降序。
    BlockingCountDesc,
    /// 按补丁 ID 字典序升序。
    PatchIdAsc,
}

impl ModLoadOrderDeltaPatchSortOrder {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::RiskDesc => "risk_desc",
            Self::BlockingCountDesc => "blocking_count_desc",
            Self::PatchIdAsc => "patch_id_asc",
        }
    }
}

/// 变更操作条目稳定排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModLoadOrderDeltaOpSortOrder {
    /// 按 Mod ID 字典序升序（默认）。
    #[default]
    ModIdAsc,
    /// 按目标优先级槽位升序。
    PrioritySlotAsc,
    /// 按变更动作等级升序。
    ActionRankAsc,
    /// 按条目最高严重度降序。
    SeverityDesc,
}

impl ModLoadOrderDeltaOpSortOrder {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModIdAsc => "mod_id_asc",
            Self::PrioritySlotAsc => "priority_slot_asc",
            Self::ActionRankAsc => "action_rank_asc",
            Self::SeverityDesc => "severity_desc",
        }
    }
}

/// 根据风险级别推导默认严重度。
#[must_use]
pub const fn classify_load_order_risk_severity(
    risk: ModLoadOrderRiskLevelView,
) -> ModLoadOrderDeltaPatchSeverity {
    match risk {
        ModLoadOrderRiskLevelView::Clean => ModLoadOrderDeltaPatchSeverity::Info,
        ModLoadOrderRiskLevelView::Advisory | ModLoadOrderRiskLevelView::ConflictResolved => {
            ModLoadOrderDeltaPatchSeverity::Warning
        }
        ModLoadOrderRiskLevelView::Blocked => ModLoadOrderDeltaPatchSeverity::Blocking,
    }
}

/// 根据审批状态推导默认严重度。
#[must_use]
pub const fn classify_load_order_approval_severity(
    status: ModLoadOrderApprovalStatusView,
) -> ModLoadOrderDeltaPatchSeverity {
    match status {
        ModLoadOrderApprovalStatusView::Approved => ModLoadOrderDeltaPatchSeverity::Info,
        ModLoadOrderApprovalStatusView::ApprovedWithConflictOverride
        | ModLoadOrderApprovalStatusView::PendingReview => ModLoadOrderDeltaPatchSeverity::Warning,
        ModLoadOrderApprovalStatusView::Rejected => ModLoadOrderDeltaPatchSeverity::Blocking,
    }
}

/// 根据 SafeRecover 恢复来源推导严重度。
#[must_use]
pub const fn classify_load_order_recovery_severity(
    source: ModLoadOrderDeltaPatchRecoverySourceView,
) -> ModLoadOrderDeltaPatchSeverity {
    match source {
        ModLoadOrderDeltaPatchRecoverySourceView::Empty
        | ModLoadOrderDeltaPatchRecoverySourceView::PrimaryIntact => {
            ModLoadOrderDeltaPatchSeverity::Info
        }
        ModLoadOrderDeltaPatchRecoverySourceView::BackupFile
        | ModLoadOrderDeltaPatchRecoverySourceView::LatestValidHistory => {
            ModLoadOrderDeltaPatchSeverity::Warning
        }
        ModLoadOrderDeltaPatchRecoverySourceView::DegradedToEmpty => {
            ModLoadOrderDeltaPatchSeverity::Blocking
        }
    }
}

/// 根据告警类别推导默认严重度。
#[must_use]
pub const fn classify_load_order_alert_severity(
    kind: ModLoadOrderDeltaPatchAlertKind,
) -> ModLoadOrderDeltaPatchSeverity {
    match kind {
        ModLoadOrderDeltaPatchAlertKind::CircularDependency
        | ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion
        | ModLoadOrderDeltaPatchAlertKind::LockedModUnauthorizedMutation
        | ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable
        | ModLoadOrderDeltaPatchAlertKind::BaselineDigestDrift
        | ModLoadOrderDeltaPatchAlertKind::UnapprovedHighRiskChange
        | ModLoadOrderDeltaPatchAlertKind::PayloadDigestTampered
        | ModLoadOrderDeltaPatchAlertKind::ContentDigestTampered
        | ModLoadOrderDeltaPatchAlertKind::DuplicatePrioritySlot
        | ModLoadOrderDeltaPatchAlertKind::PreflightBlockingFinding => {
            ModLoadOrderDeltaPatchSeverity::Blocking
        }
        ModLoadOrderDeltaPatchAlertKind::SafeRecoverTriggered
        | ModLoadOrderDeltaPatchAlertKind::QuarantineFileDetected
        | ModLoadOrderDeltaPatchAlertKind::PreflightWarning => {
            ModLoadOrderDeltaPatchSeverity::Warning
        }
        ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit => ModLoadOrderDeltaPatchSeverity::Info,
    }
}

/// 基线加载顺序条目输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderBaselineEntryInput {
    /// Mod 唯一标识符。
    pub mod_id: String,
    /// 加载优先级槽位（数值越小越早加载）。
    pub priority_slot: u32,
    /// 启用状态。
    pub enabled: bool,
    /// 锁定策略。
    pub lock_policy: ModLoadOrderLockPolicyView,
    /// 必须在其之后加载的前置 Mod ID 集合。
    pub load_after: BTreeSet<String>,
    /// 必须在其之前加载的后置 Mod ID 集合。
    pub load_before: BTreeSet<String>,
    /// 冲突组 / 覆盖域标签集合。
    pub conflict_groups: BTreeSet<String>,
}

/// 单条加载顺序增量变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaOpInput {
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 变更动作。
    pub action: ModLoadOrderDeltaActionView,
    /// 变更前优先级槽位。
    pub previous_priority_slot: Option<u32>,
    /// 变更后优先级槽位。
    pub next_priority_slot: Option<u32>,
    /// 变更前启用状态。
    pub previous_enabled: Option<bool>,
    /// 变更后启用状态。
    pub next_enabled: Option<bool>,
    /// 变更前锁定策略。
    pub previous_lock_policy: Option<ModLoadOrderLockPolicyView>,
    /// 变更后锁定策略。
    pub next_lock_policy: Option<ModLoadOrderLockPolicyView>,
    /// 新增前置约束集合。
    pub added_load_after: BTreeSet<String>,
    /// 移除前置约束集合。
    pub removed_load_after: BTreeSet<String>,
    /// 新增后置约束集合。
    pub added_load_before: BTreeSet<String>,
    /// 移除后置约束集合。
    pub removed_load_before: BTreeSet<String>,
    /// 新增冲突组 / 覆盖域集合。
    pub added_conflict_groups: BTreeSet<String>,
    /// 移除冲突组 / 覆盖域集合。
    pub removed_conflict_groups: BTreeSet<String>,
    /// 冲突覆盖裁决域（如存在）。
    pub conflict_resolution_domain: Option<String>,
    /// 变更说明。
    pub rationale: String,
}

/// 预检冲突发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderConflictFindingInput {
    /// 冲突类别。
    pub kind: ModLoadOrderConflictKindView,
    /// 稳定机器可读诊断码。
    pub code: String,
    /// 主涉事 Mod ID。
    pub mod_id: String,
    /// 关联 Mod ID（可选）。
    pub related_mod_id: Option<String>,
    /// 涉事冲突域 / 冲突组（可选）。
    pub domain: Option<String>,
    /// 详细说明。
    pub detail: String,
    /// 是否阻断。
    pub blocking: bool,
}

/// 预检审计摘要输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderPreflightAuditInput {
    /// 审计执行者标识。
    pub auditor_id: String,
    /// 逻辑审计时间戳 / 逻辑纪元。
    pub audit_logical_epoch: u64,
    /// 风险级别。
    pub risk_level: ModLoadOrderRiskLevelView,
    /// 审批状态。
    pub approval_status: ModLoadOrderApprovalStatusView,
    /// 已获批准的冲突覆盖域集合。
    pub approved_conflict_domains: BTreeSet<String>,
    /// 已获批准的受保护 Mod 变更集合。
    pub approved_protected_mods: BTreeSet<String>,
    /// 冲突发现列表。
    pub findings: Vec<ModLoadOrderConflictFindingInput>,
    /// 非阻断警告文本列表。
    pub warnings: Vec<String>,
}

/// 单版 Mod 加载顺序增量补丁快照输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchSnapshotInput {
    /// 补丁快照 schema 版本。
    pub schema_version: u32,
    /// 单调递增逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁批次标识符。
    pub patch_id: String,
    /// 基线加载顺序 BLAKE3 摘要（64 字符小写十六进制）。
    pub base_order_blake3_hex: String,
    /// 目标加载顺序 BLAKE3 摘要（64 字符小写十六进制）。
    pub target_order_blake3_hex: String,
    /// 基线 Mod 加载顺序条目映射。
    pub baseline_entries: BTreeMap<String, ModLoadOrderBaselineEntryInput>,
    /// 本批次增量操作列表。
    pub operations: Vec<ModLoadOrderDeltaOpInput>,
    /// 预检审计信息。
    pub preflight_audit: ModLoadOrderPreflightAuditInput,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// 声明的载荷层 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 声明的封套层 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 独立重算的期望载荷层 BLAKE3 摘要（用于双层防篡改校验）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 独立重算的期望封套层 BLAKE3 摘要（用于双层防篡改校验）。
    pub expected_content_blake3_hex: Option<String>,
}

/// SafeRecover 隔离文件记录输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchQuarantineInput {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离区目标路径。
    pub quarantined_path: String,
    /// 原始字节 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 错误码。
    pub error_code: String,
    /// 隔离原因。
    pub reason: String,
}

/// SafeRecover 恢复报告输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchRecoveryInput {
    /// 活跃快照恢复来源。
    pub active_recovery_source: ModLoadOrderDeltaPatchRecoverySourceView,
    /// 恢复后的活跃快照序号。
    pub active_seq: Option<u64>,
    /// 清理的残留临时文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的备份文件列表。
    pub cleaned_backups: Vec<String>,
    /// 恢复的历史快照序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 隔离记录列表。
    pub quarantined_files: Vec<ModLoadOrderDeltaPatchQuarantineInput>,
    /// 因上限裁剪的旧隔离文件列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// 无头检视面板顶层投影输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchPanelInput {
    /// 当前活跃快照逻辑序号。
    pub active_snapshot_seq: Option<u64>,
    /// 全部待检视的补丁快照列表（输入顺序无关）。
    pub snapshots: Vec<ModLoadOrderDeltaPatchSnapshotInput>,
    /// 最近一次 SafeRecover 恢复报告（可选）。
    pub recovery: Option<ModLoadOrderDeltaPatchRecoveryInput>,
    /// 历史快照最大保留数量（可选）。
    pub max_history_retention: Option<usize>,
    /// 隔离文件最大保留数量（可选）。
    pub max_quarantine_retention: Option<usize>,
    /// 指定跨版本对比的基准快照序号（可选）。
    pub compare_before_seq: Option<u64>,
    /// 指定跨版本对比的目标快照序号（可选）。
    pub compare_after_seq: Option<u64>,
}

/// 多维确定性筛选与排序配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchFilter {
    /// 按 Mod ID 子串筛选（大小写不敏感）。
    pub mod_id_query: Option<String>,
    /// 按补丁 ID 子串筛选（大小写不敏感）。
    pub patch_id_query: Option<String>,
    /// 仅保留命中指定变更动作集合的操作与快照。
    pub actions: BTreeSet<ModLoadOrderDeltaActionView>,
    /// 仅保留命中指定优先级层级集合的操作与快照。
    pub priority_tiers: BTreeSet<ModLoadOrderPriorityTierView>,
    /// 仅保留命中指定锁定策略集合的操作与快照。
    pub lock_policies: BTreeSet<ModLoadOrderLockPolicyView>,
    /// 仅保留命中指定审批状态集合的快照。
    pub approval_statuses: BTreeSet<ModLoadOrderApprovalStatusView>,
    /// 最低告警严重度阈值。
    pub min_severity: Option<ModLoadOrderDeltaPatchSeverity>,
    /// 仅保留存在阻断告警或阻断发现的快照/操作。
    pub blocking_only: bool,
    /// 仅保留存在依赖/冲突组问题的快照/操作。
    pub conflict_only: bool,
    /// 仅保留存在双层 BLAKE3 摘要篡改或漂移的快照。
    pub tampered_only: bool,
    /// 快照列表稳定排序键。
    pub snapshot_sort: ModLoadOrderDeltaPatchSortOrder,
    /// 操作列表稳定排序键。
    pub op_sort: ModLoadOrderDeltaOpSortOrder,
}

impl ModLoadOrderDeltaPatchFilter {
    /// 创建默认空筛选器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断当前筛选器是否未激活任何过滤条件。
    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        self.mod_id_query
            .as_deref()
            .is_none_or(|q| q.trim().is_empty())
            && self
                .patch_id_query
                .as_deref()
                .is_none_or(|q| q.trim().is_empty())
            && self.actions.is_empty()
            && self.priority_tiers.is_empty()
            && self.lock_policies.is_empty()
            && self.approval_statuses.is_empty()
            && self.min_severity.is_none()
            && !self.blocking_only
            && !self.conflict_only
            && !self.tampered_only
    }
}

/// 检视投影后的基线条目行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderBaselineRow {
    /// Mod 唯一标识符。
    pub mod_id: String,
    /// 加载优先级槽位。
    pub priority_slot: u32,
    /// 优先级层级。
    pub priority_tier: ModLoadOrderPriorityTierView,
    /// 启用状态。
    pub enabled: bool,
    /// 锁定策略。
    pub lock_policy: ModLoadOrderLockPolicyView,
    /// 前置约束集合。
    pub load_after: BTreeSet<String>,
    /// 后置约束集合。
    pub load_before: BTreeSet<String>,
    /// 冲突组 / 覆盖域集合。
    pub conflict_groups: BTreeSet<String>,
    /// 是否带有显式依赖约束。
    pub has_dependency_constraints: bool,
}

/// 检视投影后的单条增量操作行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaOpRow {
    /// 所属快照序号。
    pub snapshot_seq: u64,
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 变更动作。
    pub action: ModLoadOrderDeltaActionView,
    /// 变更前优先级槽位。
    pub previous_priority_slot: Option<u32>,
    /// 变更后优先级槽位。
    pub next_priority_slot: Option<u32>,
    /// 有效优先级层级。
    pub priority_tier: ModLoadOrderPriorityTierView,
    /// 有效锁定策略。
    pub lock_policy: ModLoadOrderLockPolicyView,
    /// 变更前启用状态。
    pub previous_enabled: Option<bool>,
    /// 变更后启用状态。
    pub next_enabled: Option<bool>,
    /// 是否高危操作。
    pub high_risk: bool,
    /// 是否涉及核心或锁定 Mod 越权变更。
    pub unauthorized_locked_mutation: bool,
    /// 是否关联冲突。
    pub has_conflict: bool,
    /// 冲突覆盖裁决域（如有）。
    pub conflict_resolution_domain: Option<String>,
    /// 操作对应最高严重度。
    pub severity: ModLoadOrderDeltaPatchSeverity,
    /// 变更说明。
    pub rationale: String,
}

/// 检视投影后的冲突发现行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderConflictFindingRow {
    /// 冲突类别。
    pub kind: ModLoadOrderConflictKindView,
    /// 稳定诊断码。
    pub code: String,
    /// 主涉事 Mod ID。
    pub mod_id: String,
    /// 关联 Mod ID。
    pub related_mod_id: Option<String>,
    /// 冲突域。
    pub domain: Option<String>,
    /// 详细说明。
    pub detail: String,
    /// 是否阻断。
    pub blocking: bool,
    /// 严重度。
    pub severity: ModLoadOrderDeltaPatchSeverity,
}

/// 检视投影后的单版补丁快照行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchSnapshotRow {
    /// 补丁快照 schema 版本。
    pub schema_version: u32,
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁批次标识符。
    pub patch_id: String,
    /// 是否为当前活跃快照。
    pub is_active: bool,
    /// 基线摘要。
    pub base_order_blake3_hex: String,
    /// 目标摘要。
    pub target_order_blake3_hex: String,
    /// 审计执行者。
    pub auditor_id: String,
    /// 逻辑审计纪元。
    pub audit_logical_epoch: u64,
    /// 风险级别。
    pub risk_level: ModLoadOrderRiskLevelView,
    /// 审批状态。
    pub approval_status: ModLoadOrderApprovalStatusView,
    /// 载荷层摘要校验通过标记。
    pub payload_digest_valid: bool,
    /// 封套层摘要校验通过标记。
    pub content_digest_valid: bool,
    /// 基线摘要是否与前一版本目标摘要发生漂移。
    pub baseline_digest_drifted: bool,
    /// 是否存在任意篡改/漂移异常。
    pub tampered_or_drifted: bool,
    /// 基线条目总数。
    pub baseline_entry_count: usize,
    /// 携带依赖约束的基线条目数。
    pub dependency_constrained_entry_count: usize,
    /// 依赖约束覆盖率（bps，0..=10_000）。
    pub dependency_constraint_coverage_bps: u32,
    /// 操作总数。
    pub operation_count: usize,
    /// 高危重排/变更操作数。
    pub high_risk_operation_count: usize,
    /// 高危重排暴露率（bps，0..=10_000）。
    pub high_risk_reorder_exposure_bps: u32,
    /// 冲突数量（预检冲突发现 + 自动检测冲突）。
    pub conflict_count: usize,
    /// 阻断数量。
    pub blocking_count: usize,
    /// 快照最高严重度。
    pub highest_severity: ModLoadOrderDeltaPatchSeverity,
    /// 按变更动作分组统计。
    pub action_counts: BTreeMap<ModLoadOrderDeltaActionView, usize>,
    /// 规范化排序后的基线条目列表。
    pub baseline_entries: Vec<ModLoadOrderBaselineRow>,
    /// 规范化排序后的增量操作列表。
    pub operations: Vec<ModLoadOrderDeltaOpRow>,
    /// 冲突发现列表。
    pub findings: Vec<ModLoadOrderConflictFindingRow>,
    /// 预检警告列表。
    pub warnings: Vec<String>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// 声明的载荷层 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 声明的封套层 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 检视投影后的隔离文件行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchQuarantineRow {
    /// 规范化后的原始路径。
    pub original_path: String,
    /// 规范化后的隔离区路径。
    pub quarantined_path: String,
    /// 原始字节摘要。
    pub raw_blake3_hex: String,
    /// 错误码。
    pub error_code: String,
    /// 隔离原因。
    pub reason: String,
}

/// 单条审计告警记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchAlert {
    /// 告警严重度（`Info` / `Warning` / `Blocking`）。
    pub severity: ModLoadOrderDeltaPatchSeverity,
    /// 告警类别。
    pub kind: ModLoadOrderDeltaPatchAlertKind,
    /// 关联快照序号（若为存储级告警则为 `None`）。
    pub snapshot_seq: Option<u64>,
    /// 关联补丁 ID（可选）。
    pub patch_id: Option<String>,
    /// 关联 Mod ID（可选）。
    pub mod_id: Option<String>,
    /// 关联冲突域/冲突组（可选）。
    pub domain: Option<String>,
    /// 人类可读告警详情。
    pub message: String,
}

/// 面板全局健康概览与基点统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchSummary {
    /// 整体健康状态。
    pub health: ModLoadOrderDeltaPatchHealthStatus,
    /// 未筛选前的补丁批次总数。
    pub total_snapshot_count: usize,
    /// 当前可见补丁批次数。
    pub visible_snapshot_count: usize,
    /// 当前活跃快照序号。
    pub active_snapshot_seq: Option<u64>,
    /// 当前活跃补丁 ID。
    pub active_patch_id: Option<String>,
    /// 当前活跃快照风险级别。
    pub active_risk_level: Option<ModLoadOrderRiskLevelView>,
    /// 当前活跃快照审批状态。
    pub active_approval_status: Option<ModLoadOrderApprovalStatusView>,
    /// 最近一次恢复来源。
    pub recovery_source: Option<ModLoadOrderDeltaPatchRecoverySourceView>,
    /// 可见快照总基线条目数。
    pub total_baseline_entry_count: usize,
    /// 可见快照总增量操作数。
    pub total_operation_count: usize,
    /// 可见快照去重后的涉事 Mod 总数。
    pub distinct_mod_count: usize,
    /// 加载优先级/依赖约束覆盖率（bps，0..=10_000）。
    pub dependency_constraint_coverage_bps: u32,
    /// 审批通过率（bps，0..=10_000）。
    pub approval_pass_rate_bps: u32,
    /// 高危重排暴露率（bps，0..=10_000）。
    pub high_risk_reorder_exposure_bps: u32,
    /// 双层 BLAKE3 摘要校验通过率（bps，0..=10_000）。
    pub digest_verified_bps: u32,
    /// 存在摘要篡改或漂移的快照数。
    pub tampered_or_drifted_snapshot_count: usize,
    /// 存在循环/倒置/冲突组问题的快照数。
    pub conflict_snapshot_count: usize,
    /// 隔离区损坏文件数。
    pub quarantined_file_count: usize,
    /// `Info` 告警数。
    pub info_alert_count: usize,
    /// `Warning` 告警数。
    pub warning_alert_count: usize,
    /// `Blocking` 告警数。
    pub blocking_alert_count: usize,
    /// 按变更动作分组统计。
    pub action_counts: BTreeMap<ModLoadOrderDeltaActionView, usize>,
    /// 按风险级别分组统计。
    pub risk_level_counts: BTreeMap<ModLoadOrderRiskLevelView, usize>,
    /// 按审批状态分组统计。
    pub approval_status_counts: BTreeMap<ModLoadOrderApprovalStatusView, usize>,
}

/// 跨版本基线条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderBaselineDiffRow {
    /// Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub diff_kind: ModLoadOrderDeltaPatchDiffKindView,
    /// 变更前槽位。
    pub before_priority_slot: Option<u32>,
    /// 变更后槽位。
    pub after_priority_slot: Option<u32>,
    /// 变更前启用态。
    pub before_enabled: Option<bool>,
    /// 变更后启用态。
    pub after_enabled: Option<bool>,
    /// 变更前锁定策略。
    pub before_lock_policy: Option<ModLoadOrderLockPolicyView>,
    /// 变更后锁定策略。
    pub after_lock_policy: Option<ModLoadOrderLockPolicyView>,
    /// 依赖约束是否变化。
    pub dependency_constraints_changed: bool,
    /// 冲突组是否变化。
    pub conflict_groups_changed: bool,
}

/// 跨版本增量操作差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderOpDiffRow {
    /// Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub diff_kind: ModLoadOrderDeltaPatchDiffKindView,
    /// 变更前动作。
    pub before_action: Option<ModLoadOrderDeltaActionView>,
    /// 变更后动作。
    pub after_action: Option<ModLoadOrderDeltaActionView>,
    /// 变更前目标槽位。
    pub before_next_slot: Option<u32>,
    /// 变更后目标槽位。
    pub after_next_slot: Option<u32>,
    /// 冲突裁决域是否变化。
    pub conflict_domain_changed: bool,
    /// 变更前最高严重度。
    pub before_severity: Option<ModLoadOrderDeltaPatchSeverity>,
    /// 变更后最高严重度。
    pub after_severity: Option<ModLoadOrderDeltaPatchSeverity>,
}

/// 跨版本风险跃迁摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderRiskTransitionRow {
    /// 基准版风险级别。
    pub before_risk_level: ModLoadOrderRiskLevelView,
    /// 目标版风险级别。
    pub after_risk_level: ModLoadOrderRiskLevelView,
    /// 基准版审批状态。
    pub before_approval_status: ModLoadOrderApprovalStatusView,
    /// 目标版审批状态。
    pub after_approval_status: ModLoadOrderApprovalStatusView,
    /// 基准版阻断数。
    pub before_blocking_count: usize,
    /// 目标版阻断数。
    pub after_blocking_count: usize,
    /// 阻断数净变化。
    pub blocking_count_delta: i64,
    /// 风险跃迁分类。
    pub transition: ModLoadOrderRiskTransitionKind,
}

/// 任意两版补丁快照之间的结构化差异对比结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchVersionDiff {
    /// 基准快照序号。
    pub before_seq: u64,
    /// 目标快照序号。
    pub after_seq: u64,
    /// 基准补丁 ID。
    pub before_patch_id: String,
    /// 目标补丁 ID。
    pub after_patch_id: String,
    /// 基准版逻辑补丁版本号。
    pub before_logical_patch_version: u64,
    /// 目标版逻辑补丁版本号。
    pub after_logical_patch_version: u64,
    /// 风险跃迁详情。
    pub risk_transition: ModLoadOrderRiskTransitionRow,
    /// 基线条目差异列表。
    pub baseline_diffs: Vec<ModLoadOrderBaselineDiffRow>,
    /// 增量操作差异列表。
    pub op_diffs: Vec<ModLoadOrderOpDiffRow>,
    /// 高危重排暴露率变化（bps 差值）。
    pub high_risk_exposure_bps_delta: i64,
    /// 依赖约束覆盖率变化（bps 差值）。
    pub dependency_coverage_bps_delta: i64,
    /// 域分离 BLAKE3 差异摘要。
    pub diff_digest_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchVersionDiff {
    /// 判断本次跨版本演进是否存在风险回退（风险升级或新增阻断）。
    #[must_use]
    pub const fn has_risk_regression(&self) -> bool {
        self.risk_transition.transition.is_regression()
    }

    /// 重算域分离 BLAKE3 差异摘要。
    #[must_use]
    pub fn compute_digest(&self) -> String {
        compute_version_diff_digest(self)
    }
}

/// Mod 加载顺序增量补丁审计无头检视面板完整快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModLoadOrderDeltaPatchPanelSnapshot {
    /// 面板快照 schema 版本。
    pub schema_version: u32,
    /// 全局健康概览与分组统计。
    pub summary: ModLoadOrderDeltaPatchSummary,
    /// 当前生效的筛选与排序条件。
    pub filter: ModLoadOrderDeltaPatchFilter,
    /// 经过筛选与稳定排序后的快照行列表。
    pub snapshots: Vec<ModLoadOrderDeltaPatchSnapshotRow>,
    /// 隔离区文件记录列表。
    pub quarantined_files: Vec<ModLoadOrderDeltaPatchQuarantineRow>,
    /// 按严重度与主键稳定排序的审计告警列表。
    pub alerts: Vec<ModLoadOrderDeltaPatchAlert>,
    /// 跨版本结构化差异对比结果（若存在两版及以上或指定对比序号）。
    pub version_diff: Option<ModLoadOrderDeltaPatchVersionDiff>,
    /// 域分离 BLAKE3 状态指纹哈希（64 字符小写十六进制）。
    pub state_hash_blake3_hex: String,
}

impl ModLoadOrderDeltaPatchPanelSnapshot {
    /// 计算当前面板快照的域分离 BLAKE3 状态指纹（输入顺序无关）。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        compute_panel_state_hash(self)
    }

    /// 校验当前面板快照的 `schema_version` 与 `state_hash_blake3_hex` 是否完整未被篡改。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.schema_version == MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION
            && is_valid_blake3_hex(&self.state_hash_blake3_hex)
            && self.state_hash_blake3_hex == self.compute_state_hash()
    }

    /// 基于当前快照应用多维确定性筛选与稳定排序，返回新快照。
    #[must_use]
    pub fn apply_filter(&self, filter: &ModLoadOrderDeltaPatchFilter) -> Self {
        let mut visible_snapshots = Vec::new();
        let mod_query = filter
            .mod_id_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);
        let patch_query = filter
            .patch_id_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        for snap in &self.snapshots {
            if let Some(pq) = &patch_query
                && !snap.patch_id.to_ascii_lowercase().contains(pq)
            {
                continue;
            }
            if !filter.approval_statuses.is_empty()
                && !filter.approval_statuses.contains(&snap.approval_status)
            {
                continue;
            }
            if filter.tampered_only && !snap.tampered_or_drifted {
                continue;
            }
            if filter.blocking_only && snap.blocking_count == 0 {
                continue;
            }
            if filter.conflict_only && snap.conflict_count == 0 {
                continue;
            }
            if let Some(min_sev) = filter.min_severity
                && snap.highest_severity.rank() < min_sev.rank()
            {
                continue;
            }

            let op_level_filters_active = mod_query.is_some()
                || !filter.actions.is_empty()
                || !filter.priority_tiers.is_empty()
                || !filter.lock_policies.is_empty()
                || filter.blocking_only
                || filter.conflict_only
                || filter.min_severity.is_some();

            let mut filtered_ops: Vec<ModLoadOrderDeltaOpRow> = snap
                .operations
                .iter()
                .filter(|op| {
                    if let Some(mq) = &mod_query
                        && !op.mod_id.to_ascii_lowercase().contains(mq)
                    {
                        return false;
                    }
                    if !filter.actions.is_empty() && !filter.actions.contains(&op.action) {
                        return false;
                    }
                    if !filter.priority_tiers.is_empty()
                        && !filter.priority_tiers.contains(&op.priority_tier)
                    {
                        return false;
                    }
                    if !filter.lock_policies.is_empty()
                        && !filter.lock_policies.contains(&op.lock_policy)
                    {
                        return false;
                    }
                    if filter.blocking_only
                        && op.severity != ModLoadOrderDeltaPatchSeverity::Blocking
                        && !op.unauthorized_locked_mutation
                    {
                        return false;
                    }
                    if filter.conflict_only && !op.has_conflict {
                        return false;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && op.severity.rank() < min_sev.rank()
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            let baseline_matches_mod = mod_query.as_ref().is_some_and(|mq| {
                snap.baseline_entries
                    .iter()
                    .any(|b| b.mod_id.to_ascii_lowercase().contains(mq))
            });
            let baseline_matches_tier = !filter.priority_tiers.is_empty()
                && snap
                    .baseline_entries
                    .iter()
                    .any(|b| filter.priority_tiers.contains(&b.priority_tier));
            let baseline_matches_lock = !filter.lock_policies.is_empty()
                && snap
                    .baseline_entries
                    .iter()
                    .any(|b| filter.lock_policies.contains(&b.lock_policy));

            if op_level_filters_active
                && filtered_ops.is_empty()
                && !(filter.actions.is_empty()
                    && !filter.blocking_only
                    && !filter.conflict_only
                    && filter.min_severity.is_none()
                    && (baseline_matches_mod || baseline_matches_tier || baseline_matches_lock))
            {
                // 若快照本身因阻断/冲突/严重度命中，且未指定操作级动作/Mod筛选，则允许保留快照行。
                let has_explicit_op_facet = mod_query.is_some()
                    || !filter.actions.is_empty()
                    || !filter.priority_tiers.is_empty()
                    || !filter.lock_policies.is_empty();
                if has_explicit_op_facet {
                    continue;
                }
            }

            sort_op_rows(&mut filtered_ops, filter.op_sort);
            let mut next_snap = snap.clone();
            next_snap.operations = filtered_ops;
            visible_snapshots.push(next_snap);
        }

        sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

        let visible_seqs: BTreeSet<u64> = visible_snapshots
            .iter()
            .map(|snap| snap.snapshot_seq)
            .collect();
        let mut alerts: Vec<ModLoadOrderDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if let Some(seq) = alert.snapshot_seq
                    && !visible_seqs.contains(&seq)
                {
                    return false;
                }
                if let Some(mq) = &mod_query
                    && let Some(mid) = &alert.mod_id
                    && !mid.to_ascii_lowercase().contains(mq)
                {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && alert.severity.rank() < min_sev.rank()
                {
                    return false;
                }
                !(filter.blocking_only
                    && alert.severity != ModLoadOrderDeltaPatchSeverity::Blocking)
            })
            .cloned()
            .collect();
        sort_alerts(&mut alerts);

        let summary = build_summary(
            self.summary.total_snapshot_count,
            &visible_snapshots,
            self.summary.active_snapshot_seq,
            self.summary.recovery_source,
            self.quarantined_files.len(),
            &alerts,
        );

        let mut next = Self {
            schema_version: self.schema_version,
            summary,
            filter: filter.clone(),
            snapshots: visible_snapshots,
            quarantined_files: self.quarantined_files.clone(),
            alerts,
            version_diff: self.version_diff.clone(),
            state_hash_blake3_hex: String::new(),
        };
        next.state_hash_blake3_hex = next.compute_state_hash();
        next
    }

    /// 将规范 LF RON 序列化写入复用缓冲 `out`。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let config = ron::ser::PrettyConfig::new()
            .depth_limit(16)
            .new_line("\n".to_owned())
            .indentor("  ".to_owned())
            .struct_names(true)
            .enumerate_arrays(false);
        let rendered = ron::ser::to_string_pretty(self, config).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        push_normalized_lf(out, &rendered);
        Ok(())
    }

    /// 导出规范 LF RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串解析快照并强制校验 schema 版本与状态指纹（防篡改）。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        validate_deserialized_snapshot(&parsed, "ron")?;
        Ok(parsed)
    }

    /// 将确定性美化 LF JSON 序列化写入复用缓冲 `out`。
    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let rendered =
            serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        push_normalized_lf(out, &rendered);
        Ok(())
    }

    /// 导出确定性美化 LF JSON 字符串。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    /// 将规范紧凑 JSON 序列化写入复用缓冲 `out`。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let rendered =
            serde_json::to_string(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        push_normalized_lf(out, &rendered);
        Ok(())
    }

    /// 导出规范紧凑 JSON 字符串。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    /// 从 JSON 字符串解析快照并强制校验 schema 版本与状态指纹（防篡改）。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        validate_deserialized_snapshot(&parsed, "json")?;
        Ok(parsed)
    }

    /// 生成一键诊断摘要文本并写入复用缓冲 `out`（LF 换行）。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let s = &self.summary;
        let _ = writeln!(
            out,
            "[ModLoadOrderDeltaPatchPanel] health={} snapshots={}/{} active_seq={} patch={} risk={} approval={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.active_snapshot_seq
                .map_or_else(|| "none".to_owned(), |seq| seq.to_string()),
            s.active_patch_id.as_deref().unwrap_or("none"),
            s.active_risk_level
                .map_or("none", ModLoadOrderRiskLevelView::as_str),
            s.active_approval_status
                .map_or("none", ModLoadOrderApprovalStatusView::as_str),
        );
        let _ = writeln!(
            out,
            "entries={} ops={} distinct_mods={} conflicts={} tampered={} quarantined={}",
            s.total_baseline_entry_count,
            s.total_operation_count,
            s.distinct_mod_count,
            s.conflict_snapshot_count,
            s.tampered_or_drifted_snapshot_count,
            s.quarantined_file_count,
        );
        let _ = writeln!(
            out,
            "alerts: blocking={} warning={} info={} | dep_cov_bps={} approval_bps={} high_risk_bps={} digest_bps={}",
            s.blocking_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.dependency_constraint_coverage_bps,
            s.approval_pass_rate_bps,
            s.high_risk_reorder_exposure_bps,
            s.digest_verified_bps,
        );
        if let Some(diff) = &self.version_diff {
            let _ = writeln!(
                out,
                "diff: seq {}({}) -> {}({}) risk={}->{}({}) regression={} baseline_diffs={} op_diffs={}",
                diff.before_seq,
                diff.before_patch_id,
                diff.after_seq,
                diff.after_patch_id,
                diff.risk_transition.before_risk_level.as_str(),
                diff.risk_transition.after_risk_level.as_str(),
                diff.risk_transition.transition.as_str(),
                diff.has_risk_regression(),
                diff.baseline_diffs.len(),
                diff.op_diffs.len(),
            );
        }
        let _ = write!(out, "state_hash={}", self.state_hash_blake3_hex);
    }

    /// 导出确定性一键诊断摘要文本。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }
}

/// Mod 加载顺序增量补丁审计无头检视面板控制器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModLoadOrderDeltaPatchPanel {
    unfiltered: ModLoadOrderDeltaPatchPanelSnapshot,
    filter: ModLoadOrderDeltaPatchFilter,
}

impl ModLoadOrderDeltaPatchPanel {
    /// 从原始投影输入构建无头检视面板（输入顺序无关）。
    #[must_use]
    pub fn from_input(input: &ModLoadOrderDeltaPatchPanelInput) -> Self {
        let unfiltered = project_panel_snapshot(input);
        Self {
            unfiltered,
            filter: ModLoadOrderDeltaPatchFilter::default(),
        }
    }

    /// 更新当前多维筛选与排序配置。
    pub fn set_filter(&mut self, filter: ModLoadOrderDeltaPatchFilter) {
        self.filter = filter;
    }

    /// 重置筛选与排序配置为默认值。
    pub fn reset_filter(&mut self) {
        self.filter = ModLoadOrderDeltaPatchFilter::default();
    }

    /// 获取当前筛选与排序配置引用。
    #[must_use]
    pub const fn filter(&self) -> &ModLoadOrderDeltaPatchFilter {
        &self.filter
    }

    /// 获取未筛选的完整检视面板快照引用。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &ModLoadOrderDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    /// 获取应用当前筛选与排序后的面板快照。
    #[must_use]
    pub fn snapshot(&self) -> ModLoadOrderDeltaPatchPanelSnapshot {
        if self.filter == self.unfiltered.filter {
            self.unfiltered.clone()
        } else {
            self.unfiltered.apply_filter(&self.filter)
        }
    }

    /// 在已加载快照中按逻辑序号对比任意两版补丁快照。
    #[must_use]
    pub fn compare_sequences(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<ModLoadOrderDeltaPatchVersionDiff> {
        let before = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == before_seq)?;
        let after = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == after_seq)?;
        Some(diff_mod_load_order_delta_patch_snapshots(before, after))
    }

    /// 将当前视图快照导出为规范 LF RON 并写入复用缓冲。
    pub fn export_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_canonical_ron_into(out)
    }

    /// 将当前视图快照导出为确定性美化 LF JSON 并写入复用缓冲。
    pub fn export_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_deterministic_json_into(out)
    }
}

/// 对比任意两版投影后的补丁快照，输出结构化差异与风险跃迁诊断。
#[must_use]
pub fn diff_mod_load_order_delta_patch_snapshots(
    before: &ModLoadOrderDeltaPatchSnapshotRow,
    after: &ModLoadOrderDeltaPatchSnapshotRow,
) -> ModLoadOrderDeltaPatchVersionDiff {
    let before_base: BTreeMap<&str, &ModLoadOrderBaselineRow> = before
        .baseline_entries
        .iter()
        .map(|row| (row.mod_id.as_str(), row))
        .collect();
    let after_base: BTreeMap<&str, &ModLoadOrderBaselineRow> = after
        .baseline_entries
        .iter()
        .map(|row| (row.mod_id.as_str(), row))
        .collect();

    let mut all_base_ids = BTreeSet::new();
    for id in before_base.keys().chain(after_base.keys()) {
        all_base_ids.insert(*id);
    }

    let mut baseline_diffs = Vec::new();
    for mod_id in all_base_ids {
        match (before_base.get(mod_id), after_base.get(mod_id)) {
            (None, Some(after_row)) => {
                baseline_diffs.push(ModLoadOrderBaselineDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModLoadOrderDeltaPatchDiffKindView::Added,
                    before_priority_slot: None,
                    after_priority_slot: Some(after_row.priority_slot),
                    before_enabled: None,
                    after_enabled: Some(after_row.enabled),
                    before_lock_policy: None,
                    after_lock_policy: Some(after_row.lock_policy),
                    dependency_constraints_changed: after_row.has_dependency_constraints,
                    conflict_groups_changed: !after_row.conflict_groups.is_empty(),
                });
            }
            (Some(before_row), None) => {
                baseline_diffs.push(ModLoadOrderBaselineDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModLoadOrderDeltaPatchDiffKindView::Removed,
                    before_priority_slot: Some(before_row.priority_slot),
                    after_priority_slot: None,
                    before_enabled: Some(before_row.enabled),
                    after_enabled: None,
                    before_lock_policy: Some(before_row.lock_policy),
                    after_lock_policy: None,
                    dependency_constraints_changed: before_row.has_dependency_constraints,
                    conflict_groups_changed: !before_row.conflict_groups.is_empty(),
                });
            }
            (Some(b), Some(a)) => {
                let dep_changed = b.load_after != a.load_after || b.load_before != a.load_before;
                let grp_changed = b.conflict_groups != a.conflict_groups;
                if b.priority_slot != a.priority_slot
                    || b.enabled != a.enabled
                    || b.lock_policy != a.lock_policy
                    || dep_changed
                    || grp_changed
                {
                    baseline_diffs.push(ModLoadOrderBaselineDiffRow {
                        mod_id: mod_id.to_owned(),
                        diff_kind: ModLoadOrderDeltaPatchDiffKindView::Modified,
                        before_priority_slot: Some(b.priority_slot),
                        after_priority_slot: Some(a.priority_slot),
                        before_enabled: Some(b.enabled),
                        after_enabled: Some(a.enabled),
                        before_lock_policy: Some(b.lock_policy),
                        after_lock_policy: Some(a.lock_policy),
                        dependency_constraints_changed: dep_changed,
                        conflict_groups_changed: grp_changed,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let before_ops: BTreeMap<&str, &ModLoadOrderDeltaOpRow> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModLoadOrderDeltaOpRow> = after
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_op_ids = BTreeSet::new();
    for id in before_ops.keys().chain(after_ops.keys()) {
        all_op_ids.insert(*id);
    }

    let mut op_diffs = Vec::new();
    for mod_id in all_op_ids {
        match (before_ops.get(mod_id), after_ops.get(mod_id)) {
            (None, Some(a)) => {
                op_diffs.push(ModLoadOrderOpDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModLoadOrderDeltaPatchDiffKindView::Added,
                    before_action: None,
                    after_action: Some(a.action),
                    before_next_slot: None,
                    after_next_slot: a.next_priority_slot,
                    conflict_domain_changed: a.conflict_resolution_domain.is_some(),
                    before_severity: None,
                    after_severity: Some(a.severity),
                });
            }
            (Some(b), None) => {
                op_diffs.push(ModLoadOrderOpDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModLoadOrderDeltaPatchDiffKindView::Removed,
                    before_action: Some(b.action),
                    after_action: None,
                    before_next_slot: b.next_priority_slot,
                    after_next_slot: None,
                    conflict_domain_changed: b.conflict_resolution_domain.is_some(),
                    before_severity: Some(b.severity),
                    after_severity: None,
                });
            }
            (Some(b), Some(a)) => {
                let domain_changed = b.conflict_resolution_domain != a.conflict_resolution_domain;
                if b.action != a.action
                    || b.next_priority_slot != a.next_priority_slot
                    || b.previous_priority_slot != a.previous_priority_slot
                    || b.severity != a.severity
                    || domain_changed
                {
                    op_diffs.push(ModLoadOrderOpDiffRow {
                        mod_id: mod_id.to_owned(),
                        diff_kind: ModLoadOrderDeltaPatchDiffKindView::Modified,
                        before_action: Some(b.action),
                        after_action: Some(a.action),
                        before_next_slot: b.next_priority_slot,
                        after_next_slot: a.next_priority_slot,
                        conflict_domain_changed: domain_changed,
                        before_severity: Some(b.severity),
                        after_severity: Some(a.severity),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let blocking_delta = (after.blocking_count as i64) - (before.blocking_count as i64);
    let transition = if after.blocking_count > before.blocking_count
        || (after.risk_level == ModLoadOrderRiskLevelView::Blocked
            && before.risk_level != ModLoadOrderRiskLevelView::Blocked)
    {
        ModLoadOrderRiskTransitionKind::NewBlocking
    } else if before.blocking_count > 0 && after.blocking_count == 0 {
        ModLoadOrderRiskTransitionKind::BlockingCleared
    } else if after.risk_level.rank() > before.risk_level.rank()
        || after.approval_status.rank() > before.approval_status.rank()
    {
        ModLoadOrderRiskTransitionKind::Escalated
    } else if after.risk_level.rank() < before.risk_level.rank()
        || after.approval_status.rank() < before.approval_status.rank()
        || after.blocking_count < before.blocking_count
    {
        ModLoadOrderRiskTransitionKind::Improved
    } else {
        ModLoadOrderRiskTransitionKind::Unchanged
    };

    let risk_transition = ModLoadOrderRiskTransitionRow {
        before_risk_level: before.risk_level,
        after_risk_level: after.risk_level,
        before_approval_status: before.approval_status,
        after_approval_status: after.approval_status,
        before_blocking_count: before.blocking_count,
        after_blocking_count: after.blocking_count,
        blocking_count_delta: blocking_delta,
        transition,
    };

    let mut diff = ModLoadOrderDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        before_logical_patch_version: before.logical_patch_version,
        after_logical_patch_version: after.logical_patch_version,
        risk_transition,
        baseline_diffs,
        op_diffs,
        high_risk_exposure_bps_delta: i64::from(after.high_risk_reorder_exposure_bps)
            - i64::from(before.high_risk_reorder_exposure_bps),
        dependency_coverage_bps_delta: i64::from(after.dependency_constraint_coverage_bps)
            - i64::from(before.dependency_constraint_coverage_bps),
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = compute_version_diff_digest(&diff);
    diff
}

fn project_panel_snapshot(
    input: &ModLoadOrderDeltaPatchPanelInput,
) -> ModLoadOrderDeltaPatchPanelSnapshot {
    // 按 snapshot_seq 规范化去重并升序排列，确保与输入顺序完全无关。
    let mut ordered_inputs: BTreeMap<u64, &ModLoadOrderDeltaPatchSnapshotInput> = BTreeMap::new();
    for snap in &input.snapshots {
        ordered_inputs.insert(snap.snapshot_seq, snap);
    }

    let active_seq = input
        .active_snapshot_seq
        .or_else(|| ordered_inputs.keys().next_back().copied());

    let mut alerts = Vec::new();
    let mut rows_by_seq: BTreeMap<u64, ModLoadOrderDeltaPatchSnapshotRow> = BTreeMap::new();
    let mut prev_target_digest: Option<(u64, String)> = None;

    for (&seq, snap) in &ordered_inputs {
        let mut snap_alerts = Vec::new();
        let payload_digest_valid = is_valid_blake3_hex(&snap.payload_blake3_hex)
            && snap
                .expected_payload_blake3_hex
                .as_deref()
                .is_none_or(|expected| expected == snap.payload_blake3_hex);
        let content_digest_valid = is_valid_blake3_hex(&snap.content_blake3_hex)
            && snap
                .expected_content_blake3_hex
                .as_deref()
                .is_none_or(|expected| expected == snap.content_blake3_hex);

        if !payload_digest_valid {
            snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_alert_severity(
                    ModLoadOrderDeltaPatchAlertKind::PayloadDigestTampered,
                ),
                kind: ModLoadOrderDeltaPatchAlertKind::PayloadDigestTampered,
                snapshot_seq: Some(seq),
                patch_id: Some(snap.patch_id.clone()),
                mod_id: None,
                domain: None,
                message: format!(
                    "快照 seq={} ({}) 载荷层 BLAKE3 摘要校验失败或格式非法",
                    seq, snap.patch_id
                ),
            });
        }
        if !content_digest_valid {
            snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_alert_severity(
                    ModLoadOrderDeltaPatchAlertKind::ContentDigestTampered,
                ),
                kind: ModLoadOrderDeltaPatchAlertKind::ContentDigestTampered,
                snapshot_seq: Some(seq),
                patch_id: Some(snap.patch_id.clone()),
                mod_id: None,
                domain: None,
                message: format!(
                    "快照 seq={} ({}) 封套层 BLAKE3 摘要校验失败或格式非法",
                    seq, snap.patch_id
                ),
            });
        }

        let base_hex_valid = is_valid_blake3_hex(&snap.base_order_blake3_hex);
        let target_hex_valid = is_valid_blake3_hex(&snap.target_order_blake3_hex);
        let baseline_digest_drifted = !base_hex_valid
            || !target_hex_valid
            || prev_target_digest
                .as_ref()
                .is_some_and(|(_, prev_target)| prev_target != &snap.base_order_blake3_hex);
        if baseline_digest_drifted {
            let reason = if !base_hex_valid || !target_hex_valid {
                "基线或目标顺序 BLAKE3 摘要格式非法".to_owned()
            } else if let Some((prev_seq, _)) = &prev_target_digest {
                format!("基线摘要与前序快照 seq={prev_seq} 的目标摘要不一致（基线漂移）")
            } else {
                "基线摘要漂移".to_owned()
            };
            snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_alert_severity(
                    ModLoadOrderDeltaPatchAlertKind::BaselineDigestDrift,
                ),
                kind: ModLoadOrderDeltaPatchAlertKind::BaselineDigestDrift,
                snapshot_seq: Some(seq),
                patch_id: Some(snap.patch_id.clone()),
                mod_id: None,
                domain: None,
                message: format!("快照 seq={} ({}) {}", seq, snap.patch_id, reason),
            });
        }
        prev_target_digest = Some((seq, snap.target_order_blake3_hex.clone()));

        // 计算应用增量操作后的有效加载顺序状态，用于自动审计循环依赖、前置倒置、冲突组同时启用与重复槽位。
        let mut effective_entries: BTreeMap<String, ModLoadOrderBaselineEntryInput> =
            snap.baseline_entries.clone();
        let mut op_conflict_mods: BTreeSet<String> = BTreeSet::new();
        let mut unauthorized_op_mods: BTreeSet<String> = BTreeSet::new();

        for finding in &snap.preflight_audit.findings {
            op_conflict_mods.insert(finding.mod_id.clone());
            if let Some(rel) = &finding.related_mod_id {
                op_conflict_mods.insert(rel.clone());
            }
        }

        for op in &snap.operations {
            let base_entry = snap.baseline_entries.get(&op.mod_id);
            let effective_lock = op
                .previous_lock_policy
                .or_else(|| base_entry.map(|e| e.lock_policy))
                .unwrap_or(ModLoadOrderLockPolicyView::Unpinned);
            let is_protected = effective_lock.is_protected();
            let protected_approved = snap
                .preflight_audit
                .approved_protected_mods
                .contains(&op.mod_id)
                && snap.preflight_audit.approval_status.is_approved();

            let mutates_locked = is_protected
                && matches!(
                    op.action,
                    ModLoadOrderDeltaActionView::Move
                        | ModLoadOrderDeltaActionView::PinTop
                        | ModLoadOrderDeltaActionView::PinBottom
                        | ModLoadOrderDeltaActionView::Disable
                        | ModLoadOrderDeltaActionView::Unlock
                        | ModLoadOrderDeltaActionView::Remove
                );
            if mutates_locked && !protected_approved {
                unauthorized_op_mods.insert(op.mod_id.clone());
                snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                    severity: classify_load_order_alert_severity(
                        ModLoadOrderDeltaPatchAlertKind::LockedModUnauthorizedMutation,
                    ),
                    kind: ModLoadOrderDeltaPatchAlertKind::LockedModUnauthorizedMutation,
                    snapshot_seq: Some(seq),
                    patch_id: Some(snap.patch_id.clone()),
                    mod_id: Some(op.mod_id.clone()),
                    domain: None,
                    message: format!(
                        "受保护/锁定 Mod `{}` ({}) 在未获批准下执行 `{}` 操作",
                        op.mod_id,
                        effective_lock.as_str(),
                        op.action.as_str()
                    ),
                });
            }

            if op.action.is_high_risk() && !snap.preflight_audit.approval_status.is_approved() {
                snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                    severity: classify_load_order_alert_severity(
                        ModLoadOrderDeltaPatchAlertKind::UnapprovedHighRiskChange,
                    ),
                    kind: ModLoadOrderDeltaPatchAlertKind::UnapprovedHighRiskChange,
                    snapshot_seq: Some(seq),
                    patch_id: Some(snap.patch_id.clone()),
                    mod_id: Some(op.mod_id.clone()),
                    domain: op.conflict_resolution_domain.clone(),
                    message: format!(
                        "Mod `{}` 的高危变更 `{}` 处于未审批状态 `{}`",
                        op.mod_id,
                        op.action.as_str(),
                        snap.preflight_audit.approval_status.as_str()
                    ),
                });
            }

            // 应用到有效视图以供拓扑与冲突检测。
            match op.action {
                ModLoadOrderDeltaActionView::Remove => {
                    effective_entries.remove(&op.mod_id);
                }
                ModLoadOrderDeltaActionView::Insert => {
                    let entry = effective_entries
                        .entry(op.mod_id.clone())
                        .or_insert_with(|| ModLoadOrderBaselineEntryInput {
                            mod_id: op.mod_id.clone(),
                            priority_slot: op.next_priority_slot.unwrap_or(1_000),
                            enabled: op.next_enabled.unwrap_or(true),
                            lock_policy: op
                                .next_lock_policy
                                .unwrap_or(ModLoadOrderLockPolicyView::Unpinned),
                            load_after: BTreeSet::new(),
                            load_before: BTreeSet::new(),
                            conflict_groups: BTreeSet::new(),
                        });
                    if let Some(slot) = op.next_priority_slot {
                        entry.priority_slot = slot;
                    }
                    if let Some(en) = op.next_enabled {
                        entry.enabled = en;
                    }
                    if let Some(lp) = op.next_lock_policy {
                        entry.lock_policy = lp;
                    }
                    for dep in &op.added_load_after {
                        entry.load_after.insert(dep.clone());
                    }
                    for dep in &op.added_load_before {
                        entry.load_before.insert(dep.clone());
                    }
                    for grp in &op.added_conflict_groups {
                        entry.conflict_groups.insert(grp.clone());
                    }
                }
                _ => {
                    if let Some(entry) = effective_entries.get_mut(&op.mod_id) {
                        if let Some(slot) = op.next_priority_slot {
                            entry.priority_slot = slot;
                        }
                        if let Some(en) = op.next_enabled {
                            entry.enabled = en;
                        } else if op.action == ModLoadOrderDeltaActionView::Enable {
                            entry.enabled = true;
                        } else if op.action == ModLoadOrderDeltaActionView::Disable {
                            entry.enabled = false;
                        }
                        if let Some(lp) = op.next_lock_policy {
                            entry.lock_policy = lp;
                        } else if op.action == ModLoadOrderDeltaActionView::Lock {
                            entry.lock_policy = ModLoadOrderLockPolicyView::PinnedOrder;
                        } else if op.action == ModLoadOrderDeltaActionView::Unlock {
                            entry.lock_policy = ModLoadOrderLockPolicyView::Unpinned;
                        }
                        for dep in &op.added_load_after {
                            entry.load_after.insert(dep.clone());
                        }
                        for dep in &op.removed_load_after {
                            entry.load_after.remove(dep);
                        }
                        for dep in &op.added_load_before {
                            entry.load_before.insert(dep.clone());
                        }
                        for dep in &op.removed_load_before {
                            entry.load_before.remove(dep);
                        }
                        for grp in &op.added_conflict_groups {
                            entry.conflict_groups.insert(grp.clone());
                        }
                        for grp in &op.removed_conflict_groups {
                            entry.conflict_groups.remove(grp);
                        }
                    }
                }
            }
        }

        // 检测重复优先级槽位（仅检查启用的条目）。
        let mut slot_owners: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for entry in effective_entries.values().filter(|e| e.enabled) {
            slot_owners
                .entry(entry.priority_slot)
                .or_default()
                .push(entry.mod_id.clone());
        }
        for (slot, owners) in &slot_owners {
            if owners.len() > 1 {
                for m in owners {
                    op_conflict_mods.insert(m.clone());
                }
                snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                    severity: classify_load_order_alert_severity(
                        ModLoadOrderDeltaPatchAlertKind::DuplicatePrioritySlot,
                    ),
                    kind: ModLoadOrderDeltaPatchAlertKind::DuplicatePrioritySlot,
                    snapshot_seq: Some(seq),
                    patch_id: Some(snap.patch_id.clone()),
                    mod_id: owners.first().cloned(),
                    domain: None,
                    message: format!("槽位 {} 被多个启用 Mod 占用: {}", slot, owners.join(", ")),
                });
            }
        }

        // 检测前置依赖倒置/缺失与循环依赖（基于有效启用图）。
        let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in effective_entries.values().filter(|e| e.enabled) {
            graph.entry(entry.mod_id.clone()).or_default();
            for prereq in &entry.load_after {
                // prereq 必须早于 entry 加载：边 prereq -> entry
                graph
                    .entry(prereq.clone())
                    .or_default()
                    .insert(entry.mod_id.clone());
                match effective_entries.get(prereq) {
                    None => {
                        op_conflict_mods.insert(entry.mod_id.clone());
                        snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                            severity: classify_load_order_alert_severity(
                                ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            ),
                            kind: ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            snapshot_seq: Some(seq),
                            patch_id: Some(snap.patch_id.clone()),
                            mod_id: Some(entry.mod_id.clone()),
                            domain: None,
                            message: format!(
                                "Mod `{}` 声明前置依赖 `{}`，但目标 Mod 不存在",
                                entry.mod_id, prereq
                            ),
                        });
                    }
                    Some(pre_entry) if !pre_entry.enabled => {
                        op_conflict_mods.insert(entry.mod_id.clone());
                        op_conflict_mods.insert(prereq.clone());
                        snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                            severity: classify_load_order_alert_severity(
                                ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            ),
                            kind: ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            snapshot_seq: Some(seq),
                            patch_id: Some(snap.patch_id.clone()),
                            mod_id: Some(entry.mod_id.clone()),
                            domain: None,
                            message: format!(
                                "Mod `{}` 声明前置依赖 `{}`，但该前置 Mod 已被禁用",
                                entry.mod_id, prereq
                            ),
                        });
                    }
                    Some(pre_entry) if pre_entry.priority_slot >= entry.priority_slot => {
                        op_conflict_mods.insert(entry.mod_id.clone());
                        op_conflict_mods.insert(prereq.clone());
                        snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                            severity: classify_load_order_alert_severity(
                                ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            ),
                            kind: ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                            snapshot_seq: Some(seq),
                            patch_id: Some(snap.patch_id.clone()),
                            mod_id: Some(entry.mod_id.clone()),
                            domain: None,
                            message: format!(
                                "前置依赖倒置: `{}` (slot {}) 要求晚于 `{}` (slot {}) 加载",
                                entry.mod_id, entry.priority_slot, prereq, pre_entry.priority_slot
                            ),
                        });
                    }
                    Some(_) => {}
                }
            }
            for later in &entry.load_before {
                // entry 必须早于 later 加载：边 entry -> later
                graph
                    .entry(entry.mod_id.clone())
                    .or_default()
                    .insert(later.clone());
                if let Some(later_entry) = effective_entries.get(later)
                    && later_entry.enabled
                    && entry.priority_slot >= later_entry.priority_slot
                {
                    op_conflict_mods.insert(entry.mod_id.clone());
                    op_conflict_mods.insert(later.clone());
                    snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                        severity: classify_load_order_alert_severity(
                            ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                        ),
                        kind: ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion,
                        snapshot_seq: Some(seq),
                        patch_id: Some(snap.patch_id.clone()),
                        mod_id: Some(entry.mod_id.clone()),
                        domain: None,
                        message: format!(
                            "后置约束倒置: `{}` (slot {}) 要求早于 `{}` (slot {}) 加载",
                            entry.mod_id, entry.priority_slot, later, later_entry.priority_slot
                        ),
                    });
                }
            }
        }

        // Kahn 算法确定性检测循环依赖节点集合。
        let cycle_nodes = detect_cycle_nodes(&graph);
        if !cycle_nodes.is_empty() {
            for node in &cycle_nodes {
                op_conflict_mods.insert(node.clone());
            }
            let cycle_list: Vec<&str> = cycle_nodes.iter().map(String::as_str).collect();
            snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_alert_severity(
                    ModLoadOrderDeltaPatchAlertKind::CircularDependency,
                ),
                kind: ModLoadOrderDeltaPatchAlertKind::CircularDependency,
                snapshot_seq: Some(seq),
                patch_id: Some(snap.patch_id.clone()),
                mod_id: cycle_nodes.iter().next().cloned(),
                domain: None,
                message: format!("检测到循环依赖环: {}", cycle_list.join(" <-> ")),
            });
        }

        // 检测冲突组 / 覆盖域同时启用（若未在已批准冲突覆盖域集合中）。
        let mut domain_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for entry in effective_entries.values().filter(|e| e.enabled) {
            for grp in &entry.conflict_groups {
                domain_members
                    .entry(grp.clone())
                    .or_default()
                    .insert(entry.mod_id.clone());
            }
        }
        for (domain, members) in &domain_members {
            if members.len() > 1
                && !snap
                    .preflight_audit
                    .approved_conflict_domains
                    .contains(domain)
            {
                for m in members {
                    op_conflict_mods.insert(m.clone());
                }
                let member_list: Vec<&str> = members.iter().map(String::as_str).collect();
                snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                    severity: classify_load_order_alert_severity(
                        ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable,
                    ),
                    kind: ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable,
                    snapshot_seq: Some(seq),
                    patch_id: Some(snap.patch_id.clone()),
                    mod_id: members.iter().next().cloned(),
                    domain: Some(domain.clone()),
                    message: format!(
                        "冲突组/覆盖域 `{}` 存在多个同时启用的 Mod 且未获裁决: {}",
                        domain,
                        member_list.join(", ")
                    ),
                });
            }
        }

        // 投影预检冲突发现与警告。
        let mut finding_rows = Vec::with_capacity(snap.preflight_audit.findings.len());
        for f in &snap.preflight_audit.findings {
            let sev = if f.blocking {
                ModLoadOrderDeltaPatchSeverity::Blocking
            } else {
                ModLoadOrderDeltaPatchSeverity::Warning
            };
            finding_rows.push(ModLoadOrderConflictFindingRow {
                kind: f.kind,
                code: f.code.clone(),
                mod_id: f.mod_id.clone(),
                related_mod_id: f.related_mod_id.clone(),
                domain: f.domain.clone(),
                detail: f.detail.clone(),
                blocking: f.blocking,
                severity: sev,
            });
            if f.blocking {
                snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                    severity: ModLoadOrderDeltaPatchSeverity::Blocking,
                    kind: ModLoadOrderDeltaPatchAlertKind::PreflightBlockingFinding,
                    snapshot_seq: Some(seq),
                    patch_id: Some(snap.patch_id.clone()),
                    mod_id: Some(f.mod_id.clone()),
                    domain: f.domain.clone(),
                    message: format!("[{}] {}", f.code, f.detail),
                });
            }
        }
        finding_rows.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.mod_id.cmp(&b.mod_id))
                .then_with(|| a.code.cmp(&b.code))
        });

        let mut normalized_warnings = snap.preflight_audit.warnings.clone();
        normalized_warnings.sort();
        normalized_warnings.dedup();
        for w in &normalized_warnings {
            snap_alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: ModLoadOrderDeltaPatchSeverity::Warning,
                kind: ModLoadOrderDeltaPatchAlertKind::PreflightWarning,
                snapshot_seq: Some(seq),
                patch_id: Some(snap.patch_id.clone()),
                mod_id: None,
                domain: None,
                message: w.clone(),
            });
        }

        // 投影基线条目行。
        let mut baseline_rows: Vec<ModLoadOrderBaselineRow> = snap
            .baseline_entries
            .values()
            .map(|e| {
                let has_dep = !e.load_after.is_empty() || !e.load_before.is_empty();
                ModLoadOrderBaselineRow {
                    mod_id: e.mod_id.clone(),
                    priority_slot: e.priority_slot,
                    priority_tier: ModLoadOrderPriorityTierView::from_priority_slot(
                        e.priority_slot,
                    ),
                    enabled: e.enabled,
                    lock_policy: e.lock_policy,
                    load_after: e.load_after.clone(),
                    load_before: e.load_before.clone(),
                    conflict_groups: e.conflict_groups.clone(),
                    has_dependency_constraints: has_dep,
                }
            })
            .collect();
        baseline_rows.sort_by(|a, b| {
            a.priority_slot
                .cmp(&b.priority_slot)
                .then_with(|| a.mod_id.cmp(&b.mod_id))
        });

        // 投影操作行与动作统计。
        let mut action_counts: BTreeMap<ModLoadOrderDeltaActionView, usize> = BTreeMap::new();
        let mut op_rows = Vec::with_capacity(snap.operations.len());
        let mut high_risk_op_count = 0usize;
        for op in &snap.operations {
            *action_counts.entry(op.action).or_insert(0) += 1;
            let base_entry = snap.baseline_entries.get(&op.mod_id);
            let eff_slot = op
                .next_priority_slot
                .or(op.previous_priority_slot)
                .or_else(|| base_entry.map(|e| e.priority_slot))
                .unwrap_or(1_000);
            let eff_lock = [
                op.previous_lock_policy,
                op.next_lock_policy,
                base_entry.map(|e| e.lock_policy),
            ]
            .into_iter()
            .flatten()
            .min_by_key(|policy| policy.rank())
            .unwrap_or(ModLoadOrderLockPolicyView::Unpinned);
            let unauthorized = unauthorized_op_mods.contains(&op.mod_id);
            let has_conflict = op_conflict_mods.contains(&op.mod_id);
            let high_risk = op.action.is_high_risk() || unauthorized || eff_lock.is_protected();
            if high_risk {
                high_risk_op_count += 1;
            }
            let op_severity = if unauthorized
                || (high_risk && !snap.preflight_audit.approval_status.is_approved())
                || has_conflict
            {
                ModLoadOrderDeltaPatchSeverity::Blocking
            } else if high_risk {
                ModLoadOrderDeltaPatchSeverity::Warning
            } else {
                ModLoadOrderDeltaPatchSeverity::Info
            };

            op_rows.push(ModLoadOrderDeltaOpRow {
                snapshot_seq: seq,
                mod_id: op.mod_id.clone(),
                action: op.action,
                previous_priority_slot: op.previous_priority_slot,
                next_priority_slot: op.next_priority_slot,
                priority_tier: ModLoadOrderPriorityTierView::from_priority_slot(eff_slot),
                lock_policy: eff_lock,
                previous_enabled: op.previous_enabled,
                next_enabled: op.next_enabled,
                high_risk,
                unauthorized_locked_mutation: unauthorized,
                has_conflict,
                conflict_resolution_domain: op.conflict_resolution_domain.clone(),
                severity: op_severity,
                rationale: op.rationale.clone(),
            });
        }
        sort_op_rows(&mut op_rows, ModLoadOrderDeltaOpSortOrder::ModIdAsc);

        let dep_constrained_count = baseline_rows
            .iter()
            .filter(|b| b.has_dependency_constraints)
            .count();
        let dep_cov_bps = compute_bps(dep_constrained_count, baseline_rows.len());
        let high_risk_bps = compute_bps(high_risk_op_count, op_rows.len());

        let blocking_alert_count = snap_alerts
            .iter()
            .filter(|a| a.severity == ModLoadOrderDeltaPatchSeverity::Blocking)
            .count();
        let conflict_count = finding_rows.len()
            + snap_alerts
                .iter()
                .filter(|a| {
                    matches!(
                        a.kind,
                        ModLoadOrderDeltaPatchAlertKind::CircularDependency
                            | ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion
                            | ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable
                            | ModLoadOrderDeltaPatchAlertKind::DuplicatePrioritySlot
                    )
                })
                .count();
        let highest_severity = snap_alerts
            .iter()
            .map(|a| a.severity)
            .chain(std::iter::once(classify_load_order_risk_severity(
                snap.preflight_audit.risk_level,
            )))
            .chain(std::iter::once(classify_load_order_approval_severity(
                snap.preflight_audit.approval_status,
            )))
            .max_by_key(|sev| sev.rank())
            .unwrap_or(ModLoadOrderDeltaPatchSeverity::Info);

        let tampered_or_drifted =
            !payload_digest_valid || !content_digest_valid || baseline_digest_drifted;

        alerts.extend(snap_alerts);

        rows_by_seq.insert(
            seq,
            ModLoadOrderDeltaPatchSnapshotRow {
                schema_version: snap.schema_version,
                snapshot_seq: seq,
                logical_patch_version: snap.logical_patch_version,
                patch_id: snap.patch_id.clone(),
                is_active: active_seq == Some(seq),
                base_order_blake3_hex: snap.base_order_blake3_hex.clone(),
                target_order_blake3_hex: snap.target_order_blake3_hex.clone(),
                auditor_id: snap.preflight_audit.auditor_id.clone(),
                audit_logical_epoch: snap.preflight_audit.audit_logical_epoch,
                risk_level: snap.preflight_audit.risk_level,
                approval_status: snap.preflight_audit.approval_status,
                payload_digest_valid,
                content_digest_valid,
                baseline_digest_drifted,
                tampered_or_drifted,
                baseline_entry_count: baseline_rows.len(),
                dependency_constrained_entry_count: dep_constrained_count,
                dependency_constraint_coverage_bps: dep_cov_bps,
                operation_count: op_rows.len(),
                high_risk_operation_count: high_risk_op_count,
                high_risk_reorder_exposure_bps: high_risk_bps,
                conflict_count,
                blocking_count: blocking_alert_count,
                highest_severity,
                action_counts,
                baseline_entries: baseline_rows,
                operations: op_rows,
                findings: finding_rows,
                warnings: normalized_warnings,
                tags: snap.tags.clone(),
                metadata: snap.metadata.clone(),
                payload_blake3_hex: snap.payload_blake3_hex.clone(),
                content_blake3_hex: snap.content_blake3_hex.clone(),
            },
        );
    }

    // 处理 SafeRecover 恢复与隔离区事件。
    let mut quarantined_files = Vec::new();
    let recovery_source = input
        .recovery
        .as_ref()
        .map(|rec| rec.active_recovery_source);
    if let Some(rec) = &input.recovery {
        if rec.active_recovery_source.is_fallback_recovery() {
            alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_recovery_severity(rec.active_recovery_source),
                kind: ModLoadOrderDeltaPatchAlertKind::SafeRecoverTriggered,
                snapshot_seq: rec.active_seq,
                patch_id: None,
                mod_id: None,
                domain: None,
                message: format!(
                    "SafeRecover 已触发（来源: {}，恢复后活跃序号: {:?}，清理临时文件 {} 个）",
                    rec.active_recovery_source.as_str(),
                    rec.active_seq,
                    rec.removed_temp_files.len()
                ),
            });
        }
        for q in &rec.quarantined_files {
            let row = ModLoadOrderDeltaPatchQuarantineRow {
                original_path: normalize_path_slashes(&q.original_path),
                quarantined_path: normalize_path_slashes(&q.quarantined_path),
                raw_blake3_hex: q.raw_blake3_hex.clone(),
                error_code: q.error_code.clone(),
                reason: q.reason.clone(),
            };
            alerts.push(ModLoadOrderDeltaPatchAlert {
                severity: classify_load_order_alert_severity(
                    ModLoadOrderDeltaPatchAlertKind::QuarantineFileDetected,
                ),
                kind: ModLoadOrderDeltaPatchAlertKind::QuarantineFileDetected,
                snapshot_seq: None,
                patch_id: None,
                mod_id: None,
                domain: None,
                message: format!(
                    "隔离损坏文件 `{}` -> `{}` [{}]: {}",
                    row.original_path, row.quarantined_path, row.error_code, row.reason
                ),
            });
            quarantined_files.push(row);
        }
    }
    quarantined_files.sort_by(|a, b| {
        a.quarantined_path
            .cmp(&b.quarantined_path)
            .then_with(|| a.original_path.cmp(&b.original_path))
    });

    if let Some(max_hist) = input.max_history_retention
        && max_hist > 0
        && rows_by_seq.len() * 10 >= max_hist * 8
    {
        alerts.push(ModLoadOrderDeltaPatchAlert {
            severity: classify_load_order_alert_severity(
                ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit,
            ),
            kind: ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit,
            snapshot_seq: None,
            patch_id: None,
            mod_id: None,
            domain: None,
            message: format!(
                "历史补丁快照数量 ({}) 已接近保留上限 ({})",
                rows_by_seq.len(),
                max_hist
            ),
        });
    }
    if let Some(max_quar) = input.max_quarantine_retention
        && max_quar > 0
        && quarantined_files.len() * 10 >= max_quar * 8
    {
        alerts.push(ModLoadOrderDeltaPatchAlert {
            severity: classify_load_order_alert_severity(
                ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit,
            ),
            kind: ModLoadOrderDeltaPatchAlertKind::RetentionNearLimit,
            snapshot_seq: None,
            patch_id: None,
            mod_id: None,
            domain: None,
            message: format!(
                "隔离文件数量 ({}) 已接近保留上限 ({})",
                quarantined_files.len(),
                max_quar
            ),
        });
    }

    sort_alerts(&mut alerts);

    // 默认按 SequenceDesc 排序展示。
    let mut snapshot_rows: Vec<ModLoadOrderDeltaPatchSnapshotRow> =
        rows_by_seq.values().cloned().collect();
    sort_snapshot_rows(
        &mut snapshot_rows,
        ModLoadOrderDeltaPatchSortOrder::SequenceDesc,
    );

    // 自动或按指定序号生成跨版本对比。
    let version_diff = match (input.compare_before_seq, input.compare_after_seq) {
        (Some(before_seq), Some(after_seq)) => rows_by_seq
            .get(&before_seq)
            .zip(rows_by_seq.get(&after_seq))
            .map(|(b, a)| diff_mod_load_order_delta_patch_snapshots(b, a)),
        _ => {
            if rows_by_seq.len() >= 2 {
                let mut iter = rows_by_seq.values().rev();
                let after = iter.next();
                let before = iter.next();
                before
                    .zip(after)
                    .map(|(b, a)| diff_mod_load_order_delta_patch_snapshots(b, a))
            } else {
                None
            }
        }
    };

    let summary = build_summary(
        snapshot_rows.len(),
        &snapshot_rows,
        active_seq,
        recovery_source,
        quarantined_files.len(),
        &alerts,
    );

    let mut snapshot = ModLoadOrderDeltaPatchPanelSnapshot {
        schema_version: MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        filter: ModLoadOrderDeltaPatchFilter::default(),
        snapshots: snapshot_rows,
        quarantined_files,
        alerts,
        version_diff,
        state_hash_blake3_hex: String::new(),
    };
    snapshot.state_hash_blake3_hex = snapshot.compute_state_hash();
    snapshot
}

fn build_summary(
    total_snapshot_count: usize,
    visible_snapshots: &[ModLoadOrderDeltaPatchSnapshotRow],
    active_snapshot_seq: Option<u64>,
    recovery_source: Option<ModLoadOrderDeltaPatchRecoverySourceView>,
    quarantined_file_count: usize,
    alerts: &[ModLoadOrderDeltaPatchAlert],
) -> ModLoadOrderDeltaPatchSummary {
    let active_row = active_snapshot_seq
        .and_then(|seq| visible_snapshots.iter().find(|s| s.snapshot_seq == seq))
        .or_else(|| visible_snapshots.first());

    let mut total_baseline_entry_count = 0usize;
    let mut total_dep_constrained_count = 0usize;
    let mut total_operation_count = 0usize;
    let mut total_high_risk_op_count = 0usize;
    let mut approved_snapshot_count = 0usize;
    let mut digest_verified_count = 0usize;
    let mut tampered_or_drifted_snapshot_count = 0usize;
    let mut conflict_snapshot_count = 0usize;
    let mut distinct_mods: BTreeSet<&str> = BTreeSet::new();
    let mut action_counts: BTreeMap<ModLoadOrderDeltaActionView, usize> = BTreeMap::new();
    let mut risk_level_counts: BTreeMap<ModLoadOrderRiskLevelView, usize> = BTreeMap::new();
    let mut approval_status_counts: BTreeMap<ModLoadOrderApprovalStatusView, usize> =
        BTreeMap::new();

    for snap in visible_snapshots {
        total_baseline_entry_count += snap.baseline_entry_count;
        total_dep_constrained_count += snap.dependency_constrained_entry_count;
        total_operation_count += snap.operations.len();
        total_high_risk_op_count += snap.operations.iter().filter(|op| op.high_risk).count();

        if snap.approval_status.is_approved() {
            approved_snapshot_count += 1;
        }
        if snap.payload_digest_valid && snap.content_digest_valid {
            digest_verified_count += 1;
        }
        if snap.tampered_or_drifted {
            tampered_or_drifted_snapshot_count += 1;
        }
        if snap.conflict_count > 0 {
            conflict_snapshot_count += 1;
        }

        for b in &snap.baseline_entries {
            distinct_mods.insert(b.mod_id.as_str());
        }
        for op in &snap.operations {
            distinct_mods.insert(op.mod_id.as_str());
            *action_counts.entry(op.action).or_insert(0) += 1;
        }
        *risk_level_counts.entry(snap.risk_level).or_insert(0) += 1;
        *approval_status_counts
            .entry(snap.approval_status)
            .or_insert(0) += 1;
    }

    let info_alert_count = alerts
        .iter()
        .filter(|a| a.severity == ModLoadOrderDeltaPatchSeverity::Info)
        .count();
    let warning_alert_count = alerts
        .iter()
        .filter(|a| a.severity == ModLoadOrderDeltaPatchSeverity::Warning)
        .count();
    let blocking_alert_count = alerts
        .iter()
        .filter(|a| a.severity == ModLoadOrderDeltaPatchSeverity::Blocking)
        .count();

    let health = if total_snapshot_count == 0 && quarantined_file_count == 0 {
        ModLoadOrderDeltaPatchHealthStatus::Empty
    } else if blocking_alert_count > 0
        || tampered_or_drifted_snapshot_count > 0
        || recovery_source == Some(ModLoadOrderDeltaPatchRecoverySourceView::DegradedToEmpty)
    {
        ModLoadOrderDeltaPatchHealthStatus::Blocked
    } else if warning_alert_count > 0 || quarantined_file_count > 0 {
        ModLoadOrderDeltaPatchHealthStatus::Degraded
    } else {
        ModLoadOrderDeltaPatchHealthStatus::Healthy
    };

    ModLoadOrderDeltaPatchSummary {
        health,
        total_snapshot_count,
        visible_snapshot_count: visible_snapshots.len(),
        active_snapshot_seq,
        active_patch_id: active_row.map(|r| r.patch_id.clone()),
        active_risk_level: active_row.map(|r| r.risk_level),
        active_approval_status: active_row.map(|r| r.approval_status),
        recovery_source,
        total_baseline_entry_count,
        total_operation_count,
        distinct_mod_count: distinct_mods.len(),
        dependency_constraint_coverage_bps: compute_bps(
            total_dep_constrained_count,
            total_baseline_entry_count,
        ),
        approval_pass_rate_bps: compute_bps(approved_snapshot_count, visible_snapshots.len()),
        high_risk_reorder_exposure_bps: compute_bps(
            total_high_risk_op_count,
            total_operation_count,
        ),
        digest_verified_bps: compute_bps(digest_verified_count, visible_snapshots.len()),
        tampered_or_drifted_snapshot_count,
        conflict_snapshot_count,
        quarantined_file_count,
        info_alert_count,
        warning_alert_count,
        blocking_alert_count,
        action_counts,
        risk_level_counts,
        approval_status_counts,
    }
}

fn detect_cycle_nodes(graph: &BTreeMap<String, BTreeSet<String>>) -> BTreeSet<String> {
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for (u, neighbors) in graph {
        indegree.entry(u.clone()).or_insert(0);
        for v in neighbors {
            *indegree.entry(v.clone()).or_insert(0) += 1;
        }
    }

    let mut ready: BTreeSet<String> = indegree
        .iter()
        .filter(|&(_, &deg)| deg == 0)
        .map(|(node, _)| node.clone())
        .collect();
    let mut visited = BTreeSet::new();

    while let Some(node) = ready.pop_first() {
        visited.insert(node.clone());
        if let Some(neighbors) = graph.get(&node) {
            for next in neighbors {
                if let Some(deg) = indegree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(next.clone());
                    }
                }
            }
        }
    }

    indegree
        .keys()
        .filter(|node| !visited.contains(*node))
        .cloned()
        .collect()
}

fn sort_snapshot_rows(
    rows: &mut [ModLoadOrderDeltaPatchSnapshotRow],
    order: ModLoadOrderDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModLoadOrderDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModLoadOrderDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModLoadOrderDeltaPatchSortOrder::RiskDesc => b
            .risk_level
            .rank()
            .cmp(&a.risk_level.rank())
            .then_with(|| b.blocking_count.cmp(&a.blocking_count))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModLoadOrderDeltaPatchSortOrder::BlockingCountDesc => b
            .blocking_count
            .cmp(&a.blocking_count)
            .then_with(|| b.risk_level.rank().cmp(&a.risk_level.rank()))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModLoadOrderDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
    });
}

fn sort_op_rows(rows: &mut [ModLoadOrderDeltaOpRow], order: ModLoadOrderDeltaOpSortOrder) {
    rows.sort_by(|a, b| match order {
        ModLoadOrderDeltaOpSortOrder::ModIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.action.rank().cmp(&b.action.rank()))
            .then_with(|| a.next_priority_slot.cmp(&b.next_priority_slot)),
        ModLoadOrderDeltaOpSortOrder::PrioritySlotAsc => a
            .next_priority_slot
            .unwrap_or(u32::MAX)
            .cmp(&b.next_priority_slot.unwrap_or(u32::MAX))
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.action.rank().cmp(&b.action.rank())),
        ModLoadOrderDeltaOpSortOrder::ActionRankAsc => a
            .action
            .rank()
            .cmp(&b.action.rank())
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.next_priority_slot.cmp(&b.next_priority_slot)),
        ModLoadOrderDeltaOpSortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.action.rank().cmp(&b.action.rank())),
    });
}

fn sort_alerts(alerts: &mut [ModLoadOrderDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.domain.cmp(&b.domain))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn compute_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = (numerator as u128)
        .saturating_mul(u128::from(MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE))
        / (denominator as u128);
    scaled.min(u128::from(MOD_LOAD_ORDER_DELTA_PATCH_PANEL_BPS_SCALE)) as u32
}

fn is_valid_blake3_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn normalize_path_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

fn push_normalized_lf(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
}

fn validate_deserialized_snapshot(
    snapshot: &ModLoadOrderDeltaPatchPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if snapshot.schema_version != MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported schema_version: expected {}, got {}",
                MOD_LOAD_ORDER_DELTA_PATCH_PANEL_SCHEMA_VERSION, snapshot.schema_version
            ),
        });
    }
    if !is_valid_blake3_hex(&snapshot.state_hash_blake3_hex) {
        return Err(InspectorError::Serialization {
            format,
            message: "invalid state_hash_blake3_hex format".to_owned(),
        });
    }
    let recomputed = snapshot.compute_state_hash();
    if snapshot.state_hash_blake3_hex != recomputed {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "state_hash_blake3_hex tamper detected: declared {}, expected {}",
                snapshot.state_hash_blake3_hex, recomputed
            ),
        });
    }
    Ok(())
}

fn hash_str(hasher: &mut blake3::Hasher, s: &str) {
    hasher.update(&(s.len() as u64).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(val) => {
            hasher.update(&[1]);
            hash_str(hasher, val);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, v: Option<u64>) {
    match v {
        Some(val) => {
            hasher.update(&[1]);
            hasher.update(&val.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u32(hasher: &mut blake3::Hasher, v: Option<u32>) {
    match v {
        Some(val) => {
            hasher.update(&[1]);
            hasher.update(&val.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_bool(hasher: &mut blake3::Hasher, v: Option<bool>) {
    match v {
        Some(val) => {
            hasher.update(&[1, u8::from(val)]);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn compute_version_diff_digest(diff: &ModLoadOrderDeltaPatchVersionDiff) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, MOD_LOAD_ORDER_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hasher.update(&diff.before_seq.to_le_bytes());
    hasher.update(&diff.after_seq.to_le_bytes());
    hash_str(&mut hasher, &diff.before_patch_id);
    hash_str(&mut hasher, &diff.after_patch_id);
    hasher.update(&diff.before_logical_patch_version.to_le_bytes());
    hasher.update(&diff.after_logical_patch_version.to_le_bytes());
    hash_str(&mut hasher, diff.risk_transition.before_risk_level.as_str());
    hash_str(&mut hasher, diff.risk_transition.after_risk_level.as_str());
    hash_str(
        &mut hasher,
        diff.risk_transition.before_approval_status.as_str(),
    );
    hash_str(
        &mut hasher,
        diff.risk_transition.after_approval_status.as_str(),
    );
    hasher.update(&(diff.risk_transition.before_blocking_count as u64).to_le_bytes());
    hasher.update(&(diff.risk_transition.after_blocking_count as u64).to_le_bytes());
    hasher.update(&diff.risk_transition.blocking_count_delta.to_le_bytes());
    hash_str(&mut hasher, diff.risk_transition.transition.as_str());
    hasher.update(&diff.high_risk_exposure_bps_delta.to_le_bytes());
    hasher.update(&diff.dependency_coverage_bps_delta.to_le_bytes());

    hasher.update(&(diff.baseline_diffs.len() as u64).to_le_bytes());
    for row in &diff.baseline_diffs {
        hash_str(&mut hasher, &row.mod_id);
        hash_str(&mut hasher, row.diff_kind.as_str());
        hash_opt_u32(&mut hasher, row.before_priority_slot);
        hash_opt_u32(&mut hasher, row.after_priority_slot);
        hash_opt_bool(&mut hasher, row.before_enabled);
        hash_opt_bool(&mut hasher, row.after_enabled);
        hash_opt_str(
            &mut hasher,
            row.before_lock_policy
                .map(ModLoadOrderLockPolicyView::as_str),
        );
        hash_opt_str(
            &mut hasher,
            row.after_lock_policy
                .map(ModLoadOrderLockPolicyView::as_str),
        );
        hasher.update(&[
            u8::from(row.dependency_constraints_changed),
            u8::from(row.conflict_groups_changed),
        ]);
    }

    hasher.update(&(diff.op_diffs.len() as u64).to_le_bytes());
    for row in &diff.op_diffs {
        hash_str(&mut hasher, &row.mod_id);
        hash_str(&mut hasher, row.diff_kind.as_str());
        hash_opt_str(
            &mut hasher,
            row.before_action.map(ModLoadOrderDeltaActionView::as_str),
        );
        hash_opt_str(
            &mut hasher,
            row.after_action.map(ModLoadOrderDeltaActionView::as_str),
        );
        hash_opt_u32(&mut hasher, row.before_next_slot);
        hash_opt_u32(&mut hasher, row.after_next_slot);
        hasher.update(&[u8::from(row.conflict_domain_changed)]);
        hash_opt_str(
            &mut hasher,
            row.before_severity
                .map(ModLoadOrderDeltaPatchSeverity::as_str),
        );
        hash_opt_str(
            &mut hasher,
            row.after_severity
                .map(ModLoadOrderDeltaPatchSeverity::as_str),
        );
    }

    hasher.finalize().to_hex().to_string()
}

fn compute_panel_state_hash(snapshot: &ModLoadOrderDeltaPatchPanelSnapshot) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(&mut hasher, MOD_LOAD_ORDER_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
    hasher.update(&snapshot.schema_version.to_le_bytes());

    let s = &snapshot.summary;
    hash_str(&mut hasher, s.health.as_str());
    hasher.update(&(s.total_snapshot_count as u64).to_le_bytes());
    hasher.update(&(s.visible_snapshot_count as u64).to_le_bytes());
    hash_opt_u64(&mut hasher, s.active_snapshot_seq);
    hash_opt_str(&mut hasher, s.active_patch_id.as_deref());
    hash_opt_str(
        &mut hasher,
        s.active_risk_level.map(ModLoadOrderRiskLevelView::as_str),
    );
    hash_opt_str(
        &mut hasher,
        s.active_approval_status
            .map(ModLoadOrderApprovalStatusView::as_str),
    );
    hash_opt_str(
        &mut hasher,
        s.recovery_source
            .map(ModLoadOrderDeltaPatchRecoverySourceView::as_str),
    );
    hasher.update(&(s.total_baseline_entry_count as u64).to_le_bytes());
    hasher.update(&(s.total_operation_count as u64).to_le_bytes());
    hasher.update(&(s.distinct_mod_count as u64).to_le_bytes());
    hasher.update(&s.dependency_constraint_coverage_bps.to_le_bytes());
    hasher.update(&s.approval_pass_rate_bps.to_le_bytes());
    hasher.update(&s.high_risk_reorder_exposure_bps.to_le_bytes());
    hasher.update(&s.digest_verified_bps.to_le_bytes());
    hasher.update(&(s.tampered_or_drifted_snapshot_count as u64).to_le_bytes());
    hasher.update(&(s.conflict_snapshot_count as u64).to_le_bytes());
    hasher.update(&(s.quarantined_file_count as u64).to_le_bytes());
    hasher.update(&(s.info_alert_count as u64).to_le_bytes());
    hasher.update(&(s.warning_alert_count as u64).to_le_bytes());
    hasher.update(&(s.blocking_alert_count as u64).to_le_bytes());

    hasher.update(&(s.action_counts.len() as u64).to_le_bytes());
    for (k, v) in &s.action_counts {
        hash_str(&mut hasher, k.as_str());
        hasher.update(&(*v as u64).to_le_bytes());
    }
    hasher.update(&(s.risk_level_counts.len() as u64).to_le_bytes());
    for (k, v) in &s.risk_level_counts {
        hash_str(&mut hasher, k.as_str());
        hasher.update(&(*v as u64).to_le_bytes());
    }
    hasher.update(&(s.approval_status_counts.len() as u64).to_le_bytes());
    for (k, v) in &s.approval_status_counts {
        hash_str(&mut hasher, k.as_str());
        hasher.update(&(*v as u64).to_le_bytes());
    }

    // 筛选器配置
    let f = &snapshot.filter;
    hash_opt_str(&mut hasher, f.mod_id_query.as_deref());
    hash_opt_str(&mut hasher, f.patch_id_query.as_deref());
    hasher.update(&(f.actions.len() as u64).to_le_bytes());
    for a in &f.actions {
        hash_str(&mut hasher, a.as_str());
    }
    hasher.update(&(f.priority_tiers.len() as u64).to_le_bytes());
    for t in &f.priority_tiers {
        hash_str(&mut hasher, t.as_str());
    }
    hasher.update(&(f.lock_policies.len() as u64).to_le_bytes());
    for l in &f.lock_policies {
        hash_str(&mut hasher, l.as_str());
    }
    hasher.update(&(f.approval_statuses.len() as u64).to_le_bytes());
    for a in &f.approval_statuses {
        hash_str(&mut hasher, a.as_str());
    }
    hash_opt_str(
        &mut hasher,
        f.min_severity.map(ModLoadOrderDeltaPatchSeverity::as_str),
    );
    hasher.update(&[
        u8::from(f.blocking_only),
        u8::from(f.conflict_only),
        u8::from(f.tampered_only),
    ]);
    hash_str(&mut hasher, f.snapshot_sort.as_str());
    hash_str(&mut hasher, f.op_sort.as_str());

    // 快照行
    hasher.update(&(snapshot.snapshots.len() as u64).to_le_bytes());
    for row in &snapshot.snapshots {
        hasher.update(&row.schema_version.to_le_bytes());
        hasher.update(&row.snapshot_seq.to_le_bytes());
        hasher.update(&row.logical_patch_version.to_le_bytes());
        hash_str(&mut hasher, &row.patch_id);
        hasher.update(&[u8::from(row.is_active)]);
        hash_str(&mut hasher, &row.base_order_blake3_hex);
        hash_str(&mut hasher, &row.target_order_blake3_hex);
        hash_str(&mut hasher, &row.auditor_id);
        hasher.update(&row.audit_logical_epoch.to_le_bytes());
        hash_str(&mut hasher, row.risk_level.as_str());
        hash_str(&mut hasher, row.approval_status.as_str());
        hasher.update(&[
            u8::from(row.payload_digest_valid),
            u8::from(row.content_digest_valid),
            u8::from(row.baseline_digest_drifted),
            u8::from(row.tampered_or_drifted),
        ]);
        hasher.update(&(row.baseline_entry_count as u64).to_le_bytes());
        hasher.update(&(row.dependency_constrained_entry_count as u64).to_le_bytes());
        hasher.update(&row.dependency_constraint_coverage_bps.to_le_bytes());
        hasher.update(&(row.operation_count as u64).to_le_bytes());
        hasher.update(&(row.high_risk_operation_count as u64).to_le_bytes());
        hasher.update(&row.high_risk_reorder_exposure_bps.to_le_bytes());
        hasher.update(&(row.conflict_count as u64).to_le_bytes());
        hasher.update(&(row.blocking_count as u64).to_le_bytes());
        hash_str(&mut hasher, row.highest_severity.as_str());
        hash_str(&mut hasher, &row.payload_blake3_hex);
        hash_str(&mut hasher, &row.content_blake3_hex);

        hasher.update(&(row.baseline_entries.len() as u64).to_le_bytes());
        for b in &row.baseline_entries {
            hash_str(&mut hasher, &b.mod_id);
            hasher.update(&b.priority_slot.to_le_bytes());
            hash_str(&mut hasher, b.priority_tier.as_str());
            hasher.update(&[u8::from(b.enabled), u8::from(b.has_dependency_constraints)]);
            hash_str(&mut hasher, b.lock_policy.as_str());
            hasher.update(&(b.load_after.len() as u64).to_le_bytes());
            for d in &b.load_after {
                hash_str(&mut hasher, d);
            }
            hasher.update(&(b.load_before.len() as u64).to_le_bytes());
            for d in &b.load_before {
                hash_str(&mut hasher, d);
            }
            hasher.update(&(b.conflict_groups.len() as u64).to_le_bytes());
            for g in &b.conflict_groups {
                hash_str(&mut hasher, g);
            }
        }

        hasher.update(&(row.operations.len() as u64).to_le_bytes());
        for op in &row.operations {
            hasher.update(&op.snapshot_seq.to_le_bytes());
            hash_str(&mut hasher, &op.mod_id);
            hash_str(&mut hasher, op.action.as_str());
            hash_opt_u32(&mut hasher, op.previous_priority_slot);
            hash_opt_u32(&mut hasher, op.next_priority_slot);
            hash_str(&mut hasher, op.priority_tier.as_str());
            hash_str(&mut hasher, op.lock_policy.as_str());
            hash_opt_bool(&mut hasher, op.previous_enabled);
            hash_opt_bool(&mut hasher, op.next_enabled);
            hasher.update(&[
                u8::from(op.high_risk),
                u8::from(op.unauthorized_locked_mutation),
                u8::from(op.has_conflict),
            ]);
            hash_opt_str(&mut hasher, op.conflict_resolution_domain.as_deref());
            hash_str(&mut hasher, op.severity.as_str());
            hash_str(&mut hasher, &op.rationale);
        }

        hasher.update(&(row.findings.len() as u64).to_le_bytes());
        for f_row in &row.findings {
            hash_str(&mut hasher, f_row.kind.as_str());
            hash_str(&mut hasher, &f_row.code);
            hash_str(&mut hasher, &f_row.mod_id);
            hash_opt_str(&mut hasher, f_row.related_mod_id.as_deref());
            hash_opt_str(&mut hasher, f_row.domain.as_deref());
            hash_str(&mut hasher, &f_row.detail);
            hasher.update(&[u8::from(f_row.blocking)]);
            hash_str(&mut hasher, f_row.severity.as_str());
        }

        hasher.update(&(row.warnings.len() as u64).to_le_bytes());
        for w in &row.warnings {
            hash_str(&mut hasher, w);
        }
        hasher.update(&(row.tags.len() as u64).to_le_bytes());
        for t in &row.tags {
            hash_str(&mut hasher, t);
        }
        hasher.update(&(row.metadata.len() as u64).to_le_bytes());
        for (k, v) in &row.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
    }

    hasher.update(&(snapshot.quarantined_files.len() as u64).to_le_bytes());
    for q in &snapshot.quarantined_files {
        hash_str(&mut hasher, &q.original_path);
        hash_str(&mut hasher, &q.quarantined_path);
        hash_str(&mut hasher, &q.raw_blake3_hex);
        hash_str(&mut hasher, &q.error_code);
        hash_str(&mut hasher, &q.reason);
    }

    hasher.update(&(snapshot.alerts.len() as u64).to_le_bytes());
    for alert in &snapshot.alerts {
        hash_str(&mut hasher, alert.severity.as_str());
        hash_str(&mut hasher, alert.kind.as_str());
        hash_opt_u64(&mut hasher, alert.snapshot_seq);
        hash_opt_str(&mut hasher, alert.patch_id.as_deref());
        hash_opt_str(&mut hasher, alert.mod_id.as_deref());
        hash_opt_str(&mut hasher, alert.domain.as_deref());
        hash_str(&mut hasher, &alert.message);
    }

    match &snapshot.version_diff {
        Some(diff) => {
            hasher.update(&[1]);
            hash_str(&mut hasher, &compute_version_diff_digest(diff));
        }
        None => {
            hasher.update(&[0]);
        }
    }

    hasher.finalize().to_hex().to_string()
}

#[cfg(feature = "debug-overlay")]
mod persist_bridge {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_persist::mod_load_order_delta_patch_store::{
        ModLoadOrderApprovalVerdict, ModLoadOrderConflictFinding, ModLoadOrderConflictKind,
        ModLoadOrderDeltaOp, ModLoadOrderDeltaOpKind, ModLoadOrderDeltaPatchQuarantineRecord,
        ModLoadOrderDeltaPatchRecoveryReport, ModLoadOrderDeltaPatchRecoverySource,
        ModLoadOrderDeltaPatchSnapshot, ModLoadOrderDeltaPatchStore, ModLoadOrderEntry,
        ModLoadOrderPreflightAudit, ModLoadOrderRiskLevel,
    };

    use super::{
        ModLoadOrderApprovalStatusView, ModLoadOrderBaselineEntryInput,
        ModLoadOrderConflictFindingInput, ModLoadOrderConflictKindView,
        ModLoadOrderDeltaActionView, ModLoadOrderDeltaOpInput, ModLoadOrderDeltaPatchPanel,
        ModLoadOrderDeltaPatchPanelInput, ModLoadOrderDeltaPatchQuarantineInput,
        ModLoadOrderDeltaPatchRecoveryInput, ModLoadOrderDeltaPatchRecoverySourceView,
        ModLoadOrderDeltaPatchSnapshotInput, ModLoadOrderLockPolicyView,
        ModLoadOrderPreflightAuditInput, ModLoadOrderRiskLevelView, normalize_path_slashes,
    };
    use crate::error::InspectorError;

    impl From<ModLoadOrderRiskLevel> for ModLoadOrderRiskLevelView {
        fn from(value: ModLoadOrderRiskLevel) -> Self {
            match value {
                ModLoadOrderRiskLevel::Clean => Self::Clean,
                ModLoadOrderRiskLevel::Advisory => Self::Advisory,
                ModLoadOrderRiskLevel::ConflictResolved => Self::ConflictResolved,
                ModLoadOrderRiskLevel::Blocked => Self::Blocked,
            }
        }
    }

    impl From<ModLoadOrderApprovalVerdict> for ModLoadOrderApprovalStatusView {
        fn from(value: ModLoadOrderApprovalVerdict) -> Self {
            match value {
                ModLoadOrderApprovalVerdict::Approved => Self::Approved,
                ModLoadOrderApprovalVerdict::ApprovedWithConflictOverride => {
                    Self::ApprovedWithConflictOverride
                }
                ModLoadOrderApprovalVerdict::PendingReview => Self::PendingReview,
                ModLoadOrderApprovalVerdict::Rejected => Self::Rejected,
            }
        }
    }

    impl From<ModLoadOrderConflictKind> for ModLoadOrderConflictKindView {
        fn from(value: ModLoadOrderConflictKind) -> Self {
            match value {
                ModLoadOrderConflictKind::CircularDependency => Self::CircularDependency,
                ModLoadOrderConflictKind::MissingPrerequisite => Self::MissingPrerequisite,
                ModLoadOrderConflictKind::LockedSlotTampered => Self::LockedSlotTampered,
                ModLoadOrderConflictKind::OverrideDomainConflict => Self::OverrideDomainConflict,
            }
        }
    }

    impl From<ModLoadOrderDeltaPatchRecoverySource> for ModLoadOrderDeltaPatchRecoverySourceView {
        fn from(value: ModLoadOrderDeltaPatchRecoverySource) -> Self {
            match value {
                ModLoadOrderDeltaPatchRecoverySource::Empty => Self::Empty,
                ModLoadOrderDeltaPatchRecoverySource::PrimaryIntact => Self::PrimaryIntact,
                ModLoadOrderDeltaPatchRecoverySource::BackupFile => Self::BackupFile,
                ModLoadOrderDeltaPatchRecoverySource::LatestValidHistory => {
                    Self::LatestValidHistory
                }
                ModLoadOrderDeltaPatchRecoverySource::DegradedToEmpty => Self::DegradedToEmpty,
            }
        }
    }

    fn map_lock_policy(locked: bool, priority_slot: u32) -> ModLoadOrderLockPolicyView {
        if !locked {
            ModLoadOrderLockPolicyView::Unpinned
        } else if priority_slot <= super::CORE_TIER_MAX_SLOT {
            ModLoadOrderLockPolicyView::CoreBaseLocked
        } else {
            ModLoadOrderLockPolicyView::PinnedOrder
        }
    }

    fn map_op_action(op: &ModLoadOrderDeltaOp) -> ModLoadOrderDeltaActionView {
        match op.op_kind {
            ModLoadOrderDeltaOpKind::Insert => ModLoadOrderDeltaActionView::Insert,
            ModLoadOrderDeltaOpKind::Remove => ModLoadOrderDeltaActionView::Remove,
            ModLoadOrderDeltaOpKind::PinTop => ModLoadOrderDeltaActionView::PinTop,
            ModLoadOrderDeltaOpKind::Disable => ModLoadOrderDeltaActionView::Disable,
            ModLoadOrderDeltaOpKind::ConflictOverride => {
                ModLoadOrderDeltaActionView::ConflictOverride
            }
            ModLoadOrderDeltaOpKind::Reorder => match (op.previous_enabled, op.next_enabled) {
                (Some(false), Some(true)) => ModLoadOrderDeltaActionView::Enable,
                _ => match (op.previous_locked, op.next_locked) {
                    (Some(false), Some(true)) => ModLoadOrderDeltaActionView::Lock,
                    (Some(true), Some(false)) => ModLoadOrderDeltaActionView::Unlock,
                    _ => ModLoadOrderDeltaActionView::Move,
                },
            },
        }
    }

    impl From<&ModLoadOrderEntry> for ModLoadOrderBaselineEntryInput {
        fn from(value: &ModLoadOrderEntry) -> Self {
            Self {
                mod_id: value.mod_id.clone(),
                priority_slot: value.priority_slot,
                enabled: value.enabled,
                lock_policy: map_lock_policy(value.locked, value.priority_slot),
                load_after: value.load_after.clone(),
                load_before: value.load_before.clone(),
                conflict_groups: value.override_domains.clone(),
            }
        }
    }

    impl From<&ModLoadOrderDeltaOp> for ModLoadOrderDeltaOpInput {
        fn from(value: &ModLoadOrderDeltaOp) -> Self {
            let prev_slot = value
                .previous_priority_slot
                .or_else(|| value.removed_entry.as_ref().map(|e| e.priority_slot));
            let next_slot = value
                .next_priority_slot
                .or_else(|| value.inserted_entry.as_ref().map(|e| e.priority_slot));
            let prev_lock = value
                .previous_locked
                .map(|locked| map_lock_policy(locked, prev_slot.unwrap_or(1_000)))
                .or_else(|| {
                    value
                        .removed_entry
                        .as_ref()
                        .map(|e| map_lock_policy(e.locked, e.priority_slot))
                });
            let next_lock = value
                .next_locked
                .map(|locked| map_lock_policy(locked, next_slot.unwrap_or(1_000)))
                .or_else(|| {
                    value
                        .inserted_entry
                        .as_ref()
                        .map(|e| map_lock_policy(e.locked, e.priority_slot))
                });

            let mut added_load_after = value.added_load_after.clone();
            let mut added_load_before = value.added_load_before.clone();
            let mut added_conflict_groups = value.added_override_domains.clone();
            if let Some(inserted) = &value.inserted_entry {
                added_load_after.extend(inserted.load_after.iter().cloned());
                added_load_before.extend(inserted.load_before.iter().cloned());
                added_conflict_groups.extend(inserted.override_domains.iter().cloned());
            }

            Self {
                mod_id: value.mod_id.clone(),
                action: map_op_action(value),
                previous_priority_slot: prev_slot,
                next_priority_slot: next_slot,
                previous_enabled: value
                    .previous_enabled
                    .or_else(|| value.removed_entry.as_ref().map(|e| e.enabled)),
                next_enabled: value
                    .next_enabled
                    .or_else(|| value.inserted_entry.as_ref().map(|e| e.enabled)),
                previous_lock_policy: prev_lock,
                next_lock_policy: next_lock,
                added_load_after,
                removed_load_after: value.removed_load_after.clone(),
                added_load_before,
                removed_load_before: value.removed_load_before.clone(),
                added_conflict_groups,
                removed_conflict_groups: value.removed_override_domains.clone(),
                conflict_resolution_domain: value.conflict_resolution_domain.clone(),
                rationale: value.rationale.clone(),
            }
        }
    }

    impl From<&ModLoadOrderConflictFinding> for ModLoadOrderConflictFindingInput {
        fn from(value: &ModLoadOrderConflictFinding) -> Self {
            Self {
                kind: ModLoadOrderConflictKindView::from(value.kind),
                code: value.code.clone(),
                mod_id: value.mod_id.clone(),
                related_mod_id: value.related_mod_id.clone(),
                domain: value.domain.clone(),
                detail: value.detail.clone(),
                blocking: value.blocking,
            }
        }
    }

    impl From<&ModLoadOrderPreflightAudit> for ModLoadOrderPreflightAuditInput {
        fn from(value: &ModLoadOrderPreflightAudit) -> Self {
            Self {
                auditor_id: value.auditor_id.clone(),
                audit_logical_epoch: value.audit_epoch,
                risk_level: ModLoadOrderRiskLevelView::from(value.risk_level),
                approval_status: ModLoadOrderApprovalStatusView::from(value.approval_verdict),
                approved_conflict_domains: value.approved_override_domains.clone(),
                approved_protected_mods: BTreeSet::new(),
                findings: value
                    .findings
                    .iter()
                    .map(ModLoadOrderConflictFindingInput::from)
                    .collect(),
                warnings: value.warnings.clone(),
            }
        }
    }

    impl From<&ModLoadOrderDeltaPatchSnapshot> for ModLoadOrderDeltaPatchSnapshotInput {
        fn from(value: &ModLoadOrderDeltaPatchSnapshot) -> Self {
            let expected_payload = value.compute_payload_blake3_hex();
            let expected_content = value.compute_content_blake3_hex();
            Self {
                schema_version: value.schema_version,
                snapshot_seq: value.snapshot_seq,
                logical_patch_version: value.logical_patch_version,
                patch_id: value.patch_id.clone(),
                base_order_blake3_hex: value.base_order_blake3_hex.clone(),
                target_order_blake3_hex: value.target_order_blake3_hex.clone(),
                baseline_entries: value
                    .baseline_entries
                    .iter()
                    .map(|(k, v)| (k.clone(), ModLoadOrderBaselineEntryInput::from(v)))
                    .collect(),
                operations: value
                    .operations
                    .iter()
                    .map(ModLoadOrderDeltaOpInput::from)
                    .collect(),
                preflight_audit: ModLoadOrderPreflightAuditInput::from(&value.preflight_audit),
                tags: value.tags.clone(),
                metadata: value.metadata.clone(),
                payload_blake3_hex: value.payload_blake3_hex.clone(),
                content_blake3_hex: value.content_blake3_hex.clone(),
                expected_payload_blake3_hex: Some(expected_payload),
                expected_content_blake3_hex: Some(expected_content),
            }
        }
    }

    impl From<&ModLoadOrderDeltaPatchQuarantineRecord> for ModLoadOrderDeltaPatchQuarantineInput {
        fn from(value: &ModLoadOrderDeltaPatchQuarantineRecord) -> Self {
            Self {
                original_path: normalize_path_slashes(&value.original_path),
                quarantined_path: normalize_path_slashes(&value.quarantined_path),
                raw_blake3_hex: value.raw_blake3_hex.clone(),
                error_code: value.error_code.to_owned(),
                reason: value.reason.clone(),
            }
        }
    }

    impl From<&ModLoadOrderDeltaPatchRecoveryReport> for ModLoadOrderDeltaPatchRecoveryInput {
        fn from(value: &ModLoadOrderDeltaPatchRecoveryReport) -> Self {
            Self {
                active_recovery_source: ModLoadOrderDeltaPatchRecoverySourceView::from(
                    value.active_recovery_source,
                ),
                active_seq: value.active_seq,
                removed_temp_files: value
                    .removed_temp_files
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
                cleaned_backups: value
                    .cleaned_backups
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
                restored_history_sequences: value.restored_history_sequences.clone(),
                quarantined_files: value
                    .quarantined_files
                    .iter()
                    .map(ModLoadOrderDeltaPatchQuarantineInput::from)
                    .collect(),
                pruned_quarantine_files: value
                    .pruned_quarantine_files
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
            }
        }
    }

    impl ModLoadOrderDeltaPatchPanelInput {
        /// 从持久化 `ModLoadOrderDeltaPatchStore` 只读加载全部有效快照与保留上限元数据（不修改磁盘状态）。
        pub fn from_persist_store_readonly(
            store: &ModLoadOrderDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let active = store
                .load_active()
                .map_err(|err| InspectorError::Serialization {
                    format: "mod_load_order_delta_patch_store",
                    message: err.to_string(),
                })?;
            let history_summaries =
                store
                    .list_history()
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_load_order_delta_patch_store",
                        message: err.to_string(),
                    })?;

            let mut snapshots_by_seq = BTreeMap::<u64, ModLoadOrderDeltaPatchSnapshotInput>::new();
            for summary in history_summaries {
                let snap = store
                    .load_history_sequence(summary.snapshot_seq)
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_load_order_delta_patch_store",
                        message: err.to_string(),
                    })?;
                snapshots_by_seq.insert(
                    snap.snapshot_seq,
                    ModLoadOrderDeltaPatchSnapshotInput::from(&snap),
                );
            }

            let active_snapshot_seq = active.as_ref().map(|snap| snap.snapshot_seq);
            if let Some(active_snap) = &active {
                snapshots_by_seq.insert(
                    active_snap.snapshot_seq,
                    ModLoadOrderDeltaPatchSnapshotInput::from(active_snap),
                );
            }

            let cfg = store.config();
            Ok(Self {
                active_snapshot_seq,
                snapshots: snapshots_by_seq.into_values().collect(),
                recovery: None,
                max_history_retention: Some(cfg.max_history),
                max_quarantine_retention: Some(cfg.max_quarantine_files),
                compare_before_seq: None,
                compare_after_seq: None,
            })
        }
    }

    impl ModLoadOrderDeltaPatchPanel {
        /// 从持久化 `ModLoadOrderDeltaPatchStore` 只读构建无头检视面板。
        pub fn from_persist_store_readonly(
            store: &ModLoadOrderDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let input = ModLoadOrderDeltaPatchPanelInput::from_persist_store_readonly(store)?;
            Ok(Self::from_input(&input))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn make_entry(
        mod_id: &str,
        slot: u32,
        enabled: bool,
        lock_policy: ModLoadOrderLockPolicyView,
        load_after: &[&str],
        conflict_groups: &[&str],
    ) -> ModLoadOrderBaselineEntryInput {
        ModLoadOrderBaselineEntryInput {
            mod_id: mod_id.to_owned(),
            priority_slot: slot,
            enabled,
            lock_policy,
            load_after: load_after.iter().map(|s| (*s).to_owned()).collect(),
            load_before: BTreeSet::new(),
            conflict_groups: conflict_groups.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn sample_healthy_snapshot(
        seq: u64,
        patch_id: &str,
        base_ch: char,
        target_ch: char,
    ) -> ModLoadOrderDeltaPatchSnapshotInput {
        let mut baseline = BTreeMap::new();
        baseline.insert(
            "core.engine".to_owned(),
            make_entry(
                "core.engine",
                10,
                true,
                ModLoadOrderLockPolicyView::CoreBaseLocked,
                &[],
                &[],
            ),
        );
        baseline.insert(
            "mod.combat".to_owned(),
            make_entry(
                "mod.combat",
                1_000,
                true,
                ModLoadOrderLockPolicyView::Unpinned,
                &["core.engine"],
                &["combat_balance"],
            ),
        );
        let payload_hex = hex64('c');
        let content_hex = hex64('d');
        ModLoadOrderDeltaPatchSnapshotInput {
            schema_version: 1,
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: patch_id.to_owned(),
            base_order_blake3_hex: hex64(base_ch),
            target_order_blake3_hex: hex64(target_ch),
            baseline_entries: baseline,
            operations: vec![ModLoadOrderDeltaOpInput {
                mod_id: "mod.combat".to_owned(),
                action: ModLoadOrderDeltaActionView::Move,
                previous_priority_slot: Some(1_000),
                next_priority_slot: Some(1_200),
                previous_enabled: Some(true),
                next_enabled: Some(true),
                previous_lock_policy: Some(ModLoadOrderLockPolicyView::Unpinned),
                next_lock_policy: Some(ModLoadOrderLockPolicyView::Unpinned),
                added_load_after: BTreeSet::new(),
                removed_load_after: BTreeSet::new(),
                added_load_before: BTreeSet::new(),
                removed_load_before: BTreeSet::new(),
                added_conflict_groups: BTreeSet::new(),
                removed_conflict_groups: BTreeSet::new(),
                conflict_resolution_domain: None,
                rationale: "move combat mod after framework".to_owned(),
            }],
            preflight_audit: ModLoadOrderPreflightAuditInput {
                auditor_id: "unit-auditor".to_owned(),
                audit_logical_epoch: 100 + seq,
                risk_level: ModLoadOrderRiskLevelView::Clean,
                approval_status: ModLoadOrderApprovalStatusView::Approved,
                approved_conflict_domains: BTreeSet::new(),
                approved_protected_mods: BTreeSet::new(),
                findings: Vec::new(),
                warnings: Vec::new(),
            },
            tags: BTreeSet::from(["release".to_owned()]),
            metadata: BTreeMap::from([("env".to_owned(), "ci".to_owned())]),
            payload_blake3_hex: payload_hex.clone(),
            content_blake3_hex: content_hex.clone(),
            expected_payload_blake3_hex: Some(payload_hex),
            expected_content_blake3_hex: Some(content_hex),
        }
    }

    #[test]
    fn input_order_independence_and_tamper_detection_roundtrip() {
        let s1 = sample_healthy_snapshot(1, "patch-v1", '1', '2');
        let s2 = sample_healthy_snapshot(2, "patch-v2", '2', '3');

        let panel_a = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
            active_snapshot_seq: Some(2),
            snapshots: vec![s1.clone(), s2.clone()],
            ..ModLoadOrderDeltaPatchPanelInput::default()
        });
        let panel_b = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
            active_snapshot_seq: Some(2),
            snapshots: vec![s2, s1],
            ..ModLoadOrderDeltaPatchPanelInput::default()
        });

        let snap_a = panel_a.snapshot();
        let snap_b = panel_b.snapshot();
        assert_eq!(snap_a, snap_b);
        assert!(snap_a.verify_state_hash());
        assert_eq!(
            snap_a.summary.health,
            ModLoadOrderDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap_a.summary.approval_pass_rate_bps, 10_000);
        assert_eq!(snap_a.summary.digest_verified_bps, 10_000);

        let mut ron_buf = String::from("dirty");
        snap_a.to_canonical_ron_into(&mut ron_buf).expect("ron");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            ModLoadOrderDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron roundtrip"),
            snap_a
        );

        let mut json_buf = String::from("dirty");
        snap_a
            .to_deterministic_json_into(&mut json_buf)
            .expect("json");
        assert!(!json_buf.contains('\r'));
        assert_eq!(
            ModLoadOrderDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json roundtrip"),
            snap_a
        );

        let tampered_json = json_buf.replace("patch-v2", "patch-v9");
        assert!(ModLoadOrderDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err());
    }

    #[test]
    fn detects_cycle_inversion_locked_mutation_conflict_group_and_tamper() {
        let mut bad = sample_healthy_snapshot(1, "patch-bad", '1', '2');
        bad.baseline_entries.insert(
            "mod.alpha".to_owned(),
            make_entry(
                "mod.alpha",
                200,
                true,
                ModLoadOrderLockPolicyView::Unpinned,
                &["mod.beta"],
                &["audio_bus"],
            ),
        );
        bad.baseline_entries.insert(
            "mod.beta".to_owned(),
            make_entry(
                "mod.beta",
                300,
                true,
                ModLoadOrderLockPolicyView::Unpinned,
                &["mod.alpha"],
                &["audio_bus"],
            ),
        );
        bad.operations.push(ModLoadOrderDeltaOpInput {
            mod_id: "core.engine".to_owned(),
            action: ModLoadOrderDeltaActionView::Disable,
            previous_priority_slot: Some(10),
            next_priority_slot: Some(10),
            previous_enabled: Some(true),
            next_enabled: Some(false),
            previous_lock_policy: Some(ModLoadOrderLockPolicyView::CoreBaseLocked),
            next_lock_policy: Some(ModLoadOrderLockPolicyView::CoreBaseLocked),
            added_load_after: BTreeSet::new(),
            removed_load_after: BTreeSet::new(),
            added_load_before: BTreeSet::new(),
            removed_load_before: BTreeSet::new(),
            added_conflict_groups: BTreeSet::new(),
            removed_conflict_groups: BTreeSet::new(),
            conflict_resolution_domain: None,
            rationale: "unauthorized disable core".to_owned(),
        });
        bad.preflight_audit.approval_status = ModLoadOrderApprovalStatusView::PendingReview;
        bad.expected_payload_blake3_hex = Some(hex64('f'));

        let panel = ModLoadOrderDeltaPatchPanel::from_input(&ModLoadOrderDeltaPatchPanelInput {
            active_snapshot_seq: Some(1),
            snapshots: vec![bad],
            ..ModLoadOrderDeltaPatchPanelInput::default()
        });
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            ModLoadOrderDeltaPatchHealthStatus::Blocked
        );
        let kinds: BTreeSet<ModLoadOrderDeltaPatchAlertKind> =
            snap.alerts.iter().map(|a| a.kind).collect();
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::CircularDependency));
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PrerequisiteInversion));
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::LockedModUnauthorizedMutation));
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::ConflictGroupSimultaneousEnable));
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::UnapprovedHighRiskChange));
        assert!(kinds.contains(&ModLoadOrderDeltaPatchAlertKind::PayloadDigestTampered));
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn debug_overlay_readonly_bridge_projects_persist_store_without_mutating() {
        use unbound_engine_persist::mod_load_order_delta_patch_store::{
            ModLoadOrderApprovalVerdict, ModLoadOrderDeltaOp, ModLoadOrderDeltaPatchSnapshot,
            ModLoadOrderDeltaPatchStore, ModLoadOrderEntry, ModLoadOrderPreflightAudit,
        };

        let unique_dir =
            std::env::temp_dir().join(format!("unbound_mlodp_panel_bridge_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&unique_dir);
        let store = ModLoadOrderDeltaPatchStore::new(&unique_dir);

        let mut baseline = BTreeMap::new();
        let mut core = ModLoadOrderEntry::new("core.base", 10, true, true);
        core.override_domains.insert("core_runtime".to_owned());
        baseline.insert(core.mod_id.clone(), core);

        let mut combat = ModLoadOrderEntry::new("mod.combat", 500, true, false);
        combat.load_after.insert("core.base".to_owned());
        baseline.insert(combat.mod_id.clone(), combat);

        let ops = vec![ModLoadOrderDeltaOp::reorder(
            "mod.combat",
            500,
            600,
            "move combat later",
        )];
        let audit = ModLoadOrderPreflightAudit::from_operations(
            "persist-auditor",
            77,
            &ops,
            BTreeSet::new(),
            Vec::new(),
            Vec::new(),
            ModLoadOrderApprovalVerdict::Approved,
        )
        .expect("valid preflight audit");

        let persist_snap = ModLoadOrderDeltaPatchSnapshot::with_metadata(
            1,
            1,
            "mlodp-bridge-v1",
            hex64('a'),
            hex64('b'),
            baseline,
            ops,
            audit,
            BTreeSet::from(["bridge".to_owned()]),
            BTreeMap::from([("source".to_owned(), "persist".to_owned())]),
        )
        .expect("valid persist snapshot");

        let save_report = store
            .save_snapshot(&persist_snap)
            .expect("save persist snapshot");
        assert_eq!(save_report.saved_seq, 1);

        let panel = ModLoadOrderDeltaPatchPanel::from_persist_store_readonly(&store)
            .expect("readonly bridge projection");
        let snap = panel.snapshot();
        assert_eq!(snap.summary.total_snapshot_count, 1);
        assert_eq!(snap.summary.active_snapshot_seq, Some(1));
        assert_eq!(
            snap.summary.active_patch_id.as_deref(),
            Some("mlodp-bridge-v1")
        );
        assert_eq!(
            snap.summary.health,
            ModLoadOrderDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap.summary.digest_verified_bps, 10_000);
        assert!(snap.verify_state_hash());

        // 校验只读桥接未修改底层持久化存储。
        let reloaded = store
            .load_active()
            .expect("reload active")
            .expect("active present");
        assert_eq!(reloaded.content_blake3_hex, persist_snap.content_blake3_hex);

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
