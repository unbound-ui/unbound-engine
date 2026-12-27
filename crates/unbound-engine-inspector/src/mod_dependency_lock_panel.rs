//! 确定性 Mod 依赖锁与安全升级审计无头检视面板（Spec #293）。
//!
//! 将持久化层的 [`unbound_engine_persist::ModDependencyLockPatchSnapshot`]（含基线依赖锁表、
//! 增量补丁操作、安全升级审计结论、双层域隔离 BLAKE3 校验结果）及历史快照环、隔离恢复记录
//! 投影为强类型、零墙钟、零浮点的 [`ModDependencyLockPanelSnapshot`]，提供：
//! - 多维确定性过滤与排序（按 Mod ID、补丁 ID、操作类型、风险等级、审计裁决、告警级别、
//!   仅激活/仅篡改/仅高风险/仅影响锁定 Mod/仅隔离、关键词搜索）；
//! - 安全升级兼容性与破坏性变更审计诊断（阻断操作检测、审计策略一致性校验、锁定 Mod 变更
//!   风险告警、下游 `required_by` 依赖受影响检测、双层 BLAKE3 防篡改校验、序号空洞与重复检测）；
//! - 任意两版历史快照（按逻辑序号或 `patch_id`）的确定性基线/操作/风险跃迁差异对比视图
//!   （[`ModDependencyLockVersionDiff`]）；
//! - 规范 LF 结尾 RON/JSON 往返编解码（含 `*_into(&mut String)` 复用缓冲逐字节一致导出）
//!   及一键只读文本诊断摘要；
//! - 与 `debug-overlay` 特性完全解耦，同时在开启 `debug-overlay` 时提供来自
//!   `unbound-engine-persist` 的零拷贝语义适配与只读存储加载桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// 序列化 [`ModDependencyLockPanelSnapshot`] 文档的模式版本号。
pub const MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION: u32 = 1;

/// [`ModDependencyLockPanelSnapshot`] 状态摘要的 BLAKE3 域分离前缀。
pub const MOD_DEPENDENCY_LOCK_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-dependency-lock-panel:v1\0";

/// [`ModDependencyLockVersionDiff`] 差异摘要的 BLAKE3 域分离前缀。
pub const MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-dependency-lock-diff:v1\0";

/// 纯整数基点比例尺（`10_000` bps = 100.00%）。
pub const MOD_DEPENDENCY_LOCK_PANEL_BPS_SCALE: u32 = 10_000;

/// Mod 依赖锁增量补丁操作类型视图（与 persist 层解耦镜像）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyPatchOpKindView {
    /// 新增依赖项。
    Add,
    /// 升级依赖项版本。
    Upgrade,
    /// 降级依赖项版本。
    Downgrade,
    /// 锁定（固定）现有依赖项版本与产物摘要。
    Pin,
    /// 移除依赖项。
    Remove,
}

impl ModDependencyPatchOpKindView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Upgrade => "upgrade",
            Self::Downgrade => "downgrade",
            Self::Pin => "pin",
            Self::Remove => "remove",
        }
    }

    /// 返回确定性数值排序键（`0..=4`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Upgrade => 1,
            Self::Downgrade => 2,
            Self::Pin => 3,
            Self::Remove => 4,
        }
    }

    /// 返回该操作是否会变更已锁定 Mod 的版本或存在性（`Pin` 除外）。
    #[must_use]
    pub const fn mutates_pinned_target(self) -> bool {
        matches!(self, Self::Upgrade | Self::Downgrade | Self::Remove)
    }
}

/// 依赖变更兼容性与风险等级视图（按风险递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyRiskLevelView {
    /// 完全兼容（补丁级/锁定/安全新增）。
    Compatible,
    /// 次版本升级（可能引入新特性，需常规回归）。
    MinorUpgrade,
    /// 破坏性风险（主版本变更、降级或移除依赖）。
    BreakingRisk,
    /// 安全或策略阻断（已知漏洞、吊销或禁止变更）。
    Blocked,
}

impl ModDependencyRiskLevelView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compatible => "compatible",
            Self::MinorUpgrade => "minor_upgrade",
            Self::BreakingRisk => "breaking_risk",
            Self::Blocked => "blocked",
        }
    }

    /// 返回确定性数值风险等级（`0` = Compatible .. `3` = Blocked）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Compatible => 0,
            Self::MinorUpgrade => 1,
            Self::BreakingRisk => 2,
            Self::Blocked => 3,
        }
    }

    /// 返回是否属于破坏性或阻断级高风险。
    #[must_use]
    pub const fn is_high_risk(self) -> bool {
        matches!(self, Self::BreakingRisk | Self::Blocked)
    }
}

/// 安全升级审计综合裁决结论视图（按严格度递增排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyUpgradeVerdictView {
    /// 审计通过，允许自动应用补丁。
    Approve,
    /// 存在低/中风险提示，允许带告警应用补丁。
    ApproveWithWarnings,
    /// 存在破坏性风险，需人工审阅后放行。
    RequireManualReview,
    /// 命中安全阻断规则，拒绝应用补丁。
    Reject,
}

impl ModDependencyUpgradeVerdictView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::ApproveWithWarnings => "approve_with_warnings",
            Self::RequireManualReview => "require_manual_review",
            Self::Reject => "reject",
        }
    }

    /// 返回确定性严格度等级（`0` = Approve .. `3` = Reject）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Approve => 0,
            Self::ApproveWithWarnings => 1,
            Self::RequireManualReview => 2,
            Self::Reject => 3,
        }
    }

    /// 返回当前裁决是否允许自动应用补丁。
    #[must_use]
    pub const fn is_auto_applicable(self) -> bool {
        matches!(self, Self::Approve | Self::ApproveWithWarnings)
    }
}

/// 依赖锁与安全升级检视面板的诊断告警严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockSeverity {
    /// 提示性信息（如序号空洞、恢复清理残留临时文件）。
    Info,
    /// 非阻断告警（如次版本升级提示、需人工审阅、备份恢复、风险升级）。
    Warning,
    /// 结构或策略错误（如破坏性升级风险、锁定 Mod 被修改、补丁被拒、损坏文件隔离）。
    Error,
    /// 严重安全或完整性隐患（如阻断级操作、审计策略违背、双层 BLAKE3 摘要篡改、降级为空）。
    Critical,
}

impl ModDependencyLockSeverity {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// 返回确定性数值排序键（`0` = Info .. `3` = Critical）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Critical => 3,
        }
    }

    /// 返回是否为阻断级错误或严重隐患。
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Error | Self::Critical)
    }
}

/// 依赖锁检视面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockHealthStatus {
    /// 激活快照完整、双层摘要通过、无阻断风险且无告警。
    Healthy,
    /// 可用但存在非阻断告警（如次版本升级、人工审阅提醒、故障恢复或风险上升）。
    Degraded,
    /// 存在严重完整性篡改、隔离坏文件、安全阻断、策略违背或破坏性未审阅错误。
    Unhealthy,
}

impl ModDependencyLockHealthStatus {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// 返回确定性数值排序键（`0` = Healthy .. `2` = Unhealthy）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        }
    }
}

/// 激活补丁快照的恢复来源视图。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModDependencyLockRecoverySourceView {
    /// 主激活文件本身完整健康，无需降级恢复。
    #[default]
    PrimaryIntact,
    /// 空库（无激活快照且无历史）。
    Empty,
    /// 从 `.bak` 备份文件无损恢复。
    BackupFile,
    /// 隔离损坏主文件后降级恢复至最新有效历史版本。
    LatestValidHistory,
    /// 隔离损坏主文件后无有效备份或历史，安全降级为空状态。
    DegradedToEmpty,
}

impl ModDependencyLockRecoverySourceView {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrimaryIntact => "primary_intact",
            Self::Empty => "empty",
            Self::BackupFile => "backup_file",
            Self::LatestValidHistory => "latest_valid_history",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// 返回确定性数值排序键（`0..=4`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::PrimaryIntact => 0,
            Self::Empty => 1,
            Self::BackupFile => 2,
            Self::LatestValidHistory => 3,
            Self::DegradedToEmpty => 4,
        }
    }

    /// 返回是否因故障或损坏触发了降级恢复。
    #[must_use]
    pub const fn is_fault_recovery(self) -> bool {
        matches!(
            self,
            Self::BackupFile | Self::LatestValidHistory | Self::DegradedToEmpty
        )
    }
}

/// 两版快照间单条基线或补丁操作的差异类别视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockDiffKindView {
    /// 目标快照新增。
    Added,
    /// 目标快照移除。
    Removed,
    /// 两版快照均存在但内容发生变化。
    Modified,
}

impl ModDependencyLockDiffKindView {
    /// 返回规范小写标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 返回确定性数值排序键（`1..=3`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Added => 1,
            Self::Removed => 2,
            Self::Modified => 3,
        }
    }
}

/// 两版快照对比中的风险跃迁方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockRiskTransitionKind {
    /// 风险新增或等级升高。
    Escalated,
    /// 风险消除或等级降低。
    DeEscalated,
}

impl ModDependencyLockRiskTransitionKind {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Escalated => "escalated",
            Self::DeEscalated => "de_escalated",
        }
    }

    /// 返回确定性数值排序键（`1` = Escalated, `2` = DeEscalated）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Escalated => 1,
            Self::DeEscalated => 2,
        }
    }
}

/// Mod 依赖锁与安全升级审计检视面板的诊断告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModDependencyLockAlertKind {
    /// 检测到被安全/策略阻断的操作（`Blocked`）。
    BlockedOperationDetected,
    /// 审计结论与补丁操作集合或安全策略约束不一致。
    AuditPolicyViolation,
    /// 快照第一层业务载荷 BLAKE3 摘要校验失败。
    PayloadDigestMismatch,
    /// 快照第二层存储信封 BLAKE3 摘要校验失败。
    ContentDigestMismatch,
    /// 激活快照损坏且无有效备份或历史，安全降级为空状态。
    ActiveDegradedToEmpty,
    /// 检测到破坏性升级/降级/移除风险操作（`BreakingRisk`）。
    BreakingUpgradeRisk,
    /// 补丁操作尝试修改或移除基线中 `pinned = true` 的锁定 Mod。
    PinnedModModified,
    /// 破坏性/降级/移除操作影响了仍被其他下游 Mod 依赖的条目（`required_by` 非空）。
    DependentModImpacted,
    /// 补丁安全升级审计裁决为拒绝（`Reject`）。
    UpgradeRejected,
    /// 存在损坏或被篡改的文件被隔离至 `quarantine/`。
    QuarantinedCorruptedFile,
    /// 激活序号未出现在当前保留的历史快照环中。
    ActiveSequenceNotInHistory,
    /// 输入快照流中检测到重复的 `snapshot_seq`。
    DuplicateSnapshotSequence,
    /// 输入快照流中检测到重复的 `patch_id`。
    DuplicatePatchId,
    /// 补丁安全升级审计裁决要求人工审阅（`RequireManualReview`）。
    ManualReviewRequired,
    /// 检测到次版本升级操作（`MinorUpgrade`）。
    MinorUpgradeWarning,
    /// 激活快照从 `.bak` 备份文件恢复。
    ActiveRecoveredFromBackup,
    /// 激活快照降级恢复至最新有效历史版本。
    ActiveRecoveredFromHistory,
    /// 历史环非空但未指定激活快照序号。
    ActiveSnapshotMissing,
    /// 历史对比中整体风险等级或单项风险升高。
    RiskEscalated,
    /// 历史对比中安全审计裁决收紧。
    VerdictTightened,
    /// 相邻保留快照之间检测到逻辑序号空洞。
    SequenceGapDetected,
    /// 恢复流程清理了残留 `.tmp` 或过期 `.bak` 文件。
    TempFilesCleaned,
}

impl ModDependencyLockAlertKind {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockedOperationDetected => "blocked_operation_detected",
            Self::AuditPolicyViolation => "audit_policy_violation",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::ActiveDegradedToEmpty => "active_degraded_to_empty",
            Self::BreakingUpgradeRisk => "breaking_upgrade_risk",
            Self::PinnedModModified => "pinned_mod_modified",
            Self::DependentModImpacted => "dependent_mod_impacted",
            Self::UpgradeRejected => "upgrade_rejected",
            Self::QuarantinedCorruptedFile => "quarantined_corrupted_file",
            Self::ActiveSequenceNotInHistory => "active_sequence_not_in_history",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::DuplicatePatchId => "duplicate_patch_id",
            Self::ManualReviewRequired => "manual_review_required",
            Self::MinorUpgradeWarning => "minor_upgrade_warning",
            Self::ActiveRecoveredFromBackup => "active_recovered_from_backup",
            Self::ActiveRecoveredFromHistory => "active_recovered_from_history",
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::RiskEscalated => "risk_escalated",
            Self::VerdictTightened => "verdict_tightened",
            Self::SequenceGapDetected => "sequence_gap_detected",
            Self::TempFilesCleaned => "temp_files_cleaned",
        }
    }

    /// 返回确定性数值排序键（`0..=21`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::BlockedOperationDetected => 0,
            Self::AuditPolicyViolation => 1,
            Self::PayloadDigestMismatch => 2,
            Self::ContentDigestMismatch => 3,
            Self::ActiveDegradedToEmpty => 4,
            Self::BreakingUpgradeRisk => 5,
            Self::PinnedModModified => 6,
            Self::DependentModImpacted => 7,
            Self::UpgradeRejected => 8,
            Self::QuarantinedCorruptedFile => 9,
            Self::ActiveSequenceNotInHistory => 10,
            Self::DuplicateSnapshotSequence => 11,
            Self::DuplicatePatchId => 12,
            Self::ManualReviewRequired => 13,
            Self::MinorUpgradeWarning => 14,
            Self::ActiveRecoveredFromBackup => 15,
            Self::ActiveRecoveredFromHistory => 16,
            Self::ActiveSnapshotMissing => 17,
            Self::RiskEscalated => 18,
            Self::VerdictTightened => 19,
            Self::SequenceGapDetected => 20,
            Self::TempFilesCleaned => 21,
        }
    }
}

/// 将 [`ModDependencyLockAlertKind`] 映射为规范的 [`ModDependencyLockSeverity`]。
#[must_use]
pub const fn classify_dependency_lock_alert_severity(
    kind: ModDependencyLockAlertKind,
) -> ModDependencyLockSeverity {
    match kind {
        ModDependencyLockAlertKind::SequenceGapDetected
        | ModDependencyLockAlertKind::TempFilesCleaned => ModDependencyLockSeverity::Info,
        ModDependencyLockAlertKind::DependentModImpacted
        | ModDependencyLockAlertKind::ManualReviewRequired
        | ModDependencyLockAlertKind::MinorUpgradeWarning
        | ModDependencyLockAlertKind::ActiveRecoveredFromBackup
        | ModDependencyLockAlertKind::ActiveRecoveredFromHistory
        | ModDependencyLockAlertKind::ActiveSnapshotMissing
        | ModDependencyLockAlertKind::RiskEscalated
        | ModDependencyLockAlertKind::VerdictTightened => ModDependencyLockSeverity::Warning,
        ModDependencyLockAlertKind::BreakingUpgradeRisk
        | ModDependencyLockAlertKind::PinnedModModified
        | ModDependencyLockAlertKind::UpgradeRejected
        | ModDependencyLockAlertKind::QuarantinedCorruptedFile
        | ModDependencyLockAlertKind::ActiveSequenceNotInHistory
        | ModDependencyLockAlertKind::DuplicateSnapshotSequence
        | ModDependencyLockAlertKind::DuplicatePatchId => ModDependencyLockSeverity::Error,
        ModDependencyLockAlertKind::BlockedOperationDetected
        | ModDependencyLockAlertKind::AuditPolicyViolation
        | ModDependencyLockAlertKind::PayloadDigestMismatch
        | ModDependencyLockAlertKind::ContentDigestMismatch
        | ModDependencyLockAlertKind::ActiveDegradedToEmpty => ModDependencyLockSeverity::Critical,
    }
}

/// 将 [`ModDependencyLockRecoverySourceView`] 映射为规范的 [`ModDependencyLockSeverity`]。
#[must_use]
pub const fn classify_dependency_lock_recovery_severity(
    source: ModDependencyLockRecoverySourceView,
) -> ModDependencyLockSeverity {
    match source {
        ModDependencyLockRecoverySourceView::PrimaryIntact
        | ModDependencyLockRecoverySourceView::Empty => ModDependencyLockSeverity::Info,
        ModDependencyLockRecoverySourceView::BackupFile
        | ModDependencyLockRecoverySourceView::LatestValidHistory => {
            ModDependencyLockSeverity::Warning
        }
        ModDependencyLockRecoverySourceView::DegradedToEmpty => ModDependencyLockSeverity::Critical,
    }
}

/// 将 [`ModDependencyRiskLevelView`] 映射为规范的 [`ModDependencyLockSeverity`]。
#[must_use]
pub const fn classify_dependency_risk_severity(
    risk: ModDependencyRiskLevelView,
) -> ModDependencyLockSeverity {
    match risk {
        ModDependencyRiskLevelView::Compatible => ModDependencyLockSeverity::Info,
        ModDependencyRiskLevelView::MinorUpgrade => ModDependencyLockSeverity::Warning,
        ModDependencyRiskLevelView::BreakingRisk => ModDependencyLockSeverity::Error,
        ModDependencyRiskLevelView::Blocked => ModDependencyLockSeverity::Critical,
    }
}

/// 将 [`ModDependencyUpgradeVerdictView`] 映射为规范的 [`ModDependencyLockSeverity`]。
#[must_use]
pub const fn classify_upgrade_verdict_severity(
    verdict: ModDependencyUpgradeVerdictView,
) -> ModDependencyLockSeverity {
    match verdict {
        ModDependencyUpgradeVerdictView::Approve => ModDependencyLockSeverity::Info,
        ModDependencyUpgradeVerdictView::ApproveWithWarnings
        | ModDependencyUpgradeVerdictView::RequireManualReview => {
            ModDependencyLockSeverity::Warning
        }
        ModDependencyUpgradeVerdictView::Reject => ModDependencyLockSeverity::Error,
    }
}

/// 快照列表的确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModDependencyLockSortOrder {
    /// 按逻辑序号降序（最新优先）。
    #[default]
    SequenceDesc,
    /// 按逻辑序号升序（最旧优先）。
    SequenceAsc,
    /// 按整体风险等级降序（高危优先），平手按序号降序。
    RiskDesc,
    /// 按整体风险等级升序（安全优先），平手按序号降序。
    RiskAsc,
    /// 按审计裁决严格度降序（`Reject` 优先），平手按序号降序。
    VerdictStrictnessDesc,
    /// 按增量操作数量降序，平手按序号降序。
    OperationCountDesc,
    /// 按破坏性+阻断操作总数降序，平手按序号降序。
    BreakingCountDesc,
}

impl ModDependencyLockSortOrder {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceDesc => "sequence_desc",
            Self::SequenceAsc => "sequence_asc",
            Self::RiskDesc => "risk_desc",
            Self::RiskAsc => "risk_asc",
            Self::VerdictStrictnessDesc => "verdict_strictness_desc",
            Self::OperationCountDesc => "operation_count_desc",
            Self::BreakingCountDesc => "breaking_count_desc",
        }
    }

    /// 返回确定性数值排序键（`0..=6`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::SequenceDesc => 0,
            Self::SequenceAsc => 1,
            Self::RiskDesc => 2,
            Self::RiskAsc => 3,
            Self::VerdictStrictnessDesc => 4,
            Self::OperationCountDesc => 5,
            Self::BreakingCountDesc => 6,
        }
    }
}

/// 快照内部增量操作列表的确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModDependencyLockOpSortOrder {
    /// 按 `mod_id` 字典序升序。
    #[default]
    ModIdAsc,
    /// 按风险等级降序，平手按 `mod_id` 升序。
    RiskDesc,
    /// 按操作类型升序，平手按 `mod_id` 升序。
    OpKindAsc,
}

impl ModDependencyLockOpSortOrder {
    /// 返回规范 snake_case 标签。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModIdAsc => "mod_id_asc",
            Self::RiskDesc => "risk_desc",
            Self::OpKindAsc => "op_kind_asc",
        }
    }

    /// 返回确定性数值排序键（`0..=2`）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ModIdAsc => 0,
            Self::RiskDesc => 1,
            Self::OpKindAsc => 2,
        }
    }
}

/// [`ModDependencyLockPanelSnapshot`] 的多维确定性过滤与排序配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModDependencyLockFilter {
    /// 仅保留匹配指定 `mod_id` 的快照与条目（忽略大小写精确匹配）。
    pub mod_id_filter: Option<String>,
    /// 仅保留 `patch_id` 包含指定子串的快照（忽略大小写）。
    pub patch_id_filter: Option<String>,
    /// 仅保留包含指定增量操作类型的快照与操作行。
    pub op_kind_filter: Option<ModDependencyPatchOpKindView>,
    /// 仅保留风险等级不低于该阈值的快照与操作行。
    pub min_risk_level: Option<ModDependencyRiskLevelView>,
    /// 仅保留审计裁决等于该值的快照。
    pub verdict_filter: Option<ModDependencyUpgradeVerdictView>,
    /// 仅保留严重级别不低于该阈值的告警。
    pub min_alert_severity: Option<ModDependencyLockSeverity>,
    /// 仅保留指定类别的告警。
    pub alert_kind_filter: Option<ModDependencyLockAlertKind>,
    /// 仅保留当前激活快照。
    pub only_active: bool,
    /// 仅保留双层 BLAKE3 摘要校验失败（疑似篡改）的快照。
    pub only_tampered: bool,
    /// 仅保留含破坏性风险（`BreakingRisk`）或阻断（`Blocked`）操作的快照与操作行。
    pub only_breaking_or_blocked: bool,
    /// 仅保留影响基线 `pinned = true` 锁定 Mod 的快照与操作行。
    pub only_pinned_impacted: bool,
    /// 仅在存在隔离损坏文件时保留快照视图。
    pub only_quarantined: bool,
    /// 跨快照、补丁 ID、Mod ID、审计理由、差异、隔离记录与告警的关键词过滤（忽略大小写）。
    pub search_query: Option<String>,
    /// 快照列表确定性排序方式。
    pub sort_order: ModDependencyLockSortOrder,
    /// 快照内操作列表确定性排序方式。
    pub op_sort_order: ModDependencyLockOpSortOrder,
}

impl ModDependencyLockFilter {
    /// 创建默认空过滤器（`SequenceDesc`, `ModIdAsc`）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 按 `mod_id` 精确过滤（忽略大小写）。
    #[must_use]
    pub fn with_mod_id_filter(mut self, mod_id: impl Into<String>) -> Self {
        self.mod_id_filter = Some(mod_id.into());
        self
    }

    /// 按 `patch_id` 子串过滤（忽略大小写）。
    #[must_use]
    pub fn with_patch_id_filter(mut self, patch_id: impl Into<String>) -> Self {
        self.patch_id_filter = Some(patch_id.into());
        self
    }

    /// 按增量补丁操作类型过滤。
    #[must_use]
    pub const fn with_op_kind_filter(mut self, op_kind: ModDependencyPatchOpKindView) -> Self {
        self.op_kind_filter = Some(op_kind);
        self
    }

    /// 按最低风险等级过滤。
    #[must_use]
    pub const fn with_min_risk_level(mut self, risk: ModDependencyRiskLevelView) -> Self {
        self.min_risk_level = Some(risk);
        self
    }

    /// 按安全升级审计裁决过滤。
    #[must_use]
    pub const fn with_verdict_filter(mut self, verdict: ModDependencyUpgradeVerdictView) -> Self {
        self.verdict_filter = Some(verdict);
        self
    }

    /// 按最低告警严重级别过滤。
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: ModDependencyLockSeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// 按告警类别过滤。
    #[must_use]
    pub const fn with_alert_kind_filter(mut self, kind: ModDependencyLockAlertKind) -> Self {
        self.alert_kind_filter = Some(kind);
        self
    }

    /// 仅保留当前激活快照。
    #[must_use]
    pub const fn with_only_active(mut self, enabled: bool) -> Self {
        self.only_active = enabled;
        self
    }

    /// 仅保留摘要校验失败的篡改快照。
    #[must_use]
    pub const fn with_only_tampered(mut self, enabled: bool) -> Self {
        self.only_tampered = enabled;
        self
    }

    /// 仅保留破坏性或阻断级高风险快照与操作。
    #[must_use]
    pub const fn with_only_breaking_or_blocked(mut self, enabled: bool) -> Self {
        self.only_breaking_or_blocked = enabled;
        self
    }

    /// 仅保留影响基线 `pinned = true` 锁定 Mod 的快照与操作。
    #[must_use]
    pub const fn with_only_pinned_impacted(mut self, enabled: bool) -> Self {
        self.only_pinned_impacted = enabled;
        self
    }

    /// 仅聚焦隔离状态。
    #[must_use]
    pub const fn with_only_quarantined(mut self, enabled: bool) -> Self {
        self.only_quarantined = enabled;
        self
    }

    /// 设置忽略大小写的全局关键词查询。
    #[must_use]
    pub fn with_search_query(mut self, query: impl Into<String>) -> Self {
        self.search_query = Some(query.into());
        self
    }

    /// 设置快照列表排序方式。
    #[must_use]
    pub const fn with_sort_order(mut self, sort_order: ModDependencyLockSortOrder) -> Self {
        self.sort_order = sort_order;
        self
    }

    /// 设置快照内操作列表排序方式。
    #[must_use]
    pub const fn with_op_sort_order(mut self, op_sort_order: ModDependencyLockOpSortOrder) -> Self {
        self.op_sort_order = op_sort_order;
        self
    }

    /// 返回是否未启用任何过滤条件（忽略排序方式）。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mod_id_filter.is_none()
            && self.patch_id_filter.is_none()
            && self.op_kind_filter.is_none()
            && self.min_risk_level.is_none()
            && self.verdict_filter.is_none()
            && self.min_alert_severity.is_none()
            && self.alert_kind_filter.is_none()
            && !self.only_active
            && !self.only_tampered
            && !self.only_breaking_or_blocked
            && !self.only_pinned_impacted
            && !self.only_quarantined
            && self.search_query.is_none()
    }
}

/// 基线依赖锁定条目的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockBaselineEntryInput {
    /// 规范化 Mod 标识符。
    pub mod_id: String,
    /// 锁定的 SemVer 版本号。
    pub version: String,
    /// 锁定产物的 64 位小写十六进制 BLAKE3 摘要。
    pub artifact_blake3_hex: String,
    /// 是否强制锁定禁止自动升级。
    pub pinned: bool,
    /// 声明依赖该条目的上游/下游 Mod 标识符集合（确定性升序）。
    pub required_by: BTreeSet<String>,
}

/// 单条增量补丁操作的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPatchOpInput {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 增量操作类型。
    pub op_kind: ModDependencyPatchOpKindView,
    /// 变更前版本号。
    pub from_version: Option<String>,
    /// 变更后版本号。
    pub to_version: Option<String>,
    /// 变更前产物 BLAKE3 摘要。
    pub from_artifact_blake3_hex: Option<String>,
    /// 变更后产物 BLAKE3 摘要。
    pub to_artifact_blake3_hex: Option<String>,
    /// 兼容性与风险等级。
    pub risk_level: ModDependencyRiskLevelView,
    /// 人类可读的变更理由与审计说明。
    pub rationale: String,
}

/// 安全升级审计结论的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyUpgradeAuditInput {
    /// 审计执行者或策略引擎标识符。
    pub auditor_id: String,
    /// 审计逻辑纪元（零墙钟）。
    pub audit_epoch: u64,
    /// 补丁整体风险等级。
    pub overall_risk: ModDependencyRiskLevelView,
    /// 安全升级审计综合裁决。
    pub verdict: ModDependencyUpgradeVerdictView,
    /// `Compatible` 操作数。
    pub compatible_count: u32,
    /// `MinorUpgrade` 操作数。
    pub minor_upgrade_count: u32,
    /// `BreakingRisk` 操作数。
    pub breaking_risk_count: u32,
    /// `Blocked` 操作数。
    pub blocked_count: u32,
    /// 结构化审计发现与安全建议列表。
    pub findings: Vec<String>,
}

/// 单份 Mod 依赖锁增量补丁快照的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockSnapshotInput {
    /// 单调递增逻辑快照序号（`>= 1`，零墙钟）。
    pub snapshot_seq: u64,
    /// 确定性补丁唯一标识符。
    pub patch_id: String,
    /// 基线依赖锁文件的 SemVer 版本号。
    pub baseline_lock_version: String,
    /// 基线依赖锁文件整体的 BLAKE3 摘要。
    pub baseline_lock_blake3_hex: String,
    /// 基线依赖条目列表（跨输入顺序无关，投影时按 `mod_id` 归一化）。
    pub baseline_entries: Vec<ModDependencyLockBaselineEntryInput>,
    /// 增量补丁操作列表（跨输入顺序无关，投影时按 `mod_id` 归一化）。
    pub operations: Vec<ModDependencyLockPatchOpInput>,
    /// 安全升级审计结论。
    pub upgrade_audit: ModDependencyUpgradeAuditInput,
    /// 可选确定性标签集合。
    pub tags: BTreeSet<String>,
    /// 可选确定性扩展元数据键值对。
    pub metadata: BTreeMap<String, String>,
    /// 第一层业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 第二层存储信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层载荷 BLAKE3 摘要是否校验通过。
    pub payload_digest_verified: bool,
    /// 第二层信封 BLAKE3 摘要是否校验通过。
    pub content_digest_verified: bool,
}

impl ModDependencyLockSnapshotInput {
    /// 返回双层 BLAKE3 摘要是否全部校验通过。
    #[must_use]
    pub const fn is_fully_verified(&self) -> bool {
        self.payload_digest_verified && self.content_digest_verified
    }
}

/// 损坏/篡改文件隔离记录的纯数据输入表示。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockQuarantineInput {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的机器可读错误码。
    pub error_code: String,
    /// 触发隔离的诊断原因。
    pub reason: String,
}

/// 启动或损坏检测恢复报告的纯数据输入表示。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockRecoveryInput {
    /// 激活快照恢复来源。
    pub active_recovery_source: ModDependencyLockRecoverySourceView,
    /// 恢复后生效的逻辑序号。
    pub active_seq: Option<u64>,
    /// 清理的残留 `.tmp` 文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的过期 `.bak` 文件列表。
    pub cleaned_backups: Vec<String>,
    /// 从 `.bak` 恢复的历史版本序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 已隔离至 `quarantine/` 的损坏/篡改文件记录。
    pub quarantined_files: Vec<ModDependencyLockQuarantineInput>,
    /// 因超出上限被淘汰的旧隔离文件名列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// [`ModDependencyLockPanel`] 的聚合投影输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPanelInput {
    /// 当前生效的逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 有界历史环中保留的补丁快照列表（跨输入顺序无关）。
    pub snapshots: Vec<ModDependencyLockSnapshotInput>,
    /// 额外的隔离文件记录（与 `recovery.quarantined_files` 合并去重）。
    pub quarantined_files: Vec<ModDependencyLockQuarantineInput>,
    /// 可选启动/故障恢复报告。
    pub recovery: Option<ModDependencyLockRecoveryInput>,
    /// 可选显式差异对比基准序号。
    pub compare_from_seq: Option<u64>,
    /// 可选显式差异对比目标序号。
    pub compare_to_seq: Option<u64>,
    /// 可选配置的历史版本保留上限（`max_history`）。
    pub max_history_limit: Option<usize>,
}

impl ModDependencyLockPanelInput {
    /// 创建空投影输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置当前激活逻辑快照序号。
    #[must_use]
    pub const fn with_active_seq(mut self, active_seq: Option<u64>) -> Self {
        self.active_seq = active_seq;
        self
    }

    /// 设置保留的依赖锁补丁快照列表。
    #[must_use]
    pub fn with_snapshots(mut self, snapshots: Vec<ModDependencyLockSnapshotInput>) -> Self {
        self.snapshots = snapshots;
        self
    }

    /// 设置独立隔离文件记录。
    #[must_use]
    pub fn with_quarantined_files(
        mut self,
        quarantined_files: Vec<ModDependencyLockQuarantineInput>,
    ) -> Self {
        self.quarantined_files = quarantined_files;
        self
    }

    /// 附加恢复报告。
    #[must_use]
    pub fn with_recovery(mut self, recovery: ModDependencyLockRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// 设置显式历史对比序号对 `(from_seq, to_seq)`。
    #[must_use]
    pub const fn with_compare_pair(mut self, from_seq: u64, to_seq: u64) -> Self {
        self.compare_from_seq = Some(from_seq);
        self.compare_to_seq = Some(to_seq);
        self
    }

    /// 设置历史版本保留上限（`max_history`）。
    #[must_use]
    pub const fn with_max_history_limit(mut self, max_history_limit: usize) -> Self {
        self.max_history_limit = Some(max_history_limit);
        self
    }

    /// 以只读方式从持久化层的 [`unbound_engine_persist::ModDependencyLockPatchStore`] 绑定快照与历史环。
    ///
    /// # Errors
    /// 当历史目录读取或历史快照反序列化失败时返回 [`InspectorError::Asset`]。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(
        store: &unbound_engine_persist::ModDependencyLockPatchStore,
    ) -> Result<Self, InspectorError> {
        let active_seq = store
            .load_active()
            .ok()
            .flatten()
            .map(|snap| snap.snapshot_seq);
        let summaries = store
            .list_history()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let mut snapshots = Vec::with_capacity(summaries.len());
        for summary in summaries {
            let snap = store
                .load_history_sequence(summary.snapshot_seq)
                .map_err(|err| InspectorError::Asset(err.to_string()))?;
            snapshots.push(ModDependencyLockSnapshotInput::from(&snap));
        }
        Ok(Self::new()
            .with_active_seq(active_seq)
            .with_snapshots(snapshots)
            .with_max_history_limit(store.config().max_history))
    }
}

/// 投影后的基线依赖锁定行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockBaselineRow {
    /// 规范化 Mod 标识符。
    pub mod_id: String,
    /// 基线锁定的 SemVer 版本号。
    pub version: String,
    /// 基线锁定产物的 BLAKE3 摘要。
    pub artifact_blake3_hex: String,
    /// 是否强制锁定禁止自动升级。
    pub pinned: bool,
    /// 依赖该条目的 Mod 标识符列表（升序）。
    pub required_by: Vec<String>,
    /// 本次补丁中作用于该基线 Mod 的操作类型（若有）。
    pub impacted_by_op: Option<ModDependencyPatchOpKindView>,
}

/// 投影后的单条增量补丁操作审计行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockOpRow {
    /// 目标 Mod 标识符。
    pub mod_id: String,
    /// 增量操作类型。
    pub op_kind: ModDependencyPatchOpKindView,
    /// 变更前 SemVer 版本号。
    pub from_version: Option<String>,
    /// 变更后 SemVer 版本号。
    pub to_version: Option<String>,
    /// 变更前产物 BLAKE3 摘要。
    pub from_artifact_blake3_hex: Option<String>,
    /// 变更后产物 BLAKE3 摘要。
    pub to_artifact_blake3_hex: Option<String>,
    /// 兼容性与风险等级。
    pub risk_level: ModDependencyRiskLevelView,
    /// 派生告警严重级别。
    pub severity: ModDependencyLockSeverity,
    /// 变更理由与审计说明。
    pub rationale: String,
    /// 该操作是否变更或移除了基线中 `pinned = true` 的锁定 Mod。
    pub targets_pinned_mod: bool,
    /// 受该操作影响的下游依赖 Mod 列表（来自基线 `required_by`，升序）。
    pub impacted_dependents: Vec<String>,
}

/// 投影后的单份 Mod 依赖锁补丁快照行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockSnapshotRow {
    /// 单调逻辑快照序号（`>= 1`）。
    pub snapshot_seq: u64,
    /// 是否为当前生效激活快照。
    pub is_active: bool,
    /// 确定性补丁唯一标识符。
    pub patch_id: String,
    /// 基线依赖锁版本。
    pub baseline_lock_version: String,
    /// 基线依赖锁 BLAKE3 摘要。
    pub baseline_lock_blake3_hex: String,
    /// 当前显示的基线条目数。
    pub baseline_entry_count: usize,
    /// 基线中被 `pinned = true` 锁定的条目数。
    pub pinned_baseline_count: usize,
    /// 当前显示的增量操作总数。
    pub operation_count: usize,
    /// 兼容级操作数。
    pub compatible_count: u32,
    /// 次版本升级操作数。
    pub minor_upgrade_count: u32,
    /// 破坏性风险操作数。
    pub breaking_risk_count: u32,
    /// 阻断级操作数。
    pub blocked_count: u32,
    /// 尝试变更或移除 `pinned = true` 锁定 Mod 的操作数。
    pub pinned_impacted_count: usize,
    /// 补丁整体风险等级。
    pub overall_risk: ModDependencyRiskLevelView,
    /// 安全升级审计综合裁决。
    pub verdict: ModDependencyUpgradeVerdictView,
    /// 当前裁决是否允许自动应用。
    pub is_auto_applicable: bool,
    /// 审计执行者标识符。
    pub auditor_id: String,
    /// 审计逻辑纪元。
    pub audit_epoch: u64,
    /// 审计结论与操作风险统计、安全策略约束是否一致。
    pub audit_policy_consistent: bool,
    /// 审计发现列表。
    pub findings: Vec<String>,
    /// 本快照中观测到的最高告警严重级别。
    pub highest_alert_severity: ModDependencyLockSeverity,
    /// 排序后的快照标签列表。
    pub tags: Vec<String>,
    /// 确定性扩展元数据映射。
    pub metadata: BTreeMap<String, String>,
    /// 第一层载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 第二层信封 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 第一层载荷摘要是否校验通过。
    pub payload_digest_verified: bool,
    /// 第二层信封摘要是否校验通过。
    pub content_digest_verified: bool,
    /// 双层摘要是否全部校验通过。
    pub digest_verified: bool,
    /// 确定性排序的基线依赖锁定行。
    pub baseline_rows: Vec<ModDependencyLockBaselineRow>,
    /// 确定性排序的增量补丁操作行。
    pub operation_rows: Vec<ModDependencyLockOpRow>,
}

/// 两版快照间单条基线依赖的差异行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockBaselineDiffRow {
    /// Mod 标识符。
    pub mod_id: String,
    /// 差异类别（`Added`、`Removed`、`Modified`）。
    pub kind: ModDependencyLockDiffKindView,
    /// 基准快照版本（`Added` 为 `None`）。
    pub before_version: Option<String>,
    /// 目标快照版本（`Removed` 为 `None`）。
    pub after_version: Option<String>,
    /// 基准快照锁定标志。
    pub before_pinned: Option<bool>,
    /// 目标快照锁定标志。
    pub after_pinned: Option<bool>,
    /// 产物 BLAKE3 摘要是否发生变化。
    pub artifact_changed: bool,
}

/// 两版快照间单条增量补丁操作的差异行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockOpDiffRow {
    /// Mod 标识符。
    pub mod_id: String,
    /// 差异类别（`Added`、`Removed`、`Modified`）。
    pub kind: ModDependencyLockDiffKindView,
    /// 基准快照操作类型。
    pub before_op_kind: Option<ModDependencyPatchOpKindView>,
    /// 目标快照操作类型。
    pub after_op_kind: Option<ModDependencyPatchOpKindView>,
    /// 基准快照目标版本。
    pub before_to_version: Option<String>,
    /// 目标快照目标版本。
    pub after_to_version: Option<String>,
    /// 基准快照风险等级。
    pub before_risk: Option<ModDependencyRiskLevelView>,
    /// 目标快照风险等级。
    pub after_risk: Option<ModDependencyRiskLevelView>,
    /// 风险等级是否发生上升。
    pub risk_escalated: bool,
}

/// 两版快照对比中的风险等级跃迁记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockRiskTransitionRow {
    /// 变更主体（如 `mod_id` 或 `"overall"`）。
    pub subject: String,
    /// 跃迁方向（`Escalated` 或 `DeEscalated`）。
    pub transition: ModDependencyLockRiskTransitionKind,
    /// 基准风险等级。
    pub before_risk: Option<ModDependencyRiskLevelView>,
    /// 目标风险等级。
    pub after_risk: Option<ModDependencyRiskLevelView>,
}

/// 两版 Mod 依赖锁补丁快照之间的确定性结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockVersionDiff {
    /// 基准快照逻辑序号。
    pub from_seq: u64,
    /// 目标快照逻辑序号。
    pub to_seq: u64,
    /// 基准补丁 ID。
    pub from_patch_id: String,
    /// 目标补丁 ID。
    pub to_patch_id: String,
    /// 基准载荷 BLAKE3 摘要。
    pub from_payload_blake3_hex: String,
    /// 目标载荷 BLAKE3 摘要。
    pub to_payload_blake3_hex: String,
    /// 基准整体风险等级。
    pub from_overall_risk: ModDependencyRiskLevelView,
    /// 目标整体风险等级。
    pub to_overall_risk: ModDependencyRiskLevelView,
    /// 基准审计裁决。
    pub from_verdict: ModDependencyUpgradeVerdictView,
    /// 目标审计裁决。
    pub to_verdict: ModDependencyUpgradeVerdictView,
    /// 整体风险等级是否发生变化。
    pub risk_changed: bool,
    /// 安全升级审计裁决是否发生变化。
    pub verdict_changed: bool,
    /// 新增增量操作数。
    pub added_op_count: usize,
    /// 移除增量操作数。
    pub removed_op_count: usize,
    /// 修改增量操作数。
    pub modified_op_count: usize,
    /// 保持不变的增量操作数。
    pub unchanged_op_count: usize,
    /// 风险上升条目数。
    pub escalated_risk_count: usize,
    /// 风险下降条目数。
    pub de_escalated_risk_count: usize,
    /// 按 `mod_id` 升序排列的基线差异明细。
    pub baseline_diffs: Vec<ModDependencyLockBaselineDiffRow>,
    /// 按 `mod_id` 升序排列的增量操作差异明细。
    pub operation_diffs: Vec<ModDependencyLockOpDiffRow>,
    /// 按 `subject` 升序排列的风险跃迁明细。
    pub risk_transitions: Vec<ModDependencyLockRiskTransitionRow>,
    /// 覆盖整份差异报告的域分离 BLAKE3 摘要。
    pub diff_blake3_hex: String,
}

impl ModDependencyLockVersionDiff {
    /// 返回两版快照在基线、操作、整体风险与审计裁决上是否均无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.risk_changed
            && !self.verdict_changed
            && self.baseline_diffs.is_empty()
            && self.operation_diffs.is_empty()
            && self.risk_transitions.is_empty()
    }
}

/// 投影后的隔离损坏文件行视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockQuarantineRow {
    /// 原损坏文件路径。
    pub original_path: String,
    /// 隔离后的目标路径。
    pub quarantined_path: String,
    /// 损坏文件原始字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 触发隔离的错误码。
    pub error_code: String,
    /// 诊断原因。
    pub reason: String,
    /// 分配的告警严重级别。
    pub severity: ModDependencyLockSeverity,
}

/// Mod 依赖锁与安全升级检视面板的结构化诊断告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockAlert {
    /// 严重级别。
    pub severity: ModDependencyLockSeverity,
    /// 告警类别。
    pub kind: ModDependencyLockAlertKind,
    /// 可选关联的逻辑快照序号。
    pub snapshot_seq: Option<u64>,
    /// 规范主体标识（如 `"patch-001:core.physics"`、`"seq:2"` 或文件路径）。
    pub subject: String,
    /// 人类可读诊断说明。
    pub message: String,
}

/// [`ModDependencyLockPanelSnapshot`] 的聚合统计指标与健康摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockSummary {
    /// 过滤前保留的历史快照总数。
    pub total_snapshot_count: usize,
    /// 过滤后当前显示的快照数。
    pub displayed_snapshot_count: usize,
    /// 双层 BLAKE3 摘要校验通过的保留快照数。
    pub verified_snapshot_count: usize,
    /// 摘要校验失败（疑似篡改）的保留快照数。
    pub tampered_snapshot_count: usize,
    /// 当前激活逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 保留快照中的最大逻辑序号。
    pub latest_seq: Option<u64>,
    /// 保留快照中的最小逻辑序号。
    pub oldest_seq: Option<u64>,
    /// 显示快照中的最高整体风险等级。
    pub highest_overall_risk: Option<ModDependencyRiskLevelView>,
    /// 显示快照中最严格的安全升级裁决。
    pub strictest_verdict: Option<ModDependencyUpgradeVerdictView>,
    /// 显示快照中的增量操作总数。
    pub total_operation_count: usize,
    /// 显示快照中的破坏性风险操作总数。
    pub total_breaking_count: u32,
    /// 显示快照中的阻断级操作总数。
    pub total_blocked_count: u32,
    /// 显示快照中影响 `pinned = true` 锁定 Mod 的操作总数。
    pub total_pinned_impacted_count: usize,
    /// 激活快照恢复来源。
    pub active_recovery_source: ModDependencyLockRecoverySourceView,
    /// 隔离损坏文件总数。
    pub quarantined_file_count: usize,
    /// 恢复流程清理的残留 `.tmp` 文件数。
    pub removed_temp_file_count: usize,
    /// 恢复流程清理的过期 `.bak` 文件数。
    pub cleaned_backup_count: usize,
    /// 从 `.bak` 恢复的历史版本数。
    pub restored_history_count: usize,
    /// 可选配置的有界历史保留上限。
    pub max_history_limit: Option<usize>,
    /// 历史环容量占用基点（`0..=10_000` bps，纯整数除法）。
    pub history_utilization_bps: Option<u32>,
    /// 综合健康评分（`0..=1000` 千分比，纯整数）。
    pub health_score_permille: u32,
    /// 整体健康状态分类。
    pub health_status: ModDependencyLockHealthStatus,
    /// 显示的诊断告警总数。
    pub total_alert_count: usize,
    /// 按严重级别标签统计的告警数。
    pub severity_counts: BTreeMap<String, usize>,
    /// 按告警类别标签统计的告警数。
    pub alert_kind_counts: BTreeMap<String, usize>,
    /// 按风险等级标签统计的显示操作数。
    pub risk_level_counts: BTreeMap<String, usize>,
    /// 按操作类型标签统计的显示操作数。
    pub op_kind_counts: BTreeMap<String, usize>,
    /// 显示告警中的最高严重级别。
    pub highest_severity: Option<ModDependencyLockSeverity>,
    /// 单行确定性状态摘要（适用于日志或状态栏）。
    pub one_line_summary: String,
}

/// Mod 依赖锁与安全升级审计无头检视面板的完整确定性快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModDependencyLockPanelSnapshot {
    /// 序列化模式版本号（[`MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION`]）。
    pub schema_version: u32,
    /// 当前激活逻辑快照序号。
    pub active_seq: Option<u64>,
    /// 激活快照恢复来源。
    pub active_recovery_source: ModDependencyLockRecoverySourceView,
    /// 当前生效的过滤与排序配置。
    pub filter: ModDependencyLockFilter,
    /// 经过滤与确定性排序的补丁快照行列表。
    pub snapshots: Vec<ModDependencyLockSnapshotRow>,
    /// 可选两版历史快照之间的差异对比报告。
    pub version_diff: Option<ModDependencyLockVersionDiff>,
    /// 经过滤与确定性排序的隔离损坏文件记录。
    pub quarantined_files: Vec<ModDependencyLockQuarantineRow>,
    /// 经过滤与确定性排序的结构化诊断告警列表。
    pub alerts: Vec<ModDependencyLockAlert>,
    /// 聚合统计与健康摘要。
    pub summary: ModDependencyLockSummary,
    /// 覆盖整份面板快照的域分离 BLAKE3 状态摘要。
    pub state_hash_blake3: String,
}

impl ModDependencyLockPanelSnapshot {
    /// 使用调用方提供的暂存缓冲区计算域分离 BLAKE3 状态摘要（32 字节）。
    #[must_use]
    pub fn compute_state_hash_into(&self, scratch: &mut Vec<u8>) -> [u8; 32] {
        scratch.clear();
        scratch.extend_from_slice(MOD_DEPENDENCY_LOCK_PANEL_DIGEST_DOMAIN);
        write_u32(scratch, self.schema_version);
        write_opt_u64(scratch, self.active_seq);
        scratch.push(self.active_recovery_source.rank());
        write_filter_bytes(scratch, &self.filter);

        write_usize(scratch, self.snapshots.len());
        for row in &self.snapshots {
            write_snapshot_row_bytes(scratch, row);
        }

        match &self.version_diff {
            Some(diff) => {
                scratch.push(1);
                write_version_diff_bytes(scratch, diff);
            }
            None => scratch.push(0),
        }

        write_usize(scratch, self.quarantined_files.len());
        for q in &self.quarantined_files {
            write_str(scratch, &q.original_path);
            write_str(scratch, &q.quarantined_path);
            write_str(scratch, &q.raw_blake3_hex);
            write_str(scratch, &q.error_code);
            write_str(scratch, &q.reason);
            scratch.push(q.severity.rank());
        }

        write_usize(scratch, self.alerts.len());
        for alert in &self.alerts {
            scratch.push(alert.severity.rank());
            scratch.push(alert.kind.rank());
            write_opt_u64(scratch, alert.snapshot_seq);
            write_str(scratch, &alert.subject);
            write_str(scratch, &alert.message);
        }

        write_summary_bytes(scratch, &self.summary);
        *blake3::hash(scratch).as_bytes()
    }

    /// 计算本面板快照的域分离 BLAKE3 状态摘要（32 字节）。
    #[must_use]
    pub fn compute_state_hash(&self) -> [u8; 32] {
        let mut scratch = Vec::with_capacity(512);
        self.compute_state_hash_into(&mut scratch)
    }

    /// 校验 `state_hash_blake3` 是否与重新计算的状态摘要一致。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        encode_lower_hex(&self.compute_state_hash()) == self.state_hash_blake3
    }

    /// 返回应用指定过滤器与排序配置后的新快照副本，并同步重算摘要与状态哈希。
    #[must_use]
    pub fn filtered(&self, filter: &ModDependencyLockFilter) -> Self {
        let mut next = self.clone();
        next.filter = filter.clone();

        let query_lower = normalize_opt_lower(filter.search_query.as_deref());
        let mod_id_lower = normalize_opt_lower(filter.mod_id_filter.as_deref());
        let patch_id_lower = normalize_opt_lower(filter.patch_id_filter.as_deref());
        let has_quarantine = !next.quarantined_files.is_empty();

        next.snapshots.retain_mut(|row| {
            if filter.only_active && !row.is_active {
                return false;
            }
            if filter.only_tampered && row.digest_verified {
                return false;
            }
            if filter.only_quarantined && !has_quarantine {
                return false;
            }
            if let Some(ref target_patch) = patch_id_lower
                && !row
                    .patch_id
                    .to_ascii_lowercase()
                    .contains(target_patch.as_str())
            {
                return false;
            }
            if let Some(verdict) = filter.verdict_filter
                && row.verdict != verdict
            {
                return false;
            }

            let op_level_filtering = mod_id_lower.is_some()
                || filter.op_kind_filter.is_some()
                || filter.min_risk_level.is_some()
                || filter.only_breaking_or_blocked
                || filter.only_pinned_impacted;

            if op_level_filtering {
                row.operation_rows.retain(|op| {
                    if let Some(ref target_mod) = mod_id_lower
                        && op.mod_id.to_ascii_lowercase() != *target_mod
                    {
                        return false;
                    }
                    if let Some(kind) = filter.op_kind_filter
                        && op.op_kind != kind
                    {
                        return false;
                    }
                    if let Some(min_risk) = filter.min_risk_level
                        && op.risk_level < min_risk
                    {
                        return false;
                    }
                    if filter.only_breaking_or_blocked && !op.risk_level.is_high_risk() {
                        return false;
                    }
                    if filter.only_pinned_impacted && !op.targets_pinned_mod {
                        return false;
                    }
                    true
                });

                if let Some(ref target_mod) = mod_id_lower {
                    row.baseline_rows
                        .retain(|b| b.mod_id.to_ascii_lowercase() == *target_mod);
                }

                let matched_ops = !row.operation_rows.is_empty();
                let matched_baseline_only = mod_id_lower.is_some()
                    && filter.op_kind_filter.is_none()
                    && filter.min_risk_level.is_none()
                    && !filter.only_breaking_or_blocked
                    && !filter.only_pinned_impacted
                    && !row.baseline_rows.is_empty();

                if !matched_ops && !matched_baseline_only {
                    return false;
                }
            }

            sort_op_rows(&mut row.operation_rows, filter.op_sort_order);
            refresh_snapshot_row_metrics(row);

            if let Some(ref q) = query_lower {
                let seq_str = row.snapshot_seq.to_string();
                let hit = seq_str.contains(q.as_str())
                    || row.patch_id.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .baseline_lock_version
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.auditor_id.to_ascii_lowercase().contains(q.as_str())
                    || row.overall_risk.as_str().contains(q.as_str())
                    || row.verdict.as_str().contains(q.as_str())
                    || row
                        .payload_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .content_blake3_hex
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row
                        .tags
                        .iter()
                        .any(|t| t.to_ascii_lowercase().contains(q.as_str()))
                    || row
                        .findings
                        .iter()
                        .any(|f| f.to_ascii_lowercase().contains(q.as_str()))
                    || row.baseline_rows.iter().any(|b| {
                        b.mod_id.to_ascii_lowercase().contains(q.as_str())
                            || b.version.to_ascii_lowercase().contains(q.as_str())
                    })
                    || row.operation_rows.iter().any(|op| {
                        op.mod_id.to_ascii_lowercase().contains(q.as_str())
                            || op.op_kind.as_str().contains(q.as_str())
                            || op.rationale.to_ascii_lowercase().contains(q.as_str())
                    });
                if !hit {
                    return false;
                }
            }

            true
        });

        sort_snapshot_rows(&mut next.snapshots, filter.sort_order);

        if let Some(ref mut diff) = next.version_diff {
            diff.baseline_diffs.retain(|item| {
                if let Some(ref target_mod) = mod_id_lower
                    && item.mod_id.to_ascii_lowercase() != *target_mod
                {
                    return false;
                }
                if let Some(ref q) = query_lower {
                    let hit = item.mod_id.to_ascii_lowercase().contains(q.as_str())
                        || item.kind.as_str().contains(q.as_str());
                    if !hit {
                        return false;
                    }
                }
                true
            });

            diff.operation_diffs.retain(|item| {
                if let Some(ref target_mod) = mod_id_lower
                    && item.mod_id.to_ascii_lowercase() != *target_mod
                {
                    return false;
                }
                if let Some(kind) = filter.op_kind_filter
                    && item.before_op_kind != Some(kind)
                    && item.after_op_kind != Some(kind)
                {
                    return false;
                }
                if let Some(min_risk) = filter.min_risk_level {
                    let max_r = item.before_risk.max(item.after_risk);
                    if max_r.is_none_or(|r| r < min_risk) {
                        return false;
                    }
                }
                if filter.only_breaking_or_blocked {
                    let has_high = item
                        .before_risk
                        .is_some_and(ModDependencyRiskLevelView::is_high_risk)
                        || item
                            .after_risk
                            .is_some_and(ModDependencyRiskLevelView::is_high_risk);
                    if !has_high {
                        return false;
                    }
                }
                if let Some(ref q) = query_lower {
                    let hit = item.mod_id.to_ascii_lowercase().contains(q.as_str())
                        || item.kind.as_str().contains(q.as_str());
                    if !hit {
                        return false;
                    }
                }
                true
            });

            diff.risk_transitions.retain(|item| {
                if let Some(ref target_mod) = mod_id_lower
                    && item.subject.to_ascii_lowercase() != *target_mod
                {
                    return false;
                }
                if let Some(ref q) = query_lower
                    && !item.subject.to_ascii_lowercase().contains(q.as_str())
                    && !item.transition.as_str().contains(q.as_str())
                {
                    return false;
                }
                true
            });

            diff.diff_blake3_hex = compute_version_diff_digest_hex(diff);
        }

        if let Some(ref q) = query_lower {
            next.quarantined_files.retain(|row| {
                row.original_path.to_ascii_lowercase().contains(q.as_str())
                    || row
                        .quarantined_path
                        .to_ascii_lowercase()
                        .contains(q.as_str())
                    || row.error_code.to_ascii_lowercase().contains(q.as_str())
                    || row.reason.to_ascii_lowercase().contains(q.as_str())
                    || row.raw_blake3_hex.to_ascii_lowercase().contains(q.as_str())
            });
        }

        next.alerts.retain(|alert| {
            if let Some(min_sev) = filter.min_alert_severity
                && alert.severity < min_sev
            {
                return false;
            }
            if let Some(kind) = filter.alert_kind_filter
                && alert.kind != kind
            {
                return false;
            }
            if let Some(ref target_mod) = mod_id_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                let msg_lower = alert.message.to_ascii_lowercase();
                if !subj_lower.contains(target_mod.as_str())
                    && !msg_lower.contains(target_mod.as_str())
                {
                    return false;
                }
            }
            if let Some(ref target_patch) = patch_id_lower {
                let subj_lower = alert.subject.to_ascii_lowercase();
                let msg_lower = alert.message.to_ascii_lowercase();
                if !subj_lower.contains(target_patch.as_str())
                    && !msg_lower.contains(target_patch.as_str())
                {
                    return false;
                }
            }
            if let Some(ref q) = query_lower {
                let seq_hit = alert
                    .snapshot_seq
                    .is_some_and(|s| s.to_string().contains(q.as_str()));
                let hit = seq_hit
                    || alert.subject.to_ascii_lowercase().contains(q.as_str())
                    || alert.message.to_ascii_lowercase().contains(q.as_str())
                    || alert.kind.as_str().contains(q.as_str());
                if !hit {
                    return false;
                }
            }
            true
        });

        next.recompute_summary_and_digest();
        next
    }

    /// 序列化为规范 LF 结尾 RON 并写入复用缓冲区 `out`（先清空缓冲）。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let config = PrettyConfig::new()
            .new_line("\n")
            .indentor("  ")
            .separate_tuple_members(true)
            .enumerate_arrays(false);
        let raw = ron::ser::to_string_pretty(self, config).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 序列化为规范 LF 结尾 RON 字符串。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 从 RON 字符串反序列化快照，并校验 `schema_version` 与 `state_hash_blake3`。
    ///
    /// # Errors
    /// 当语法非法、版本号不匹配或摘要篡改时返回 [`InspectorError::Serialization`]。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        parsed.validate_integrity("ron")?;
        Ok(parsed)
    }

    /// 序列化为确定性 LF 结尾 JSON 并写入复用缓冲区 `out`（先清空缓冲）。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        out.clear();
        let raw = if pretty {
            serde_json::to_string_pretty(self)
        } else {
            serde_json::to_string(self)
        }
        .map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
        for chunk in raw.split('\r') {
            out.push_str(chunk);
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 序列化为确定性 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        let mut out = String::with_capacity(1024);
        self.to_deterministic_json_into(&mut out, pretty)?;
        Ok(out)
    }

    /// 序列化为规范缩进 LF 结尾 JSON 并写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(out, true)
    }

    /// 序列化为规范缩进 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json(true)
    }

    /// 从 JSON 字符串反序列化快照，并校验 `schema_version` 与 `state_hash_blake3`。
    ///
    /// # Errors
    /// 当语法非法、版本号不匹配或摘要篡改时返回 [`InspectorError::Serialization`]。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.validate_integrity("json")?;
        Ok(parsed)
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要并写入复用缓冲区 `out`。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "Mod Dependency Lock & Safe Upgrade Audit Summary ({})",
            self.summary.health_status.as_str()
        );
        let _ = writeln!(out, "summary: {}", self.summary.one_line_summary);
        let _ = writeln!(
            out,
            "active_seq: {} recovery_source: {} highest_risk: {} strictest_verdict: {}",
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            self.active_recovery_source.as_str(),
            self.summary
                .highest_overall_risk
                .map_or("none", ModDependencyRiskLevelView::as_str),
            self.summary
                .strictest_verdict
                .map_or("none", ModDependencyUpgradeVerdictView::as_str),
        );
        let _ = writeln!(out, "state_hash_blake3: {}", self.state_hash_blake3);
        for row in &self.snapshots {
            let _ = writeln!(
                out,
                "snapshot[seq={}][patch={}][active={}] risk={} verdict={} ops={} (breaking={}, blocked={}, pinned_impacted={}) verified={}",
                row.snapshot_seq,
                row.patch_id,
                row.is_active,
                row.overall_risk.as_str(),
                row.verdict.as_str(),
                row.operation_count,
                row.breaking_risk_count,
                row.blocked_count,
                row.pinned_impacted_count,
                row.digest_verified
            );
        }
        if let Some(ref diff) = self.version_diff {
            let _ = writeln!(
                out,
                "diff[{}({})->{}({})] risk={}->{} verdict={}->{} added={} removed={} modified={} escalated={} de_escalated={} diff_hash={}",
                diff.from_seq,
                diff.from_patch_id,
                diff.to_seq,
                diff.to_patch_id,
                diff.from_overall_risk.as_str(),
                diff.to_overall_risk.as_str(),
                diff.from_verdict.as_str(),
                diff.to_verdict.as_str(),
                diff.added_op_count,
                diff.removed_op_count,
                diff.modified_op_count,
                diff.escalated_risk_count,
                diff.de_escalated_risk_count,
                diff.diff_blake3_hex
            );
        }
        for q in &self.quarantined_files {
            let _ = writeln!(
                out,
                "quarantine[{}] original={} isolated={} hash={}",
                q.error_code, q.original_path, q.quarantined_path, q.raw_blake3_hex
            );
        }
        for alert in &self.alerts {
            let _ = writeln!(
                out,
                "alert[{}][{}] subject={} msg={}",
                alert.severity.as_str(),
                alert.kind.as_str(),
                alert.subject,
                alert.message
            );
        }
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要字符串。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::with_capacity(384);
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    fn validate_integrity(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION
                ),
            });
        }
        let expected = encode_lower_hex(&self.compute_state_hash());
        if self.state_hash_blake3 != expected {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "state_hash_blake3 mismatch: found {}, expected {}",
                    self.state_hash_blake3, expected
                ),
            });
        }
        Ok(())
    }

    fn recompute_summary_and_digest(&mut self) {
        let mut severity_counts: BTreeMap<String, usize> = BTreeMap::new();
        for sev in [
            ModDependencyLockSeverity::Info,
            ModDependencyLockSeverity::Warning,
            ModDependencyLockSeverity::Error,
            ModDependencyLockSeverity::Critical,
        ] {
            severity_counts.insert(String::from(sev.as_str()), 0);
        }

        let mut alert_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut highest_severity: Option<ModDependencyLockSeverity> = None;
        for alert in &self.alerts {
            *severity_counts
                .entry(String::from(alert.severity.as_str()))
                .or_insert(0) += 1;
            *alert_kind_counts
                .entry(String::from(alert.kind.as_str()))
                .or_insert(0) += 1;
            highest_severity = Some(match highest_severity {
                Some(current) if current >= alert.severity => current,
                _ => alert.severity,
            });
        }

        let mut risk_level_counts: BTreeMap<String, usize> = BTreeMap::new();
        for risk in [
            ModDependencyRiskLevelView::Compatible,
            ModDependencyRiskLevelView::MinorUpgrade,
            ModDependencyRiskLevelView::BreakingRisk,
            ModDependencyRiskLevelView::Blocked,
        ] {
            risk_level_counts.insert(String::from(risk.as_str()), 0);
        }

        let mut op_kind_counts: BTreeMap<String, usize> = BTreeMap::new();
        for kind in [
            ModDependencyPatchOpKindView::Add,
            ModDependencyPatchOpKindView::Upgrade,
            ModDependencyPatchOpKindView::Downgrade,
            ModDependencyPatchOpKindView::Pin,
            ModDependencyPatchOpKindView::Remove,
        ] {
            op_kind_counts.insert(String::from(kind.as_str()), 0);
        }

        let mut highest_overall_risk: Option<ModDependencyRiskLevelView> = None;
        let mut strictest_verdict: Option<ModDependencyUpgradeVerdictView> = None;
        let mut total_operation_count = 0_usize;
        let mut total_breaking_count = 0_u32;
        let mut total_blocked_count = 0_u32;
        let mut total_pinned_impacted_count = 0_usize;

        for row in &self.snapshots {
            highest_overall_risk = Some(match highest_overall_risk {
                Some(current) if current >= row.overall_risk => current,
                _ => row.overall_risk,
            });
            strictest_verdict = Some(match strictest_verdict {
                Some(current) if current >= row.verdict => current,
                _ => row.verdict,
            });
            total_operation_count = total_operation_count.saturating_add(row.operation_count);
            total_breaking_count = total_breaking_count.saturating_add(row.breaking_risk_count);
            total_blocked_count = total_blocked_count.saturating_add(row.blocked_count);
            total_pinned_impacted_count =
                total_pinned_impacted_count.saturating_add(row.pinned_impacted_count);

            for op in &row.operation_rows {
                *risk_level_counts
                    .entry(String::from(op.risk_level.as_str()))
                    .or_insert(0) += 1;
                *op_kind_counts
                    .entry(String::from(op.op_kind.as_str()))
                    .or_insert(0) += 1;
            }
        }

        self.summary.displayed_snapshot_count = self.snapshots.len();
        self.summary.highest_overall_risk = highest_overall_risk;
        self.summary.strictest_verdict = strictest_verdict;
        self.summary.total_operation_count = total_operation_count;
        self.summary.total_breaking_count = total_breaking_count;
        self.summary.total_blocked_count = total_blocked_count;
        self.summary.total_pinned_impacted_count = total_pinned_impacted_count;
        self.summary.quarantined_file_count = self.quarantined_files.len();
        self.summary.total_alert_count = self.alerts.len();

        let critical_count = severity_counts
            .get(ModDependencyLockSeverity::Critical.as_str())
            .copied()
            .unwrap_or(0);
        let error_count = severity_counts
            .get(ModDependencyLockSeverity::Error.as_str())
            .copied()
            .unwrap_or(0);
        let warning_count = severity_counts
            .get(ModDependencyLockSeverity::Warning.as_str())
            .copied()
            .unwrap_or(0);

        let penalty = (critical_count as u32)
            .saturating_mul(350)
            .saturating_add((error_count as u32).saturating_mul(200))
            .saturating_add((warning_count as u32).saturating_mul(75));
        let health_score_permille = 1000_u32.saturating_sub(penalty);

        let health_status = if critical_count > 0
            || error_count > 0
            || self.summary.tampered_snapshot_count > 0
            || !self.quarantined_files.is_empty()
            || matches!(
                self.active_recovery_source,
                ModDependencyLockRecoverySourceView::DegradedToEmpty
            ) {
            ModDependencyLockHealthStatus::Unhealthy
        } else if warning_count > 0 || self.active_recovery_source.is_fault_recovery() {
            ModDependencyLockHealthStatus::Degraded
        } else {
            ModDependencyLockHealthStatus::Healthy
        };

        let one_line_summary = format!(
            "health={} score={}permille snapshots={}/{} active={} risk={} verdict={} ops={} breaking={} blocked={} quarantine={} alerts={}",
            health_status.as_str(),
            health_score_permille,
            self.summary.displayed_snapshot_count,
            self.summary.total_snapshot_count,
            self.active_seq
                .map_or_else(|| String::from("none"), |s| s.to_string()),
            highest_overall_risk.map_or("none", ModDependencyRiskLevelView::as_str),
            strictest_verdict.map_or("none", ModDependencyUpgradeVerdictView::as_str),
            total_operation_count,
            total_breaking_count,
            total_blocked_count,
            self.quarantined_files.len(),
            self.alerts.len(),
        );

        self.summary.health_score_permille = health_score_permille;
        self.summary.health_status = health_status;
        self.summary.severity_counts = severity_counts;
        self.summary.alert_kind_counts = alert_kind_counts;
        self.summary.risk_level_counts = risk_level_counts;
        self.summary.op_kind_counts = op_kind_counts;
        self.summary.highest_severity = highest_severity;
        self.summary.one_line_summary = one_line_summary;

        let mut scratch = Vec::with_capacity(512);
        let digest = self.compute_state_hash_into(&mut scratch);
        self.state_hash_blake3 = encode_lower_hex(&digest);
    }
}

/// 有状态 Mod 依赖锁与安全升级审计无头检视面板。
#[derive(Debug, Clone)]
pub struct ModDependencyLockPanel {
    normalized_snapshots: BTreeMap<u64, ModDependencyLockSnapshotInput>,
    patch_id_to_seq: BTreeMap<String, u64>,
    filter: ModDependencyLockFilter,
    base_snapshot: ModDependencyLockPanelSnapshot,
    latest_snapshot: ModDependencyLockPanelSnapshot,
}

impl ModDependencyLockPanel {
    /// 执行无状态确定性投影。
    ///
    /// # Errors
    /// 当显式指定的对比序号不存在时返回 [`InspectorError::Asset`]。
    pub fn project(
        input: &ModDependencyLockPanelInput,
    ) -> Result<ModDependencyLockPanelSnapshot, InspectorError> {
        let (snapshot, _, _) = project_dependency_lock_impl(input)?;
        Ok(snapshot)
    }

    /// 从 [`ModDependencyLockPanelInput`] 初始化有状态检视面板。
    ///
    /// # Errors
    /// 当初始投影失败时返回 [`InspectorError::Asset`]。
    pub fn from_input(input: &ModDependencyLockPanelInput) -> Result<Self, InspectorError> {
        let (base_snapshot, normalized_snapshots, patch_id_to_seq) =
            project_dependency_lock_impl(input)?;
        let latest_snapshot = base_snapshot.clone();
        Ok(Self {
            normalized_snapshots,
            patch_id_to_seq,
            filter: ModDependencyLockFilter::default(),
            base_snapshot,
            latest_snapshot,
        })
    }

    /// 直接以只读方式绑定 [`unbound_engine_persist::ModDependencyLockPatchStore`] 并初始化面板。
    ///
    /// # Errors
    /// 当读取历史存储或初始化投影失败时返回 [`InspectorError::Asset`]。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(
        store: &unbound_engine_persist::ModDependencyLockPatchStore,
    ) -> Result<Self, InspectorError> {
        let input = ModDependencyLockPanelInput::from_persist_store_readonly(store)?;
        Self::from_input(&input)
    }

    /// 返回当前生效（已过滤与排序）的面板快照。
    #[must_use]
    pub const fn snapshot(&self) -> &ModDependencyLockPanelSnapshot {
        &self.latest_snapshot
    }

    /// 返回未过滤的基础面板快照。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &ModDependencyLockPanelSnapshot {
        &self.base_snapshot
    }

    /// 返回当前激活的过滤器配置。
    #[must_use]
    pub const fn filter(&self) -> &ModDependencyLockFilter {
        &self.filter
    }

    /// 应用新的过滤器与排序配置，并返回更新后的面板快照。
    pub fn apply_filter(
        &mut self,
        filter: ModDependencyLockFilter,
    ) -> &ModDependencyLockPanelSnapshot {
        self.filter = filter;
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        &self.latest_snapshot
    }

    /// 重置过滤器为默认状态并返回更新后的快照。
    pub fn reset_filter(&mut self) -> &ModDependencyLockPanelSnapshot {
        self.apply_filter(ModDependencyLockFilter::default())
    }

    /// 按逻辑快照序号对比任意两版保留快照的差异。
    ///
    /// # Errors
    /// 当 `from_seq` 或 `to_seq` 不存在时返回 [`InspectorError::Asset`]。
    pub fn compare_versions(
        &self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<ModDependencyLockVersionDiff, InspectorError> {
        let from = self
            .normalized_snapshots
            .get(&from_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {from_seq} not found")))?;
        let to = self
            .normalized_snapshots
            .get(&to_seq)
            .ok_or_else(|| InspectorError::Asset(format!("snapshot_seq {to_seq} not found")))?;
        Ok(compute_version_diff(from, to))
    }

    /// 按补丁 ID（`patch_id`）对比任意两版保留快照的差异。
    ///
    /// # Errors
    /// 当任一 `patch_id` 不存在时返回 [`InspectorError::Asset`]。
    pub fn compare_patch_ids(
        &self,
        from_patch_id: &str,
        to_patch_id: &str,
    ) -> Result<ModDependencyLockVersionDiff, InspectorError> {
        let from_seq = *self.patch_id_to_seq.get(from_patch_id).ok_or_else(|| {
            InspectorError::Asset(format!("patch_id `{from_patch_id}` not found"))
        })?;
        let to_seq = *self
            .patch_id_to_seq
            .get(to_patch_id)
            .ok_or_else(|| InspectorError::Asset(format!("patch_id `{to_patch_id}` not found")))?;
        self.compare_versions(from_seq, to_seq)
    }

    /// 切换面板当前选中的历史对比序号对，并重新应用当前过滤器。
    ///
    /// # Errors
    /// 当任一逻辑序号不存在时返回 [`InspectorError::Asset`]。
    pub fn set_compare_pair(
        &mut self,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<&ModDependencyLockPanelSnapshot, InspectorError> {
        let diff = self.compare_versions(from_seq, to_seq)?;
        self.base_snapshot.version_diff = Some(diff);
        self.base_snapshot.recompute_summary_and_digest();
        self.latest_snapshot = self.base_snapshot.filtered(&self.filter);
        Ok(&self.latest_snapshot)
    }

    /// 将当前面板快照序列化为规范 LF 结尾 RON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_ron_into(out)
    }

    /// 将当前面板快照序列化为规范 LF 结尾 RON 字符串。
    ///
    /// # Errors
    /// 当 RON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_ron()
    }

    /// 将当前面板快照序列化为确定性 LF 结尾 JSON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json_into(
        &self,
        out: &mut String,
        pretty: bool,
    ) -> Result<(), InspectorError> {
        self.latest_snapshot.to_deterministic_json_into(out, pretty)
    }

    /// 将当前面板快照序列化为确定性 LF 结尾 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_deterministic_json(&self, pretty: bool) -> Result<String, InspectorError> {
        self.latest_snapshot.to_deterministic_json(pretty)
    }

    /// 将当前面板快照序列化为规范缩进 JSON 写入复用缓冲区 `out`。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.latest_snapshot.to_canonical_json_into(out)
    }

    /// 将当前面板快照序列化为规范缩进 JSON 字符串。
    ///
    /// # Errors
    /// 当 JSON 序列化失败时返回 [`InspectorError::Serialization`]。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.latest_snapshot.to_canonical_json()
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要并写入复用缓冲区 `out`。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.latest_snapshot.one_click_diagnostic_summary_into(out);
    }

    /// 生成确定性 LF 结尾只读文本诊断摘要字符串。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.latest_snapshot.one_click_diagnostic_summary()
    }
}

/// 独立计算任意两份 Mod 依赖锁补丁快照输入之间的确定性差异报告。
#[must_use]
pub fn diff_mod_dependency_lock_snapshots(
    from: &ModDependencyLockSnapshotInput,
    to: &ModDependencyLockSnapshotInput,
) -> ModDependencyLockVersionDiff {
    let norm_from = normalize_snapshot_input(from);
    let norm_to = normalize_snapshot_input(to);
    compute_version_diff(&norm_from, &norm_to)
}

fn normalize_snapshot_input(
    raw: &ModDependencyLockSnapshotInput,
) -> ModDependencyLockSnapshotInput {
    let mut snap = raw.clone();
    snap.baseline_entries
        .sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
    snap.operations.sort_by(|a, b| a.mod_id.cmp(&b.mod_id));
    snap
}

type ProjectionResult = (
    ModDependencyLockPanelSnapshot,
    BTreeMap<u64, ModDependencyLockSnapshotInput>,
    BTreeMap<String, u64>,
);

fn project_dependency_lock_impl(
    input: &ModDependencyLockPanelInput,
) -> Result<ProjectionResult, InspectorError> {
    let active_recovery_source = input
        .recovery
        .as_ref()
        .map_or(ModDependencyLockRecoverySourceView::PrimaryIntact, |r| {
            r.active_recovery_source
        });
    let active_seq = input
        .active_seq
        .or_else(|| input.recovery.as_ref().and_then(|r| r.active_seq));

    let mut alerts: Vec<ModDependencyLockAlert> = Vec::new();
    let mut normalized_map: BTreeMap<u64, ModDependencyLockSnapshotInput> = BTreeMap::new();
    let mut duplicate_seqs: BTreeSet<u64> = BTreeSet::new();

    let mut raw_snapshots: Vec<ModDependencyLockSnapshotInput> = input
        .snapshots
        .iter()
        .map(normalize_snapshot_input)
        .collect();
    raw_snapshots.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
            .then_with(|| a.payload_blake3_hex.cmp(&b.payload_blake3_hex))
    });

    for snap in raw_snapshots {
        if normalized_map.contains_key(&snap.snapshot_seq) {
            duplicate_seqs.insert(snap.snapshot_seq);
        }
        normalized_map.insert(snap.snapshot_seq, snap);
    }

    for dup_seq in duplicate_seqs {
        alerts.push(make_alert(
            ModDependencyLockAlertKind::DuplicateSnapshotSequence,
            Some(dup_seq),
            format!("seq:{dup_seq}"),
            format!("duplicate snapshot sequence {dup_seq} detected in input"),
        ));
    }

    let mut patch_id_to_seq: BTreeMap<String, u64> = BTreeMap::new();
    let mut duplicate_patch_ids: BTreeSet<String> = BTreeSet::new();
    for (&seq, snap) in &normalized_map {
        if patch_id_to_seq.insert(snap.patch_id.clone(), seq).is_some() {
            duplicate_patch_ids.insert(snap.patch_id.clone());
        }
    }
    for dup_patch in duplicate_patch_ids {
        alerts.push(make_alert(
            ModDependencyLockAlertKind::DuplicatePatchId,
            patch_id_to_seq.get(&dup_patch).copied(),
            format!("patch:{dup_patch}"),
            format!("duplicate patch_id `{dup_patch}` detected across retained snapshots"),
        ));
    }

    match active_recovery_source {
        ModDependencyLockRecoverySourceView::BackupFile => {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::ActiveRecoveredFromBackup,
                active_seq,
                String::from("active_snapshot"),
                String::from("active mod dependency lock patch was recovered from .bak backup"),
            ));
        }
        ModDependencyLockRecoverySourceView::LatestValidHistory => {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::ActiveRecoveredFromHistory,
                active_seq,
                String::from("active_snapshot"),
                String::from(
                    "active mod dependency lock patch fell back to latest valid history snapshot",
                ),
            ));
        }
        ModDependencyLockRecoverySourceView::DegradedToEmpty => {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::ActiveDegradedToEmpty,
                None,
                String::from("active_snapshot"),
                String::from(
                    "active mod dependency lock patch was corrupted with no valid backup or history; degraded to empty",
                ),
            ));
        }
        ModDependencyLockRecoverySourceView::PrimaryIntact
        | ModDependencyLockRecoverySourceView::Empty => {}
    }

    if let Some(seq) = active_seq {
        if !normalized_map.contains_key(&seq) {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::ActiveSequenceNotInHistory,
                Some(seq),
                format!("seq:{seq}"),
                format!("active snapshot sequence {seq} is missing from retained history"),
            ));
        }
    } else if !normalized_map.is_empty()
        && !matches!(
            active_recovery_source,
            ModDependencyLockRecoverySourceView::DegradedToEmpty
        )
    {
        alerts.push(make_alert(
            ModDependencyLockAlertKind::ActiveSnapshotMissing,
            None,
            String::from("active_snapshot"),
            String::from("history contains snapshots but no active sequence is set"),
        ));
    }

    let mut rows: Vec<ModDependencyLockSnapshotRow> = Vec::with_capacity(normalized_map.len());
    let mut verified_snapshot_count = 0_usize;
    let mut tampered_snapshot_count = 0_usize;
    let mut prev_seq: Option<u64> = None;

    for (seq, snap) in &normalized_map {
        if let Some(prev) = prev_seq
            && *seq > prev.saturating_add(1)
        {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::SequenceGapDetected,
                Some(*seq),
                format!("seq:{prev}->{seq}"),
                format!("logical sequence gap detected between {prev} and {seq}"),
            ));
        }
        prev_seq = Some(*seq);

        if snap.is_fully_verified() {
            verified_snapshot_count += 1;
        } else {
            tampered_snapshot_count += 1;
            if !snap.payload_digest_verified {
                alerts.push(make_alert(
                    ModDependencyLockAlertKind::PayloadDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:payload"),
                    format!(
                        "snapshot seq {seq} (`{}`) failed payload_blake3_hex verification",
                        snap.patch_id
                    ),
                ));
            }
            if !snap.content_digest_verified {
                alerts.push(make_alert(
                    ModDependencyLockAlertKind::ContentDigestMismatch,
                    Some(*seq),
                    format!("seq:{seq}:content"),
                    format!(
                        "snapshot seq {seq} (`{}`) failed content_blake3_hex verification",
                        snap.patch_id
                    ),
                ));
            }
        }

        let is_active = active_seq == Some(*seq);
        let row = build_snapshot_row(snap, is_active, &mut alerts);
        rows.push(row);
    }

    sort_snapshot_rows(&mut rows, ModDependencyLockSortOrder::SequenceDesc);

    let mut quarantine_dedup: BTreeMap<(String, String, String), ModDependencyLockQuarantineRow> =
        BTreeMap::new();
    for q in &input.quarantined_files {
        insert_quarantine_row(&mut quarantine_dedup, q);
    }
    let mut removed_temp_file_count = 0_usize;
    let mut cleaned_backup_count = 0_usize;
    let mut restored_history_count = 0_usize;
    if let Some(ref recovery) = input.recovery {
        for q in &recovery.quarantined_files {
            insert_quarantine_row(&mut quarantine_dedup, q);
        }
        removed_temp_file_count = recovery.removed_temp_files.len();
        cleaned_backup_count = recovery.cleaned_backups.len();
        restored_history_count = recovery.restored_history_sequences.len();
        if removed_temp_file_count > 0 || cleaned_backup_count > 0 {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::TempFilesCleaned,
                active_seq,
                String::from("recovery_cleanup"),
                format!(
                    "cleaned {removed_temp_file_count} stale temp file(s) and {cleaned_backup_count} backup file(s)"
                ),
            ));
        }
    }
    let quarantined_files: Vec<ModDependencyLockQuarantineRow> =
        quarantine_dedup.into_values().collect();
    for q in &quarantined_files {
        alerts.push(make_alert(
            ModDependencyLockAlertKind::QuarantinedCorruptedFile,
            None,
            q.original_path.clone(),
            format!("quarantined [{}]: {}", q.error_code, q.reason),
        ));
    }

    let version_diff = match (input.compare_from_seq, input.compare_to_seq) {
        (Some(from_seq), Some(to_seq)) => {
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            Some(compute_version_diff(from, to))
        }
        (Some(from_seq), None) => {
            let to_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied())
                .ok_or_else(|| {
                    InspectorError::Asset(String::from("no target snapshot available for diff"))
                })?;
            let from = normalized_map.get(&from_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_from_seq {from_seq} not found"))
            })?;
            let to = &normalized_map[&to_seq];
            Some(compute_version_diff(from, to))
        }
        (None, Some(to_seq)) => {
            let to = normalized_map.get(&to_seq).ok_or_else(|| {
                InspectorError::Asset(format!("compare_to_seq {to_seq} not found"))
            })?;
            let from = normalized_map
                .range(..to_seq)
                .next_back()
                .map(|(_, s)| s)
                .ok_or_else(|| {
                    InspectorError::Asset(format!(
                        "no preceding snapshot before compare_to_seq {to_seq}"
                    ))
                })?;
            Some(compute_version_diff(from, to))
        }
        (None, None) => {
            let target_seq = active_seq
                .filter(|s| normalized_map.contains_key(s))
                .or_else(|| normalized_map.keys().next_back().copied());
            target_seq.and_then(|to_seq| {
                normalized_map
                    .range(..to_seq)
                    .next_back()
                    .map(|(_, from)| compute_version_diff(from, &normalized_map[&to_seq]))
            })
        }
    };

    if let Some(ref diff) = version_diff {
        if diff.to_overall_risk > diff.from_overall_risk {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::RiskEscalated,
                Some(diff.to_seq),
                format!("{}->{}", diff.from_patch_id, diff.to_patch_id),
                format!(
                    "overall upgrade risk escalated from {} to {} between seq {} and seq {}",
                    diff.from_overall_risk.as_str(),
                    diff.to_overall_risk.as_str(),
                    diff.from_seq,
                    diff.to_seq
                ),
            ));
        }
        if diff.to_verdict > diff.from_verdict {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::VerdictTightened,
                Some(diff.to_seq),
                format!("{}->{}", diff.from_patch_id, diff.to_patch_id),
                format!(
                    "upgrade audit verdict tightened from {} to {} between seq {} and seq {}",
                    diff.from_verdict.as_str(),
                    diff.to_verdict.as_str(),
                    diff.from_seq,
                    diff.to_seq
                ),
            ));
        }
    }

    sort_alerts(&mut alerts);

    let total_snapshot_count = normalized_map.len();
    let oldest_seq = normalized_map.keys().next().copied();
    let latest_seq = normalized_map.keys().next_back().copied();
    let history_utilization_bps = input.max_history_limit.and_then(|limit| {
        if limit == 0 {
            None
        } else {
            let scaled = (total_snapshot_count as u64)
                .saturating_mul(u64::from(MOD_DEPENDENCY_LOCK_PANEL_BPS_SCALE));
            Some(
                (scaled / (limit as u64)).min(u64::from(MOD_DEPENDENCY_LOCK_PANEL_BPS_SCALE))
                    as u32,
            )
        }
    });

    let summary = ModDependencyLockSummary {
        total_snapshot_count,
        displayed_snapshot_count: rows.len(),
        verified_snapshot_count,
        tampered_snapshot_count,
        active_seq,
        latest_seq,
        oldest_seq,
        highest_overall_risk: None,
        strictest_verdict: None,
        total_operation_count: 0,
        total_breaking_count: 0,
        total_blocked_count: 0,
        total_pinned_impacted_count: 0,
        active_recovery_source,
        quarantined_file_count: quarantined_files.len(),
        removed_temp_file_count,
        cleaned_backup_count,
        restored_history_count,
        max_history_limit: input.max_history_limit,
        history_utilization_bps,
        health_score_permille: 1000,
        health_status: ModDependencyLockHealthStatus::Healthy,
        total_alert_count: alerts.len(),
        severity_counts: BTreeMap::new(),
        alert_kind_counts: BTreeMap::new(),
        risk_level_counts: BTreeMap::new(),
        op_kind_counts: BTreeMap::new(),
        highest_severity: None,
        one_line_summary: String::new(),
    };

    let mut snapshot = ModDependencyLockPanelSnapshot {
        schema_version: MOD_DEPENDENCY_LOCK_PANEL_SCHEMA_VERSION,
        active_seq,
        active_recovery_source,
        filter: ModDependencyLockFilter::default(),
        snapshots: rows,
        version_diff,
        quarantined_files,
        alerts,
        summary,
        state_hash_blake3: String::new(),
    };
    snapshot.recompute_summary_and_digest();

    Ok((snapshot, normalized_map, patch_id_to_seq))
}

fn build_snapshot_row(
    snap: &ModDependencyLockSnapshotInput,
    is_active: bool,
    alerts: &mut Vec<ModDependencyLockAlert>,
) -> ModDependencyLockSnapshotRow {
    let baseline_map: BTreeMap<&str, &ModDependencyLockBaselineEntryInput> = snap
        .baseline_entries
        .iter()
        .map(|entry| (entry.mod_id.as_str(), entry))
        .collect();
    let op_kind_by_mod: BTreeMap<&str, ModDependencyPatchOpKindView> = snap
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op.op_kind))
        .collect();

    let baseline_rows: Vec<ModDependencyLockBaselineRow> = snap
        .baseline_entries
        .iter()
        .map(|entry| ModDependencyLockBaselineRow {
            mod_id: entry.mod_id.clone(),
            version: entry.version.clone(),
            artifact_blake3_hex: entry.artifact_blake3_hex.clone(),
            pinned: entry.pinned,
            required_by: entry.required_by.iter().cloned().collect(),
            impacted_by_op: op_kind_by_mod.get(entry.mod_id.as_str()).copied(),
        })
        .collect();

    let mut operation_rows: Vec<ModDependencyLockOpRow> = Vec::with_capacity(snap.operations.len());
    let mut computed_compat = 0_u32;
    let mut computed_minor = 0_u32;
    let mut computed_breaking = 0_u32;
    let mut computed_blocked = 0_u32;
    let mut computed_max_risk = ModDependencyRiskLevelView::Compatible;

    for op in &snap.operations {
        if op.risk_level > computed_max_risk {
            computed_max_risk = op.risk_level;
        }
        match op.risk_level {
            ModDependencyRiskLevelView::Compatible => computed_compat += 1,
            ModDependencyRiskLevelView::MinorUpgrade => computed_minor += 1,
            ModDependencyRiskLevelView::BreakingRisk => computed_breaking += 1,
            ModDependencyRiskLevelView::Blocked => computed_blocked += 1,
        }

        let base_entry = baseline_map.get(op.mod_id.as_str()).copied();
        let targets_pinned_mod =
            base_entry.is_some_and(|entry| entry.pinned && op.op_kind.mutates_pinned_target());
        let impacted_dependents: Vec<String> = base_entry
            .map(|entry| entry.required_by.iter().cloned().collect())
            .unwrap_or_default();

        let subject = format!("{}:{}", snap.patch_id, op.mod_id);
        match op.risk_level {
            ModDependencyRiskLevelView::Blocked => {
                alerts.push(make_alert(
                    ModDependencyLockAlertKind::BlockedOperationDetected,
                    Some(snap.snapshot_seq),
                    subject.clone(),
                    format!(
                        "blocked {} operation on mod `{}`: {}",
                        op.op_kind.as_str(),
                        op.mod_id,
                        op.rationale
                    ),
                ));
            }
            ModDependencyRiskLevelView::BreakingRisk => {
                alerts.push(make_alert(
                    ModDependencyLockAlertKind::BreakingUpgradeRisk,
                    Some(snap.snapshot_seq),
                    subject.clone(),
                    format!(
                        "breaking {} operation on mod `{}` ({} -> {}): {}",
                        op.op_kind.as_str(),
                        op.mod_id,
                        op.from_version.as_deref().unwrap_or("none"),
                        op.to_version.as_deref().unwrap_or("none"),
                        op.rationale
                    ),
                ));
            }
            ModDependencyRiskLevelView::MinorUpgrade => {
                alerts.push(make_alert(
                    ModDependencyLockAlertKind::MinorUpgradeWarning,
                    Some(snap.snapshot_seq),
                    subject.clone(),
                    format!(
                        "minor upgrade on mod `{}` ({} -> {}): {}",
                        op.mod_id,
                        op.from_version.as_deref().unwrap_or("none"),
                        op.to_version.as_deref().unwrap_or("none"),
                        op.rationale
                    ),
                ));
            }
            ModDependencyRiskLevelView::Compatible => {}
        }

        if targets_pinned_mod {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::PinnedModModified,
                Some(snap.snapshot_seq),
                subject.clone(),
                format!(
                    "operation `{}` targets pinned baseline mod `{}`",
                    op.op_kind.as_str(),
                    op.mod_id
                ),
            ));
        }

        let is_disruptive = op.risk_level.is_high_risk()
            || matches!(
                op.op_kind,
                ModDependencyPatchOpKindView::Remove | ModDependencyPatchOpKindView::Downgrade
            );
        if is_disruptive && !impacted_dependents.is_empty() {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::DependentModImpacted,
                Some(snap.snapshot_seq),
                subject,
                format!(
                    "disruptive {} on mod `{}` impacts {} dependent mod(s): {}",
                    op.op_kind.as_str(),
                    op.mod_id,
                    impacted_dependents.len(),
                    impacted_dependents.join(", ")
                ),
            ));
        }

        let mut sev = classify_dependency_risk_severity(op.risk_level);
        if targets_pinned_mod && sev < ModDependencyLockSeverity::Error {
            sev = ModDependencyLockSeverity::Error;
        }

        operation_rows.push(ModDependencyLockOpRow {
            mod_id: op.mod_id.clone(),
            op_kind: op.op_kind,
            from_version: op.from_version.clone(),
            to_version: op.to_version.clone(),
            from_artifact_blake3_hex: op.from_artifact_blake3_hex.clone(),
            to_artifact_blake3_hex: op.to_artifact_blake3_hex.clone(),
            risk_level: op.risk_level,
            severity: sev,
            rationale: op.rationale.clone(),
            targets_pinned_mod,
            impacted_dependents,
        });
    }

    let audit = &snap.upgrade_audit;
    let counts_match = audit.compatible_count == computed_compat
        && audit.minor_upgrade_count == computed_minor
        && audit.breaking_risk_count == computed_breaking
        && audit.blocked_count == computed_blocked;
    let max_risk_matches = audit.overall_risk == computed_max_risk;
    let blocked_policy_ok = audit.overall_risk != ModDependencyRiskLevelView::Blocked
        || audit.verdict == ModDependencyUpgradeVerdictView::Reject;
    let breaking_policy_ok = audit.overall_risk != ModDependencyRiskLevelView::BreakingRisk
        || audit.verdict != ModDependencyUpgradeVerdictView::Approve;
    let audit_policy_consistent =
        counts_match && max_risk_matches && blocked_policy_ok && breaking_policy_ok;

    if !audit_policy_consistent {
        alerts.push(make_alert(
            ModDependencyLockAlertKind::AuditPolicyViolation,
            Some(snap.snapshot_seq),
            format!("patch:{}:audit", snap.patch_id),
            format!(
                "upgrade audit in seq {} (`{}`) violates risk count or verdict safety policy",
                snap.snapshot_seq, snap.patch_id
            ),
        ));
    }

    match audit.verdict {
        ModDependencyUpgradeVerdictView::Reject => {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::UpgradeRejected,
                Some(snap.snapshot_seq),
                format!("patch:{}", snap.patch_id),
                format!(
                    "patch `{}` rejected by auditor `{}` (overall_risk={})",
                    snap.patch_id,
                    audit.auditor_id,
                    audit.overall_risk.as_str()
                ),
            ));
        }
        ModDependencyUpgradeVerdictView::RequireManualReview => {
            alerts.push(make_alert(
                ModDependencyLockAlertKind::ManualReviewRequired,
                Some(snap.snapshot_seq),
                format!("patch:{}", snap.patch_id),
                format!(
                    "patch `{}` requires manual review by auditor `{}` (overall_risk={})",
                    snap.patch_id,
                    audit.auditor_id,
                    audit.overall_risk.as_str()
                ),
            ));
        }
        ModDependencyUpgradeVerdictView::Approve
        | ModDependencyUpgradeVerdictView::ApproveWithWarnings => {}
    }

    sort_op_rows(&mut operation_rows, ModDependencyLockOpSortOrder::ModIdAsc);

    let mut row = ModDependencyLockSnapshotRow {
        snapshot_seq: snap.snapshot_seq,
        is_active,
        patch_id: snap.patch_id.clone(),
        baseline_lock_version: snap.baseline_lock_version.clone(),
        baseline_lock_blake3_hex: snap.baseline_lock_blake3_hex.clone(),
        baseline_entry_count: 0,
        pinned_baseline_count: 0,
        operation_count: 0,
        compatible_count: 0,
        minor_upgrade_count: 0,
        breaking_risk_count: 0,
        blocked_count: 0,
        pinned_impacted_count: 0,
        overall_risk: audit.overall_risk,
        verdict: audit.verdict,
        is_auto_applicable: audit.verdict.is_auto_applicable(),
        auditor_id: audit.auditor_id.clone(),
        audit_epoch: audit.audit_epoch,
        audit_policy_consistent,
        findings: audit.findings.clone(),
        highest_alert_severity: ModDependencyLockSeverity::Info,
        tags: snap.tags.iter().cloned().collect(),
        metadata: snap.metadata.clone(),
        payload_blake3_hex: snap.payload_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        payload_digest_verified: snap.payload_digest_verified,
        content_digest_verified: snap.content_digest_verified,
        digest_verified: snap.is_fully_verified(),
        baseline_rows,
        operation_rows,
    };
    refresh_snapshot_row_metrics(&mut row);
    row
}

fn refresh_snapshot_row_metrics(row: &mut ModDependencyLockSnapshotRow) {
    row.baseline_entry_count = row.baseline_rows.len();
    row.pinned_baseline_count = row.baseline_rows.iter().filter(|b| b.pinned).count();
    row.operation_count = row.operation_rows.len();

    let mut compat = 0_u32;
    let mut minor = 0_u32;
    let mut breaking = 0_u32;
    let mut blocked = 0_u32;
    let mut pinned_impacted = 0_usize;

    for op in &row.operation_rows {
        match op.risk_level {
            ModDependencyRiskLevelView::Compatible => compat += 1,
            ModDependencyRiskLevelView::MinorUpgrade => minor += 1,
            ModDependencyRiskLevelView::BreakingRisk => breaking += 1,
            ModDependencyRiskLevelView::Blocked => blocked += 1,
        }
        if op.targets_pinned_mod {
            pinned_impacted += 1;
        }
    }

    row.compatible_count = compat;
    row.minor_upgrade_count = minor;
    row.breaking_risk_count = breaking;
    row.blocked_count = blocked;
    row.pinned_impacted_count = pinned_impacted;

    let mut highest = if !row.digest_verified || !row.audit_policy_consistent {
        ModDependencyLockSeverity::Critical
    } else {
        classify_upgrade_verdict_severity(row.verdict)
    };
    for op in &row.operation_rows {
        if op.severity > highest {
            highest = op.severity;
        }
    }
    row.highest_alert_severity = highest;
}

fn compute_version_diff(
    from: &ModDependencyLockSnapshotInput,
    to: &ModDependencyLockSnapshotInput,
) -> ModDependencyLockVersionDiff {
    let from_base: BTreeMap<&str, &ModDependencyLockBaselineEntryInput> = from
        .baseline_entries
        .iter()
        .map(|e| (e.mod_id.as_str(), e))
        .collect();
    let to_base: BTreeMap<&str, &ModDependencyLockBaselineEntryInput> = to
        .baseline_entries
        .iter()
        .map(|e| (e.mod_id.as_str(), e))
        .collect();

    let mut all_base_ids: BTreeSet<&str> = BTreeSet::new();
    all_base_ids.extend(from_base.keys().copied());
    all_base_ids.extend(to_base.keys().copied());

    let mut baseline_diffs = Vec::new();
    for mod_id in all_base_ids {
        match (from_base.get(mod_id), to_base.get(mod_id)) {
            (None, Some(&after)) => {
                baseline_diffs.push(ModDependencyLockBaselineDiffRow {
                    mod_id: after.mod_id.clone(),
                    kind: ModDependencyLockDiffKindView::Added,
                    before_version: None,
                    after_version: Some(after.version.clone()),
                    before_pinned: None,
                    after_pinned: Some(after.pinned),
                    artifact_changed: true,
                });
            }
            (Some(&before), None) => {
                baseline_diffs.push(ModDependencyLockBaselineDiffRow {
                    mod_id: before.mod_id.clone(),
                    kind: ModDependencyLockDiffKindView::Removed,
                    before_version: Some(before.version.clone()),
                    after_version: None,
                    before_pinned: Some(before.pinned),
                    after_pinned: None,
                    artifact_changed: true,
                });
            }
            (Some(&before), Some(&after)) => {
                if before != after {
                    baseline_diffs.push(ModDependencyLockBaselineDiffRow {
                        mod_id: before.mod_id.clone(),
                        kind: ModDependencyLockDiffKindView::Modified,
                        before_version: Some(before.version.clone()),
                        after_version: Some(after.version.clone()),
                        before_pinned: Some(before.pinned),
                        after_pinned: Some(after.pinned),
                        artifact_changed: before.artifact_blake3_hex != after.artifact_blake3_hex,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let from_ops: BTreeMap<&str, &ModDependencyLockPatchOpInput> = from
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let to_ops: BTreeMap<&str, &ModDependencyLockPatchOpInput> = to
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_op_ids: BTreeSet<&str> = BTreeSet::new();
    all_op_ids.extend(from_ops.keys().copied());
    all_op_ids.extend(to_ops.keys().copied());

    let mut added_op_count = 0_usize;
    let mut removed_op_count = 0_usize;
    let mut modified_op_count = 0_usize;
    let mut unchanged_op_count = 0_usize;
    let mut escalated_risk_count = 0_usize;
    let mut de_escalated_risk_count = 0_usize;
    let mut operation_diffs = Vec::new();
    let mut risk_transitions = Vec::new();

    for mod_id in all_op_ids {
        match (from_ops.get(mod_id), to_ops.get(mod_id)) {
            (None, Some(&after)) => {
                added_op_count += 1;
                let risk_escalated = after.risk_level > ModDependencyRiskLevelView::Compatible;
                operation_diffs.push(ModDependencyLockOpDiffRow {
                    mod_id: after.mod_id.clone(),
                    kind: ModDependencyLockDiffKindView::Added,
                    before_op_kind: None,
                    after_op_kind: Some(after.op_kind),
                    before_to_version: None,
                    after_to_version: after.to_version.clone(),
                    before_risk: None,
                    after_risk: Some(after.risk_level),
                    risk_escalated,
                });
                if risk_escalated {
                    escalated_risk_count += 1;
                    risk_transitions.push(ModDependencyLockRiskTransitionRow {
                        subject: after.mod_id.clone(),
                        transition: ModDependencyLockRiskTransitionKind::Escalated,
                        before_risk: None,
                        after_risk: Some(after.risk_level),
                    });
                }
            }
            (Some(&before), None) => {
                removed_op_count += 1;
                operation_diffs.push(ModDependencyLockOpDiffRow {
                    mod_id: before.mod_id.clone(),
                    kind: ModDependencyLockDiffKindView::Removed,
                    before_op_kind: Some(before.op_kind),
                    after_op_kind: None,
                    before_to_version: before.to_version.clone(),
                    after_to_version: None,
                    before_risk: Some(before.risk_level),
                    after_risk: None,
                    risk_escalated: false,
                });
                if before.risk_level > ModDependencyRiskLevelView::Compatible {
                    de_escalated_risk_count += 1;
                    risk_transitions.push(ModDependencyLockRiskTransitionRow {
                        subject: before.mod_id.clone(),
                        transition: ModDependencyLockRiskTransitionKind::DeEscalated,
                        before_risk: Some(before.risk_level),
                        after_risk: None,
                    });
                }
            }
            (Some(&before), Some(&after)) => {
                if before == after {
                    unchanged_op_count += 1;
                } else {
                    modified_op_count += 1;
                    let risk_escalated = after.risk_level > before.risk_level;
                    operation_diffs.push(ModDependencyLockOpDiffRow {
                        mod_id: before.mod_id.clone(),
                        kind: ModDependencyLockDiffKindView::Modified,
                        before_op_kind: Some(before.op_kind),
                        after_op_kind: Some(after.op_kind),
                        before_to_version: before.to_version.clone(),
                        after_to_version: after.to_version.clone(),
                        before_risk: Some(before.risk_level),
                        after_risk: Some(after.risk_level),
                        risk_escalated,
                    });
                    if after.risk_level > before.risk_level {
                        escalated_risk_count += 1;
                        risk_transitions.push(ModDependencyLockRiskTransitionRow {
                            subject: before.mod_id.clone(),
                            transition: ModDependencyLockRiskTransitionKind::Escalated,
                            before_risk: Some(before.risk_level),
                            after_risk: Some(after.risk_level),
                        });
                    } else if after.risk_level < before.risk_level {
                        de_escalated_risk_count += 1;
                        risk_transitions.push(ModDependencyLockRiskTransitionRow {
                            subject: before.mod_id.clone(),
                            transition: ModDependencyLockRiskTransitionKind::DeEscalated,
                            before_risk: Some(before.risk_level),
                            after_risk: Some(after.risk_level),
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }

    risk_transitions.sort_by(|a, b| a.subject.cmp(&b.subject));

    let from_overall_risk = from.upgrade_audit.overall_risk;
    let to_overall_risk = to.upgrade_audit.overall_risk;
    let from_verdict = from.upgrade_audit.verdict;
    let to_verdict = to.upgrade_audit.verdict;

    let mut diff = ModDependencyLockVersionDiff {
        from_seq: from.snapshot_seq,
        to_seq: to.snapshot_seq,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        from_payload_blake3_hex: from.payload_blake3_hex.clone(),
        to_payload_blake3_hex: to.payload_blake3_hex.clone(),
        from_overall_risk,
        to_overall_risk,
        from_verdict,
        to_verdict,
        risk_changed: from_overall_risk != to_overall_risk,
        verdict_changed: from_verdict != to_verdict,
        added_op_count,
        removed_op_count,
        modified_op_count,
        unchanged_op_count,
        escalated_risk_count,
        de_escalated_risk_count,
        baseline_diffs,
        operation_diffs,
        risk_transitions,
        diff_blake3_hex: String::new(),
    };
    diff.diff_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn insert_quarantine_row(
    map: &mut BTreeMap<(String, String, String), ModDependencyLockQuarantineRow>,
    input: &ModDependencyLockQuarantineInput,
) {
    let key = (
        input.original_path.clone(),
        input.quarantined_path.clone(),
        input.raw_blake3_hex.clone(),
    );
    map.entry(key)
        .or_insert_with(|| ModDependencyLockQuarantineRow {
            original_path: input.original_path.clone(),
            quarantined_path: input.quarantined_path.clone(),
            raw_blake3_hex: input.raw_blake3_hex.clone(),
            error_code: input.error_code.clone(),
            reason: input.reason.clone(),
            severity: classify_dependency_lock_alert_severity(
                ModDependencyLockAlertKind::QuarantinedCorruptedFile,
            ),
        });
}

fn make_alert(
    kind: ModDependencyLockAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    message: String,
) -> ModDependencyLockAlert {
    ModDependencyLockAlert {
        severity: classify_dependency_lock_alert_severity(kind),
        kind,
        snapshot_seq,
        subject,
        message,
    }
}

fn sort_alerts(alerts: &mut [ModDependencyLockAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn sort_snapshot_rows(
    rows: &mut [ModDependencyLockSnapshotRow],
    sort_order: ModDependencyLockSortOrder,
) {
    rows.sort_by(|a, b| match sort_order {
        ModDependencyLockSortOrder::SequenceDesc => b.snapshot_seq.cmp(&a.snapshot_seq),
        ModDependencyLockSortOrder::SequenceAsc => a.snapshot_seq.cmp(&b.snapshot_seq),
        ModDependencyLockSortOrder::RiskDesc => b
            .overall_risk
            .cmp(&a.overall_risk)
            .then_with(|| b.verdict.cmp(&a.verdict))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        ModDependencyLockSortOrder::RiskAsc => a
            .overall_risk
            .cmp(&b.overall_risk)
            .then_with(|| a.verdict.cmp(&b.verdict))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        ModDependencyLockSortOrder::VerdictStrictnessDesc => b
            .verdict
            .cmp(&a.verdict)
            .then_with(|| b.overall_risk.cmp(&a.overall_risk))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        ModDependencyLockSortOrder::OperationCountDesc => b
            .operation_count
            .cmp(&a.operation_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq)),
        ModDependencyLockSortOrder::BreakingCountDesc => {
            let a_high = a.breaking_risk_count.saturating_add(a.blocked_count);
            let b_high = b.breaking_risk_count.saturating_add(b.blocked_count);
            b_high
                .cmp(&a_high)
                .then_with(|| b.blocked_count.cmp(&a.blocked_count))
                .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
        }
    });
}

fn sort_op_rows(rows: &mut [ModDependencyLockOpRow], sort_order: ModDependencyLockOpSortOrder) {
    rows.sort_by(|a, b| match sort_order {
        ModDependencyLockOpSortOrder::ModIdAsc => a.mod_id.cmp(&b.mod_id),
        ModDependencyLockOpSortOrder::RiskDesc => b
            .risk_level
            .cmp(&a.risk_level)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
        ModDependencyLockOpSortOrder::OpKindAsc => a
            .op_kind
            .cmp(&b.op_kind)
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
    });
}

fn normalize_opt_lower(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

fn compute_version_diff_digest_hex(diff: &ModDependencyLockVersionDiff) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(MOD_DEPENDENCY_LOCK_DIFF_DIGEST_DOMAIN);
    write_version_diff_body_bytes(&mut buf, diff);
    encode_lower_hex(blake3::hash(&buf).as_bytes())
}

fn write_version_diff_bytes(out: &mut Vec<u8>, diff: &ModDependencyLockVersionDiff) {
    write_version_diff_body_bytes(out, diff);
    write_str(out, &diff.diff_blake3_hex);
}

fn write_version_diff_body_bytes(out: &mut Vec<u8>, diff: &ModDependencyLockVersionDiff) {
    write_u64(out, diff.from_seq);
    write_u64(out, diff.to_seq);
    write_str(out, &diff.from_patch_id);
    write_str(out, &diff.to_patch_id);
    write_str(out, &diff.from_payload_blake3_hex);
    write_str(out, &diff.to_payload_blake3_hex);
    out.push(diff.from_overall_risk.rank());
    out.push(diff.to_overall_risk.rank());
    out.push(diff.from_verdict.rank());
    out.push(diff.to_verdict.rank());
    out.push(u8::from(diff.risk_changed));
    out.push(u8::from(diff.verdict_changed));
    write_usize(out, diff.added_op_count);
    write_usize(out, diff.removed_op_count);
    write_usize(out, diff.modified_op_count);
    write_usize(out, diff.unchanged_op_count);
    write_usize(out, diff.escalated_risk_count);
    write_usize(out, diff.de_escalated_risk_count);

    write_usize(out, diff.baseline_diffs.len());
    for item in &diff.baseline_diffs {
        write_str(out, &item.mod_id);
        out.push(item.kind.rank());
        write_opt_str(out, item.before_version.as_deref());
        write_opt_str(out, item.after_version.as_deref());
        write_opt_u8(out, item.before_pinned.map(u8::from));
        write_opt_u8(out, item.after_pinned.map(u8::from));
        out.push(u8::from(item.artifact_changed));
    }

    write_usize(out, diff.operation_diffs.len());
    for item in &diff.operation_diffs {
        write_str(out, &item.mod_id);
        out.push(item.kind.rank());
        write_opt_u8(
            out,
            item.before_op_kind.map(ModDependencyPatchOpKindView::rank),
        );
        write_opt_u8(
            out,
            item.after_op_kind.map(ModDependencyPatchOpKindView::rank),
        );
        write_opt_str(out, item.before_to_version.as_deref());
        write_opt_str(out, item.after_to_version.as_deref());
        write_opt_u8(out, item.before_risk.map(ModDependencyRiskLevelView::rank));
        write_opt_u8(out, item.after_risk.map(ModDependencyRiskLevelView::rank));
        out.push(u8::from(item.risk_escalated));
    }

    write_usize(out, diff.risk_transitions.len());
    for tr in &diff.risk_transitions {
        write_str(out, &tr.subject);
        out.push(tr.transition.rank());
        write_opt_u8(out, tr.before_risk.map(ModDependencyRiskLevelView::rank));
        write_opt_u8(out, tr.after_risk.map(ModDependencyRiskLevelView::rank));
    }
}

fn write_snapshot_row_bytes(out: &mut Vec<u8>, row: &ModDependencyLockSnapshotRow) {
    write_u64(out, row.snapshot_seq);
    out.push(u8::from(row.is_active));
    write_str(out, &row.patch_id);
    write_str(out, &row.baseline_lock_version);
    write_str(out, &row.baseline_lock_blake3_hex);
    write_usize(out, row.baseline_entry_count);
    write_usize(out, row.pinned_baseline_count);
    write_usize(out, row.operation_count);
    write_u32(out, row.compatible_count);
    write_u32(out, row.minor_upgrade_count);
    write_u32(out, row.breaking_risk_count);
    write_u32(out, row.blocked_count);
    write_usize(out, row.pinned_impacted_count);
    out.push(row.overall_risk.rank());
    out.push(row.verdict.rank());
    out.push(u8::from(row.is_auto_applicable));
    write_str(out, &row.auditor_id);
    write_u64(out, row.audit_epoch);
    out.push(u8::from(row.audit_policy_consistent));
    write_str_slice(out, &row.findings);
    out.push(row.highest_alert_severity.rank());
    write_str_slice(out, &row.tags);
    write_usize(out, row.metadata.len());
    for (k, v) in &row.metadata {
        write_str(out, k);
        write_str(out, v);
    }
    write_str(out, &row.payload_blake3_hex);
    write_str(out, &row.content_blake3_hex);
    out.push(u8::from(row.payload_digest_verified));
    out.push(u8::from(row.content_digest_verified));
    out.push(u8::from(row.digest_verified));

    write_usize(out, row.baseline_rows.len());
    for b in &row.baseline_rows {
        write_str(out, &b.mod_id);
        write_str(out, &b.version);
        write_str(out, &b.artifact_blake3_hex);
        out.push(u8::from(b.pinned));
        write_str_slice(out, &b.required_by);
        write_opt_u8(
            out,
            b.impacted_by_op.map(ModDependencyPatchOpKindView::rank),
        );
    }

    write_usize(out, row.operation_rows.len());
    for op in &row.operation_rows {
        write_str(out, &op.mod_id);
        out.push(op.op_kind.rank());
        write_opt_str(out, op.from_version.as_deref());
        write_opt_str(out, op.to_version.as_deref());
        write_opt_str(out, op.from_artifact_blake3_hex.as_deref());
        write_opt_str(out, op.to_artifact_blake3_hex.as_deref());
        out.push(op.risk_level.rank());
        out.push(op.severity.rank());
        write_str(out, &op.rationale);
        out.push(u8::from(op.targets_pinned_mod));
        write_str_slice(out, &op.impacted_dependents);
    }
}

fn write_filter_bytes(out: &mut Vec<u8>, filter: &ModDependencyLockFilter) {
    write_opt_str(out, filter.mod_id_filter.as_deref());
    write_opt_str(out, filter.patch_id_filter.as_deref());
    write_opt_u8(
        out,
        filter
            .op_kind_filter
            .map(ModDependencyPatchOpKindView::rank),
    );
    write_opt_u8(
        out,
        filter.min_risk_level.map(ModDependencyRiskLevelView::rank),
    );
    write_opt_u8(
        out,
        filter
            .verdict_filter
            .map(ModDependencyUpgradeVerdictView::rank),
    );
    write_opt_u8(
        out,
        filter
            .min_alert_severity
            .map(ModDependencyLockSeverity::rank),
    );
    write_opt_u8(
        out,
        filter
            .alert_kind_filter
            .map(ModDependencyLockAlertKind::rank),
    );
    out.push(u8::from(filter.only_active));
    out.push(u8::from(filter.only_tampered));
    out.push(u8::from(filter.only_breaking_or_blocked));
    out.push(u8::from(filter.only_pinned_impacted));
    out.push(u8::from(filter.only_quarantined));
    write_opt_str(out, filter.search_query.as_deref());
    out.push(filter.sort_order.rank());
    out.push(filter.op_sort_order.rank());
}

fn write_summary_bytes(out: &mut Vec<u8>, summary: &ModDependencyLockSummary) {
    write_usize(out, summary.total_snapshot_count);
    write_usize(out, summary.displayed_snapshot_count);
    write_usize(out, summary.verified_snapshot_count);
    write_usize(out, summary.tampered_snapshot_count);
    write_opt_u64(out, summary.active_seq);
    write_opt_u64(out, summary.latest_seq);
    write_opt_u64(out, summary.oldest_seq);
    write_opt_u8(
        out,
        summary
            .highest_overall_risk
            .map(ModDependencyRiskLevelView::rank),
    );
    write_opt_u8(
        out,
        summary
            .strictest_verdict
            .map(ModDependencyUpgradeVerdictView::rank),
    );
    write_usize(out, summary.total_operation_count);
    write_u32(out, summary.total_breaking_count);
    write_u32(out, summary.total_blocked_count);
    write_usize(out, summary.total_pinned_impacted_count);
    out.push(summary.active_recovery_source.rank());
    write_usize(out, summary.quarantined_file_count);
    write_usize(out, summary.removed_temp_file_count);
    write_usize(out, summary.cleaned_backup_count);
    write_usize(out, summary.restored_history_count);
    write_opt_usize(out, summary.max_history_limit);
    write_opt_u32(out, summary.history_utilization_bps);
    write_u32(out, summary.health_score_permille);
    out.push(summary.health_status.rank());
    write_usize(out, summary.total_alert_count);
    write_str_usize_map(out, &summary.severity_counts);
    write_str_usize_map(out, &summary.alert_kind_counts);
    write_str_usize_map(out, &summary.risk_level_counts);
    write_str_usize_map(out, &summary.op_kind_counts);
    write_opt_u8(
        out,
        summary
            .highest_severity
            .map(ModDependencyLockSeverity::rank),
    );
    write_str(out, &summary.one_line_summary);
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn write_usize(out: &mut Vec<u8>, v: usize) {
    write_u64(out, v as u64);
}

fn write_opt_u8(out: &mut Vec<u8>, v: Option<u8>) {
    match v {
        Some(val) => {
            out.push(1);
            out.push(val);
        }
        None => out.push(0),
    }
}

fn write_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u32(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(val) => {
            out.push(1);
            write_u64(out, val);
        }
        None => out.push(0),
    }
}

fn write_opt_usize(out: &mut Vec<u8>, v: Option<usize>) {
    match v {
        Some(val) => {
            out.push(1);
            write_usize(out, val);
        }
        None => out.push(0),
    }
}

fn write_str(out: &mut Vec<u8>, s: &str) {
    write_usize(out, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn write_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(val) => {
            out.push(1);
            write_str(out, val);
        }
        None => out.push(0),
    }
}

fn write_str_slice(out: &mut Vec<u8>, items: &[String]) {
    write_usize(out, items.len());
    for item in items {
        write_str(out, item);
    }
}

fn write_str_usize_map(out: &mut Vec<u8>, map: &BTreeMap<String, usize>) {
    write_usize(out, map.len());
    for (k, v) in map {
        write_str(out, k);
        write_usize(out, *v);
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModDependencyPatchOpKind> for ModDependencyPatchOpKindView {
    fn from(value: unbound_engine_persist::ModDependencyPatchOpKind) -> Self {
        match value {
            unbound_engine_persist::ModDependencyPatchOpKind::Add => Self::Add,
            unbound_engine_persist::ModDependencyPatchOpKind::Upgrade => Self::Upgrade,
            unbound_engine_persist::ModDependencyPatchOpKind::Downgrade => Self::Downgrade,
            unbound_engine_persist::ModDependencyPatchOpKind::Pin => Self::Pin,
            unbound_engine_persist::ModDependencyPatchOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModDependencyRiskLevel> for ModDependencyRiskLevelView {
    fn from(value: unbound_engine_persist::ModDependencyRiskLevel) -> Self {
        match value {
            unbound_engine_persist::ModDependencyRiskLevel::Compatible => Self::Compatible,
            unbound_engine_persist::ModDependencyRiskLevel::MinorUpgrade => Self::MinorUpgrade,
            unbound_engine_persist::ModDependencyRiskLevel::BreakingRisk => Self::BreakingRisk,
            unbound_engine_persist::ModDependencyRiskLevel::Blocked => Self::Blocked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModDependencyUpgradeVerdict> for ModDependencyUpgradeVerdictView {
    fn from(value: unbound_engine_persist::ModDependencyUpgradeVerdict) -> Self {
        match value {
            unbound_engine_persist::ModDependencyUpgradeVerdict::Approve => Self::Approve,
            unbound_engine_persist::ModDependencyUpgradeVerdict::ApproveWithWarnings => {
                Self::ApproveWithWarnings
            }
            unbound_engine_persist::ModDependencyUpgradeVerdict::RequireManualReview => {
                Self::RequireManualReview
            }
            unbound_engine_persist::ModDependencyUpgradeVerdict::Reject => Self::Reject,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModDependencyLockPatchDiffKind>
    for ModDependencyLockDiffKindView
{
    fn from(value: unbound_engine_persist::ModDependencyLockPatchDiffKind) -> Self {
        match value {
            unbound_engine_persist::ModDependencyLockPatchDiffKind::Added => Self::Added,
            unbound_engine_persist::ModDependencyLockPatchDiffKind::Removed => Self::Removed,
            unbound_engine_persist::ModDependencyLockPatchDiffKind::Modified => Self::Modified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<unbound_engine_persist::ModDependencyLockPatchRecoverySource>
    for ModDependencyLockRecoverySourceView
{
    fn from(value: unbound_engine_persist::ModDependencyLockPatchRecoverySource) -> Self {
        match value {
            unbound_engine_persist::ModDependencyLockPatchRecoverySource::PrimaryIntact => {
                Self::PrimaryIntact
            }
            unbound_engine_persist::ModDependencyLockPatchRecoverySource::Empty => Self::Empty,
            unbound_engine_persist::ModDependencyLockPatchRecoverySource::BackupFile => {
                Self::BackupFile
            }
            unbound_engine_persist::ModDependencyLockPatchRecoverySource::LatestValidHistory => {
                Self::LatestValidHistory
            }
            unbound_engine_persist::ModDependencyLockPatchRecoverySource::DegradedToEmpty => {
                Self::DegradedToEmpty
            }
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyLockEntry> for ModDependencyLockBaselineEntryInput {
    fn from(value: &unbound_engine_persist::ModDependencyLockEntry) -> Self {
        Self {
            mod_id: value.mod_id.clone(),
            version: value.version.clone(),
            artifact_blake3_hex: value.artifact_blake3_hex.clone(),
            pinned: value.pinned,
            required_by: value.required_by.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyPatchOperation> for ModDependencyLockPatchOpInput {
    fn from(value: &unbound_engine_persist::ModDependencyPatchOperation) -> Self {
        Self {
            mod_id: value.mod_id.clone(),
            op_kind: value.op_kind.into(),
            from_version: value.from_version.clone(),
            to_version: value.to_version.clone(),
            from_artifact_blake3_hex: value.from_artifact_blake3_hex.clone(),
            to_artifact_blake3_hex: value.to_artifact_blake3_hex.clone(),
            risk_level: value.risk_level.into(),
            rationale: value.rationale.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyUpgradeAudit> for ModDependencyUpgradeAuditInput {
    fn from(value: &unbound_engine_persist::ModDependencyUpgradeAudit) -> Self {
        Self {
            auditor_id: value.auditor_id.clone(),
            audit_epoch: value.audit_epoch,
            overall_risk: value.overall_risk.into(),
            verdict: value.verdict.into(),
            compatible_count: value.compatible_count,
            minor_upgrade_count: value.minor_upgrade_count,
            breaking_risk_count: value.breaking_risk_count,
            blocked_count: value.blocked_count,
            findings: value.findings.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyLockPatchSnapshot>
    for ModDependencyLockSnapshotInput
{
    fn from(value: &unbound_engine_persist::ModDependencyLockPatchSnapshot) -> Self {
        let payload_digest_verified =
            value.compute_payload_blake3_hex() == value.payload_blake3_hex;
        let content_digest_verified =
            value.compute_content_blake3_hex() == value.content_blake3_hex;
        Self {
            snapshot_seq: value.snapshot_seq,
            patch_id: value.patch_id.clone(),
            baseline_lock_version: value.baseline_lock_version.clone(),
            baseline_lock_blake3_hex: value.baseline_lock_blake3_hex.clone(),
            baseline_entries: value
                .baseline_entries
                .values()
                .map(ModDependencyLockBaselineEntryInput::from)
                .collect(),
            operations: value
                .operations
                .iter()
                .map(ModDependencyLockPatchOpInput::from)
                .collect(),
            upgrade_audit: ModDependencyUpgradeAuditInput::from(&value.upgrade_audit),
            tags: value.tags.clone(),
            metadata: value.metadata.clone(),
            payload_blake3_hex: value.payload_blake3_hex.clone(),
            content_blake3_hex: value.content_blake3_hex.clone(),
            payload_digest_verified,
            content_digest_verified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyLockPatchQuarantineRecord>
    for ModDependencyLockQuarantineInput
{
    fn from(value: &unbound_engine_persist::ModDependencyLockPatchQuarantineRecord) -> Self {
        Self {
            original_path: value.original_path.clone(),
            quarantined_path: value.quarantined_path.clone(),
            raw_blake3_hex: value.raw_blake3_hex.clone(),
            error_code: String::from(value.error_code),
            reason: value.reason.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&unbound_engine_persist::ModDependencyLockPatchRecoveryReport>
    for ModDependencyLockRecoveryInput
{
    fn from(value: &unbound_engine_persist::ModDependencyLockPatchRecoveryReport) -> Self {
        Self {
            active_recovery_source: value.active_recovery_source.into(),
            active_seq: value.active_seq,
            removed_temp_files: value.removed_temp_files.clone(),
            cleaned_backups: value.cleaned_backups.clone(),
            restored_history_sequences: value.restored_history_sequences.clone(),
            quarantined_files: value
                .quarantined_files
                .iter()
                .map(ModDependencyLockQuarantineInput::from)
                .collect(),
            pruned_quarantine_files: value.pruned_quarantine_files.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_base(
        mod_id: &str,
        version: &str,
        pinned: bool,
        required_by: &[&str],
    ) -> ModDependencyLockBaselineEntryInput {
        ModDependencyLockBaselineEntryInput {
            mod_id: String::from(mod_id),
            version: String::from(version),
            artifact_blake3_hex: String::from(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            pinned,
            required_by: required_by.iter().map(|s| String::from(*s)).collect(),
        }
    }

    #[test]
    fn unit_severity_classification_helpers_cover_all_tiers() {
        assert_eq!(
            classify_dependency_lock_alert_severity(
                ModDependencyLockAlertKind::SequenceGapDetected
            ),
            ModDependencyLockSeverity::Info
        );
        assert_eq!(
            classify_dependency_lock_alert_severity(
                ModDependencyLockAlertKind::MinorUpgradeWarning
            ),
            ModDependencyLockSeverity::Warning
        );
        assert_eq!(
            classify_dependency_lock_alert_severity(
                ModDependencyLockAlertKind::BreakingUpgradeRisk
            ),
            ModDependencyLockSeverity::Error
        );
        assert_eq!(
            classify_dependency_lock_alert_severity(
                ModDependencyLockAlertKind::BlockedOperationDetected
            ),
            ModDependencyLockSeverity::Critical
        );
        assert_eq!(
            classify_dependency_lock_recovery_severity(
                ModDependencyLockRecoverySourceView::PrimaryIntact
            ),
            ModDependencyLockSeverity::Info
        );
        assert_eq!(
            classify_dependency_lock_recovery_severity(
                ModDependencyLockRecoverySourceView::BackupFile
            ),
            ModDependencyLockSeverity::Warning
        );
        assert_eq!(
            classify_dependency_lock_recovery_severity(
                ModDependencyLockRecoverySourceView::DegradedToEmpty
            ),
            ModDependencyLockSeverity::Critical
        );
        assert_eq!(
            classify_dependency_risk_severity(ModDependencyRiskLevelView::Compatible),
            ModDependencyLockSeverity::Info
        );
        assert_eq!(
            classify_dependency_risk_severity(ModDependencyRiskLevelView::MinorUpgrade),
            ModDependencyLockSeverity::Warning
        );
        assert_eq!(
            classify_dependency_risk_severity(ModDependencyRiskLevelView::BreakingRisk),
            ModDependencyLockSeverity::Error
        );
        assert_eq!(
            classify_dependency_risk_severity(ModDependencyRiskLevelView::Blocked),
            ModDependencyLockSeverity::Critical
        );
        assert_eq!(
            classify_upgrade_verdict_severity(ModDependencyUpgradeVerdictView::Approve),
            ModDependencyLockSeverity::Info
        );
        assert_eq!(
            classify_upgrade_verdict_severity(ModDependencyUpgradeVerdictView::RequireManualReview),
            ModDependencyLockSeverity::Warning
        );
        assert_eq!(
            classify_upgrade_verdict_severity(ModDependencyUpgradeVerdictView::Reject),
            ModDependencyLockSeverity::Error
        );
    }

    #[test]
    fn unit_diff_detects_risk_escalation_and_verdict_tightening() {
        let base_a = sample_base("core.physics", "1.0.0", false, &["gameplay.combat"]);

        let snap_1 = ModDependencyLockSnapshotInput {
            snapshot_seq: 1,
            patch_id: String::from("patch-001"),
            baseline_lock_version: String::from("1.0.0"),
            baseline_lock_blake3_hex: String::from(
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
            baseline_entries: vec![base_a.clone()],
            operations: vec![ModDependencyLockPatchOpInput {
                mod_id: String::from("core.physics"),
                op_kind: ModDependencyPatchOpKindView::Upgrade,
                from_version: Some(String::from("1.0.0")),
                to_version: Some(String::from("1.0.1")),
                from_artifact_blake3_hex: Some(base_a.artifact_blake3_hex.clone()),
                to_artifact_blake3_hex: Some(String::from(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                )),
                risk_level: ModDependencyRiskLevelView::Compatible,
                rationale: String::from("bugfix patch"),
            }],
            upgrade_audit: ModDependencyUpgradeAuditInput {
                auditor_id: String::from("audit.bot"),
                audit_epoch: 1,
                overall_risk: ModDependencyRiskLevelView::Compatible,
                verdict: ModDependencyUpgradeVerdictView::Approve,
                compatible_count: 1,
                minor_upgrade_count: 0,
                breaking_risk_count: 0,
                blocked_count: 0,
                findings: Vec::new(),
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: String::from("payload_1"),
            content_blake3_hex: String::from("content_1"),
            payload_digest_verified: true,
            content_digest_verified: true,
        };

        let snap_2 = ModDependencyLockSnapshotInput {
            snapshot_seq: 2,
            patch_id: String::from("patch-002"),
            baseline_lock_version: String::from("1.0.0"),
            baseline_lock_blake3_hex: String::from(
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
            baseline_entries: vec![base_a.clone()],
            operations: vec![ModDependencyLockPatchOpInput {
                mod_id: String::from("core.physics"),
                op_kind: ModDependencyPatchOpKindView::Upgrade,
                from_version: Some(String::from("1.0.0")),
                to_version: Some(String::from("2.0.0")),
                from_artifact_blake3_hex: Some(base_a.artifact_blake3_hex),
                to_artifact_blake3_hex: Some(String::from(
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                )),
                risk_level: ModDependencyRiskLevelView::BreakingRisk,
                rationale: String::from("major abi break"),
            }],
            upgrade_audit: ModDependencyUpgradeAuditInput {
                auditor_id: String::from("audit.bot"),
                audit_epoch: 2,
                overall_risk: ModDependencyRiskLevelView::BreakingRisk,
                verdict: ModDependencyUpgradeVerdictView::RequireManualReview,
                compatible_count: 0,
                minor_upgrade_count: 0,
                breaking_risk_count: 1,
                blocked_count: 0,
                findings: vec![String::from("requires review")],
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: String::from("payload_2"),
            content_blake3_hex: String::from("content_2"),
            payload_digest_verified: true,
            content_digest_verified: true,
        };

        let diff = diff_mod_dependency_lock_snapshots(&snap_1, &snap_2);
        assert!(diff.risk_changed);
        assert!(diff.verdict_changed);
        assert_eq!(diff.modified_op_count, 1);
        assert_eq!(diff.escalated_risk_count, 1);
        assert_eq!(diff.de_escalated_risk_count, 0);
        assert_eq!(diff.diff_blake3_hex.len(), 64);
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn unit_persist_store_readonly_bridge_projects_verified_snapshots() {
        use std::path::PathBuf;
        use unbound_engine_persist::{
            ModDependencyLockEntry, ModDependencyLockPatchSnapshot, ModDependencyLockPatchStore,
            ModDependencyLockPatchStoreConfig, ModDependencyPatchOpKind,
            ModDependencyPatchOperation, ModDependencyRiskLevel, ModDependencyUpgradeAudit,
            ModDependencyUpgradeVerdict,
        };

        let hex64 = |ch: char| -> String { std::iter::repeat_n(ch, 64).collect() };
        let unique_dir: PathBuf = std::env::temp_dir().join(format!(
            "unbound_mod_dep_lock_panel_ut_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&unique_dir);
        let cfg = ModDependencyLockPatchStoreConfig {
            max_history: 8,
            max_quarantine_files: 4,
        };
        let store = ModDependencyLockPatchStore::with_config(&unique_dir, cfg).expect("open store");
        let snap1 = ModDependencyLockPatchSnapshot::new(
            1,
            "patch-ut-1",
            "1.0.0",
            hex64('a'),
            vec![ModDependencyLockEntry {
                mod_id: "core.math".to_owned(),
                version: "1.0.0".to_owned(),
                artifact_blake3_hex: hex64('b'),
                pinned: false,
                required_by: BTreeSet::new(),
            }],
            vec![ModDependencyPatchOperation {
                mod_id: "core.math".to_owned(),
                op_kind: ModDependencyPatchOpKind::Upgrade,
                from_version: Some("1.0.0".to_owned()),
                to_version: Some("1.0.1".to_owned()),
                from_artifact_blake3_hex: Some(hex64('b')),
                to_artifact_blake3_hex: Some(hex64('c')),
                risk_level: ModDependencyRiskLevel::Compatible,
                rationale: "bugfix".to_owned(),
            }],
            ModDependencyUpgradeAudit {
                auditor_id: "ci-audit".to_owned(),
                audit_epoch: 100,
                overall_risk: ModDependencyRiskLevel::Compatible,
                verdict: ModDependencyUpgradeVerdict::Approve,
                compatible_count: 1,
                minor_upgrade_count: 0,
                breaking_risk_count: 0,
                blocked_count: 0,
                findings: vec!["clean".to_owned()],
            },
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        let panel = ModDependencyLockPanel::from_persist_store_readonly(&store)
            .expect("bind persist store readonly");
        let view = panel.snapshot();
        assert!(view.verify_state_hash());
        assert_eq!(view.active_seq, Some(1));
        assert_eq!(view.summary.total_snapshot_count, 1);
        assert_eq!(view.summary.verified_snapshot_count, 1);
        assert_eq!(view.summary.tampered_snapshot_count, 0);
        assert_eq!(view.summary.max_history_limit, Some(8));
        assert_eq!(
            view.summary.health_status,
            ModDependencyLockHealthStatus::Healthy
        );

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
