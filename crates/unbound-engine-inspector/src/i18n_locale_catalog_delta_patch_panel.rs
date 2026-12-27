//! 多语言目录增量补丁审计无头检视面板（Spec #297 Inspector 轨道）。
//!
//! 本模块提供纯无头、零浮点、零墙钟、零随机、输入顺序无关的多语言文案目录增量补丁审计投影层：
//! - 消费来自资产层 `unbound_engine_assets::i18n_locale_catalog_delta_patch`、持久化层
//!   `unbound_engine_persist::i18n_locale_catalog_delta_patch_store` 或解耦输入模型的多版本补丁快照与恢复报告；
//! - 输出健康概览与基点（`bps`，分母 `10_000`）投影：补丁批次、条目数、语种/文案键覆盖率、
//!   占位符完整性率、审批通过率、高危删除/覆写暴露率与分组统计；
//! - 自动分级告警与防篡改检测（`Info` / `Warning` / `Blocking`）：受保护语种/文案键越权变更、
//!   占位符/复数变量漂移、基线摘要漂移、未审批高危删除、双层 BLAKE3 摘要篡改与 SafeRecover 隔离恢复事件；
//! - 支持多维确定性筛选、稳定排序、跨版本结构化差异对比与风险跃迁检测
//!   （`Unchanged` / `Improved` / `Escalated` / `NewBlocking` / `BlockingCleared`）；
//! - 提供输入顺序无关的域分离 BLAKE3 状态指纹哈希、规范 LF RON / 确定性 JSON 往返、
//!   `*_into(&mut String)` 缓冲复用与反序列化防篡改校验；
//! - 在 `#[cfg(feature = "debug-overlay")]` 特性下提供 `I18nLocaleCatalogDeltaPatchStore` 只读投影桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
#[cfg(feature = "debug-overlay")]
use std::path::Path;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::i18n_locale_catalog_delta_patch::{
    LocaleCatalogDeltaDiagnostic, LocaleCatalogDeltaDiagnosticReport,
    LocaleCatalogDeltaDiagnosticSeverity, LocaleCatalogDeltaOpKind, LocaleCatalogDeltaPatch,
    LocaleMessageEntry, LocaleMessageEntryDelta, LocaleMessageProtectionPolicy,
    LocaleMessageStatus, LocalePlaceholderType, LocalePluralCategory,
};

use crate::error::InspectorError;

/// 多语言目录增量补丁审计无头检视面板快照 schema 版本。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 多语言目录增量补丁审计面板快照 BLAKE3 状态哈希域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.i18n-locale-catalog-delta-patch-panel.v1";

/// 多语言目录增量补丁跨版本差异 BLAKE3 摘要域分隔前缀。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.i18n-locale-catalog-delta-patch-diff.v1";

/// 基点百分比定点数分母（`10_000` = 100.00%）。
pub const I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// CLDR 复数分类检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocalePluralCategoryView {
    /// CLDR `zero` 分支。
    Zero,
    /// CLDR `one` 分支。
    One,
    /// CLDR `two` 分支。
    Two,
    /// CLDR `few` 分支。
    Few,
    /// CLDR `many` 分支。
    Many,
    /// CLDR `other` 必选兜底分支。
    Other,
}

impl I18nLocalePluralCategoryView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::One => "one",
            Self::Two => "two",
            Self::Few => "few",
            Self::Many => "many",
            Self::Other => "other",
        }
    }

    /// 返回确定性排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Zero => 0,
            Self::One => 1,
            Self::Two => 2,
            Self::Few => 3,
            Self::Many => 4,
            Self::Other => 5,
        }
    }
}

/// 占位符变量类型检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocalePlaceholderTypeView {
    /// 通用本地化文本字符串。
    String,
    /// 整数数值。
    Integer,
    /// 定点十进制数值。
    FixedDecimal,
    /// 稳定内部标识符或符号名。
    Identifier,
}

impl I18nLocalePlaceholderTypeView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Integer => "integer",
            Self::FixedDecimal => "fixed_decimal",
            Self::Identifier => "identifier",
        }
    }

    /// 返回确定性排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::String => 0,
            Self::Integer => 1,
            Self::FixedDecimal => 2,
            Self::Identifier => 3,
        }
    }
}

/// 文案条目生命周期状态检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleMessageStatusView {
    /// 草稿态。
    Draft,
    /// 已审阅态。
    Reviewed,
    /// 已锁定态，未经审批禁止覆写或删除。
    Locked,
    /// 已废弃态。
    Deprecated,
}

impl I18nLocaleMessageStatusView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Reviewed => "reviewed",
            Self::Locked => "locked",
            Self::Deprecated => "deprecated",
        }
    }

    /// 是否处于锁定态。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        matches!(self, Self::Locked)
    }

    /// 返回确定性排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Draft => 0,
            Self::Reviewed => 1,
            Self::Locked => 2,
            Self::Deprecated => 3,
        }
    }
}

/// 文案条目保护策略检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleMessageProtectionPolicyView {
    /// 常规策略。
    Standard,
    /// 内容锁定。
    LockContent,
    /// 契约锁定。
    LockContract,
    /// 完全不可变。
    Immutable,
}

impl I18nLocaleMessageProtectionPolicyView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::LockContent => "lock_content",
            Self::LockContract => "lock_contract",
            Self::Immutable => "immutable",
        }
    }

    /// 是否属于受保护策略（非 `Standard`）。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::Standard)
    }

    /// 返回保护强度排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::LockContent => 1,
            Self::LockContract => 2,
            Self::Immutable => 3,
        }
    }
}

/// 多语言目录增量变更动作检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaOpKindView {
    /// 新增文案条目。
    Add,
    /// 修改已有文案条目。
    Modify,
    /// 删除已有文案条目。
    Remove,
}

impl I18nLocaleCatalogDeltaOpKindView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    /// 返回确定性排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Remove => 2,
        }
    }

    /// 是否属于删除动作（天然高危）。
    #[must_use]
    pub const fn is_removal(self) -> bool {
        matches!(self, Self::Remove)
    }
}

/// 预检审计状态检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaAuditStatusView {
    /// 预检清洁无告警。
    Clean,
    /// 存在告警（如受保护文案变更或占位符漂移需关注）。
    Warning,
    /// 存在阻断性冲突或违规项。
    Blocked,
}

impl I18nLocaleCatalogDeltaAuditStatusView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }

    /// 返回风险等级排序值。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Clean => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }
}

/// 补丁审批状态检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaApprovalStatusView {
    /// 已常规审批通过。
    Approved,
    /// 已附带高危豁免审批通过。
    ApprovedWithOverride,
    /// 待人工审阅审批。
    PendingReview,
    /// 已驳回。
    Rejected,
}

impl I18nLocaleCatalogDeltaApprovalStatusView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedWithOverride => "approved_with_override",
            Self::PendingReview => "pending_review",
            Self::Rejected => "rejected",
        }
    }

    /// 是否已获得审批放行。
    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::Approved | Self::ApprovedWithOverride)
    }

    /// 返回审批风险排序等级。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::ApprovedWithOverride => 1,
            Self::PendingReview => 2,
            Self::Rejected => 3,
        }
    }
}

/// 审计告警严重度分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaPatchSeverity {
    /// 信息提示。
    Info,
    /// 告警。
    Warning,
    /// 阻断级严重问题。
    Blocking,
}

impl I18nLocaleCatalogDeltaPatchSeverity {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    /// 返回用于排序的严重度等级（越大越严重）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }
}

/// 审计告警类别枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaPatchAlertKind {
    /// 受保护语种或文案键越权变更。
    ProtectedLocaleKeyUnauthorizedMutation,
    /// 占位符或复数变量漂移。
    PlaceholderOrPluralDrift,
    /// 跨版本基线摘要漂移。
    BaselineDigestDrift,
    /// 未审批高危删除。
    UnapprovedHighRiskRemoval,
    /// 载荷 BLAKE3 摘要篡改。
    PayloadDigestTampered,
    /// 信封/内容 BLAKE3 摘要篡改。
    ContentDigestTampered,
    /// SafeRecover 降级或回退恢复事件。
    SafeRecoverFallback,
    /// 发现隔离损坏产物。
    QuarantinedCorruptArtifact,
    /// 预检审计阻断项。
    PreflightAuditBlocked,
    /// 预检审计告警项。
    PreflightAuditWarning,
    /// 字符宽度预算超限。
    CharWidthBudgetExceeded,
    /// 补丁未获审批放行。
    PatchApprovalPendingOrRejected,
    /// 目录标识/语种/回退语种元数据发生变更。
    LocaleOrCatalogMetadataChanged,
}

impl I18nLocaleCatalogDeltaPatchAlertKind {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedLocaleKeyUnauthorizedMutation => {
                "protected_locale_key_unauthorized_mutation"
            }
            Self::PlaceholderOrPluralDrift => "placeholder_or_plural_drift",
            Self::BaselineDigestDrift => "baseline_digest_drift",
            Self::UnapprovedHighRiskRemoval => "unapproved_high_risk_removal",
            Self::PayloadDigestTampered => "payload_digest_tampered",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::SafeRecoverFallback => "safe_recover_fallback",
            Self::QuarantinedCorruptArtifact => "quarantined_corrupt_artifact",
            Self::PreflightAuditBlocked => "preflight_audit_blocked",
            Self::PreflightAuditWarning => "preflight_audit_warning",
            Self::CharWidthBudgetExceeded => "char_width_budget_exceeded",
            Self::PatchApprovalPendingOrRejected => "patch_approval_pending_or_rejected",
            Self::LocaleOrCatalogMetadataChanged => "locale_or_catalog_metadata_changed",
        }
    }
}

/// 检视面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaPatchHealthStatus {
    /// 无任何快照记录。
    Empty,
    /// 全部快照完整、无告警与阻断项。
    Healthy,
    /// 存在非阻断级告警。
    Warning,
    /// 存在阻断级错误、篡改或越权变更。
    Blocking,
}

impl I18nLocaleCatalogDeltaPatchHealthStatus {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }
}

/// SafeRecover 恢复来源检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaPatchRecoverySourceView {
    /// 原激活快照完好，无需降级恢复。
    ActiveIntact,
    /// 从 `.bak` 备份文件恢复。
    BackupRestored,
    /// 从历史快照恢复。
    HistoryRestored,
    /// 无有效激活、备份或历史快照，降级为空存储。
    DegradedToEmpty,
}

impl I18nLocaleCatalogDeltaPatchRecoverySourceView {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveIntact => "active_intact",
            Self::BackupRestored => "backup_restored",
            Self::HistoryRestored => "history_restored",
            Self::DegradedToEmpty => "degraded_to_empty",
        }
    }

    /// 是否发生了回退或降级恢复。
    #[must_use]
    pub const fn is_fallback_recovery(self) -> bool {
        !matches!(self, Self::ActiveIntact)
    }
}

/// 跨版本结构化差异条目变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum I18nLocaleCatalogDeltaPatchDiffKindView {
    /// 仅在目标版本新增。
    Added,
    /// 仅在源版本存在、目标版本已移除。
    Removed,
    /// 两版本均存在但内容或严重度发生变化。
    Modified,
}

impl I18nLocaleCatalogDeltaPatchDiffKindView {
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
pub enum I18nLocaleCatalogRiskTransitionKind {
    /// 风险状态未发生变化。
    Unchanged,
    /// 风险降低（未涉及阻断级归零）。
    Improved,
    /// 风险上升（未新增阻断级或已在阻断级内恶化）。
    Escalated,
    /// 从无阻断跃迁为存在阻断级问题。
    NewBlocking,
    /// 从存在阻断级问题完全清零。
    BlockingCleared,
}

impl I18nLocaleCatalogRiskTransitionKind {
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

    /// 是否属于风险回退/恶化。
    #[must_use]
    pub const fn is_regression(self) -> bool {
        matches!(self, Self::Escalated | Self::NewBlocking)
    }
}

/// 快照批次列表稳定排序模式。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum I18nLocaleCatalogDeltaPatchSortOrder {
    /// 按 `snapshot_seq` 升序排列。
    #[default]
    SequenceAsc,
    /// 按 `snapshot_seq` 降序排列。
    SequenceDesc,
    /// 按最高严重度降序，其次 `snapshot_seq` 升序。
    SeverityDesc,
    /// 按 `patch_id` 字典序升序，其次 `snapshot_seq` 升序。
    PatchIdAsc,
    /// 按目标语种 `target_locale` 字典序升序，其次 `snapshot_seq` 升序。
    LocaleAsc,
}

impl I18nLocaleCatalogDeltaPatchSortOrder {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceAsc => "sequence_asc",
            Self::SequenceDesc => "sequence_desc",
            Self::SeverityDesc => "severity_desc",
            Self::PatchIdAsc => "patch_id_asc",
            Self::LocaleAsc => "locale_asc",
        }
    }
}

/// 单快照内增量条目稳定排序模式。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum I18nLocaleCatalogDeltaEntrySortOrder {
    /// 按 `message_key` 字典序升序。
    #[default]
    MessageKeyAsc,
    /// 按严重度降序，其次 `message_key` 字典序升序。
    SeverityDesc,
    /// 按变更动作等级升序，其次 `message_key` 字典序升序。
    OpKindAsc,
    /// 按保护策略强度降序，其次 `message_key` 字典序升序。
    ProtectionDesc,
}

impl I18nLocaleCatalogDeltaEntrySortOrder {
    /// 返回稳定机器可读标识符。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MessageKeyAsc => "message_key_asc",
            Self::SeverityDesc => "severity_desc",
            Self::OpKindAsc => "op_kind_asc",
            Self::ProtectionDesc => "protection_desc",
        }
    }
}

/// 将预检审计状态映射为严重度分级。
#[must_use]
pub const fn classify_locale_catalog_audit_severity(
    status: I18nLocaleCatalogDeltaAuditStatusView,
) -> I18nLocaleCatalogDeltaPatchSeverity {
    match status {
        I18nLocaleCatalogDeltaAuditStatusView::Clean => I18nLocaleCatalogDeltaPatchSeverity::Info,
        I18nLocaleCatalogDeltaAuditStatusView::Warning => {
            I18nLocaleCatalogDeltaPatchSeverity::Warning
        }
        I18nLocaleCatalogDeltaAuditStatusView::Blocked => {
            I18nLocaleCatalogDeltaPatchSeverity::Blocking
        }
    }
}

/// 将补丁审批状态映射为严重度分级。
#[must_use]
pub const fn classify_locale_catalog_approval_severity(
    status: I18nLocaleCatalogDeltaApprovalStatusView,
) -> I18nLocaleCatalogDeltaPatchSeverity {
    match status {
        I18nLocaleCatalogDeltaApprovalStatusView::Approved => {
            I18nLocaleCatalogDeltaPatchSeverity::Info
        }
        I18nLocaleCatalogDeltaApprovalStatusView::ApprovedWithOverride
        | I18nLocaleCatalogDeltaApprovalStatusView::PendingReview => {
            I18nLocaleCatalogDeltaPatchSeverity::Warning
        }
        I18nLocaleCatalogDeltaApprovalStatusView::Rejected => {
            I18nLocaleCatalogDeltaPatchSeverity::Blocking
        }
    }
}

/// 将 SafeRecover 恢复来源映射为严重度分级。
#[must_use]
pub const fn classify_locale_catalog_recovery_severity(
    source: I18nLocaleCatalogDeltaPatchRecoverySourceView,
) -> I18nLocaleCatalogDeltaPatchSeverity {
    match source {
        I18nLocaleCatalogDeltaPatchRecoverySourceView::ActiveIntact => {
            I18nLocaleCatalogDeltaPatchSeverity::Info
        }
        I18nLocaleCatalogDeltaPatchRecoverySourceView::BackupRestored
        | I18nLocaleCatalogDeltaPatchRecoverySourceView::HistoryRestored => {
            I18nLocaleCatalogDeltaPatchSeverity::Warning
        }
        I18nLocaleCatalogDeltaPatchRecoverySourceView::DegradedToEmpty => {
            I18nLocaleCatalogDeltaPatchSeverity::Blocking
        }
    }
}

/// 将告警类别映射为默认严重度分级。
#[must_use]
pub const fn classify_locale_catalog_alert_severity(
    kind: I18nLocaleCatalogDeltaPatchAlertKind,
) -> I18nLocaleCatalogDeltaPatchSeverity {
    match kind {
        I18nLocaleCatalogDeltaPatchAlertKind::LocaleOrCatalogMetadataChanged => {
            I18nLocaleCatalogDeltaPatchSeverity::Info
        }
        I18nLocaleCatalogDeltaPatchAlertKind::SafeRecoverFallback
        | I18nLocaleCatalogDeltaPatchAlertKind::QuarantinedCorruptArtifact
        | I18nLocaleCatalogDeltaPatchAlertKind::PreflightAuditWarning
        | I18nLocaleCatalogDeltaPatchAlertKind::CharWidthBudgetExceeded
        | I18nLocaleCatalogDeltaPatchAlertKind::PatchApprovalPendingOrRejected => {
            I18nLocaleCatalogDeltaPatchSeverity::Warning
        }
        I18nLocaleCatalogDeltaPatchAlertKind::ProtectedLocaleKeyUnauthorizedMutation
        | I18nLocaleCatalogDeltaPatchAlertKind::PlaceholderOrPluralDrift
        | I18nLocaleCatalogDeltaPatchAlertKind::BaselineDigestDrift
        | I18nLocaleCatalogDeltaPatchAlertKind::UnapprovedHighRiskRemoval
        | I18nLocaleCatalogDeltaPatchAlertKind::PayloadDigestTampered
        | I18nLocaleCatalogDeltaPatchAlertKind::ContentDigestTampered
        | I18nLocaleCatalogDeltaPatchAlertKind::PreflightAuditBlocked => {
            I18nLocaleCatalogDeltaPatchSeverity::Blocking
        }
    }
}

/// 单条多语言文案记录输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleMessageRecordInput {
    /// 稳定文案键。
    pub message_key: String,
    /// 默认文本内容。
    pub default_text: String,
    /// 复数分支映射。
    pub plural_forms: BTreeMap<I18nLocalePluralCategoryView, String>,
    /// 占位符契约映射。
    pub placeholders: BTreeMap<String, I18nLocalePlaceholderTypeView>,
    /// 可选字符宽度上限预算。
    pub max_char_width: Option<u32>,
    /// 文案状态。
    pub status: I18nLocaleMessageStatusView,
    /// 保护策略。
    pub protection_policy: I18nLocaleMessageProtectionPolicyView,
    /// 备注说明。
    pub notes: String,
}

impl I18nLocaleMessageRecordInput {
    /// 是否受锁定状态或保护策略约束。
    #[must_use]
    pub const fn is_protected(&self) -> bool {
        self.status.is_locked() || self.protection_policy.is_protected()
    }
}

/// 单条多语言文案增量操作输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleMessageDeltaInput {
    /// 目标文案键。
    pub message_key: String,
    /// 增量操作类型。
    pub op: I18nLocaleCatalogDeltaOpKindView,
    /// 基线侧旧条目（`Modify` / `Remove` 时存在）。
    pub base_entry: Option<I18nLocaleMessageRecordInput>,
    /// 目标侧新条目（`Add` / `Modify` 时存在）。
    pub target_entry: Option<I18nLocaleMessageRecordInput>,
}

/// 预检审计发现项输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogAuditFindingInput {
    /// 稳定诊断码。
    pub code: String,
    /// 严重度状态。
    pub severity: I18nLocaleCatalogDeltaAuditStatusView,
    /// 目标文案键或对象标识。
    pub target_key: String,
    /// 人类可读诊断详情。
    pub detail: String,
}

/// 补丁预检审计与审批输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogPreflightAuditInput {
    /// 预检审计状态。
    pub status: I18nLocaleCatalogDeltaAuditStatusView,
    /// 补丁审批状态。
    pub approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    /// 已显式审批豁免的受保护文案键集合。
    pub approved_protected_keys: BTreeSet<String>,
    /// 已显式审批豁免的占位符漂移文案键集合。
    pub approved_placeholder_drift_keys: BTreeSet<String>,
    /// 已显式审批豁免的受保护语种集合。
    pub approved_protected_locales: BTreeSet<String>,
    /// 预检发现项列表。
    pub findings: Vec<I18nLocaleCatalogAuditFindingInput>,
}

impl Default for I18nLocaleCatalogPreflightAuditInput {
    fn default() -> Self {
        Self {
            status: I18nLocaleCatalogDeltaAuditStatusView::Clean,
            approval_status: I18nLocaleCatalogDeltaApprovalStatusView::Approved,
            approved_protected_keys: BTreeSet::new(),
            approved_placeholder_drift_keys: BTreeSet::new(),
            approved_protected_locales: BTreeSet::new(),
            findings: Vec::new(),
        }
    }
}

/// 单版本多语言目录增量补丁快照输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchSnapshotInput {
    /// 补丁 schema 版本。
    pub schema_version: u32,
    /// 单调递增持久化快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 稳定补丁标识符。
    pub patch_id: String,
    /// 基线目录 ID。
    pub base_catalog_id: String,
    /// 目标目录 ID。
    pub target_catalog_id: String,
    /// 基线语种标识。
    pub base_locale: String,
    /// 目标语种标识。
    pub target_locale: String,
    /// 基线回退语种标识。
    pub base_fallback_locale: String,
    /// 目标回退语种标识。
    pub target_fallback_locale: String,
    /// 基线目录 BLAKE3 十六进制摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 十六进制摘要。
    pub target_catalog_blake3_hex: String,
    /// 可选预期基线目录摘要（用于显式检测基线漂移）。
    pub expected_base_catalog_blake3_hex: Option<String>,
    /// 增量文案变更条目列表。
    pub message_deltas: Vec<I18nLocaleMessageDeltaInput>,
    /// 预检审计与审批信息。
    pub preflight_audit: I18nLocaleCatalogPreflightAuditInput,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据键值映射。
    pub metadata: BTreeMap<String, String>,
    /// 声明的载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 声明的信封/内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 可选重算得到的预期载荷 BLAKE3 摘要（用于双层防篡改校验）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 可选重算得到的预期内容 BLAKE3 摘要（用于双层防篡改校验）。
    pub expected_content_blake3_hex: Option<String>,
}

/// SafeRecover 隔离损坏文件输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchQuarantineInput {
    /// 原始路径。
    pub original_path: String,
    /// 隔离后路径。
    pub quarantine_path: String,
    /// 隔离原因。
    pub reason: String,
}

/// SafeRecover 恢复报告输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchRecoveryInput {
    /// 恢复来源。
    pub source: I18nLocaleCatalogDeltaPatchRecoverySourceView,
    /// 恢复后激活的快照序号（如有）。
    pub recovered_seq: Option<u64>,
    /// 恢复后激活的补丁 ID（如有）。
    pub recovered_patch_id: Option<String>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<String>,
    /// 隔离的损坏文件列表。
    pub quarantined_files: Vec<I18nLocaleCatalogDeltaPatchQuarantineInput>,
    /// 裁剪淘汰的旧隔离文件列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// 多语言目录增量补丁检视面板整体输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchPanelInput {
    /// 当前激活快照序号（如有）。
    pub active_snapshot_seq: Option<u64>,
    /// 多版本补丁快照集合（允许乱序输入，内部规范化）。
    pub snapshots: Vec<I18nLocaleCatalogDeltaPatchSnapshotInput>,
    /// 受保护语种集合（如主发布语种 `en-US`、`zh-CN`）。
    pub protected_locales: BTreeSet<String>,
    /// 可选 SafeRecover 恢复报告。
    pub recovery: Option<I18nLocaleCatalogDeltaPatchRecoveryInput>,
    /// 可选历史保留上限配置。
    pub max_history_retention: Option<usize>,
    /// 可选隔离文件保留上限配置。
    pub max_quarantine_retention: Option<usize>,
    /// 可选自动对比的旧版本序号。
    pub compare_before_seq: Option<u64>,
    /// 可选自动对比的新版本序号。
    pub compare_after_seq: Option<u64>,
}

/// 多维确定性筛选与稳定排序条件。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchFilter {
    /// 语种关键词子串筛选（大小写不敏感，匹配 `base_locale` / `target_locale` / `fallback_locale`）。
    pub locale_query: Option<String>,
    /// 目录 ID 关键词子串筛选（大小写不敏感）。
    pub catalog_id_query: Option<String>,
    /// 文案键关键词子串筛选（大小写不敏感）。
    pub message_key_query: Option<String>,
    /// 补丁 ID 关键词子串筛选（大小写不敏感）。
    pub patch_id_query: Option<String>,
    /// 允许的增量操作类型集合（空表示不限）。
    pub ops: BTreeSet<I18nLocaleCatalogDeltaOpKindView>,
    /// 允许的保护策略集合（空表示不限）。
    pub protection_policies: BTreeSet<I18nLocaleMessageProtectionPolicyView>,
    /// 允许的预检审计状态集合（空表示不限）。
    pub audit_statuses: BTreeSet<I18nLocaleCatalogDeltaAuditStatusView>,
    /// 允许的审批状态集合（空表示不限）。
    pub approval_statuses: BTreeSet<I18nLocaleCatalogDeltaApprovalStatusView>,
    /// 最低严重度过滤阈值。
    pub min_severity: Option<I18nLocaleCatalogDeltaPatchSeverity>,
    /// 仅保留存在阻断级问题的快照/条目。
    pub blocking_only: bool,
    /// 仅保留高危删除或受保护覆写条目。
    pub high_risk_only: bool,
    /// 仅保留摘要篡改或基线漂移快照。
    pub tampered_only: bool,
    /// 快照列表稳定排序模式。
    pub snapshot_sort: I18nLocaleCatalogDeltaPatchSortOrder,
    /// 增量条目列表稳定排序模式。
    pub entry_sort: I18nLocaleCatalogDeltaEntrySortOrder,
}

impl I18nLocaleCatalogDeltaPatchFilter {
    /// 构造默认无筛选过滤器。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断当前过滤器是否未启用任何过滤条件（忽略排序模式）。
    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        self.locale_query
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
            && self
                .catalog_id_query
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            && self
                .message_key_query
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            && self
                .patch_id_query
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
            && self.ops.is_empty()
            && self.protection_policies.is_empty()
            && self.audit_statuses.is_empty()
            && self.approval_statuses.is_empty()
            && self.min_severity.is_none()
            && !self.blocking_only
            && !self.high_risk_only
            && !self.tampered_only
    }
}

/// 投影后的单条增量文案检视行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaEntryRow {
    /// 所属快照序号。
    pub snapshot_seq: u64,
    /// 文案键。
    pub message_key: String,
    /// 增量操作类型。
    pub op: I18nLocaleCatalogDeltaOpKindView,
    /// 基线状态（如有）。
    pub base_status: Option<I18nLocaleMessageStatusView>,
    /// 目标状态（如有）。
    pub target_status: Option<I18nLocaleMessageStatusView>,
    /// 生效保护策略（基线与目标两者取更严格者）。
    pub effective_protection_policy: I18nLocaleMessageProtectionPolicyView,
    /// 基线占位符数量。
    pub base_placeholder_count: usize,
    /// 目标占位符数量。
    pub target_placeholder_count: usize,
    /// 基线复数分支数量。
    pub base_plural_count: usize,
    /// 目标复数分支数量。
    pub target_plural_count: usize,
    /// 目标文本是否有效非空（删除操作视为不覆盖）。
    pub key_covered: bool,
    /// 是否存在占位符或复数变量漂移。
    pub placeholder_or_plural_drifted: bool,
    /// 漂移是否已获显式审批放行。
    pub drift_approved: bool,
    /// 是否属于高危删除或受保护条目覆写。
    pub high_risk_mutation: bool,
    /// 是否属于未审批的受保护语种/文案键越权变更。
    pub unauthorized_protected_mutation: bool,
    /// 是否属于未审批的高危删除。
    pub unapproved_high_risk_removal: bool,
    /// 是否超出字符宽度预算。
    pub char_width_exceeded: bool,
    /// 本条目最高严重度。
    pub severity: I18nLocaleCatalogDeltaPatchSeverity,
}

/// 投影后的预检审计发现行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogAuditFindingRow {
    /// 稳定诊断码。
    pub code: String,
    /// 预检审计状态。
    pub audit_status: I18nLocaleCatalogDeltaAuditStatusView,
    /// 目标文案键或对象标识。
    pub target_key: String,
    /// 人类可读诊断详情。
    pub detail: String,
    /// 映射后的严重度分级。
    pub severity: I18nLocaleCatalogDeltaPatchSeverity,
}

/// 投影后的单版本补丁快照检视行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchSnapshotRow {
    /// 补丁 schema 版本。
    pub schema_version: u32,
    /// 持久化快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 稳定补丁标识符。
    pub patch_id: String,
    /// 是否为当前激活快照。
    pub is_active: bool,
    /// 基线目录 ID。
    pub base_catalog_id: String,
    /// 目标目录 ID。
    pub target_catalog_id: String,
    /// 基线语种标识。
    pub base_locale: String,
    /// 目标语种标识。
    pub target_locale: String,
    /// 基线回退语种标识。
    pub base_fallback_locale: String,
    /// 目标回退语种标识。
    pub target_fallback_locale: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 预检审计状态。
    pub audit_status: I18nLocaleCatalogDeltaAuditStatusView,
    /// 补丁审批状态。
    pub approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    /// 载荷 BLAKE3 摘要是否校验通过。
    pub payload_digest_valid: bool,
    /// 信封/内容 BLAKE3 摘要是否校验通过。
    pub content_digest_valid: bool,
    /// 是否检测到基线摘要漂移。
    pub baseline_digest_drifted: bool,
    /// 是否存在摘要篡改或基线漂移。
    pub tampered_or_drifted: bool,
    /// 是否命中受保护语种。
    pub protected_locale_touched: bool,
    /// 增量条目总数。
    pub entry_count: usize,
    /// 有效覆盖条目数。
    pub covered_entry_count: usize,
    /// 语种/文案键覆盖率基点（`0..=10_000`）。
    pub locale_key_coverage_bps: u32,
    /// 占位符与复数完整条目数。
    pub placeholder_intact_entry_count: usize,
    /// 占位符完整性率基点（`0..=10_000`）。
    pub placeholder_integrity_bps: u32,
    /// 高危删除或受保护覆写条目数。
    pub high_risk_entry_count: usize,
    /// 高危删除/覆写暴露率基点（`0..=10_000`）。
    pub high_risk_mutation_exposure_bps: u32,
    /// 本快照阻断项数量。
    pub blocking_count: usize,
    /// 本快照最高严重度。
    pub highest_severity: I18nLocaleCatalogDeltaPatchSeverity,
    /// 按变更动作分组统计。
    pub op_counts: BTreeMap<I18nLocaleCatalogDeltaOpKindView, usize>,
    /// 按保护策略分组统计。
    pub protection_policy_counts: BTreeMap<I18nLocaleMessageProtectionPolicyView, usize>,
    /// 规范排序后的增量条目列表。
    pub entries: Vec<I18nLocaleCatalogDeltaEntryRow>,
    /// 规范排序后的预检审计发现列表。
    pub findings: Vec<I18nLocaleCatalogAuditFindingRow>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据。
    pub metadata: BTreeMap<String, String>,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封/内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
}

/// 投影后的 SafeRecover 隔离文件行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchQuarantineRow {
    /// 原始路径（统一使用 `/` 分隔符）。
    pub original_path: String,
    /// 隔离路径（统一使用 `/` 分隔符）。
    pub quarantine_path: String,
    /// 隔离原因。
    pub reason: String,
}

/// 审计告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchAlert {
    /// 严重度分级。
    pub severity: I18nLocaleCatalogDeltaPatchSeverity,
    /// 告警类别。
    pub kind: I18nLocaleCatalogDeltaPatchAlertKind,
    /// 关联快照序号（如有）。
    pub snapshot_seq: Option<u64>,
    /// 关联补丁 ID（如有）。
    pub patch_id: Option<String>,
    /// 关联语种（如有）。
    pub locale: Option<String>,
    /// 关联文案键（如有）。
    pub message_key: Option<String>,
    /// 告警详情文本。
    pub message: String,
}

/// 多语言目录增量补丁检视面板健康概览与基点统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchSummary {
    /// 整体健康状态。
    pub health: I18nLocaleCatalogDeltaPatchHealthStatus,
    /// 总补丁批次数量。
    pub total_snapshot_count: usize,
    /// 当前筛选后可见补丁批次数量。
    pub visible_snapshot_count: usize,
    /// 当前激活快照序号（如有）。
    pub active_snapshot_seq: Option<u64>,
    /// 当前激活补丁 ID（如有）。
    pub active_patch_id: Option<String>,
    /// 当前激活快照预检状态（如有）。
    pub active_audit_status: Option<I18nLocaleCatalogDeltaAuditStatusView>,
    /// 当前激活快照审批状态（如有）。
    pub active_approval_status: Option<I18nLocaleCatalogDeltaApprovalStatusView>,
    /// SafeRecover 恢复来源（如有）。
    pub recovery_source: Option<I18nLocaleCatalogDeltaPatchRecoverySourceView>,
    /// 全部可见快照累计增量条目数。
    pub total_delta_entry_count: usize,
    /// 涉及的去重语种数量。
    pub distinct_locale_count: usize,
    /// 涉及的去重目录数量。
    pub distinct_catalog_count: usize,
    /// 涉及的去重文案键数量。
    pub distinct_message_key_count: usize,
    /// 语种/文案键覆盖率基点（`0..=10_000`）。
    pub locale_key_coverage_bps: u32,
    /// 占位符完整性率基点（`0..=10_000`）。
    pub placeholder_integrity_bps: u32,
    /// 审批通过率基点（`0..=10_000`）。
    pub approval_pass_rate_bps: u32,
    /// 高危删除/覆写暴露率基点（`0..=10_000`）。
    pub high_risk_mutation_exposure_bps: u32,
    /// 双层摘要校验通过率基点（`0..=10_000`）。
    pub digest_verified_bps: u32,
    /// 摘要篡改或基线漂移快照数量。
    pub tampered_or_drifted_snapshot_count: usize,
    /// 存在阻断项的快照数量。
    pub blocking_snapshot_count: usize,
    /// SafeRecover 隔离文件数量。
    pub quarantined_file_count: usize,
    /// `Info` 告警数。
    pub info_alert_count: usize,
    /// `Warning` 告警数。
    pub warning_alert_count: usize,
    /// `Blocking` 告警数。
    pub blocking_alert_count: usize,
    /// 按变更动作分组统计。
    pub op_counts: BTreeMap<I18nLocaleCatalogDeltaOpKindView, usize>,
    /// 按目标语种分组统计快照批次数。
    pub locale_counts: BTreeMap<String, usize>,
    /// 按预检审计状态分组统计。
    pub audit_status_counts: BTreeMap<I18nLocaleCatalogDeltaAuditStatusView, usize>,
    /// 按审批状态分组统计。
    pub approval_status_counts: BTreeMap<I18nLocaleCatalogDeltaApprovalStatusView, usize>,
    /// 按保护策略分组统计条目数。
    pub protection_policy_counts: BTreeMap<I18nLocaleMessageProtectionPolicyView, usize>,
}

/// 跨版本单条文案增量差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogEntryDiffRow {
    /// 文案键。
    pub message_key: String,
    /// 差异类型。
    pub diff_kind: I18nLocaleCatalogDeltaPatchDiffKindView,
    /// 源版本动作（如有）。
    pub before_op: Option<I18nLocaleCatalogDeltaOpKindView>,
    /// 目标版本动作（如有）。
    pub after_op: Option<I18nLocaleCatalogDeltaOpKindView>,
    /// 源版本保护策略（如有）。
    pub before_protection_policy: Option<I18nLocaleMessageProtectionPolicyView>,
    /// 目标版本保护策略（如有）。
    pub after_protection_policy: Option<I18nLocaleMessageProtectionPolicyView>,
    /// 占位符/复数漂移状态是否变化。
    pub placeholder_drift_changed: bool,
    /// 高危状态是否变化。
    pub high_risk_changed: bool,
    /// 源版本严重度（如有）。
    pub before_severity: Option<I18nLocaleCatalogDeltaPatchSeverity>,
    /// 目标版本严重度（如有）。
    pub after_severity: Option<I18nLocaleCatalogDeltaPatchSeverity>,
}

/// 跨版本风险跃迁摘要行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogRiskTransitionRow {
    /// 源版本预检状态。
    pub before_audit_status: I18nLocaleCatalogDeltaAuditStatusView,
    /// 目标版本预检状态。
    pub after_audit_status: I18nLocaleCatalogDeltaAuditStatusView,
    /// 源版本审批状态。
    pub before_approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    /// 目标版本审批状态。
    pub after_approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    /// 源版本阻断项数量。
    pub before_blocking_count: usize,
    /// 目标版本阻断项数量。
    pub after_blocking_count: usize,
    /// 阻断项数量变化差值（`after - before`）。
    pub blocking_count_delta: i64,
    /// 风险跃迁结论。
    pub transition: I18nLocaleCatalogRiskTransitionKind,
}

/// 任意两版多语言目录增量补丁结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchVersionDiff {
    /// 源版本快照序号。
    pub before_seq: u64,
    /// 目标版本快照序号。
    pub after_seq: u64,
    /// 源版本补丁 ID。
    pub before_patch_id: String,
    /// 目标版本补丁 ID。
    pub after_patch_id: String,
    /// 源版本逻辑补丁号。
    pub before_logical_patch_version: u64,
    /// 目标版本逻辑补丁号。
    pub after_logical_patch_version: u64,
    /// 目标语种是否变化。
    pub locale_changed: bool,
    /// 目标目录 ID 是否变化。
    pub catalog_id_changed: bool,
    /// 目标回退语种是否变化。
    pub fallback_locale_changed: bool,
    /// 基线摘要是否变化。
    pub base_digest_changed: bool,
    /// 目标摘要是否变化。
    pub target_digest_changed: bool,
    /// 风险跃迁详情。
    pub risk_transition: I18nLocaleCatalogRiskTransitionRow,
    /// 条目级结构化差异列表。
    pub entry_diffs: Vec<I18nLocaleCatalogEntryDiffRow>,
    /// 语种/文案键覆盖率基点变化（`after - before`）。
    pub locale_key_coverage_bps_delta: i64,
    /// 占位符完整性率基点变化（`after - before`）。
    pub placeholder_integrity_bps_delta: i64,
    /// 高危删除/覆写暴露率基点变化（`after - before`）。
    pub high_risk_exposure_bps_delta: i64,
    /// 域分离 BLAKE3 差异摘要。
    pub diff_digest_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchVersionDiff {
    /// 是否发生风险恶化或新增阻断项。
    #[must_use]
    pub const fn has_risk_regression(&self) -> bool {
        self.risk_transition.transition.is_regression()
    }

    /// 重新计算差异对象的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_digest(&self) -> String {
        compute_version_diff_digest(self)
    }

    /// 校验差异摘要是否未被篡改。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.diff_digest_blake3_hex == self.compute_digest()
    }
}

/// 多语言目录增量补丁审计无头检视面板完整快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nLocaleCatalogDeltaPatchPanelSnapshot {
    /// 面板快照 schema 版本。
    pub schema_version: u32,
    /// 健康概览与基点统计。
    pub summary: I18nLocaleCatalogDeltaPatchSummary,
    /// 当前应用的筛选与排序条件。
    pub filter: I18nLocaleCatalogDeltaPatchFilter,
    /// 规范排序后的多版本快照行。
    pub snapshots: Vec<I18nLocaleCatalogDeltaPatchSnapshotRow>,
    /// SafeRecover 隔离文件列表。
    pub quarantined_files: Vec<I18nLocaleCatalogDeltaPatchQuarantineRow>,
    /// 分级排序后的审计告警列表。
    pub alerts: Vec<I18nLocaleCatalogDeltaPatchAlert>,
    /// 可选跨版本差异对比结果。
    pub version_diff: Option<I18nLocaleCatalogDeltaPatchVersionDiff>,
    /// 域分离 BLAKE3 面板状态指纹哈希。
    pub state_hash_blake3_hex: String,
}

impl I18nLocaleCatalogDeltaPatchPanelSnapshot {
    /// 计算当前面板快照的域分离 BLAKE3 状态指纹。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        compute_panel_state_hash(self)
    }

    /// 校验当前面板快照状态指纹是否未被篡改。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.state_hash_blake3_hex == self.compute_state_hash()
            && self
                .version_diff
                .as_ref()
                .is_none_or(I18nLocaleCatalogDeltaPatchVersionDiff::verify_digest)
    }

    /// 对当前快照应用多维确定性筛选与稳定排序，返回重算汇总与状态指纹的新快照。
    #[must_use]
    pub fn apply_filter(&self, filter: &I18nLocaleCatalogDeltaPatchFilter) -> Self {
        let locale_q = normalize_query(filter.locale_query.as_deref());
        let catalog_q = normalize_query(filter.catalog_id_query.as_deref());
        let key_q = normalize_query(filter.message_key_query.as_deref());
        let patch_q = normalize_query(filter.patch_id_query.as_deref());

        let has_entry_filter = key_q.is_some()
            || !filter.ops.is_empty()
            || !filter.protection_policies.is_empty()
            || filter.min_severity.is_some()
            || filter.blocking_only
            || filter.high_risk_only;

        let mut visible_snapshots = Vec::new();
        for snap in &self.snapshots {
            if let Some(ref q) = locale_q {
                let matched = snap.base_locale.to_ascii_lowercase().contains(q)
                    || snap.target_locale.to_ascii_lowercase().contains(q)
                    || snap.base_fallback_locale.to_ascii_lowercase().contains(q)
                    || snap.target_fallback_locale.to_ascii_lowercase().contains(q);
                if !matched {
                    continue;
                }
            }
            if let Some(ref q) = catalog_q {
                let matched = snap.base_catalog_id.to_ascii_lowercase().contains(q)
                    || snap.target_catalog_id.to_ascii_lowercase().contains(q);
                if !matched {
                    continue;
                }
            }
            if let Some(ref q) = patch_q
                && !snap.patch_id.to_ascii_lowercase().contains(q)
            {
                continue;
            }
            if !filter.audit_statuses.is_empty()
                && !filter.audit_statuses.contains(&snap.audit_status)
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
            if let Some(min_sev) = filter.min_severity
                && snap.highest_severity.rank() < min_sev.rank()
            {
                continue;
            }

            let mut filtered_entries: Vec<I18nLocaleCatalogDeltaEntryRow> = snap
                .entries
                .iter()
                .filter(|entry| {
                    if let Some(ref q) = key_q
                        && !entry.message_key.to_ascii_lowercase().contains(q)
                    {
                        return false;
                    }
                    if !filter.ops.is_empty() && !filter.ops.contains(&entry.op) {
                        return false;
                    }
                    if !filter.protection_policies.is_empty()
                        && !filter
                            .protection_policies
                            .contains(&entry.effective_protection_policy)
                    {
                        return false;
                    }
                    if filter.high_risk_only && !entry.high_risk_mutation {
                        return false;
                    }
                    if filter.blocking_only
                        && entry.severity != I18nLocaleCatalogDeltaPatchSeverity::Blocking
                    {
                        return false;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && entry.severity.rank() < min_sev.rank()
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            if has_entry_filter && filtered_entries.is_empty() && !snap.entries.is_empty() {
                if key_q.is_some()
                    || !filter.ops.is_empty()
                    || !filter.protection_policies.is_empty()
                    || filter.high_risk_only
                {
                    continue;
                }
            } else if (key_q.is_some()
                || !filter.ops.is_empty()
                || !filter.protection_policies.is_empty()
                || filter.high_risk_only)
                && filtered_entries.is_empty()
            {
                continue;
            }

            sort_entry_rows(&mut filtered_entries, filter.entry_sort);

            let mut row = snap.clone();
            row.entries = filtered_entries;
            visible_snapshots.push(row);
        }

        sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

        let visible_seqs: BTreeSet<u64> =
            visible_snapshots.iter().map(|s| s.snapshot_seq).collect();
        let filtered_alerts: Vec<I18nLocaleCatalogDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if let Some(seq) = alert.snapshot_seq
                    && !visible_seqs.contains(&seq)
                {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && alert.severity.rank() < min_sev.rank()
                {
                    return false;
                }
                !(filter.blocking_only
                    && alert.severity != I18nLocaleCatalogDeltaPatchSeverity::Blocking)
            })
            .cloned()
            .collect();

        let summary = build_summary(
            self.summary.total_snapshot_count,
            self.summary.active_snapshot_seq,
            self.summary.recovery_source,
            &visible_snapshots,
            &self.quarantined_files,
            &filtered_alerts,
        );

        let mut next = Self {
            schema_version: self.schema_version,
            summary,
            filter: filter.clone(),
            snapshots: visible_snapshots,
            quarantined_files: self.quarantined_files.clone(),
            alerts: filtered_alerts,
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
            "I18nLocaleCatalogDeltaPatchPanel health={} snapshots={}/{} entries={} locales={} keys={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.total_delta_entry_count,
            s.distinct_locale_count,
            s.distinct_message_key_count,
        );
        let _ = writeln!(
            out,
            "metrics_bps coverage={} placeholder_integrity={} approval_pass={} high_risk_exposure={} digest_verified={}",
            s.locale_key_coverage_bps,
            s.placeholder_integrity_bps,
            s.approval_pass_rate_bps,
            s.high_risk_mutation_exposure_bps,
            s.digest_verified_bps,
        );
        let _ = writeln!(
            out,
            "alerts blocking={} warning={} info={} tampered_or_drifted={} quarantined={}",
            s.blocking_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.tampered_or_drifted_snapshot_count,
            s.quarantined_file_count,
        );
        if let Some(diff) = &self.version_diff {
            let _ = writeln!(
                out,
                "version_diff seq={}->{} transition={} blocking_delta={} entry_diffs={}",
                diff.before_seq,
                diff.after_seq,
                diff.risk_transition.transition.as_str(),
                diff.risk_transition.blocking_count_delta,
                diff.entry_diffs.len(),
            );
        }
        let _ = write!(out, "state_hash={}", self.state_hash_blake3_hex);
    }

    /// 生成一键诊断摘要字符串。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }
}

/// 多语言目录增量补丁审计无头检视面板控制器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nLocaleCatalogDeltaPatchPanel {
    unfiltered: I18nLocaleCatalogDeltaPatchPanelSnapshot,
    filter: I18nLocaleCatalogDeltaPatchFilter,
}

impl I18nLocaleCatalogDeltaPatchPanel {
    /// 从解耦输入模型构建无头检视面板（输入顺序无关）。
    #[must_use]
    pub fn from_input(input: &I18nLocaleCatalogDeltaPatchPanelInput) -> Self {
        let unfiltered = build_unfiltered_snapshot(input);
        Self {
            unfiltered,
            filter: I18nLocaleCatalogDeltaPatchFilter::default(),
        }
    }

    /// 设置当前筛选与排序条件。
    pub fn set_filter(&mut self, filter: I18nLocaleCatalogDeltaPatchFilter) {
        self.filter = filter;
    }

    /// 重置为默认无筛选状态。
    pub fn reset_filter(&mut self) {
        self.filter = I18nLocaleCatalogDeltaPatchFilter::default();
    }

    /// 读取当前生效的筛选与排序条件。
    #[must_use]
    pub const fn filter(&self) -> &I18nLocaleCatalogDeltaPatchFilter {
        &self.filter
    }

    /// 读取未筛选的规范完整快照。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nLocaleCatalogDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    /// 获取应用当前筛选条件后的投影快照。
    #[must_use]
    pub fn snapshot(&self) -> I18nLocaleCatalogDeltaPatchPanelSnapshot {
        if self.filter.is_unfiltered()
            && self.filter.snapshot_sort == I18nLocaleCatalogDeltaPatchSortOrder::SequenceAsc
            && self.filter.entry_sort == I18nLocaleCatalogDeltaEntrySortOrder::MessageKeyAsc
        {
            self.unfiltered.clone()
        } else {
            self.unfiltered.apply_filter(&self.filter)
        }
    }

    /// 对比面板内任意两个快照序号的结构化差异与风险跃迁。
    #[must_use]
    pub fn compare_sequences(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<I18nLocaleCatalogDeltaPatchVersionDiff> {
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
        Some(diff_i18n_locale_catalog_delta_patch_snapshots(
            before, after,
        ))
    }

    /// 将当前视图快照导出为规范 LF RON 并写入复用缓冲。
    pub fn export_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_canonical_ron_into(out)
    }

    /// 将当前视图快照导出为确定性 JSON 并写入复用缓冲。
    pub fn export_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_deterministic_json_into(out)
    }
}

/// 计算任意两版快照行之间的结构化差异与风险跃迁。
#[must_use]
pub fn diff_i18n_locale_catalog_delta_patch_snapshots(
    before: &I18nLocaleCatalogDeltaPatchSnapshotRow,
    after: &I18nLocaleCatalogDeltaPatchSnapshotRow,
) -> I18nLocaleCatalogDeltaPatchVersionDiff {
    let before_map: BTreeMap<&str, &I18nLocaleCatalogDeltaEntryRow> = before
        .entries
        .iter()
        .map(|entry| (entry.message_key.as_str(), entry))
        .collect();
    let after_map: BTreeMap<&str, &I18nLocaleCatalogDeltaEntryRow> = after
        .entries
        .iter()
        .map(|entry| (entry.message_key.as_str(), entry))
        .collect();

    let mut all_keys = BTreeSet::<&str>::new();
    all_keys.extend(before_map.keys().copied());
    all_keys.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    for key in all_keys {
        match (before_map.get(key), after_map.get(key)) {
            (None, Some(rhs)) => {
                entry_diffs.push(I18nLocaleCatalogEntryDiffRow {
                    message_key: key.to_owned(),
                    diff_kind: I18nLocaleCatalogDeltaPatchDiffKindView::Added,
                    before_op: None,
                    after_op: Some(rhs.op),
                    before_protection_policy: None,
                    after_protection_policy: Some(rhs.effective_protection_policy),
                    placeholder_drift_changed: rhs.placeholder_or_plural_drifted,
                    high_risk_changed: rhs.high_risk_mutation,
                    before_severity: None,
                    after_severity: Some(rhs.severity),
                });
            }
            (Some(lhs), None) => {
                entry_diffs.push(I18nLocaleCatalogEntryDiffRow {
                    message_key: key.to_owned(),
                    diff_kind: I18nLocaleCatalogDeltaPatchDiffKindView::Removed,
                    before_op: Some(lhs.op),
                    after_op: None,
                    before_protection_policy: Some(lhs.effective_protection_policy),
                    after_protection_policy: None,
                    placeholder_drift_changed: lhs.placeholder_or_plural_drifted,
                    high_risk_changed: lhs.high_risk_mutation,
                    before_severity: Some(lhs.severity),
                    after_severity: None,
                });
            }
            (Some(lhs), Some(rhs)) => {
                let changed = lhs.op != rhs.op
                    || lhs.base_status != rhs.base_status
                    || lhs.target_status != rhs.target_status
                    || lhs.effective_protection_policy != rhs.effective_protection_policy
                    || lhs.base_placeholder_count != rhs.base_placeholder_count
                    || lhs.target_placeholder_count != rhs.target_placeholder_count
                    || lhs.base_plural_count != rhs.base_plural_count
                    || lhs.target_plural_count != rhs.target_plural_count
                    || lhs.key_covered != rhs.key_covered
                    || lhs.placeholder_or_plural_drifted != rhs.placeholder_or_plural_drifted
                    || lhs.drift_approved != rhs.drift_approved
                    || lhs.high_risk_mutation != rhs.high_risk_mutation
                    || lhs.unauthorized_protected_mutation != rhs.unauthorized_protected_mutation
                    || lhs.unapproved_high_risk_removal != rhs.unapproved_high_risk_removal
                    || lhs.char_width_exceeded != rhs.char_width_exceeded
                    || lhs.severity != rhs.severity;
                if changed {
                    entry_diffs.push(I18nLocaleCatalogEntryDiffRow {
                        message_key: key.to_owned(),
                        diff_kind: I18nLocaleCatalogDeltaPatchDiffKindView::Modified,
                        before_op: Some(lhs.op),
                        after_op: Some(rhs.op),
                        before_protection_policy: Some(lhs.effective_protection_policy),
                        after_protection_policy: Some(rhs.effective_protection_policy),
                        placeholder_drift_changed: lhs.placeholder_or_plural_drifted
                            != rhs.placeholder_or_plural_drifted,
                        high_risk_changed: lhs.high_risk_mutation != rhs.high_risk_mutation,
                        before_severity: Some(lhs.severity),
                        after_severity: Some(rhs.severity),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let transition = classify_risk_transition(
        before.audit_status,
        after.audit_status,
        before.approval_status,
        after.approval_status,
        before.blocking_count,
        after.blocking_count,
        before.highest_severity,
        after.highest_severity,
    );

    let blocking_count_delta = saturating_usize_diff(after.blocking_count, before.blocking_count);
    let risk_transition = I18nLocaleCatalogRiskTransitionRow {
        before_audit_status: before.audit_status,
        after_audit_status: after.audit_status,
        before_approval_status: before.approval_status,
        after_approval_status: after.approval_status,
        before_blocking_count: before.blocking_count,
        after_blocking_count: after.blocking_count,
        blocking_count_delta,
        transition,
    };

    let mut diff = I18nLocaleCatalogDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        before_logical_patch_version: before.logical_patch_version,
        after_logical_patch_version: after.logical_patch_version,
        locale_changed: before.target_locale != after.target_locale,
        catalog_id_changed: before.target_catalog_id != after.target_catalog_id,
        fallback_locale_changed: before.target_fallback_locale != after.target_fallback_locale,
        base_digest_changed: before.base_catalog_blake3_hex != after.base_catalog_blake3_hex,
        target_digest_changed: before.target_catalog_blake3_hex != after.target_catalog_blake3_hex,
        risk_transition,
        entry_diffs,
        locale_key_coverage_bps_delta: i64::from(after.locale_key_coverage_bps)
            - i64::from(before.locale_key_coverage_bps),
        placeholder_integrity_bps_delta: i64::from(after.placeholder_integrity_bps)
            - i64::from(before.placeholder_integrity_bps),
        high_risk_exposure_bps_delta: i64::from(after.high_risk_mutation_exposure_bps)
            - i64::from(before.high_risk_mutation_exposure_bps),
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_digest();
    diff
}

#[allow(clippy::too_many_arguments)]
const fn classify_risk_transition(
    before_audit: I18nLocaleCatalogDeltaAuditStatusView,
    after_audit: I18nLocaleCatalogDeltaAuditStatusView,
    before_approval: I18nLocaleCatalogDeltaApprovalStatusView,
    after_approval: I18nLocaleCatalogDeltaApprovalStatusView,
    before_blocking: usize,
    after_blocking: usize,
    before_sev: I18nLocaleCatalogDeltaPatchSeverity,
    after_sev: I18nLocaleCatalogDeltaPatchSeverity,
) -> I18nLocaleCatalogRiskTransitionKind {
    if before_blocking == 0 && after_blocking > 0 {
        return I18nLocaleCatalogRiskTransitionKind::NewBlocking;
    }
    if before_blocking > 0 && after_blocking == 0 {
        return I18nLocaleCatalogRiskTransitionKind::BlockingCleared;
    }
    if after_blocking > before_blocking {
        return I18nLocaleCatalogRiskTransitionKind::Escalated;
    }
    if after_blocking < before_blocking {
        return I18nLocaleCatalogRiskTransitionKind::Improved;
    }

    let before_score = before_sev.rank() * 16 + before_audit.rank() * 4 + before_approval.rank();
    let after_score = after_sev.rank() * 16 + after_audit.rank() * 4 + after_approval.rank();
    if after_score > before_score {
        I18nLocaleCatalogRiskTransitionKind::Escalated
    } else if after_score < before_score {
        I18nLocaleCatalogRiskTransitionKind::Improved
    } else {
        I18nLocaleCatalogRiskTransitionKind::Unchanged
    }
}

fn saturating_usize_diff(after: usize, before: usize) -> i64 {
    let a = i64::try_from(after).unwrap_or(i64::MAX);
    let b = i64::try_from(before).unwrap_or(i64::MAX);
    a.saturating_sub(b)
}

fn ratio_bps(numerator: usize, denominator: usize, default_when_empty: u32) -> u32 {
    if denominator == 0 {
        return default_when_empty;
    }
    let num = u128::try_from(numerator).unwrap_or(u128::MAX);
    let den = u128::try_from(denominator).unwrap_or(1);
    let scaled =
        num.saturating_mul(u128::from(I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE)) / den;
    u32::try_from(scaled).unwrap_or(I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE)
}

fn max_severity(
    a: I18nLocaleCatalogDeltaPatchSeverity,
    b: I18nLocaleCatalogDeltaPatchSeverity,
) -> I18nLocaleCatalogDeltaPatchSeverity {
    if a.rank() >= b.rank() { a } else { b }
}

fn stronger_protection(
    a: I18nLocaleMessageProtectionPolicyView,
    b: I18nLocaleMessageProtectionPolicyView,
) -> I18nLocaleMessageProtectionPolicyView {
    if a.rank() >= b.rank() { a } else { b }
}

fn normalize_query(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

#[cfg(feature = "debug-overlay")]
fn normalize_path_slashes(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn normalize_str_slashes(raw: &str) -> String {
    raw.replace('\\', "/")
}

fn push_normalized_lf(out: &mut String, text: &str) {
    for chunk in text.split('\r') {
        out.push_str(chunk);
    }
}

fn is_valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn entry_exceeds_char_width(entry: &I18nLocaleMessageRecordInput) -> bool {
    let Some(limit) = entry.max_char_width else {
        return false;
    };
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    if entry.default_text.chars().count() > limit_usize {
        return true;
    }
    entry
        .plural_forms
        .values()
        .any(|text| text.chars().count() > limit_usize)
}

fn detect_placeholder_or_plural_drift(delta: &I18nLocaleMessageDeltaInput) -> bool {
    match (&delta.base_entry, &delta.target_entry) {
        (Some(base), Some(target)) => {
            let placeholder_changed = base.placeholders != target.placeholders;
            let plural_keys_changed = base.plural_forms.len() != target.plural_forms.len()
                || !base.plural_forms.keys().eq(target.plural_forms.keys());
            let missing_other = !target.plural_forms.is_empty()
                && !target
                    .plural_forms
                    .contains_key(&I18nLocalePluralCategoryView::Other);
            placeholder_changed || plural_keys_changed || missing_other
        }
        (None, Some(target)) => {
            !target.plural_forms.is_empty()
                && !target
                    .plural_forms
                    .contains_key(&I18nLocalePluralCategoryView::Other)
        }
        (Some(_), None) | (None, None) => false,
    }
}

fn build_unfiltered_snapshot(
    input: &I18nLocaleCatalogDeltaPatchPanelInput,
) -> I18nLocaleCatalogDeltaPatchPanelSnapshot {
    let mut canonical_inputs: Vec<&I18nLocaleCatalogDeltaPatchSnapshotInput> =
        input.snapshots.iter().collect();
    canonical_inputs.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.logical_patch_version.cmp(&b.logical_patch_version))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.payload_blake3_hex.cmp(&b.payload_blake3_hex))
    });

    let active_seq = input
        .active_snapshot_seq
        .or_else(|| canonical_inputs.last().map(|s| s.snapshot_seq));

    let mut alerts = Vec::<I18nLocaleCatalogDeltaPatchAlert>::new();
    let mut snapshot_rows =
        Vec::<I18nLocaleCatalogDeltaPatchSnapshotRow>::with_capacity(canonical_inputs.len());

    let mut previous_target_digest_by_locale = BTreeMap::<(String, String), String>::new();

    for snap in canonical_inputs {
        let is_active = active_seq == Some(snap.snapshot_seq);
        let payload_digest_valid = is_valid_hex64(&snap.payload_blake3_hex)
            && snap
                .expected_payload_blake3_hex
                .as_deref()
                .is_none_or(|exp| exp.eq_ignore_ascii_case(&snap.payload_blake3_hex));
        let content_digest_valid = is_valid_hex64(&snap.content_blake3_hex)
            && snap
                .expected_content_blake3_hex
                .as_deref()
                .is_none_or(|exp| exp.eq_ignore_ascii_case(&snap.content_blake3_hex));

        let catalog_locale_key = (snap.base_catalog_id.clone(), snap.base_locale.clone());
        let sequential_base_drift = previous_target_digest_by_locale
            .get(&catalog_locale_key)
            .is_some_and(|prev_target| {
                !prev_target.is_empty()
                    && !snap.base_catalog_blake3_hex.is_empty()
                    && !prev_target.eq_ignore_ascii_case(&snap.base_catalog_blake3_hex)
            });
        let explicit_base_drift = snap
            .expected_base_catalog_blake3_hex
            .as_deref()
            .is_some_and(|exp| !exp.eq_ignore_ascii_case(&snap.base_catalog_blake3_hex));
        let baseline_digest_drifted = sequential_base_drift || explicit_base_drift;

        previous_target_digest_by_locale.insert(
            (snap.target_catalog_id.clone(), snap.target_locale.clone()),
            snap.target_catalog_blake3_hex.clone(),
        );

        let tampered_or_drifted =
            !payload_digest_valid || !content_digest_valid || baseline_digest_drifted;

        let protected_locale_touched = input.protected_locales.contains(&snap.base_locale)
            || input.protected_locales.contains(&snap.target_locale);
        let locale_override_approved = snap
            .preflight_audit
            .approved_protected_locales
            .contains(&snap.target_locale)
            || snap
                .preflight_audit
                .approved_protected_locales
                .contains(&snap.base_locale)
            || snap.preflight_audit.approval_status
                == I18nLocaleCatalogDeltaApprovalStatusView::ApprovedWithOverride;

        let mut snapshot_blocking_count = 0usize;
        let mut snapshot_highest_sev = I18nLocaleCatalogDeltaPatchSeverity::Info;

        if !payload_digest_valid {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                I18nLocaleCatalogDeltaPatchSeverity::Blocking,
            );
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::PayloadDigestTampered,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                locale: Some(snap.target_locale.clone()),
                message_key: None,
                message: format!(
                    "补丁 {} (seq={}) 载荷 BLAKE3 摘要校验失败",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }
        if !content_digest_valid {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                I18nLocaleCatalogDeltaPatchSeverity::Blocking,
            );
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::ContentDigestTampered,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                locale: Some(snap.target_locale.clone()),
                message_key: None,
                message: format!(
                    "补丁 {} (seq={}) 信封/内容 BLAKE3 摘要校验失败",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }
        if baseline_digest_drifted {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                I18nLocaleCatalogDeltaPatchSeverity::Blocking,
            );
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::BaselineDigestDrift,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                locale: Some(snap.target_locale.clone()),
                message_key: None,
                message: format!(
                    "补丁 {} (seq={}) 基线目录摘要与预期或前驱目标摘要漂移",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }

        if snap.base_catalog_id != snap.target_catalog_id
            || snap.base_locale != snap.target_locale
            || snap.base_fallback_locale != snap.target_fallback_locale
        {
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: I18nLocaleCatalogDeltaPatchSeverity::Info,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::LocaleOrCatalogMetadataChanged,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                locale: Some(snap.target_locale.clone()),
                message_key: None,
                message: format!(
                    "补丁 {} (seq={}) 目录元数据变更: catalog {}->{}, locale {}->{}, fallback {}->{}",
                    snap.patch_id,
                    snap.snapshot_seq,
                    snap.base_catalog_id,
                    snap.target_catalog_id,
                    snap.base_locale,
                    snap.target_locale,
                    snap.base_fallback_locale,
                    snap.target_fallback_locale,
                ),
            });
        }

        match snap.preflight_audit.status {
            I18nLocaleCatalogDeltaAuditStatusView::Blocked => {
                snapshot_blocking_count += 1;
                snapshot_highest_sev = max_severity(
                    snapshot_highest_sev,
                    I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                );
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::PreflightAuditBlocked,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: None,
                    message: format!(
                        "补丁 {} (seq={}) 预检审计状态为 Blocked",
                        snap.patch_id, snap.snapshot_seq
                    ),
                });
            }
            I18nLocaleCatalogDeltaAuditStatusView::Warning => {
                snapshot_highest_sev = max_severity(
                    snapshot_highest_sev,
                    I18nLocaleCatalogDeltaPatchSeverity::Warning,
                );
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: I18nLocaleCatalogDeltaPatchSeverity::Warning,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::PreflightAuditWarning,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: None,
                    message: format!(
                        "补丁 {} (seq={}) 预检审计存在告警",
                        snap.patch_id, snap.snapshot_seq
                    ),
                });
            }
            I18nLocaleCatalogDeltaAuditStatusView::Clean => {}
        }

        let approval_sev =
            classify_locale_catalog_approval_severity(snap.preflight_audit.approval_status);
        if matches!(
            snap.preflight_audit.approval_status,
            I18nLocaleCatalogDeltaApprovalStatusView::PendingReview
                | I18nLocaleCatalogDeltaApprovalStatusView::Rejected
        ) {
            if approval_sev == I18nLocaleCatalogDeltaPatchSeverity::Blocking {
                snapshot_blocking_count += 1;
            }
            snapshot_highest_sev = max_severity(snapshot_highest_sev, approval_sev);
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: approval_sev,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::PatchApprovalPendingOrRejected,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                locale: Some(snap.target_locale.clone()),
                message_key: None,
                message: format!(
                    "补丁 {} (seq={}) 审批状态为 {}",
                    snap.patch_id,
                    snap.snapshot_seq,
                    snap.preflight_audit.approval_status.as_str()
                ),
            });
        }

        let mut canonical_deltas: Vec<&I18nLocaleMessageDeltaInput> =
            snap.message_deltas.iter().collect();
        canonical_deltas.sort_by(|a, b| {
            a.message_key
                .cmp(&b.message_key)
                .then_with(|| a.op.rank().cmp(&b.op.rank()))
        });

        let mut entry_rows =
            Vec::<I18nLocaleCatalogDeltaEntryRow>::with_capacity(canonical_deltas.len());
        let mut op_counts = BTreeMap::<I18nLocaleCatalogDeltaOpKindView, usize>::new();
        let mut protection_policy_counts =
            BTreeMap::<I18nLocaleMessageProtectionPolicyView, usize>::new();
        let mut covered_entry_count = 0usize;
        let mut placeholder_intact_entry_count = 0usize;
        let mut high_risk_entry_count = 0usize;

        for delta in canonical_deltas {
            let base_policy = delta
                .base_entry
                .as_ref()
                .map_or(I18nLocaleMessageProtectionPolicyView::Standard, |e| {
                    e.protection_policy
                });
            let target_policy = delta
                .target_entry
                .as_ref()
                .map_or(I18nLocaleMessageProtectionPolicyView::Standard, |e| {
                    e.protection_policy
                });
            let effective_policy = stronger_protection(base_policy, target_policy);

            let base_protected = delta
                .base_entry
                .as_ref()
                .is_some_and(I18nLocaleMessageRecordInput::is_protected);
            let key_approved = snap
                .preflight_audit
                .approved_protected_keys
                .contains(&delta.message_key);

            let key_covered = delta
                .target_entry
                .as_ref()
                .is_some_and(|t| !t.default_text.trim().is_empty());
            if key_covered {
                covered_entry_count += 1;
            }

            let placeholder_or_plural_drifted = detect_placeholder_or_plural_drift(delta);
            let drift_approved = snap
                .preflight_audit
                .approved_placeholder_drift_keys
                .contains(&delta.message_key);
            if !placeholder_or_plural_drifted || drift_approved {
                placeholder_intact_entry_count += 1;
            }

            let is_removal = delta.op.is_removal();
            let high_risk_mutation =
                is_removal || base_protected || effective_policy.is_protected();
            if high_risk_mutation {
                high_risk_entry_count += 1;
            }

            let unauthorized_protected_mutation = (base_protected && !key_approved)
                || (protected_locale_touched
                    && !locale_override_approved
                    && (is_removal || base_protected));
            let unapproved_high_risk_removal = is_removal
                && (!snap.preflight_audit.approval_status.is_approved()
                    || (base_protected && !key_approved));
            let char_width_exceeded = delta
                .target_entry
                .as_ref()
                .is_some_and(entry_exceeds_char_width);

            let mut entry_sev = I18nLocaleCatalogDeltaPatchSeverity::Info;

            if unauthorized_protected_mutation {
                entry_sev = max_severity(entry_sev, I18nLocaleCatalogDeltaPatchSeverity::Blocking);
                snapshot_blocking_count += 1;
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::ProtectedLocaleKeyUnauthorizedMutation,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: Some(delta.message_key.clone()),
                    message: format!(
                        "受保护语种/文案键 `{}` ({}) 发生未审批越权变更 ({})",
                        delta.message_key,
                        snap.target_locale,
                        delta.op.as_str()
                    ),
                });
            }

            if unapproved_high_risk_removal {
                entry_sev = max_severity(entry_sev, I18nLocaleCatalogDeltaPatchSeverity::Blocking);
                snapshot_blocking_count += 1;
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: I18nLocaleCatalogDeltaPatchSeverity::Blocking,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::UnapprovedHighRiskRemoval,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: Some(delta.message_key.clone()),
                    message: format!(
                        "文案键 `{}` ({}) 存在未审批高危删除",
                        delta.message_key, snap.target_locale
                    ),
                });
            }

            if placeholder_or_plural_drifted {
                let drift_sev = if drift_approved {
                    I18nLocaleCatalogDeltaPatchSeverity::Warning
                } else {
                    snapshot_blocking_count += 1;
                    I18nLocaleCatalogDeltaPatchSeverity::Blocking
                };
                entry_sev = max_severity(entry_sev, drift_sev);
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: drift_sev,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::PlaceholderOrPluralDrift,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: Some(delta.message_key.clone()),
                    message: format!(
                        "文案键 `{}` ({}) 检测到占位符或复数变量漂移 (approved={})",
                        delta.message_key, snap.target_locale, drift_approved
                    ),
                });
            }

            if char_width_exceeded {
                entry_sev = max_severity(entry_sev, I18nLocaleCatalogDeltaPatchSeverity::Warning);
                alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                    severity: I18nLocaleCatalogDeltaPatchSeverity::Warning,
                    kind: I18nLocaleCatalogDeltaPatchAlertKind::CharWidthBudgetExceeded,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    locale: Some(snap.target_locale.clone()),
                    message_key: Some(delta.message_key.clone()),
                    message: format!(
                        "文案键 `{}` ({}) 译文超出字符宽度上限预算",
                        delta.message_key, snap.target_locale
                    ),
                });
            }

            snapshot_highest_sev = max_severity(snapshot_highest_sev, entry_sev);
            *op_counts.entry(delta.op).or_insert(0) += 1;
            *protection_policy_counts
                .entry(effective_policy)
                .or_insert(0) += 1;

            entry_rows.push(I18nLocaleCatalogDeltaEntryRow {
                snapshot_seq: snap.snapshot_seq,
                message_key: delta.message_key.clone(),
                op: delta.op,
                base_status: delta.base_entry.as_ref().map(|e| e.status),
                target_status: delta.target_entry.as_ref().map(|e| e.status),
                effective_protection_policy: effective_policy,
                base_placeholder_count: delta
                    .base_entry
                    .as_ref()
                    .map_or(0, |e| e.placeholders.len()),
                target_placeholder_count: delta
                    .target_entry
                    .as_ref()
                    .map_or(0, |e| e.placeholders.len()),
                base_plural_count: delta
                    .base_entry
                    .as_ref()
                    .map_or(0, |e| e.plural_forms.len()),
                target_plural_count: delta
                    .target_entry
                    .as_ref()
                    .map_or(0, |e| e.plural_forms.len()),
                key_covered,
                placeholder_or_plural_drifted,
                drift_approved,
                high_risk_mutation,
                unauthorized_protected_mutation,
                unapproved_high_risk_removal,
                char_width_exceeded,
                severity: entry_sev,
            });
        }

        let mut finding_rows: Vec<I18nLocaleCatalogAuditFindingRow> = snap
            .preflight_audit
            .findings
            .iter()
            .map(|f| I18nLocaleCatalogAuditFindingRow {
                code: f.code.clone(),
                audit_status: f.severity,
                target_key: f.target_key.clone(),
                detail: f.detail.clone(),
                severity: classify_locale_catalog_audit_severity(f.severity),
            })
            .collect();
        finding_rows.sort_by(|a, b| {
            b.severity
                .rank()
                .cmp(&a.severity.rank())
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.target_key.cmp(&b.target_key))
                .then_with(|| a.detail.cmp(&b.detail))
        });

        let entry_count = entry_rows.len();
        let locale_key_coverage_bps = ratio_bps(
            covered_entry_count,
            entry_count,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        );
        let placeholder_integrity_bps = ratio_bps(
            placeholder_intact_entry_count,
            entry_count,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        );
        let high_risk_mutation_exposure_bps = ratio_bps(high_risk_entry_count, entry_count, 0);

        snapshot_rows.push(I18nLocaleCatalogDeltaPatchSnapshotRow {
            schema_version: snap.schema_version,
            snapshot_seq: snap.snapshot_seq,
            logical_patch_version: snap.logical_patch_version,
            patch_id: snap.patch_id.clone(),
            is_active,
            base_catalog_id: snap.base_catalog_id.clone(),
            target_catalog_id: snap.target_catalog_id.clone(),
            base_locale: snap.base_locale.clone(),
            target_locale: snap.target_locale.clone(),
            base_fallback_locale: snap.base_fallback_locale.clone(),
            target_fallback_locale: snap.target_fallback_locale.clone(),
            base_catalog_blake3_hex: snap.base_catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: snap.target_catalog_blake3_hex.clone(),
            audit_status: snap.preflight_audit.status,
            approval_status: snap.preflight_audit.approval_status,
            payload_digest_valid,
            content_digest_valid,
            baseline_digest_drifted,
            tampered_or_drifted,
            protected_locale_touched,
            entry_count,
            covered_entry_count,
            locale_key_coverage_bps,
            placeholder_intact_entry_count,
            placeholder_integrity_bps,
            high_risk_entry_count,
            high_risk_mutation_exposure_bps,
            blocking_count: snapshot_blocking_count,
            highest_severity: snapshot_highest_sev,
            op_counts,
            protection_policy_counts,
            entries: entry_rows,
            findings: finding_rows,
            tags: snap.tags.clone(),
            metadata: snap.metadata.clone(),
            payload_blake3_hex: snap.payload_blake3_hex.clone(),
            content_blake3_hex: snap.content_blake3_hex.clone(),
        });
    }

    let mut quarantined_files = Vec::<I18nLocaleCatalogDeltaPatchQuarantineRow>::new();
    let recovery_source = input.recovery.as_ref().map(|r| r.source);
    if let Some(recovery) = &input.recovery {
        if recovery.source.is_fallback_recovery() {
            let sev = classify_locale_catalog_recovery_severity(recovery.source);
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: sev,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::SafeRecoverFallback,
                snapshot_seq: recovery.recovered_seq,
                patch_id: recovery.recovered_patch_id.clone(),
                locale: None,
                message_key: None,
                message: format!(
                    "SafeRecover 触发回退恢复: source={}, quarantined={}, cleaned_tmp={}",
                    recovery.source.as_str(),
                    recovery.quarantined_files.len(),
                    recovery.cleaned_temp_files.len()
                ),
            });
        }
        for q in &recovery.quarantined_files {
            let row = I18nLocaleCatalogDeltaPatchQuarantineRow {
                original_path: normalize_str_slashes(&q.original_path),
                quarantine_path: normalize_str_slashes(&q.quarantine_path),
                reason: q.reason.clone(),
            };
            alerts.push(I18nLocaleCatalogDeltaPatchAlert {
                severity: I18nLocaleCatalogDeltaPatchSeverity::Warning,
                kind: I18nLocaleCatalogDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                snapshot_seq: recovery.recovered_seq,
                patch_id: recovery.recovered_patch_id.clone(),
                locale: None,
                message_key: None,
                message: format!(
                    "已隔离损坏补丁文件 {} -> {} ({})",
                    row.original_path, row.quarantine_path, row.reason
                ),
            });
            quarantined_files.push(row);
        }
        quarantined_files.sort_by(|a, b| {
            a.original_path
                .cmp(&b.original_path)
                .then_with(|| a.quarantine_path.cmp(&b.quarantine_path))
                .then_with(|| a.reason.cmp(&b.reason))
        });
    }

    sort_alerts(&mut alerts);

    let version_diff = match (input.compare_before_seq, input.compare_after_seq) {
        (Some(before_seq), Some(after_seq)) => {
            let before = snapshot_rows.iter().find(|s| s.snapshot_seq == before_seq);
            let after = snapshot_rows.iter().find(|s| s.snapshot_seq == after_seq);
            match (before, after) {
                (Some(b), Some(a)) => Some(diff_i18n_locale_catalog_delta_patch_snapshots(b, a)),
                _ => None,
            }
        }
        _ => None,
    };

    let summary = build_summary(
        snapshot_rows.len(),
        active_seq,
        recovery_source,
        &snapshot_rows,
        &quarantined_files,
        &alerts,
    );

    let mut panel_snapshot = I18nLocaleCatalogDeltaPatchPanelSnapshot {
        schema_version: I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        filter: I18nLocaleCatalogDeltaPatchFilter::default(),
        snapshots: snapshot_rows,
        quarantined_files,
        alerts,
        version_diff,
        state_hash_blake3_hex: String::new(),
    };
    panel_snapshot.state_hash_blake3_hex = panel_snapshot.compute_state_hash();
    panel_snapshot
}

fn build_summary(
    total_snapshot_count: usize,
    active_snapshot_seq: Option<u64>,
    recovery_source: Option<I18nLocaleCatalogDeltaPatchRecoverySourceView>,
    visible_snapshots: &[I18nLocaleCatalogDeltaPatchSnapshotRow],
    quarantined_files: &[I18nLocaleCatalogDeltaPatchQuarantineRow],
    alerts: &[I18nLocaleCatalogDeltaPatchAlert],
) -> I18nLocaleCatalogDeltaPatchSummary {
    let mut distinct_locales = BTreeSet::<String>::new();
    let mut distinct_catalogs = BTreeSet::<String>::new();
    let mut distinct_keys = BTreeSet::<String>::new();
    let mut op_counts = BTreeMap::<I18nLocaleCatalogDeltaOpKindView, usize>::new();
    let mut locale_counts = BTreeMap::<String, usize>::new();
    let mut audit_status_counts = BTreeMap::<I18nLocaleCatalogDeltaAuditStatusView, usize>::new();
    let mut approval_status_counts =
        BTreeMap::<I18nLocaleCatalogDeltaApprovalStatusView, usize>::new();
    let mut protection_policy_counts =
        BTreeMap::<I18nLocaleMessageProtectionPolicyView, usize>::new();

    let mut total_delta_entry_count = 0usize;
    let mut total_covered_entries = 0usize;
    let mut total_intact_entries = 0usize;
    let mut total_high_risk_entries = 0usize;
    let mut approved_snapshots = 0usize;
    let mut digest_verified_snapshots = 0usize;
    let mut tampered_or_drifted_snapshot_count = 0usize;
    let mut blocking_snapshot_count = 0usize;

    let mut active_patch_id = None;
    let mut active_audit_status = None;
    let mut active_approval_status = None;

    for snap in visible_snapshots {
        if active_snapshot_seq == Some(snap.snapshot_seq) {
            active_patch_id = Some(snap.patch_id.clone());
            active_audit_status = Some(snap.audit_status);
            active_approval_status = Some(snap.approval_status);
        }
        distinct_locales.insert(snap.target_locale.clone());
        distinct_catalogs.insert(snap.target_catalog_id.clone());
        *locale_counts.entry(snap.target_locale.clone()).or_insert(0) += 1;
        *audit_status_counts.entry(snap.audit_status).or_insert(0) += 1;
        *approval_status_counts
            .entry(snap.approval_status)
            .or_insert(0) += 1;

        if snap.approval_status.is_approved() {
            approved_snapshots += 1;
        }
        if snap.payload_digest_valid && snap.content_digest_valid {
            digest_verified_snapshots += 1;
        }
        if snap.tampered_or_drifted {
            tampered_or_drifted_snapshot_count += 1;
        }
        if snap.blocking_count > 0 {
            blocking_snapshot_count += 1;
        }

        for entry in &snap.entries {
            total_delta_entry_count += 1;
            distinct_keys.insert(entry.message_key.clone());
            if entry.key_covered {
                total_covered_entries += 1;
            }
            if !entry.placeholder_or_plural_drifted || entry.drift_approved {
                total_intact_entries += 1;
            }
            if entry.high_risk_mutation {
                total_high_risk_entries += 1;
            }
            *op_counts.entry(entry.op).or_insert(0) += 1;
            *protection_policy_counts
                .entry(entry.effective_protection_policy)
                .or_insert(0) += 1;
        }
    }

    let mut info_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    let mut blocking_alert_count = 0usize;
    for alert in alerts {
        match alert.severity {
            I18nLocaleCatalogDeltaPatchSeverity::Info => info_alert_count += 1,
            I18nLocaleCatalogDeltaPatchSeverity::Warning => warning_alert_count += 1,
            I18nLocaleCatalogDeltaPatchSeverity::Blocking => blocking_alert_count += 1,
        }
    }

    let health = if total_snapshot_count == 0
        && quarantined_files.is_empty()
        && blocking_alert_count == 0
        && warning_alert_count == 0
    {
        I18nLocaleCatalogDeltaPatchHealthStatus::Empty
    } else if blocking_alert_count > 0 || blocking_snapshot_count > 0 {
        I18nLocaleCatalogDeltaPatchHealthStatus::Blocking
    } else if warning_alert_count > 0 || !quarantined_files.is_empty() {
        I18nLocaleCatalogDeltaPatchHealthStatus::Warning
    } else {
        I18nLocaleCatalogDeltaPatchHealthStatus::Healthy
    };

    I18nLocaleCatalogDeltaPatchSummary {
        health,
        total_snapshot_count,
        visible_snapshot_count: visible_snapshots.len(),
        active_snapshot_seq,
        active_patch_id,
        active_audit_status,
        active_approval_status,
        recovery_source,
        total_delta_entry_count,
        distinct_locale_count: distinct_locales.len(),
        distinct_catalog_count: distinct_catalogs.len(),
        distinct_message_key_count: distinct_keys.len(),
        locale_key_coverage_bps: ratio_bps(
            total_covered_entries,
            total_delta_entry_count,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        placeholder_integrity_bps: ratio_bps(
            total_intact_entries,
            total_delta_entry_count,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        approval_pass_rate_bps: ratio_bps(
            approved_snapshots,
            visible_snapshots.len(),
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        high_risk_mutation_exposure_bps: ratio_bps(
            total_high_risk_entries,
            total_delta_entry_count,
            0,
        ),
        digest_verified_bps: ratio_bps(
            digest_verified_snapshots,
            visible_snapshots.len(),
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        tampered_or_drifted_snapshot_count,
        blocking_snapshot_count,
        quarantined_file_count: quarantined_files.len(),
        info_alert_count,
        warning_alert_count,
        blocking_alert_count,
        op_counts,
        locale_counts,
        audit_status_counts,
        approval_status_counts,
        protection_policy_counts,
    }
}

fn sort_snapshot_rows(
    rows: &mut [I18nLocaleCatalogDeltaPatchSnapshotRow],
    order: I18nLocaleCatalogDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        I18nLocaleCatalogDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        I18nLocaleCatalogDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        I18nLocaleCatalogDeltaPatchSortOrder::SeverityDesc => b
            .highest_severity
            .rank()
            .cmp(&a.highest_severity.rank())
            .then_with(|| b.blocking_count.cmp(&a.blocking_count))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
        I18nLocaleCatalogDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
        I18nLocaleCatalogDeltaPatchSortOrder::LocaleAsc => a
            .target_locale
            .cmp(&b.target_locale)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
    });
}

fn sort_entry_rows(
    rows: &mut [I18nLocaleCatalogDeltaEntryRow],
    order: I18nLocaleCatalogDeltaEntrySortOrder,
) {
    rows.sort_by(|a, b| match order {
        I18nLocaleCatalogDeltaEntrySortOrder::MessageKeyAsc => a
            .message_key
            .cmp(&b.message_key)
            .then_with(|| a.op.rank().cmp(&b.op.rank())),
        I18nLocaleCatalogDeltaEntrySortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.message_key.cmp(&b.message_key)),
        I18nLocaleCatalogDeltaEntrySortOrder::OpKindAsc => {
            a.op.rank()
                .cmp(&b.op.rank())
                .then_with(|| a.message_key.cmp(&b.message_key))
        }
        I18nLocaleCatalogDeltaEntrySortOrder::ProtectionDesc => b
            .effective_protection_policy
            .rank()
            .cmp(&a.effective_protection_policy.rank())
            .then_with(|| a.message_key.cmp(&b.message_key)),
    });
}

fn sort_alerts(alerts: &mut [I18nLocaleCatalogDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.locale.cmp(&b.locale))
            .then_with(|| a.message_key.cmp(&b.message_key))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn validate_deserialized_snapshot(
    snapshot: &I18nLocaleCatalogDeltaPatchPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if snapshot.schema_version != I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported schema_version {} (expected {})",
                snapshot.schema_version, I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        });
    }
    if let Some(diff) = &snapshot.version_diff
        && !diff.verify_digest()
    {
        return Err(InspectorError::Serialization {
            format,
            message: "version_diff BLAKE3 digest mismatch (tampered snapshot)".to_owned(),
        });
    }
    if !snapshot.verify_state_hash() {
        return Err(InspectorError::Serialization {
            format,
            message: "panel state_hash_blake3_hex mismatch (tampered snapshot)".to_owned(),
        });
    }
    Ok(())
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    hasher.update(&(value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1]);
            hash_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

fn hash_usize(hasher: &mut blake3::Hasher, value: usize) {
    hasher.update(&(value as u64).to_le_bytes());
}

fn compute_version_diff_digest(diff: &I18nLocaleCatalogDeltaPatchVersionDiff) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(
        &mut hasher,
        I18N_LOCALE_CATALOG_DELTA_PATCH_DIFF_DIGEST_DOMAIN,
    );
    hasher.update(&diff.before_seq.to_le_bytes());
    hasher.update(&diff.after_seq.to_le_bytes());
    hash_str(&mut hasher, &diff.before_patch_id);
    hash_str(&mut hasher, &diff.after_patch_id);
    hasher.update(&diff.before_logical_patch_version.to_le_bytes());
    hasher.update(&diff.after_logical_patch_version.to_le_bytes());
    hash_bool(&mut hasher, diff.locale_changed);
    hash_bool(&mut hasher, diff.catalog_id_changed);
    hash_bool(&mut hasher, diff.fallback_locale_changed);
    hash_bool(&mut hasher, diff.base_digest_changed);
    hash_bool(&mut hasher, diff.target_digest_changed);

    let rt = &diff.risk_transition;
    hash_str(&mut hasher, rt.before_audit_status.as_str());
    hash_str(&mut hasher, rt.after_audit_status.as_str());
    hash_str(&mut hasher, rt.before_approval_status.as_str());
    hash_str(&mut hasher, rt.after_approval_status.as_str());
    hash_usize(&mut hasher, rt.before_blocking_count);
    hash_usize(&mut hasher, rt.after_blocking_count);
    hasher.update(&rt.blocking_count_delta.to_le_bytes());
    hash_str(&mut hasher, rt.transition.as_str());

    hash_usize(&mut hasher, diff.entry_diffs.len());
    for row in &diff.entry_diffs {
        hash_str(&mut hasher, &row.message_key);
        hash_str(&mut hasher, row.diff_kind.as_str());
        hash_opt_str(&mut hasher, row.before_op.map(|v| v.as_str()));
        hash_opt_str(&mut hasher, row.after_op.map(|v| v.as_str()));
        hash_opt_str(
            &mut hasher,
            row.before_protection_policy.map(|v| v.as_str()),
        );
        hash_opt_str(&mut hasher, row.after_protection_policy.map(|v| v.as_str()));
        hash_bool(&mut hasher, row.placeholder_drift_changed);
        hash_bool(&mut hasher, row.high_risk_changed);
        hash_opt_str(&mut hasher, row.before_severity.map(|v| v.as_str()));
        hash_opt_str(&mut hasher, row.after_severity.map(|v| v.as_str()));
    }

    hasher.update(&diff.locale_key_coverage_bps_delta.to_le_bytes());
    hasher.update(&diff.placeholder_integrity_bps_delta.to_le_bytes());
    hasher.update(&diff.high_risk_exposure_bps_delta.to_le_bytes());
    hasher.finalize().to_hex().to_string()
}

fn compute_panel_state_hash(snapshot: &I18nLocaleCatalogDeltaPatchPanelSnapshot) -> String {
    let mut hasher = blake3::Hasher::new();
    hash_str(
        &mut hasher,
        I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_DIGEST_DOMAIN,
    );
    hasher.update(&snapshot.schema_version.to_le_bytes());

    let s = &snapshot.summary;
    hash_str(&mut hasher, s.health.as_str());
    hash_usize(&mut hasher, s.total_snapshot_count);
    hash_usize(&mut hasher, s.visible_snapshot_count);
    hash_opt_u64(&mut hasher, s.active_snapshot_seq);
    hash_opt_str(&mut hasher, s.active_patch_id.as_deref());
    hash_opt_str(&mut hasher, s.active_audit_status.map(|v| v.as_str()));
    hash_opt_str(&mut hasher, s.active_approval_status.map(|v| v.as_str()));
    hash_opt_str(&mut hasher, s.recovery_source.map(|v| v.as_str()));
    hash_usize(&mut hasher, s.total_delta_entry_count);
    hash_usize(&mut hasher, s.distinct_locale_count);
    hash_usize(&mut hasher, s.distinct_catalog_count);
    hash_usize(&mut hasher, s.distinct_message_key_count);
    hasher.update(&s.locale_key_coverage_bps.to_le_bytes());
    hasher.update(&s.placeholder_integrity_bps.to_le_bytes());
    hasher.update(&s.approval_pass_rate_bps.to_le_bytes());
    hasher.update(&s.high_risk_mutation_exposure_bps.to_le_bytes());
    hasher.update(&s.digest_verified_bps.to_le_bytes());
    hash_usize(&mut hasher, s.tampered_or_drifted_snapshot_count);
    hash_usize(&mut hasher, s.blocking_snapshot_count);
    hash_usize(&mut hasher, s.quarantined_file_count);
    hash_usize(&mut hasher, s.info_alert_count);
    hash_usize(&mut hasher, s.warning_alert_count);
    hash_usize(&mut hasher, s.blocking_alert_count);

    hash_usize(&mut hasher, s.op_counts.len());
    for (k, v) in &s.op_counts {
        hash_str(&mut hasher, k.as_str());
        hash_usize(&mut hasher, *v);
    }
    hash_usize(&mut hasher, s.locale_counts.len());
    for (k, v) in &s.locale_counts {
        hash_str(&mut hasher, k);
        hash_usize(&mut hasher, *v);
    }
    hash_usize(&mut hasher, s.audit_status_counts.len());
    for (k, v) in &s.audit_status_counts {
        hash_str(&mut hasher, k.as_str());
        hash_usize(&mut hasher, *v);
    }
    hash_usize(&mut hasher, s.approval_status_counts.len());
    for (k, v) in &s.approval_status_counts {
        hash_str(&mut hasher, k.as_str());
        hash_usize(&mut hasher, *v);
    }
    hash_usize(&mut hasher, s.protection_policy_counts.len());
    for (k, v) in &s.protection_policy_counts {
        hash_str(&mut hasher, k.as_str());
        hash_usize(&mut hasher, *v);
    }

    let f = &snapshot.filter;
    hash_opt_str(&mut hasher, f.locale_query.as_deref());
    hash_opt_str(&mut hasher, f.catalog_id_query.as_deref());
    hash_opt_str(&mut hasher, f.message_key_query.as_deref());
    hash_opt_str(&mut hasher, f.patch_id_query.as_deref());
    hash_usize(&mut hasher, f.ops.len());
    for v in &f.ops {
        hash_str(&mut hasher, v.as_str());
    }
    hash_usize(&mut hasher, f.protection_policies.len());
    for v in &f.protection_policies {
        hash_str(&mut hasher, v.as_str());
    }
    hash_usize(&mut hasher, f.audit_statuses.len());
    for v in &f.audit_statuses {
        hash_str(&mut hasher, v.as_str());
    }
    hash_usize(&mut hasher, f.approval_statuses.len());
    for v in &f.approval_statuses {
        hash_str(&mut hasher, v.as_str());
    }
    hash_opt_str(&mut hasher, f.min_severity.map(|v| v.as_str()));
    hash_bool(&mut hasher, f.blocking_only);
    hash_bool(&mut hasher, f.high_risk_only);
    hash_bool(&mut hasher, f.tampered_only);
    hash_str(&mut hasher, f.snapshot_sort.as_str());
    hash_str(&mut hasher, f.entry_sort.as_str());

    hash_usize(&mut hasher, snapshot.snapshots.len());
    for row in &snapshot.snapshots {
        hasher.update(&row.schema_version.to_le_bytes());
        hasher.update(&row.snapshot_seq.to_le_bytes());
        hasher.update(&row.logical_patch_version.to_le_bytes());
        hash_str(&mut hasher, &row.patch_id);
        hash_bool(&mut hasher, row.is_active);
        hash_str(&mut hasher, &row.base_catalog_id);
        hash_str(&mut hasher, &row.target_catalog_id);
        hash_str(&mut hasher, &row.base_locale);
        hash_str(&mut hasher, &row.target_locale);
        hash_str(&mut hasher, &row.base_fallback_locale);
        hash_str(&mut hasher, &row.target_fallback_locale);
        hash_str(&mut hasher, &row.base_catalog_blake3_hex);
        hash_str(&mut hasher, &row.target_catalog_blake3_hex);
        hash_str(&mut hasher, row.audit_status.as_str());
        hash_str(&mut hasher, row.approval_status.as_str());
        hash_bool(&mut hasher, row.payload_digest_valid);
        hash_bool(&mut hasher, row.content_digest_valid);
        hash_bool(&mut hasher, row.baseline_digest_drifted);
        hash_bool(&mut hasher, row.tampered_or_drifted);
        hash_bool(&mut hasher, row.protected_locale_touched);
        hash_usize(&mut hasher, row.entry_count);
        hash_usize(&mut hasher, row.covered_entry_count);
        hasher.update(&row.locale_key_coverage_bps.to_le_bytes());
        hash_usize(&mut hasher, row.placeholder_intact_entry_count);
        hasher.update(&row.placeholder_integrity_bps.to_le_bytes());
        hash_usize(&mut hasher, row.high_risk_entry_count);
        hasher.update(&row.high_risk_mutation_exposure_bps.to_le_bytes());
        hash_usize(&mut hasher, row.blocking_count);
        hash_str(&mut hasher, row.highest_severity.as_str());
        hash_usize(&mut hasher, row.entries.len());
        for entry in &row.entries {
            hasher.update(&entry.snapshot_seq.to_le_bytes());
            hash_str(&mut hasher, &entry.message_key);
            hash_str(&mut hasher, entry.op.as_str());
            hash_opt_str(&mut hasher, entry.base_status.map(|v| v.as_str()));
            hash_opt_str(&mut hasher, entry.target_status.map(|v| v.as_str()));
            hash_str(&mut hasher, entry.effective_protection_policy.as_str());
            hash_usize(&mut hasher, entry.base_placeholder_count);
            hash_usize(&mut hasher, entry.target_placeholder_count);
            hash_usize(&mut hasher, entry.base_plural_count);
            hash_usize(&mut hasher, entry.target_plural_count);
            hash_bool(&mut hasher, entry.key_covered);
            hash_bool(&mut hasher, entry.placeholder_or_plural_drifted);
            hash_bool(&mut hasher, entry.drift_approved);
            hash_bool(&mut hasher, entry.high_risk_mutation);
            hash_bool(&mut hasher, entry.unauthorized_protected_mutation);
            hash_bool(&mut hasher, entry.unapproved_high_risk_removal);
            hash_bool(&mut hasher, entry.char_width_exceeded);
            hash_str(&mut hasher, entry.severity.as_str());
        }
        hash_usize(&mut hasher, row.findings.len());
        for finding in &row.findings {
            hash_str(&mut hasher, &finding.code);
            hash_str(&mut hasher, finding.audit_status.as_str());
            hash_str(&mut hasher, &finding.target_key);
            hash_str(&mut hasher, &finding.detail);
            hash_str(&mut hasher, finding.severity.as_str());
        }
        hash_usize(&mut hasher, row.tags.len());
        for tag in &row.tags {
            hash_str(&mut hasher, tag);
        }
        hash_usize(&mut hasher, row.metadata.len());
        for (k, v) in &row.metadata {
            hash_str(&mut hasher, k);
            hash_str(&mut hasher, v);
        }
        hash_str(&mut hasher, &row.payload_blake3_hex);
        hash_str(&mut hasher, &row.content_blake3_hex);
    }

    hash_usize(&mut hasher, snapshot.quarantined_files.len());
    for q in &snapshot.quarantined_files {
        hash_str(&mut hasher, &q.original_path);
        hash_str(&mut hasher, &q.quarantine_path);
        hash_str(&mut hasher, &q.reason);
    }

    hash_usize(&mut hasher, snapshot.alerts.len());
    for alert in &snapshot.alerts {
        hash_str(&mut hasher, alert.severity.as_str());
        hash_str(&mut hasher, alert.kind.as_str());
        hash_opt_u64(&mut hasher, alert.snapshot_seq);
        hash_opt_str(&mut hasher, alert.patch_id.as_deref());
        hash_opt_str(&mut hasher, alert.locale.as_deref());
        hash_opt_str(&mut hasher, alert.message_key.as_deref());
        hash_str(&mut hasher, &alert.message);
    }

    match &snapshot.version_diff {
        Some(diff) => {
            hasher.update(&[1]);
            hash_str(&mut hasher, &diff.diff_digest_blake3_hex);
        }
        None => {
            hasher.update(&[0]);
        }
    }

    hasher.finalize().to_hex().to_string()
}

impl From<LocalePluralCategory> for I18nLocalePluralCategoryView {
    fn from(value: LocalePluralCategory) -> Self {
        match value {
            LocalePluralCategory::Zero => Self::Zero,
            LocalePluralCategory::One => Self::One,
            LocalePluralCategory::Two => Self::Two,
            LocalePluralCategory::Few => Self::Few,
            LocalePluralCategory::Many => Self::Many,
            LocalePluralCategory::Other => Self::Other,
        }
    }
}

impl From<LocalePlaceholderType> for I18nLocalePlaceholderTypeView {
    fn from(value: LocalePlaceholderType) -> Self {
        match value {
            LocalePlaceholderType::String => Self::String,
            LocalePlaceholderType::Integer => Self::Integer,
            LocalePlaceholderType::FixedDecimal => Self::FixedDecimal,
            LocalePlaceholderType::Identifier => Self::Identifier,
        }
    }
}

impl From<LocaleMessageStatus> for I18nLocaleMessageStatusView {
    fn from(value: LocaleMessageStatus) -> Self {
        match value {
            LocaleMessageStatus::Draft => Self::Draft,
            LocaleMessageStatus::Reviewed => Self::Reviewed,
            LocaleMessageStatus::Locked => Self::Locked,
            LocaleMessageStatus::Deprecated => Self::Deprecated,
        }
    }
}

impl From<LocaleMessageProtectionPolicy> for I18nLocaleMessageProtectionPolicyView {
    fn from(value: LocaleMessageProtectionPolicy) -> Self {
        match value {
            LocaleMessageProtectionPolicy::Standard => Self::Standard,
            LocaleMessageProtectionPolicy::LockContent => Self::LockContent,
            LocaleMessageProtectionPolicy::LockContract => Self::LockContract,
            LocaleMessageProtectionPolicy::Immutable => Self::Immutable,
        }
    }
}

impl From<LocaleCatalogDeltaOpKind> for I18nLocaleCatalogDeltaOpKindView {
    fn from(value: LocaleCatalogDeltaOpKind) -> Self {
        match value {
            LocaleCatalogDeltaOpKind::Add => Self::Add,
            LocaleCatalogDeltaOpKind::Modify => Self::Modify,
            LocaleCatalogDeltaOpKind::Remove => Self::Remove,
        }
    }
}

impl From<LocaleCatalogDeltaDiagnosticSeverity> for I18nLocaleCatalogDeltaAuditStatusView {
    fn from(value: LocaleCatalogDeltaDiagnosticSeverity) -> Self {
        match value {
            LocaleCatalogDeltaDiagnosticSeverity::Info => Self::Clean,
            LocaleCatalogDeltaDiagnosticSeverity::Warning => Self::Warning,
            LocaleCatalogDeltaDiagnosticSeverity::Error => Self::Blocked,
        }
    }
}

impl From<&LocaleMessageEntry> for I18nLocaleMessageRecordInput {
    fn from(value: &LocaleMessageEntry) -> Self {
        Self {
            message_key: value.message_key.clone(),
            default_text: value.default_text.clone(),
            plural_forms: value
                .plural_forms
                .iter()
                .map(|(k, v)| (I18nLocalePluralCategoryView::from(*k), v.clone()))
                .collect(),
            placeholders: value
                .placeholders
                .iter()
                .map(|(k, v)| (k.clone(), I18nLocalePlaceholderTypeView::from(*v)))
                .collect(),
            max_char_width: value.max_char_width,
            status: I18nLocaleMessageStatusView::from(value.status),
            protection_policy: I18nLocaleMessageProtectionPolicyView::from(value.protection_policy),
            notes: value.notes.clone(),
        }
    }
}

impl From<&LocaleMessageEntryDelta> for I18nLocaleMessageDeltaInput {
    fn from(value: &LocaleMessageEntryDelta) -> Self {
        Self {
            message_key: value.message_key.clone(),
            op: I18nLocaleCatalogDeltaOpKindView::from(value.op),
            base_entry: value
                .base_entry
                .as_ref()
                .map(I18nLocaleMessageRecordInput::from),
            target_entry: value
                .target_entry
                .as_ref()
                .map(I18nLocaleMessageRecordInput::from),
        }
    }
}

impl From<&LocaleCatalogDeltaDiagnostic> for I18nLocaleCatalogAuditFindingInput {
    fn from(value: &LocaleCatalogDeltaDiagnostic) -> Self {
        Self {
            code: value.code.as_str().to_owned(),
            severity: I18nLocaleCatalogDeltaAuditStatusView::from(value.severity),
            target_key: value.subject.clone(),
            detail: value.detail.clone(),
        }
    }
}

impl I18nLocaleCatalogDeltaPatchSnapshotInput {
    /// 从资产层 `LocaleCatalogDeltaPatch` 与可选诊断报告构造只读审计快照输入。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &LocaleCatalogDeltaPatch,
        diagnostic_report: Option<&LocaleCatalogDeltaDiagnosticReport>,
        approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    ) -> Self {
        let mut scratch = Vec::new();
        let expected_patch_digest =
            blake3::Hash::from_bytes(patch.compute_digest_blake3_into(&mut scratch))
                .to_hex()
                .to_string();
        let declared_patch_digest = patch.patch_digest_hex();

        let (audit_status, findings) = if let Some(report) = diagnostic_report {
            let status = if report.summary.error_count > 0 {
                I18nLocaleCatalogDeltaAuditStatusView::Blocked
            } else if report.summary.warning_count > 0 {
                I18nLocaleCatalogDeltaAuditStatusView::Warning
            } else {
                I18nLocaleCatalogDeltaAuditStatusView::Clean
            };
            let rows = report
                .diagnostics
                .iter()
                .map(I18nLocaleCatalogAuditFindingInput::from)
                .collect();
            (status, rows)
        } else {
            (I18nLocaleCatalogDeltaAuditStatusView::Clean, Vec::new())
        };

        let expected_base_hex = diagnostic_report.map(|report| {
            blake3::Hash::from_bytes(report.observed_base_digest_blake3)
                .to_hex()
                .to_string()
        });

        Self {
            schema_version: patch.schema_version,
            snapshot_seq,
            logical_patch_version: patch.logical_patch_version,
            patch_id: patch_id.into(),
            base_catalog_id: patch.base_catalog_id.clone(),
            target_catalog_id: patch.target_catalog_id.clone(),
            base_locale: patch.base_locale.clone(),
            target_locale: patch.target_locale.clone(),
            base_fallback_locale: patch.base_fallback_locale.clone(),
            target_fallback_locale: patch.target_fallback_locale.clone(),
            base_catalog_blake3_hex: patch.base_manifest_digest_hex(),
            target_catalog_blake3_hex: patch.target_manifest_digest_hex(),
            expected_base_catalog_blake3_hex: expected_base_hex,
            message_deltas: patch
                .message_deltas
                .iter()
                .map(I18nLocaleMessageDeltaInput::from)
                .collect(),
            preflight_audit: I18nLocaleCatalogPreflightAuditInput {
                status: audit_status,
                approval_status,
                approved_protected_keys: BTreeSet::new(),
                approved_placeholder_drift_keys: BTreeSet::new(),
                approved_protected_locales: BTreeSet::new(),
                findings,
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: declared_patch_digest.clone(),
            content_blake3_hex: declared_patch_digest,
            expected_payload_blake3_hex: Some(expected_patch_digest.clone()),
            expected_content_blake3_hex: Some(expected_patch_digest),
        }
    }
}

impl I18nLocaleCatalogDeltaPatchPanel {
    /// 直接从资产层 `LocaleCatalogDeltaPatch` 与可选诊断报告构建单版本只读检视面板。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &LocaleCatalogDeltaPatch,
        diagnostic_report: Option<&LocaleCatalogDeltaDiagnosticReport>,
        approval_status: I18nLocaleCatalogDeltaApprovalStatusView,
    ) -> Self {
        let snap = I18nLocaleCatalogDeltaPatchSnapshotInput::from_assets_patch(
            snapshot_seq,
            patch_id,
            patch,
            diagnostic_report,
            approval_status,
        );
        let input = I18nLocaleCatalogDeltaPatchPanelInput {
            active_snapshot_seq: Some(snapshot_seq),
            snapshots: vec![snap],
            ..I18nLocaleCatalogDeltaPatchPanelInput::default()
        };
        Self::from_input(&input)
    }
}

#[cfg(feature = "debug-overlay")]
mod persist_bridge {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_persist::i18n_locale_catalog_delta_patch_store::{
        I18nLocaleCatalogDeltaAuditFinding, I18nLocaleCatalogDeltaAuditStatus,
        I18nLocaleCatalogDeltaOpKind, I18nLocaleCatalogDeltaPatchQuarantineRecord,
        I18nLocaleCatalogDeltaPatchRecoveryReport, I18nLocaleCatalogDeltaPatchRecoverySource,
        I18nLocaleCatalogDeltaPatchSnapshot, I18nLocaleCatalogDeltaPatchStore,
        I18nLocaleCatalogDeltaPreflightAudit, I18nLocaleMessageDelta,
        I18nLocaleMessageProtectionPolicy, I18nLocaleMessageRecord, I18nLocaleMessageStatus,
        I18nLocalePlaceholderType, I18nLocalePluralCategory,
    };

    use super::{
        I18nLocaleCatalogAuditFindingInput, I18nLocaleCatalogDeltaApprovalStatusView,
        I18nLocaleCatalogDeltaAuditStatusView, I18nLocaleCatalogDeltaOpKindView,
        I18nLocaleCatalogDeltaPatchPanel, I18nLocaleCatalogDeltaPatchPanelInput,
        I18nLocaleCatalogDeltaPatchQuarantineInput, I18nLocaleCatalogDeltaPatchRecoveryInput,
        I18nLocaleCatalogDeltaPatchRecoverySourceView, I18nLocaleCatalogDeltaPatchSnapshotInput,
        I18nLocaleCatalogPreflightAuditInput, I18nLocaleMessageDeltaInput,
        I18nLocaleMessageProtectionPolicyView, I18nLocaleMessageRecordInput,
        I18nLocaleMessageStatusView, I18nLocalePlaceholderTypeView, I18nLocalePluralCategoryView,
        normalize_path_slashes,
    };
    use crate::error::InspectorError;

    impl From<I18nLocalePluralCategory> for I18nLocalePluralCategoryView {
        fn from(value: I18nLocalePluralCategory) -> Self {
            match value {
                I18nLocalePluralCategory::Zero => Self::Zero,
                I18nLocalePluralCategory::One => Self::One,
                I18nLocalePluralCategory::Two => Self::Two,
                I18nLocalePluralCategory::Few => Self::Few,
                I18nLocalePluralCategory::Many => Self::Many,
                I18nLocalePluralCategory::Other => Self::Other,
            }
        }
    }

    impl From<I18nLocalePlaceholderType> for I18nLocalePlaceholderTypeView {
        fn from(value: I18nLocalePlaceholderType) -> Self {
            match value {
                I18nLocalePlaceholderType::String => Self::String,
                I18nLocalePlaceholderType::Integer => Self::Integer,
                I18nLocalePlaceholderType::FixedDecimal => Self::FixedDecimal,
                I18nLocalePlaceholderType::Identifier => Self::Identifier,
            }
        }
    }

    impl From<I18nLocaleMessageStatus> for I18nLocaleMessageStatusView {
        fn from(value: I18nLocaleMessageStatus) -> Self {
            match value {
                I18nLocaleMessageStatus::Draft => Self::Draft,
                I18nLocaleMessageStatus::Reviewed => Self::Reviewed,
                I18nLocaleMessageStatus::Locked => Self::Locked,
                I18nLocaleMessageStatus::Deprecated => Self::Deprecated,
            }
        }
    }

    impl From<I18nLocaleMessageProtectionPolicy> for I18nLocaleMessageProtectionPolicyView {
        fn from(value: I18nLocaleMessageProtectionPolicy) -> Self {
            match value {
                I18nLocaleMessageProtectionPolicy::Standard => Self::Standard,
                I18nLocaleMessageProtectionPolicy::LockContent => Self::LockContent,
                I18nLocaleMessageProtectionPolicy::LockContract => Self::LockContract,
                I18nLocaleMessageProtectionPolicy::Immutable => Self::Immutable,
            }
        }
    }

    impl From<I18nLocaleCatalogDeltaOpKind> for I18nLocaleCatalogDeltaOpKindView {
        fn from(value: I18nLocaleCatalogDeltaOpKind) -> Self {
            match value {
                I18nLocaleCatalogDeltaOpKind::Add => Self::Add,
                I18nLocaleCatalogDeltaOpKind::Modify => Self::Modify,
                I18nLocaleCatalogDeltaOpKind::Remove => Self::Remove,
            }
        }
    }

    impl From<I18nLocaleCatalogDeltaAuditStatus> for I18nLocaleCatalogDeltaAuditStatusView {
        fn from(value: I18nLocaleCatalogDeltaAuditStatus) -> Self {
            match value {
                I18nLocaleCatalogDeltaAuditStatus::Clean => Self::Clean,
                I18nLocaleCatalogDeltaAuditStatus::Warning => Self::Warning,
                I18nLocaleCatalogDeltaAuditStatus::Blocked => Self::Blocked,
            }
        }
    }

    impl From<I18nLocaleCatalogDeltaPatchRecoverySource>
        for I18nLocaleCatalogDeltaPatchRecoverySourceView
    {
        fn from(value: I18nLocaleCatalogDeltaPatchRecoverySource) -> Self {
            match value {
                I18nLocaleCatalogDeltaPatchRecoverySource::ActiveIntact => Self::ActiveIntact,
                I18nLocaleCatalogDeltaPatchRecoverySource::BackupRestored => Self::BackupRestored,
                I18nLocaleCatalogDeltaPatchRecoverySource::HistoryRestored => Self::HistoryRestored,
                I18nLocaleCatalogDeltaPatchRecoverySource::DegradedToEmpty => Self::DegradedToEmpty,
            }
        }
    }

    impl From<&I18nLocaleMessageRecord> for I18nLocaleMessageRecordInput {
        fn from(value: &I18nLocaleMessageRecord) -> Self {
            Self {
                message_key: value.message_key.clone(),
                default_text: value.default_text.clone(),
                plural_forms: value
                    .plural_forms
                    .iter()
                    .map(|(k, v)| (I18nLocalePluralCategoryView::from(*k), v.clone()))
                    .collect(),
                placeholders: value
                    .placeholders
                    .iter()
                    .map(|(k, v)| (k.clone(), I18nLocalePlaceholderTypeView::from(*v)))
                    .collect(),
                max_char_width: value.max_char_width,
                status: I18nLocaleMessageStatusView::from(value.status),
                protection_policy: I18nLocaleMessageProtectionPolicyView::from(
                    value.protection_policy,
                ),
                notes: value.notes.clone(),
            }
        }
    }

    impl From<&I18nLocaleMessageDelta> for I18nLocaleMessageDeltaInput {
        fn from(value: &I18nLocaleMessageDelta) -> Self {
            Self {
                message_key: value.message_key.clone(),
                op: I18nLocaleCatalogDeltaOpKindView::from(value.op),
                base_entry: value
                    .base_entry
                    .as_ref()
                    .map(I18nLocaleMessageRecordInput::from),
                target_entry: value
                    .target_entry
                    .as_ref()
                    .map(I18nLocaleMessageRecordInput::from),
            }
        }
    }

    impl From<&I18nLocaleCatalogDeltaAuditFinding> for I18nLocaleCatalogAuditFindingInput {
        fn from(value: &I18nLocaleCatalogDeltaAuditFinding) -> Self {
            Self {
                code: value.code.clone(),
                severity: I18nLocaleCatalogDeltaAuditStatusView::from(value.severity),
                target_key: value.target_key.clone(),
                detail: value.detail.clone(),
            }
        }
    }

    fn infer_approval_status(
        audit: &I18nLocaleCatalogDeltaPreflightAudit,
    ) -> I18nLocaleCatalogDeltaApprovalStatusView {
        match audit.status {
            I18nLocaleCatalogDeltaAuditStatus::Clean => {
                I18nLocaleCatalogDeltaApprovalStatusView::Approved
            }
            I18nLocaleCatalogDeltaAuditStatus::Warning => {
                I18nLocaleCatalogDeltaApprovalStatusView::PendingReview
            }
            I18nLocaleCatalogDeltaAuditStatus::Blocked => {
                I18nLocaleCatalogDeltaApprovalStatusView::Rejected
            }
        }
    }

    impl From<&I18nLocaleCatalogDeltaPatchSnapshot> for I18nLocaleCatalogDeltaPatchSnapshotInput {
        fn from(value: &I18nLocaleCatalogDeltaPatchSnapshot) -> Self {
            let expected_payload = value.compute_payload_blake3_hex();
            let expected_content = value.compute_content_blake3_hex();
            Self {
                schema_version: value.schema_version,
                snapshot_seq: value.snapshot_seq,
                logical_patch_version: value.logical_patch_version,
                patch_id: value.patch_id.clone(),
                base_catalog_id: value.base_catalog_id.clone(),
                target_catalog_id: value.target_catalog_id.clone(),
                base_locale: value.base_locale.clone(),
                target_locale: value.target_locale.clone(),
                base_fallback_locale: value.base_fallback_locale.clone(),
                target_fallback_locale: value.target_fallback_locale.clone(),
                base_catalog_blake3_hex: value.base_catalog_blake3_hex.clone(),
                target_catalog_blake3_hex: value.target_catalog_blake3_hex.clone(),
                expected_base_catalog_blake3_hex: None,
                message_deltas: value
                    .message_deltas
                    .iter()
                    .map(I18nLocaleMessageDeltaInput::from)
                    .collect(),
                preflight_audit: I18nLocaleCatalogPreflightAuditInput {
                    status: I18nLocaleCatalogDeltaAuditStatusView::from(
                        value.preflight_audit.status,
                    ),
                    approval_status: infer_approval_status(&value.preflight_audit),
                    approved_protected_keys: BTreeSet::new(),
                    approved_placeholder_drift_keys: BTreeSet::new(),
                    approved_protected_locales: BTreeSet::new(),
                    findings: value
                        .preflight_audit
                        .findings
                        .iter()
                        .map(I18nLocaleCatalogAuditFindingInput::from)
                        .collect(),
                },
                tags: value.tags.clone(),
                metadata: value.metadata.clone(),
                payload_blake3_hex: value.payload_blake3_hex.clone(),
                content_blake3_hex: value.content_blake3_hex.clone(),
                expected_payload_blake3_hex: Some(expected_payload),
                expected_content_blake3_hex: Some(expected_content),
            }
        }
    }

    impl From<&I18nLocaleCatalogDeltaPatchQuarantineRecord>
        for I18nLocaleCatalogDeltaPatchQuarantineInput
    {
        fn from(value: &I18nLocaleCatalogDeltaPatchQuarantineRecord) -> Self {
            Self {
                original_path: normalize_path_slashes(&value.original_path),
                quarantine_path: normalize_path_slashes(&value.quarantine_path),
                reason: value.reason.clone(),
            }
        }
    }

    impl From<&I18nLocaleCatalogDeltaPatchRecoveryReport> for I18nLocaleCatalogDeltaPatchRecoveryInput {
        fn from(value: &I18nLocaleCatalogDeltaPatchRecoveryReport) -> Self {
            Self {
                source: I18nLocaleCatalogDeltaPatchRecoverySourceView::from(value.source),
                recovered_seq: value.recovered_summary.as_ref().map(|s| s.snapshot_seq),
                recovered_patch_id: value.recovered_summary.as_ref().map(|s| s.patch_id.clone()),
                cleaned_temp_files: value
                    .cleaned_temp_files
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
                quarantined_files: value
                    .quarantined_files
                    .iter()
                    .map(I18nLocaleCatalogDeltaPatchQuarantineInput::from)
                    .collect(),
                pruned_quarantine_files: value
                    .pruned_quarantine_files
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
            }
        }
    }

    impl I18nLocaleCatalogDeltaPatchPanelInput {
        /// 从持久化 `I18nLocaleCatalogDeltaPatchStore` 只读加载全部有效快照与保留上限元数据（不修改磁盘状态）。
        pub fn from_persist_store_readonly(
            store: &I18nLocaleCatalogDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            Self::from_persist_store_with_recovery_readonly(store, None)
        }

        /// 从持久化 `I18nLocaleCatalogDeltaPatchStore` 与可选 SafeRecover 报告只读构造检视输入（不修改磁盘状态）。
        pub fn from_persist_store_with_recovery_readonly(
            store: &I18nLocaleCatalogDeltaPatchStore,
            recovery: Option<&I18nLocaleCatalogDeltaPatchRecoveryReport>,
        ) -> Result<Self, InspectorError> {
            let active = store
                .load_active()
                .map_err(|err| InspectorError::Serialization {
                    format: "i18n_locale_catalog_delta_patch_store",
                    message: err.to_string(),
                })?;
            let history_summaries =
                store
                    .list_history()
                    .map_err(|err| InspectorError::Serialization {
                        format: "i18n_locale_catalog_delta_patch_store",
                        message: err.to_string(),
                    })?;

            let mut snapshots_by_seq =
                BTreeMap::<u64, I18nLocaleCatalogDeltaPatchSnapshotInput>::new();
            for summary in history_summaries {
                let snap = store
                    .load_history_sequence(summary.snapshot_seq)
                    .map_err(|err| InspectorError::Serialization {
                        format: "i18n_locale_catalog_delta_patch_store",
                        message: err.to_string(),
                    })?;
                snapshots_by_seq.insert(
                    snap.snapshot_seq,
                    I18nLocaleCatalogDeltaPatchSnapshotInput::from(&snap),
                );
            }

            let active_snapshot_seq = active.as_ref().map(|snap| snap.snapshot_seq);
            if let Some(active_snap) = &active {
                snapshots_by_seq.insert(
                    active_snap.snapshot_seq,
                    I18nLocaleCatalogDeltaPatchSnapshotInput::from(active_snap),
                );
            }

            let cfg = store.config();
            Ok(Self {
                active_snapshot_seq,
                snapshots: snapshots_by_seq.into_values().collect(),
                protected_locales: BTreeSet::new(),
                recovery: recovery.map(I18nLocaleCatalogDeltaPatchRecoveryInput::from),
                max_history_retention: Some(cfg.max_history),
                max_quarantine_retention: Some(cfg.max_quarantine_files),
                compare_before_seq: None,
                compare_after_seq: None,
            })
        }
    }

    impl I18nLocaleCatalogDeltaPatchPanel {
        /// 从持久化 `I18nLocaleCatalogDeltaPatchStore` 只读构建无头检视面板。
        pub fn from_persist_store_readonly(
            store: &I18nLocaleCatalogDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let input = I18nLocaleCatalogDeltaPatchPanelInput::from_persist_store_readonly(store)?;
            Ok(Self::from_input(&input))
        }

        /// 从持久化 `I18nLocaleCatalogDeltaPatchStore` 与可选 SafeRecover 报告只读构建无头检视面板。
        pub fn from_persist_store_with_recovery_readonly(
            store: &I18nLocaleCatalogDeltaPatchStore,
            recovery: Option<&I18nLocaleCatalogDeltaPatchRecoveryReport>,
        ) -> Result<Self, InspectorError> {
            let input =
                I18nLocaleCatalogDeltaPatchPanelInput::from_persist_store_with_recovery_readonly(
                    store, recovery,
                )?;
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

    fn make_record(
        key: &str,
        text: &str,
        status: I18nLocaleMessageStatusView,
        policy: I18nLocaleMessageProtectionPolicyView,
        placeholders: &[(&str, I18nLocalePlaceholderTypeView)],
    ) -> I18nLocaleMessageRecordInput {
        I18nLocaleMessageRecordInput {
            message_key: key.to_owned(),
            default_text: text.to_owned(),
            plural_forms: BTreeMap::new(),
            placeholders: placeholders
                .iter()
                .map(|(k, v)| ((*k).to_owned(), *v))
                .collect(),
            max_char_width: Some(64),
            status,
            protection_policy: policy,
            notes: String::new(),
        }
    }

    fn make_clean_snapshot(
        seq: u64,
        patch_id: &str,
        base_ch: char,
        target_ch: char,
    ) -> I18nLocaleCatalogDeltaPatchSnapshotInput {
        I18nLocaleCatalogDeltaPatchSnapshotInput {
            schema_version: 1,
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: patch_id.to_owned(),
            base_catalog_id: "core_ui".to_owned(),
            target_catalog_id: "core_ui".to_owned(),
            base_locale: "zh-CN".to_owned(),
            target_locale: "zh-CN".to_owned(),
            base_fallback_locale: "en-US".to_owned(),
            target_fallback_locale: "en-US".to_owned(),
            base_catalog_blake3_hex: hex64(base_ch),
            target_catalog_blake3_hex: hex64(target_ch),
            expected_base_catalog_blake3_hex: None,
            message_deltas: vec![I18nLocaleMessageDeltaInput {
                message_key: "hud.hp".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Add,
                base_entry: None,
                target_entry: Some(make_record(
                    "hud.hp",
                    "生命 {value}",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::Standard,
                    &[("value", I18nLocalePlaceholderTypeView::Integer)],
                )),
            }],
            preflight_audit: I18nLocaleCatalogPreflightAuditInput::default(),
            tags: BTreeSet::from(["release".to_owned()]),
            metadata: BTreeMap::from([("author".to_owned(), "loc-bot".to_owned())]),
            payload_blake3_hex: hex64('a'),
            content_blake3_hex: hex64('b'),
            expected_payload_blake3_hex: Some(hex64('a')),
            expected_content_blake3_hex: Some(hex64('b')),
        }
    }

    #[test]
    fn empty_input_produces_empty_health_and_valid_hash() {
        let panel = I18nLocaleCatalogDeltaPatchPanel::from_input(
            &I18nLocaleCatalogDeltaPatchPanelInput::default(),
        );
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            I18nLocaleCatalogDeltaPatchHealthStatus::Empty
        );
        assert_eq!(snap.summary.total_snapshot_count, 0);
        assert_eq!(
            snap.summary.locale_key_coverage_bps,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE
        );
        assert_eq!(
            snap.summary.placeholder_integrity_bps,
            I18N_LOCALE_CATALOG_DELTA_PATCH_PANEL_BPS_SCALE
        );
        assert_eq!(snap.summary.high_risk_mutation_exposure_bps, 0);
        assert!(snap.verify_state_hash());
    }

    #[test]
    fn order_independent_hashing_and_canonical_roundtrip() {
        let s1 = make_clean_snapshot(1, "patch-v1", '1', '2');
        let s2 = make_clean_snapshot(2, "patch-v2", '2', '3');

        let panel_ab =
            I18nLocaleCatalogDeltaPatchPanel::from_input(&I18nLocaleCatalogDeltaPatchPanelInput {
                active_snapshot_seq: Some(2),
                snapshots: vec![s1.clone(), s2.clone()],
                compare_before_seq: Some(1),
                compare_after_seq: Some(2),
                ..I18nLocaleCatalogDeltaPatchPanelInput::default()
            });
        let panel_ba =
            I18nLocaleCatalogDeltaPatchPanel::from_input(&I18nLocaleCatalogDeltaPatchPanelInput {
                active_snapshot_seq: Some(2),
                snapshots: vec![s2, s1],
                compare_before_seq: Some(1),
                compare_after_seq: Some(2),
                ..I18nLocaleCatalogDeltaPatchPanelInput::default()
            });

        let snap_ab = panel_ab.snapshot();
        let snap_ba = panel_ba.snapshot();
        assert_eq!(snap_ab.state_hash_blake3_hex, snap_ba.state_hash_blake3_hex);
        assert_eq!(snap_ab, snap_ba);

        let mut ron_buf = String::from("dirty_prefix");
        snap_ab
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron export");
        assert!(!ron_buf.contains('\r'));
        let parsed_ron =
            I18nLocaleCatalogDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron parse");
        assert_eq!(parsed_ron, snap_ab);

        let mut json_buf = String::from("dirty_prefix");
        snap_ab
            .to_deterministic_json_into(&mut json_buf)
            .expect("json export");
        assert!(!json_buf.contains('\r'));
        let parsed_json =
            I18nLocaleCatalogDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json parse");
        assert_eq!(parsed_json, snap_ab);

        let tampered_json = json_buf.replace("patch-v2", "patch-v9");
        assert!(
            I18nLocaleCatalogDeltaPatchPanelSnapshot::from_json_str(&tampered_json).is_err(),
            "tampered JSON must fail state hash check"
        );
    }

    #[test]
    fn detects_protected_mutation_placeholder_drift_tamper_and_risk_transitions() {
        let mut s1 = make_clean_snapshot(1, "patch-v1", '1', '2');
        s1.message_deltas = vec![
            I18nLocaleMessageDeltaInput {
                message_key: "legal.eula".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Modify,
                base_entry: Some(make_record(
                    "legal.eula",
                    "协议 {ver}",
                    I18nLocaleMessageStatusView::Locked,
                    I18nLocaleMessageProtectionPolicyView::Immutable,
                    &[("ver", I18nLocalePlaceholderTypeView::String)],
                )),
                target_entry: Some(make_record(
                    "legal.eula",
                    "新协议 {ver}",
                    I18nLocaleMessageStatusView::Locked,
                    I18nLocaleMessageProtectionPolicyView::Immutable,
                    &[("ver", I18nLocalePlaceholderTypeView::Integer)],
                )),
            },
            I18nLocaleMessageDeltaInput {
                message_key: "menu.quit".to_owned(),
                op: I18nLocaleCatalogDeltaOpKindView::Remove,
                base_entry: Some(make_record(
                    "menu.quit",
                    "退出",
                    I18nLocaleMessageStatusView::Reviewed,
                    I18nLocaleMessageProtectionPolicyView::Standard,
                    &[],
                )),
                target_entry: None,
            },
        ];
        s1.preflight_audit.approval_status =
            I18nLocaleCatalogDeltaApprovalStatusView::PendingReview;
        s1.expected_payload_blake3_hex = Some(hex64('f'));

        let s2 = make_clean_snapshot(2, "patch-v2", '2', '3');

        let panel =
            I18nLocaleCatalogDeltaPatchPanel::from_input(&I18nLocaleCatalogDeltaPatchPanelInput {
                active_snapshot_seq: Some(2),
                snapshots: vec![s1, s2],
                protected_locales: BTreeSet::from(["zh-CN".to_owned()]),
                compare_before_seq: Some(1),
                compare_after_seq: Some(2),
                ..I18nLocaleCatalogDeltaPatchPanelInput::default()
            });

        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            I18nLocaleCatalogDeltaPatchHealthStatus::Blocking
        );
        assert!(snap.alerts.iter().any(|a| {
            a.kind == I18nLocaleCatalogDeltaPatchAlertKind::ProtectedLocaleKeyUnauthorizedMutation
        }));
        assert!(
            snap.alerts.iter().any(|a| {
                a.kind == I18nLocaleCatalogDeltaPatchAlertKind::PlaceholderOrPluralDrift
            })
        );
        assert!(snap.alerts.iter().any(|a| {
            a.kind == I18nLocaleCatalogDeltaPatchAlertKind::UnapprovedHighRiskRemoval
        }));
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == I18nLocaleCatalogDeltaPatchAlertKind::PayloadDigestTampered)
        );

        let diff = snap.version_diff.as_ref().expect("version diff present");
        assert_eq!(
            diff.risk_transition.transition,
            I18nLocaleCatalogRiskTransitionKind::BlockingCleared
        );
        assert!(!diff.has_risk_regression());
        assert!(diff.verify_digest());

        let reverse_diff = panel
            .compare_sequences(2, 1)
            .expect("reverse compare must exist");
        assert_eq!(
            reverse_diff.risk_transition.transition,
            I18nLocaleCatalogRiskTransitionKind::NewBlocking
        );
        assert!(reverse_diff.has_risk_regression());
    }

    #[test]
    fn assets_bridge_projects_locale_catalog_delta_patch_and_diagnostics() {
        use unbound_engine_assets::i18n_locale_catalog_delta_patch::{
            LocaleCatalogManifest, diagnose_i18n_locale_catalog_delta,
            plan_i18n_locale_catalog_delta,
        };

        let base = LocaleCatalogManifest::builder()
            .with_catalog_id("main_story")
            .with_locale("zh-CN")
            .with_fallback_locale("en-US")
            .add_entry(
                LocaleMessageEntry::new(
                    "quest.title",
                    "启程 {chapter}",
                    BTreeMap::new(),
                    BTreeMap::from([("chapter".to_owned(), LocalePlaceholderType::Integer)]),
                    Some(48),
                    LocaleMessageStatus::Reviewed,
                    LocaleMessageProtectionPolicy::Standard,
                    "",
                )
                .expect("base entry"),
            )
            .build()
            .expect("base manifest");

        let target = LocaleCatalogManifest::builder()
            .with_catalog_id("main_story")
            .with_locale("zh-CN")
            .with_fallback_locale("en-US")
            .add_entry(
                LocaleMessageEntry::new(
                    "quest.title",
                    "新启程 {chapter}",
                    BTreeMap::new(),
                    BTreeMap::from([("chapter".to_owned(), LocalePlaceholderType::Integer)]),
                    Some(48),
                    LocaleMessageStatus::Reviewed,
                    LocaleMessageProtectionPolicy::Standard,
                    "",
                )
                .expect("target entry"),
            )
            .build()
            .expect("target manifest");

        let patch = plan_i18n_locale_catalog_delta(&base, &target, 1).expect("plan delta");
        let diag = diagnose_i18n_locale_catalog_delta(&base, &patch);
        let panel = I18nLocaleCatalogDeltaPatchPanel::from_assets_patch(
            1,
            "assets-v1",
            &patch,
            Some(&diag),
            I18nLocaleCatalogDeltaApprovalStatusView::Approved,
        );
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            I18nLocaleCatalogDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap.snapshots.len(), 1);
        assert!(snap.snapshots[0].payload_digest_valid);
        assert!(snap.snapshots[0].content_digest_valid);
        assert!(!snap.snapshots[0].baseline_digest_drifted);
        assert!(snap.verify_state_hash());
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn persist_store_readonly_bridge_loads_snapshots_and_recovery_report() {
        use unbound_engine_persist::i18n_locale_catalog_delta_patch_store::{
            I18nLocaleCatalogDeltaPatchFaultInjection, I18nLocaleCatalogDeltaPatchSnapshot,
            I18nLocaleCatalogDeltaPatchStore, I18nLocaleCatalogSnapshot,
            I18nLocaleMessageProtectionPolicy, I18nLocaleMessageRecord, I18nLocaleMessageStatus,
            I18nLocalePlaceholderType,
        };

        let unique_dir = std::env::temp_dir().join(format!(
            "unbound_i18n_catalog_delta_panel_unit_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&unique_dir);

        let store = I18nLocaleCatalogDeltaPatchStore::open(&unique_dir).expect("open store");
        let base_entries = [I18nLocaleMessageRecord::new(
            "ui.play",
            "开始 {slot}",
            BTreeMap::new(),
            BTreeMap::from([("slot".to_owned(), I18nLocalePlaceholderType::Integer)]),
            Some(32),
            I18nLocaleMessageStatus::Reviewed,
            I18nLocaleMessageProtectionPolicy::Standard,
            "",
        )
        .expect("base record")];
        let base_catalog =
            I18nLocaleCatalogSnapshot::new(1, "core_ui", "zh-CN", "en-US", base_entries)
                .expect("base catalog");

        let v1_entries = [I18nLocaleMessageRecord::new(
            "ui.play",
            "继续 {slot}",
            BTreeMap::new(),
            BTreeMap::from([("slot".to_owned(), I18nLocalePlaceholderType::Integer)]),
            Some(32),
            I18nLocaleMessageStatus::Reviewed,
            I18nLocaleMessageProtectionPolicy::Standard,
            "",
        )
        .expect("v1 record")];
        let v1_catalog = I18nLocaleCatalogSnapshot::new(2, "core_ui", "zh-CN", "en-US", v1_entries)
            .expect("v1 catalog");

        let snap1 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &base_catalog,
            &v1_catalog,
            1,
            1,
            "patch-store-v1",
            BTreeSet::from(["store".to_owned()]),
            BTreeMap::new(),
        )
        .expect("plan snap1");
        let _ = store.save_snapshot(&snap1).expect("save snap1");

        let v2_entries = [I18nLocaleMessageRecord::new(
            "ui.play",
            "进入游戏 {slot}",
            BTreeMap::new(),
            BTreeMap::from([("slot".to_owned(), I18nLocalePlaceholderType::Integer)]),
            Some(32),
            I18nLocaleMessageStatus::Reviewed,
            I18nLocaleMessageProtectionPolicy::Standard,
            "",
        )
        .expect("v2 record")];
        let v2_catalog = I18nLocaleCatalogSnapshot::new(3, "core_ui", "zh-CN", "en-US", v2_entries)
            .expect("v2 catalog");
        let snap2 = I18nLocaleCatalogDeltaPatchSnapshot::plan_from_catalogs(
            &v1_catalog,
            &v2_catalog,
            2,
            2,
            "patch-store-v2",
            BTreeSet::from(["store".to_owned()]),
            BTreeMap::new(),
        )
        .expect("plan snap2");
        let _ = store
            .save_snapshot_with_fault(
                &snap2,
                I18nLocaleCatalogDeltaPatchFaultInjection::SimulateHalfWriteCrash,
            )
            .expect_err("half-write crash must fail");
        let recovery = store.recover().expect("recover store");

        let panel = I18nLocaleCatalogDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            Some(&recovery),
        )
        .expect("readonly panel from store");
        let projected = panel.snapshot();
        assert_eq!(projected.summary.active_snapshot_seq, Some(1));
        assert_eq!(
            projected.summary.recovery_source,
            Some(I18nLocaleCatalogDeltaPatchRecoverySourceView::BackupRestored)
        );
        assert!(
            projected
                .alerts
                .iter()
                .any(|a| a.kind == I18nLocaleCatalogDeltaPatchAlertKind::SafeRecoverFallback)
        );
        assert!(projected.verify_state_hash());

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
