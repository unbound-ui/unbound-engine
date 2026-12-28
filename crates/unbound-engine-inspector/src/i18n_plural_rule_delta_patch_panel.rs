//! # i18n 复数规则与占位符契约增量补丁调试面板（Spec #297）
//!
//! 面向 `unbound-engine-inspector` 的确定性、只读增量补丁诊断面板：
//! - 零新增依赖，严格使用 `BTreeMap` / `BTreeSet` 保证确定性排序；
//! - 所有比例/覆盖率与健康评分采用 `bps` 整数（`10_000 = 100.00%`，零浮点）；
//! - 校验受保护的 `base_locale`、`protected_key_prefixes` 命名空间前缀与受保护规则/契约门禁；
//! - 提供零副作用 `simulate_apply_and_rollback` 沙盒试演与回滚对比、BLAKE3 完整性与篡改检测；
//! - 提供规范化 LF 换行的 RON / JSON 确定性导出（含 `*_into` 缓冲复用接口）；
//! - 在 `#[cfg(feature = "debug-overlay")]` 下提供对接 `unbound_engine_persist::i18n_plural_rule_delta_patch_store`
//!   的只读桥接层，不触碰 `overlay.rs` 且不泄露持久化内部类型至默认特性公共签名。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::i18n_plural_rule_delta_patch::{
    I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION, I18nPluralRuleDeltaDiagnosticCode,
    I18nPluralRuleDeltaDiagnosticSeverity, I18nPluralRuleDeltaOpKind, I18nPluralRuleDeltaPatch,
    I18nPluralRuleDeltaPreflightOptions, I18nPluralRuleSnapshot,
    apply_i18n_plural_rule_delta_cloned_with_options, apply_i18n_plural_rule_delta_rollback_cloned,
    build_i18n_plural_rule_rollback_plan, verify_i18n_plural_rule_delta_with_options,
};

#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
    I18nPluralProtectedPrefixOpKind as PersistProtectedPrefixOpKind,
    I18nPluralRuleDeltaAuditSeverity as PersistAuditSeverity,
    I18nPluralRuleDeltaOpKind as PersistOpKind,
    I18nPluralRuleDeltaPatchRecoveryReport as PersistRecoveryReport,
    I18nPluralRuleDeltaPatchRecoverySource as PersistRecoverySource,
    I18nPluralRuleDeltaPatchSnapshot as PersistPatchSnapshot,
    I18nPluralRuleDeltaPatchStore as PersistPatchStore,
    I18nPluralRuleDeltaPreflightVerdict as PersistPreflightVerdict,
};

use crate::error::InspectorError;

/// 面板快照模式版本号。
pub const I18N_PLURAL_RULE_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;
/// 面板万分比基准（`10_000 = 100.00%`）。
pub const I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;
/// 面板状态哈希 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-plural-rule-delta-patch-panel.v1";
/// 版本对比摘要 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-plural-rule-delta-patch-diff.v1";
/// 校验报告摘要 BLAKE3 域分离标签。
pub const I18N_PLURAL_RULE_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector.i18n-plural-rule-delta-patch-report.v1";

// ============================================================================
// 解耦视图枚举
// ============================================================================

/// 面板告警与审计严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPatchSeverity {
    /// 信息提示。
    Info,
    /// 警告（存在风险或需人工关注）。
    Warning,
    /// 严重（被阻断、篡改或回滚不一致）。
    Critical,
}

impl I18nPluralRuleDeltaPatchSeverity {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPatchHealthStatus {
    /// 健康（零阻断、零篡改、零严重告警）。
    Healthy,
    /// 存在一般警告或受保护变更提示。
    Warning,
    /// 降级（发生恢复/隔离或多项警告）。
    Degraded,
    /// 阻断（存在审批拦截、摘要篡改或审计链断裂）。
    Blocked,
}

impl I18nPluralRuleDeltaPatchHealthStatus {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Degraded => "degraded",
            Self::Blocked => "blocked",
        }
    }
}

/// 增量条目操作类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaOpKindView {
    /// 新增。
    Add,
    /// 更新。
    Update,
    /// 删除。
    Remove,
}

impl I18nPluralRuleDeltaOpKindView {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }
}

impl From<I18nPluralRuleDeltaOpKind> for I18nPluralRuleDeltaOpKindView {
    fn from(value: I18nPluralRuleDeltaOpKind) -> Self {
        match value {
            I18nPluralRuleDeltaOpKind::Add => Self::Add,
            I18nPluralRuleDeltaOpKind::Update => Self::Update,
            I18nPluralRuleDeltaOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistOpKind> for I18nPluralRuleDeltaOpKindView {
    fn from(value: PersistOpKind) -> Self {
        match value {
            PersistOpKind::Add => Self::Add,
            PersistOpKind::Update => Self::Update,
            PersistOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectedPrefixOpKind> for I18nPluralRuleDeltaOpKindView {
    fn from(value: PersistProtectedPrefixOpKind) -> Self {
        match value {
            PersistProtectedPrefixOpKind::Add => Self::Add,
            PersistProtectedPrefixOpKind::Remove => Self::Remove,
        }
    }
}

/// 增量条目所属领域类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaEntryDomainView {
    /// 基线默认语种（`base_locale`）。
    BaseLocale,
    /// 受保护消息键前缀（`protected_key_prefixes`）。
    ProtectedPrefix,
    /// 语种复数规则集（`plural_rules`）。
    LocaleRule,
    /// 占位符格式契约（`placeholder_contracts`）。
    PlaceholderContract,
    /// 扩展元数据（`metadata`）。
    Metadata,
}

impl I18nPluralRuleDeltaEntryDomainView {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaseLocale => "base_locale",
            Self::ProtectedPrefix => "protected_prefix",
            Self::LocaleRule => "locale_rule",
            Self::PlaceholderContract => "placeholder_contract",
            Self::Metadata => "metadata",
        }
    }
}

/// 预检裁决状态视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPreflightVerdictView {
    /// 放行。
    Approved,
    /// 带警告放行。
    Warning,
    /// 阻断。
    Blocked,
}

impl I18nPluralRuleDeltaPreflightVerdictView {
    /// 返回规范化小写字符串标识。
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
impl From<PersistPreflightVerdict> for I18nPluralRuleDeltaPreflightVerdictView {
    fn from(value: PersistPreflightVerdict) -> Self {
        match value {
            PersistPreflightVerdict::Approved => Self::Approved,
            PersistPreflightVerdict::Warning => Self::Warning,
            PersistPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

/// 审计条目严重度视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaAuditSeverityView {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 阻断错误。
    Blocked,
}

impl I18nPluralRuleDeltaAuditSeverityView {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }
}

impl From<I18nPluralRuleDeltaDiagnosticSeverity> for I18nPluralRuleDeltaAuditSeverityView {
    fn from(value: I18nPluralRuleDeltaDiagnosticSeverity) -> Self {
        match value {
            I18nPluralRuleDeltaDiagnosticSeverity::Info => Self::Info,
            I18nPluralRuleDeltaDiagnosticSeverity::Warning => Self::Warning,
            I18nPluralRuleDeltaDiagnosticSeverity::Error => Self::Blocked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistAuditSeverity> for I18nPluralRuleDeltaAuditSeverityView {
    fn from(value: PersistAuditSeverity) -> Self {
        match value {
            PersistAuditSeverity::Info => Self::Info,
            PersistAuditSeverity::Warning => Self::Warning,
            PersistAuditSeverity::Blocked => Self::Blocked,
        }
    }
}

/// 持久化恢复来源视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPatchRecoverySourceView {
    /// 活动主文件。
    Active,
    /// 活动备份文件。
    Backup,
    /// 历史快照回退。
    History,
}

impl I18nPluralRuleDeltaPatchRecoverySourceView {
    /// 返回规范化小写字符串标识。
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
impl From<PersistRecoverySource> for I18nPluralRuleDeltaPatchRecoverySourceView {
    fn from(value: PersistRecoverySource) -> Self {
        match value {
            PersistRecoverySource::Active => Self::Active,
            PersistRecoverySource::Backup => Self::Backup,
            PersistRecoverySource::History => Self::History,
        }
    }
}

/// 面板诊断告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPatchAlertKind {
    /// 预检裁决被阻断。
    AuditBlocked,
    /// 预检存在警告。
    AuditWarning,
    /// 内容 BLAKE3 摘要篡改或失配。
    ContentDigestTampered,
    /// 审计链哈希篡改或失配。
    AuditHashTampered,
    /// 历史快照间 `prev_audit_hash` 链断裂。
    AuditChainBroken,
    /// 变更触及受保护 `base_locale`。
    ProtectedBaseLocaleMutation,
    /// 变更触及受保护语种复数规则。
    ProtectedLocaleMutation,
    /// 变更触及受保护占位符契约。
    ProtectedContractMutation,
    /// 变更触及受保护命名空间前缀（`protected_key_prefixes`）。
    ProtectedPrefixMutation,
    /// 语种复数规则缺失 `Other` 兜底分支。
    MissingOtherFallbackBranch,
    /// 受保护变更缺少审批门禁说明或口令。
    ApprovalGateUnmet,
    /// 存储层触发了崩溃恢复动作。
    RecoveryTriggered,
    /// 存储层隔离目录存在损坏文件。
    QuarantinePresent,
    /// 沙盒试演应用失败。
    SimulationFailed,
    /// 沙盒回滚结果与基线快照不一致。
    RollbackMismatch,
}

impl I18nPluralRuleDeltaPatchAlertKind {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuditBlocked => "audit_blocked",
            Self::AuditWarning => "audit_warning",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::AuditHashTampered => "audit_hash_tampered",
            Self::AuditChainBroken => "audit_chain_broken",
            Self::ProtectedBaseLocaleMutation => "protected_base_locale_mutation",
            Self::ProtectedLocaleMutation => "protected_locale_mutation",
            Self::ProtectedContractMutation => "protected_contract_mutation",
            Self::ProtectedPrefixMutation => "protected_prefix_mutation",
            Self::MissingOtherFallbackBranch => "missing_other_fallback_branch",
            Self::ApprovalGateUnmet => "approval_gate_unmet",
            Self::RecoveryTriggered => "recovery_triggered",
            Self::QuarantinePresent => "quarantine_present",
            Self::SimulationFailed => "simulation_failed",
            Self::RollbackMismatch => "rollback_mismatch",
        }
    }
}

/// 快照列表排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaPatchSortOrder {
    /// 按序号升序。
    SequenceAsc,
    /// 按序号降序（最新优先）。
    SequenceDesc,
    /// 按严重度降序，再按序号降序。
    SeverityDesc,
    /// 按变更条目数降序，再按序号降序。
    ChangeCountDesc,
    /// 按补丁 ID 字典序升序。
    PatchIdAsc,
}

/// 增量条目列表排序策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaEntrySortOrder {
    /// 按领域类别与键名升序。
    DomainAndKeyAsc,
    /// 受保护条目优先，再按领域与键名升序。
    ProtectedFirst,
    /// 按操作类型再按键名升序。
    OpKindThenKey,
}

/// 版本差异变化类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nPluralRuleDeltaDiffKindView {
    /// 仅新版本存在。
    Added,
    /// 仅旧版本存在。
    Removed,
    /// 两个版本均存在但内容/操作发生变化。
    Modified,
}

impl I18nPluralRuleDeltaDiffKindView {
    /// 返回规范化小写字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

// ============================================================================
// 纯 const fn 严重度分类器
// ============================================================================

/// 将预检裁决映射为面板严重度。
#[must_use]
pub const fn classify_plural_rule_delta_verdict_severity(
    verdict: I18nPluralRuleDeltaPreflightVerdictView,
) -> I18nPluralRuleDeltaPatchSeverity {
    match verdict {
        I18nPluralRuleDeltaPreflightVerdictView::Approved => I18nPluralRuleDeltaPatchSeverity::Info,
        I18nPluralRuleDeltaPreflightVerdictView::Warning => {
            I18nPluralRuleDeltaPatchSeverity::Warning
        }
        I18nPluralRuleDeltaPreflightVerdictView::Blocked => {
            I18nPluralRuleDeltaPatchSeverity::Critical
        }
    }
}

/// 将单条审计发现的严重度映射为面板严重度。
#[must_use]
pub const fn classify_plural_rule_delta_audit_severity(
    severity: I18nPluralRuleDeltaAuditSeverityView,
) -> I18nPluralRuleDeltaPatchSeverity {
    match severity {
        I18nPluralRuleDeltaAuditSeverityView::Info => I18nPluralRuleDeltaPatchSeverity::Info,
        I18nPluralRuleDeltaAuditSeverityView::Warning => I18nPluralRuleDeltaPatchSeverity::Warning,
        I18nPluralRuleDeltaAuditSeverityView::Blocked => I18nPluralRuleDeltaPatchSeverity::Critical,
    }
}

/// 将告警类型映射为面板严重度。
#[must_use]
pub const fn classify_plural_rule_delta_alert_severity(
    kind: I18nPluralRuleDeltaPatchAlertKind,
) -> I18nPluralRuleDeltaPatchSeverity {
    match kind {
        I18nPluralRuleDeltaPatchAlertKind::AuditBlocked
        | I18nPluralRuleDeltaPatchAlertKind::ContentDigestTampered
        | I18nPluralRuleDeltaPatchAlertKind::AuditHashTampered
        | I18nPluralRuleDeltaPatchAlertKind::AuditChainBroken
        | I18nPluralRuleDeltaPatchAlertKind::ProtectedBaseLocaleMutation
        | I18nPluralRuleDeltaPatchAlertKind::MissingOtherFallbackBranch
        | I18nPluralRuleDeltaPatchAlertKind::ApprovalGateUnmet
        | I18nPluralRuleDeltaPatchAlertKind::SimulationFailed
        | I18nPluralRuleDeltaPatchAlertKind::RollbackMismatch => {
            I18nPluralRuleDeltaPatchSeverity::Critical
        }
        I18nPluralRuleDeltaPatchAlertKind::AuditWarning
        | I18nPluralRuleDeltaPatchAlertKind::ProtectedLocaleMutation
        | I18nPluralRuleDeltaPatchAlertKind::ProtectedContractMutation
        | I18nPluralRuleDeltaPatchAlertKind::ProtectedPrefixMutation
        | I18nPluralRuleDeltaPatchAlertKind::RecoveryTriggered
        | I18nPluralRuleDeltaPatchAlertKind::QuarantinePresent => {
            I18nPluralRuleDeltaPatchSeverity::Warning
        }
    }
}

/// 根据恢复报告动作统计分类严重度。
#[must_use]
pub const fn classify_plural_rule_delta_recovery_severity(
    quarantined_count: usize,
    restored_from: Option<I18nPluralRuleDeltaPatchRecoverySourceView>,
    removed_temp_count: usize,
) -> I18nPluralRuleDeltaPatchSeverity {
    if quarantined_count > 0 {
        return I18nPluralRuleDeltaPatchSeverity::Critical;
    }
    match restored_from {
        Some(I18nPluralRuleDeltaPatchRecoverySourceView::Backup)
        | Some(I18nPluralRuleDeltaPatchRecoverySourceView::History) => {
            I18nPluralRuleDeltaPatchSeverity::Warning
        }
        _ if removed_temp_count > 0 => I18nPluralRuleDeltaPatchSeverity::Warning,
        _ => I18nPluralRuleDeltaPatchSeverity::Info,
    }
}

// ============================================================================
// 解耦输入数据结构
// ============================================================================

/// 单条预检/诊断发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaAuditFindingInput {
    /// 诊断编码。
    pub code: String,
    /// 严重级别。
    pub severity: I18nPluralRuleDeltaAuditSeverityView,
    /// 关联目标（语种、消息键、前缀或工作区 ID）。
    pub target: String,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 单条增量变更条目输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaEntryInput {
    /// 变更领域。
    pub domain: I18nPluralRuleDeltaEntryDomainView,
    /// 变更键（如语种标签、消息键、前缀或元数据键）。
    pub key: String,
    /// 操作类型。
    pub op: I18nPluralRuleDeltaOpKindView,
    /// 是否命中受保护目标（`protected == true` 的规则/契约，或 `base_locale` / 受保护前缀）。
    pub protected_target: bool,
    /// 若命中 `protected_key_prefixes`，记录匹配到的前缀。
    pub protected_prefix_matched: Option<String>,
    /// 是否影响基线默认语种 `base_locale`。
    pub base_locale_affected: bool,
    /// 变更后语种复数规则是否缺失 `Other` 兜底分支。
    pub missing_other_fallback: bool,
    /// 变更前复数分支数（仅 `LocaleRule` 有效）。
    pub previous_branch_count: u32,
    /// 变更后复数分支数（仅 `LocaleRule` 有效）。
    pub next_branch_count: u32,
    /// 变更前占位符槽位数（仅 `PlaceholderContract` 有效）。
    pub previous_slot_count: u32,
    /// 变更后占位符槽位数（仅 `PlaceholderContract` 有效）。
    pub next_slot_count: u32,
    /// 简明摘要文本。
    pub summary: String,
}

/// 单个增量补丁快照输入（支持从 `unbound-engine-assets` 或 `debug-overlay` 下的 `persist` 构造）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchSnapshotInput {
    /// 补丁模式版本。
    pub schema_version: u32,
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 递增序号。
    pub sequence: u64,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线默认语种。
    pub base_locale: String,
    /// 受保护消息键前缀集合（有序）。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 基线版本号。
    pub base_revision: u64,
    /// 目标版本号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 十六进制摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 十六进制摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱审计链哈希（首条可为空）。
    pub prev_audit_hash: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 变更原因。
    pub reason: String,
    /// 是否修改了 `base_locale`。
    pub base_locale_changed: bool,
    /// 变更后的目标 `base_locale`（若有）。
    pub next_base_locale: Option<String>,
    /// 增量条目列表。
    pub entries: Vec<I18nPluralRuleDeltaEntryInput>,
    /// 审批备注列表。
    pub approval_notes: Vec<String>,
    /// 预检裁决。
    pub verdict: I18nPluralRuleDeltaPreflightVerdictView,
    /// 预检/诊断发现。
    pub findings: Vec<I18nPluralRuleDeltaAuditFindingInput>,
    /// 宣称的内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 重算期望的内容 BLAKE3 摘要（若提供且与 `content_blake3_hex` 不一致则触发篡改告警）。
    pub expected_content_blake3_hex: Option<String>,
    /// 宣称的审计链哈希。
    pub audit_hash: String,
    /// 重算期望的审计链哈希（若提供且与 `audit_hash` 不一致则触发篡改告警）。
    pub expected_audit_hash: Option<String>,
}

impl I18nPluralRuleDeltaPatchSnapshotInput {
    /// 从上游资产层 `I18nPluralRuleDeltaPatch`（及可选基线快照与预检配置）构造面板输入。
    ///
    /// 自动执行：
    /// - 载荷与补丁 BLAKE3 摘要重算（检测摘要篡改）；
    /// - 受保护 `base_locale`、`protected_key_prefixes`、受保护语种与契约门禁校验；
    /// - 若传入 `base_snapshot`，自动运行 `verify_i18n_plural_rule_delta_with_options` 收集完整诊断。
    #[must_use]
    pub fn from_assets_patch(
        patch: &I18nPluralRuleDeltaPatch,
        base_snapshot: Option<&I18nPluralRuleSnapshot>,
        sequence: u64,
        patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nPluralRuleDeltaPreflightOptions,
    ) -> Self {
        let base_locale = base_snapshot
            .map(|s| s.base_locale.clone())
            .or_else(|| patch.base_locale_delta.as_ref().map(|d| d.previous.clone()))
            .unwrap_or_default();

        let mut protected_key_prefixes: BTreeSet<String> = base_snapshot
            .map(|s| s.protected_key_prefixes.clone())
            .unwrap_or_default();
        for delta in &patch.protected_prefix_deltas {
            if delta.op == I18nPluralRuleDeltaOpKind::Remove {
                protected_key_prefixes.insert(delta.prefix.clone());
            }
        }

        let mut entries = Vec::new();
        let mut findings = Vec::new();

        if let Some(base_delta) = &patch.base_locale_delta {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::BaseLocale,
                key: format!("{} -> {}", base_delta.previous, base_delta.next),
                op: I18nPluralRuleDeltaOpKindView::Update,
                protected_target: true,
                protected_prefix_matched: None,
                base_locale_affected: true,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "base_locale changed from `{}` to `{}`",
                    base_delta.previous, base_delta.next
                ),
            });
        }

        for prefix_delta in &patch.protected_prefix_deltas {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::ProtectedPrefix,
                key: prefix_delta.prefix.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(prefix_delta.op),
                protected_target: true,
                protected_prefix_matched: Some(prefix_delta.prefix.clone()),
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "protected prefix `{}` ({})",
                    prefix_delta.prefix,
                    I18nPluralRuleDeltaOpKindView::from(prefix_delta.op).as_str()
                ),
            });
        }

        for locale_delta in &patch.locale_rule_deltas {
            let is_base = !base_locale.is_empty() && locale_delta.locale == base_locale;
            let is_protected_rule = is_base
                || locale_delta.previous.as_ref().is_some_and(|r| r.protected)
                || locale_delta.next.as_ref().is_some_and(|r| r.protected)
                || base_snapshot.is_some_and(|s| s.is_locale_protected(&locale_delta.locale));
            let missing_other = locale_delta
                .next
                .as_ref()
                .is_some_and(|r| !r.has_other_fallback());
            let prev_branches = locale_delta
                .previous
                .as_ref()
                .map_or(0, |r| u32::try_from(r.branches.len()).unwrap_or(u32::MAX));
            let next_branches = locale_delta
                .next
                .as_ref()
                .map_or(0, |r| u32::try_from(r.branches.len()).unwrap_or(u32::MAX));

            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::LocaleRule,
                key: locale_delta.locale.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(locale_delta.op),
                protected_target: is_protected_rule,
                protected_prefix_matched: None,
                base_locale_affected: is_base,
                missing_other_fallback: missing_other,
                previous_branch_count: prev_branches,
                next_branch_count: next_branches,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "locale `{}` {} (branches {} -> {})",
                    locale_delta.locale,
                    I18nPluralRuleDeltaOpKindView::from(locale_delta.op).as_str(),
                    prev_branches,
                    next_branches
                ),
            });
        }

        for contract_delta in &patch.placeholder_contract_deltas {
            let matched_prefix =
                match_protected_prefix(&contract_delta.message_key, &protected_key_prefixes);
            let is_protected_contract = matched_prefix.is_some()
                || contract_delta
                    .previous
                    .as_ref()
                    .is_some_and(|c| c.protected)
                || contract_delta.next.as_ref().is_some_and(|c| c.protected)
                || base_snapshot.is_some_and(|s| s.is_key_protected(&contract_delta.message_key));
            let prev_slots = contract_delta
                .previous
                .as_ref()
                .map_or(0, |c| u32::try_from(c.slots.len()).unwrap_or(u32::MAX));
            let next_slots = contract_delta
                .next
                .as_ref()
                .map_or(0, |c| u32::try_from(c.slots.len()).unwrap_or(u32::MAX));

            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::PlaceholderContract,
                key: contract_delta.message_key.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(contract_delta.op),
                protected_target: is_protected_contract,
                protected_prefix_matched: matched_prefix,
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: prev_slots,
                next_slot_count: next_slots,
                summary: format!(
                    "contract `{}` {} (slots {} -> {})",
                    contract_delta.message_key,
                    I18nPluralRuleDeltaOpKindView::from(contract_delta.op).as_str(),
                    prev_slots,
                    next_slots
                ),
            });
        }

        for meta_delta in &patch.metadata_deltas {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::Metadata,
                key: meta_delta.key.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(meta_delta.op),
                protected_target: false,
                protected_prefix_matched: None,
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "metadata `{}` ({})",
                    meta_delta.key,
                    I18nPluralRuleDeltaOpKindView::from(meta_delta.op).as_str()
                ),
            });
        }

        let mut digest_scratch = Vec::new();
        let recomputed_payload = patch.compute_payload_digest_blake3_into(&mut digest_scratch);
        let recomputed_patch = patch.compute_patch_digest_blake3_into(&mut digest_scratch);

        let expected_payload_hex = encode_hex32(&recomputed_payload);
        let claimed_payload_hex = encode_hex32(&patch.payload_digest_blake3);
        let expected_patch_hex = encode_hex32(&recomputed_patch);
        let claimed_patch_hex = encode_hex32(&patch.patch_digest_blake3);

        let verdict = if let Some(snapshot) = base_snapshot {
            let report = verify_i18n_plural_rule_delta_with_options(snapshot, patch, options);
            for diag in &report.diagnostic_report.diagnostics {
                findings.push(I18nPluralRuleDeltaAuditFindingInput {
                    code: format!("{:?}", diag.code),
                    severity: I18nPluralRuleDeltaAuditSeverityView::from(diag.severity),
                    target: diag.subject.clone(),
                    message: diag.message.clone(),
                });
            }
            if !report.verified || report.error_count > 0 {
                I18nPluralRuleDeltaPreflightVerdictView::Blocked
            } else if report.warning_count > 0 {
                I18nPluralRuleDeltaPreflightVerdictView::Warning
            } else {
                I18nPluralRuleDeltaPreflightVerdictView::Approved
            }
        } else {
            let mut blocked = false;
            if recomputed_payload != patch.payload_digest_blake3 {
                blocked = true;
                findings.push(I18nPluralRuleDeltaAuditFindingInput {
                    code: "PayloadDigestTampered".to_owned(),
                    severity: I18nPluralRuleDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message: "payload_digest_blake3 does not match recomputed payload digest"
                        .to_owned(),
                });
            }
            if recomputed_patch != patch.patch_digest_blake3 {
                blocked = true;
                findings.push(I18nPluralRuleDeltaAuditFindingInput {
                    code: "PatchDigestTampered".to_owned(),
                    severity: I18nPluralRuleDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message: "patch_digest_blake3 does not match recomputed patch digest"
                        .to_owned(),
                });
            }
            if !options.allow_protected_mutation
                && entries.iter().any(|entry| entry.protected_target)
            {
                blocked = true;
                findings.push(I18nPluralRuleDeltaAuditFindingInput {
                    code: "ProtectedMutationGate".to_owned(),
                    severity: I18nPluralRuleDeltaAuditSeverityView::Blocked,
                    target: patch.workspace_id.clone(),
                    message:
                        "protected base_locale, prefix, locale rule, or contract mutation blocked"
                            .to_owned(),
                });
            }
            if blocked {
                I18nPluralRuleDeltaPreflightVerdictView::Blocked
            } else if entries.iter().any(|entry| entry.protected_target) {
                I18nPluralRuleDeltaPreflightVerdictView::Warning
            } else {
                I18nPluralRuleDeltaPreflightVerdictView::Approved
            }
        };

        let approval_notes = options
            .approval_token
            .as_ref()
            .map(|token| vec![format!("approval_token:{token}")])
            .unwrap_or_default();

        Self {
            schema_version: patch.schema_version,
            patch_id: patch_id.into(),
            sequence,
            workspace_id: patch.workspace_id.clone(),
            base_locale,
            protected_key_prefixes,
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_snapshot_blake3_hex: encode_hex32(&patch.base_digest_blake3),
            target_snapshot_blake3_hex: encode_hex32(&patch.target_digest_blake3),
            prev_audit_hash: None,
            author: author.into(),
            reason: reason.into(),
            base_locale_changed: patch.base_locale_delta.is_some(),
            next_base_locale: patch.base_locale_delta.as_ref().map(|d| d.next.clone()),
            entries,
            approval_notes,
            verdict,
            findings,
            content_blake3_hex: claimed_payload_hex,
            expected_content_blake3_hex: Some(expected_payload_hex),
            audit_hash: claimed_patch_hex,
            expected_audit_hash: Some(expected_patch_hex),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistPatchSnapshot> for I18nPluralRuleDeltaPatchSnapshotInput {
    fn from(snapshot: &PersistPatchSnapshot) -> Self {
        let mut entries = Vec::new();

        if let Some(base_delta) = &snapshot.base_locale_delta {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::BaseLocale,
                key: format!("{} -> {}", base_delta.before, base_delta.after),
                op: I18nPluralRuleDeltaOpKindView::Update,
                protected_target: true,
                protected_prefix_matched: None,
                base_locale_affected: true,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "base_locale changed from `{}` to `{}`",
                    base_delta.before, base_delta.after
                ),
            });
        }

        for (prefix, delta) in &snapshot.protected_prefix_deltas {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::ProtectedPrefix,
                key: prefix.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(delta.kind),
                protected_target: true,
                protected_prefix_matched: Some(prefix.clone()),
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "protected prefix `{prefix}` ({})",
                    I18nPluralRuleDeltaOpKindView::from(delta.kind).as_str()
                ),
            });
        }

        for (locale, delta) in &snapshot.locale_rule_deltas {
            let is_base = locale == &snapshot.base_locale;
            let is_protected = is_base
                || delta.before.as_ref().is_some_and(|r| r.protected)
                || delta.after.as_ref().is_some_and(|r| r.protected);
            let missing_other = delta
                .after
                .as_ref()
                .is_some_and(|r| !r.has_other_fallback());
            let prev_branches = delta
                .before
                .as_ref()
                .map_or(0, |r| u32::try_from(r.branches.len()).unwrap_or(u32::MAX));
            let next_branches = delta
                .after
                .as_ref()
                .map_or(0, |r| u32::try_from(r.branches.len()).unwrap_or(u32::MAX));
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::LocaleRule,
                key: locale.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(delta.kind),
                protected_target: is_protected,
                protected_prefix_matched: None,
                base_locale_affected: is_base,
                missing_other_fallback: missing_other,
                previous_branch_count: prev_branches,
                next_branch_count: next_branches,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "locale `{locale}` {} (branches {} -> {})",
                    I18nPluralRuleDeltaOpKindView::from(delta.kind).as_str(),
                    prev_branches,
                    next_branches
                ),
            });
        }

        for (message_key, delta) in &snapshot.placeholder_contract_deltas {
            let matched_prefix =
                match_protected_prefix(message_key, &snapshot.protected_key_prefixes);
            let is_protected = matched_prefix.is_some()
                || delta.before.as_ref().is_some_and(|c| c.protected)
                || delta.after.as_ref().is_some_and(|c| c.protected);
            let prev_slots = delta
                .before
                .as_ref()
                .map_or(0, |c| u32::try_from(c.slots.len()).unwrap_or(u32::MAX));
            let next_slots = delta
                .after
                .as_ref()
                .map_or(0, |c| u32::try_from(c.slots.len()).unwrap_or(u32::MAX));
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::PlaceholderContract,
                key: message_key.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(delta.kind),
                protected_target: is_protected,
                protected_prefix_matched: matched_prefix,
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: prev_slots,
                next_slot_count: next_slots,
                summary: format!(
                    "contract `{message_key}` {} (slots {} -> {})",
                    I18nPluralRuleDeltaOpKindView::from(delta.kind).as_str(),
                    prev_slots,
                    next_slots
                ),
            });
        }

        for (meta_key, delta) in &snapshot.metadata_deltas {
            entries.push(I18nPluralRuleDeltaEntryInput {
                domain: I18nPluralRuleDeltaEntryDomainView::Metadata,
                key: meta_key.clone(),
                op: I18nPluralRuleDeltaOpKindView::from(delta.kind),
                protected_target: false,
                protected_prefix_matched: None,
                base_locale_affected: false,
                missing_other_fallback: false,
                previous_branch_count: 0,
                next_branch_count: 0,
                previous_slot_count: 0,
                next_slot_count: 0,
                summary: format!(
                    "metadata `{meta_key}` ({})",
                    I18nPluralRuleDeltaOpKindView::from(delta.kind).as_str()
                ),
            });
        }

        let findings = snapshot
            .preflight_audit
            .findings
            .iter()
            .map(|f| I18nPluralRuleDeltaAuditFindingInput {
                code: f.code.clone(),
                severity: I18nPluralRuleDeltaAuditSeverityView::from(f.severity),
                target: f.target.clone(),
                message: f.message.clone(),
            })
            .collect();

        let expected_content_blake3_hex = snapshot.compute_content_blake3_hex().ok();
        let expected_audit_hash = snapshot.compute_audit_hash().ok();

        Self {
            schema_version: snapshot.schema_version,
            patch_id: snapshot.patch_id.clone(),
            sequence: snapshot.sequence,
            workspace_id: snapshot.workspace_id.clone(),
            base_locale: snapshot.base_locale.clone(),
            protected_key_prefixes: snapshot.protected_key_prefixes.clone(),
            base_revision: snapshot.base_revision,
            target_revision: snapshot.target_revision,
            base_snapshot_blake3_hex: snapshot.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: snapshot.target_snapshot_blake3_hex.clone(),
            prev_audit_hash: snapshot.prev_audit_hash.clone(),
            author: snapshot.author.clone(),
            reason: snapshot.reason.clone(),
            base_locale_changed: snapshot.base_locale_delta.is_some(),
            next_base_locale: snapshot.base_locale_delta.as_ref().map(|d| d.after.clone()),
            entries,
            approval_notes: snapshot
                .approval_notes
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect(),
            verdict: I18nPluralRuleDeltaPreflightVerdictView::from(
                snapshot.preflight_audit.verdict,
            ),
            findings,
            content_blake3_hex: snapshot.content_blake3_hex.clone(),
            expected_content_blake3_hex,
            audit_hash: snapshot.audit_hash.clone(),
            expected_audit_hash,
        }
    }
}

/// 隔离记录输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchQuarantineInput {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离后的文件路径。
    pub quarantined_path: String,
    /// 隔离原因。
    pub reason: String,
}

/// 崩溃恢复报告输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchRecoveryInput {
    /// 清理的临时文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的备份文件列表。
    pub cleaned_backups: Vec<String>,
    /// 隔离的损坏文件记录。
    pub quarantined_files: Vec<I18nPluralRuleDeltaPatchQuarantineInput>,
    /// 裁剪的历史隔离文件。
    pub pruned_quarantine_files: Vec<String>,
    /// 恢复来源。
    pub restored_from: Option<I18nPluralRuleDeltaPatchRecoverySourceView>,
    /// 恢复后的活动序号。
    pub active_sequence: Option<u64>,
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistRecoveryReport> for I18nPluralRuleDeltaPatchRecoveryInput {
    fn from(report: &PersistRecoveryReport) -> Self {
        Self {
            removed_temp_files: report.removed_temp_files.clone(),
            cleaned_backups: report.cleaned_backups.clone(),
            quarantined_files: report
                .quarantined_files
                .iter()
                .map(|item| I18nPluralRuleDeltaPatchQuarantineInput {
                    original_path: item.original_path.clone(),
                    quarantined_path: item.quarantined_path.clone(),
                    reason: item.reason.clone(),
                })
                .collect(),
            pruned_quarantine_files: report.pruned_quarantine_files.clone(),
            restored_from: report
                .restored_from
                .map(I18nPluralRuleDeltaPatchRecoverySourceView::from),
            active_sequence: report.active_sequence,
        }
    }
}

/// 面板顶层构建输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchPanelInput {
    /// 当前活动补丁序号（若存在）。
    pub active_sequence: Option<u64>,
    /// 补丁快照集合（可无序，内部按确定性排序归一化）。
    pub snapshots: Vec<I18nPluralRuleDeltaPatchSnapshotInput>,
    /// 可选崩溃恢复报告。
    pub recovery: Option<I18nPluralRuleDeltaPatchRecoveryInput>,
    /// 隔离目录中的文件名清单。
    pub quarantine_files: Vec<String>,
}

// ============================================================================
// 过滤条件与展示行模型
// ============================================================================

/// 面板过滤与排序参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchFilter {
    /// 按工作区 ID 精确过滤。
    pub workspace_id: Option<String>,
    /// 按基线语种精确过滤。
    pub base_locale: Option<String>,
    /// 按预检裁决过滤。
    pub verdict: Option<I18nPluralRuleDeltaPreflightVerdictView>,
    /// 按最低严重度过滤。
    pub min_severity: Option<I18nPluralRuleDeltaPatchSeverity>,
    /// 仅保留包含受保护目标变更的快照与条目。
    pub only_protected_mutations: bool,
    /// 仅保留发生摘要篡改或审计链异常的快照。
    pub only_tampered: bool,
    /// 大小写不敏感关键字搜索（匹配 patch_id、author、reason、条目 key/summary）。
    pub search_query: Option<String>,
    /// 快照列表排序策略。
    pub patch_sort: I18nPluralRuleDeltaPatchSortOrder,
    /// 条目列表排序策略。
    pub entry_sort: I18nPluralRuleDeltaEntrySortOrder,
}

impl Default for I18nPluralRuleDeltaPatchFilter {
    fn default() -> Self {
        Self {
            workspace_id: None,
            base_locale: None,
            verdict: None,
            min_severity: None,
            only_protected_mutations: false,
            only_tampered: false,
            search_query: None,
            patch_sort: I18nPluralRuleDeltaPatchSortOrder::SequenceDesc,
            entry_sort: I18nPluralRuleDeltaEntrySortOrder::ProtectedFirst,
        }
    }
}

/// 面板增量条目行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaEntryRow {
    /// 变更领域。
    pub domain: I18nPluralRuleDeltaEntryDomainView,
    /// 变更键。
    pub key: String,
    /// 操作类型。
    pub op: I18nPluralRuleDeltaOpKindView,
    /// 是否命中受保护目标。
    pub protected_target: bool,
    /// 命中的受保护前缀（若有）。
    pub protected_prefix_matched: Option<String>,
    /// 是否影响 `base_locale`。
    pub base_locale_affected: bool,
    /// 是否缺失 `Other` 兜底分支。
    pub missing_other_fallback: bool,
    /// 变更前/后复数分支数。
    pub previous_branch_count: u32,
    /// 变更后复数分支数。
    pub next_branch_count: u32,
    /// 变更前占位符槽位数。
    pub previous_slot_count: u32,
    /// 变更后占位符槽位数。
    pub next_slot_count: u32,
    /// 条目严重度。
    pub severity: I18nPluralRuleDeltaPatchSeverity,
    /// 简明摘要。
    pub summary: String,
}

/// 面板审计发现行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaAuditFindingRow {
    /// 诊断编码。
    pub code: String,
    /// 审计严重度。
    pub audit_severity: I18nPluralRuleDeltaAuditSeverityView,
    /// 面板映射严重度。
    pub panel_severity: I18nPluralRuleDeltaPatchSeverity,
    /// 目标标识。
    pub target: String,
    /// 说明文本。
    pub message: String,
}

/// 单个补丁快照展示行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchSnapshotRow {
    /// 模式版本。
    pub schema_version: u32,
    /// 补丁 ID。
    pub patch_id: String,
    /// 序号。
    pub sequence: u64,
    /// 是否为当前活动补丁。
    pub is_active: bool,
    /// 工作区 ID。
    pub workspace_id: String,
    /// 基线默认语种。
    pub base_locale: String,
    /// 受保护前缀清单（确定性有序）。
    pub protected_key_prefixes: BTreeSet<String>,
    /// 基线版本号。
    pub base_revision: u64,
    /// 目标版本号。
    pub target_revision: u64,
    /// 基线快照 BLAKE3 摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照 BLAKE3 摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱审计链哈希。
    pub prev_audit_hash: Option<String>,
    /// 作者。
    pub author: String,
    /// 变更原因。
    pub reason: String,
    /// 是否变更了 `base_locale`。
    pub base_locale_changed: bool,
    /// 新 `base_locale`（若有）。
    pub next_base_locale: Option<String>,
    /// 预检裁决。
    pub verdict: I18nPluralRuleDeltaPreflightVerdictView,
    /// 快照综合严重度。
    pub severity: I18nPluralRuleDeltaPatchSeverity,
    /// 内容摘要是否通过校验。
    pub content_digest_valid: bool,
    /// 审计链哈希是否通过校验。
    pub audit_hash_valid: bool,
    /// 与上一序号快照的 `prev_audit_hash` 链是否连续。
    pub audit_chain_valid: bool,
    /// 宣称的内容摘要。
    pub content_blake3_hex: String,
    /// 宣称的审计链哈希。
    pub audit_hash: String,
    /// 审批备注。
    pub approval_notes: Vec<String>,
    /// 总变更条目数。
    pub total_entries: u32,
    /// 受保护条目数。
    pub protected_entry_count: u32,
    /// 缺失 `Other` 兜底分支的条目数。
    pub missing_other_fallback_count: u32,
    /// 受保护变更占比（`bps`，`10_000 = 100.00%`）。
    pub protected_entry_ratio_bps: u32,
    /// 排序后的变更条目行。
    pub entries: Vec<I18nPluralRuleDeltaEntryRow>,
    /// 排序后的审计发现行。
    pub findings: Vec<I18nPluralRuleDeltaAuditFindingRow>,
}

/// 面板诊断告警行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchAlert {
    /// 告警类别。
    pub kind: I18nPluralRuleDeltaPatchAlertKind,
    /// 告警严重度。
    pub severity: I18nPluralRuleDeltaPatchSeverity,
    /// 关联快照序号（若为存储级告警则为 `None`）。
    pub sequence: Option<u64>,
    /// 关联补丁 ID。
    pub patch_id: Option<String>,
    /// 关联目标键。
    pub target: String,
    /// 诊断说明。
    pub message: String,
}

/// 隔离文件行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchQuarantineRow {
    /// 隔离文件名或路径。
    pub path: String,
    /// 隔离原因。
    pub reason: String,
}

/// 面板统计摘要（所有比率均为 `bps` 整数）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchSummary {
    /// 快照总数。
    pub total_snapshots: u32,
    /// 放行快照数。
    pub approved_snapshots: u32,
    /// 警告快照数。
    pub warning_snapshots: u32,
    /// 阻断快照数。
    pub blocked_snapshots: u32,
    /// 摘要篡改快照数。
    pub tampered_snapshots: u32,
    /// 审计链断裂数。
    pub audit_chain_breaks: u32,
    /// 变更条目总数。
    pub total_entries: u32,
    /// `base_locale` 变更条目数。
    pub base_locale_mutations: u32,
    /// 受保护前缀变更条目数。
    pub protected_prefix_mutations: u32,
    /// 受保护语种规则变更条目数。
    pub protected_locale_mutations: u32,
    /// 受保护占位符契约变更条目数。
    pub protected_contract_mutations: u32,
    /// 缺失 `Other` 兜底分支的条目数。
    pub missing_other_fallback_entries: u32,
    /// 隔离文件数。
    pub quarantine_count: u32,
    /// 严重告警数。
    pub critical_alerts: u32,
    /// 警告告警数。
    pub warning_alerts: u32,
    /// 信息告警数。
    pub info_alerts: u32,
    /// 放行快照占比（`bps`）。
    pub approved_ratio_bps: u32,
    /// 完整性通过率（`bps`）。
    pub integrity_pass_bps: u32,
    /// 受保护目标变更占比（`bps`）。
    pub protected_mutation_ratio_bps: u32,
    /// 综合健康分（`bps`，`0..=10_000`）。
    pub health_score_bps: u32,
    /// 综合健康状态。
    pub health_status: I18nPluralRuleDeltaPatchHealthStatus,
}

// ============================================================================
// 沙盒试演与回滚对比结果
// ============================================================================

/// 零副作用沙盒试演应用与回滚一致性结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaSimulationOutcome {
    /// 工作区 ID。
    pub workspace_id: String,
    /// 基线版本。
    pub base_revision: u64,
    /// 目标版本。
    pub target_revision: u64,
    /// 试演应用是否成功。
    pub simulated_applied: bool,
    /// 是否命中幂等重放（No-op Replay）。
    pub was_noop_replay: bool,
    /// 回滚是否执行成功。
    pub rollback_succeeded: bool,
    /// 回滚后快照与原始基线是否按字节/BLAKE3 完全一致。
    pub rollback_roundtrip_exact: bool,
    /// 补丁载荷 BLAKE3 摘要是否有效。
    pub payload_digest_valid: bool,
    /// 补丁总 BLAKE3 摘要是否有效。
    pub patch_digest_valid: bool,
    /// 回滚计划自校验摘要是否有效。
    pub rollback_digest_valid: bool,
    /// 是否因受保护 `base_locale`/前缀/规则/契约门禁被拦截。
    pub protected_gate_blocked: bool,
    /// 原始基线快照摘要。
    pub base_digest_hex: String,
    /// 试演应用后的目标快照摘要。
    pub simulated_target_digest_hex: Option<String>,
    /// 试演回滚恢复后的快照摘要。
    pub rollback_restored_digest_hex: Option<String>,
    /// 补丁摘要。
    pub patch_digest_hex: String,
    /// 回滚计划摘要。
    pub rollback_digest_hex: Option<String>,
    /// 试演预检裁决。
    pub verdict: I18nPluralRuleDeltaPreflightVerdictView,
    /// 诊断错误数。
    pub error_count: u32,
    /// 诊断警告数。
    pub warning_count: u32,
    /// 诊断信息数。
    pub info_count: u32,
    /// 诊断发现列表。
    pub findings: Vec<I18nPluralRuleDeltaAuditFindingRow>,
    /// 综合严重度。
    pub severity: I18nPluralRuleDeltaPatchSeverity,
    /// 失败错误文本（若有）。
    pub error_message: Option<String>,
}

/// 在只读沙盒中试演应用补丁并立即生成与验证回滚计划（对 `current` 零副作用）。
#[must_use]
pub fn simulate_i18n_plural_rule_delta_apply_and_rollback(
    current: &I18nPluralRuleSnapshot,
    patch: &I18nPluralRuleDeltaPatch,
    options: &I18nPluralRuleDeltaPreflightOptions,
) -> I18nPluralRuleDeltaSimulationOutcome {
    let mut digest_scratch = Vec::new();
    let recomputed_payload = patch.compute_payload_digest_blake3_into(&mut digest_scratch);
    let payload_digest_valid = recomputed_payload == patch.payload_digest_blake3;

    let recomputed_patch = patch.compute_patch_digest_blake3_into(&mut digest_scratch);
    let patch_digest_valid = recomputed_patch == patch.patch_digest_blake3;

    let verification = verify_i18n_plural_rule_delta_with_options(current, patch, options);
    let protected_gate_blocked = verification.diagnostic_report.diagnostics.iter().any(|d| {
        d.severity == I18nPluralRuleDeltaDiagnosticSeverity::Error
            && matches!(
                d.code,
                I18nPluralRuleDeltaDiagnosticCode::ProtectedBaseLocaleViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedLocaleViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedContractViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ProtectedPrefixViolation
                    | I18nPluralRuleDeltaDiagnosticCode::ApprovalTokenInvalid
            )
    });

    let findings: Vec<I18nPluralRuleDeltaAuditFindingRow> = verification
        .diagnostic_report
        .diagnostics
        .iter()
        .map(|d| {
            let audit_severity = I18nPluralRuleDeltaAuditSeverityView::from(d.severity);
            I18nPluralRuleDeltaAuditFindingRow {
                code: format!("{:?}", d.code),
                audit_severity,
                panel_severity: classify_plural_rule_delta_audit_severity(audit_severity),
                target: d.subject.clone(),
                message: d.message.clone(),
            }
        })
        .collect();

    let verdict = if !verification.verified || verification.error_count > 0 {
        I18nPluralRuleDeltaPreflightVerdictView::Blocked
    } else if verification.warning_count > 0 {
        I18nPluralRuleDeltaPreflightVerdictView::Warning
    } else {
        I18nPluralRuleDeltaPreflightVerdictView::Approved
    };

    let base_digest_hex = encode_hex32(&current.snapshot_digest_blake3);
    let patch_digest_hex = encode_hex32(&patch.patch_digest_blake3);

    match apply_i18n_plural_rule_delta_cloned_with_options(current, patch, options) {
        Ok((next_snapshot, outcome)) => {
            let simulated_target_digest_hex =
                Some(encode_hex32(&next_snapshot.snapshot_digest_blake3));

            if outcome.was_noop_replay {
                let exact = next_snapshot.snapshot_digest_blake3 == current.snapshot_digest_blake3
                    && next_snapshot == *current;
                let severity = if exact && payload_digest_valid && patch_digest_valid {
                    classify_plural_rule_delta_verdict_severity(verdict)
                } else {
                    I18nPluralRuleDeltaPatchSeverity::Critical
                };
                return I18nPluralRuleDeltaSimulationOutcome {
                    workspace_id: patch.workspace_id.clone(),
                    base_revision: patch.base_revision,
                    target_revision: patch.target_revision,
                    simulated_applied: true,
                    was_noop_replay: true,
                    rollback_succeeded: true,
                    rollback_roundtrip_exact: exact,
                    payload_digest_valid,
                    patch_digest_valid,
                    rollback_digest_valid: true,
                    protected_gate_blocked,
                    base_digest_hex: base_digest_hex.clone(),
                    simulated_target_digest_hex,
                    rollback_restored_digest_hex: Some(base_digest_hex),
                    patch_digest_hex,
                    rollback_digest_hex: None,
                    verdict,
                    error_count: u32::try_from(verification.error_count).unwrap_or(u32::MAX),
                    warning_count: u32::try_from(verification.warning_count).unwrap_or(u32::MAX),
                    info_count: u32::try_from(verification.info_count).unwrap_or(u32::MAX),
                    findings,
                    severity,
                    error_message: None,
                };
            }

            match build_i18n_plural_rule_rollback_plan(current, &next_snapshot, patch) {
                Ok(rollback_plan) => {
                    let rollback_digest_valid = rollback_plan.verify_self_digest().is_ok();
                    let rollback_digest_hex =
                        Some(encode_hex32(&rollback_plan.rollback_digest_blake3));
                    match apply_i18n_plural_rule_delta_rollback_cloned(
                        &next_snapshot,
                        &rollback_plan,
                    ) {
                        Ok((restored, _rollback_outcome)) => {
                            let rollback_restored_digest_hex =
                                Some(encode_hex32(&restored.snapshot_digest_blake3));
                            let rollback_roundtrip_exact = restored.snapshot_digest_blake3
                                == current.snapshot_digest_blake3
                                && restored == *current;
                            let severity = if rollback_roundtrip_exact
                                && payload_digest_valid
                                && patch_digest_valid
                                && rollback_digest_valid
                            {
                                classify_plural_rule_delta_verdict_severity(verdict)
                            } else {
                                I18nPluralRuleDeltaPatchSeverity::Critical
                            };
                            I18nPluralRuleDeltaSimulationOutcome {
                                workspace_id: patch.workspace_id.clone(),
                                base_revision: patch.base_revision,
                                target_revision: patch.target_revision,
                                simulated_applied: true,
                                was_noop_replay: false,
                                rollback_succeeded: true,
                                rollback_roundtrip_exact,
                                payload_digest_valid,
                                patch_digest_valid,
                                rollback_digest_valid,
                                protected_gate_blocked,
                                base_digest_hex,
                                simulated_target_digest_hex,
                                rollback_restored_digest_hex,
                                patch_digest_hex,
                                rollback_digest_hex,
                                verdict,
                                error_count: u32::try_from(verification.error_count)
                                    .unwrap_or(u32::MAX),
                                warning_count: u32::try_from(verification.warning_count)
                                    .unwrap_or(u32::MAX),
                                info_count: u32::try_from(verification.info_count)
                                    .unwrap_or(u32::MAX),
                                findings,
                                severity,
                                error_message: if rollback_roundtrip_exact {
                                    None
                                } else {
                                    Some(
                                        "rollback snapshot digest did not match original baseline"
                                            .to_owned(),
                                    )
                                },
                            }
                        }
                        Err(err) => I18nPluralRuleDeltaSimulationOutcome {
                            workspace_id: patch.workspace_id.clone(),
                            base_revision: patch.base_revision,
                            target_revision: patch.target_revision,
                            simulated_applied: true,
                            was_noop_replay: false,
                            rollback_succeeded: false,
                            rollback_roundtrip_exact: false,
                            payload_digest_valid,
                            patch_digest_valid,
                            rollback_digest_valid,
                            protected_gate_blocked,
                            base_digest_hex,
                            simulated_target_digest_hex,
                            rollback_restored_digest_hex: None,
                            patch_digest_hex,
                            rollback_digest_hex,
                            verdict: I18nPluralRuleDeltaPreflightVerdictView::Blocked,
                            error_count: u32::try_from(verification.error_count)
                                .unwrap_or(u32::MAX),
                            warning_count: u32::try_from(verification.warning_count)
                                .unwrap_or(u32::MAX),
                            info_count: u32::try_from(verification.info_count).unwrap_or(u32::MAX),
                            findings,
                            severity: I18nPluralRuleDeltaPatchSeverity::Critical,
                            error_message: Some(err.to_string()),
                        },
                    }
                }
                Err(err) => I18nPluralRuleDeltaSimulationOutcome {
                    workspace_id: patch.workspace_id.clone(),
                    base_revision: patch.base_revision,
                    target_revision: patch.target_revision,
                    simulated_applied: true,
                    was_noop_replay: false,
                    rollback_succeeded: false,
                    rollback_roundtrip_exact: false,
                    payload_digest_valid,
                    patch_digest_valid,
                    rollback_digest_valid: false,
                    protected_gate_blocked,
                    base_digest_hex,
                    simulated_target_digest_hex,
                    rollback_restored_digest_hex: None,
                    patch_digest_hex,
                    rollback_digest_hex: None,
                    verdict: I18nPluralRuleDeltaPreflightVerdictView::Blocked,
                    error_count: u32::try_from(verification.error_count).unwrap_or(u32::MAX),
                    warning_count: u32::try_from(verification.warning_count).unwrap_or(u32::MAX),
                    info_count: u32::try_from(verification.info_count).unwrap_or(u32::MAX),
                    findings,
                    severity: I18nPluralRuleDeltaPatchSeverity::Critical,
                    error_message: Some(err.to_string()),
                },
            }
        }
        Err(err) => I18nPluralRuleDeltaSimulationOutcome {
            workspace_id: patch.workspace_id.clone(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            simulated_applied: false,
            was_noop_replay: false,
            rollback_succeeded: false,
            rollback_roundtrip_exact: false,
            payload_digest_valid,
            patch_digest_valid,
            rollback_digest_valid: false,
            protected_gate_blocked,
            base_digest_hex,
            simulated_target_digest_hex: None,
            rollback_restored_digest_hex: None,
            patch_digest_hex,
            rollback_digest_hex: None,
            verdict: I18nPluralRuleDeltaPreflightVerdictView::Blocked,
            error_count: u32::try_from(verification.error_count).unwrap_or(u32::MAX),
            warning_count: u32::try_from(verification.warning_count).unwrap_or(u32::MAX),
            info_count: u32::try_from(verification.info_count).unwrap_or(u32::MAX),
            findings,
            severity: I18nPluralRuleDeltaPatchSeverity::Critical,
            error_message: Some(err.to_string()),
        },
    }
}

// ============================================================================
// 版本差异与校验报告
// ============================================================================

/// 跨版本补丁条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaEntryDiffRow {
    /// 变更领域。
    pub domain: I18nPluralRuleDeltaEntryDomainView,
    /// 条目键。
    pub key: String,
    /// 差异类别。
    pub diff_kind: I18nPluralRuleDeltaDiffKindView,
    /// 旧版本操作（若有）。
    pub left_op: Option<I18nPluralRuleDeltaOpKindView>,
    /// 新版本操作（若有）。
    pub right_op: Option<I18nPluralRuleDeltaOpKindView>,
    /// 旧版本是否受保护。
    pub left_protected: bool,
    /// 新版本是否受保护。
    pub right_protected: bool,
}

/// 两个补丁快照版本间的确定性差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchVersionDiff {
    /// 模式版本。
    pub schema_version: u32,
    /// 左侧序号。
    pub left_sequence: u64,
    /// 右侧序号。
    pub right_sequence: u64,
    /// 左侧补丁 ID。
    pub left_patch_id: String,
    /// 右侧补丁 ID。
    pub right_patch_id: String,
    /// 左侧裁决。
    pub left_verdict: I18nPluralRuleDeltaPreflightVerdictView,
    /// 右侧裁决。
    pub right_verdict: I18nPluralRuleDeltaPreflightVerdictView,
    /// 新增条目数。
    pub added_entries: u32,
    /// 移除条目数。
    pub removed_entries: u32,
    /// 变更条目数。
    pub modified_entries: u32,
    /// 差异条目明细（按领域与键名有序）。
    pub entry_diffs: Vec<I18nPluralRuleDeltaEntryDiffRow>,
    /// 差异报告 BLAKE3 摘要。
    pub diff_digest_blake3_hex: String,
}

impl I18nPluralRuleDeltaPatchVersionDiff {
    /// 重算差异报告 BLAKE3 摘要。
    #[must_use]
    pub fn compute_diff_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_PLURAL_RULE_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&self.left_sequence.to_le_bytes());
        hasher.update(&self.right_sequence.to_le_bytes());
        hash_str(&mut hasher, &self.left_patch_id);
        hash_str(&mut hasher, &self.right_patch_id);
        hash_str(&mut hasher, self.left_verdict.as_str());
        hash_str(&mut hasher, self.right_verdict.as_str());
        hasher.update(&self.added_entries.to_le_bytes());
        hasher.update(&self.removed_entries.to_le_bytes());
        hasher.update(&self.modified_entries.to_le_bytes());
        for row in &self.entry_diffs {
            hash_str(&mut hasher, row.domain.as_str());
            hash_str(&mut hasher, &row.key);
            hash_str(&mut hasher, row.diff_kind.as_str());
            hash_opt_str(
                &mut hasher,
                row.left_op.map(I18nPluralRuleDeltaOpKindView::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.right_op.map(I18nPluralRuleDeltaOpKindView::as_str),
            );
            hasher.update(&[u8::from(row.left_protected), u8::from(row.right_protected)]);
        }
        encode_hex32(hasher.finalize().as_bytes())
    }

    /// 校验差异报告 BLAKE3 摘要是否未被篡改。
    #[must_use]
    pub fn verify_diff_digest(&self) -> bool {
        self.diff_digest_blake3_hex == self.compute_diff_digest()
    }

    /// 导出规范化 LF 换行的 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 导出规范化 LF 换行的 RON 到可复用缓冲区。
    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, buf)
    }

    /// 导出确定性 LF 换行的 JSON 字符串。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    /// 导出确定性 LF 换行的 JSON 到可复用缓冲区。
    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, buf)
    }

    /// 导出规范化 LF 换行的 JSON 字符串（`to_deterministic_json` 别名）。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json()
    }

    /// 导出规范化 LF 换行的 JSON 到可复用缓冲区（`to_deterministic_json_into` 别名）。
    pub fn to_canonical_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(buf)
    }
}

/// 对比两个补丁快照展示行，生成确定性差异报告。
#[must_use]
pub fn diff_i18n_plural_rule_delta_patch_snapshots(
    left: &I18nPluralRuleDeltaPatchSnapshotRow,
    right: &I18nPluralRuleDeltaPatchSnapshotRow,
) -> I18nPluralRuleDeltaPatchVersionDiff {
    let mut left_map: BTreeMap<
        (I18nPluralRuleDeltaEntryDomainView, String),
        &I18nPluralRuleDeltaEntryRow,
    > = BTreeMap::new();
    for entry in &left.entries {
        left_map.insert((entry.domain, entry.key.clone()), entry);
    }

    let mut right_map: BTreeMap<
        (I18nPluralRuleDeltaEntryDomainView, String),
        &I18nPluralRuleDeltaEntryRow,
    > = BTreeMap::new();
    for entry in &right.entries {
        right_map.insert((entry.domain, entry.key.clone()), entry);
    }

    let mut all_keys: BTreeSet<(I18nPluralRuleDeltaEntryDomainView, String)> = BTreeSet::new();
    all_keys.extend(left_map.keys().cloned());
    all_keys.extend(right_map.keys().cloned());

    let mut added_entries = 0u32;
    let mut removed_entries = 0u32;
    let mut modified_entries = 0u32;
    let mut entry_diffs = Vec::new();

    for key in all_keys {
        match (left_map.get(&key), right_map.get(&key)) {
            (None, Some(r)) => {
                added_entries = added_entries.saturating_add(1);
                entry_diffs.push(I18nPluralRuleDeltaEntryDiffRow {
                    domain: key.0,
                    key: key.1,
                    diff_kind: I18nPluralRuleDeltaDiffKindView::Added,
                    left_op: None,
                    right_op: Some(r.op),
                    left_protected: false,
                    right_protected: r.protected_target,
                });
            }
            (Some(l), None) => {
                removed_entries = removed_entries.saturating_add(1);
                entry_diffs.push(I18nPluralRuleDeltaEntryDiffRow {
                    domain: key.0,
                    key: key.1,
                    diff_kind: I18nPluralRuleDeltaDiffKindView::Removed,
                    left_op: Some(l.op),
                    right_op: None,
                    left_protected: l.protected_target,
                    right_protected: false,
                });
            }
            (Some(l), Some(r)) => {
                if l.op != r.op
                    || l.protected_target != r.protected_target
                    || l.next_branch_count != r.next_branch_count
                    || l.next_slot_count != r.next_slot_count
                    || l.missing_other_fallback != r.missing_other_fallback
                    || l.summary != r.summary
                {
                    modified_entries = modified_entries.saturating_add(1);
                    entry_diffs.push(I18nPluralRuleDeltaEntryDiffRow {
                        domain: key.0,
                        key: key.1,
                        diff_kind: I18nPluralRuleDeltaDiffKindView::Modified,
                        left_op: Some(l.op),
                        right_op: Some(r.op),
                        left_protected: l.protected_target,
                        right_protected: r.protected_target,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut diff = I18nPluralRuleDeltaPatchVersionDiff {
        schema_version: I18N_PLURAL_RULE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        left_sequence: left.sequence,
        right_sequence: right.sequence,
        left_patch_id: left.patch_id.clone(),
        right_patch_id: right.patch_id.clone(),
        left_verdict: left.verdict,
        right_verdict: right.verdict,
        added_entries,
        removed_entries,
        modified_entries,
        entry_diffs,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_diff_digest();
    diff
}

/// 可导出的确定性校验审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchValidationReport {
    /// 模式版本。
    pub schema_version: u32,
    /// 是否通过全部硬门禁（零阻断、零篡改、零严重告警）。
    pub passed: bool,
    /// 健康状态。
    pub health_status: I18nPluralRuleDeltaPatchHealthStatus,
    /// 健康分（`bps`）。
    pub health_score_bps: u32,
    /// 完整性通过率（`bps`）。
    pub integrity_pass_bps: u32,
    /// 关联的面板状态哈希。
    pub panel_state_hash: String,
    /// 全部告警。
    pub alerts: Vec<I18nPluralRuleDeltaPatchAlert>,
    /// 报告自身 BLAKE3 摘要。
    pub report_digest_blake3_hex: String,
}

impl I18nPluralRuleDeltaPatchValidationReport {
    /// 重算校验报告 BLAKE3 摘要。
    #[must_use]
    pub fn compute_report_digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_PLURAL_RULE_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hasher.update(&[u8::from(self.passed)]);
        hash_str(&mut hasher, self.health_status.as_str());
        hasher.update(&self.health_score_bps.to_le_bytes());
        hasher.update(&self.integrity_pass_bps.to_le_bytes());
        hash_str(&mut hasher, &self.panel_state_hash);
        for alert in &self.alerts {
            hash_str(&mut hasher, alert.kind.as_str());
            hash_str(&mut hasher, alert.severity.as_str());
            hash_opt_u64(&mut hasher, alert.sequence);
            hash_opt_str(&mut hasher, alert.patch_id.as_deref());
            hash_str(&mut hasher, &alert.target);
            hash_str(&mut hasher, &alert.message);
        }
        encode_hex32(hasher.finalize().as_bytes())
    }

    /// 验证校验报告 BLAKE3 摘要完整性。
    #[must_use]
    pub fn verify_report_digest(&self) -> bool {
        self.report_digest_blake3_hex == self.compute_report_digest()
    }

    /// 导出规范化 LF 换行的 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 导出规范化 LF 换行的 RON 到可复用缓冲区。
    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, buf)
    }

    /// 导出确定性 LF 换行的 JSON 字符串。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    /// 导出确定性 LF 换行的 JSON 到可复用缓冲区。
    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, buf)
    }
}

// ============================================================================
// 面板快照与控制器
// ============================================================================

/// 不可变面板状态快照（支持过滤视图、BLAKE3 状态哈希与 RON/JSON 确定性导出）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nPluralRuleDeltaPatchPanelSnapshot {
    /// 模式版本。
    pub schema_version: u32,
    /// 当前活动序号。
    pub active_sequence: Option<u64>,
    /// 统计摘要。
    pub summary: I18nPluralRuleDeltaPatchSummary,
    /// 快照展示行列表。
    pub snapshots: Vec<I18nPluralRuleDeltaPatchSnapshotRow>,
    /// 诊断告警列表。
    pub alerts: Vec<I18nPluralRuleDeltaPatchAlert>,
    /// 隔离文件列表。
    pub quarantine_rows: Vec<I18nPluralRuleDeltaPatchQuarantineRow>,
    /// 恢复来源（若有）。
    pub recovery_source: Option<I18nPluralRuleDeltaPatchRecoverySourceView>,
    /// 面板快照 BLAKE3 状态哈希。
    pub state_hash: String,
}

impl I18nPluralRuleDeltaPatchPanelSnapshot {
    /// 从解耦输入构建确定性面板快照。
    #[must_use]
    pub fn from_input(input: &I18nPluralRuleDeltaPatchPanelInput) -> Self {
        let mut ordered_inputs = input.snapshots.clone();
        ordered_inputs.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
        });

        let mut alerts = Vec::new();
        let mut rows = Vec::with_capacity(ordered_inputs.len());
        let mut prev_sequence_audit_hash: Option<String> = None;

        for item in &ordered_inputs {
            let content_digest_valid = item
                .expected_content_blake3_hex
                .as_ref()
                .is_none_or(|expected| expected == &item.content_blake3_hex);
            let audit_hash_valid = item
                .expected_audit_hash
                .as_ref()
                .is_none_or(|expected| expected == &item.audit_hash);

            let audit_chain_valid = match (&prev_sequence_audit_hash, &item.prev_audit_hash) {
                (Some(prev_hash), Some(claimed_prev)) => prev_hash == claimed_prev,
                (Some(_), None) => false,
                (None, _) => true,
            };
            prev_sequence_audit_hash = Some(item.audit_hash.clone());

            if !content_digest_valid {
                alerts.push(I18nPluralRuleDeltaPatchAlert {
                    kind: I18nPluralRuleDeltaPatchAlertKind::ContentDigestTampered,
                    severity: classify_plural_rule_delta_alert_severity(
                        I18nPluralRuleDeltaPatchAlertKind::ContentDigestTampered,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!("patch `{}` content BLAKE3 digest mismatch", item.patch_id),
                });
            }
            if !audit_hash_valid {
                alerts.push(I18nPluralRuleDeltaPatchAlert {
                    kind: I18nPluralRuleDeltaPatchAlertKind::AuditHashTampered,
                    severity: classify_plural_rule_delta_alert_severity(
                        I18nPluralRuleDeltaPatchAlertKind::AuditHashTampered,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!("patch `{}` audit hash mismatch", item.patch_id),
                });
            }
            if !audit_chain_valid {
                alerts.push(I18nPluralRuleDeltaPatchAlert {
                    kind: I18nPluralRuleDeltaPatchAlertKind::AuditChainBroken,
                    severity: classify_plural_rule_delta_alert_severity(
                        I18nPluralRuleDeltaPatchAlertKind::AuditChainBroken,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!(
                        "patch `{}` prev_audit_hash does not match predecessor audit_hash",
                        item.patch_id
                    ),
                });
            }

            match item.verdict {
                I18nPluralRuleDeltaPreflightVerdictView::Blocked => {
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind: I18nPluralRuleDeltaPatchAlertKind::AuditBlocked,
                        severity: classify_plural_rule_delta_alert_severity(
                            I18nPluralRuleDeltaPatchAlertKind::AuditBlocked,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: item.workspace_id.clone(),
                        message: format!("patch `{}` blocked by preflight audit", item.patch_id),
                    });
                }
                I18nPluralRuleDeltaPreflightVerdictView::Warning => {
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind: I18nPluralRuleDeltaPatchAlertKind::AuditWarning,
                        severity: classify_plural_rule_delta_alert_severity(
                            I18nPluralRuleDeltaPatchAlertKind::AuditWarning,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: item.workspace_id.clone(),
                        message: format!(
                            "patch `{}` completed preflight with warnings",
                            item.patch_id
                        ),
                    });
                }
                I18nPluralRuleDeltaPreflightVerdictView::Approved => {}
            }

            let mut entry_rows = Vec::with_capacity(item.entries.len());
            let mut protected_entry_count = 0u32;
            let mut missing_other_fallback_count = 0u32;
            let mut has_protected_mutation = false;

            for entry in &item.entries {
                if entry.protected_target {
                    protected_entry_count = protected_entry_count.saturating_add(1);
                    has_protected_mutation = true;
                }
                if entry.missing_other_fallback {
                    missing_other_fallback_count = missing_other_fallback_count.saturating_add(1);
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind: I18nPluralRuleDeltaPatchAlertKind::MissingOtherFallbackBranch,
                        severity: classify_plural_rule_delta_alert_severity(
                            I18nPluralRuleDeltaPatchAlertKind::MissingOtherFallbackBranch,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "locale rule `{}` is missing mandatory `Other` fallback branch",
                            entry.key
                        ),
                    });
                }

                if entry.base_locale_affected
                    || entry.domain == I18nPluralRuleDeltaEntryDomainView::BaseLocale
                {
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind: I18nPluralRuleDeltaPatchAlertKind::ProtectedBaseLocaleMutation,
                        severity: classify_plural_rule_delta_alert_severity(
                            I18nPluralRuleDeltaPatchAlertKind::ProtectedBaseLocaleMutation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "protected base_locale `{}` affected by {}",
                            item.base_locale, entry.summary
                        ),
                    });
                } else if entry.domain == I18nPluralRuleDeltaEntryDomainView::ProtectedPrefix {
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind: I18nPluralRuleDeltaPatchAlertKind::ProtectedPrefixMutation,
                        severity: classify_plural_rule_delta_alert_severity(
                            I18nPluralRuleDeltaPatchAlertKind::ProtectedPrefixMutation,
                        ),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!("protected prefix `{}` mutated", entry.key),
                    });
                } else if entry.protected_target {
                    let kind = match entry.domain {
                        I18nPluralRuleDeltaEntryDomainView::LocaleRule => {
                            I18nPluralRuleDeltaPatchAlertKind::ProtectedLocaleMutation
                        }
                        I18nPluralRuleDeltaEntryDomainView::PlaceholderContract => {
                            I18nPluralRuleDeltaPatchAlertKind::ProtectedContractMutation
                        }
                        _ => I18nPluralRuleDeltaPatchAlertKind::ProtectedPrefixMutation,
                    };
                    alerts.push(I18nPluralRuleDeltaPatchAlert {
                        kind,
                        severity: classify_plural_rule_delta_alert_severity(kind),
                        sequence: Some(item.sequence),
                        patch_id: Some(item.patch_id.clone()),
                        target: entry.key.clone(),
                        message: format!(
                            "protected {} `{}` mutated{}",
                            entry.domain.as_str(),
                            entry.key,
                            entry
                                .protected_prefix_matched
                                .as_ref()
                                .map(|p| format!(" (prefix `{p}`)"))
                                .unwrap_or_default()
                        ),
                    });
                }

                let entry_severity = if entry.missing_other_fallback
                    || entry.base_locale_affected
                    || entry.domain == I18nPluralRuleDeltaEntryDomainView::BaseLocale
                {
                    I18nPluralRuleDeltaPatchSeverity::Critical
                } else if entry.protected_target {
                    I18nPluralRuleDeltaPatchSeverity::Warning
                } else {
                    I18nPluralRuleDeltaPatchSeverity::Info
                };

                entry_rows.push(I18nPluralRuleDeltaEntryRow {
                    domain: entry.domain,
                    key: entry.key.clone(),
                    op: entry.op,
                    protected_target: entry.protected_target,
                    protected_prefix_matched: entry.protected_prefix_matched.clone(),
                    base_locale_affected: entry.base_locale_affected,
                    missing_other_fallback: entry.missing_other_fallback,
                    previous_branch_count: entry.previous_branch_count,
                    next_branch_count: entry.next_branch_count,
                    previous_slot_count: entry.previous_slot_count,
                    next_slot_count: entry.next_slot_count,
                    severity: entry_severity,
                    summary: entry.summary.clone(),
                });
            }

            if has_protected_mutation
                && item.approval_notes.is_empty()
                && item.verdict == I18nPluralRuleDeltaPreflightVerdictView::Blocked
            {
                alerts.push(I18nPluralRuleDeltaPatchAlert {
                    kind: I18nPluralRuleDeltaPatchAlertKind::ApprovalGateUnmet,
                    severity: classify_plural_rule_delta_alert_severity(
                        I18nPluralRuleDeltaPatchAlertKind::ApprovalGateUnmet,
                    ),
                    sequence: Some(item.sequence),
                    patch_id: Some(item.patch_id.clone()),
                    target: item.workspace_id.clone(),
                    message: format!(
                        "patch `{}` modifies protected plural rules/prefixes without approval notes",
                        item.patch_id
                    ),
                });
            }

            sort_entry_rows(
                &mut entry_rows,
                I18nPluralRuleDeltaEntrySortOrder::ProtectedFirst,
            );

            let mut finding_rows: Vec<I18nPluralRuleDeltaAuditFindingRow> = item
                .findings
                .iter()
                .map(|f| I18nPluralRuleDeltaAuditFindingRow {
                    code: f.code.clone(),
                    audit_severity: f.severity,
                    panel_severity: classify_plural_rule_delta_audit_severity(f.severity),
                    target: f.target.clone(),
                    message: f.message.clone(),
                })
                .collect();
            finding_rows.sort_by(|a, b| {
                b.panel_severity
                    .cmp(&a.panel_severity)
                    .then_with(|| a.code.cmp(&b.code))
                    .then_with(|| a.target.cmp(&b.target))
            });

            let mut row_severity = classify_plural_rule_delta_verdict_severity(item.verdict);
            if !content_digest_valid
                || !audit_hash_valid
                || !audit_chain_valid
                || missing_other_fallback_count > 0
                || item.base_locale_changed
            {
                row_severity = I18nPluralRuleDeltaPatchSeverity::Critical;
            } else if protected_entry_count > 0
                && row_severity < I18nPluralRuleDeltaPatchSeverity::Warning
            {
                row_severity = I18nPluralRuleDeltaPatchSeverity::Warning;
            }

            let total_entries = u32::try_from(entry_rows.len()).unwrap_or(u32::MAX);
            let protected_entry_ratio_bps = compute_ratio_bps(protected_entry_count, total_entries);

            rows.push(I18nPluralRuleDeltaPatchSnapshotRow {
                schema_version: item.schema_version,
                patch_id: item.patch_id.clone(),
                sequence: item.sequence,
                is_active: input.active_sequence == Some(item.sequence),
                workspace_id: item.workspace_id.clone(),
                base_locale: item.base_locale.clone(),
                protected_key_prefixes: item.protected_key_prefixes.clone(),
                base_revision: item.base_revision,
                target_revision: item.target_revision,
                base_snapshot_blake3_hex: item.base_snapshot_blake3_hex.clone(),
                target_snapshot_blake3_hex: item.target_snapshot_blake3_hex.clone(),
                prev_audit_hash: item.prev_audit_hash.clone(),
                author: item.author.clone(),
                reason: item.reason.clone(),
                base_locale_changed: item.base_locale_changed,
                next_base_locale: item.next_base_locale.clone(),
                verdict: item.verdict,
                severity: row_severity,
                content_digest_valid,
                audit_hash_valid,
                audit_chain_valid,
                content_blake3_hex: item.content_blake3_hex.clone(),
                audit_hash: item.audit_hash.clone(),
                approval_notes: item.approval_notes.clone(),
                total_entries,
                protected_entry_count,
                missing_other_fallback_count,
                protected_entry_ratio_bps,
                entries: entry_rows,
                findings: finding_rows,
            });
        }

        let mut quarantine_map: BTreeMap<String, String> = BTreeMap::new();
        for file in &input.quarantine_files {
            quarantine_map.insert(file.clone(), "quarantined in store directory".to_owned());
        }

        let mut recovery_source = None;
        if let Some(recovery) = &input.recovery {
            recovery_source = recovery.restored_from;
            for item in &recovery.quarantined_files {
                quarantine_map.insert(item.quarantined_path.clone(), item.reason.clone());
            }
            let rec_severity = classify_plural_rule_delta_recovery_severity(
                recovery.quarantined_files.len(),
                recovery.restored_from,
                recovery.removed_temp_files.len(),
            );
            if rec_severity >= I18nPluralRuleDeltaPatchSeverity::Warning {
                alerts.push(I18nPluralRuleDeltaPatchAlert {
                    kind: I18nPluralRuleDeltaPatchAlertKind::RecoveryTriggered,
                    severity: rec_severity,
                    sequence: recovery.active_sequence,
                    patch_id: None,
                    target: "persist_store".to_owned(),
                    message: format!(
                        "store recovery actions: removed_temp={}, quarantined={}, restored_from={}",
                        recovery.removed_temp_files.len(),
                        recovery.quarantined_files.len(),
                        recovery
                            .restored_from
                            .map_or("none", I18nPluralRuleDeltaPatchRecoverySourceView::as_str)
                    ),
                });
            }
        }

        let quarantine_rows: Vec<I18nPluralRuleDeltaPatchQuarantineRow> = quarantine_map
            .into_iter()
            .map(|(path, reason)| I18nPluralRuleDeltaPatchQuarantineRow { path, reason })
            .collect();

        if !quarantine_rows.is_empty() {
            alerts.push(I18nPluralRuleDeltaPatchAlert {
                kind: I18nPluralRuleDeltaPatchAlertKind::QuarantinePresent,
                severity: classify_plural_rule_delta_alert_severity(
                    I18nPluralRuleDeltaPatchAlertKind::QuarantinePresent,
                ),
                sequence: None,
                patch_id: None,
                target: "quarantine".to_owned(),
                message: format!(
                    "{} quarantined patch file(s) present",
                    quarantine_rows.len()
                ),
            });
        }

        sort_snapshot_rows(&mut rows, I18nPluralRuleDeltaPatchSortOrder::SequenceDesc);
        sort_alerts(&mut alerts);

        let summary = build_summary(&rows, &alerts, quarantine_rows.len());
        let mut snapshot = Self {
            schema_version: I18N_PLURAL_RULE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            active_sequence: input.active_sequence,
            summary,
            snapshots: rows,
            alerts,
            quarantine_rows,
            recovery_source,
            state_hash: String::new(),
        };
        snapshot.state_hash = snapshot.compute_state_hash();
        snapshot
    }

    /// 应用过滤与排序策略，返回新的确定性快照视图。
    #[must_use]
    pub fn apply_filter(&self, filter: &I18nPluralRuleDeltaPatchFilter) -> Self {
        let query_lower = filter
            .search_query
            .as_deref()
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_ascii_lowercase);

        let mut filtered_rows = Vec::new();
        for row in &self.snapshots {
            if let Some(ws) = &filter.workspace_id
                && &row.workspace_id != ws
            {
                continue;
            }
            if let Some(locale) = &filter.base_locale
                && &row.base_locale != locale
            {
                continue;
            }
            if let Some(verdict) = filter.verdict
                && row.verdict != verdict
            {
                continue;
            }
            if let Some(min_sev) = filter.min_severity
                && row.severity < min_sev
            {
                continue;
            }
            if filter.only_protected_mutations && row.protected_entry_count == 0 {
                continue;
            }
            if filter.only_tampered
                && row.content_digest_valid
                && row.audit_hash_valid
                && row.audit_chain_valid
            {
                continue;
            }

            let mut cloned = row.clone();
            if filter.only_protected_mutations {
                cloned.entries.retain(|e| e.protected_target);
            }
            if let Some(q) = &query_lower {
                let row_match = cloned.patch_id.to_ascii_lowercase().contains(q)
                    || cloned.author.to_ascii_lowercase().contains(q)
                    || cloned.reason.to_ascii_lowercase().contains(q)
                    || cloned.workspace_id.to_ascii_lowercase().contains(q)
                    || cloned.base_locale.to_ascii_lowercase().contains(q);
                if !row_match {
                    cloned.entries.retain(|e| {
                        e.key.to_ascii_lowercase().contains(q)
                            || e.summary.to_ascii_lowercase().contains(q)
                            || e.protected_prefix_matched
                                .as_deref()
                                .is_some_and(|p| p.to_ascii_lowercase().contains(q))
                    });
                    if cloned.entries.is_empty() {
                        continue;
                    }
                }
            }
            sort_entry_rows(&mut cloned.entries, filter.entry_sort);
            filtered_rows.push(cloned);
        }

        sort_snapshot_rows(&mut filtered_rows, filter.patch_sort);

        let kept_sequences: BTreeSet<u64> = filtered_rows.iter().map(|r| r.sequence).collect();
        let mut filtered_alerts: Vec<I18nPluralRuleDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                let seq_ok = alert
                    .sequence
                    .is_none_or(|seq| kept_sequences.contains(&seq));
                let sev_ok = filter
                    .min_severity
                    .is_none_or(|min_sev| alert.severity >= min_sev);
                seq_ok && sev_ok
            })
            .cloned()
            .collect();
        sort_alerts(&mut filtered_alerts);

        let summary = build_summary(&filtered_rows, &filtered_alerts, self.quarantine_rows.len());
        let mut snapshot = Self {
            schema_version: self.schema_version,
            active_sequence: self.active_sequence,
            summary,
            snapshots: filtered_rows,
            alerts: filtered_alerts,
            quarantine_rows: self.quarantine_rows.clone(),
            recovery_source: self.recovery_source,
            state_hash: String::new(),
        };
        snapshot.state_hash = snapshot.compute_state_hash();
        snapshot
    }

    /// 计算当前面板快照的确定性 BLAKE3 状态哈希。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(I18N_PLURAL_RULE_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
        hasher.update(&self.schema_version.to_le_bytes());
        hash_opt_u64(&mut hasher, self.active_sequence);
        hash_str(&mut hasher, self.summary.health_status.as_str());
        hasher.update(&self.summary.health_score_bps.to_le_bytes());
        hasher.update(&self.summary.integrity_pass_bps.to_le_bytes());
        hasher.update(&self.summary.total_snapshots.to_le_bytes());
        hasher.update(&self.summary.total_entries.to_le_bytes());
        for row in &self.snapshots {
            hasher.update(&row.sequence.to_le_bytes());
            hash_str(&mut hasher, &row.patch_id);
            hash_str(&mut hasher, &row.workspace_id);
            hash_str(&mut hasher, &row.base_locale);
            hash_str(&mut hasher, row.verdict.as_str());
            hash_str(&mut hasher, row.severity.as_str());
            hasher.update(&[
                u8::from(row.content_digest_valid),
                u8::from(row.audit_hash_valid),
                u8::from(row.audit_chain_valid),
            ]);
            hash_str(&mut hasher, &row.content_blake3_hex);
            hash_str(&mut hasher, &row.audit_hash);
            for prefix in &row.protected_key_prefixes {
                hash_str(&mut hasher, prefix);
            }
            for entry in &row.entries {
                hash_str(&mut hasher, entry.domain.as_str());
                hash_str(&mut hasher, &entry.key);
                hash_str(&mut hasher, entry.op.as_str());
                hasher.update(&[
                    u8::from(entry.protected_target),
                    u8::from(entry.base_locale_affected),
                    u8::from(entry.missing_other_fallback),
                ]);
            }
        }
        for alert in &self.alerts {
            hash_str(&mut hasher, alert.kind.as_str());
            hash_str(&mut hasher, alert.severity.as_str());
            hash_opt_u64(&mut hasher, alert.sequence);
            hash_str(&mut hasher, &alert.target);
        }
        for q in &self.quarantine_rows {
            hash_str(&mut hasher, &q.path);
            hash_str(&mut hasher, &q.reason);
        }
        encode_hex32(hasher.finalize().as_bytes())
    }

    /// 验证面板快照状态哈希是否一致。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.state_hash == self.compute_state_hash()
    }

    /// 导出结构化校验报告。
    #[must_use]
    pub fn export_validation_report(&self) -> I18nPluralRuleDeltaPatchValidationReport {
        let passed = self.summary.blocked_snapshots == 0
            && self.summary.tampered_snapshots == 0
            && self.summary.audit_chain_breaks == 0
            && self.summary.critical_alerts == 0;
        let mut report = I18nPluralRuleDeltaPatchValidationReport {
            schema_version: I18N_PLURAL_RULE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            passed,
            health_status: self.summary.health_status,
            health_score_bps: self.summary.health_score_bps,
            integrity_pass_bps: self.summary.integrity_pass_bps,
            panel_state_hash: self.state_hash.clone(),
            alerts: self.alerts.clone(),
            report_digest_blake3_hex: String::new(),
        };
        report.report_digest_blake3_hex = report.compute_report_digest();
        report
    }

    /// 导出规范化 LF 换行的 RON 字符串。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 导出规范化 LF 换行的 RON 到可复用缓冲区。
    pub fn to_canonical_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, buf)
    }

    /// 导出确定性 LF 换行的 JSON 字符串。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    /// 导出确定性 LF 换行的 JSON 到可复用缓冲区。
    pub fn to_deterministic_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, buf)
    }

    /// 导出规范化 LF 换行的 JSON 字符串（`to_deterministic_json` 别名）。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json()
    }

    /// 导出规范化 LF 换行的 JSON 到可复用缓冲区（`to_deterministic_json_into` 别名）。
    pub fn to_canonical_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(buf)
    }

    /// 生成一键诊断摘要文本。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    /// 将一键诊断摘要写入可复用缓冲区（固定 LF 换行）。
    pub fn one_click_diagnostic_summary_into(&self, buf: &mut String) {
        buf.clear();
        let _ = writeln!(
            buf,
            "i18n_plural_rule_delta_patch_panel v{} status={} health_bps={} integrity_bps={}",
            self.schema_version,
            self.summary.health_status.as_str(),
            self.summary.health_score_bps,
            self.summary.integrity_pass_bps
        );
        let _ = writeln!(
            buf,
            "snapshots={} approved={} warning={} blocked={} tampered={} chain_breaks={}",
            self.summary.total_snapshots,
            self.summary.approved_snapshots,
            self.summary.warning_snapshots,
            self.summary.blocked_snapshots,
            self.summary.tampered_snapshots,
            self.summary.audit_chain_breaks
        );
        let _ = writeln!(
            buf,
            "entries={} base_locale_mut={} protected_prefix_mut={} protected_locale_mut={} protected_contract_mut={} missing_other={}",
            self.summary.total_entries,
            self.summary.base_locale_mutations,
            self.summary.protected_prefix_mutations,
            self.summary.protected_locale_mutations,
            self.summary.protected_contract_mutations,
            self.summary.missing_other_fallback_entries
        );
        let _ = writeln!(
            buf,
            "alerts: critical={} warning={} info={} quarantine={} state_hash={}",
            self.summary.critical_alerts,
            self.summary.warning_alerts,
            self.summary.info_alerts,
            self.summary.quarantine_count,
            self.state_hash
        );
    }
}

/// 面板有状态控制器（持有未过滤快照、当前过滤条件与派生过滤视图）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nPluralRuleDeltaPatchPanel {
    unfiltered: I18nPluralRuleDeltaPatchPanelSnapshot,
    filter: I18nPluralRuleDeltaPatchFilter,
    filtered: I18nPluralRuleDeltaPatchPanelSnapshot,
}

impl I18nPluralRuleDeltaPatchPanel {
    /// 从解耦面板输入创建控制器。
    #[must_use]
    pub fn from_input(input: &I18nPluralRuleDeltaPatchPanelInput) -> Self {
        let unfiltered = I18nPluralRuleDeltaPatchPanelSnapshot::from_input(input);
        let filter = I18nPluralRuleDeltaPatchFilter::default();
        let filtered = unfiltered.apply_filter(&filter);
        Self {
            unfiltered,
            filter,
            filtered,
        }
    }

    /// 直接从上游资产层增量补丁（及可选基线快照）创建单快照面板控制器。
    #[must_use]
    pub fn from_assets_patch(
        patch: &I18nPluralRuleDeltaPatch,
        base_snapshot: Option<&I18nPluralRuleSnapshot>,
        sequence: u64,
        patch_id: impl Into<String>,
        author: impl Into<String>,
        reason: impl Into<String>,
        options: &I18nPluralRuleDeltaPreflightOptions,
    ) -> Self {
        let snapshot_input = I18nPluralRuleDeltaPatchSnapshotInput::from_assets_patch(
            patch,
            base_snapshot,
            sequence,
            patch_id,
            author,
            reason,
            options,
        );
        let panel_input = I18nPluralRuleDeltaPatchPanelInput {
            active_sequence: Some(sequence),
            snapshots: vec![snapshot_input],
            recovery: None,
            quarantine_files: Vec::new(),
        };
        Self::from_input(&panel_input)
    }

    /// 在 `debug-overlay` 特性下只读桥接 `unbound_engine_persist::i18n_plural_rule_delta_patch_store`。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(store: &PersistPatchStore) -> Result<Self, InspectorError> {
        Self::from_persist_store_with_recovery_readonly(store, None)
    }

    /// 在 `debug-overlay` 特性下只读桥接持久化存储与可选恢复报告（不写入磁盘）。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_with_recovery_readonly(
        store: &PersistPatchStore,
        recovery: Option<&PersistRecoveryReport>,
    ) -> Result<Self, InspectorError> {
        let active = store
            .load_active()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let history_summaries = store
            .list_history()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let quarantine_files = store
            .list_quarantine()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;

        let mut snapshots_by_seq: BTreeMap<u64, I18nPluralRuleDeltaPatchSnapshotInput> =
            BTreeMap::new();
        for summary in &history_summaries {
            if let Some(hist_snapshot) = store
                .load_history_sequence(summary.sequence)
                .map_err(|err| InspectorError::Asset(err.to_string()))?
            {
                snapshots_by_seq.insert(
                    hist_snapshot.sequence,
                    I18nPluralRuleDeltaPatchSnapshotInput::from(&hist_snapshot),
                );
            }
        }

        let active_sequence = active.as_ref().map(|snap| snap.sequence);
        if let Some(active_snap) = &active {
            snapshots_by_seq
                .entry(active_snap.sequence)
                .or_insert_with(|| I18nPluralRuleDeltaPatchSnapshotInput::from(active_snap));
        }

        let input = I18nPluralRuleDeltaPatchPanelInput {
            active_sequence,
            snapshots: snapshots_by_seq.into_values().collect(),
            recovery: recovery.map(I18nPluralRuleDeltaPatchRecoveryInput::from),
            quarantine_files,
        };
        Ok(Self::from_input(&input))
    }

    /// 零副作用沙盒试演应用与回滚对比。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        &self,
        current: &I18nPluralRuleSnapshot,
        patch: &I18nPluralRuleDeltaPatch,
        options: &I18nPluralRuleDeltaPreflightOptions,
    ) -> I18nPluralRuleDeltaSimulationOutcome {
        let _ = self.unfiltered.schema_version;
        simulate_i18n_plural_rule_delta_apply_and_rollback(current, patch, options)
    }

    /// 更新过滤条件并重算当前派生视图。
    pub fn set_filter(&mut self, filter: I18nPluralRuleDeltaPatchFilter) {
        self.filter = filter;
        self.filtered = self.unfiltered.apply_filter(&self.filter);
    }

    /// 重置过滤条件为默认值。
    pub fn reset_filter(&mut self) {
        self.set_filter(I18nPluralRuleDeltaPatchFilter::default());
    }

    /// 获取当前过滤条件。
    #[must_use]
    pub fn filter(&self) -> &I18nPluralRuleDeltaPatchFilter {
        &self.filter
    }

    /// 获取未过滤的完整快照。
    #[must_use]
    pub fn unfiltered_snapshot(&self) -> &I18nPluralRuleDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    /// 获取当前过滤后的快照视图。
    #[must_use]
    pub fn snapshot(&self) -> &I18nPluralRuleDeltaPatchPanelSnapshot {
        &self.filtered
    }

    /// 按序号对比未过滤历史中的两个补丁快照。
    #[must_use]
    pub fn compare_sequences(
        &self,
        left_sequence: u64,
        right_sequence: u64,
    ) -> Option<I18nPluralRuleDeltaPatchVersionDiff> {
        let left = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.sequence == left_sequence)?;
        let right = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.sequence == right_sequence)?;
        Some(diff_i18n_plural_rule_delta_patch_snapshots(left, right))
    }

    /// 导出当前过滤视图的校验报告。
    #[must_use]
    pub fn export_validation_report(&self) -> I18nPluralRuleDeltaPatchValidationReport {
        self.filtered.export_validation_report()
    }

    /// 将当前过滤视图导出为规范化 LF RON 到可复用缓冲区。
    pub fn export_ron_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_canonical_ron_into(buf)
    }

    /// 将当前过滤视图导出为确定性 LF JSON 到可复用缓冲区。
    pub fn export_json_into(&self, buf: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_deterministic_json_into(buf)
    }

    /// 生成当前过滤视图的一键诊断摘要。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.filtered.one_click_diagnostic_summary()
    }
}

// ============================================================================
// 内部确定性辅助函数
// ============================================================================

fn match_protected_prefix(key: &str, prefixes: &BTreeSet<String>) -> Option<String> {
    prefixes
        .iter()
        .find(|prefix| !prefix.is_empty() && key.starts_with(prefix.as_str()))
        .cloned()
}

fn compute_ratio_bps(numerator: u32, denominator: u32) -> u32 {
    if denominator == 0 {
        return I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE;
    }
    let scaled = u64::from(numerator)
        .saturating_mul(u64::from(I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE));
    let ratio = scaled / u64::from(denominator);
    u32::try_from(ratio.min(u64::from(I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE)))
        .unwrap_or(I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE)
}

fn build_summary(
    rows: &[I18nPluralRuleDeltaPatchSnapshotRow],
    alerts: &[I18nPluralRuleDeltaPatchAlert],
    quarantine_count: usize,
) -> I18nPluralRuleDeltaPatchSummary {
    let total_snapshots = u32::try_from(rows.len()).unwrap_or(u32::MAX);
    let mut approved_snapshots = 0u32;
    let mut warning_snapshots = 0u32;
    let mut blocked_snapshots = 0u32;
    let mut tampered_snapshots = 0u32;
    let mut audit_chain_breaks = 0u32;
    let mut total_entries = 0u32;
    let mut base_locale_mutations = 0u32;
    let mut protected_prefix_mutations = 0u32;
    let mut protected_locale_mutations = 0u32;
    let mut protected_contract_mutations = 0u32;
    let mut missing_other_fallback_entries = 0u32;

    for row in rows {
        match row.verdict {
            I18nPluralRuleDeltaPreflightVerdictView::Approved => {
                approved_snapshots = approved_snapshots.saturating_add(1);
            }
            I18nPluralRuleDeltaPreflightVerdictView::Warning => {
                warning_snapshots = warning_snapshots.saturating_add(1);
            }
            I18nPluralRuleDeltaPreflightVerdictView::Blocked => {
                blocked_snapshots = blocked_snapshots.saturating_add(1);
            }
        }
        if !row.content_digest_valid || !row.audit_hash_valid {
            tampered_snapshots = tampered_snapshots.saturating_add(1);
        }
        if !row.audit_chain_valid {
            audit_chain_breaks = audit_chain_breaks.saturating_add(1);
        }
        for entry in &row.entries {
            total_entries = total_entries.saturating_add(1);
            if entry.missing_other_fallback {
                missing_other_fallback_entries = missing_other_fallback_entries.saturating_add(1);
            }
            if entry.base_locale_affected
                || entry.domain == I18nPluralRuleDeltaEntryDomainView::BaseLocale
            {
                base_locale_mutations = base_locale_mutations.saturating_add(1);
            } else if entry.domain == I18nPluralRuleDeltaEntryDomainView::ProtectedPrefix {
                protected_prefix_mutations = protected_prefix_mutations.saturating_add(1);
            } else if entry.protected_target {
                match entry.domain {
                    I18nPluralRuleDeltaEntryDomainView::LocaleRule => {
                        protected_locale_mutations = protected_locale_mutations.saturating_add(1);
                    }
                    I18nPluralRuleDeltaEntryDomainView::PlaceholderContract => {
                        protected_contract_mutations =
                            protected_contract_mutations.saturating_add(1);
                    }
                    _ => {}
                }
            }
        }
    }

    let mut critical_alerts = 0u32;
    let mut warning_alerts = 0u32;
    let mut info_alerts = 0u32;
    for alert in alerts {
        match alert.severity {
            I18nPluralRuleDeltaPatchSeverity::Critical => {
                critical_alerts = critical_alerts.saturating_add(1);
            }
            I18nPluralRuleDeltaPatchSeverity::Warning => {
                warning_alerts = warning_alerts.saturating_add(1);
            }
            I18nPluralRuleDeltaPatchSeverity::Info => {
                info_alerts = info_alerts.saturating_add(1);
            }
        }
    }

    let quarantine_u32 = u32::try_from(quarantine_count).unwrap_or(u32::MAX);
    let integrity_passed = total_snapshots
        .saturating_sub(tampered_snapshots)
        .saturating_sub(audit_chain_breaks);
    let protected_total = base_locale_mutations
        .saturating_add(protected_prefix_mutations)
        .saturating_add(protected_locale_mutations)
        .saturating_add(protected_contract_mutations);

    let approved_ratio_bps = compute_ratio_bps(approved_snapshots, total_snapshots);
    let integrity_pass_bps = compute_ratio_bps(integrity_passed, total_snapshots);
    let protected_mutation_ratio_bps = if total_entries == 0 {
        0
    } else {
        compute_ratio_bps(protected_total, total_entries)
    };

    let penalty = critical_alerts
        .saturating_mul(2_500)
        .saturating_add(warning_alerts.saturating_mul(600))
        .saturating_add(quarantine_u32.saturating_mul(1_000));
    let health_score_bps = I18N_PLURAL_RULE_DELTA_PATCH_PANEL_BPS_SCALE.saturating_sub(penalty);

    let health_status = if blocked_snapshots > 0
        || tampered_snapshots > 0
        || audit_chain_breaks > 0
        || critical_alerts > 0
    {
        I18nPluralRuleDeltaPatchHealthStatus::Blocked
    } else if quarantine_u32 > 0 || warning_alerts >= 3 {
        I18nPluralRuleDeltaPatchHealthStatus::Degraded
    } else if warning_snapshots > 0 || warning_alerts > 0 {
        I18nPluralRuleDeltaPatchHealthStatus::Warning
    } else {
        I18nPluralRuleDeltaPatchHealthStatus::Healthy
    };

    I18nPluralRuleDeltaPatchSummary {
        total_snapshots,
        approved_snapshots,
        warning_snapshots,
        blocked_snapshots,
        tampered_snapshots,
        audit_chain_breaks,
        total_entries,
        base_locale_mutations,
        protected_prefix_mutations,
        protected_locale_mutations,
        protected_contract_mutations,
        missing_other_fallback_entries,
        quarantine_count: quarantine_u32,
        critical_alerts,
        warning_alerts,
        info_alerts,
        approved_ratio_bps,
        integrity_pass_bps,
        protected_mutation_ratio_bps,
        health_score_bps,
        health_status,
    }
}

fn sort_entry_rows(
    entries: &mut [I18nPluralRuleDeltaEntryRow],
    order: I18nPluralRuleDeltaEntrySortOrder,
) {
    match order {
        I18nPluralRuleDeltaEntrySortOrder::DomainAndKeyAsc => {
            entries.sort_by(|a, b| {
                a.domain
                    .cmp(&b.domain)
                    .then_with(|| a.key.cmp(&b.key))
                    .then_with(|| a.op.cmp(&b.op))
            });
        }
        I18nPluralRuleDeltaEntrySortOrder::ProtectedFirst => {
            entries.sort_by(|a, b| {
                b.protected_target
                    .cmp(&a.protected_target)
                    .then_with(|| b.severity.cmp(&a.severity))
                    .then_with(|| a.domain.cmp(&b.domain))
                    .then_with(|| a.key.cmp(&b.key))
            });
        }
        I18nPluralRuleDeltaEntrySortOrder::OpKindThenKey => {
            entries.sort_by(|a, b| {
                a.op.cmp(&b.op)
                    .then_with(|| a.domain.cmp(&b.domain))
                    .then_with(|| a.key.cmp(&b.key))
            });
        }
    }
}

fn sort_snapshot_rows(
    rows: &mut [I18nPluralRuleDeltaPatchSnapshotRow],
    order: I18nPluralRuleDeltaPatchSortOrder,
) {
    match order {
        I18nPluralRuleDeltaPatchSortOrder::SequenceAsc => {
            rows.sort_by(|a, b| {
                a.sequence
                    .cmp(&b.sequence)
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nPluralRuleDeltaPatchSortOrder::SequenceDesc => {
            rows.sort_by(|a, b| {
                b.sequence
                    .cmp(&a.sequence)
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nPluralRuleDeltaPatchSortOrder::SeverityDesc => {
            rows.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then_with(|| b.sequence.cmp(&a.sequence))
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nPluralRuleDeltaPatchSortOrder::ChangeCountDesc => {
            rows.sort_by(|a, b| {
                b.total_entries
                    .cmp(&a.total_entries)
                    .then_with(|| b.sequence.cmp(&a.sequence))
                    .then_with(|| a.patch_id.cmp(&b.patch_id))
            });
        }
        I18nPluralRuleDeltaPatchSortOrder::PatchIdAsc => {
            rows.sort_by(|a, b| {
                a.patch_id
                    .cmp(&b.patch_id)
                    .then_with(|| a.sequence.cmp(&b.sequence))
            });
        }
    }
}

fn sort_alerts(alerts: &mut [I18nPluralRuleDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.sequence.cmp(&b.sequence))
            .then_with(|| a.target.cmp(&b.target))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    let bytes = value.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn hash_opt_str(hasher: &mut blake3::Hasher, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update(&[1u8]);
            hash_str(hasher, v);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

fn hash_opt_u64(hasher: &mut blake3::Hasher, value: Option<u64>) {
    match value {
        Some(v) => {
            hasher.update(&[1u8]);
            hasher.update(&v.to_le_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
}

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    buf: &mut String,
) -> Result<(), InspectorError> {
    let config = ron::ser::PrettyConfig::new()
        .depth_limit(16)
        .new_line("\n".to_owned())
        .indentor("  ".to_owned())
        .struct_names(false);
    let raw =
        ron::ser::to_string_pretty(value, config).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
    buf.clear();
    for line in raw.split('\n') {
        buf.push_str(line.trim_end_matches('\r'));
        buf.push('\n');
    }
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
    Ok(())
}

fn serialize_deterministic_json_into<T: Serialize>(
    value: &T,
    buf: &mut String,
) -> Result<(), InspectorError> {
    let raw = serde_json::to_string_pretty(value).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })?;
    buf.clear();
    for line in raw.split('\n') {
        buf.push_str(line.trim_end_matches('\r'));
        buf.push('\n');
    }
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
    Ok(())
}

/// 验证当前模式版本常量与上游一致（供单测及契约检查使用）。
#[must_use]
pub const fn upstream_plural_rule_delta_schema_version() -> u32 {
    I18N_PLURAL_RULE_DELTA_SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::i18n_plural_rule_delta_patch::{
        LocalePluralRuleSet, PlaceholderFormatContract, PlaceholderSlotSpec, PlaceholderValueType,
        PluralIntRange, PluralModuloCondition, PluralPredicateClause, PluralRuleBranch,
        PluralRuleCategory, plan_i18n_plural_rule_delta,
    };

    fn en_us_rule(protected: bool) -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: "en-US".to_owned(),
            branches: vec![
                PluralRuleBranch {
                    category: PluralRuleCategory::One,
                    clauses: vec![PluralPredicateClause {
                        conditions: vec![PluralModuloCondition {
                            divisor: None,
                            ranges: vec![PluralIntRange { min: 1, max: 1 }],
                            negated: false,
                        }],
                    }],
                },
                PluralRuleBranch {
                    category: PluralRuleCategory::Other,
                    clauses: Vec::new(),
                },
            ],
            protected,
            notes: Some("English cardinal rules".to_owned()),
        }
    }

    fn ja_jp_rule(protected: bool) -> LocalePluralRuleSet {
        LocalePluralRuleSet {
            locale: "ja-JP".to_owned(),
            branches: vec![PluralRuleBranch {
                category: PluralRuleCategory::Other,
                clauses: Vec::new(),
            }],
            protected,
            notes: Some("Japanese other-only rule".to_owned()),
        }
    }

    fn make_contract(key: &str, protected: bool) -> PlaceholderFormatContract {
        let mut slots = BTreeMap::new();
        slots.insert(
            "count".to_owned(),
            PlaceholderSlotSpec {
                name: "count".to_owned(),
                value_type: PlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: None,
            },
        );
        PlaceholderFormatContract {
            message_key: key.to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected,
            tags: BTreeSet::new(),
        }
    }

    fn build_base_snapshot() -> I18nPluralRuleSnapshot {
        I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
            .revision(1)
            .with_protected_key_prefix("core.sys.")
            .with_plural_rule_set(en_us_rule(true))
            .with_placeholder_contract(make_contract("core.sys.items", true))
            .with_placeholder_contract(make_contract("ui.bag.items", false))
            .build()
            .expect("valid base snapshot")
    }

    #[test]
    fn simulate_apply_and_rollback_roundtrip_and_protected_gate() {
        let base = build_base_snapshot();

        // 1. Safe non-protected locale addition
        let target_safe = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
            .revision(2)
            .with_protected_key_prefix("core.sys.")
            .with_plural_rule_set(en_us_rule(true))
            .with_plural_rule_set(ja_jp_rule(false))
            .with_placeholder_contract(make_contract("core.sys.items", true))
            .with_placeholder_contract(make_contract("ui.bag.items", false))
            .build()
            .expect("valid safe target");

        let safe_patch = plan_i18n_plural_rule_delta(&base, &target_safe).expect("plan safe patch");
        let opts = I18nPluralRuleDeltaPreflightOptions::default();
        let panel = I18nPluralRuleDeltaPatchPanel::from_assets_patch(
            &safe_patch,
            Some(&base),
            1,
            "patch-001",
            "alice",
            "add ja-JP plural rule",
            &opts,
        );

        let sim = panel.simulate_apply_and_rollback(&base, &safe_patch, &opts);
        assert!(sim.simulated_applied);
        assert!(sim.rollback_succeeded);
        assert!(sim.rollback_roundtrip_exact);
        assert!(sim.payload_digest_valid);
        assert!(sim.patch_digest_valid);
        assert!(sim.rollback_digest_valid);
        assert!(!sim.protected_gate_blocked);
        assert_eq!(
            sim.verdict,
            I18nPluralRuleDeltaPreflightVerdictView::Approved
        );

        // 2. Protected prefix contract removal blocked by default gate
        let target_protected = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
            .revision(2)
            .with_protected_key_prefix("core.sys.")
            .with_plural_rule_set(en_us_rule(true))
            .with_placeholder_contract(make_contract("ui.bag.items", false))
            .build()
            .expect("valid target removing protected contract");

        let protected_patch =
            plan_i18n_plural_rule_delta(&base, &target_protected).expect("plan protected patch");
        let blocked_sim =
            simulate_i18n_plural_rule_delta_apply_and_rollback(&base, &protected_patch, &opts);
        assert!(!blocked_sim.simulated_applied);
        assert!(blocked_sim.protected_gate_blocked);
        assert_eq!(
            blocked_sim.verdict,
            I18nPluralRuleDeltaPreflightVerdictView::Blocked
        );
        assert_eq!(
            blocked_sim.severity,
            I18nPluralRuleDeltaPatchSeverity::Critical
        );
    }

    #[test]
    fn detects_blake3_tampering_and_exports_lf_ron_json() {
        let base = build_base_snapshot();
        let target = I18nPluralRuleSnapshot::builder("ws.i18n.plural", "en-US")
            .revision(2)
            .with_protected_key_prefix("core.sys.")
            .with_plural_rule_set(en_us_rule(true))
            .with_plural_rule_set(ja_jp_rule(false))
            .with_placeholder_contract(make_contract("core.sys.items", true))
            .with_placeholder_contract(make_contract("ui.bag.items", false))
            .build()
            .expect("valid target");

        let mut tampered_patch = plan_i18n_plural_rule_delta(&base, &target).expect("plan patch");
        tampered_patch.payload_digest_blake3[0] ^= 0xff;

        let opts = I18nPluralRuleDeltaPreflightOptions::default();
        let panel = I18nPluralRuleDeltaPatchPanel::from_assets_patch(
            &tampered_patch,
            Some(&base),
            1,
            "patch-tampered",
            "mallory",
            "tampered digest",
            &opts,
        );

        let snap = panel.snapshot();
        assert_eq!(snap.summary.tampered_snapshots, 1);
        assert_eq!(snap.summary.integrity_pass_bps, 0);
        assert_eq!(
            snap.summary.health_status,
            I18nPluralRuleDeltaPatchHealthStatus::Blocked
        );
        assert!(snap.verify_state_hash());

        let mut ron_buf = String::from("stale");
        panel.export_ron_into(&mut ron_buf).expect("ron export");
        assert!(!ron_buf.contains('\r'));
        assert!(ron_buf.ends_with('\n'));

        let mut json_buf = String::from("stale");
        panel.export_json_into(&mut json_buf).expect("json export");
        assert!(!json_buf.contains('\r'));
        assert!(json_buf.ends_with('\n'));
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn debug_overlay_readonly_persist_bridge_and_recovery() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use unbound_engine_persist::i18n_plural_rule_delta_patch_store::{
            I18nLocalePluralRuleSet as PersistLocalePluralRuleSet,
            I18nPluralPlaceholderContract as PersistPlaceholderContract,
            I18nPluralPlaceholderSlotSpec as PersistPlaceholderSlotSpec,
            I18nPluralPlaceholderValueType as PersistPlaceholderValueType,
            I18nPluralRuleBaselineSnapshot as PersistBaselineSnapshot,
            I18nPluralRuleBranch as PersistPluralRuleBranch,
            I18nPluralRuleDeltaPatchFaultInjection, I18nPluralRuleDeltaPatchSnapshot,
            I18nPluralRuleDeltaPatchStore,
        };

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "unbound_inspector_plural_unit_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let make_rule = |locale: &str, protected: bool| PersistLocalePluralRuleSet {
            locale: locale.to_owned(),
            branches: vec![PersistPluralRuleBranch::other_fallback()],
            protected,
            custom_overrides: BTreeMap::new(),
            notes: None,
        };
        let mut slots = BTreeMap::new();
        slots.insert(
            "count".to_owned(),
            PersistPlaceholderSlotSpec {
                name: "count".to_owned(),
                value_type: PersistPlaceholderValueType::Uint,
                required: true,
                plural_driver: true,
                format_hint: None,
            },
        );
        let contract = PersistPlaceholderContract {
            message_key: "core.sys.gold".to_owned(),
            slots,
            plural_required: true,
            allow_extra_placeholders: false,
            protected: true,
            custom_overrides: BTreeMap::new(),
            tags: BTreeSet::new(),
        };

        let mut protected_key_prefixes = BTreeSet::new();
        protected_key_prefixes.insert("core.sys.".to_owned());

        let mut rules_v1 = BTreeMap::new();
        rules_v1.insert("en-US".to_owned(), make_rule("en-US", true));
        let mut contracts = BTreeMap::new();
        contracts.insert("core.sys.gold".to_owned(), contract);

        let base_v1 = PersistBaselineSnapshot {
            workspace_id: "ws.i18n.plural".to_owned(),
            revision: 1,
            base_locale: "en-US".to_owned(),
            protected_key_prefixes: protected_key_prefixes.clone(),
            plural_rules: rules_v1.clone(),
            placeholder_contracts: contracts.clone(),
            metadata: BTreeMap::new(),
        };

        let mut rules_v2 = rules_v1;
        rules_v2.insert("ja-JP".to_owned(), make_rule("ja-JP", false));
        let base_v2 = PersistBaselineSnapshot {
            workspace_id: "ws.i18n.plural".to_owned(),
            revision: 2,
            base_locale: "en-US".to_owned(),
            protected_key_prefixes,
            plural_rules: rules_v2,
            placeholder_contracts: contracts,
            metadata: BTreeMap::new(),
        };

        let store = I18nPluralRuleDeltaPatchStore::open(&dir).expect("open store");
        let snap1 = I18nPluralRuleDeltaPatchSnapshot::from_baselines(
            "patch-unit-1",
            1,
            "alice",
            "add ja-JP",
            None,
            &base_v1,
            &base_v2,
            BTreeMap::new(),
        )
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        let fault = store.save_snapshot_with_fault(
            &snap1,
            I18nPluralRuleDeltaPatchFaultInjection::SimulateHalfWriteCrash,
        );
        assert!(fault.is_err());
        let recovery = store.recover().expect("recover");

        let panel = I18nPluralRuleDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            Some(&recovery),
        )
        .expect("readonly bridge");
        assert_eq!(panel.snapshot().active_sequence, Some(1));
        assert_eq!(panel.snapshot().snapshots.len(), 1);
        assert!(panel.snapshot().verify_state_hash());
        assert!(panel.snapshot().snapshots[0].content_digest_valid);
        assert!(panel.snapshot().snapshots[0].audit_hash_valid);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
