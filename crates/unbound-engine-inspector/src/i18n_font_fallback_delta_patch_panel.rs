//! Spec #297 Inspector 轨道：字体回退链增量补丁无头检查面板（`i18n_font_fallback_delta_patch_panel`）。
//!
//! 职责：
//! - 消费解耦输入模型或直接投影 `unbound_engine_assets::i18n_font_fallback_delta_patch` 补丁、诊断与回滚计划；
//! - 检测基线摘要漂移、载荷/内容篡改、吊空字体引用、循环回退链、关键脚本覆盖率退化、字重约束越界、平台约束违规、受保护区域未审批变更与回滚就绪度异常；
//! - 支持按区域（locale）、字重区间（weight）、脚本（script）、平台、角色、操作类型与严重度进行确定性过滤与多维稳定排序；
//! - 支持跨版本差异对比与风险跃迁追踪、应用/回滚闭环模拟演练，以及带 BLAKE3 防篡改指纹的 RON/JSON/校验报告导出。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::i18n_font_fallback::{FontAssetDescriptor, FontRole, FontScript};
use unbound_engine_assets::i18n_font_fallback_delta_patch::{
    FontAssetDescriptorDelta, FontFallbackDeltaApplyOutcome, FontFallbackDeltaDiagnostic,
    FontFallbackDeltaDiagnosticCode, FontFallbackDeltaDiagnosticReport,
    FontFallbackDeltaDiagnosticSeverity, FontFallbackDeltaOpKind, FontFallbackDeltaPatch,
    FontFallbackDeltaPreflightOptions, FontFallbackDeltaRollbackPlan, FontFallbackPolicyManifest,
    FontLocaleFallbackChainDelta, FontPlatformTarget, FontScriptCoveragePolicyDelta,
    apply_i18n_font_fallback_delta_cloned_with_options,
    apply_i18n_font_fallback_delta_rollback_cloned, diagnose_i18n_font_fallback_delta_with_options,
};

use crate::InspectorError;

/// 字体回退链增量补丁面板快照 schema 版本。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 面板状态指纹域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.i18n-font-fallback-delta-patch-panel.v1";

/// 跨版本差异指纹域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.i18n-font-fallback-delta-patch-diff.v1";

/// 校验报告指纹域分离前缀。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.i18n-font-fallback-delta-patch-report.v1";

/// 百分比指标整数基点刻度（10_000 = 100.00%）。
pub const I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// CSS/OpenType 合法字重下界。
pub const I18N_FONT_FALLBACK_DELTA_MIN_WEIGHT: u16 = 100;

/// CSS/OpenType 合法字重上界。
pub const I18N_FONT_FALLBACK_DELTA_MAX_WEIGHT: u16 = 900;

/// 字体角色视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaRoleView {
    Primary,
    ScriptFallback,
    SymbolFallback,
    LastResort,
}

impl I18nFontFallbackDeltaRoleView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::ScriptFallback => "script_fallback",
            Self::SymbolFallback => "symbol_fallback",
            Self::LastResort => "last_resort",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Primary => 0,
            Self::ScriptFallback => 1,
            Self::SymbolFallback => 2,
            Self::LastResort => 3,
        }
    }
}

impl From<FontRole> for I18nFontFallbackDeltaRoleView {
    fn from(value: FontRole) -> Self {
        match value {
            FontRole::Primary => Self::Primary,
            FontRole::ScriptFallback => Self::ScriptFallback,
            FontRole::SymbolFallback => Self::SymbolFallback,
            FontRole::LastResort => Self::LastResort,
        }
    }
}

/// 字体脚本视图枚举（ISO 15924 对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaScriptView {
    Latin,
    HanSimplified,
    HanTraditional,
    Japanese,
    Korean,
    Arabic,
    Hebrew,
    Cyrillic,
    Greek,
    Devanagari,
    Thai,
    Symbols,
    Common,
}

impl I18nFontFallbackDeltaScriptView {
    #[must_use]
    pub const fn as_iso15924(self) -> &'static str {
        match self {
            Self::Latin => "Latn",
            Self::HanSimplified => "Hans",
            Self::HanTraditional => "Hant",
            Self::Japanese => "Jpan",
            Self::Korean => "Kore",
            Self::Arabic => "Arab",
            Self::Hebrew => "Hebr",
            Self::Cyrillic => "Cyrl",
            Self::Greek => "Grek",
            Self::Devanagari => "Deva",
            Self::Thai => "Thai",
            Self::Symbols => "Zsym",
            Self::Common => "Zyyy",
        }
    }

    #[must_use]
    pub const fn is_rtl(self) -> bool {
        matches!(self, Self::Arabic | Self::Hebrew)
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Latin => 0,
            Self::HanSimplified => 1,
            Self::HanTraditional => 2,
            Self::Japanese => 3,
            Self::Korean => 4,
            Self::Arabic => 5,
            Self::Hebrew => 6,
            Self::Cyrillic => 7,
            Self::Greek => 8,
            Self::Devanagari => 9,
            Self::Thai => 10,
            Self::Symbols => 11,
            Self::Common => 12,
        }
    }
}

impl From<FontScript> for I18nFontFallbackDeltaScriptView {
    fn from(value: FontScript) -> Self {
        match value {
            FontScript::Latin => Self::Latin,
            FontScript::HanSimplified => Self::HanSimplified,
            FontScript::HanTraditional => Self::HanTraditional,
            FontScript::Japanese => Self::Japanese,
            FontScript::Korean => Self::Korean,
            FontScript::Arabic => Self::Arabic,
            FontScript::Hebrew => Self::Hebrew,
            FontScript::Cyrillic => Self::Cyrillic,
            FontScript::Greek => Self::Greek,
            FontScript::Devanagari => Self::Devanagari,
            FontScript::Thai => Self::Thai,
            FontScript::Symbols => Self::Symbols,
            FontScript::Common => Self::Common,
        }
    }
}

/// 字体平台约束目标视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPlatformView {
    Windows,
    Linux,
    MacOs,
    SteamDeck,
    Console,
    Mobile,
    Web,
}

impl I18nFontFallbackDeltaPlatformView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::SteamDeck => "steam_deck",
            Self::Console => "console",
            Self::Mobile => "mobile",
            Self::Web => "web",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Windows => 0,
            Self::Linux => 1,
            Self::MacOs => 2,
            Self::SteamDeck => 3,
            Self::Console => 4,
            Self::Mobile => 5,
            Self::Web => 6,
        }
    }
}

impl From<FontPlatformTarget> for I18nFontFallbackDeltaPlatformView {
    fn from(value: FontPlatformTarget) -> Self {
        match value {
            FontPlatformTarget::Windows => Self::Windows,
            FontPlatformTarget::Linux => Self::Linux,
            FontPlatformTarget::MacOs => Self::MacOs,
            FontPlatformTarget::SteamDeck => Self::SteamDeck,
            FontPlatformTarget::Console => Self::Console,
            FontPlatformTarget::Mobile => Self::Mobile,
            FontPlatformTarget::Web => Self::Web,
        }
    }
}

/// 增量补丁操作类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaOpKindView {
    Add,
    Modify,
    Remove,
}

impl I18nFontFallbackDeltaOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Modify => "modify",
            Self::Remove => "remove",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Remove => 2,
        }
    }
}

impl From<FontFallbackDeltaOpKind> for I18nFontFallbackDeltaOpKindView {
    fn from(value: FontFallbackDeltaOpKind) -> Self {
        match value {
            FontFallbackDeltaOpKind::Add => Self::Add,
            FontFallbackDeltaOpKind::Modify => Self::Modify,
            FontFallbackDeltaOpKind::Remove => Self::Remove,
        }
    }
}

/// 预检审计状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaAuditStatusView {
    Passed,
    Warning,
    Blocked,
}

impl I18nFontFallbackDeltaAuditStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Warning => "warning",
            Self::Blocked => "blocked",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }
}

impl From<FontFallbackDeltaDiagnosticSeverity> for I18nFontFallbackDeltaAuditStatusView {
    fn from(value: FontFallbackDeltaDiagnosticSeverity) -> Self {
        match value {
            FontFallbackDeltaDiagnosticSeverity::Info => Self::Passed,
            FontFallbackDeltaDiagnosticSeverity::Warning => Self::Warning,
            FontFallbackDeltaDiagnosticSeverity::Error => Self::Blocked,
        }
    }
}

/// 补丁审批状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaApprovalStatusView {
    AutoApproved,
    Approved,
    PendingReview,
    Rejected,
    Revoked,
}

impl I18nFontFallbackDeltaApprovalStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutoApproved => "auto_approved",
            Self::Approved => "approved",
            Self::PendingReview => "pending_review",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        }
    }

    #[must_use]
    pub const fn is_approved(self) -> bool {
        matches!(self, Self::AutoApproved | Self::Approved)
    }

    const fn rank(self) -> u8 {
        match self {
            Self::AutoApproved => 0,
            Self::Approved => 1,
            Self::PendingReview => 2,
            Self::Rejected => 3,
            Self::Revoked => 4,
        }
    }
}

/// 补丁回滚就绪度枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaRollbackReadiness {
    Ready,
    Degraded,
    Unavailable,
}

impl I18nFontFallbackDeltaRollbackReadiness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Degraded => 1,
            Self::Unavailable => 2,
        }
    }
}

/// 面板统一严重度枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchSeverity {
    Info,
    Warning,
    Blocking,
}

impl I18nFontFallbackDeltaPatchSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }
}

/// 面板整体健康状态枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchHealthStatus {
    Healthy,
    Warning,
    Blocking,
}

impl I18nFontFallbackDeltaPatchHealthStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Blocking => "blocking",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }
}

/// 字体回退链增量补丁告警类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchAlertKind {
    BaselineDigestDrift,
    PayloadDigestTampered,
    ContentDigestTampered,
    DanglingFontReference,
    CyclicFallbackChain,
    CriticalScriptCoverageRegression,
    FontWeightRangeViolation,
    PlatformConstraintViolation,
    MissingDefaultFallbackFont,
    UnapprovedProtectedLocaleMutation,
    UnapprovedHighRiskRemoval,
    RollbackUnavailableOrDegraded,
    PreflightAuditBlocked,
    ApprovalNotGranted,
    SafeRecoverFallback,
    QuarantinedCorruptArtifact,
    SchemaVersionMismatch,
}

impl I18nFontFallbackDeltaPatchAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineDigestDrift => "baseline_digest_drift",
            Self::PayloadDigestTampered => "payload_digest_tampered",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::DanglingFontReference => "dangling_font_reference",
            Self::CyclicFallbackChain => "cyclic_fallback_chain",
            Self::CriticalScriptCoverageRegression => "critical_script_coverage_regression",
            Self::FontWeightRangeViolation => "font_weight_range_violation",
            Self::PlatformConstraintViolation => "platform_constraint_violation",
            Self::MissingDefaultFallbackFont => "missing_default_fallback_font",
            Self::UnapprovedProtectedLocaleMutation => "unapproved_protected_locale_mutation",
            Self::UnapprovedHighRiskRemoval => "unapproved_high_risk_removal",
            Self::RollbackUnavailableOrDegraded => "rollback_unavailable_or_degraded",
            Self::PreflightAuditBlocked => "preflight_audit_blocked",
            Self::ApprovalNotGranted => "approval_not_granted",
            Self::SafeRecoverFallback => "safe_recover_fallback",
            Self::QuarantinedCorruptArtifact => "quarantined_corrupt_artifact",
            Self::SchemaVersionMismatch => "schema_version_mismatch",
        }
    }
}

/// 恢复来源视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchRecoverySourceView {
    ActiveFile,
    BackupRestored,
    DegradedToEmpty,
    InMemory,
}

impl I18nFontFallbackDeltaPatchRecoverySourceView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveFile => "active_file",
            Self::BackupRestored => "backup_restored",
            Self::DegradedToEmpty => "degraded_to_empty",
            Self::InMemory => "in_memory",
        }
    }
}

/// 跨版本条目变更类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchDiffKindView {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl I18nFontFallbackDeltaPatchDiffKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::Unchanged => "unchanged",
        }
    }
}

/// 跨版本风险跃迁类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaRiskTransitionKind {
    Unchanged,
    NewBlocking,
    BlockingCleared,
    BlockingIncreased,
    BlockingReduced,
    WarningIncreased,
    WarningReduced,
}

impl I18nFontFallbackDeltaRiskTransitionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::NewBlocking => "new_blocking",
            Self::BlockingCleared => "blocking_cleared",
            Self::BlockingIncreased => "blocking_increased",
            Self::BlockingReduced => "blocking_reduced",
            Self::WarningIncreased => "warning_increased",
            Self::WarningReduced => "warning_reduced",
        }
    }

    #[must_use]
    pub const fn is_regression(self) -> bool {
        matches!(
            self,
            Self::NewBlocking | Self::BlockingIncreased | Self::WarningIncreased
        )
    }
}

/// 快照行排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaPatchSortOrder {
    #[default]
    SequenceAsc,
    SequenceDesc,
    SeverityDesc,
    DeltaCountDesc,
    PatchIdAsc,
}

impl I18nFontFallbackDeltaPatchSortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SequenceAsc => "sequence_asc",
            Self::SequenceDesc => "sequence_desc",
            Self::SeverityDesc => "severity_desc",
            Self::DeltaCountDesc => "delta_count_desc",
            Self::PatchIdAsc => "patch_id_asc",
        }
    }
}

/// 字体增量条目排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum I18nFontFallbackDeltaEntrySortOrder {
    #[default]
    FontIdAsc,
    WeightAsc,
    WeightDesc,
    SeverityDesc,
    OpKindAsc,
}

impl I18nFontFallbackDeltaEntrySortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FontIdAsc => "font_id_asc",
            Self::WeightAsc => "weight_asc",
            Self::WeightDesc => "weight_desc",
            Self::SeverityDesc => "severity_desc",
            Self::OpKindAsc => "op_kind_asc",
        }
    }
}

/// 将预检审计状态映射为面板严重度。
#[must_use]
pub const fn classify_font_fallback_delta_audit_severity(
    status: I18nFontFallbackDeltaAuditStatusView,
) -> I18nFontFallbackDeltaPatchSeverity {
    match status {
        I18nFontFallbackDeltaAuditStatusView::Passed => I18nFontFallbackDeltaPatchSeverity::Info,
        I18nFontFallbackDeltaAuditStatusView::Warning => {
            I18nFontFallbackDeltaPatchSeverity::Warning
        }
        I18nFontFallbackDeltaAuditStatusView::Blocked => {
            I18nFontFallbackDeltaPatchSeverity::Blocking
        }
    }
}

/// 将审批状态映射为面板严重度。
#[must_use]
pub const fn classify_font_fallback_delta_approval_severity(
    status: I18nFontFallbackDeltaApprovalStatusView,
) -> I18nFontFallbackDeltaPatchSeverity {
    match status {
        I18nFontFallbackDeltaApprovalStatusView::AutoApproved
        | I18nFontFallbackDeltaApprovalStatusView::Approved => {
            I18nFontFallbackDeltaPatchSeverity::Info
        }
        I18nFontFallbackDeltaApprovalStatusView::PendingReview => {
            I18nFontFallbackDeltaPatchSeverity::Warning
        }
        I18nFontFallbackDeltaApprovalStatusView::Rejected
        | I18nFontFallbackDeltaApprovalStatusView::Revoked => {
            I18nFontFallbackDeltaPatchSeverity::Blocking
        }
    }
}

/// 将恢复来源映射为面板严重度。
#[must_use]
pub const fn classify_font_fallback_delta_recovery_severity(
    source: I18nFontFallbackDeltaPatchRecoverySourceView,
) -> I18nFontFallbackDeltaPatchSeverity {
    match source {
        I18nFontFallbackDeltaPatchRecoverySourceView::ActiveFile
        | I18nFontFallbackDeltaPatchRecoverySourceView::InMemory => {
            I18nFontFallbackDeltaPatchSeverity::Info
        }
        I18nFontFallbackDeltaPatchRecoverySourceView::BackupRestored => {
            I18nFontFallbackDeltaPatchSeverity::Warning
        }
        I18nFontFallbackDeltaPatchRecoverySourceView::DegradedToEmpty => {
            I18nFontFallbackDeltaPatchSeverity::Blocking
        }
    }
}

/// 将回滚就绪度映射为面板严重度。
#[must_use]
pub const fn classify_font_fallback_delta_rollback_severity(
    readiness: I18nFontFallbackDeltaRollbackReadiness,
) -> I18nFontFallbackDeltaPatchSeverity {
    match readiness {
        I18nFontFallbackDeltaRollbackReadiness::Ready => I18nFontFallbackDeltaPatchSeverity::Info,
        I18nFontFallbackDeltaRollbackReadiness::Degraded => {
            I18nFontFallbackDeltaPatchSeverity::Warning
        }
        I18nFontFallbackDeltaRollbackReadiness::Unavailable => {
            I18nFontFallbackDeltaPatchSeverity::Blocking
        }
    }
}

/// 将告警类型映射为面板严重度。
#[must_use]
pub const fn classify_font_fallback_delta_alert_severity(
    kind: I18nFontFallbackDeltaPatchAlertKind,
) -> I18nFontFallbackDeltaPatchSeverity {
    match kind {
        I18nFontFallbackDeltaPatchAlertKind::BaselineDigestDrift
        | I18nFontFallbackDeltaPatchAlertKind::PayloadDigestTampered
        | I18nFontFallbackDeltaPatchAlertKind::ContentDigestTampered
        | I18nFontFallbackDeltaPatchAlertKind::DanglingFontReference
        | I18nFontFallbackDeltaPatchAlertKind::CyclicFallbackChain
        | I18nFontFallbackDeltaPatchAlertKind::CriticalScriptCoverageRegression
        | I18nFontFallbackDeltaPatchAlertKind::FontWeightRangeViolation
        | I18nFontFallbackDeltaPatchAlertKind::PlatformConstraintViolation
        | I18nFontFallbackDeltaPatchAlertKind::UnapprovedProtectedLocaleMutation
        | I18nFontFallbackDeltaPatchAlertKind::UnapprovedHighRiskRemoval
        | I18nFontFallbackDeltaPatchAlertKind::PreflightAuditBlocked
        | I18nFontFallbackDeltaPatchAlertKind::SchemaVersionMismatch => {
            I18nFontFallbackDeltaPatchSeverity::Blocking
        }
        I18nFontFallbackDeltaPatchAlertKind::MissingDefaultFallbackFont
        | I18nFontFallbackDeltaPatchAlertKind::RollbackUnavailableOrDegraded
        | I18nFontFallbackDeltaPatchAlertKind::ApprovalNotGranted
        | I18nFontFallbackDeltaPatchAlertKind::SafeRecoverFallback
        | I18nFontFallbackDeltaPatchAlertKind::QuarantinedCorruptArtifact => {
            I18nFontFallbackDeltaPatchSeverity::Warning
        }
    }
}

/// 字体描述输入模型（解耦资产层）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDescriptorInput {
    pub font_id: String,
    pub asset_path: String,
    pub family_name: String,
    pub role: I18nFontFallbackDeltaRoleView,
    pub weight: u16,
    pub italic: bool,
    pub scripts: BTreeSet<I18nFontFallbackDeltaScriptView>,
    pub locales: BTreeSet<String>,
    pub covered_codepoints: u64,
    pub min_weight_constraint: Option<u16>,
    pub max_weight_constraint: Option<u16>,
    pub allowed_platforms: BTreeSet<I18nFontFallbackDeltaPlatformView>,
    pub content_blake3_hex: Option<String>,
}

impl I18nFontFallbackDescriptorInput {
    /// 检查当前字重是否满足 CSS/OpenType 边界与条目约束。
    #[must_use]
    pub fn is_weight_valid(&self) -> bool {
        if self.weight < I18N_FONT_FALLBACK_DELTA_MIN_WEIGHT
            || self.weight > I18N_FONT_FALLBACK_DELTA_MAX_WEIGHT
        {
            return false;
        }
        if let Some(min_w) = self.min_weight_constraint
            && self.weight < min_w
        {
            return false;
        }
        if let Some(max_w) = self.max_weight_constraint
            && self.weight > max_w
        {
            return false;
        }
        true
    }
}

/// 字体条目增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackFontDeltaInput {
    pub font_id: String,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub base_descriptor: Option<I18nFontFallbackDescriptorInput>,
    pub target_descriptor: Option<I18nFontFallbackDescriptorInput>,
}

/// 区域回退链增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackLocaleChainDeltaInput {
    pub locale_tag: String,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub base_chain: Option<Vec<String>>,
    pub target_chain: Option<Vec<String>>,
}

/// 脚本覆盖率策略增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackScriptPolicyDeltaInput {
    pub script: I18nFontFallbackDeltaScriptView,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub base_min_coverage_bps: Option<u32>,
    pub target_min_coverage_bps: Option<u32>,
    pub observed_coverage_bps: Option<u32>,
    pub critical: bool,
}

/// 预检诊断条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackAuditFindingInput {
    pub code: String,
    pub severity: I18nFontFallbackDeltaAuditStatusView,
    pub target_subject: String,
    pub detail: String,
}

/// 预检审计汇总输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackPreflightAuditInput {
    pub status: I18nFontFallbackDeltaAuditStatusView,
    pub approval_status: I18nFontFallbackDeltaApprovalStatusView,
    pub approved_protected_locales: BTreeSet<String>,
    pub approved_high_risk_fonts: BTreeSet<String>,
    pub rollback_readiness: I18nFontFallbackDeltaRollbackReadiness,
    pub rollback_digest_blake3_hex: Option<String>,
    pub findings: Vec<I18nFontFallbackAuditFindingInput>,
}

impl Default for I18nFontFallbackPreflightAuditInput {
    fn default() -> Self {
        Self {
            status: I18nFontFallbackDeltaAuditStatusView::Passed,
            approval_status: I18nFontFallbackDeltaApprovalStatusView::AutoApproved,
            approved_protected_locales: BTreeSet::new(),
            approved_high_risk_fonts: BTreeSet::new(),
            rollback_readiness: I18nFontFallbackDeltaRollbackReadiness::Ready,
            rollback_digest_blake3_hex: None,
            findings: Vec::new(),
        }
    }
}

/// 单版本字体回退增量补丁快照输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchSnapshotInput {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub base_default_locale: String,
    pub target_default_locale: String,
    pub base_default_fallback_font_id: Option<String>,
    pub target_default_fallback_font_id: Option<String>,
    pub base_manifest_blake3_hex: String,
    pub target_manifest_blake3_hex: String,
    pub expected_base_manifest_blake3_hex: Option<String>,
    pub font_deltas: Vec<I18nFontFallbackFontDeltaInput>,
    pub locale_chain_deltas: Vec<I18nFontFallbackLocaleChainDeltaInput>,
    pub script_policy_deltas: Vec<I18nFontFallbackScriptPolicyDeltaInput>,
    pub preflight_audit: I18nFontFallbackPreflightAuditInput,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub expected_payload_blake3_hex: Option<String>,
    pub expected_content_blake3_hex: Option<String>,
}

/// SafeRecover 隔离文件输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchQuarantineInput {
    pub original_path: String,
    pub quarantine_path: String,
    pub reason: String,
}

/// SafeRecover 恢复信息输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchRecoveryInput {
    pub source: I18nFontFallbackDeltaPatchRecoverySourceView,
    pub recovered_seq: Option<u64>,
    pub recovered_patch_id: Option<String>,
    pub cleaned_temp_files: Vec<String>,
    pub quarantined_files: Vec<I18nFontFallbackDeltaPatchQuarantineInput>,
    pub pruned_quarantine_files: Vec<String>,
}

/// 面板顶层输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchPanelInput {
    pub active_snapshot_seq: Option<u64>,
    pub snapshots: Vec<I18nFontFallbackDeltaPatchSnapshotInput>,
    pub protected_locales: BTreeSet<String>,
    pub recovery: Option<I18nFontFallbackDeltaPatchRecoveryInput>,
    pub max_history_retention: Option<usize>,
    pub max_quarantine_retention: Option<usize>,
    pub compare_before_seq: Option<u64>,
    pub compare_after_seq: Option<u64>,
}

/// 多维筛选与排序条件（支持区域、字重、脚本、平台、角色、操作与严重度）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchFilter {
    pub locale_query: Option<String>,
    pub font_id_query: Option<String>,
    pub patch_id_query: Option<String>,
    pub min_weight: Option<u16>,
    pub max_weight: Option<u16>,
    pub scripts: BTreeSet<I18nFontFallbackDeltaScriptView>,
    pub roles: BTreeSet<I18nFontFallbackDeltaRoleView>,
    pub platforms: BTreeSet<I18nFontFallbackDeltaPlatformView>,
    pub ops: BTreeSet<I18nFontFallbackDeltaOpKindView>,
    pub min_severity: Option<I18nFontFallbackDeltaPatchSeverity>,
    pub blocking_only: bool,
    pub high_risk_only: bool,
    pub snapshot_sort: I18nFontFallbackDeltaPatchSortOrder,
    pub entry_sort: I18nFontFallbackDeltaEntrySortOrder,
}

impl I18nFontFallbackDeltaPatchFilter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        normalize_query(self.locale_query.as_deref()).is_none()
            && normalize_query(self.font_id_query.as_deref()).is_none()
            && normalize_query(self.patch_id_query.as_deref()).is_none()
            && self.min_weight.is_none()
            && self.max_weight.is_none()
            && self.scripts.is_empty()
            && self.roles.is_empty()
            && self.platforms.is_empty()
            && self.ops.is_empty()
            && self.min_severity.is_none()
            && !self.blocking_only
            && !self.high_risk_only
    }
}

/// 字体增量条目规范输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaEntryRow {
    pub font_id: String,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub family_name: String,
    pub asset_path: String,
    pub role: I18nFontFallbackDeltaRoleView,
    pub base_weight: Option<u16>,
    pub target_weight: Option<u16>,
    pub effective_weight: u16,
    pub italic: bool,
    pub scripts: BTreeSet<I18nFontFallbackDeltaScriptView>,
    pub locales: BTreeSet<String>,
    pub allowed_platforms: BTreeSet<I18nFontFallbackDeltaPlatformView>,
    pub base_covered_codepoints: u64,
    pub target_covered_codepoints: u64,
    pub codepoint_delta: i64,
    pub weight_violation: bool,
    pub high_risk: bool,
    pub severity: I18nFontFallbackDeltaPatchSeverity,
}

/// 区域回退链增量输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackLocaleChainDeltaRow {
    pub locale_tag: String,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub base_chain: Vec<String>,
    pub target_chain: Vec<String>,
    pub protected_locale: bool,
    pub has_cycle: bool,
    pub has_duplicate_entry: bool,
    pub severity: I18nFontFallbackDeltaPatchSeverity,
}

/// 脚本覆盖率策略增量输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackScriptPolicyDeltaRow {
    pub script: I18nFontFallbackDeltaScriptView,
    pub op: I18nFontFallbackDeltaOpKindView,
    pub base_min_coverage_bps: Option<u32>,
    pub target_min_coverage_bps: Option<u32>,
    pub observed_coverage_bps: Option<u32>,
    pub critical: bool,
    pub regression_detected: bool,
    pub severity: I18nFontFallbackDeltaPatchSeverity,
}

/// 预检审计诊断输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackAuditFindingRow {
    pub code: String,
    pub severity: I18nFontFallbackDeltaPatchSeverity,
    pub target_subject: String,
    pub detail: String,
}

/// 单版本字体回退增量补丁快照输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchSnapshotRow {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub logical_patch_version: u64,
    pub patch_id: String,
    pub is_active: bool,
    pub base_default_locale: String,
    pub target_default_locale: String,
    pub base_default_fallback_font_id: Option<String>,
    pub target_default_fallback_font_id: Option<String>,
    pub base_manifest_blake3_hex: String,
    pub target_manifest_blake3_hex: String,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub baseline_drifted: bool,
    pub payload_tampered: bool,
    pub content_tampered: bool,
    pub audit_status: I18nFontFallbackDeltaAuditStatusView,
    pub approval_status: I18nFontFallbackDeltaApprovalStatusView,
    pub rollback_readiness: I18nFontFallbackDeltaRollbackReadiness,
    pub rollback_digest_blake3_hex: Option<String>,
    pub severity: I18nFontFallbackDeltaPatchSeverity,
    pub high_risk_entry_count: usize,
    pub weight_violation_count: usize,
    pub script_regression_count: usize,
    pub entries: Vec<I18nFontFallbackDeltaEntryRow>,
    pub locale_chain_deltas: Vec<I18nFontFallbackLocaleChainDeltaRow>,
    pub script_policy_deltas: Vec<I18nFontFallbackScriptPolicyDeltaRow>,
    pub findings: Vec<I18nFontFallbackAuditFindingRow>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// SafeRecover 隔离文件输出行（POSIX 路径规范化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchQuarantineRow {
    pub original_path: String,
    pub quarantine_path: String,
    pub reason: String,
}

/// 面板分级告警输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchAlert {
    pub severity: I18nFontFallbackDeltaPatchSeverity,
    pub kind: I18nFontFallbackDeltaPatchAlertKind,
    pub snapshot_seq: Option<u64>,
    pub subject: String,
    pub detail: String,
}

/// 面板汇总健康与基点统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchSummary {
    pub health: I18nFontFallbackDeltaPatchHealthStatus,
    pub total_snapshot_count: usize,
    pub visible_snapshot_count: usize,
    pub active_snapshot_seq: Option<u64>,
    pub active_patch_id: Option<String>,
    pub distinct_locale_count: usize,
    pub distinct_font_count: usize,
    pub distinct_script_count: usize,
    pub total_font_delta_count: usize,
    pub total_locale_chain_delta_count: usize,
    pub total_script_policy_delta_count: usize,
    pub blocking_snapshot_count: usize,
    pub warning_snapshot_count: usize,
    pub tampered_or_drifted_snapshot_count: usize,
    pub rollback_ready_snapshot_count: usize,
    pub quarantined_file_count: usize,
    pub blocking_alert_count: usize,
    pub warning_alert_count: usize,
    pub info_alert_count: usize,
    pub script_coverage_compliance_bps: u32,
    pub weight_constraint_compliance_bps: u32,
    pub approval_pass_rate_bps: u32,
    pub rollback_readiness_bps: u32,
    pub high_risk_exposure_bps: u32,
    pub digest_verified_bps: u32,
}

/// 跨版本字体条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackEntryDiffRow {
    pub font_id: String,
    pub diff_kind: I18nFontFallbackDeltaPatchDiffKindView,
    pub before_op: Option<I18nFontFallbackDeltaOpKindView>,
    pub after_op: Option<I18nFontFallbackDeltaOpKindView>,
    pub before_weight: Option<u16>,
    pub after_weight: Option<u16>,
    pub before_severity: Option<I18nFontFallbackDeltaPatchSeverity>,
    pub after_severity: Option<I18nFontFallbackDeltaPatchSeverity>,
}

/// 跨版本风险跃迁摘要行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackRiskTransitionRow {
    pub transition: I18nFontFallbackDeltaRiskTransitionKind,
    pub before_severity: I18nFontFallbackDeltaPatchSeverity,
    pub after_severity: I18nFontFallbackDeltaPatchSeverity,
    pub before_blocking_count: usize,
    pub after_blocking_count: usize,
    pub blocking_count_delta: i64,
    pub before_warning_count: usize,
    pub after_warning_count: usize,
    pub warning_count_delta: i64,
}

/// 跨版本快照结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchVersionDiff {
    pub before_seq: u64,
    pub after_seq: u64,
    pub before_patch_id: String,
    pub after_patch_id: String,
    pub default_locale_changed: bool,
    pub default_fallback_font_changed: bool,
    pub rollback_readiness_changed: bool,
    pub risk_transition: I18nFontFallbackRiskTransitionRow,
    pub entry_diffs: Vec<I18nFontFallbackEntryDiffRow>,
    pub diff_digest_blake3_hex: String,
}

impl I18nFontFallbackDeltaPatchVersionDiff {
    #[must_use]
    pub fn compute_digest(&self) -> String {
        compute_version_diff_digest(self)
    }

    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.diff_digest_blake3_hex == self.compute_digest()
    }

    #[must_use]
    pub const fn has_risk_regression(&self) -> bool {
        self.risk_transition.transition.is_regression()
    }
}

/// 字体回退增量补丁结构化校验报告（可独立导出与反序列化防篡改验证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaValidationReport {
    pub schema_version: u32,
    pub health: I18nFontFallbackDeltaPatchHealthStatus,
    pub passed: bool,
    pub summary: I18nFontFallbackDeltaPatchSummary,
    pub alerts: Vec<I18nFontFallbackDeltaPatchAlert>,
    pub panel_state_hash_blake3_hex: String,
    pub report_digest_blake3_hex: String,
}

impl I18nFontFallbackDeltaValidationReport {
    #[must_use]
    pub fn compute_digest(&self) -> String {
        compute_validation_report_digest(self)
    }

    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.report_digest_blake3_hex == self.compute_digest()
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let rendered = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        push_normalized_lf(out, &rendered);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        validate_validation_report(&parsed, "ron")?;
        Ok(parsed)
    }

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

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        validate_validation_report(&parsed, "json")?;
        Ok(parsed)
    }
}

/// 补丁应用与回滚闭环模拟演练结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaSimulationOutcome {
    pub apply_succeeded: bool,
    pub rollback_succeeded: bool,
    pub rollback_roundtrip_matched: bool,
    pub base_manifest_digest_hex: String,
    pub target_manifest_digest_hex: Option<String>,
    pub rollback_digest_hex: Option<String>,
    pub diagnostic_error_count: usize,
    pub diagnostic_warning_count: usize,
    pub failure_reason: Option<String>,
}

/// 字体回退链增量补丁无头面板快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I18nFontFallbackDeltaPatchPanelSnapshot {
    pub schema_version: u32,
    pub summary: I18nFontFallbackDeltaPatchSummary,
    pub filter: I18nFontFallbackDeltaPatchFilter,
    pub snapshots: Vec<I18nFontFallbackDeltaPatchSnapshotRow>,
    pub quarantined_files: Vec<I18nFontFallbackDeltaPatchQuarantineRow>,
    pub alerts: Vec<I18nFontFallbackDeltaPatchAlert>,
    pub version_diff: Option<I18nFontFallbackDeltaPatchVersionDiff>,
    pub state_hash_blake3_hex: String,
}

impl I18nFontFallbackDeltaPatchPanelSnapshot {
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        compute_panel_state_hash(self)
    }

    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.state_hash_blake3_hex == self.compute_state_hash()
            && self
                .version_diff
                .as_ref()
                .is_none_or(I18nFontFallbackDeltaPatchVersionDiff::verify_digest)
    }

    /// 导出结构化校验报告（带独立 BLAKE3 摘要与通过判定）。
    #[must_use]
    pub fn export_validation_report(&self) -> I18nFontFallbackDeltaValidationReport {
        let mut report = I18nFontFallbackDeltaValidationReport {
            schema_version: self.schema_version,
            health: self.summary.health,
            passed: self.summary.health != I18nFontFallbackDeltaPatchHealthStatus::Blocking,
            summary: self.summary.clone(),
            alerts: self.alerts.clone(),
            panel_state_hash_blake3_hex: self.state_hash_blake3_hex.clone(),
            report_digest_blake3_hex: String::new(),
        };
        report.report_digest_blake3_hex = report.compute_digest();
        report
    }

    /// 应用多维筛选与稳定排序，返回重算汇总与状态指纹的新快照。
    #[must_use]
    pub fn apply_filter(&self, filter: &I18nFontFallbackDeltaPatchFilter) -> Self {
        let locale_q = normalize_query(filter.locale_query.as_deref());
        let font_q = normalize_query(filter.font_id_query.as_deref());
        let patch_q = normalize_query(filter.patch_id_query.as_deref());

        let has_entry_filter = locale_q.is_some()
            || font_q.is_some()
            || filter.min_weight.is_some()
            || filter.max_weight.is_some()
            || !filter.scripts.is_empty()
            || !filter.roles.is_empty()
            || !filter.platforms.is_empty()
            || !filter.ops.is_empty()
            || filter.min_severity.is_some()
            || filter.blocking_only
            || filter.high_risk_only;

        let mut visible_snapshots = Vec::new();
        for snap in &self.snapshots {
            if let Some(ref q) = patch_q
                && !snap.patch_id.to_ascii_lowercase().contains(q)
            {
                continue;
            }
            if filter.blocking_only && snap.severity != I18nFontFallbackDeltaPatchSeverity::Blocking
            {
                continue;
            }
            if let Some(min_sev) = filter.min_severity
                && snap.severity.rank() < min_sev.rank()
            {
                continue;
            }

            let mut filtered_entries: Vec<I18nFontFallbackDeltaEntryRow> = snap
                .entries
                .iter()
                .filter(|entry| {
                    entry_matches_filter(entry, filter, locale_q.as_deref(), font_q.as_deref())
                })
                .cloned()
                .collect();
            sort_entry_rows(&mut filtered_entries, filter.entry_sort);

            let filtered_chains: Vec<I18nFontFallbackLocaleChainDeltaRow> = snap
                .locale_chain_deltas
                .iter()
                .filter(|chain| {
                    if let Some(ref q) = locale_q
                        && !chain.locale_tag.to_ascii_lowercase().contains(q)
                    {
                        return false;
                    }
                    if !filter.ops.is_empty() && !filter.ops.contains(&chain.op) {
                        return false;
                    }
                    if filter.blocking_only
                        && chain.severity != I18nFontFallbackDeltaPatchSeverity::Blocking
                    {
                        return false;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && chain.severity.rank() < min_sev.rank()
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            let filtered_scripts: Vec<I18nFontFallbackScriptPolicyDeltaRow> = snap
                .script_policy_deltas
                .iter()
                .filter(|policy| {
                    if !filter.scripts.is_empty() && !filter.scripts.contains(&policy.script) {
                        return false;
                    }
                    if !filter.ops.is_empty() && !filter.ops.contains(&policy.op) {
                        return false;
                    }
                    if filter.blocking_only
                        && policy.severity != I18nFontFallbackDeltaPatchSeverity::Blocking
                    {
                        return false;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && policy.severity.rank() < min_sev.rank()
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            let snapshot_locale_match = locale_q.as_deref().is_some_and(|q| {
                snap.base_default_locale.to_ascii_lowercase().contains(q)
                    || snap.target_default_locale.to_ascii_lowercase().contains(q)
            });

            if has_entry_filter
                && filtered_entries.is_empty()
                && filtered_chains.is_empty()
                && filtered_scripts.is_empty()
                && !(snapshot_locale_match
                    && font_q.is_none()
                    && filter.min_weight.is_none()
                    && filter.max_weight.is_none()
                    && filter.scripts.is_empty()
                    && filter.roles.is_empty()
                    && filter.platforms.is_empty()
                    && filter.ops.is_empty()
                    && !filter.high_risk_only)
            {
                continue;
            }

            let mut projected = snap.clone();
            projected.entries = filtered_entries;
            projected.locale_chain_deltas = filtered_chains;
            projected.script_policy_deltas = filtered_scripts;
            visible_snapshots.push(projected);
        }

        sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

        let visible_seqs: BTreeSet<u64> =
            visible_snapshots.iter().map(|s| s.snapshot_seq).collect();
        let visible_alerts: Vec<I18nFontFallbackDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if let Some(seq) = alert.snapshot_seq
                    && !visible_seqs.contains(&seq)
                {
                    return false;
                }
                if filter.blocking_only
                    && alert.severity != I18nFontFallbackDeltaPatchSeverity::Blocking
                {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && alert.severity.rank() < min_sev.rank()
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        let summary = build_summary(
            self.summary.total_snapshot_count,
            &visible_snapshots,
            &visible_alerts,
            self.quarantined_files.len(),
        );

        let mut next = Self {
            schema_version: self.schema_version,
            summary,
            filter: filter.clone(),
            snapshots: visible_snapshots,
            quarantined_files: self.quarantined_files.clone(),
            alerts: visible_alerts,
            version_diff: self.version_diff.clone(),
            state_hash_blake3_hex: String::new(),
        };
        next.state_hash_blake3_hex = next.compute_state_hash();
        next
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let rendered = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        push_normalized_lf(out, &rendered);
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        validate_deserialized_snapshot(&parsed, "ron")?;
        Ok(parsed)
    }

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

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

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

    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        validate_deserialized_snapshot(&parsed, "json")?;
        Ok(parsed)
    }

    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let s = &self.summary;
        let _ = writeln!(
            out,
            "I18nFontFallbackDeltaPatchPanel health={} snapshots={}/{} font_deltas={} locale_chains={} script_policies={} locales={} fonts={} scripts={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.total_font_delta_count,
            s.total_locale_chain_delta_count,
            s.total_script_policy_delta_count,
            s.distinct_locale_count,
            s.distinct_font_count,
            s.distinct_script_count,
        );
        let _ = writeln!(
            out,
            "metrics_bps script_coverage={} weight_compliance={} approval_pass={} rollback_ready={} high_risk_exposure={} digest_verified={}",
            s.script_coverage_compliance_bps,
            s.weight_constraint_compliance_bps,
            s.approval_pass_rate_bps,
            s.rollback_readiness_bps,
            s.high_risk_exposure_bps,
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

    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }
}

/// 字体回退链增量补丁无头检查面板控制器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I18nFontFallbackDeltaPatchPanel {
    unfiltered: I18nFontFallbackDeltaPatchPanelSnapshot,
    filter: I18nFontFallbackDeltaPatchFilter,
}

impl I18nFontFallbackDeltaPatchPanel {
    #[must_use]
    pub fn from_input(input: &I18nFontFallbackDeltaPatchPanelInput) -> Self {
        let unfiltered = build_unfiltered_snapshot(input);
        Self {
            unfiltered,
            filter: I18nFontFallbackDeltaPatchFilter::default(),
        }
    }

    /// 直接从 `unbound-engine-assets` 的补丁与可选诊断/回滚计划构建单版本检查面板。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &FontFallbackDeltaPatch,
        diagnostic: Option<&FontFallbackDeltaDiagnosticReport>,
        rollback: Option<&FontFallbackDeltaRollbackPlan>,
        approval_status: I18nFontFallbackDeltaApprovalStatusView,
    ) -> Self {
        let snap_input = I18nFontFallbackDeltaPatchSnapshotInput::from_assets_patch(
            snapshot_seq,
            patch_id,
            patch,
            diagnostic,
            rollback,
            approval_status,
        );
        let input = I18nFontFallbackDeltaPatchPanelInput {
            active_snapshot_seq: Some(snapshot_seq),
            snapshots: vec![snap_input],
            protected_locales: BTreeSet::new(),
            recovery: None,
            max_history_retention: None,
            max_quarantine_retention: None,
            compare_before_seq: None,
            compare_after_seq: None,
        };
        Self::from_input(&input)
    }

    /// 从补丁应用结果（含校验与回滚计划）构建单版本检查面板。
    #[must_use]
    pub fn from_assets_apply_outcome(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &FontFallbackDeltaPatch,
        diagnostic: Option<&FontFallbackDeltaDiagnosticReport>,
        outcome: &FontFallbackDeltaApplyOutcome,
        approval_status: I18nFontFallbackDeltaApprovalStatusView,
    ) -> Self {
        Self::from_assets_patch(
            snapshot_seq,
            patch_id,
            patch,
            diagnostic,
            Some(&outcome.rollback),
            approval_status,
        )
    }

    /// 在克隆基线清单上执行补丁应用与逆向回滚闭环演练，零副作用校验可逆性。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        base: &FontFallbackPolicyManifest,
        patch: &FontFallbackDeltaPatch,
        options: FontFallbackDeltaPreflightOptions,
    ) -> I18nFontFallbackDeltaSimulationOutcome {
        let diag = diagnose_i18n_font_fallback_delta_with_options(base, patch, &options);
        let base_hex = base.manifest_digest_hex();
        match apply_i18n_font_fallback_delta_cloned_with_options(base, patch, &options) {
            Ok((applied, outcome)) => {
                let target_hex = applied.manifest_digest_hex();
                let rollback_hex = outcome.rollback.rollback_digest_hex();
                match apply_i18n_font_fallback_delta_rollback_cloned(&applied, &outcome.rollback) {
                    Ok((restored, _)) => {
                        let matched =
                            restored.manifest_digest_blake3 == base.manifest_digest_blake3;
                        I18nFontFallbackDeltaSimulationOutcome {
                            apply_succeeded: true,
                            rollback_succeeded: true,
                            rollback_roundtrip_matched: matched,
                            base_manifest_digest_hex: base_hex,
                            target_manifest_digest_hex: Some(target_hex),
                            rollback_digest_hex: Some(rollback_hex),
                            diagnostic_error_count: diag.summary.error_count,
                            diagnostic_warning_count: diag.summary.warning_count,
                            failure_reason: if matched {
                                None
                            } else {
                                Some("rollback digest did not match base manifest".to_owned())
                            },
                        }
                    }
                    Err(err) => I18nFontFallbackDeltaSimulationOutcome {
                        apply_succeeded: true,
                        rollback_succeeded: false,
                        rollback_roundtrip_matched: false,
                        base_manifest_digest_hex: base_hex,
                        target_manifest_digest_hex: Some(target_hex),
                        rollback_digest_hex: Some(rollback_hex),
                        diagnostic_error_count: diag.summary.error_count,
                        diagnostic_warning_count: diag.summary.warning_count,
                        failure_reason: Some(format!("rollback failed: {err}")),
                    },
                }
            }
            Err(err) => I18nFontFallbackDeltaSimulationOutcome {
                apply_succeeded: false,
                rollback_succeeded: false,
                rollback_roundtrip_matched: false,
                base_manifest_digest_hex: base_hex,
                target_manifest_digest_hex: None,
                rollback_digest_hex: None,
                diagnostic_error_count: diag.summary.error_count,
                diagnostic_warning_count: diag.summary.warning_count,
                failure_reason: Some(format!("apply failed: {err}")),
            },
        }
    }

    pub fn set_filter(&mut self, filter: I18nFontFallbackDeltaPatchFilter) {
        self.filter = filter;
    }

    pub fn reset_filter(&mut self) {
        self.filter = I18nFontFallbackDeltaPatchFilter::default();
    }

    #[must_use]
    pub const fn filter(&self) -> &I18nFontFallbackDeltaPatchFilter {
        &self.filter
    }

    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &I18nFontFallbackDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    #[must_use]
    pub fn snapshot(&self) -> I18nFontFallbackDeltaPatchPanelSnapshot {
        if self.filter.is_unfiltered()
            && self.filter.snapshot_sort == I18nFontFallbackDeltaPatchSortOrder::SequenceAsc
            && self.filter.entry_sort == I18nFontFallbackDeltaEntrySortOrder::FontIdAsc
        {
            self.unfiltered.clone()
        } else {
            self.unfiltered.apply_filter(&self.filter)
        }
    }

    #[must_use]
    pub fn compare_sequences(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<I18nFontFallbackDeltaPatchVersionDiff> {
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
        Some(diff_i18n_font_fallback_delta_patch_snapshots(before, after))
    }

    #[must_use]
    pub fn export_validation_report(&self) -> I18nFontFallbackDeltaValidationReport {
        self.snapshot().export_validation_report()
    }

    pub fn export_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_canonical_ron_into(out)
    }

    pub fn export_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_deterministic_json_into(out)
    }
}

/// 对比任意两版字体回退增量补丁快照的结构化差异与风险跃迁。
#[must_use]
pub fn diff_i18n_font_fallback_delta_patch_snapshots(
    before: &I18nFontFallbackDeltaPatchSnapshotRow,
    after: &I18nFontFallbackDeltaPatchSnapshotRow,
) -> I18nFontFallbackDeltaPatchVersionDiff {
    let before_map: BTreeMap<&str, &I18nFontFallbackDeltaEntryRow> = before
        .entries
        .iter()
        .map(|e| (e.font_id.as_str(), e))
        .collect();
    let after_map: BTreeMap<&str, &I18nFontFallbackDeltaEntryRow> = after
        .entries
        .iter()
        .map(|e| (e.font_id.as_str(), e))
        .collect();

    let mut all_ids: BTreeSet<&str> = BTreeSet::new();
    all_ids.extend(before_map.keys().copied());
    all_ids.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::new();
    for id in all_ids {
        match (before_map.get(id), after_map.get(id)) {
            (None, Some(a)) => entry_diffs.push(I18nFontFallbackEntryDiffRow {
                font_id: id.to_owned(),
                diff_kind: I18nFontFallbackDeltaPatchDiffKindView::Added,
                before_op: None,
                after_op: Some(a.op),
                before_weight: None,
                after_weight: Some(a.effective_weight),
                before_severity: None,
                after_severity: Some(a.severity),
            }),
            (Some(b), None) => entry_diffs.push(I18nFontFallbackEntryDiffRow {
                font_id: id.to_owned(),
                diff_kind: I18nFontFallbackDeltaPatchDiffKindView::Removed,
                before_op: Some(b.op),
                after_op: None,
                before_weight: Some(b.effective_weight),
                after_weight: None,
                before_severity: Some(b.severity),
                after_severity: None,
            }),
            (Some(b), Some(a)) => {
                let diff_kind = if *b == *a {
                    I18nFontFallbackDeltaPatchDiffKindView::Unchanged
                } else {
                    I18nFontFallbackDeltaPatchDiffKindView::Modified
                };
                if diff_kind != I18nFontFallbackDeltaPatchDiffKindView::Unchanged {
                    entry_diffs.push(I18nFontFallbackEntryDiffRow {
                        font_id: id.to_owned(),
                        diff_kind,
                        before_op: Some(b.op),
                        after_op: Some(a.op),
                        before_weight: Some(b.effective_weight),
                        after_weight: Some(a.effective_weight),
                        before_severity: Some(b.severity),
                        after_severity: Some(a.severity),
                    });
                }
            }
            (None, None) => {}
        }
    }

    let before_blocking =
        count_snapshot_severity(before, I18nFontFallbackDeltaPatchSeverity::Blocking);
    let after_blocking =
        count_snapshot_severity(after, I18nFontFallbackDeltaPatchSeverity::Blocking);
    let before_warning =
        count_snapshot_severity(before, I18nFontFallbackDeltaPatchSeverity::Warning);
    let after_warning = count_snapshot_severity(after, I18nFontFallbackDeltaPatchSeverity::Warning);

    let transition = classify_risk_transition(
        before_blocking,
        after_blocking,
        before_warning,
        after_warning,
    );
    let risk_transition = I18nFontFallbackRiskTransitionRow {
        transition,
        before_severity: before.severity,
        after_severity: after.severity,
        before_blocking_count: before_blocking,
        after_blocking_count: after_blocking,
        blocking_count_delta: (after_blocking as i64) - (before_blocking as i64),
        before_warning_count: before_warning,
        after_warning_count: after_warning,
        warning_count_delta: (after_warning as i64) - (before_warning as i64),
    };

    let mut diff = I18nFontFallbackDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        default_locale_changed: before.target_default_locale != after.target_default_locale,
        default_fallback_font_changed: before.target_default_fallback_font_id
            != after.target_default_fallback_font_id,
        rollback_readiness_changed: before.rollback_readiness != after.rollback_readiness,
        risk_transition,
        entry_diffs,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_digest();
    diff
}

// ============================================================================
// Assets 桥接投影实现
// ============================================================================

impl From<&FontAssetDescriptor> for I18nFontFallbackDescriptorInput {
    fn from(desc: &FontAssetDescriptor) -> Self {
        Self {
            font_id: desc.font_id.clone(),
            asset_path: desc.asset_path.clone(),
            family_name: desc.family_name.clone(),
            role: I18nFontFallbackDeltaRoleView::from(desc.role),
            weight: desc.weight,
            italic: desc.italic,
            scripts: desc
                .scripts
                .iter()
                .copied()
                .map(I18nFontFallbackDeltaScriptView::from)
                .collect(),
            locales: desc.locales.clone(),
            covered_codepoints: desc.coverage.codepoint_count(),
            min_weight_constraint: None,
            max_weight_constraint: None,
            allowed_platforms: BTreeSet::new(),
            content_blake3_hex: desc.content_blake3.map(hex_encode_32),
        }
    }
}

impl From<&FontAssetDescriptorDelta> for I18nFontFallbackFontDeltaInput {
    fn from(delta: &FontAssetDescriptorDelta) -> Self {
        Self {
            font_id: delta.font_id.clone(),
            op: I18nFontFallbackDeltaOpKindView::from(delta.op),
            base_descriptor: delta
                .base_descriptor
                .as_ref()
                .map(I18nFontFallbackDescriptorInput::from),
            target_descriptor: delta
                .target_descriptor
                .as_ref()
                .map(I18nFontFallbackDescriptorInput::from),
        }
    }
}

impl From<&FontLocaleFallbackChainDelta> for I18nFontFallbackLocaleChainDeltaInput {
    fn from(delta: &FontLocaleFallbackChainDelta) -> Self {
        Self {
            locale_tag: delta.locale_tag.clone(),
            op: I18nFontFallbackDeltaOpKindView::from(delta.op),
            base_chain: delta.base_chain.clone(),
            target_chain: delta.target_chain.clone(),
        }
    }
}

impl From<&FontScriptCoveragePolicyDelta> for I18nFontFallbackScriptPolicyDeltaInput {
    fn from(delta: &FontScriptCoveragePolicyDelta) -> Self {
        Self {
            script: I18nFontFallbackDeltaScriptView::from(delta.script),
            op: I18nFontFallbackDeltaOpKindView::from(delta.op),
            base_min_coverage_bps: delta.base_policy.as_ref().map(|p| p.min_coverage_bps),
            target_min_coverage_bps: delta.target_policy.as_ref().map(|p| p.min_coverage_bps),
            observed_coverage_bps: None,
            critical: delta
                .target_policy
                .as_ref()
                .or(delta.base_policy.as_ref())
                .is_some_and(|p| p.critical),
        }
    }
}

impl From<&FontFallbackDeltaDiagnostic> for I18nFontFallbackAuditFindingInput {
    fn from(diag: &FontFallbackDeltaDiagnostic) -> Self {
        Self {
            code: diag.code.as_str().to_owned(),
            severity: I18nFontFallbackDeltaAuditStatusView::from(diag.severity),
            target_subject: diag.subject.clone(),
            detail: diag.detail.clone(),
        }
    }
}

impl I18nFontFallbackDeltaPatchSnapshotInput {
    /// 将 `unbound-engine-assets` 补丁、诊断与回滚计划投影为面板快照输入。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &FontFallbackDeltaPatch,
        diagnostic: Option<&FontFallbackDeltaDiagnosticReport>,
        rollback: Option<&FontFallbackDeltaRollbackPlan>,
        approval_status: I18nFontFallbackDeltaApprovalStatusView,
    ) -> Self {
        let mut font_deltas: Vec<I18nFontFallbackFontDeltaInput> = patch
            .font_deltas
            .iter()
            .map(I18nFontFallbackFontDeltaInput::from)
            .collect();

        // 附加字体约束（min_weight/max_weight/allowed_platforms）到对应字体描述
        for constraint_delta in &patch.font_constraint_deltas {
            if let Some(target_c) = &constraint_delta.target_constraint
                && let Some(entry) = font_deltas
                    .iter_mut()
                    .find(|d| d.font_id == constraint_delta.font_id)
                && let Some(desc) = entry.target_descriptor.as_mut()
            {
                desc.min_weight_constraint = Some(target_c.min_weight);
                desc.max_weight_constraint = Some(target_c.max_weight);
                desc.allowed_platforms = target_c
                    .allowed_platforms
                    .iter()
                    .copied()
                    .map(I18nFontFallbackDeltaPlatformView::from)
                    .collect();
            }
        }

        let locale_chain_deltas: Vec<I18nFontFallbackLocaleChainDeltaInput> = patch
            .locale_fallback_chain_deltas
            .iter()
            .map(I18nFontFallbackLocaleChainDeltaInput::from)
            .collect();

        let script_policy_deltas: Vec<I18nFontFallbackScriptPolicyDeltaInput> = patch
            .script_coverage_policy_deltas
            .iter()
            .map(I18nFontFallbackScriptPolicyDeltaInput::from)
            .collect();

        let (status, findings) = if let Some(report) = diagnostic {
            let status = if report.summary.error_count > 0 {
                I18nFontFallbackDeltaAuditStatusView::Blocked
            } else if report.summary.warning_count > 0 {
                I18nFontFallbackDeltaAuditStatusView::Warning
            } else {
                I18nFontFallbackDeltaAuditStatusView::Passed
            };
            let findings = report
                .diagnostics
                .iter()
                .map(I18nFontFallbackAuditFindingInput::from)
                .collect();
            (status, findings)
        } else {
            (I18nFontFallbackDeltaAuditStatusView::Passed, Vec::new())
        };

        let (rollback_readiness, rollback_digest_blake3_hex) = match rollback {
            Some(plan) => {
                let valid = plan.verify_self_digest() && plan.validate_integrity().is_ok();
                (
                    if valid {
                        I18nFontFallbackDeltaRollbackReadiness::Ready
                    } else {
                        I18nFontFallbackDeltaRollbackReadiness::Degraded
                    },
                    Some(plan.rollback_digest_hex()),
                )
            }
            None => (I18nFontFallbackDeltaRollbackReadiness::Unavailable, None),
        };

        let patch_hex = patch.patch_digest_hex();
        let expected_payload_hex = if patch.verify_self_digest() {
            Some(patch_hex.clone())
        } else {
            let mut scratch = Vec::new();
            Some(hex_encode_32(
                patch.compute_digest_blake3_into(&mut scratch),
            ))
        };

        let expected_base_hex = diagnostic.map(|d| hex_encode_32(d.observed_base_digest_blake3));

        Self {
            schema_version: patch.schema_version,
            snapshot_seq,
            logical_patch_version: patch.logical_patch_version,
            patch_id: patch_id.into(),
            base_default_locale: patch.base_default_locale.clone(),
            target_default_locale: patch.target_default_locale.clone(),
            base_default_fallback_font_id: patch.base_default_fallback_font_id.clone(),
            target_default_fallback_font_id: patch.target_default_fallback_font_id.clone(),
            base_manifest_blake3_hex: patch.base_manifest_digest_hex(),
            target_manifest_blake3_hex: patch.target_manifest_digest_hex(),
            expected_base_manifest_blake3_hex: expected_base_hex,
            font_deltas,
            locale_chain_deltas,
            script_policy_deltas,
            preflight_audit: I18nFontFallbackPreflightAuditInput {
                status,
                approval_status,
                approved_protected_locales: BTreeSet::new(),
                approved_high_risk_fonts: BTreeSet::new(),
                rollback_readiness,
                rollback_digest_blake3_hex,
                findings,
            },
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: patch_hex.clone(),
            content_blake3_hex: patch.target_manifest_digest_hex(),
            expected_payload_blake3_hex: expected_payload_hex,
            expected_content_blake3_hex: Some(patch.target_manifest_digest_hex()),
        }
    }
}

// ============================================================================
// 内部核心构建、诊断、排序与 BLAKE3 哈希实现
// ============================================================================

fn build_unfiltered_snapshot(
    input: &I18nFontFallbackDeltaPatchPanelInput,
) -> I18nFontFallbackDeltaPatchPanelSnapshot {
    let protected_locales_lc: BTreeSet<String> = input
        .protected_locales
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();

    let mut ordered_inputs: Vec<&I18nFontFallbackDeltaPatchSnapshotInput> =
        input.snapshots.iter().collect();
    ordered_inputs.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.logical_patch_version.cmp(&b.logical_patch_version))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
    });

    let mut snapshot_rows = Vec::with_capacity(ordered_inputs.len());
    let mut alerts = Vec::new();

    for snap in ordered_inputs {
        let row = build_snapshot_row(
            snap,
            input.active_snapshot_seq == Some(snap.snapshot_seq),
            &protected_locales_lc,
            &mut alerts,
        );
        snapshot_rows.push(row);
    }

    let mut quarantined_files = Vec::new();
    if let Some(recovery) = &input.recovery {
        if matches!(
            recovery.source,
            I18nFontFallbackDeltaPatchRecoverySourceView::BackupRestored
                | I18nFontFallbackDeltaPatchRecoverySourceView::DegradedToEmpty
        ) {
            alerts.push(I18nFontFallbackDeltaPatchAlert {
                severity: classify_font_fallback_delta_recovery_severity(recovery.source),
                kind: I18nFontFallbackDeltaPatchAlertKind::SafeRecoverFallback,
                snapshot_seq: recovery.recovered_seq,
                subject: recovery
                    .recovered_patch_id
                    .clone()
                    .unwrap_or_else(|| recovery.source.as_str().to_owned()),
                detail: format!(
                    "safe recover activated with source `{}` (cleaned_tmp={})",
                    recovery.source.as_str(),
                    recovery.cleaned_temp_files.len()
                ),
            });
        }
        for q in &recovery.quarantined_files {
            let norm_orig = normalize_posix_path(&q.original_path);
            let norm_quar = normalize_posix_path(&q.quarantine_path);
            alerts.push(I18nFontFallbackDeltaPatchAlert {
                severity: classify_font_fallback_delta_alert_severity(
                    I18nFontFallbackDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                ),
                kind: I18nFontFallbackDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                snapshot_seq: recovery.recovered_seq,
                subject: norm_orig.clone(),
                detail: q.reason.clone(),
            });
            quarantined_files.push(I18nFontFallbackDeltaPatchQuarantineRow {
                original_path: norm_orig,
                quarantine_path: norm_quar,
                reason: q.reason.clone(),
            });
        }
    }

    quarantined_files.sort_by(|a, b| {
        a.original_path
            .cmp(&b.original_path)
            .then_with(|| a.quarantine_path.cmp(&b.quarantine_path))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    sort_alerts(&mut alerts);

    let version_diff = match (input.compare_before_seq, input.compare_after_seq) {
        (Some(before_seq), Some(after_seq)) => {
            let before = snapshot_rows.iter().find(|s| s.snapshot_seq == before_seq);
            let after = snapshot_rows.iter().find(|s| s.snapshot_seq == after_seq);
            match (before, after) {
                (Some(b), Some(a)) => Some(diff_i18n_font_fallback_delta_patch_snapshots(b, a)),
                _ => None,
            }
        }
        _ => None,
    };

    let summary = build_summary(
        snapshot_rows.len(),
        &snapshot_rows,
        &alerts,
        quarantined_files.len(),
    );

    let mut snapshot = I18nFontFallbackDeltaPatchPanelSnapshot {
        schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        filter: I18nFontFallbackDeltaPatchFilter::default(),
        snapshots: snapshot_rows,
        quarantined_files,
        alerts,
        version_diff,
        state_hash_blake3_hex: String::new(),
    };
    snapshot.state_hash_blake3_hex = snapshot.compute_state_hash();
    snapshot
}

fn build_snapshot_row(
    snap: &I18nFontFallbackDeltaPatchSnapshotInput,
    is_active: bool,
    protected_locales_lc: &BTreeSet<String>,
    alerts: &mut Vec<I18nFontFallbackDeltaPatchAlert>,
) -> I18nFontFallbackDeltaPatchSnapshotRow {
    let seq = snap.snapshot_seq;
    let approved_locales_lc: BTreeSet<String> = snap
        .preflight_audit
        .approved_protected_locales
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .collect();

    let mut max_sev = I18nFontFallbackDeltaPatchSeverity::Info;

    if snap.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::SchemaVersionMismatch,
            Some(seq),
            snap.patch_id.clone(),
            format!(
                "unsupported schema_version {} (expected {})",
                snap.schema_version, I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        );
    }

    let baseline_drifted = snap
        .expected_base_manifest_blake3_hex
        .as_deref()
        .is_some_and(|exp| exp != snap.base_manifest_blake3_hex);
    if baseline_drifted {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::BaselineDigestDrift,
            Some(seq),
            snap.patch_id.clone(),
            "base_manifest_blake3_hex diverged from expected baseline digest".to_owned(),
        );
    }

    let payload_tampered = snap
        .expected_payload_blake3_hex
        .as_deref()
        .is_some_and(|exp| exp != snap.payload_blake3_hex);
    if payload_tampered {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::PayloadDigestTampered,
            Some(seq),
            snap.patch_id.clone(),
            "payload_blake3_hex mismatch indicates tampered patch payload".to_owned(),
        );
    }

    let content_tampered = snap
        .expected_content_blake3_hex
        .as_deref()
        .is_some_and(|exp| exp != snap.content_blake3_hex);
    if content_tampered {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::ContentDigestTampered,
            Some(seq),
            snap.patch_id.clone(),
            "content_blake3_hex mismatch indicates tampered target content".to_owned(),
        );
    }

    if snap.target_default_fallback_font_id.is_none() {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::MissingDefaultFallbackFont,
            Some(seq),
            snap.patch_id.clone(),
            "target_default_fallback_font_id is unset; tofu risk increases on unknown scripts"
                .to_owned(),
        );
    }

    let approval_sev =
        classify_font_fallback_delta_approval_severity(snap.preflight_audit.approval_status);
    if !snap.preflight_audit.approval_status.is_approved() {
        max_sev = max_severity(max_sev, approval_sev);
        alerts.push(I18nFontFallbackDeltaPatchAlert {
            severity: approval_sev,
            kind: I18nFontFallbackDeltaPatchAlertKind::ApprovalNotGranted,
            snapshot_seq: Some(seq),
            subject: snap.patch_id.clone(),
            detail: format!(
                "patch approval_status is `{}`",
                snap.preflight_audit.approval_status.as_str()
            ),
        });
    }

    let rollback_sev =
        classify_font_fallback_delta_rollback_severity(snap.preflight_audit.rollback_readiness);
    if snap.preflight_audit.rollback_readiness != I18nFontFallbackDeltaRollbackReadiness::Ready {
        max_sev = max_severity(max_sev, rollback_sev);
        alerts.push(I18nFontFallbackDeltaPatchAlert {
            severity: rollback_sev,
            kind: I18nFontFallbackDeltaPatchAlertKind::RollbackUnavailableOrDegraded,
            snapshot_seq: Some(seq),
            subject: snap.patch_id.clone(),
            detail: format!(
                "rollback readiness is `{}`",
                snap.preflight_audit.rollback_readiness.as_str()
            ),
        });
    }

    if snap.preflight_audit.status == I18nFontFallbackDeltaAuditStatusView::Blocked {
        push_alert(
            alerts,
            &mut max_sev,
            I18nFontFallbackDeltaPatchAlertKind::PreflightAuditBlocked,
            Some(seq),
            snap.patch_id.clone(),
            "preflight audit status is blocked".to_owned(),
        );
    }

    // 处理字体条目增量
    let mut entries = Vec::with_capacity(snap.font_deltas.len());
    let mut high_risk_entry_count = 0usize;
    let mut weight_violation_count = 0usize;

    for delta in &snap.font_deltas {
        let active_desc = delta
            .target_descriptor
            .as_ref()
            .or(delta.base_descriptor.as_ref());
        let family_name = active_desc
            .map(|d| d.family_name.clone())
            .unwrap_or_default();
        let asset_path = active_desc
            .map(|d| normalize_posix_path(&d.asset_path))
            .unwrap_or_default();
        let role = active_desc
            .map(|d| d.role)
            .unwrap_or(I18nFontFallbackDeltaRoleView::ScriptFallback);
        let base_weight = delta.base_descriptor.as_ref().map(|d| d.weight);
        let target_weight = delta.target_descriptor.as_ref().map(|d| d.weight);
        let effective_weight = target_weight.or(base_weight).unwrap_or(400);
        let italic = active_desc.is_some_and(|d| d.italic);
        let scripts = active_desc.map(|d| d.scripts.clone()).unwrap_or_default();
        let locales = active_desc.map(|d| d.locales.clone()).unwrap_or_default();
        let allowed_platforms = active_desc
            .map(|d| d.allowed_platforms.clone())
            .unwrap_or_default();
        let base_cp = delta
            .base_descriptor
            .as_ref()
            .map_or(0, |d| d.covered_codepoints);
        let target_cp = delta
            .target_descriptor
            .as_ref()
            .map_or(0, |d| d.covered_codepoints);
        let codepoint_delta = (target_cp as i64) - (base_cp as i64);

        let weight_violation = delta
            .target_descriptor
            .as_ref()
            .is_some_and(|d| !d.is_weight_valid());

        let is_high_risk_remove = delta.op == I18nFontFallbackDeltaOpKindView::Remove
            && matches!(
                role,
                I18nFontFallbackDeltaRoleView::Primary | I18nFontFallbackDeltaRoleView::LastResort
            )
            && !snap
                .preflight_audit
                .approved_high_risk_fonts
                .contains(&delta.font_id);

        let high_risk = weight_violation || is_high_risk_remove || codepoint_delta < 0;
        let mut entry_sev = I18nFontFallbackDeltaPatchSeverity::Info;

        if weight_violation {
            weight_violation_count += 1;
            entry_sev = I18nFontFallbackDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                I18nFontFallbackDeltaPatchAlertKind::FontWeightRangeViolation,
                Some(seq),
                delta.font_id.clone(),
                format!("font weight {effective_weight} violates allowed weight constraints"),
            );
        }

        if is_high_risk_remove {
            entry_sev = I18nFontFallbackDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                I18nFontFallbackDeltaPatchAlertKind::UnapprovedHighRiskRemoval,
                Some(seq),
                delta.font_id.clone(),
                format!(
                    "unapproved removal of high-risk `{}` font `{}`",
                    role.as_str(),
                    delta.font_id
                ),
            );
        } else if codepoint_delta < 0 && entry_sev == I18nFontFallbackDeltaPatchSeverity::Info {
            entry_sev = I18nFontFallbackDeltaPatchSeverity::Warning;
        }

        if high_risk {
            high_risk_entry_count += 1;
        }

        entries.push(I18nFontFallbackDeltaEntryRow {
            font_id: delta.font_id.clone(),
            op: delta.op,
            family_name,
            asset_path,
            role,
            base_weight,
            target_weight,
            effective_weight,
            italic,
            scripts,
            locales,
            allowed_platforms,
            base_covered_codepoints: base_cp,
            target_covered_codepoints: target_cp,
            codepoint_delta,
            weight_violation,
            high_risk,
            severity: entry_sev,
        });
    }
    sort_entry_rows(&mut entries, I18nFontFallbackDeltaEntrySortOrder::FontIdAsc);

    // 处理区域回退链增量
    let mut locale_chain_deltas = Vec::with_capacity(snap.locale_chain_deltas.len());
    for chain in &snap.locale_chain_deltas {
        let base_chain = chain.base_chain.clone().unwrap_or_default();
        let target_chain = chain.target_chain.clone().unwrap_or_default();
        let loc_lc = chain.locale_tag.trim().to_ascii_lowercase();
        let protected_locale = protected_locales_lc.contains(&loc_lc);
        let has_cycle = target_chain
            .iter()
            .any(|item| item.trim().eq_ignore_ascii_case(chain.locale_tag.trim()));
        let has_duplicate_entry = {
            let unique: BTreeSet<&str> = target_chain.iter().map(String::as_str).collect();
            unique.len() != target_chain.len()
        };

        let mut chain_sev = I18nFontFallbackDeltaPatchSeverity::Info;
        if has_cycle {
            chain_sev = I18nFontFallbackDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                I18nFontFallbackDeltaPatchAlertKind::CyclicFallbackChain,
                Some(seq),
                chain.locale_tag.clone(),
                format!(
                    "cyclic fallback chain detected for locale `{}`",
                    chain.locale_tag
                ),
            );
        }
        if protected_locale && !approved_locales_lc.contains(&loc_lc) {
            chain_sev = I18nFontFallbackDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                I18nFontFallbackDeltaPatchAlertKind::UnapprovedProtectedLocaleMutation,
                Some(seq),
                chain.locale_tag.clone(),
                format!(
                    "unapproved mutation to protected locale `{}` fallback chain",
                    chain.locale_tag
                ),
            );
        } else if has_duplicate_entry && chain_sev == I18nFontFallbackDeltaPatchSeverity::Info {
            chain_sev = I18nFontFallbackDeltaPatchSeverity::Warning;
        }

        locale_chain_deltas.push(I18nFontFallbackLocaleChainDeltaRow {
            locale_tag: chain.locale_tag.clone(),
            op: chain.op,
            base_chain,
            target_chain,
            protected_locale,
            has_cycle,
            has_duplicate_entry,
            severity: chain_sev,
        });
    }
    locale_chain_deltas.sort_by(|a, b| a.locale_tag.cmp(&b.locale_tag));

    // 处理脚本覆盖率策略增量
    let mut script_policy_deltas = Vec::with_capacity(snap.script_policy_deltas.len());
    let mut script_regression_count = 0usize;
    for policy in &snap.script_policy_deltas {
        let threshold_dropped = match (policy.base_min_coverage_bps, policy.target_min_coverage_bps)
        {
            (Some(b), Some(t)) => t < b,
            _ => false,
        };
        let observed_below = match (policy.observed_coverage_bps, policy.target_min_coverage_bps) {
            (Some(obs), Some(req)) => obs < req,
            _ => false,
        };
        let regression_detected = threshold_dropped || observed_below;

        let mut policy_sev = I18nFontFallbackDeltaPatchSeverity::Info;
        if regression_detected && policy.critical {
            script_regression_count += 1;
            policy_sev = I18nFontFallbackDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                I18nFontFallbackDeltaPatchAlertKind::CriticalScriptCoverageRegression,
                Some(seq),
                policy.script.as_iso15924().to_owned(),
                format!(
                    "critical script `{}` coverage regression detected",
                    policy.script.as_iso15924()
                ),
            );
        } else if regression_detected {
            script_regression_count += 1;
            policy_sev = I18nFontFallbackDeltaPatchSeverity::Warning;
        }

        script_policy_deltas.push(I18nFontFallbackScriptPolicyDeltaRow {
            script: policy.script,
            op: policy.op,
            base_min_coverage_bps: policy.base_min_coverage_bps,
            target_min_coverage_bps: policy.target_min_coverage_bps,
            observed_coverage_bps: policy.observed_coverage_bps,
            critical: policy.critical,
            regression_detected,
            severity: policy_sev,
        });
    }
    script_policy_deltas.sort_by_key(|a| a.script.rank());

    // 处理预检诊断条目，将关键诊断码映射为结构化告警
    let mut findings = Vec::with_capacity(snap.preflight_audit.findings.len());
    for finding in &snap.preflight_audit.findings {
        let sev = classify_font_fallback_delta_audit_severity(finding.severity);
        max_sev = max_severity(max_sev, sev);
        if let Some(mapped_kind) = map_diagnostic_code_to_alert(&finding.code) {
            push_alert(
                alerts,
                &mut max_sev,
                mapped_kind,
                Some(seq),
                finding.target_subject.clone(),
                finding.detail.clone(),
            );
        }
        findings.push(I18nFontFallbackAuditFindingRow {
            code: finding.code.clone(),
            severity: sev,
            target_subject: finding.target_subject.clone(),
            detail: finding.detail.clone(),
        });
    }
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.target_subject.cmp(&b.target_subject))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    I18nFontFallbackDeltaPatchSnapshotRow {
        schema_version: snap.schema_version,
        snapshot_seq: snap.snapshot_seq,
        logical_patch_version: snap.logical_patch_version,
        patch_id: snap.patch_id.clone(),
        is_active,
        base_default_locale: snap.base_default_locale.clone(),
        target_default_locale: snap.target_default_locale.clone(),
        base_default_fallback_font_id: snap.base_default_fallback_font_id.clone(),
        target_default_fallback_font_id: snap.target_default_fallback_font_id.clone(),
        base_manifest_blake3_hex: snap.base_manifest_blake3_hex.clone(),
        target_manifest_blake3_hex: snap.target_manifest_blake3_hex.clone(),
        payload_blake3_hex: snap.payload_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        baseline_drifted,
        payload_tampered,
        content_tampered,
        audit_status: snap.preflight_audit.status,
        approval_status: snap.preflight_audit.approval_status,
        rollback_readiness: snap.preflight_audit.rollback_readiness,
        rollback_digest_blake3_hex: snap.preflight_audit.rollback_digest_blake3_hex.clone(),
        severity: max_sev,
        high_risk_entry_count,
        weight_violation_count,
        script_regression_count,
        entries,
        locale_chain_deltas,
        script_policy_deltas,
        findings,
        tags: snap.tags.clone(),
        metadata: snap.metadata.clone(),
    }
}

fn map_diagnostic_code_to_alert(code: &str) -> Option<I18nFontFallbackDeltaPatchAlertKind> {
    if code == FontFallbackDeltaDiagnosticCode::DanglingFontReference.as_str()
        || code.eq_ignore_ascii_case("dangling_font_reference")
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::DanglingFontReference)
    } else if code == FontFallbackDeltaDiagnosticCode::CyclicFallbackChain.as_str()
        || code.eq_ignore_ascii_case("cyclic_fallback_chain")
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::CyclicFallbackChain)
    } else if code == FontFallbackDeltaDiagnosticCode::CriticalScriptCoverageRegression.as_str()
        || code.eq_ignore_ascii_case("critical_script_coverage_regression")
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::CriticalScriptCoverageRegression)
    } else if code == FontFallbackDeltaDiagnosticCode::InvalidPlatformConstraint.as_str()
        || code.eq_ignore_ascii_case("platform_constraint_violation")
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::PlatformConstraintViolation)
    } else if code == FontFallbackDeltaDiagnosticCode::InvalidFontConstraint.as_str()
        || code.eq_ignore_ascii_case("font_weight_range_violation")
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::FontWeightRangeViolation)
    } else if code == FontFallbackDeltaDiagnosticCode::BaseDigestMismatch.as_str()
        || code == FontFallbackDeltaDiagnosticCode::PreconditionDrift.as_str()
    {
        Some(I18nFontFallbackDeltaPatchAlertKind::BaselineDigestDrift)
    } else if code == FontFallbackDeltaDiagnosticCode::SelfDigestMismatch.as_str() {
        Some(I18nFontFallbackDeltaPatchAlertKind::PayloadDigestTampered)
    } else if code == FontFallbackDeltaDiagnosticCode::TargetDigestMismatch.as_str() {
        Some(I18nFontFallbackDeltaPatchAlertKind::ContentDigestTampered)
    } else {
        None
    }
}

fn push_alert(
    alerts: &mut Vec<I18nFontFallbackDeltaPatchAlert>,
    max_sev: &mut I18nFontFallbackDeltaPatchSeverity,
    kind: I18nFontFallbackDeltaPatchAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    detail: String,
) {
    let sev = classify_font_fallback_delta_alert_severity(kind);
    *max_sev = max_severity(*max_sev, sev);
    alerts.push(I18nFontFallbackDeltaPatchAlert {
        severity: sev,
        kind,
        snapshot_seq,
        subject,
        detail,
    });
}

fn entry_matches_filter(
    entry: &I18nFontFallbackDeltaEntryRow,
    filter: &I18nFontFallbackDeltaPatchFilter,
    locale_q: Option<&str>,
    font_q: Option<&str>,
) -> bool {
    if let Some(q) = locale_q {
        let matched = entry
            .locales
            .iter()
            .any(|loc| loc.to_ascii_lowercase().contains(q));
        if !matched {
            return false;
        }
    }
    if let Some(q) = font_q {
        let matched = entry.font_id.to_ascii_lowercase().contains(q)
            || entry.family_name.to_ascii_lowercase().contains(q);
        if !matched {
            return false;
        }
    }
    if let Some(min_w) = filter.min_weight
        && entry.effective_weight < min_w
    {
        return false;
    }
    if let Some(max_w) = filter.max_weight
        && entry.effective_weight > max_w
    {
        return false;
    }
    if !filter.scripts.is_empty() && entry.scripts.is_disjoint(&filter.scripts) {
        return false;
    }
    if !filter.roles.is_empty() && !filter.roles.contains(&entry.role) {
        return false;
    }
    if !filter.platforms.is_empty() && entry.allowed_platforms.is_disjoint(&filter.platforms) {
        return false;
    }
    if !filter.ops.is_empty() && !filter.ops.contains(&entry.op) {
        return false;
    }
    if filter.blocking_only && entry.severity != I18nFontFallbackDeltaPatchSeverity::Blocking {
        return false;
    }
    if filter.high_risk_only && !entry.high_risk {
        return false;
    }
    if let Some(min_sev) = filter.min_severity
        && entry.severity.rank() < min_sev.rank()
    {
        return false;
    }
    true
}

fn build_summary(
    total_snapshot_count: usize,
    visible_snapshots: &[I18nFontFallbackDeltaPatchSnapshotRow],
    alerts: &[I18nFontFallbackDeltaPatchAlert],
    quarantined_file_count: usize,
) -> I18nFontFallbackDeltaPatchSummary {
    let mut locales = BTreeSet::new();
    let mut fonts = BTreeSet::new();
    let mut scripts = BTreeSet::new();
    let mut total_font_delta_count = 0usize;
    let mut total_locale_chain_delta_count = 0usize;
    let mut total_script_policy_delta_count = 0usize;
    let mut blocking_snapshot_count = 0usize;
    let mut warning_snapshot_count = 0usize;
    let mut tampered_or_drifted_snapshot_count = 0usize;
    let mut rollback_ready_snapshot_count = 0usize;
    let mut approved_snapshot_count = 0usize;
    let mut verified_digest_snapshot_count = 0usize;
    let mut high_risk_entries = 0usize;
    let mut weight_valid_entries = 0usize;
    let mut script_policy_clean = 0usize;
    let mut active_snapshot_seq = None;
    let mut active_patch_id = None;

    for snap in visible_snapshots {
        if snap.is_active {
            active_snapshot_seq = Some(snap.snapshot_seq);
            active_patch_id = Some(snap.patch_id.clone());
        }
        locales.insert(snap.base_default_locale.clone());
        locales.insert(snap.target_default_locale.clone());
        total_font_delta_count += snap.entries.len();
        total_locale_chain_delta_count += snap.locale_chain_deltas.len();
        total_script_policy_delta_count += snap.script_policy_deltas.len();

        match snap.severity {
            I18nFontFallbackDeltaPatchSeverity::Blocking => blocking_snapshot_count += 1,
            I18nFontFallbackDeltaPatchSeverity::Warning => warning_snapshot_count += 1,
            I18nFontFallbackDeltaPatchSeverity::Info => {}
        }
        if snap.baseline_drifted || snap.payload_tampered || snap.content_tampered {
            tampered_or_drifted_snapshot_count += 1;
        } else {
            verified_digest_snapshot_count += 1;
        }
        if snap.rollback_readiness == I18nFontFallbackDeltaRollbackReadiness::Ready {
            rollback_ready_snapshot_count += 1;
        }
        if snap.approval_status.is_approved() {
            approved_snapshot_count += 1;
        }

        for entry in &snap.entries {
            fonts.insert(entry.font_id.clone());
            for l in &entry.locales {
                locales.insert(l.clone());
            }
            for sc in &entry.scripts {
                scripts.insert(*sc);
            }
            if entry.high_risk {
                high_risk_entries += 1;
            }
            if !entry.weight_violation {
                weight_valid_entries += 1;
            }
        }
        for chain in &snap.locale_chain_deltas {
            locales.insert(chain.locale_tag.clone());
        }
        for policy in &snap.script_policy_deltas {
            scripts.insert(policy.script);
            if !policy.regression_detected {
                script_policy_clean += 1;
            }
        }
    }

    let mut blocking_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    let mut info_alert_count = 0usize;
    for alert in alerts {
        match alert.severity {
            I18nFontFallbackDeltaPatchSeverity::Blocking => blocking_alert_count += 1,
            I18nFontFallbackDeltaPatchSeverity::Warning => warning_alert_count += 1,
            I18nFontFallbackDeltaPatchSeverity::Info => info_alert_count += 1,
        }
    }

    let health = if blocking_snapshot_count > 0 || blocking_alert_count > 0 {
        I18nFontFallbackDeltaPatchHealthStatus::Blocking
    } else if warning_snapshot_count > 0 || warning_alert_count > 0 {
        I18nFontFallbackDeltaPatchHealthStatus::Warning
    } else {
        I18nFontFallbackDeltaPatchHealthStatus::Healthy
    };

    let vis = visible_snapshots.len();
    I18nFontFallbackDeltaPatchSummary {
        health,
        total_snapshot_count,
        visible_snapshot_count: vis,
        active_snapshot_seq,
        active_patch_id,
        distinct_locale_count: locales.len(),
        distinct_font_count: fonts.len(),
        distinct_script_count: scripts.len(),
        total_font_delta_count,
        total_locale_chain_delta_count,
        total_script_policy_delta_count,
        blocking_snapshot_count,
        warning_snapshot_count,
        tampered_or_drifted_snapshot_count,
        rollback_ready_snapshot_count,
        quarantined_file_count,
        blocking_alert_count,
        warning_alert_count,
        info_alert_count,
        script_coverage_compliance_bps: ratio_bps(
            script_policy_clean,
            total_script_policy_delta_count,
            I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        weight_constraint_compliance_bps: ratio_bps(
            weight_valid_entries,
            total_font_delta_count,
            I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        approval_pass_rate_bps: ratio_bps(
            approved_snapshot_count,
            vis,
            I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        rollback_readiness_bps: ratio_bps(
            rollback_ready_snapshot_count,
            vis,
            I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        high_risk_exposure_bps: ratio_bps(high_risk_entries, total_font_delta_count, 0),
        digest_verified_bps: ratio_bps(
            verified_digest_snapshot_count,
            vis,
            I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
    }
}

fn sort_snapshot_rows(
    rows: &mut [I18nFontFallbackDeltaPatchSnapshotRow],
    order: I18nFontFallbackDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        I18nFontFallbackDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        I18nFontFallbackDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        I18nFontFallbackDeltaPatchSortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        I18nFontFallbackDeltaPatchSortOrder::DeltaCountDesc => {
            let ac = a.entries.len() + a.locale_chain_deltas.len() + a.script_policy_deltas.len();
            let bc = b.entries.len() + b.locale_chain_deltas.len() + b.script_policy_deltas.len();
            bc.cmp(&ac)
                .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
        }
        I18nFontFallbackDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
    });
}

fn sort_entry_rows(
    rows: &mut [I18nFontFallbackDeltaEntryRow],
    order: I18nFontFallbackDeltaEntrySortOrder,
) {
    rows.sort_by(|a, b| match order {
        I18nFontFallbackDeltaEntrySortOrder::FontIdAsc => a
            .font_id
            .cmp(&b.font_id)
            .then_with(|| a.op.rank().cmp(&b.op.rank())),
        I18nFontFallbackDeltaEntrySortOrder::WeightAsc => a
            .effective_weight
            .cmp(&b.effective_weight)
            .then_with(|| a.font_id.cmp(&b.font_id)),
        I18nFontFallbackDeltaEntrySortOrder::WeightDesc => b
            .effective_weight
            .cmp(&a.effective_weight)
            .then_with(|| a.font_id.cmp(&b.font_id)),
        I18nFontFallbackDeltaEntrySortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.font_id.cmp(&b.font_id)),
        I18nFontFallbackDeltaEntrySortOrder::OpKindAsc => {
            a.op.rank()
                .cmp(&b.op.rank())
                .then_with(|| a.font_id.cmp(&b.font_id))
        }
    });
}

fn sort_alerts(alerts: &mut [I18nFontFallbackDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.subject.cmp(&b.subject))
            .then_with(|| a.detail.cmp(&b.detail))
    });
}

fn count_snapshot_severity(
    row: &I18nFontFallbackDeltaPatchSnapshotRow,
    target: I18nFontFallbackDeltaPatchSeverity,
) -> usize {
    let entry_c = row.entries.iter().filter(|e| e.severity == target).count();
    let chain_c = row
        .locale_chain_deltas
        .iter()
        .filter(|c| c.severity == target)
        .count();
    let script_c = row
        .script_policy_deltas
        .iter()
        .filter(|p| p.severity == target)
        .count();
    let finding_c = row.findings.iter().filter(|f| f.severity == target).count();
    let extra = if target == I18nFontFallbackDeltaPatchSeverity::Blocking {
        usize::from(row.baseline_drifted)
            + usize::from(row.payload_tampered)
            + usize::from(row.content_tampered)
    } else {
        0
    };
    entry_c + chain_c + script_c + finding_c + extra
}

const fn classify_risk_transition(
    before_blocking: usize,
    after_blocking: usize,
    before_warning: usize,
    after_warning: usize,
) -> I18nFontFallbackDeltaRiskTransitionKind {
    if before_blocking == 0 && after_blocking > 0 {
        I18nFontFallbackDeltaRiskTransitionKind::NewBlocking
    } else if before_blocking > 0 && after_blocking == 0 {
        I18nFontFallbackDeltaRiskTransitionKind::BlockingCleared
    } else if after_blocking > before_blocking {
        I18nFontFallbackDeltaRiskTransitionKind::BlockingIncreased
    } else if after_blocking < before_blocking {
        I18nFontFallbackDeltaRiskTransitionKind::BlockingReduced
    } else if after_warning > before_warning {
        I18nFontFallbackDeltaRiskTransitionKind::WarningIncreased
    } else if after_warning < before_warning {
        I18nFontFallbackDeltaRiskTransitionKind::WarningReduced
    } else {
        I18nFontFallbackDeltaRiskTransitionKind::Unchanged
    }
}

const fn max_severity(
    a: I18nFontFallbackDeltaPatchSeverity,
    b: I18nFontFallbackDeltaPatchSeverity,
) -> I18nFontFallbackDeltaPatchSeverity {
    if a.rank() >= b.rank() { a } else { b }
}

const fn ratio_bps(num: usize, den: usize, empty_default: u32) -> u32 {
    if den == 0 {
        return empty_default;
    }
    let scaled = (num as u128) * (I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_BPS_SCALE as u128);
    (scaled / (den as u128)) as u32
}

fn normalize_query(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_ascii_lowercase())
    }
}

fn normalize_posix_path(raw: &str) -> String {
    raw.replace('\\', "/")
}

fn canonical_ron_config() -> ron::ser::PrettyConfig {
    ron::ser::PrettyConfig::new()
        .new_line("\n".to_owned())
        .indentor("  ".to_owned())
        .struct_names(true)
}

fn push_normalized_lf(out: &mut String, text: &str) {
    for chunk in text.split("\r\n") {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(chunk);
    }
}

fn validate_deserialized_snapshot(
    parsed: &I18nFontFallbackDeltaPatchPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if parsed.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported schema_version {} (expected {})",
                parsed.schema_version, I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        });
    }
    if !parsed.verify_state_hash() {
        return Err(InspectorError::Serialization {
            format,
            message: "state_hash_blake3_hex verification failed (snapshot tampered)".to_owned(),
        });
    }
    Ok(())
}

fn validate_validation_report(
    parsed: &I18nFontFallbackDeltaValidationReport,
    format: &'static str,
) -> Result<(), InspectorError> {
    if parsed.schema_version != I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported validation report schema_version {} (expected {})",
                parsed.schema_version, I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        });
    }
    if !parsed.verify_digest() {
        return Err(InspectorError::Serialization {
            format,
            message: "report_digest_blake3_hex verification failed (report tampered)".to_owned(),
        });
    }
    Ok(())
}

fn hex_encode_32(bytes: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn write_opt_str(h: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            h.update(&[1]);
            write_str(h, v);
        }
        None => {
            h.update(&[0]);
        }
    }
}

fn write_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn write_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn write_u16(h: &mut blake3::Hasher, v: u16) {
    h.update(&v.to_le_bytes());
}

fn write_i64(h: &mut blake3::Hasher, v: i64) {
    h.update(&v.to_le_bytes());
}

fn write_bool(h: &mut blake3::Hasher, v: bool) {
    h.update(&[u8::from(v)]);
}

fn write_summary_to_hasher(h: &mut blake3::Hasher, s: &I18nFontFallbackDeltaPatchSummary) {
    h.update(&[s.health.rank()]);
    write_u64(h, s.total_snapshot_count as u64);
    write_u64(h, s.visible_snapshot_count as u64);
    write_bool(h, s.active_snapshot_seq.is_some());
    if let Some(seq) = s.active_snapshot_seq {
        write_u64(h, seq);
    }
    write_opt_str(h, s.active_patch_id.as_deref());
    write_u64(h, s.distinct_locale_count as u64);
    write_u64(h, s.distinct_font_count as u64);
    write_u64(h, s.distinct_script_count as u64);
    write_u64(h, s.total_font_delta_count as u64);
    write_u64(h, s.total_locale_chain_delta_count as u64);
    write_u64(h, s.total_script_policy_delta_count as u64);
    write_u64(h, s.blocking_snapshot_count as u64);
    write_u64(h, s.warning_snapshot_count as u64);
    write_u64(h, s.tampered_or_drifted_snapshot_count as u64);
    write_u64(h, s.rollback_ready_snapshot_count as u64);
    write_u64(h, s.quarantined_file_count as u64);
    write_u64(h, s.blocking_alert_count as u64);
    write_u64(h, s.warning_alert_count as u64);
    write_u64(h, s.info_alert_count as u64);
    write_u32(h, s.script_coverage_compliance_bps);
    write_u32(h, s.weight_constraint_compliance_bps);
    write_u32(h, s.approval_pass_rate_bps);
    write_u32(h, s.rollback_readiness_bps);
    write_u32(h, s.high_risk_exposure_bps);
    write_u32(h, s.digest_verified_bps);
}

fn write_alerts_to_hasher(h: &mut blake3::Hasher, alerts: &[I18nFontFallbackDeltaPatchAlert]) {
    write_u64(h, alerts.len() as u64);
    for alert in alerts {
        h.update(&[alert.severity.rank()]);
        write_str(h, alert.kind.as_str());
        write_bool(h, alert.snapshot_seq.is_some());
        if let Some(seq) = alert.snapshot_seq {
            write_u64(h, seq);
        }
        write_str(h, &alert.subject);
        write_str(h, &alert.detail);
    }
}

fn compute_version_diff_digest(diff: &I18nFontFallbackDeltaPatchVersionDiff) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, I18N_FONT_FALLBACK_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    write_u64(&mut h, diff.before_seq);
    write_u64(&mut h, diff.after_seq);
    write_str(&mut h, &diff.before_patch_id);
    write_str(&mut h, &diff.after_patch_id);
    write_bool(&mut h, diff.default_locale_changed);
    write_bool(&mut h, diff.default_fallback_font_changed);
    write_bool(&mut h, diff.rollback_readiness_changed);
    write_str(&mut h, diff.risk_transition.transition.as_str());
    h.update(&[
        diff.risk_transition.before_severity.rank(),
        diff.risk_transition.after_severity.rank(),
    ]);
    write_u64(&mut h, diff.risk_transition.before_blocking_count as u64);
    write_u64(&mut h, diff.risk_transition.after_blocking_count as u64);
    write_i64(&mut h, diff.risk_transition.blocking_count_delta);
    write_u64(&mut h, diff.risk_transition.before_warning_count as u64);
    write_u64(&mut h, diff.risk_transition.after_warning_count as u64);
    write_i64(&mut h, diff.risk_transition.warning_count_delta);

    write_u64(&mut h, diff.entry_diffs.len() as u64);
    for ed in &diff.entry_diffs {
        write_str(&mut h, &ed.font_id);
        write_str(&mut h, ed.diff_kind.as_str());
        write_opt_str(
            &mut h,
            ed.before_op.map(I18nFontFallbackDeltaOpKindView::as_str),
        );
        write_opt_str(
            &mut h,
            ed.after_op.map(I18nFontFallbackDeltaOpKindView::as_str),
        );
        write_u16(&mut h, ed.before_weight.unwrap_or(0));
        write_u16(&mut h, ed.after_weight.unwrap_or(0));
        write_opt_str(
            &mut h,
            ed.before_severity
                .map(I18nFontFallbackDeltaPatchSeverity::as_str),
        );
        write_opt_str(
            &mut h,
            ed.after_severity
                .map(I18nFontFallbackDeltaPatchSeverity::as_str),
        );
    }
    hex_encode_32(*h.finalize().as_bytes())
}

fn compute_validation_report_digest(report: &I18nFontFallbackDeltaValidationReport) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, I18N_FONT_FALLBACK_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
    write_u32(&mut h, report.schema_version);
    h.update(&[report.health.rank()]);
    write_bool(&mut h, report.passed);
    write_summary_to_hasher(&mut h, &report.summary);
    write_alerts_to_hasher(&mut h, &report.alerts);
    write_str(&mut h, &report.panel_state_hash_blake3_hex);
    hex_encode_32(*h.finalize().as_bytes())
}

fn compute_panel_state_hash(snap: &I18nFontFallbackDeltaPatchPanelSnapshot) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
    write_u32(&mut h, snap.schema_version);
    write_summary_to_hasher(&mut h, &snap.summary);

    // Filter state
    write_opt_str(&mut h, snap.filter.locale_query.as_deref());
    write_opt_str(&mut h, snap.filter.font_id_query.as_deref());
    write_opt_str(&mut h, snap.filter.patch_id_query.as_deref());
    write_bool(&mut h, snap.filter.min_weight.is_some());
    if let Some(w) = snap.filter.min_weight {
        write_u16(&mut h, w);
    }
    write_bool(&mut h, snap.filter.max_weight.is_some());
    if let Some(w) = snap.filter.max_weight {
        write_u16(&mut h, w);
    }
    write_u64(&mut h, snap.filter.scripts.len() as u64);
    for sc in &snap.filter.scripts {
        h.update(&[sc.rank()]);
    }
    write_u64(&mut h, snap.filter.roles.len() as u64);
    for r in &snap.filter.roles {
        h.update(&[r.rank()]);
    }
    write_u64(&mut h, snap.filter.platforms.len() as u64);
    for p in &snap.filter.platforms {
        h.update(&[p.rank()]);
    }
    write_u64(&mut h, snap.filter.ops.len() as u64);
    for op in &snap.filter.ops {
        h.update(&[op.rank()]);
    }
    write_opt_str(
        &mut h,
        snap.filter
            .min_severity
            .map(I18nFontFallbackDeltaPatchSeverity::as_str),
    );
    write_bool(&mut h, snap.filter.blocking_only);
    write_bool(&mut h, snap.filter.high_risk_only);
    write_str(&mut h, snap.filter.snapshot_sort.as_str());
    write_str(&mut h, snap.filter.entry_sort.as_str());

    // Snapshots
    write_u64(&mut h, snap.snapshots.len() as u64);
    for row in &snap.snapshots {
        write_u32(&mut h, row.schema_version);
        write_u64(&mut h, row.snapshot_seq);
        write_u64(&mut h, row.logical_patch_version);
        write_str(&mut h, &row.patch_id);
        write_bool(&mut h, row.is_active);
        write_str(&mut h, &row.base_default_locale);
        write_str(&mut h, &row.target_default_locale);
        write_opt_str(&mut h, row.base_default_fallback_font_id.as_deref());
        write_opt_str(&mut h, row.target_default_fallback_font_id.as_deref());
        write_str(&mut h, &row.base_manifest_blake3_hex);
        write_str(&mut h, &row.target_manifest_blake3_hex);
        write_str(&mut h, &row.payload_blake3_hex);
        write_str(&mut h, &row.content_blake3_hex);
        write_bool(&mut h, row.baseline_drifted);
        write_bool(&mut h, row.payload_tampered);
        write_bool(&mut h, row.content_tampered);
        h.update(&[
            row.audit_status.rank(),
            row.approval_status.rank(),
            row.rollback_readiness.rank(),
            row.severity.rank(),
        ]);
        write_opt_str(&mut h, row.rollback_digest_blake3_hex.as_deref());

        write_u64(&mut h, row.entries.len() as u64);
        for e in &row.entries {
            write_str(&mut h, &e.font_id);
            h.update(&[e.op.rank(), e.role.rank(), e.severity.rank()]);
            write_str(&mut h, &e.family_name);
            write_str(&mut h, &e.asset_path);
            write_u16(&mut h, e.effective_weight);
            write_bool(&mut h, e.italic);
            write_u64(&mut h, e.base_covered_codepoints);
            write_u64(&mut h, e.target_covered_codepoints);
            write_i64(&mut h, e.codepoint_delta);
            write_bool(&mut h, e.weight_violation);
            write_bool(&mut h, e.high_risk);
            write_u64(&mut h, e.scripts.len() as u64);
            for sc in &e.scripts {
                h.update(&[sc.rank()]);
            }
            write_u64(&mut h, e.locales.len() as u64);
            for l in &e.locales {
                write_str(&mut h, l);
            }
            write_u64(&mut h, e.allowed_platforms.len() as u64);
            for p in &e.allowed_platforms {
                h.update(&[p.rank()]);
            }
        }

        write_u64(&mut h, row.locale_chain_deltas.len() as u64);
        for c in &row.locale_chain_deltas {
            write_str(&mut h, &c.locale_tag);
            h.update(&[c.op.rank(), c.severity.rank()]);
            write_bool(&mut h, c.protected_locale);
            write_bool(&mut h, c.has_cycle);
            write_bool(&mut h, c.has_duplicate_entry);
            write_u64(&mut h, c.target_chain.len() as u64);
            for item in &c.target_chain {
                write_str(&mut h, item);
            }
        }

        write_u64(&mut h, row.script_policy_deltas.len() as u64);
        for p in &row.script_policy_deltas {
            h.update(&[p.script.rank(), p.op.rank(), p.severity.rank()]);
            write_u32(&mut h, p.base_min_coverage_bps.unwrap_or(0));
            write_u32(&mut h, p.target_min_coverage_bps.unwrap_or(0));
            write_u32(&mut h, p.observed_coverage_bps.unwrap_or(0));
            write_bool(&mut h, p.critical);
            write_bool(&mut h, p.regression_detected);
        }

        write_u64(&mut h, row.findings.len() as u64);
        for f in &row.findings {
            write_str(&mut h, &f.code);
            h.update(&[f.severity.rank()]);
            write_str(&mut h, &f.target_subject);
            write_str(&mut h, &f.detail);
        }

        write_u64(&mut h, row.tags.len() as u64);
        for t in &row.tags {
            write_str(&mut h, t);
        }
        write_u64(&mut h, row.metadata.len() as u64);
        for (k, v) in &row.metadata {
            write_str(&mut h, k);
            write_str(&mut h, v);
        }
    }

    write_u64(&mut h, snap.quarantined_files.len() as u64);
    for q in &snap.quarantined_files {
        write_str(&mut h, &q.original_path);
        write_str(&mut h, &q.quarantine_path);
        write_str(&mut h, &q.reason);
    }

    write_alerts_to_hasher(&mut h, &snap.alerts);

    write_bool(&mut h, snap.version_diff.is_some());
    if let Some(diff) = &snap.version_diff {
        write_str(&mut h, &diff.diff_digest_blake3_hex);
    }

    hex_encode_32(*h.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_descriptor(
        id: &str,
        role: I18nFontFallbackDeltaRoleView,
        weight: u16,
        scripts: &[I18nFontFallbackDeltaScriptView],
        locales: &[&str],
    ) -> I18nFontFallbackDescriptorInput {
        I18nFontFallbackDescriptorInput {
            font_id: id.to_owned(),
            asset_path: format!("assets/fonts/{id}.ttf"),
            family_name: format!("Family {id}"),
            role,
            weight,
            italic: false,
            scripts: scripts.iter().copied().collect(),
            locales: locales.iter().map(|s| (*s).to_owned()).collect(),
            covered_codepoints: 4096,
            min_weight_constraint: Some(300),
            max_weight_constraint: Some(700),
            allowed_platforms: BTreeSet::from([
                I18nFontFallbackDeltaPlatformView::Windows,
                I18nFontFallbackDeltaPlatformView::Linux,
            ]),
            content_blake3_hex: Some(hex64('a')),
        }
    }

    #[test]
    fn unit_weight_script_locale_filter_and_validation_report_roundtrip() {
        let snap = I18nFontFallbackDeltaPatchSnapshotInput {
            schema_version: I18N_FONT_FALLBACK_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: "font-patch-cjk-v1".to_owned(),
            base_default_locale: "en-US".to_owned(),
            target_default_locale: "en-US".to_owned(),
            base_default_fallback_font_id: Some("noto_last_resort".to_owned()),
            target_default_fallback_font_id: Some("noto_last_resort".to_owned()),
            base_manifest_blake3_hex: hex64('1'),
            target_manifest_blake3_hex: hex64('2'),
            expected_base_manifest_blake3_hex: Some(hex64('1')),
            font_deltas: vec![
                I18nFontFallbackFontDeltaInput {
                    font_id: "noto_sans_sc_regular".to_owned(),
                    op: I18nFontFallbackDeltaOpKindView::Add,
                    base_descriptor: None,
                    target_descriptor: Some(sample_descriptor(
                        "noto_sans_sc_regular",
                        I18nFontFallbackDeltaRoleView::Primary,
                        400,
                        &[I18nFontFallbackDeltaScriptView::HanSimplified],
                        &["zh-CN"],
                    )),
                },
                I18nFontFallbackFontDeltaInput {
                    font_id: "noto_sans_jp_bold".to_owned(),
                    op: I18nFontFallbackDeltaOpKindView::Add,
                    base_descriptor: None,
                    target_descriptor: Some(sample_descriptor(
                        "noto_sans_jp_bold",
                        I18nFontFallbackDeltaRoleView::ScriptFallback,
                        700,
                        &[I18nFontFallbackDeltaScriptView::Japanese],
                        &["ja-JP"],
                    )),
                },
            ],
            locale_chain_deltas: vec![],
            script_policy_deltas: vec![],
            preflight_audit: I18nFontFallbackPreflightAuditInput::default(),
            tags: BTreeSet::from(["cjk".to_owned()]),
            metadata: BTreeMap::new(),
            payload_blake3_hex: hex64('3'),
            content_blake3_hex: hex64('4'),
            expected_payload_blake3_hex: Some(hex64('3')),
            expected_content_blake3_hex: Some(hex64('4')),
        };

        let mut panel =
            I18nFontFallbackDeltaPatchPanel::from_input(&I18nFontFallbackDeltaPatchPanelInput {
                active_snapshot_seq: Some(1),
                snapshots: vec![snap],
                protected_locales: BTreeSet::new(),
                recovery: None,
                max_history_retention: None,
                max_quarantine_retention: None,
                compare_before_seq: None,
                compare_after_seq: None,
            });

        assert_eq!(
            panel.snapshot().summary.health,
            I18nFontFallbackDeltaPatchHealthStatus::Healthy
        );

        panel.set_filter(I18nFontFallbackDeltaPatchFilter {
            min_weight: Some(600),
            max_weight: Some(800),
            scripts: BTreeSet::from([I18nFontFallbackDeltaScriptView::Japanese]),
            locale_query: Some("ja-jp".to_owned()),
            ..I18nFontFallbackDeltaPatchFilter::new()
        });
        let filtered = panel.snapshot();
        assert_eq!(filtered.snapshots.len(), 1);
        assert_eq!(filtered.snapshots[0].entries.len(), 1);
        assert_eq!(
            filtered.snapshots[0].entries[0].font_id,
            "noto_sans_jp_bold"
        );
        assert!(filtered.verify_state_hash());

        let report = filtered.export_validation_report();
        assert!(report.passed);
        assert!(report.verify_digest());
        let ron = report.to_canonical_ron().expect("report ron");
        assert_eq!(
            I18nFontFallbackDeltaValidationReport::from_ron_str(&ron).expect("report roundtrip"),
            report
        );
        let tampered = ron.replace("passed: true", "passed: false");
        assert!(I18nFontFallbackDeltaValidationReport::from_ron_str(&tampered).is_err());
    }
}
