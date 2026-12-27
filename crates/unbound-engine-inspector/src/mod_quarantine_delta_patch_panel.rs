//! Spec #293 Inspector 轨道：Mod 隔离区增量补丁无头检查面板（`mod_quarantine_delta_patch_panel`）。
//!
//! 职责：
//! - 消费解耦输入模型或直接投影 `unbound_engine_assets::mod_quarantine_delta_patch` 补丁、诊断与回滚计划；
//! - 在 `#[cfg(feature = "debug-overlay")]` 下按只读方式桥接 `unbound_engine_persist::mod_quarantine_delta_patch_store` 历史序列与恢复报告；
//! - 检测基线摘要漂移、载荷/内容摘要篡改、修订号或策略纪元回退、未授权解除/修改锁定隔离条目、未授权放宽永久封禁规则、受保护规则篡改、吊空受保护规则引用、核心 Mod 误隔离、非法状态回退与回滚就绪度异常；
//! - 支持按 Mod ID、隔离状态、隔离严重度、补丁操作类型、封禁范围/执行强度、策略违规级别进行确定性过滤与多维稳定排序；
//! - 支持跨版本差异比对与风险跃迁追踪、零副作用应用/回滚闭环模拟预演，以及带域分离 BLAKE3 防篡改指纹的 RON/JSON/校验报告导出。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::mod_quarantine_delta_patch::{
    ModBlocklistEnforcement, ModBlocklistEntry, ModBlocklistEntryDelta, ModBlocklistEntryDeltaOp,
    ModBlocklistScope, ModQuarantineDeltaApplyOutcome, ModQuarantineDeltaDiagnostic,
    ModQuarantineDeltaDiagnosticCode, ModQuarantineDeltaDiagnosticReport,
    ModQuarantineDeltaDiagnosticSeverity, ModQuarantineDeltaOpKind, ModQuarantineDeltaPatch,
    ModQuarantineDeltaPreflightOptions, ModQuarantineDeltaRollbackPlan, ModQuarantineEntry,
    ModQuarantineEntryDelta, ModQuarantineEntryDeltaOp, ModQuarantineProtectedRuleDelta,
    ModQuarantineProtectedRuleDeltaOp, ModQuarantineReasonKind, ModQuarantineSeverity,
    ModQuarantineSnapshot, ModQuarantineStatus, apply_mod_quarantine_delta_cloned_with_options,
    apply_mod_quarantine_delta_rollback_cloned, diagnose_mod_quarantine_delta_with_options,
};

#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::mod_quarantine_delta_patch_store::{
    ModQuarantineDeltaAuditFinding, ModQuarantineDeltaAuditSeverity,
    ModQuarantineDeltaBlocklistChange, ModQuarantineDeltaBlocklistEnforcement,
    ModQuarantineDeltaBlocklistRuleRecord, ModQuarantineDeltaBlocklistScope,
    ModQuarantineDeltaEntryChange, ModQuarantineDeltaEntryRecord,
    ModQuarantineDeltaOpKind as PersistModQuarantineDeltaOpKind,
    ModQuarantineDeltaPatchRecoveryReport, ModQuarantineDeltaPatchRecoverySource,
    ModQuarantineDeltaPatchSnapshot, ModQuarantineDeltaPatchStore,
    ModQuarantineDeltaPreflightVerdict, ModQuarantineDeltaProtectedRuleChange,
    ModQuarantineDeltaProtectedRuleOpKind, ModQuarantineDeltaReasonKind,
    ModQuarantineDeltaSeverity, ModQuarantineDeltaStatus,
};

use crate::InspectorError;

/// Mod 隔离区增量补丁面板快照 schema 版本。
pub const MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 面板状态指纹域分离前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-quarantine-delta-patch-panel.v1";

/// 跨版本差异指纹域分离前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-quarantine-delta-patch-diff.v1";

/// 校验报告指纹域分离前缀。
pub const MOD_QUARANTINE_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-quarantine-delta-patch-report.v1";

/// 百分比指标整数基点刻度（10_000 = 100.00%）。
pub const MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// Mod 隔离状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineStatusView {
    Active,
    UnderReview,
    Released,
    EscalatedToBlocklist,
}

impl ModQuarantineStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::UnderReview => "under_review",
            Self::Released => "released",
            Self::EscalatedToBlocklist => "escalated_to_blocklist",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Active => 0,
            Self::UnderReview => 1,
            Self::Released => 2,
            Self::EscalatedToBlocklist => 3,
        }
    }
}

impl From<ModQuarantineStatus> for ModQuarantineStatusView {
    fn from(value: ModQuarantineStatus) -> Self {
        match value {
            ModQuarantineStatus::Active => Self::Active,
            ModQuarantineStatus::UnderReview => Self::UnderReview,
            ModQuarantineStatus::Released => Self::Released,
            ModQuarantineStatus::EscalatedToBlocklist => Self::EscalatedToBlocklist,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaStatus> for ModQuarantineStatusView {
    fn from(value: ModQuarantineDeltaStatus) -> Self {
        match value {
            ModQuarantineDeltaStatus::Active => Self::Active,
            ModQuarantineDeltaStatus::UnderReview => Self::UnderReview,
            ModQuarantineDeltaStatus::Released => Self::Released,
            ModQuarantineDeltaStatus::EscalatedToBlocklist => Self::EscalatedToBlocklist,
        }
    }
}

/// Mod 隔离条目严重度视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineSeverityView {
    Low,
    Medium,
    High,
    Critical,
}

impl ModQuarantineSeverityView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Medium => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

impl From<ModQuarantineSeverity> for ModQuarantineSeverityView {
    fn from(value: ModQuarantineSeverity) -> Self {
        match value {
            ModQuarantineSeverity::Low => Self::Low,
            ModQuarantineSeverity::Medium => Self::Medium,
            ModQuarantineSeverity::High => Self::High,
            ModQuarantineSeverity::Critical => Self::Critical,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaSeverity> for ModQuarantineSeverityView {
    fn from(value: ModQuarantineDeltaSeverity) -> Self {
        match value {
            ModQuarantineDeltaSeverity::Low => Self::Low,
            ModQuarantineDeltaSeverity::Medium => Self::Medium,
            ModQuarantineDeltaSeverity::High => Self::High,
            ModQuarantineDeltaSeverity::Critical => Self::Critical,
        }
    }
}

/// Mod 隔离原因类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineReasonKindView {
    IntegrityMismatch,
    SandboxViolation,
    CapabilityAbuse,
    DependencyConflict,
    CrashLoop,
    ManualHold,
}

impl ModQuarantineReasonKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityMismatch => "integrity_mismatch",
            Self::SandboxViolation => "sandbox_violation",
            Self::CapabilityAbuse => "capability_abuse",
            Self::DependencyConflict => "dependency_conflict",
            Self::CrashLoop => "crash_loop",
            Self::ManualHold => "manual_hold",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::IntegrityMismatch => 0,
            Self::SandboxViolation => 1,
            Self::CapabilityAbuse => 2,
            Self::DependencyConflict => 3,
            Self::CrashLoop => 4,
            Self::ManualHold => 5,
        }
    }
}

impl From<ModQuarantineReasonKind> for ModQuarantineReasonKindView {
    fn from(value: ModQuarantineReasonKind) -> Self {
        match value {
            ModQuarantineReasonKind::IntegrityMismatch => Self::IntegrityMismatch,
            ModQuarantineReasonKind::SandboxViolation => Self::SandboxViolation,
            ModQuarantineReasonKind::CapabilityAbuse => Self::CapabilityAbuse,
            ModQuarantineReasonKind::DependencyConflict => Self::DependencyConflict,
            ModQuarantineReasonKind::CrashLoop => Self::CrashLoop,
            ModQuarantineReasonKind::ManualHold => Self::ManualHold,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaReasonKind> for ModQuarantineReasonKindView {
    fn from(value: ModQuarantineDeltaReasonKind) -> Self {
        match value {
            ModQuarantineDeltaReasonKind::IntegrityMismatch => Self::IntegrityMismatch,
            ModQuarantineDeltaReasonKind::SandboxViolation => Self::SandboxViolation,
            ModQuarantineDeltaReasonKind::CapabilityAbuse => Self::CapabilityAbuse,
            ModQuarantineDeltaReasonKind::DependencyConflict => Self::DependencyConflict,
            ModQuarantineDeltaReasonKind::CrashLoop => Self::CrashLoop,
            ModQuarantineDeltaReasonKind::ManualHold => Self::ManualHold,
        }
    }
}

/// 封禁规则匹配范围视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModBlocklistScopeView {
    ModId,
    ContentDigest,
    PublisherKey,
}

impl ModBlocklistScopeView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModId => "mod_id",
            Self::ContentDigest => "content_digest",
            Self::PublisherKey => "publisher_key",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::ModId => 0,
            Self::ContentDigest => 1,
            Self::PublisherKey => 2,
        }
    }
}

impl From<ModBlocklistScope> for ModBlocklistScopeView {
    fn from(value: ModBlocklistScope) -> Self {
        match value {
            ModBlocklistScope::ModId => Self::ModId,
            ModBlocklistScope::ContentDigest => Self::ContentDigest,
            ModBlocklistScope::PublisherKey => Self::PublisherKey,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaBlocklistScope> for ModBlocklistScopeView {
    fn from(value: ModQuarantineDeltaBlocklistScope) -> Self {
        match value {
            ModQuarantineDeltaBlocklistScope::ModId => Self::ModId,
            ModQuarantineDeltaBlocklistScope::ContentDigest => Self::ContentDigest,
            ModQuarantineDeltaBlocklistScope::PublisherKey => Self::PublisherKey,
        }
    }
}

/// 封禁规则执行强度视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModBlocklistEnforcementView {
    WarnOnly,
    BlockLoad,
    HardRevoke,
}

impl ModBlocklistEnforcementView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WarnOnly => "warn_only",
            Self::BlockLoad => "block_load",
            Self::HardRevoke => "hard_revoke",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::WarnOnly => 1,
            Self::BlockLoad => 2,
            Self::HardRevoke => 3,
        }
    }
}

impl From<ModBlocklistEnforcement> for ModBlocklistEnforcementView {
    fn from(value: ModBlocklistEnforcement) -> Self {
        match value {
            ModBlocklistEnforcement::WarnOnly => Self::WarnOnly,
            ModBlocklistEnforcement::BlockLoad => Self::BlockLoad,
            ModBlocklistEnforcement::HardRevoke => Self::HardRevoke,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaBlocklistEnforcement> for ModBlocklistEnforcementView {
    fn from(value: ModQuarantineDeltaBlocklistEnforcement) -> Self {
        match value {
            ModQuarantineDeltaBlocklistEnforcement::WarnOnly => Self::WarnOnly,
            ModQuarantineDeltaBlocklistEnforcement::BlockLoad => Self::BlockLoad,
            ModQuarantineDeltaBlocklistEnforcement::HardRevoke => Self::HardRevoke,
        }
    }
}

/// 增量补丁条目操作类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaOpKindView {
    Add,
    Update,
    Remove,
}

impl ModQuarantineDeltaOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Update => 1,
            Self::Remove => 2,
        }
    }
}

impl From<ModQuarantineDeltaOpKind> for ModQuarantineDeltaOpKindView {
    fn from(value: ModQuarantineDeltaOpKind) -> Self {
        match value {
            ModQuarantineDeltaOpKind::Add => Self::Add,
            ModQuarantineDeltaOpKind::Update => Self::Update,
            ModQuarantineDeltaOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistModQuarantineDeltaOpKind> for ModQuarantineDeltaOpKindView {
    fn from(value: PersistModQuarantineDeltaOpKind) -> Self {
        match value {
            PersistModQuarantineDeltaOpKind::Add => Self::Add,
            PersistModQuarantineDeltaOpKind::Update => Self::Update,
            PersistModQuarantineDeltaOpKind::Remove => Self::Remove,
        }
    }
}

/// 受保护规则集合变更操作类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineProtectedRuleOpKindView {
    Add,
    Remove,
}

impl ModQuarantineProtectedRuleOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }

    const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Remove => 1,
        }
    }
}

impl From<ModQuarantineProtectedRuleDeltaOp> for ModQuarantineProtectedRuleOpKindView {
    fn from(value: ModQuarantineProtectedRuleDeltaOp) -> Self {
        match value {
            ModQuarantineProtectedRuleDeltaOp::Add => Self::Add,
            ModQuarantineProtectedRuleDeltaOp::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaProtectedRuleOpKind> for ModQuarantineProtectedRuleOpKindView {
    fn from(value: ModQuarantineDeltaProtectedRuleOpKind) -> Self {
        match value {
            ModQuarantineDeltaProtectedRuleOpKind::Add => Self::Add,
            ModQuarantineDeltaProtectedRuleOpKind::Remove => Self::Remove,
        }
    }
}

/// 预检审计状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaAuditStatusView {
    Passed,
    Warning,
    Blocked,
}

impl ModQuarantineDeltaAuditStatusView {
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

impl From<ModQuarantineDeltaDiagnosticSeverity> for ModQuarantineDeltaAuditStatusView {
    fn from(value: ModQuarantineDeltaDiagnosticSeverity) -> Self {
        match value {
            ModQuarantineDeltaDiagnosticSeverity::Info => Self::Passed,
            ModQuarantineDeltaDiagnosticSeverity::Warning => Self::Warning,
            ModQuarantineDeltaDiagnosticSeverity::Error => Self::Blocked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaPreflightVerdict> for ModQuarantineDeltaAuditStatusView {
    fn from(value: ModQuarantineDeltaPreflightVerdict) -> Self {
        match value {
            ModQuarantineDeltaPreflightVerdict::Approved => Self::Passed,
            ModQuarantineDeltaPreflightVerdict::Warning => Self::Warning,
            ModQuarantineDeltaPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaAuditSeverity> for ModQuarantineDeltaAuditStatusView {
    fn from(value: ModQuarantineDeltaAuditSeverity) -> Self {
        match value {
            ModQuarantineDeltaAuditSeverity::Info => Self::Passed,
            ModQuarantineDeltaAuditSeverity::Warning => Self::Warning,
            ModQuarantineDeltaAuditSeverity::Blocked => Self::Blocked,
        }
    }
}

/// 补丁审批状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaApprovalStatusView {
    AutoApproved,
    Approved,
    PendingReview,
    Rejected,
    Revoked,
}

impl ModQuarantineDeltaApprovalStatusView {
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
pub enum ModQuarantineDeltaRollbackReadiness {
    Ready,
    Degraded,
    Unavailable,
}

impl ModQuarantineDeltaRollbackReadiness {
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

/// 面板统一策略违规严重度枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaPatchSeverity {
    Info,
    Warning,
    Blocking,
}

impl ModQuarantineDeltaPatchSeverity {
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
pub enum ModQuarantineDeltaPatchHealthStatus {
    Healthy,
    Warning,
    Blocking,
}

impl ModQuarantineDeltaPatchHealthStatus {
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

/// Mod 隔离区增量补丁安全基线告警类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaPatchAlertKind {
    SchemaVersionMismatch,
    BaselineDigestDrift,
    PayloadDigestTampered,
    ContentDigestTampered,
    RevisionRegression,
    PolicyEpochRegression,
    UnauthorizedLockedQuarantineRelease,
    UnauthorizedPermanentBlocklistRelaxation,
    UnauthorizedProtectedRuleMutation,
    DanglingProtectedRuleReference,
    CoreModAccidentalQuarantine,
    IllegalQuarantineStatusRegression,
    PreflightAuditBlocked,
    ApprovalNotGranted,
    RollbackUnavailableOrDegraded,
    SafeRecoverFallback,
    QuarantinedCorruptArtifact,
}

impl ModQuarantineDeltaPatchAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaVersionMismatch => "schema_version_mismatch",
            Self::BaselineDigestDrift => "baseline_digest_drift",
            Self::PayloadDigestTampered => "payload_digest_tampered",
            Self::ContentDigestTampered => "content_digest_tampered",
            Self::RevisionRegression => "revision_regression",
            Self::PolicyEpochRegression => "policy_epoch_regression",
            Self::UnauthorizedLockedQuarantineRelease => "unauthorized_locked_quarantine_release",
            Self::UnauthorizedPermanentBlocklistRelaxation => {
                "unauthorized_permanent_blocklist_relaxation"
            }
            Self::UnauthorizedProtectedRuleMutation => "unauthorized_protected_rule_mutation",
            Self::DanglingProtectedRuleReference => "dangling_protected_rule_reference",
            Self::CoreModAccidentalQuarantine => "core_mod_accidental_quarantine",
            Self::IllegalQuarantineStatusRegression => "illegal_quarantine_status_regression",
            Self::PreflightAuditBlocked => "preflight_audit_blocked",
            Self::ApprovalNotGranted => "approval_not_granted",
            Self::RollbackUnavailableOrDegraded => "rollback_unavailable_or_degraded",
            Self::SafeRecoverFallback => "safe_recover_fallback",
            Self::QuarantinedCorruptArtifact => "quarantined_corrupt_artifact",
        }
    }
}

/// 存储恢复来源视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaPatchRecoverySourceView {
    ActiveFile,
    BackupRestored,
    HistoryRestored,
    DegradedToEmpty,
    InMemory,
}

impl ModQuarantineDeltaPatchRecoverySourceView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveFile => "active_file",
            Self::BackupRestored => "backup_restored",
            Self::HistoryRestored => "history_restored",
            Self::DegradedToEmpty => "degraded_to_empty",
            Self::InMemory => "in_memory",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<ModQuarantineDeltaPatchRecoverySource> for ModQuarantineDeltaPatchRecoverySourceView {
    fn from(value: ModQuarantineDeltaPatchRecoverySource) -> Self {
        match value {
            ModQuarantineDeltaPatchRecoverySource::Active => Self::ActiveFile,
            ModQuarantineDeltaPatchRecoverySource::Backup => Self::BackupRestored,
            ModQuarantineDeltaPatchRecoverySource::History => Self::HistoryRestored,
        }
    }
}

/// 跨版本条目差异类型枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaPatchDiffKindView {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl ModQuarantineDeltaPatchDiffKindView {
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
pub enum ModQuarantineDeltaRiskTransitionKind {
    Unchanged,
    NewBlocking,
    BlockingCleared,
    BlockingIncreased,
    BlockingReduced,
    WarningIncreased,
    WarningReduced,
}

impl ModQuarantineDeltaRiskTransitionKind {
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

/// 快照行稳定排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaPatchSortOrder {
    #[default]
    SequenceAsc,
    SequenceDesc,
    SeverityDesc,
    DeltaCountDesc,
    PatchIdAsc,
}

impl ModQuarantineDeltaPatchSortOrder {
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

/// 隔离条目增量行稳定排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModQuarantineDeltaEntrySortOrder {
    #[default]
    EntryIdAsc,
    ModIdAsc,
    SeverityDesc,
    StatusAsc,
    OpKindAsc,
}

impl ModQuarantineDeltaEntrySortOrder {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntryIdAsc => "entry_id_asc",
            Self::ModIdAsc => "mod_id_asc",
            Self::SeverityDesc => "severity_desc",
            Self::StatusAsc => "status_asc",
            Self::OpKindAsc => "op_kind_asc",
        }
    }
}

/// 将预检审计状态映射为面板策略违规严重度。
#[must_use]
pub const fn classify_mod_quarantine_delta_audit_severity(
    status: ModQuarantineDeltaAuditStatusView,
) -> ModQuarantineDeltaPatchSeverity {
    match status {
        ModQuarantineDeltaAuditStatusView::Passed => ModQuarantineDeltaPatchSeverity::Info,
        ModQuarantineDeltaAuditStatusView::Warning => ModQuarantineDeltaPatchSeverity::Warning,
        ModQuarantineDeltaAuditStatusView::Blocked => ModQuarantineDeltaPatchSeverity::Blocking,
    }
}

/// 将补丁审批状态映射为面板严重度。
#[must_use]
pub const fn classify_mod_quarantine_delta_approval_severity(
    status: ModQuarantineDeltaApprovalStatusView,
) -> ModQuarantineDeltaPatchSeverity {
    match status {
        ModQuarantineDeltaApprovalStatusView::AutoApproved
        | ModQuarantineDeltaApprovalStatusView::Approved => ModQuarantineDeltaPatchSeverity::Info,
        ModQuarantineDeltaApprovalStatusView::PendingReview => {
            ModQuarantineDeltaPatchSeverity::Warning
        }
        ModQuarantineDeltaApprovalStatusView::Rejected
        | ModQuarantineDeltaApprovalStatusView::Revoked => {
            ModQuarantineDeltaPatchSeverity::Blocking
        }
    }
}

/// 将存储恢复来源映射为面板严重度。
#[must_use]
pub const fn classify_mod_quarantine_delta_recovery_severity(
    source: ModQuarantineDeltaPatchRecoverySourceView,
) -> ModQuarantineDeltaPatchSeverity {
    match source {
        ModQuarantineDeltaPatchRecoverySourceView::ActiveFile
        | ModQuarantineDeltaPatchRecoverySourceView::InMemory => {
            ModQuarantineDeltaPatchSeverity::Info
        }
        ModQuarantineDeltaPatchRecoverySourceView::BackupRestored
        | ModQuarantineDeltaPatchRecoverySourceView::HistoryRestored => {
            ModQuarantineDeltaPatchSeverity::Warning
        }
        ModQuarantineDeltaPatchRecoverySourceView::DegradedToEmpty => {
            ModQuarantineDeltaPatchSeverity::Blocking
        }
    }
}

/// 将回滚就绪度映射为面板严重度。
#[must_use]
pub const fn classify_mod_quarantine_delta_rollback_severity(
    readiness: ModQuarantineDeltaRollbackReadiness,
) -> ModQuarantineDeltaPatchSeverity {
    match readiness {
        ModQuarantineDeltaRollbackReadiness::Ready => ModQuarantineDeltaPatchSeverity::Info,
        ModQuarantineDeltaRollbackReadiness::Degraded => ModQuarantineDeltaPatchSeverity::Warning,
        ModQuarantineDeltaRollbackReadiness::Unavailable => {
            ModQuarantineDeltaPatchSeverity::Blocking
        }
    }
}

/// 将安全基线告警类型映射为面板严重度。
#[must_use]
pub const fn classify_mod_quarantine_delta_alert_severity(
    kind: ModQuarantineDeltaPatchAlertKind,
) -> ModQuarantineDeltaPatchSeverity {
    match kind {
        ModQuarantineDeltaPatchAlertKind::SchemaVersionMismatch
        | ModQuarantineDeltaPatchAlertKind::BaselineDigestDrift
        | ModQuarantineDeltaPatchAlertKind::PayloadDigestTampered
        | ModQuarantineDeltaPatchAlertKind::ContentDigestTampered
        | ModQuarantineDeltaPatchAlertKind::RevisionRegression
        | ModQuarantineDeltaPatchAlertKind::PolicyEpochRegression
        | ModQuarantineDeltaPatchAlertKind::UnauthorizedLockedQuarantineRelease
        | ModQuarantineDeltaPatchAlertKind::UnauthorizedPermanentBlocklistRelaxation
        | ModQuarantineDeltaPatchAlertKind::UnauthorizedProtectedRuleMutation
        | ModQuarantineDeltaPatchAlertKind::DanglingProtectedRuleReference
        | ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine
        | ModQuarantineDeltaPatchAlertKind::IllegalQuarantineStatusRegression
        | ModQuarantineDeltaPatchAlertKind::PreflightAuditBlocked => {
            ModQuarantineDeltaPatchSeverity::Blocking
        }
        ModQuarantineDeltaPatchAlertKind::ApprovalNotGranted
        | ModQuarantineDeltaPatchAlertKind::RollbackUnavailableOrDegraded
        | ModQuarantineDeltaPatchAlertKind::SafeRecoverFallback
        | ModQuarantineDeltaPatchAlertKind::QuarantinedCorruptArtifact => {
            ModQuarantineDeltaPatchSeverity::Warning
        }
    }
}

/// 隔离条目输入模型（解耦资产/存储层）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntryInput {
    pub entry_id: String,
    pub mod_id: String,
    pub affected_versions: BTreeSet<String>,
    pub status: ModQuarantineStatusView,
    pub severity: ModQuarantineSeverityView,
    pub reason_kind: ModQuarantineReasonKindView,
    pub reason_detail: String,
    pub reported_by: String,
    pub locked: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// 隔离条目增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntryDeltaInput {
    pub entry_id: String,
    pub op: ModQuarantineDeltaOpKindView,
    pub before: Option<ModQuarantineEntryInput>,
    pub after: Option<ModQuarantineEntryInput>,
}

/// 封禁规则条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistEntryInput {
    pub rule_id: String,
    pub scope: ModBlocklistScopeView,
    pub target_value: String,
    pub enforcement: ModBlocklistEnforcementView,
    pub reason: String,
    pub issued_by: String,
    pub permanent: bool,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// 封禁规则增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistEntryDeltaInput {
    pub rule_id: String,
    pub op: ModQuarantineDeltaOpKindView,
    pub before: Option<ModBlocklistEntryInput>,
    pub after: Option<ModBlocklistEntryInput>,
}

/// 受保护规则集合变更输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineProtectedRuleDeltaInput {
    pub rule_id: String,
    pub op: ModQuarantineProtectedRuleOpKindView,
}

/// 预检审计诊断条目输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineAuditFindingInput {
    pub code: String,
    pub severity: ModQuarantineDeltaAuditStatusView,
    pub target_key: String,
    pub detail: String,
}

/// 预检审计汇总输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantinePreflightAuditInput {
    pub status: ModQuarantineDeltaAuditStatusView,
    pub approval_status: ModQuarantineDeltaApprovalStatusView,
    pub approved_locked_entry_ids: BTreeSet<String>,
    pub approved_permanent_rule_ids: BTreeSet<String>,
    pub approved_protected_rule_ids: BTreeSet<String>,
    pub approved_core_mod_ids: BTreeSet<String>,
    pub rollback_readiness: ModQuarantineDeltaRollbackReadiness,
    pub rollback_digest_blake3_hex: Option<String>,
    pub findings: Vec<ModQuarantineAuditFindingInput>,
}

impl Default for ModQuarantinePreflightAuditInput {
    fn default() -> Self {
        Self {
            status: ModQuarantineDeltaAuditStatusView::Passed,
            approval_status: ModQuarantineDeltaApprovalStatusView::AutoApproved,
            approved_locked_entry_ids: BTreeSet::new(),
            approved_permanent_rule_ids: BTreeSet::new(),
            approved_protected_rule_ids: BTreeSet::new(),
            approved_core_mod_ids: BTreeSet::new(),
            rollback_readiness: ModQuarantineDeltaRollbackReadiness::Ready,
            rollback_digest_blake3_hex: None,
            findings: Vec::new(),
        }
    }
}

/// 单版本 Mod 隔离区增量补丁快照输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchSnapshotInput {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub workspace_id: String,
    pub patch_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub expected_base_snapshot_blake3_hex: Option<String>,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub quarantine_deltas: Vec<ModQuarantineEntryDeltaInput>,
    pub blocklist_deltas: Vec<ModBlocklistEntryDeltaInput>,
    pub protected_rule_deltas: Vec<ModQuarantineProtectedRuleDeltaInput>,
    pub preflight_audit: ModQuarantinePreflightAuditInput,
    pub approval_notes: BTreeMap<String, String>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub expected_payload_blake3_hex: Option<String>,
    pub expected_content_blake3_hex: Option<String>,
}

/// SafeRecover 损坏隔离文件输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchQuarantineInput {
    pub original_path: String,
    pub quarantine_path: String,
    pub reason: String,
}

/// SafeRecover 恢复报告输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchRecoveryInput {
    pub source: ModQuarantineDeltaPatchRecoverySourceView,
    pub recovered_seq: Option<u64>,
    pub recovered_patch_id: Option<String>,
    pub cleaned_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModQuarantineDeltaPatchQuarantineInput>,
    pub pruned_quarantine_files: Vec<String>,
}

/// 面板顶层输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchPanelInput {
    pub active_snapshot_seq: Option<u64>,
    pub snapshots: Vec<ModQuarantineDeltaPatchSnapshotInput>,
    pub protected_core_mods: BTreeSet<String>,
    pub protected_rule_ids: BTreeSet<String>,
    pub recovery: Option<ModQuarantineDeltaPatchRecoveryInput>,
    pub max_history_retention: Option<usize>,
    pub max_quarantine_retention: Option<usize>,
    pub compare_before_seq: Option<u64>,
    pub compare_after_seq: Option<u64>,
}

/// 多维筛选与排序条件（按 Mod ID、隔离状态、补丁操作类型、策略违规级别等）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchFilter {
    pub mod_id_query: Option<String>,
    pub entry_id_query: Option<String>,
    pub rule_id_query: Option<String>,
    pub patch_id_query: Option<String>,
    pub workspace_id_query: Option<String>,
    pub statuses: BTreeSet<ModQuarantineStatusView>,
    pub quarantine_severities: BTreeSet<ModQuarantineSeverityView>,
    pub reason_kinds: BTreeSet<ModQuarantineReasonKindView>,
    pub ops: BTreeSet<ModQuarantineDeltaOpKindView>,
    pub blocklist_scopes: BTreeSet<ModBlocklistScopeView>,
    pub blocklist_enforcements: BTreeSet<ModBlocklistEnforcementView>,
    pub min_severity: Option<ModQuarantineDeltaPatchSeverity>,
    pub blocking_only: bool,
    pub security_violation_only: bool,
    pub tampered_or_drifted_only: bool,
    pub snapshot_sort: ModQuarantineDeltaPatchSortOrder,
    pub entry_sort: ModQuarantineDeltaEntrySortOrder,
}

impl ModQuarantineDeltaPatchFilter {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        normalize_query(self.mod_id_query.as_deref()).is_none()
            && normalize_query(self.entry_id_query.as_deref()).is_none()
            && normalize_query(self.rule_id_query.as_deref()).is_none()
            && normalize_query(self.patch_id_query.as_deref()).is_none()
            && normalize_query(self.workspace_id_query.as_deref()).is_none()
            && self.statuses.is_empty()
            && self.quarantine_severities.is_empty()
            && self.reason_kinds.is_empty()
            && self.ops.is_empty()
            && self.blocklist_scopes.is_empty()
            && self.blocklist_enforcements.is_empty()
            && self.min_severity.is_none()
            && !self.blocking_only
            && !self.security_violation_only
            && !self.tampered_or_drifted_only
    }
}

/// 隔离条目增量规范输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaEntryRow {
    pub entry_id: String,
    pub mod_id: String,
    pub op: ModQuarantineDeltaOpKindView,
    pub before_status: Option<ModQuarantineStatusView>,
    pub after_status: Option<ModQuarantineStatusView>,
    pub effective_status: ModQuarantineStatusView,
    pub quarantine_severity: ModQuarantineSeverityView,
    pub reason_kind: ModQuarantineReasonKindView,
    pub reason_detail: String,
    pub reported_by: String,
    pub before_locked: bool,
    pub after_locked: bool,
    pub affected_versions: BTreeSet<String>,
    pub core_mod_affected: bool,
    pub unauthorized_locked_mutation: bool,
    pub illegal_status_regression: bool,
    pub security_violation: bool,
    pub severity: ModQuarantineDeltaPatchSeverity,
}

/// 封禁规则增量规范输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistDeltaEntryRow {
    pub rule_id: String,
    pub op: ModQuarantineDeltaOpKindView,
    pub scope: ModBlocklistScopeView,
    pub target_value: String,
    pub before_enforcement: Option<ModBlocklistEnforcementView>,
    pub after_enforcement: Option<ModBlocklistEnforcementView>,
    pub effective_enforcement: ModBlocklistEnforcementView,
    pub before_permanent: bool,
    pub after_permanent: bool,
    pub protected_rule: bool,
    pub core_mod_affected: bool,
    pub unauthorized_permanent_relaxation: bool,
    pub security_violation: bool,
    pub severity: ModQuarantineDeltaPatchSeverity,
}

/// 受保护规则集合变更规范输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineProtectedRuleDeltaRow {
    pub rule_id: String,
    pub op: ModQuarantineProtectedRuleOpKindView,
    pub unauthorized_mutation: bool,
    pub severity: ModQuarantineDeltaPatchSeverity,
}

/// 预检审计诊断输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineAuditFindingRow {
    pub code: String,
    pub severity: ModQuarantineDeltaPatchSeverity,
    pub target_key: String,
    pub detail: String,
}

/// 单版本 Mod 隔离区增量补丁快照输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchSnapshotRow {
    pub schema_version: u32,
    pub snapshot_seq: u64,
    pub workspace_id: String,
    pub patch_id: String,
    pub is_active: bool,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_policy_epoch: u64,
    pub target_policy_epoch: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub baseline_drifted: bool,
    pub payload_tampered: bool,
    pub content_tampered: bool,
    pub revision_regressed: bool,
    pub policy_epoch_regressed: bool,
    pub audit_status: ModQuarantineDeltaAuditStatusView,
    pub approval_status: ModQuarantineDeltaApprovalStatusView,
    pub rollback_readiness: ModQuarantineDeltaRollbackReadiness,
    pub rollback_digest_blake3_hex: Option<String>,
    pub severity: ModQuarantineDeltaPatchSeverity,
    pub security_violation_count: usize,
    pub core_mod_violation_count: usize,
    pub locked_entry_violation_count: usize,
    pub quarantine_entries: Vec<ModQuarantineDeltaEntryRow>,
    pub blocklist_entries: Vec<ModBlocklistDeltaEntryRow>,
    pub protected_rule_deltas: Vec<ModQuarantineProtectedRuleDeltaRow>,
    pub findings: Vec<ModQuarantineAuditFindingRow>,
    pub approval_notes: BTreeMap<String, String>,
    pub tags: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
}

/// SafeRecover 损坏隔离文件输出行（POSIX 路径规范化）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchQuarantineRow {
    pub original_path: String,
    pub quarantine_path: String,
    pub reason: String,
}

/// 面板分级安全基线告警输出行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchAlert {
    pub severity: ModQuarantineDeltaPatchSeverity,
    pub kind: ModQuarantineDeltaPatchAlertKind,
    pub snapshot_seq: Option<u64>,
    pub subject: String,
    pub detail: String,
}

/// 面板汇总健康状态与基点统计。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchSummary {
    pub health: ModQuarantineDeltaPatchHealthStatus,
    pub total_snapshot_count: usize,
    pub visible_snapshot_count: usize,
    pub active_snapshot_seq: Option<u64>,
    pub active_patch_id: Option<String>,
    pub distinct_workspace_count: usize,
    pub distinct_mod_count: usize,
    pub distinct_rule_count: usize,
    pub total_quarantine_delta_count: usize,
    pub total_blocklist_delta_count: usize,
    pub total_protected_rule_delta_count: usize,
    pub blocking_snapshot_count: usize,
    pub warning_snapshot_count: usize,
    pub tampered_or_drifted_snapshot_count: usize,
    pub rollback_ready_snapshot_count: usize,
    pub security_violation_entry_count: usize,
    pub quarantined_file_count: usize,
    pub blocking_alert_count: usize,
    pub warning_alert_count: usize,
    pub info_alert_count: usize,
    pub security_gate_compliance_bps: u32,
    pub approval_pass_rate_bps: u32,
    pub rollback_readiness_bps: u32,
    pub digest_verified_bps: u32,
    pub high_risk_exposure_bps: u32,
    pub locked_entry_protection_bps: u32,
}

/// 跨版本隔离条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineEntryDiffRow {
    pub entry_id: String,
    pub mod_id: String,
    pub diff_kind: ModQuarantineDeltaPatchDiffKindView,
    pub before_op: Option<ModQuarantineDeltaOpKindView>,
    pub after_op: Option<ModQuarantineDeltaOpKindView>,
    pub before_status: Option<ModQuarantineStatusView>,
    pub after_status: Option<ModQuarantineStatusView>,
    pub before_severity: Option<ModQuarantineDeltaPatchSeverity>,
    pub after_severity: Option<ModQuarantineDeltaPatchSeverity>,
}

/// 跨版本封禁规则差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModBlocklistEntryDiffRow {
    pub rule_id: String,
    pub diff_kind: ModQuarantineDeltaPatchDiffKindView,
    pub before_op: Option<ModQuarantineDeltaOpKindView>,
    pub after_op: Option<ModQuarantineDeltaOpKindView>,
    pub before_enforcement: Option<ModBlocklistEnforcementView>,
    pub after_enforcement: Option<ModBlocklistEnforcementView>,
    pub before_severity: Option<ModQuarantineDeltaPatchSeverity>,
    pub after_severity: Option<ModQuarantineDeltaPatchSeverity>,
}

/// 跨版本风险跃迁摘要行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineRiskTransitionRow {
    pub transition: ModQuarantineDeltaRiskTransitionKind,
    pub before_severity: ModQuarantineDeltaPatchSeverity,
    pub after_severity: ModQuarantineDeltaPatchSeverity,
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
pub struct ModQuarantineDeltaPatchVersionDiff {
    pub before_seq: u64,
    pub after_seq: u64,
    pub before_patch_id: String,
    pub after_patch_id: String,
    pub workspace_changed: bool,
    pub revision_delta: i64,
    pub policy_epoch_delta: i64,
    pub rollback_readiness_changed: bool,
    pub risk_transition: ModQuarantineRiskTransitionRow,
    pub quarantine_entry_diffs: Vec<ModQuarantineEntryDiffRow>,
    pub blocklist_entry_diffs: Vec<ModBlocklistEntryDiffRow>,
    pub diff_digest_blake3_hex: String,
}

impl ModQuarantineDeltaPatchVersionDiff {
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

/// Mod 隔离区增量补丁结构化校验报告（可独立导出与反序列化防篡改校验）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaValidationReport {
    pub schema_version: u32,
    pub health: ModQuarantineDeltaPatchHealthStatus,
    pub passed: bool,
    pub summary: ModQuarantineDeltaPatchSummary,
    pub alerts: Vec<ModQuarantineDeltaPatchAlert>,
    pub panel_state_hash_blake3_hex: String,
    pub report_digest_blake3_hex: String,
}

impl ModQuarantineDeltaValidationReport {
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
        validate_validation_report(&parsed, "json")?;
        Ok(parsed)
    }
}

/// 只读补丁应用与逆向回滚闭环模拟预演结果（零副作用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaSimulationOutcome {
    pub apply_succeeded: bool,
    pub rollback_succeeded: bool,
    pub rollback_roundtrip_matched: bool,
    pub idempotent_noop: bool,
    pub base_snapshot_digest_hex: String,
    pub target_snapshot_digest_hex: Option<String>,
    pub rollback_digest_hex: Option<String>,
    pub predicted_active_quarantine_count: Option<usize>,
    pub predicted_blocklist_count: Option<usize>,
    pub diagnostic_error_count: usize,
    pub diagnostic_warning_count: usize,
    pub failure_reason: Option<String>,
}

/// Mod 隔离区增量补丁无头检查面板快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModQuarantineDeltaPatchPanelSnapshot {
    pub schema_version: u32,
    pub summary: ModQuarantineDeltaPatchSummary,
    pub filter: ModQuarantineDeltaPatchFilter,
    pub snapshots: Vec<ModQuarantineDeltaPatchSnapshotRow>,
    pub quarantined_files: Vec<ModQuarantineDeltaPatchQuarantineRow>,
    pub alerts: Vec<ModQuarantineDeltaPatchAlert>,
    pub version_diff: Option<ModQuarantineDeltaPatchVersionDiff>,
    pub state_hash_blake3_hex: String,
}

impl ModQuarantineDeltaPatchPanelSnapshot {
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
                .is_none_or(ModQuarantineDeltaPatchVersionDiff::verify_digest)
    }

    /// 导出结构化校验报告（带独立域分离 BLAKE3 摘要与通过判定）。
    #[must_use]
    pub fn export_validation_report(&self) -> ModQuarantineDeltaValidationReport {
        let mut report = ModQuarantineDeltaValidationReport {
            schema_version: self.schema_version,
            health: self.summary.health,
            passed: self.summary.health != ModQuarantineDeltaPatchHealthStatus::Blocking,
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
    pub fn apply_filter(&self, filter: &ModQuarantineDeltaPatchFilter) -> Self {
        let mod_q = normalize_query(filter.mod_id_query.as_deref());
        let entry_q = normalize_query(filter.entry_id_query.as_deref());
        let rule_q = normalize_query(filter.rule_id_query.as_deref());
        let patch_q = normalize_query(filter.patch_id_query.as_deref());
        let workspace_q = normalize_query(filter.workspace_id_query.as_deref());

        let has_entry_filter = mod_q.is_some()
            || entry_q.is_some()
            || rule_q.is_some()
            || !filter.statuses.is_empty()
            || !filter.quarantine_severities.is_empty()
            || !filter.reason_kinds.is_empty()
            || !filter.ops.is_empty()
            || !filter.blocklist_scopes.is_empty()
            || !filter.blocklist_enforcements.is_empty()
            || filter.min_severity.is_some()
            || filter.blocking_only
            || filter.security_violation_only;

        let mut visible_snapshots = Vec::new();
        for snap in &self.snapshots {
            if let Some(ref q) = patch_q
                && !snap.patch_id.to_ascii_lowercase().contains(q)
            {
                continue;
            }
            if let Some(ref q) = workspace_q
                && !snap.workspace_id.to_ascii_lowercase().contains(q)
            {
                continue;
            }
            if filter.tampered_or_drifted_only
                && !(snap.baseline_drifted || snap.payload_tampered || snap.content_tampered)
            {
                continue;
            }
            if filter.blocking_only && snap.severity != ModQuarantineDeltaPatchSeverity::Blocking {
                continue;
            }
            if let Some(min_sev) = filter.min_severity
                && snap.severity.rank() < min_sev.rank()
            {
                continue;
            }

            let mut filtered_quarantine: Vec<ModQuarantineDeltaEntryRow> = snap
                .quarantine_entries
                .iter()
                .filter(|entry| {
                    quarantine_entry_matches_filter(
                        entry,
                        filter,
                        mod_q.as_deref(),
                        entry_q.as_deref(),
                    )
                })
                .cloned()
                .collect();
            sort_quarantine_entry_rows(&mut filtered_quarantine, filter.entry_sort);

            let filtered_blocklist: Vec<ModBlocklistDeltaEntryRow> = snap
                .blocklist_entries
                .iter()
                .filter(|rule| {
                    blocklist_entry_matches_filter(
                        rule,
                        filter,
                        mod_q.as_deref(),
                        rule_q.as_deref(),
                    )
                })
                .cloned()
                .collect();

            let filtered_protected: Vec<ModQuarantineProtectedRuleDeltaRow> = snap
                .protected_rule_deltas
                .iter()
                .filter(|delta| {
                    if let Some(ref q) = rule_q
                        && !delta.rule_id.to_ascii_lowercase().contains(q)
                    {
                        return false;
                    }
                    if filter.blocking_only
                        && delta.severity != ModQuarantineDeltaPatchSeverity::Blocking
                    {
                        return false;
                    }
                    if filter.security_violation_only && !delta.unauthorized_mutation {
                        return false;
                    }
                    if let Some(min_sev) = filter.min_severity
                        && delta.severity.rank() < min_sev.rank()
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            if has_entry_filter
                && filtered_quarantine.is_empty()
                && filtered_blocklist.is_empty()
                && filtered_protected.is_empty()
                && !(filter.tampered_or_drifted_only
                    && (snap.baseline_drifted || snap.payload_tampered || snap.content_tampered))
            {
                continue;
            }

            let mut projected = snap.clone();
            projected.quarantine_entries = filtered_quarantine;
            projected.blocklist_entries = filtered_blocklist;
            projected.protected_rule_deltas = filtered_protected;
            visible_snapshots.push(projected);
        }

        sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

        let visible_seqs: BTreeSet<u64> =
            visible_snapshots.iter().map(|s| s.snapshot_seq).collect();
        let visible_alerts: Vec<ModQuarantineDeltaPatchAlert> = self
            .alerts
            .iter()
            .filter(|alert| {
                if let Some(seq) = alert.snapshot_seq
                    && !visible_seqs.contains(&seq)
                {
                    return false;
                }
                if filter.blocking_only
                    && alert.severity != ModQuarantineDeltaPatchSeverity::Blocking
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
            "ModQuarantineDeltaPatchPanel health={} snapshots={}/{} quarantine_deltas={} blocklist_deltas={} protected_rule_deltas={} workspaces={} mods={} rules={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.total_quarantine_delta_count,
            s.total_blocklist_delta_count,
            s.total_protected_rule_delta_count,
            s.distinct_workspace_count,
            s.distinct_mod_count,
            s.distinct_rule_count,
        );
        let _ = writeln!(
            out,
            "metrics_bps security_gate={} approval_pass={} rollback_ready={} digest_verified={} high_risk_exposure={} locked_protection={}",
            s.security_gate_compliance_bps,
            s.approval_pass_rate_bps,
            s.rollback_readiness_bps,
            s.digest_verified_bps,
            s.high_risk_exposure_bps,
            s.locked_entry_protection_bps,
        );
        let _ = writeln!(
            out,
            "alerts blocking={} warning={} info={} security_violations={} tampered_or_drifted={} quarantined={}",
            s.blocking_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.security_violation_entry_count,
            s.tampered_or_drifted_snapshot_count,
            s.quarantined_file_count,
        );
        if let Some(diff) = &self.version_diff {
            let _ = writeln!(
                out,
                "version_diff seq={}->{} transition={} blocking_delta={} quarantine_diffs={} blocklist_diffs={}",
                diff.before_seq,
                diff.after_seq,
                diff.risk_transition.transition.as_str(),
                diff.risk_transition.blocking_count_delta,
                diff.quarantine_entry_diffs.len(),
                diff.blocklist_entry_diffs.len(),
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

/// Mod 隔离区增量补丁无头检查面板控制器。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModQuarantineDeltaPatchPanel {
    unfiltered: ModQuarantineDeltaPatchPanelSnapshot,
    filter: ModQuarantineDeltaPatchFilter,
}

impl ModQuarantineDeltaPatchPanel {
    #[must_use]
    pub fn from_input(input: &ModQuarantineDeltaPatchPanelInput) -> Self {
        let unfiltered = build_unfiltered_snapshot(input);
        Self {
            unfiltered,
            filter: ModQuarantineDeltaPatchFilter::default(),
        }
    }

    /// 直接从 `unbound-engine-assets` 补丁、可选诊断与回滚计划构建单版本检查面板。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &ModQuarantineDeltaPatch,
        diagnostic: Option<&ModQuarantineDeltaDiagnosticReport>,
        rollback: Option<&ModQuarantineDeltaRollbackPlan>,
        approval_status: ModQuarantineDeltaApprovalStatusView,
        protected_core_mods: BTreeSet<String>,
    ) -> Self {
        let snap_input = ModQuarantineDeltaPatchSnapshotInput::from_assets_patch(
            snapshot_seq,
            patch_id,
            patch,
            diagnostic,
            rollback,
            approval_status,
        );
        let input = ModQuarantineDeltaPatchPanelInput {
            active_snapshot_seq: Some(snapshot_seq),
            snapshots: vec![snap_input],
            protected_core_mods,
            protected_rule_ids: BTreeSet::new(),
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
        patch: &ModQuarantineDeltaPatch,
        diagnostic: Option<&ModQuarantineDeltaDiagnosticReport>,
        outcome: &ModQuarantineDeltaApplyOutcome,
        approval_status: ModQuarantineDeltaApprovalStatusView,
        protected_core_mods: BTreeSet<String>,
    ) -> Self {
        Self::from_assets_patch(
            snapshot_seq,
            patch_id,
            patch,
            diagnostic,
            Some(&outcome.rollback_plan),
            approval_status,
            protected_core_mods,
        )
    }

    /// 在克隆基线隔离区快照上执行只读补丁应用与逆向回滚闭环模拟预演（零副作用）。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        base: &ModQuarantineSnapshot,
        patch: &ModQuarantineDeltaPatch,
        options: &ModQuarantineDeltaPreflightOptions,
    ) -> ModQuarantineDeltaSimulationOutcome {
        let diag = diagnose_mod_quarantine_delta_with_options(base, patch, options);
        let base_hex = base.snapshot_digest_hex();
        match apply_mod_quarantine_delta_cloned_with_options(base, patch, options) {
            Ok(outcome) => {
                let target_hex = outcome.applied_snapshot.snapshot_digest_hex();
                let rollback_hex = outcome.rollback_plan.rollback_digest_hex();
                let audit = outcome.applied_snapshot.audit_summary();
                match apply_mod_quarantine_delta_rollback_cloned(
                    &outcome.applied_snapshot,
                    &outcome.rollback_plan,
                ) {
                    Ok((restored, _)) => {
                        let matched =
                            restored.snapshot_digest_blake3 == base.snapshot_digest_blake3;
                        ModQuarantineDeltaSimulationOutcome {
                            apply_succeeded: true,
                            rollback_succeeded: true,
                            rollback_roundtrip_matched: matched,
                            idempotent_noop: outcome.idempotent_noop,
                            base_snapshot_digest_hex: base_hex,
                            target_snapshot_digest_hex: Some(target_hex),
                            rollback_digest_hex: Some(rollback_hex),
                            predicted_active_quarantine_count: Some(
                                audit.active_quarantine_entries as usize,
                            ),
                            predicted_blocklist_count: Some(audit.total_blocklist_rules as usize),
                            diagnostic_error_count: diag.summary.error_count as usize,
                            diagnostic_warning_count: diag.summary.warning_count as usize,
                            failure_reason: if matched {
                                None
                            } else {
                                Some("rollback digest did not match base snapshot".to_owned())
                            },
                        }
                    }
                    Err(err) => ModQuarantineDeltaSimulationOutcome {
                        apply_succeeded: true,
                        rollback_succeeded: false,
                        rollback_roundtrip_matched: false,
                        idempotent_noop: outcome.idempotent_noop,
                        base_snapshot_digest_hex: base_hex,
                        target_snapshot_digest_hex: Some(target_hex),
                        rollback_digest_hex: Some(rollback_hex),
                        predicted_active_quarantine_count: Some(
                            audit.active_quarantine_entries as usize,
                        ),
                        predicted_blocklist_count: Some(audit.total_blocklist_rules as usize),
                        diagnostic_error_count: diag.summary.error_count as usize,
                        diagnostic_warning_count: diag.summary.warning_count as usize,
                        failure_reason: Some(format!("rollback failed: {err}")),
                    },
                }
            }
            Err(err) => ModQuarantineDeltaSimulationOutcome {
                apply_succeeded: false,
                rollback_succeeded: false,
                rollback_roundtrip_matched: false,
                idempotent_noop: diag.idempotent_noop,
                base_snapshot_digest_hex: base_hex,
                target_snapshot_digest_hex: None,
                rollback_digest_hex: None,
                predicted_active_quarantine_count: None,
                predicted_blocklist_count: None,
                diagnostic_error_count: diag.summary.error_count as usize,
                diagnostic_warning_count: diag.summary.warning_count as usize,
                failure_reason: Some(format!("apply failed: {err}")),
            },
        }
    }

    /// 只读桥接 `ModQuarantineDeltaPatchStore`（仅在 `debug-overlay` feature 下可用）。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(
        store: &ModQuarantineDeltaPatchStore,
        protected_core_mods: BTreeSet<String>,
        protected_rule_ids: BTreeSet<String>,
    ) -> Result<Self, InspectorError> {
        Self::from_persist_store_with_recovery_readonly(
            store,
            None,
            protected_core_mods,
            protected_rule_ids,
        )
    }

    /// 只读桥接 `ModQuarantineDeltaPatchStore` 及可选 SafeRecover 报告（仅在 `debug-overlay` feature 下可用）。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_with_recovery_readonly(
        store: &ModQuarantineDeltaPatchStore,
        recovery: Option<&ModQuarantineDeltaPatchRecoveryReport>,
        protected_core_mods: BTreeSet<String>,
        protected_rule_ids: BTreeSet<String>,
    ) -> Result<Self, InspectorError> {
        let active = store
            .load_active()
            .map_err(|err| InspectorError::Serialization {
                format: "persist",
                message: format!("failed to load active mod quarantine delta patch: {err}"),
            })?;
        let history_summaries =
            store
                .list_history()
                .map_err(|err| InspectorError::Serialization {
                    format: "persist",
                    message: format!("failed to list mod quarantine delta patch history: {err}"),
                })?;

        let mut by_seq: BTreeMap<u64, ModQuarantineDeltaPatchSnapshotInput> = BTreeMap::new();
        for summary in &history_summaries {
            if let Some(hist_snap) =
                store
                    .load_history_sequence(summary.sequence)
                    .map_err(|err| InspectorError::Serialization {
                        format: "persist",
                        message: format!(
                            "failed to load mod quarantine delta patch history seq {}: {err}",
                            summary.sequence
                        ),
                    })?
            {
                let input = ModQuarantineDeltaPatchSnapshotInput::from_persist_snapshot(&hist_snap);
                by_seq.insert(hist_snap.sequence, input);
            }
        }

        let active_seq = active.as_ref().map(|s| s.sequence);
        if let Some(active_snap) = &active {
            let input = ModQuarantineDeltaPatchSnapshotInput::from_persist_snapshot(active_snap);
            by_seq.insert(active_snap.sequence, input);
        }

        let snapshots: Vec<ModQuarantineDeltaPatchSnapshotInput> = by_seq.into_values().collect();
        let (compare_before_seq, compare_after_seq) = if snapshots.len() >= 2 {
            let len = snapshots.len();
            (
                Some(snapshots[len - 2].snapshot_seq),
                Some(snapshots[len - 1].snapshot_seq),
            )
        } else {
            (None, None)
        };

        let recovery_input = recovery.map(|rep| {
            let source = match rep.restored_from {
                Some(src) => ModQuarantineDeltaPatchRecoverySourceView::from(src),
                None if active_seq.is_some() => {
                    ModQuarantineDeltaPatchRecoverySourceView::ActiveFile
                }
                None => ModQuarantineDeltaPatchRecoverySourceView::DegradedToEmpty,
            };
            let recovered_patch_id = rep.active_sequence.and_then(|seq| {
                snapshots
                    .iter()
                    .find(|s| s.snapshot_seq == seq)
                    .map(|s| s.patch_id.clone())
            });
            ModQuarantineDeltaPatchRecoveryInput {
                source,
                recovered_seq: rep.active_sequence,
                recovered_patch_id,
                cleaned_temp_files: rep.removed_temp_files.clone(),
                cleaned_backups: rep.cleaned_backups.clone(),
                quarantined_files: rep
                    .quarantined_files
                    .iter()
                    .map(|q| ModQuarantineDeltaPatchQuarantineInput {
                        original_path: q.original_path.clone(),
                        quarantine_path: q.quarantined_path.clone(),
                        reason: q.reason.clone(),
                    })
                    .collect(),
                pruned_quarantine_files: rep.pruned_quarantine_files.clone(),
            }
        });

        let panel_input = ModQuarantineDeltaPatchPanelInput {
            active_snapshot_seq: active_seq,
            snapshots,
            protected_core_mods,
            protected_rule_ids,
            recovery: recovery_input,
            max_history_retention: None,
            max_quarantine_retention: None,
            compare_before_seq,
            compare_after_seq,
        };
        Ok(Self::from_input(&panel_input))
    }

    pub fn set_filter(&mut self, filter: ModQuarantineDeltaPatchFilter) {
        self.filter = filter;
    }

    pub fn reset_filter(&mut self) {
        self.filter = ModQuarantineDeltaPatchFilter::default();
    }

    #[must_use]
    pub const fn filter(&self) -> &ModQuarantineDeltaPatchFilter {
        &self.filter
    }

    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &ModQuarantineDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    #[must_use]
    pub fn snapshot(&self) -> ModQuarantineDeltaPatchPanelSnapshot {
        if self.filter.is_unfiltered()
            && self.filter.snapshot_sort == ModQuarantineDeltaPatchSortOrder::SequenceAsc
            && self.filter.entry_sort == ModQuarantineDeltaEntrySortOrder::EntryIdAsc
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
    ) -> Option<ModQuarantineDeltaPatchVersionDiff> {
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
        Some(diff_mod_quarantine_delta_patch_snapshots(before, after))
    }

    #[must_use]
    pub fn export_validation_report(&self) -> ModQuarantineDeltaValidationReport {
        self.snapshot().export_validation_report()
    }

    pub fn export_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_canonical_ron_into(out)
    }

    pub fn export_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.snapshot().to_deterministic_json_into(out)
    }
}

/// 对比任意两版 Mod 隔离区增量补丁快照的结构化差异与风险跃迁。
#[must_use]
pub fn diff_mod_quarantine_delta_patch_snapshots(
    before: &ModQuarantineDeltaPatchSnapshotRow,
    after: &ModQuarantineDeltaPatchSnapshotRow,
) -> ModQuarantineDeltaPatchVersionDiff {
    let before_q: BTreeMap<&str, &ModQuarantineDeltaEntryRow> = before
        .quarantine_entries
        .iter()
        .map(|e| (e.entry_id.as_str(), e))
        .collect();
    let after_q: BTreeMap<&str, &ModQuarantineDeltaEntryRow> = after
        .quarantine_entries
        .iter()
        .map(|e| (e.entry_id.as_str(), e))
        .collect();

    let mut all_entry_ids: BTreeSet<&str> = BTreeSet::new();
    all_entry_ids.extend(before_q.keys().copied());
    all_entry_ids.extend(after_q.keys().copied());

    let mut quarantine_entry_diffs = Vec::new();
    for id in all_entry_ids {
        match (before_q.get(id), after_q.get(id)) {
            (None, Some(a)) => quarantine_entry_diffs.push(ModQuarantineEntryDiffRow {
                entry_id: id.to_owned(),
                mod_id: a.mod_id.clone(),
                diff_kind: ModQuarantineDeltaPatchDiffKindView::Added,
                before_op: None,
                after_op: Some(a.op),
                before_status: None,
                after_status: Some(a.effective_status),
                before_severity: None,
                after_severity: Some(a.severity),
            }),
            (Some(b), None) => quarantine_entry_diffs.push(ModQuarantineEntryDiffRow {
                entry_id: id.to_owned(),
                mod_id: b.mod_id.clone(),
                diff_kind: ModQuarantineDeltaPatchDiffKindView::Removed,
                before_op: Some(b.op),
                after_op: None,
                before_status: Some(b.effective_status),
                after_status: None,
                before_severity: Some(b.severity),
                after_severity: None,
            }),
            (Some(b), Some(a)) if *b != *a => {
                quarantine_entry_diffs.push(ModQuarantineEntryDiffRow {
                    entry_id: id.to_owned(),
                    mod_id: a.mod_id.clone(),
                    diff_kind: ModQuarantineDeltaPatchDiffKindView::Modified,
                    before_op: Some(b.op),
                    after_op: Some(a.op),
                    before_status: Some(b.effective_status),
                    after_status: Some(a.effective_status),
                    before_severity: Some(b.severity),
                    after_severity: Some(a.severity),
                });
            }
            _ => {}
        }
    }

    let before_b: BTreeMap<&str, &ModBlocklistDeltaEntryRow> = before
        .blocklist_entries
        .iter()
        .map(|r| (r.rule_id.as_str(), r))
        .collect();
    let after_b: BTreeMap<&str, &ModBlocklistDeltaEntryRow> = after
        .blocklist_entries
        .iter()
        .map(|r| (r.rule_id.as_str(), r))
        .collect();

    let mut all_rule_ids: BTreeSet<&str> = BTreeSet::new();
    all_rule_ids.extend(before_b.keys().copied());
    all_rule_ids.extend(after_b.keys().copied());

    let mut blocklist_entry_diffs = Vec::new();
    for id in all_rule_ids {
        match (before_b.get(id), after_b.get(id)) {
            (None, Some(a)) => blocklist_entry_diffs.push(ModBlocklistEntryDiffRow {
                rule_id: id.to_owned(),
                diff_kind: ModQuarantineDeltaPatchDiffKindView::Added,
                before_op: None,
                after_op: Some(a.op),
                before_enforcement: None,
                after_enforcement: Some(a.effective_enforcement),
                before_severity: None,
                after_severity: Some(a.severity),
            }),
            (Some(b), None) => blocklist_entry_diffs.push(ModBlocklistEntryDiffRow {
                rule_id: id.to_owned(),
                diff_kind: ModQuarantineDeltaPatchDiffKindView::Removed,
                before_op: Some(b.op),
                after_op: None,
                before_enforcement: Some(b.effective_enforcement),
                after_enforcement: None,
                before_severity: Some(b.severity),
                after_severity: None,
            }),
            (Some(b), Some(a)) if *b != *a => {
                blocklist_entry_diffs.push(ModBlocklistEntryDiffRow {
                    rule_id: id.to_owned(),
                    diff_kind: ModQuarantineDeltaPatchDiffKindView::Modified,
                    before_op: Some(b.op),
                    after_op: Some(a.op),
                    before_enforcement: Some(b.effective_enforcement),
                    after_enforcement: Some(a.effective_enforcement),
                    before_severity: Some(b.severity),
                    after_severity: Some(a.severity),
                });
            }
            _ => {}
        }
    }

    let before_blocking =
        count_snapshot_severity(before, ModQuarantineDeltaPatchSeverity::Blocking);
    let after_blocking = count_snapshot_severity(after, ModQuarantineDeltaPatchSeverity::Blocking);
    let before_warning = count_snapshot_severity(before, ModQuarantineDeltaPatchSeverity::Warning);
    let after_warning = count_snapshot_severity(after, ModQuarantineDeltaPatchSeverity::Warning);

    let transition = classify_risk_transition(
        before_blocking,
        after_blocking,
        before_warning,
        after_warning,
    );
    let risk_transition = ModQuarantineRiskTransitionRow {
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

    let mut diff = ModQuarantineDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        workspace_changed: before.workspace_id != after.workspace_id,
        revision_delta: (after.target_revision as i64) - (before.target_revision as i64),
        policy_epoch_delta: (after.target_policy_epoch as i64)
            - (before.target_policy_epoch as i64),
        rollback_readiness_changed: before.rollback_readiness != after.rollback_readiness,
        risk_transition,
        quarantine_entry_diffs,
        blocklist_entry_diffs,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_digest();
    diff
}

// ============================================================================
// Assets 桥接投影实现
// ============================================================================

impl From<&ModQuarantineEntry> for ModQuarantineEntryInput {
    fn from(entry: &ModQuarantineEntry) -> Self {
        Self {
            entry_id: entry.entry_id.clone(),
            mod_id: entry.mod_id.as_str().to_owned(),
            affected_versions: entry.affected_versions.clone(),
            status: ModQuarantineStatusView::from(entry.status),
            severity: ModQuarantineSeverityView::from(entry.severity),
            reason_kind: ModQuarantineReasonKindView::from(entry.reason_kind),
            reason_detail: entry.reason_detail.clone(),
            reported_by: entry.reported_by.clone(),
            locked: entry.locked,
            tags: entry.tags.clone(),
            metadata: entry.metadata.clone(),
        }
    }
}

impl From<&ModQuarantineEntryDelta> for ModQuarantineEntryDeltaInput {
    fn from(delta: &ModQuarantineEntryDelta) -> Self {
        let (op, before, after) = match &delta.op {
            ModQuarantineEntryDeltaOp::Add { after } => (
                ModQuarantineDeltaOpKindView::Add,
                None,
                Some(ModQuarantineEntryInput::from(after)),
            ),
            ModQuarantineEntryDeltaOp::Update { before, after } => (
                ModQuarantineDeltaOpKindView::Update,
                Some(ModQuarantineEntryInput::from(before)),
                Some(ModQuarantineEntryInput::from(after)),
            ),
            ModQuarantineEntryDeltaOp::Remove { before } => (
                ModQuarantineDeltaOpKindView::Remove,
                Some(ModQuarantineEntryInput::from(before)),
                None,
            ),
        };
        Self {
            entry_id: delta.entry_id.clone(),
            op,
            before,
            after,
        }
    }
}

impl From<&ModBlocklistEntry> for ModBlocklistEntryInput {
    fn from(entry: &ModBlocklistEntry) -> Self {
        Self {
            rule_id: entry.rule_id.clone(),
            scope: ModBlocklistScopeView::from(entry.scope),
            target_value: entry.target_value.clone(),
            enforcement: ModBlocklistEnforcementView::from(entry.enforcement),
            reason: entry.reason.clone(),
            issued_by: entry.issued_by.clone(),
            permanent: entry.permanent,
            tags: entry.tags.clone(),
            metadata: entry.metadata.clone(),
        }
    }
}

impl From<&ModBlocklistEntryDelta> for ModBlocklistEntryDeltaInput {
    fn from(delta: &ModBlocklistEntryDelta) -> Self {
        let (op, before, after) = match &delta.op {
            ModBlocklistEntryDeltaOp::Add { after } => (
                ModQuarantineDeltaOpKindView::Add,
                None,
                Some(ModBlocklistEntryInput::from(after)),
            ),
            ModBlocklistEntryDeltaOp::Update { before, after } => (
                ModQuarantineDeltaOpKindView::Update,
                Some(ModBlocklistEntryInput::from(before)),
                Some(ModBlocklistEntryInput::from(after)),
            ),
            ModBlocklistEntryDeltaOp::Remove { before } => (
                ModQuarantineDeltaOpKindView::Remove,
                Some(ModBlocklistEntryInput::from(before)),
                None,
            ),
        };
        Self {
            rule_id: delta.rule_id.clone(),
            op,
            before,
            after,
        }
    }
}

impl From<&ModQuarantineProtectedRuleDelta> for ModQuarantineProtectedRuleDeltaInput {
    fn from(delta: &ModQuarantineProtectedRuleDelta) -> Self {
        Self {
            rule_id: delta.rule_id.clone(),
            op: ModQuarantineProtectedRuleOpKindView::from(delta.op),
        }
    }
}

impl From<&ModQuarantineDeltaDiagnostic> for ModQuarantineAuditFindingInput {
    fn from(diag: &ModQuarantineDeltaDiagnostic) -> Self {
        Self {
            code: diag.code.as_str().to_owned(),
            severity: ModQuarantineDeltaAuditStatusView::from(diag.severity),
            target_key: diag.target_key.clone().unwrap_or_default(),
            detail: diag.message.clone(),
        }
    }
}

impl ModQuarantineDeltaPatchSnapshotInput {
    /// 将 `unbound-engine-assets` 补丁、可选诊断与回滚计划投影为面板快照输入。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &ModQuarantineDeltaPatch,
        diagnostic: Option<&ModQuarantineDeltaDiagnosticReport>,
        rollback: Option<&ModQuarantineDeltaRollbackPlan>,
        approval_status: ModQuarantineDeltaApprovalStatusView,
    ) -> Self {
        let quarantine_deltas: Vec<ModQuarantineEntryDeltaInput> = patch
            .quarantine_deltas
            .iter()
            .map(ModQuarantineEntryDeltaInput::from)
            .collect();
        let blocklist_deltas: Vec<ModBlocklistEntryDeltaInput> = patch
            .blocklist_deltas
            .iter()
            .map(ModBlocklistEntryDeltaInput::from)
            .collect();
        let protected_rule_deltas: Vec<ModQuarantineProtectedRuleDeltaInput> = patch
            .protected_rule_deltas
            .iter()
            .map(ModQuarantineProtectedRuleDeltaInput::from)
            .collect();

        let (status, findings) = if let Some(report) = diagnostic {
            let status = if report.summary.error_count > 0 {
                ModQuarantineDeltaAuditStatusView::Blocked
            } else if report.summary.warning_count > 0 {
                ModQuarantineDeltaAuditStatusView::Warning
            } else {
                ModQuarantineDeltaAuditStatusView::Passed
            };
            let findings = report
                .diagnostics
                .iter()
                .map(ModQuarantineAuditFindingInput::from)
                .collect();
            (status, findings)
        } else {
            (ModQuarantineDeltaAuditStatusView::Passed, Vec::new())
        };

        let (rollback_readiness, rollback_digest_blake3_hex) = match rollback {
            Some(plan) => {
                let valid = plan.verify_self_digest() && plan.validate_integrity().is_ok();
                (
                    if valid {
                        ModQuarantineDeltaRollbackReadiness::Ready
                    } else {
                        ModQuarantineDeltaRollbackReadiness::Degraded
                    },
                    Some(plan.rollback_digest_hex()),
                )
            }
            None => (ModQuarantineDeltaRollbackReadiness::Unavailable, None),
        };

        let mut scratch = Vec::new();
        let computed_payload_hex =
            hex_encode_32(patch.compute_payload_digest_blake3_into(&mut scratch));
        let computed_patch_hex =
            hex_encode_32(patch.compute_patch_digest_blake3_into(&mut scratch));

        let expected_base_hex = diagnostic.map(|d| hex_encode_32(d.base_digest_blake3));

        Self {
            schema_version: patch.schema_version,
            snapshot_seq,
            workspace_id: patch.workspace_id.clone(),
            patch_id: patch_id.into(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_policy_epoch: patch.base_policy_epoch,
            target_policy_epoch: patch.target_policy_epoch,
            base_snapshot_blake3_hex: hex_encode_32(patch.base_digest_blake3),
            target_snapshot_blake3_hex: hex_encode_32(patch.target_digest_blake3),
            expected_base_snapshot_blake3_hex: expected_base_hex,
            previous_snapshot_blake3_hex: None,
            author: String::from("assets_bridge"),
            reason: String::new(),
            quarantine_deltas,
            blocklist_deltas,
            protected_rule_deltas,
            preflight_audit: ModQuarantinePreflightAuditInput {
                status,
                approval_status,
                approved_locked_entry_ids: BTreeSet::new(),
                approved_permanent_rule_ids: BTreeSet::new(),
                approved_protected_rule_ids: BTreeSet::new(),
                approved_core_mod_ids: BTreeSet::new(),
                rollback_readiness,
                rollback_digest_blake3_hex,
                findings,
            },
            approval_notes: BTreeMap::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: patch.payload_digest_hex(),
            content_blake3_hex: patch.patch_digest_hex(),
            expected_payload_blake3_hex: Some(computed_payload_hex),
            expected_content_blake3_hex: Some(computed_patch_hex),
        }
    }
}

// ============================================================================
// Persist Store 桥接投影实现（仅 debug-overlay feature）
// ============================================================================

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaEntryRecord> for ModQuarantineEntryInput {
    fn from(rec: &ModQuarantineDeltaEntryRecord) -> Self {
        Self {
            entry_id: rec.entry_id.clone(),
            mod_id: rec.mod_id.clone(),
            affected_versions: rec.affected_versions.clone(),
            status: ModQuarantineStatusView::from(rec.status),
            severity: ModQuarantineSeverityView::from(rec.severity),
            reason_kind: ModQuarantineReasonKindView::from(rec.reason_kind),
            reason_detail: rec.reason_detail.clone(),
            reported_by: rec.reported_by.clone(),
            locked: rec.locked,
            tags: rec.tags.clone(),
            metadata: rec.metadata.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaEntryChange> for ModQuarantineEntryDeltaInput {
    fn from(change: &ModQuarantineDeltaEntryChange) -> Self {
        Self {
            entry_id: change.entry_id.clone(),
            op: ModQuarantineDeltaOpKindView::from(change.kind),
            before: change.before.as_ref().map(ModQuarantineEntryInput::from),
            after: change.after.as_ref().map(ModQuarantineEntryInput::from),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaBlocklistRuleRecord> for ModBlocklistEntryInput {
    fn from(rec: &ModQuarantineDeltaBlocklistRuleRecord) -> Self {
        Self {
            rule_id: rec.rule_id.clone(),
            scope: ModBlocklistScopeView::from(rec.scope),
            target_value: rec.target_value.clone(),
            enforcement: ModBlocklistEnforcementView::from(rec.enforcement),
            reason: rec.reason.clone(),
            issued_by: rec.issued_by.clone(),
            permanent: rec.permanent,
            tags: rec.tags.clone(),
            metadata: rec.metadata.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaBlocklistChange> for ModBlocklistEntryDeltaInput {
    fn from(change: &ModQuarantineDeltaBlocklistChange) -> Self {
        Self {
            rule_id: change.rule_id.clone(),
            op: ModQuarantineDeltaOpKindView::from(change.kind),
            before: change.before.as_ref().map(ModBlocklistEntryInput::from),
            after: change.after.as_ref().map(ModBlocklistEntryInput::from),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaProtectedRuleChange> for ModQuarantineProtectedRuleDeltaInput {
    fn from(change: &ModQuarantineDeltaProtectedRuleChange) -> Self {
        Self {
            rule_id: change.rule_id.clone(),
            op: ModQuarantineProtectedRuleOpKindView::from(change.kind),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&ModQuarantineDeltaAuditFinding> for ModQuarantineAuditFindingInput {
    fn from(finding: &ModQuarantineDeltaAuditFinding) -> Self {
        Self {
            code: finding.code.clone(),
            severity: ModQuarantineDeltaAuditStatusView::from(finding.severity),
            target_key: finding.target.clone(),
            detail: finding.message.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl ModQuarantineDeltaPatchSnapshotInput {
    /// 将持久化存储中的 `ModQuarantineDeltaPatchSnapshot` 投影为面板快照输入。
    #[must_use]
    pub fn from_persist_snapshot(snap: &ModQuarantineDeltaPatchSnapshot) -> Self {
        let expected_payload = snap.compute_payload_blake3_hex().ok();
        let expected_content = snap.compute_content_blake3_hex().ok();
        let audit_status = ModQuarantineDeltaAuditStatusView::from(snap.preflight_audit.verdict);
        let approval_status = match snap.preflight_audit.verdict {
            ModQuarantineDeltaPreflightVerdict::Approved => {
                if snap.approval_notes.is_empty() {
                    ModQuarantineDeltaApprovalStatusView::AutoApproved
                } else {
                    ModQuarantineDeltaApprovalStatusView::Approved
                }
            }
            ModQuarantineDeltaPreflightVerdict::Warning => {
                if snap.approval_notes.is_empty() {
                    ModQuarantineDeltaApprovalStatusView::PendingReview
                } else {
                    ModQuarantineDeltaApprovalStatusView::Approved
                }
            }
            ModQuarantineDeltaPreflightVerdict::Blocked => {
                ModQuarantineDeltaApprovalStatusView::PendingReview
            }
        };

        Self {
            schema_version: snap.schema_version,
            snapshot_seq: snap.sequence,
            workspace_id: snap.workspace_id.clone(),
            patch_id: snap.patch_id.clone(),
            base_revision: snap.base_revision,
            target_revision: snap.target_revision,
            base_policy_epoch: snap.base_policy_epoch,
            target_policy_epoch: snap.target_policy_epoch,
            base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
            expected_base_snapshot_blake3_hex: None,
            previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
            author: snap.author.clone(),
            reason: snap.reason.clone(),
            quarantine_deltas: snap
                .quarantine_deltas
                .values()
                .map(ModQuarantineEntryDeltaInput::from)
                .collect(),
            blocklist_deltas: snap
                .blocklist_deltas
                .values()
                .map(ModBlocklistEntryDeltaInput::from)
                .collect(),
            protected_rule_deltas: snap
                .protected_rule_deltas
                .values()
                .map(ModQuarantineProtectedRuleDeltaInput::from)
                .collect(),
            preflight_audit: ModQuarantinePreflightAuditInput {
                status: audit_status,
                approval_status,
                approved_locked_entry_ids: BTreeSet::new(),
                approved_permanent_rule_ids: BTreeSet::new(),
                approved_protected_rule_ids: BTreeSet::new(),
                approved_core_mod_ids: BTreeSet::new(),
                rollback_readiness: if snap.previous_snapshot_blake3_hex.is_some() {
                    ModQuarantineDeltaRollbackReadiness::Ready
                } else {
                    ModQuarantineDeltaRollbackReadiness::Degraded
                },
                rollback_digest_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
                findings: snap
                    .preflight_audit
                    .findings
                    .iter()
                    .map(ModQuarantineAuditFindingInput::from)
                    .collect(),
            },
            approval_notes: snap.approval_notes.clone(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            payload_blake3_hex: snap.payload_blake3_hex.clone(),
            content_blake3_hex: snap.content_blake3_hex.clone(),
            expected_payload_blake3_hex: expected_payload,
            expected_content_blake3_hex: expected_content,
        }
    }
}

// ============================================================================
// 内部核心构建、安全基线门禁、排序与域分离 BLAKE3 哈希实现
// ============================================================================

fn build_unfiltered_snapshot(
    input: &ModQuarantineDeltaPatchPanelInput,
) -> ModQuarantineDeltaPatchPanelSnapshot {
    let core_mods_lc: BTreeSet<String> = input
        .protected_core_mods
        .iter()
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect();
    let protected_rules: BTreeSet<String> = input
        .protected_rule_ids
        .iter()
        .map(|r| r.trim().to_owned())
        .filter(|r| !r.is_empty())
        .collect();

    let mut ordered_inputs: Vec<&ModQuarantineDeltaPatchSnapshotInput> =
        input.snapshots.iter().collect();
    ordered_inputs.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.target_revision.cmp(&b.target_revision))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
    });

    let mut snapshot_rows = Vec::with_capacity(ordered_inputs.len());
    let mut alerts = Vec::new();
    let mut prev_target_by_workspace: BTreeMap<&str, &str> = BTreeMap::new();

    for snap in ordered_inputs {
        let chained_expected_base =
            snap.expected_base_snapshot_blake3_hex
                .as_deref()
                .or_else(|| {
                    prev_target_by_workspace
                        .get(snap.workspace_id.as_str())
                        .copied()
                });
        let row = build_snapshot_row(
            snap,
            input.active_snapshot_seq == Some(snap.snapshot_seq),
            chained_expected_base,
            &core_mods_lc,
            &protected_rules,
            &mut alerts,
        );
        prev_target_by_workspace.insert(
            snap.workspace_id.as_str(),
            snap.target_snapshot_blake3_hex.as_str(),
        );
        snapshot_rows.push(row);
    }

    let mut quarantined_files = Vec::new();
    if let Some(recovery) = &input.recovery {
        if matches!(
            recovery.source,
            ModQuarantineDeltaPatchRecoverySourceView::BackupRestored
                | ModQuarantineDeltaPatchRecoverySourceView::HistoryRestored
                | ModQuarantineDeltaPatchRecoverySourceView::DegradedToEmpty
        ) {
            alerts.push(ModQuarantineDeltaPatchAlert {
                severity: classify_mod_quarantine_delta_recovery_severity(recovery.source),
                kind: ModQuarantineDeltaPatchAlertKind::SafeRecoverFallback,
                snapshot_seq: recovery.recovered_seq,
                subject: recovery
                    .recovered_patch_id
                    .clone()
                    .unwrap_or_else(|| recovery.source.as_str().to_owned()),
                detail: format!(
                    "safe recover activated with source `{}` (cleaned_tmp={}, cleaned_bak={})",
                    recovery.source.as_str(),
                    recovery.cleaned_temp_files.len(),
                    recovery.cleaned_backups.len()
                ),
            });
        }
        for q in &recovery.quarantined_files {
            let norm_orig = normalize_posix_path(&q.original_path);
            let norm_quar = normalize_posix_path(&q.quarantine_path);
            alerts.push(ModQuarantineDeltaPatchAlert {
                severity: classify_mod_quarantine_delta_alert_severity(
                    ModQuarantineDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                ),
                kind: ModQuarantineDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                snapshot_seq: recovery.recovered_seq,
                subject: norm_orig.clone(),
                detail: q.reason.clone(),
            });
            quarantined_files.push(ModQuarantineDeltaPatchQuarantineRow {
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
                (Some(b), Some(a)) => Some(diff_mod_quarantine_delta_patch_snapshots(b, a)),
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

    let mut snapshot = ModQuarantineDeltaPatchPanelSnapshot {
        schema_version: MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        filter: ModQuarantineDeltaPatchFilter::default(),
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
    snap: &ModQuarantineDeltaPatchSnapshotInput,
    is_active: bool,
    expected_base_hex: Option<&str>,
    core_mods_lc: &BTreeSet<String>,
    protected_rules: &BTreeSet<String>,
    alerts: &mut Vec<ModQuarantineDeltaPatchAlert>,
) -> ModQuarantineDeltaPatchSnapshotRow {
    let seq = snap.snapshot_seq;
    let approved_core_mods_lc: BTreeSet<String> = snap
        .preflight_audit
        .approved_core_mod_ids
        .iter()
        .map(|m| m.trim().to_ascii_lowercase())
        .collect();

    let mut max_sev = ModQuarantineDeltaPatchSeverity::Info;

    if snap.schema_version != MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        push_alert(
            alerts,
            &mut max_sev,
            ModQuarantineDeltaPatchAlertKind::SchemaVersionMismatch,
            Some(seq),
            snap.patch_id.clone(),
            format!(
                "unsupported schema_version {} (expected {})",
                snap.schema_version, MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION
            ),
        );
    }

    let baseline_drifted =
        expected_base_hex.is_some_and(|exp| exp != snap.base_snapshot_blake3_hex);
    if baseline_drifted {
        push_alert(
            alerts,
            &mut max_sev,
            ModQuarantineDeltaPatchAlertKind::BaselineDigestDrift,
            Some(seq),
            snap.patch_id.clone(),
            "base_snapshot_blake3_hex diverged from expected baseline digest".to_owned(),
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
            ModQuarantineDeltaPatchAlertKind::PayloadDigestTampered,
            Some(seq),
            snap.patch_id.clone(),
            "payload_blake3_hex mismatch indicates tampered quarantine patch payload".to_owned(),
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
            ModQuarantineDeltaPatchAlertKind::ContentDigestTampered,
            Some(seq),
            snap.patch_id.clone(),
            "content_blake3_hex mismatch indicates tampered quarantine patch envelope".to_owned(),
        );
    }

    let revision_regressed = snap.target_revision < snap.base_revision;
    if revision_regressed {
        push_alert(
            alerts,
            &mut max_sev,
            ModQuarantineDeltaPatchAlertKind::RevisionRegression,
            Some(seq),
            snap.patch_id.clone(),
            format!(
                "target_revision ({}) regressed below base_revision ({})",
                snap.target_revision, snap.base_revision
            ),
        );
    }

    let policy_epoch_regressed = snap.target_policy_epoch < snap.base_policy_epoch;
    if policy_epoch_regressed {
        push_alert(
            alerts,
            &mut max_sev,
            ModQuarantineDeltaPatchAlertKind::PolicyEpochRegression,
            Some(seq),
            snap.patch_id.clone(),
            format!(
                "target_policy_epoch ({}) regressed below base_policy_epoch ({})",
                snap.target_policy_epoch, snap.base_policy_epoch
            ),
        );
    }

    let approval_sev =
        classify_mod_quarantine_delta_approval_severity(snap.preflight_audit.approval_status);
    if !snap.preflight_audit.approval_status.is_approved() {
        max_sev = max_severity(max_sev, approval_sev);
        alerts.push(ModQuarantineDeltaPatchAlert {
            severity: approval_sev,
            kind: ModQuarantineDeltaPatchAlertKind::ApprovalNotGranted,
            snapshot_seq: Some(seq),
            subject: snap.patch_id.clone(),
            detail: format!(
                "patch approval_status is `{}`",
                snap.preflight_audit.approval_status.as_str()
            ),
        });
    }

    let rollback_sev =
        classify_mod_quarantine_delta_rollback_severity(snap.preflight_audit.rollback_readiness);
    if snap.preflight_audit.rollback_readiness != ModQuarantineDeltaRollbackReadiness::Ready {
        max_sev = max_severity(max_sev, rollback_sev);
        alerts.push(ModQuarantineDeltaPatchAlert {
            severity: rollback_sev,
            kind: ModQuarantineDeltaPatchAlertKind::RollbackUnavailableOrDegraded,
            snapshot_seq: Some(seq),
            subject: snap.patch_id.clone(),
            detail: format!(
                "rollback readiness is `{}`",
                snap.preflight_audit.rollback_readiness.as_str()
            ),
        });
    }

    if snap.preflight_audit.status == ModQuarantineDeltaAuditStatusView::Blocked {
        push_alert(
            alerts,
            &mut max_sev,
            ModQuarantineDeltaPatchAlertKind::PreflightAuditBlocked,
            Some(seq),
            snap.patch_id.clone(),
            "preflight audit status is blocked".to_owned(),
        );
    }

    // 处理隔离条目增量
    let mut quarantine_entries = Vec::with_capacity(snap.quarantine_deltas.len());
    let mut security_violation_count = 0usize;
    let mut core_mod_violation_count = 0usize;
    let mut locked_entry_violation_count = 0usize;

    for delta in &snap.quarantine_deltas {
        let active = delta.after.as_ref().or(delta.before.as_ref());
        let mod_id = active.map(|e| e.mod_id.clone()).unwrap_or_default();
        let before_status = delta.before.as_ref().map(|e| e.status);
        let after_status = delta.after.as_ref().map(|e| e.status);
        let effective_status = after_status
            .or(before_status)
            .unwrap_or(ModQuarantineStatusView::Active);
        let quarantine_severity = active
            .map(|e| e.severity)
            .unwrap_or(ModQuarantineSeverityView::Medium);
        let reason_kind = active
            .map(|e| e.reason_kind)
            .unwrap_or(ModQuarantineReasonKindView::ManualHold);
        let reason_detail = active.map(|e| e.reason_detail.clone()).unwrap_or_default();
        let reported_by = active.map(|e| e.reported_by.clone()).unwrap_or_default();
        let before_locked = delta.before.as_ref().is_some_and(|e| e.locked);
        let after_locked = delta.after.as_ref().is_some_and(|e| e.locked);
        let affected_versions = active
            .map(|e| e.affected_versions.clone())
            .unwrap_or_default();

        let mod_lc = mod_id.trim().to_ascii_lowercase();
        let is_core_mod = core_mods_lc.contains(&mod_lc);
        let core_mod_affected = is_core_mod
            && matches!(
                delta.op,
                ModQuarantineDeltaOpKindView::Add | ModQuarantineDeltaOpKindView::Update
            )
            && matches!(
                effective_status,
                ModQuarantineStatusView::Active
                    | ModQuarantineStatusView::UnderReview
                    | ModQuarantineStatusView::EscalatedToBlocklist
            )
            && !approved_core_mods_lc.contains(&mod_lc);

        let entry_approved = snap
            .preflight_audit
            .approved_locked_entry_ids
            .contains(&delta.entry_id);
        let unauthorized_locked_mutation = before_locked
            && !entry_approved
            && (delta.op == ModQuarantineDeltaOpKindView::Remove
                || !after_locked
                || after_status == Some(ModQuarantineStatusView::Released)
                || before_status != after_status);

        // 非法状态回退：已升级封禁（EscalatedToBlocklist）直接降级为 Released/Active/UnderReview 且未获审批
        let illegal_status_regression = before_status
            == Some(ModQuarantineStatusView::EscalatedToBlocklist)
            && matches!(
                after_status,
                Some(
                    ModQuarantineStatusView::Released
                        | ModQuarantineStatusView::Active
                        | ModQuarantineStatusView::UnderReview
                )
            )
            && !entry_approved;

        let mut entry_sev = ModQuarantineDeltaPatchSeverity::Info;

        if unauthorized_locked_mutation {
            locked_entry_violation_count += 1;
            entry_sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::UnauthorizedLockedQuarantineRelease,
                Some(seq),
                delta.entry_id.clone(),
                format!(
                    "unauthorized mutation/release of locked quarantine entry `{}` (mod `{}`)",
                    delta.entry_id, mod_id
                ),
            );
        }

        if illegal_status_regression {
            entry_sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::IllegalQuarantineStatusRegression,
                Some(seq),
                delta.entry_id.clone(),
                format!(
                    "illegal quarantine status regression on `{}` from escalated_to_blocklist to `{}`",
                    delta.entry_id,
                    effective_status.as_str()
                ),
            );
        }

        if core_mod_affected {
            core_mod_violation_count += 1;
            entry_sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine,
                Some(seq),
                mod_id.clone(),
                format!(
                    "protected core mod `{}` placed under quarantine status `{}` without explicit approval",
                    mod_id,
                    effective_status.as_str()
                ),
            );
        } else if quarantine_severity == ModQuarantineSeverityView::Critical
            && entry_sev == ModQuarantineDeltaPatchSeverity::Info
        {
            entry_sev = ModQuarantineDeltaPatchSeverity::Warning;
        }

        let security_violation =
            unauthorized_locked_mutation || illegal_status_regression || core_mod_affected;
        if security_violation {
            security_violation_count += 1;
        }

        quarantine_entries.push(ModQuarantineDeltaEntryRow {
            entry_id: delta.entry_id.clone(),
            mod_id,
            op: delta.op,
            before_status,
            after_status,
            effective_status,
            quarantine_severity,
            reason_kind,
            reason_detail,
            reported_by,
            before_locked,
            after_locked,
            affected_versions,
            core_mod_affected,
            unauthorized_locked_mutation,
            illegal_status_regression,
            security_violation,
            severity: entry_sev,
        });
    }
    sort_quarantine_entry_rows(
        &mut quarantine_entries,
        ModQuarantineDeltaEntrySortOrder::EntryIdAsc,
    );

    // 处理封禁规则增量
    let mut blocklist_entries = Vec::with_capacity(snap.blocklist_deltas.len());
    let mut removed_blocklist_ids: BTreeSet<String> = BTreeSet::new();
    for delta in &snap.blocklist_deltas {
        let active = delta.after.as_ref().or(delta.before.as_ref());
        let scope = active
            .map(|r| r.scope)
            .unwrap_or(ModBlocklistScopeView::ModId);
        let target_value = active.map(|r| r.target_value.clone()).unwrap_or_default();
        let before_enforcement = delta.before.as_ref().map(|r| r.enforcement);
        let after_enforcement = delta.after.as_ref().map(|r| r.enforcement);
        let effective_enforcement = after_enforcement
            .or(before_enforcement)
            .unwrap_or(ModBlocklistEnforcementView::WarnOnly);
        let before_permanent = delta.before.as_ref().is_some_and(|r| r.permanent);
        let after_permanent = delta.after.as_ref().is_some_and(|r| r.permanent);
        let protected_rule = protected_rules.contains(&delta.rule_id);

        if delta.op == ModQuarantineDeltaOpKindView::Remove {
            removed_blocklist_ids.insert(delta.rule_id.clone());
        }

        let enforcement_downgraded = match (before_enforcement, after_enforcement) {
            (Some(b), Some(a)) => a.rank() < b.rank(),
            _ => false,
        };
        let permanent_approved = snap
            .preflight_audit
            .approved_permanent_rule_ids
            .contains(&delta.rule_id);
        let unauthorized_permanent_relaxation = (before_permanent || protected_rule)
            && !permanent_approved
            && (delta.op == ModQuarantineDeltaOpKindView::Remove
                || (before_permanent && !after_permanent)
                || enforcement_downgraded);

        let target_lc = target_value.trim().to_ascii_lowercase();
        let core_mod_affected = scope == ModBlocklistScopeView::ModId
            && core_mods_lc.contains(&target_lc)
            && matches!(
                delta.op,
                ModQuarantineDeltaOpKindView::Add | ModQuarantineDeltaOpKindView::Update
            )
            && matches!(
                effective_enforcement,
                ModBlocklistEnforcementView::BlockLoad | ModBlocklistEnforcementView::HardRevoke
            )
            && !approved_core_mods_lc.contains(&target_lc);

        let mut rule_sev = ModQuarantineDeltaPatchSeverity::Info;
        if unauthorized_permanent_relaxation {
            rule_sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::UnauthorizedPermanentBlocklistRelaxation,
                Some(seq),
                delta.rule_id.clone(),
                format!(
                    "unauthorized relaxation or removal of permanent/protected blocklist rule `{}`",
                    delta.rule_id
                ),
            );
        }
        if core_mod_affected {
            core_mod_violation_count += 1;
            rule_sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine,
                Some(seq),
                target_value.clone(),
                format!(
                    "protected core mod `{}` targeted by blocklist enforcement `{}` without approval",
                    target_value,
                    effective_enforcement.as_str()
                ),
            );
        }

        let security_violation = unauthorized_permanent_relaxation || core_mod_affected;
        if security_violation {
            security_violation_count += 1;
        }

        blocklist_entries.push(ModBlocklistDeltaEntryRow {
            rule_id: delta.rule_id.clone(),
            op: delta.op,
            scope,
            target_value,
            before_enforcement,
            after_enforcement,
            effective_enforcement,
            before_permanent,
            after_permanent,
            protected_rule,
            core_mod_affected,
            unauthorized_permanent_relaxation,
            security_violation,
            severity: rule_sev,
        });
    }
    blocklist_entries.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    // 处理受保护规则集合变更
    let mut protected_rule_deltas = Vec::with_capacity(snap.protected_rule_deltas.len());
    for delta in &snap.protected_rule_deltas {
        let approved = snap
            .preflight_audit
            .approved_protected_rule_ids
            .contains(&delta.rule_id);
        let unauthorized_mutation =
            delta.op == ModQuarantineProtectedRuleOpKindView::Remove && !approved;
        let dangling_add = delta.op == ModQuarantineProtectedRuleOpKindView::Add
            && removed_blocklist_ids.contains(&delta.rule_id);

        let mut sev = ModQuarantineDeltaPatchSeverity::Info;
        if unauthorized_mutation {
            security_violation_count += 1;
            sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::UnauthorizedProtectedRuleMutation,
                Some(seq),
                delta.rule_id.clone(),
                format!(
                    "unauthorized removal of protected blocklist rule `{}` from protection set",
                    delta.rule_id
                ),
            );
        }
        if dangling_add {
            security_violation_count += 1;
            sev = ModQuarantineDeltaPatchSeverity::Blocking;
            push_alert(
                alerts,
                &mut max_sev,
                ModQuarantineDeltaPatchAlertKind::DanglingProtectedRuleReference,
                Some(seq),
                delta.rule_id.clone(),
                format!(
                    "protected rule `{}` added while its blocklist rule is removed in the same patch",
                    delta.rule_id
                ),
            );
        }

        protected_rule_deltas.push(ModQuarantineProtectedRuleDeltaRow {
            rule_id: delta.rule_id.clone(),
            op: delta.op,
            unauthorized_mutation: unauthorized_mutation || dangling_add,
            severity: sev,
        });
    }
    protected_rule_deltas.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| a.op.rank().cmp(&b.op.rank()))
    });

    // 处理预检诊断条目，将关键诊断码映射为结构化告警
    let mut findings = Vec::with_capacity(snap.preflight_audit.findings.len());
    for finding in &snap.preflight_audit.findings {
        let sev = classify_mod_quarantine_delta_audit_severity(finding.severity);
        max_sev = max_severity(max_sev, sev);
        if let Some(mapped_kind) = map_diagnostic_code_to_alert(&finding.code) {
            push_alert(
                alerts,
                &mut max_sev,
                mapped_kind,
                Some(seq),
                finding.target_key.clone(),
                finding.detail.clone(),
            );
        }
        findings.push(ModQuarantineAuditFindingRow {
            code: finding.code.clone(),
            severity: sev,
            target_key: finding.target_key.clone(),
            detail: finding.detail.clone(),
        });
    }
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.target_key.cmp(&b.target_key))
            .then_with(|| a.detail.cmp(&b.detail))
    });

    ModQuarantineDeltaPatchSnapshotRow {
        schema_version: snap.schema_version,
        snapshot_seq: snap.snapshot_seq,
        workspace_id: snap.workspace_id.clone(),
        patch_id: snap.patch_id.clone(),
        is_active,
        base_revision: snap.base_revision,
        target_revision: snap.target_revision,
        base_policy_epoch: snap.base_policy_epoch,
        target_policy_epoch: snap.target_policy_epoch,
        base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
        target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
        previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
        author: snap.author.clone(),
        reason: snap.reason.clone(),
        payload_blake3_hex: snap.payload_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        baseline_drifted,
        payload_tampered,
        content_tampered,
        revision_regressed,
        policy_epoch_regressed,
        audit_status: snap.preflight_audit.status,
        approval_status: snap.preflight_audit.approval_status,
        rollback_readiness: snap.preflight_audit.rollback_readiness,
        rollback_digest_blake3_hex: snap.preflight_audit.rollback_digest_blake3_hex.clone(),
        severity: max_sev,
        security_violation_count,
        core_mod_violation_count,
        locked_entry_violation_count,
        quarantine_entries,
        blocklist_entries,
        protected_rule_deltas,
        findings,
        approval_notes: snap.approval_notes.clone(),
        tags: snap.tags.clone(),
        metadata: snap.metadata.clone(),
    }
}

fn map_diagnostic_code_to_alert(code: &str) -> Option<ModQuarantineDeltaPatchAlertKind> {
    if code == ModQuarantineDeltaDiagnosticCode::LockedQuarantineMutationDenied.as_str()
        || code.eq_ignore_ascii_case("locked_quarantine_mutation_denied")
    {
        Some(ModQuarantineDeltaPatchAlertKind::UnauthorizedLockedQuarantineRelease)
    } else if code == ModQuarantineDeltaDiagnosticCode::PermanentBlocklistRelaxationDenied.as_str()
        || code.eq_ignore_ascii_case("permanent_blocklist_relaxation_denied")
    {
        Some(ModQuarantineDeltaPatchAlertKind::UnauthorizedPermanentBlocklistRelaxation)
    } else if code == ModQuarantineDeltaDiagnosticCode::ProtectedRulePolicyMutationDenied.as_str()
        || code.eq_ignore_ascii_case("protected_rule_policy_mutation_denied")
    {
        Some(ModQuarantineDeltaPatchAlertKind::UnauthorizedProtectedRuleMutation)
    } else if code == ModQuarantineDeltaDiagnosticCode::DanglingProtectedRuleReference.as_str()
        || code.eq_ignore_ascii_case("dangling_protected_rule_reference")
    {
        Some(ModQuarantineDeltaPatchAlertKind::DanglingProtectedRuleReference)
    } else if code == ModQuarantineDeltaDiagnosticCode::BaseDigestDrift.as_str()
        || code == ModQuarantineDeltaDiagnosticCode::SnapshotDigestMismatch.as_str()
        || code.eq_ignore_ascii_case("base_digest_drift")
    {
        Some(ModQuarantineDeltaPatchAlertKind::BaselineDigestDrift)
    } else if code == ModQuarantineDeltaDiagnosticCode::PayloadDigestMismatch.as_str()
        || code.eq_ignore_ascii_case("payload_digest_mismatch")
    {
        Some(ModQuarantineDeltaPatchAlertKind::PayloadDigestTampered)
    } else if code == ModQuarantineDeltaDiagnosticCode::PatchDigestMismatch.as_str()
        || code == ModQuarantineDeltaDiagnosticCode::TargetDigestMismatch.as_str()
        || code.eq_ignore_ascii_case("patch_digest_mismatch")
    {
        Some(ModQuarantineDeltaPatchAlertKind::ContentDigestTampered)
    } else if code == ModQuarantineDeltaDiagnosticCode::PolicyEpochRegression.as_str()
        || code.eq_ignore_ascii_case("policy_epoch_regression")
    {
        Some(ModQuarantineDeltaPatchAlertKind::PolicyEpochRegression)
    } else if code == ModQuarantineDeltaDiagnosticCode::RevisionDrift.as_str()
        || code == ModQuarantineDeltaDiagnosticCode::InvalidRevision.as_str()
    {
        Some(ModQuarantineDeltaPatchAlertKind::RevisionRegression)
    } else {
        None
    }
}

fn push_alert(
    alerts: &mut Vec<ModQuarantineDeltaPatchAlert>,
    max_sev: &mut ModQuarantineDeltaPatchSeverity,
    kind: ModQuarantineDeltaPatchAlertKind,
    snapshot_seq: Option<u64>,
    subject: String,
    detail: String,
) {
    let sev = classify_mod_quarantine_delta_alert_severity(kind);
    *max_sev = max_severity(*max_sev, sev);
    alerts.push(ModQuarantineDeltaPatchAlert {
        severity: sev,
        kind,
        snapshot_seq,
        subject,
        detail,
    });
}

fn quarantine_entry_matches_filter(
    entry: &ModQuarantineDeltaEntryRow,
    filter: &ModQuarantineDeltaPatchFilter,
    mod_q: Option<&str>,
    entry_q: Option<&str>,
) -> bool {
    if let Some(q) = mod_q
        && !entry.mod_id.to_ascii_lowercase().contains(q)
    {
        return false;
    }
    if let Some(q) = entry_q
        && !entry.entry_id.to_ascii_lowercase().contains(q)
    {
        return false;
    }
    if !filter.statuses.is_empty() && !filter.statuses.contains(&entry.effective_status) {
        return false;
    }
    if !filter.quarantine_severities.is_empty()
        && !filter
            .quarantine_severities
            .contains(&entry.quarantine_severity)
    {
        return false;
    }
    if !filter.reason_kinds.is_empty() && !filter.reason_kinds.contains(&entry.reason_kind) {
        return false;
    }
    if !filter.ops.is_empty() && !filter.ops.contains(&entry.op) {
        return false;
    }
    if filter.blocking_only && entry.severity != ModQuarantineDeltaPatchSeverity::Blocking {
        return false;
    }
    if filter.security_violation_only && !entry.security_violation {
        return false;
    }
    if let Some(min_sev) = filter.min_severity
        && entry.severity.rank() < min_sev.rank()
    {
        return false;
    }
    true
}

fn blocklist_entry_matches_filter(
    rule: &ModBlocklistDeltaEntryRow,
    filter: &ModQuarantineDeltaPatchFilter,
    mod_q: Option<&str>,
    rule_q: Option<&str>,
) -> bool {
    if let Some(q) = mod_q
        && !(rule.scope == ModBlocklistScopeView::ModId
            && rule.target_value.to_ascii_lowercase().contains(q))
    {
        return false;
    }
    if let Some(q) = rule_q
        && !rule.rule_id.to_ascii_lowercase().contains(q)
    {
        return false;
    }
    if !filter.ops.is_empty() && !filter.ops.contains(&rule.op) {
        return false;
    }
    if !filter.blocklist_scopes.is_empty() && !filter.blocklist_scopes.contains(&rule.scope) {
        return false;
    }
    if !filter.blocklist_enforcements.is_empty()
        && !filter
            .blocklist_enforcements
            .contains(&rule.effective_enforcement)
    {
        return false;
    }
    if filter.blocking_only && rule.severity != ModQuarantineDeltaPatchSeverity::Blocking {
        return false;
    }
    if filter.security_violation_only && !rule.security_violation {
        return false;
    }
    if let Some(min_sev) = filter.min_severity
        && rule.severity.rank() < min_sev.rank()
    {
        return false;
    }
    true
}

fn build_summary(
    total_snapshot_count: usize,
    visible_snapshots: &[ModQuarantineDeltaPatchSnapshotRow],
    alerts: &[ModQuarantineDeltaPatchAlert],
    quarantined_file_count: usize,
) -> ModQuarantineDeltaPatchSummary {
    let mut workspaces = BTreeSet::new();
    let mut mods = BTreeSet::new();
    let mut rules = BTreeSet::new();
    let mut total_quarantine_delta_count = 0usize;
    let mut total_blocklist_delta_count = 0usize;
    let mut total_protected_rule_delta_count = 0usize;
    let mut blocking_snapshot_count = 0usize;
    let mut warning_snapshot_count = 0usize;
    let mut tampered_or_drifted_snapshot_count = 0usize;
    let mut rollback_ready_snapshot_count = 0usize;
    let mut approved_snapshot_count = 0usize;
    let mut verified_digest_snapshot_count = 0usize;
    let mut security_violation_entry_count = 0usize;
    let mut locked_entries_total = 0usize;
    let mut locked_entries_protected = 0usize;
    let mut active_snapshot_seq = None;
    let mut active_patch_id = None;

    for snap in visible_snapshots {
        if snap.is_active {
            active_snapshot_seq = Some(snap.snapshot_seq);
            active_patch_id = Some(snap.patch_id.clone());
        }
        workspaces.insert(snap.workspace_id.clone());
        total_quarantine_delta_count += snap.quarantine_entries.len();
        total_blocklist_delta_count += snap.blocklist_entries.len();
        total_protected_rule_delta_count += snap.protected_rule_deltas.len();

        match snap.severity {
            ModQuarantineDeltaPatchSeverity::Blocking => blocking_snapshot_count += 1,
            ModQuarantineDeltaPatchSeverity::Warning => warning_snapshot_count += 1,
            ModQuarantineDeltaPatchSeverity::Info => {}
        }
        if snap.baseline_drifted || snap.payload_tampered || snap.content_tampered {
            tampered_or_drifted_snapshot_count += 1;
        } else {
            verified_digest_snapshot_count += 1;
        }
        if snap.rollback_readiness == ModQuarantineDeltaRollbackReadiness::Ready {
            rollback_ready_snapshot_count += 1;
        }
        if snap.approval_status.is_approved() {
            approved_snapshot_count += 1;
        }

        for entry in &snap.quarantine_entries {
            if !entry.mod_id.is_empty() {
                mods.insert(entry.mod_id.clone());
            }
            if entry.security_violation {
                security_violation_entry_count += 1;
            }
            if entry.before_locked {
                locked_entries_total += 1;
                if !entry.unauthorized_locked_mutation {
                    locked_entries_protected += 1;
                }
            }
        }
        for rule in &snap.blocklist_entries {
            rules.insert(rule.rule_id.clone());
            if rule.scope == ModBlocklistScopeView::ModId && !rule.target_value.is_empty() {
                mods.insert(rule.target_value.clone());
            }
            if rule.security_violation {
                security_violation_entry_count += 1;
            }
        }
        for pr in &snap.protected_rule_deltas {
            rules.insert(pr.rule_id.clone());
            if pr.unauthorized_mutation {
                security_violation_entry_count += 1;
            }
        }
    }

    let mut blocking_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    let mut info_alert_count = 0usize;
    for alert in alerts {
        match alert.severity {
            ModQuarantineDeltaPatchSeverity::Blocking => blocking_alert_count += 1,
            ModQuarantineDeltaPatchSeverity::Warning => warning_alert_count += 1,
            ModQuarantineDeltaPatchSeverity::Info => info_alert_count += 1,
        }
    }

    let health = if blocking_snapshot_count > 0 || blocking_alert_count > 0 {
        ModQuarantineDeltaPatchHealthStatus::Blocking
    } else if warning_snapshot_count > 0 || warning_alert_count > 0 {
        ModQuarantineDeltaPatchHealthStatus::Warning
    } else {
        ModQuarantineDeltaPatchHealthStatus::Healthy
    };

    let vis = visible_snapshots.len();
    let total_delta_items = total_quarantine_delta_count
        + total_blocklist_delta_count
        + total_protected_rule_delta_count;
    let clean_delta_items = total_delta_items.saturating_sub(security_violation_entry_count);

    ModQuarantineDeltaPatchSummary {
        health,
        total_snapshot_count,
        visible_snapshot_count: vis,
        active_snapshot_seq,
        active_patch_id,
        distinct_workspace_count: workspaces.len(),
        distinct_mod_count: mods.len(),
        distinct_rule_count: rules.len(),
        total_quarantine_delta_count,
        total_blocklist_delta_count,
        total_protected_rule_delta_count,
        blocking_snapshot_count,
        warning_snapshot_count,
        tampered_or_drifted_snapshot_count,
        rollback_ready_snapshot_count,
        security_violation_entry_count,
        quarantined_file_count,
        blocking_alert_count,
        warning_alert_count,
        info_alert_count,
        security_gate_compliance_bps: ratio_bps(
            clean_delta_items,
            total_delta_items,
            MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        approval_pass_rate_bps: ratio_bps(
            approved_snapshot_count,
            vis,
            MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        rollback_readiness_bps: ratio_bps(
            rollback_ready_snapshot_count,
            vis,
            MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        digest_verified_bps: ratio_bps(
            verified_digest_snapshot_count,
            vis,
            MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        high_risk_exposure_bps: ratio_bps(security_violation_entry_count, total_delta_items, 0),
        locked_entry_protection_bps: ratio_bps(
            locked_entries_protected,
            locked_entries_total,
            MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
    }
}

fn sort_snapshot_rows(
    rows: &mut [ModQuarantineDeltaPatchSnapshotRow],
    order: ModQuarantineDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModQuarantineDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModQuarantineDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModQuarantineDeltaPatchSortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModQuarantineDeltaPatchSortOrder::DeltaCountDesc => {
            let ac = a.quarantine_entries.len()
                + a.blocklist_entries.len()
                + a.protected_rule_deltas.len();
            let bc = b.quarantine_entries.len()
                + b.blocklist_entries.len()
                + b.protected_rule_deltas.len();
            bc.cmp(&ac)
                .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
        }
        ModQuarantineDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
    });
}

fn sort_quarantine_entry_rows(
    rows: &mut [ModQuarantineDeltaEntryRow],
    order: ModQuarantineDeltaEntrySortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModQuarantineDeltaEntrySortOrder::EntryIdAsc => a
            .entry_id
            .cmp(&b.entry_id)
            .then_with(|| a.op.rank().cmp(&b.op.rank())),
        ModQuarantineDeltaEntrySortOrder::ModIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModQuarantineDeltaEntrySortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| {
                b.quarantine_severity
                    .rank()
                    .cmp(&a.quarantine_severity.rank())
            })
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModQuarantineDeltaEntrySortOrder::StatusAsc => a
            .effective_status
            .rank()
            .cmp(&b.effective_status.rank())
            .then_with(|| a.entry_id.cmp(&b.entry_id)),
        ModQuarantineDeltaEntrySortOrder::OpKindAsc => {
            a.op.rank()
                .cmp(&b.op.rank())
                .then_with(|| a.entry_id.cmp(&b.entry_id))
        }
    });
}

fn sort_alerts(alerts: &mut [ModQuarantineDeltaPatchAlert]) {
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
    row: &ModQuarantineDeltaPatchSnapshotRow,
    target: ModQuarantineDeltaPatchSeverity,
) -> usize {
    let q_c = row
        .quarantine_entries
        .iter()
        .filter(|e| e.severity == target)
        .count();
    let b_c = row
        .blocklist_entries
        .iter()
        .filter(|r| r.severity == target)
        .count();
    let p_c = row
        .protected_rule_deltas
        .iter()
        .filter(|p| p.severity == target)
        .count();
    let f_c = row.findings.iter().filter(|f| f.severity == target).count();
    let extra = if target == ModQuarantineDeltaPatchSeverity::Blocking {
        usize::from(row.baseline_drifted)
            + usize::from(row.payload_tampered)
            + usize::from(row.content_tampered)
            + usize::from(row.revision_regressed)
            + usize::from(row.policy_epoch_regressed)
    } else {
        0
    };
    q_c + b_c + p_c + f_c + extra
}

const fn classify_risk_transition(
    before_blocking: usize,
    after_blocking: usize,
    before_warning: usize,
    after_warning: usize,
) -> ModQuarantineDeltaRiskTransitionKind {
    if before_blocking == 0 && after_blocking > 0 {
        ModQuarantineDeltaRiskTransitionKind::NewBlocking
    } else if before_blocking > 0 && after_blocking == 0 {
        ModQuarantineDeltaRiskTransitionKind::BlockingCleared
    } else if after_blocking > before_blocking {
        ModQuarantineDeltaRiskTransitionKind::BlockingIncreased
    } else if after_blocking < before_blocking {
        ModQuarantineDeltaRiskTransitionKind::BlockingReduced
    } else if after_warning > before_warning {
        ModQuarantineDeltaRiskTransitionKind::WarningIncreased
    } else if after_warning < before_warning {
        ModQuarantineDeltaRiskTransitionKind::WarningReduced
    } else {
        ModQuarantineDeltaRiskTransitionKind::Unchanged
    }
}

const fn max_severity(
    a: ModQuarantineDeltaPatchSeverity,
    b: ModQuarantineDeltaPatchSeverity,
) -> ModQuarantineDeltaPatchSeverity {
    if a.rank() >= b.rank() { a } else { b }
}

const fn ratio_bps(num: usize, den: usize, empty_default: u32) -> u32 {
    if den == 0 {
        return empty_default;
    }
    let scaled = (num as u128) * (MOD_QUARANTINE_DELTA_PATCH_PANEL_BPS_SCALE as u128);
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
    parsed: &ModQuarantineDeltaPatchPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if parsed.schema_version != MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported schema_version {} (expected {})",
                parsed.schema_version, MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION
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
    parsed: &ModQuarantineDeltaValidationReport,
    format: &'static str,
) -> Result<(), InspectorError> {
    if parsed.schema_version != MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported validation report schema_version {} (expected {})",
                parsed.schema_version, MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION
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

fn write_i64(h: &mut blake3::Hasher, v: i64) {
    h.update(&v.to_le_bytes());
}

fn write_bool(h: &mut blake3::Hasher, v: bool) {
    h.update(&[u8::from(v)]);
}

fn write_summary_to_hasher(h: &mut blake3::Hasher, s: &ModQuarantineDeltaPatchSummary) {
    h.update(&[s.health.rank()]);
    write_u64(h, s.total_snapshot_count as u64);
    write_u64(h, s.visible_snapshot_count as u64);
    write_bool(h, s.active_snapshot_seq.is_some());
    if let Some(seq) = s.active_snapshot_seq {
        write_u64(h, seq);
    }
    write_opt_str(h, s.active_patch_id.as_deref());
    write_u64(h, s.distinct_workspace_count as u64);
    write_u64(h, s.distinct_mod_count as u64);
    write_u64(h, s.distinct_rule_count as u64);
    write_u64(h, s.total_quarantine_delta_count as u64);
    write_u64(h, s.total_blocklist_delta_count as u64);
    write_u64(h, s.total_protected_rule_delta_count as u64);
    write_u64(h, s.blocking_snapshot_count as u64);
    write_u64(h, s.warning_snapshot_count as u64);
    write_u64(h, s.tampered_or_drifted_snapshot_count as u64);
    write_u64(h, s.rollback_ready_snapshot_count as u64);
    write_u64(h, s.security_violation_entry_count as u64);
    write_u64(h, s.quarantined_file_count as u64);
    write_u64(h, s.blocking_alert_count as u64);
    write_u64(h, s.warning_alert_count as u64);
    write_u64(h, s.info_alert_count as u64);
    write_u32(h, s.security_gate_compliance_bps);
    write_u32(h, s.approval_pass_rate_bps);
    write_u32(h, s.rollback_readiness_bps);
    write_u32(h, s.digest_verified_bps);
    write_u32(h, s.high_risk_exposure_bps);
    write_u32(h, s.locked_entry_protection_bps);
}

fn write_alerts_to_hasher(h: &mut blake3::Hasher, alerts: &[ModQuarantineDeltaPatchAlert]) {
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

fn compute_version_diff_digest(diff: &ModQuarantineDeltaPatchVersionDiff) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, MOD_QUARANTINE_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    write_u64(&mut h, diff.before_seq);
    write_u64(&mut h, diff.after_seq);
    write_str(&mut h, &diff.before_patch_id);
    write_str(&mut h, &diff.after_patch_id);
    write_bool(&mut h, diff.workspace_changed);
    write_i64(&mut h, diff.revision_delta);
    write_i64(&mut h, diff.policy_epoch_delta);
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

    write_u64(&mut h, diff.quarantine_entry_diffs.len() as u64);
    for ed in &diff.quarantine_entry_diffs {
        write_str(&mut h, &ed.entry_id);
        write_str(&mut h, &ed.mod_id);
        write_str(&mut h, ed.diff_kind.as_str());
        write_opt_str(
            &mut h,
            ed.before_op.map(ModQuarantineDeltaOpKindView::as_str),
        );
        write_opt_str(
            &mut h,
            ed.after_op.map(ModQuarantineDeltaOpKindView::as_str),
        );
        write_opt_str(
            &mut h,
            ed.before_status.map(ModQuarantineStatusView::as_str),
        );
        write_opt_str(&mut h, ed.after_status.map(ModQuarantineStatusView::as_str));
        write_opt_str(
            &mut h,
            ed.before_severity
                .map(ModQuarantineDeltaPatchSeverity::as_str),
        );
        write_opt_str(
            &mut h,
            ed.after_severity
                .map(ModQuarantineDeltaPatchSeverity::as_str),
        );
    }

    write_u64(&mut h, diff.blocklist_entry_diffs.len() as u64);
    for bd in &diff.blocklist_entry_diffs {
        write_str(&mut h, &bd.rule_id);
        write_str(&mut h, bd.diff_kind.as_str());
        write_opt_str(
            &mut h,
            bd.before_op.map(ModQuarantineDeltaOpKindView::as_str),
        );
        write_opt_str(
            &mut h,
            bd.after_op.map(ModQuarantineDeltaOpKindView::as_str),
        );
        write_opt_str(
            &mut h,
            bd.before_enforcement
                .map(ModBlocklistEnforcementView::as_str),
        );
        write_opt_str(
            &mut h,
            bd.after_enforcement
                .map(ModBlocklistEnforcementView::as_str),
        );
        write_opt_str(
            &mut h,
            bd.before_severity
                .map(ModQuarantineDeltaPatchSeverity::as_str),
        );
        write_opt_str(
            &mut h,
            bd.after_severity
                .map(ModQuarantineDeltaPatchSeverity::as_str),
        );
    }

    hex_encode_32(*h.finalize().as_bytes())
}

fn compute_validation_report_digest(report: &ModQuarantineDeltaValidationReport) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, MOD_QUARANTINE_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
    write_u32(&mut h, report.schema_version);
    h.update(&[report.health.rank()]);
    write_bool(&mut h, report.passed);
    write_summary_to_hasher(&mut h, &report.summary);
    write_alerts_to_hasher(&mut h, &report.alerts);
    write_str(&mut h, &report.panel_state_hash_blake3_hex);
    hex_encode_32(*h.finalize().as_bytes())
}

fn compute_panel_state_hash(snap: &ModQuarantineDeltaPatchPanelSnapshot) -> String {
    let mut h = blake3::Hasher::new();
    write_str(&mut h, MOD_QUARANTINE_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
    write_u32(&mut h, snap.schema_version);
    write_summary_to_hasher(&mut h, &snap.summary);

    // Filter state
    write_opt_str(&mut h, snap.filter.mod_id_query.as_deref());
    write_opt_str(&mut h, snap.filter.entry_id_query.as_deref());
    write_opt_str(&mut h, snap.filter.rule_id_query.as_deref());
    write_opt_str(&mut h, snap.filter.patch_id_query.as_deref());
    write_opt_str(&mut h, snap.filter.workspace_id_query.as_deref());
    write_u64(&mut h, snap.filter.statuses.len() as u64);
    for st in &snap.filter.statuses {
        h.update(&[st.rank()]);
    }
    write_u64(&mut h, snap.filter.quarantine_severities.len() as u64);
    for sev in &snap.filter.quarantine_severities {
        h.update(&[sev.rank()]);
    }
    write_u64(&mut h, snap.filter.reason_kinds.len() as u64);
    for rk in &snap.filter.reason_kinds {
        h.update(&[rk.rank()]);
    }
    write_u64(&mut h, snap.filter.ops.len() as u64);
    for op in &snap.filter.ops {
        h.update(&[op.rank()]);
    }
    write_u64(&mut h, snap.filter.blocklist_scopes.len() as u64);
    for sc in &snap.filter.blocklist_scopes {
        h.update(&[sc.rank()]);
    }
    write_u64(&mut h, snap.filter.blocklist_enforcements.len() as u64);
    for enf in &snap.filter.blocklist_enforcements {
        h.update(&[enf.rank()]);
    }
    write_opt_str(
        &mut h,
        snap.filter
            .min_severity
            .map(ModQuarantineDeltaPatchSeverity::as_str),
    );
    write_bool(&mut h, snap.filter.blocking_only);
    write_bool(&mut h, snap.filter.security_violation_only);
    write_bool(&mut h, snap.filter.tampered_or_drifted_only);
    write_str(&mut h, snap.filter.snapshot_sort.as_str());
    write_str(&mut h, snap.filter.entry_sort.as_str());

    // Snapshots
    write_u64(&mut h, snap.snapshots.len() as u64);
    for row in &snap.snapshots {
        write_u32(&mut h, row.schema_version);
        write_u64(&mut h, row.snapshot_seq);
        write_str(&mut h, &row.workspace_id);
        write_str(&mut h, &row.patch_id);
        write_bool(&mut h, row.is_active);
        write_u64(&mut h, row.base_revision);
        write_u64(&mut h, row.target_revision);
        write_u64(&mut h, row.base_policy_epoch);
        write_u64(&mut h, row.target_policy_epoch);
        write_str(&mut h, &row.base_snapshot_blake3_hex);
        write_str(&mut h, &row.target_snapshot_blake3_hex);
        write_opt_str(&mut h, row.previous_snapshot_blake3_hex.as_deref());
        write_str(&mut h, &row.author);
        write_str(&mut h, &row.reason);
        write_str(&mut h, &row.payload_blake3_hex);
        write_str(&mut h, &row.content_blake3_hex);
        write_bool(&mut h, row.baseline_drifted);
        write_bool(&mut h, row.payload_tampered);
        write_bool(&mut h, row.content_tampered);
        write_bool(&mut h, row.revision_regressed);
        write_bool(&mut h, row.policy_epoch_regressed);
        h.update(&[
            row.audit_status.rank(),
            row.approval_status.rank(),
            row.rollback_readiness.rank(),
            row.severity.rank(),
        ]);
        write_opt_str(&mut h, row.rollback_digest_blake3_hex.as_deref());

        write_u64(&mut h, row.quarantine_entries.len() as u64);
        for e in &row.quarantine_entries {
            write_str(&mut h, &e.entry_id);
            write_str(&mut h, &e.mod_id);
            h.update(&[
                e.op.rank(),
                e.effective_status.rank(),
                e.quarantine_severity.rank(),
                e.reason_kind.rank(),
                e.severity.rank(),
            ]);
            write_str(&mut h, &e.reason_detail);
            write_str(&mut h, &e.reported_by);
            write_bool(&mut h, e.before_locked);
            write_bool(&mut h, e.after_locked);
            write_bool(&mut h, e.core_mod_affected);
            write_bool(&mut h, e.unauthorized_locked_mutation);
            write_bool(&mut h, e.illegal_status_regression);
            write_bool(&mut h, e.security_violation);
            write_u64(&mut h, e.affected_versions.len() as u64);
            for v in &e.affected_versions {
                write_str(&mut h, v);
            }
        }

        write_u64(&mut h, row.blocklist_entries.len() as u64);
        for r in &row.blocklist_entries {
            write_str(&mut h, &r.rule_id);
            h.update(&[
                r.op.rank(),
                r.scope.rank(),
                r.effective_enforcement.rank(),
                r.severity.rank(),
            ]);
            write_str(&mut h, &r.target_value);
            write_bool(&mut h, r.before_permanent);
            write_bool(&mut h, r.after_permanent);
            write_bool(&mut h, r.protected_rule);
            write_bool(&mut h, r.core_mod_affected);
            write_bool(&mut h, r.unauthorized_permanent_relaxation);
            write_bool(&mut h, r.security_violation);
        }

        write_u64(&mut h, row.protected_rule_deltas.len() as u64);
        for pr in &row.protected_rule_deltas {
            write_str(&mut h, &pr.rule_id);
            h.update(&[pr.op.rank(), pr.severity.rank()]);
            write_bool(&mut h, pr.unauthorized_mutation);
        }

        write_u64(&mut h, row.findings.len() as u64);
        for f in &row.findings {
            write_str(&mut h, &f.code);
            h.update(&[f.severity.rank()]);
            write_str(&mut h, &f.target_key);
            write_str(&mut h, &f.detail);
        }

        write_u64(&mut h, row.approval_notes.len() as u64);
        for (k, v) in &row.approval_notes {
            write_str(&mut h, k);
            write_str(&mut h, v);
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
    use unbound_engine_assets::mod_manifest::ModId;
    use unbound_engine_assets::mod_quarantine_delta_patch::plan_mod_quarantine_delta_with_rollback;

    fn hex64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn sample_quarantine_entry(
        entry_id: &str,
        mod_id: &str,
        status: ModQuarantineStatusView,
        severity: ModQuarantineSeverityView,
        locked: bool,
    ) -> ModQuarantineEntryInput {
        ModQuarantineEntryInput {
            entry_id: entry_id.to_owned(),
            mod_id: mod_id.to_owned(),
            affected_versions: BTreeSet::from([String::from("1.0.0")]),
            status,
            severity,
            reason_kind: ModQuarantineReasonKindView::SandboxViolation,
            reason_detail: String::from("unauthorized host read"),
            reported_by: String::from("sec-bot"),
            locked,
            tags: BTreeSet::from([String::from("sandbox")]),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn unit_filter_sort_and_validation_report_roundtrip() {
        let snap = ModQuarantineDeltaPatchSnapshotInput {
            schema_version: MOD_QUARANTINE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            snapshot_seq: 1,
            workspace_id: String::from("prod-eu"),
            patch_id: String::from("qpatch-001"),
            base_revision: 10,
            target_revision: 11,
            base_policy_epoch: 2,
            target_policy_epoch: 2,
            base_snapshot_blake3_hex: hex64('1'),
            target_snapshot_blake3_hex: hex64('2'),
            expected_base_snapshot_blake3_hex: Some(hex64('1')),
            previous_snapshot_blake3_hex: None,
            author: String::from("ops"),
            reason: String::from("quarantine suspicious plugin"),
            quarantine_deltas: vec![
                ModQuarantineEntryDeltaInput {
                    entry_id: String::from("q-002"),
                    op: ModQuarantineDeltaOpKindView::Add,
                    before: None,
                    after: Some(sample_quarantine_entry(
                        "q-002",
                        "mod.telemetry",
                        ModQuarantineStatusView::Active,
                        ModQuarantineSeverityView::High,
                        false,
                    )),
                },
                ModQuarantineEntryDeltaInput {
                    entry_id: String::from("q-001"),
                    op: ModQuarantineDeltaOpKindView::Add,
                    before: None,
                    after: Some(sample_quarantine_entry(
                        "q-001",
                        "mod.hud",
                        ModQuarantineStatusView::UnderReview,
                        ModQuarantineSeverityView::Low,
                        false,
                    )),
                },
            ],
            blocklist_deltas: Vec::new(),
            protected_rule_deltas: Vec::new(),
            preflight_audit: ModQuarantinePreflightAuditInput::default(),
            approval_notes: BTreeMap::new(),
            tags: BTreeSet::from([String::from("audit")]),
            metadata: BTreeMap::new(),
            payload_blake3_hex: hex64('3'),
            content_blake3_hex: hex64('4'),
            expected_payload_blake3_hex: Some(hex64('3')),
            expected_content_blake3_hex: Some(hex64('4')),
        };

        let mut panel =
            ModQuarantineDeltaPatchPanel::from_input(&ModQuarantineDeltaPatchPanelInput {
                active_snapshot_seq: Some(1),
                snapshots: vec![snap],
                protected_core_mods: BTreeSet::new(),
                protected_rule_ids: BTreeSet::new(),
                recovery: None,
                max_history_retention: None,
                max_quarantine_retention: None,
                compare_before_seq: None,
                compare_after_seq: None,
            });

        let full = panel.snapshot();
        assert_eq!(
            full.summary.health,
            ModQuarantineDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(full.snapshots[0].quarantine_entries[0].entry_id, "q-001");
        assert!(full.verify_state_hash());

        panel.set_filter(ModQuarantineDeltaPatchFilter {
            mod_id_query: Some(String::from("telemetry")),
            statuses: BTreeSet::from([ModQuarantineStatusView::Active]),
            ..ModQuarantineDeltaPatchFilter::new()
        });
        let filtered = panel.snapshot();
        assert_eq!(filtered.snapshots.len(), 1);
        assert_eq!(filtered.snapshots[0].quarantine_entries.len(), 1);
        assert_eq!(
            filtered.snapshots[0].quarantine_entries[0].mod_id,
            "mod.telemetry"
        );
        assert!(filtered.verify_state_hash());

        let report = filtered.export_validation_report();
        assert!(report.passed);
        assert!(report.verify_digest());
        let ron = report.to_canonical_ron().expect("report ron");
        assert_eq!(
            ModQuarantineDeltaValidationReport::from_ron_str(&ron).expect("report roundtrip"),
            report
        );
        let tampered = ron.replace("passed: true", "passed: false");
        assert!(ModQuarantineDeltaValidationReport::from_ron_str(&tampered).is_err());
    }

    #[test]
    fn unit_assets_simulation_apply_and_rollback_zero_side_effects() {
        let base = ModQuarantineSnapshot::builder("ws-sim", 1)
            .build()
            .expect("base snapshot");
        let entry = ModQuarantineEntry::new(
            "q-sim-1",
            ModId::parse("mod.suspect").expect("mod id"),
            ModQuarantineSeverity::High,
            ModQuarantineReasonKind::SandboxViolation,
            "attempted escape",
            "sec-engine",
        );
        let target = ModQuarantineSnapshot::builder("ws-sim", 2)
            .quarantine_entry(entry)
            .build()
            .expect("target snapshot");

        let (patch, rollback) =
            plan_mod_quarantine_delta_with_rollback(&base, &target).expect("plan with rollback");
        let sim = ModQuarantineDeltaPatchPanel::simulate_apply_and_rollback(
            &base,
            &patch,
            &ModQuarantineDeltaPreflightOptions::default(),
        );
        assert!(sim.apply_succeeded);
        assert!(sim.rollback_succeeded);
        assert!(sim.rollback_roundtrip_matched);
        assert_eq!(sim.predicted_active_quarantine_count, Some(1));
        assert_eq!(sim.diagnostic_error_count, 0);
        // Base snapshot remains untouched
        assert!(base.quarantine_entries.is_empty());

        let diag = diagnose_mod_quarantine_delta_with_options(
            &base,
            &patch,
            &ModQuarantineDeltaPreflightOptions::default(),
        );
        let panel = ModQuarantineDeltaPatchPanel::from_assets_patch(
            1,
            "sim-patch-1",
            &patch,
            Some(&diag),
            Some(&rollback),
            ModQuarantineDeltaApprovalStatusView::Approved,
            BTreeSet::new(),
        );
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            ModQuarantineDeltaPatchHealthStatus::Healthy
        );
        assert!(snap.verify_state_hash());
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn unit_persist_store_readonly_bridge() {
        use unbound_engine_persist::mod_quarantine_delta_patch_store::{
            ModQuarantineDeltaEntryChange, ModQuarantineDeltaEntryRecord,
            ModQuarantineDeltaPatchBuildParams, ModQuarantineDeltaPatchSnapshot,
            ModQuarantineDeltaPatchStore,
        };

        let unique_dir = std::env::temp_dir().join(format!(
            "unbound_inspector_mod_quarantine_panel_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&unique_dir);
        let store = ModQuarantineDeltaPatchStore::open(&unique_dir).expect("open store");

        let rec = ModQuarantineDeltaEntryRecord::new(
            "q-store-1",
            "mod.suspect",
            ModQuarantineDeltaSeverity::High,
            ModQuarantineDeltaReasonKind::CapabilityAbuse,
            "excessive host calls",
            "sec-bot",
        )
        .expect("record");
        let mut q_deltas = BTreeMap::new();
        q_deltas.insert(
            String::from("q-store-1"),
            ModQuarantineDeltaEntryChange {
                entry_id: String::from("q-store-1"),
                kind: PersistModQuarantineDeltaOpKind::Add,
                before: None,
                after: Some(rec),
            },
        );
        let snap1 = ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
            patch_id: String::from("store-patch-001"),
            sequence: 1,
            workspace_id: String::from("prod"),
            base_revision: 1,
            target_revision: 2,
            base_policy_epoch: 1,
            target_policy_epoch: 1,
            base_snapshot_blake3_hex: hex64('1'),
            target_snapshot_blake3_hex: hex64('2'),
            previous_snapshot_blake3_hex: None,
            author: String::from("ops"),
            reason: String::from("initial quarantine"),
            quarantine_deltas: q_deltas,
            blocklist_deltas: BTreeMap::new(),
            protected_rule_deltas: BTreeMap::new(),
            approval_notes: BTreeMap::new(),
        })
        .expect("build snap1");
        store.save_snapshot(&snap1).expect("save snap1");

        let panel = ModQuarantineDeltaPatchPanel::from_persist_store_readonly(
            &store,
            BTreeSet::from([String::from("core.kernel")]),
            BTreeSet::new(),
        )
        .expect("bridge store");
        let projected = panel.snapshot();
        assert_eq!(projected.summary.total_snapshot_count, 1);
        assert_eq!(projected.summary.active_snapshot_seq, Some(1));
        assert_eq!(
            projected.summary.active_patch_id.as_deref(),
            Some("store-patch-001")
        );
        assert!(projected.verify_state_hash());

        // 追加 seq 2 触发核心 Mod 误隔离 + SafeRecover 恢复报告桥接验证
        let rec2 = ModQuarantineDeltaEntryRecord::new(
            "q-store-2",
            "core.kernel",
            ModQuarantineDeltaSeverity::Critical,
            ModQuarantineDeltaReasonKind::SandboxViolation,
            "false positive on core mod",
            "watchdog",
        )
        .expect("rec2");
        let mut q_deltas2 = BTreeMap::new();
        q_deltas2.insert(
            String::from("q-store-2"),
            ModQuarantineDeltaEntryChange {
                entry_id: String::from("q-store-2"),
                kind: PersistModQuarantineDeltaOpKind::Add,
                before: None,
                after: Some(rec2),
            },
        );
        let snap2 = ModQuarantineDeltaPatchSnapshot::build(ModQuarantineDeltaPatchBuildParams {
            patch_id: String::from("store-patch-002"),
            sequence: 2,
            workspace_id: String::from("prod"),
            base_revision: 2,
            target_revision: 3,
            base_policy_epoch: 1,
            target_policy_epoch: 1,
            base_snapshot_blake3_hex: hex64('2'),
            target_snapshot_blake3_hex: hex64('3'),
            previous_snapshot_blake3_hex: Some(snap1.content_blake3_hex.clone()),
            author: String::from("ops"),
            reason: String::from("seq2 core quarantine"),
            quarantine_deltas: q_deltas2,
            blocklist_deltas: BTreeMap::new(),
            protected_rule_deltas: BTreeMap::new(),
            approval_notes: BTreeMap::new(),
        })
        .expect("build snap2");
        store.save_snapshot(&snap2).expect("save snap2");

        let recovery = ModQuarantineDeltaPatchRecoveryReport {
            removed_temp_files: vec![String::from("active.tmp")],
            cleaned_backups: Vec::new(),
            quarantined_files: vec![
                unbound_engine_persist::mod_quarantine_delta_patch_store::ModQuarantineDeltaPatchQuarantineRecord {
                    original_path: String::from("store\\active.ron"),
                    quarantined_path: String::from("store\\quarantine\\active.corrupt"),
                    reason: String::from("checksum mismatch"),
                },
            ],
            pruned_quarantine_files: Vec::new(),
            restored_from: Some(ModQuarantineDeltaPatchRecoverySource::Backup),
            active_sequence: Some(2),
        };
        let panel2 = ModQuarantineDeltaPatchPanel::from_persist_store_with_recovery_readonly(
            &store,
            Some(&recovery),
            BTreeSet::from([String::from("core.kernel")]),
            BTreeSet::new(),
        )
        .expect("bridge store with recovery");
        let projected2 = panel2.snapshot();
        assert_eq!(projected2.summary.total_snapshot_count, 2);
        assert_eq!(projected2.summary.active_snapshot_seq, Some(2));
        assert_eq!(
            projected2.summary.health,
            ModQuarantineDeltaPatchHealthStatus::Blocking
        );
        assert!(
            projected2.alerts.iter().any(|a| {
                a.kind == ModQuarantineDeltaPatchAlertKind::CoreModAccidentalQuarantine
            })
        );
        assert!(
            projected2
                .alerts
                .iter()
                .any(|a| { a.kind == ModQuarantineDeltaPatchAlertKind::SafeRecoverFallback })
        );
        let diff = projected2
            .version_diff
            .as_ref()
            .expect("auto diff between seq 1 and seq 2");
        assert_eq!(diff.before_seq, 1);
        assert_eq!(diff.after_seq, 2);
        assert!(diff.has_risk_regression());
        assert!(projected2.verify_state_hash());

        let _ = std::fs::remove_dir_all(&unique_dir);
    }
}
