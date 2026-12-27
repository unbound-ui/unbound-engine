//! Mod 清单锁文件增量补丁无头检查面板（Spec #293）。
//!
//! 为 `unbound_engine_assets::mod_manifest_lockfile_delta_patch` 与
//! `unbound_engine_persist::mod_manifest_lockfile_delta_patch_store` 提供零 UI 依赖的
//! 无头只读检查模型、多维过滤与排序、受保护/固定锁条目门控审计、零副作用应用与回滚演练
//! （`simulate_apply_and_rollback`）、跨序列版本差异分析、域分离 BLAKE3 篡改检测，
//! 以及确定性 LF RON / JSON（含 `*_into` 缓冲复用）导入导出能力。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::mod_manifest_lockfile_delta_patch::{
    ModLockfileSignatureStatus, ModLockfileSourceKind, ModManifestLockLevel,
    ModManifestLockfileDeltaDiagnosticCode, ModManifestLockfileDeltaDiagnosticSeverity,
    ModManifestLockfileDeltaOpKind, ModManifestLockfileDeltaPatch,
    ModManifestLockfileDeltaPreflightOptions, ModManifestLockfileEntry,
    ModManifestLockfileSnapshot, apply_mod_manifest_lockfile_delta_cloned_with_options,
    apply_mod_manifest_lockfile_delta_rollback_cloned, build_mod_manifest_lockfile_rollback_plan,
    diagnose_mod_manifest_lockfile_delta_with_options,
};
#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::mod_manifest_lockfile_delta_patch_store::{
    ModManifestLockfileDeltaAuditFinding as PersistAuditFinding,
    ModManifestLockfileDeltaAuditSeverity as PersistAuditSeverity,
    ModManifestLockfileDeltaEntryChange as PersistEntryChange,
    ModManifestLockfileDeltaEntryRecord as PersistEntryRecord,
    ModManifestLockfileDeltaLockLevel as PersistLockLevel,
    ModManifestLockfileDeltaOpKind as PersistOpKind,
    ModManifestLockfileDeltaPatchRecoveryReport as PersistRecoveryReport,
    ModManifestLockfileDeltaPatchRecoverySource as PersistRecoverySource,
    ModManifestLockfileDeltaPatchSnapshot as PersistPatchSnapshot,
    ModManifestLockfileDeltaPatchStore as PersistPatchStore,
    ModManifestLockfileDeltaPreflightAudit as PersistPreflightAudit,
    ModManifestLockfileDeltaPreflightVerdict as PersistPreflightVerdict,
    ModManifestLockfileDeltaProtectedModOpKind as PersistProtectedModOpKind,
    ModManifestLockfileDeltaSignatureStatus as PersistSignatureStatus,
    ModManifestLockfileDeltaSourceKind as PersistSourceKind,
};

use crate::error::InspectorError;

/// Mod 清单锁文件增量补丁无头检查面板 Schema 版本。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 面板状态快照域分离 BLAKE3 摘要域标签。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine-inspector:mod-manifest-lockfile-delta-patch-panel:v1";

/// 跨版本差异对象域分离 BLAKE3 摘要域标签。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine-inspector:mod-manifest-lockfile-delta-patch-diff:v1";

/// 验证报告域分离 BLAKE3 摘要域标签。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &str =
    "unbound-engine-inspector:mod-manifest-lockfile-delta-patch-report:v1";

/// 整数基点缩放常数（`10_000 = 100.00%`），杜绝浮点不确定性。
pub const MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

const MIN_APPROVAL_TOKEN_LEN: usize = 8;
const MAX_APPROVAL_TOKEN_LEN: usize = 128;

// ============================================================================
// Decoupled View Enums
// ============================================================================

/// 锁定级别视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockLevelView {
    Advisory,
    Standard,
    Pinned,
    Protected,
}

impl ModManifestLockLevelView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Advisory => "Advisory",
            Self::Standard => "Standard",
            Self::Pinned => "Pinned",
            Self::Protected => "Protected",
        }
    }

    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Advisory => 1,
            Self::Standard => 2,
            Self::Pinned => 3,
            Self::Protected => 4,
        }
    }

    #[must_use]
    pub const fn is_protected_or_pinned(self) -> bool {
        matches!(self, Self::Pinned | Self::Protected)
    }
}

impl From<ModManifestLockLevel> for ModManifestLockLevelView {
    fn from(value: ModManifestLockLevel) -> Self {
        match value {
            ModManifestLockLevel::Advisory => Self::Advisory,
            ModManifestLockLevel::Standard => Self::Standard,
            ModManifestLockLevel::Pinned => Self::Pinned,
            ModManifestLockLevel::Protected => Self::Protected,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistLockLevel> for ModManifestLockLevelView {
    fn from(value: PersistLockLevel) -> Self {
        match value {
            PersistLockLevel::Advisory => Self::Advisory,
            PersistLockLevel::Standard => Self::Standard,
            PersistLockLevel::Pinned => Self::Pinned,
            PersistLockLevel::Protected => Self::Protected,
        }
    }
}

/// 锁文件来源类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockfileSourceKindView {
    OfficialRegistry,
    SignedArchive,
    LocalWorkspace,
    MirrorRegistry,
}

impl ModLockfileSourceKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialRegistry => "OfficialRegistry",
            Self::SignedArchive => "SignedArchive",
            Self::LocalWorkspace => "LocalWorkspace",
            Self::MirrorRegistry => "MirrorRegistry",
        }
    }
}

impl From<ModLockfileSourceKind> for ModLockfileSourceKindView {
    fn from(value: ModLockfileSourceKind) -> Self {
        match value {
            ModLockfileSourceKind::OfficialRegistry => Self::OfficialRegistry,
            ModLockfileSourceKind::SignedArchive => Self::SignedArchive,
            ModLockfileSourceKind::LocalWorkspace => Self::LocalWorkspace,
            ModLockfileSourceKind::MirrorRegistry => Self::MirrorRegistry,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistSourceKind> for ModLockfileSourceKindView {
    fn from(value: PersistSourceKind) -> Self {
        match value {
            PersistSourceKind::OfficialRegistry => Self::OfficialRegistry,
            PersistSourceKind::SignedArchive => Self::SignedArchive,
            PersistSourceKind::LocalWorkspace => Self::LocalWorkspace,
            PersistSourceKind::MirrorRegistry => Self::MirrorRegistry,
        }
    }
}

/// 锁文件签名状态视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockfileSignatureStatusView {
    Unsigned,
    TrustedSignature,
    PinnedKeySignature,
    Revoked,
}

impl ModLockfileSignatureStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "Unsigned",
            Self::TrustedSignature => "TrustedSignature",
            Self::PinnedKeySignature => "PinnedKeySignature",
            Self::Revoked => "Revoked",
        }
    }

    #[must_use]
    pub const fn is_signed(self) -> bool {
        matches!(self, Self::TrustedSignature | Self::PinnedKeySignature)
    }

    #[must_use]
    pub const fn trust_rank(self) -> u8 {
        match self {
            Self::Revoked => 0,
            Self::Unsigned => 1,
            Self::TrustedSignature => 2,
            Self::PinnedKeySignature => 3,
        }
    }
}

impl From<ModLockfileSignatureStatus> for ModLockfileSignatureStatusView {
    fn from(value: ModLockfileSignatureStatus) -> Self {
        match value {
            ModLockfileSignatureStatus::Unsigned => Self::Unsigned,
            ModLockfileSignatureStatus::TrustedSignature => Self::TrustedSignature,
            ModLockfileSignatureStatus::PinnedKeySignature => Self::PinnedKeySignature,
            ModLockfileSignatureStatus::Revoked => Self::Revoked,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistSignatureStatus> for ModLockfileSignatureStatusView {
    fn from(value: PersistSignatureStatus) -> Self {
        match value {
            PersistSignatureStatus::Unsigned => Self::Unsigned,
            PersistSignatureStatus::TrustedSignature => Self::TrustedSignature,
            PersistSignatureStatus::PinnedKeySignature => Self::PinnedKeySignature,
            PersistSignatureStatus::Revoked => Self::Revoked,
        }
    }
}

/// 锁条目增量操作类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaOpKindView {
    Add,
    Update,
    Remove,
}

impl ModManifestLockfileDeltaOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }
}

impl From<ModManifestLockfileDeltaOpKind> for ModManifestLockfileDeltaOpKindView {
    fn from(value: ModManifestLockfileDeltaOpKind) -> Self {
        match value {
            ModManifestLockfileDeltaOpKind::Add => Self::Add,
            ModManifestLockfileDeltaOpKind::Update => Self::Update,
            ModManifestLockfileDeltaOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistOpKind> for ModManifestLockfileDeltaOpKindView {
    fn from(value: PersistOpKind) -> Self {
        match value {
            PersistOpKind::Add => Self::Add,
            PersistOpKind::Update => Self::Update,
            PersistOpKind::Remove => Self::Remove,
        }
    }
}

/// 受保护 Mod 集合增量操作类型视图枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModLockfileProtectedModOpKindView {
    Add,
    Remove,
}

impl ModLockfileProtectedModOpKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectedModOpKind> for ModLockfileProtectedModOpKindView {
    fn from(value: PersistProtectedModOpKind) -> Self {
        match value {
            PersistProtectedModOpKind::Add => Self::Add,
            PersistProtectedModOpKind::Remove => Self::Remove,
        }
    }
}

/// 预检审计状态视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaAuditStatusView {
    Approved,
    Warning,
    Blocked,
}

impl ModManifestLockfileDeltaAuditStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }

    #[must_use]
    pub const fn risk_rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::Warning => 1,
            Self::Blocked => 2,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistPreflightVerdict> for ModManifestLockfileDeltaAuditStatusView {
    fn from(value: PersistPreflightVerdict) -> Self {
        match value {
            PersistPreflightVerdict::Approved => Self::Approved,
            PersistPreflightVerdict::Warning => Self::Warning,
            PersistPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

/// 受保护/固定条目审批门控状态视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaApprovalStatusView {
    NotRequired,
    PendingApproval,
    Approved,
    Denied,
}

impl ModManifestLockfileDeltaApprovalStatusView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "NotRequired",
            Self::PendingApproval => "PendingApproval",
            Self::Approved => "Approved",
            Self::Denied => "Denied",
        }
    }
}

/// 回滚就绪状态评估。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaRollbackReadiness {
    Ready,
    RequiresApproval,
    Degraded,
    Unavailable,
}

impl ModManifestLockfileDeltaRollbackReadiness {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::RequiresApproval => "RequiresApproval",
            Self::Degraded => "Degraded",
            Self::Unavailable => "Unavailable",
        }
    }
}

/// 面板统一严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchSeverity {
    Info,
    Warning,
    Critical,
}

impl ModManifestLockfileDeltaPatchSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistAuditSeverity> for ModManifestLockfileDeltaPatchSeverity {
    fn from(value: PersistAuditSeverity) -> Self {
        match value {
            PersistAuditSeverity::Info => Self::Info,
            PersistAuditSeverity::Warning => Self::Warning,
            PersistAuditSeverity::Blocked => Self::Critical,
        }
    }
}

impl From<ModManifestLockfileDeltaDiagnosticSeverity> for ModManifestLockfileDeltaPatchSeverity {
    fn from(value: ModManifestLockfileDeltaDiagnosticSeverity) -> Self {
        match value {
            ModManifestLockfileDeltaDiagnosticSeverity::Info => Self::Info,
            ModManifestLockfileDeltaDiagnosticSeverity::Warning => Self::Warning,
            ModManifestLockfileDeltaDiagnosticSeverity::Error => Self::Critical,
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchHealthStatus {
    Healthy,
    Warning,
    Critical,
}

impl ModManifestLockfileDeltaPatchHealthStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

/// 面板告警分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchAlertKind {
    TamperedDigest,
    ProtectedEntryDowngrade,
    ProtectedEntryRemoval,
    ProtectedModSetRemoval,
    RevokedSignatureDetected,
    UnsignedProtectedEntry,
    EngineVersionChanged,
    BlockedAuditFinding,
    QuarantinedCorruptFile,
    RecoveryRestoredFromFallback,
    MissingActiveSnapshot,
    SequenceGapDetected,
    RollbackUnavailable,
}

impl ModManifestLockfileDeltaPatchAlertKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TamperedDigest => "TamperedDigest",
            Self::ProtectedEntryDowngrade => "ProtectedEntryDowngrade",
            Self::ProtectedEntryRemoval => "ProtectedEntryRemoval",
            Self::ProtectedModSetRemoval => "ProtectedModSetRemoval",
            Self::RevokedSignatureDetected => "RevokedSignatureDetected",
            Self::UnsignedProtectedEntry => "UnsignedProtectedEntry",
            Self::EngineVersionChanged => "EngineVersionChanged",
            Self::BlockedAuditFinding => "BlockedAuditFinding",
            Self::QuarantinedCorruptFile => "QuarantinedCorruptFile",
            Self::RecoveryRestoredFromFallback => "RecoveryRestoredFromFallback",
            Self::MissingActiveSnapshot => "MissingActiveSnapshot",
            Self::SequenceGapDetected => "SequenceGapDetected",
            Self::RollbackUnavailable => "RollbackUnavailable",
        }
    }
}

/// 持久化恢复来源视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchRecoverySourceView {
    Active,
    Backup,
    History,
}

impl ModManifestLockfileDeltaPatchRecoverySourceView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Backup => "Backup",
            Self::History => "History",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistRecoverySource> for ModManifestLockfileDeltaPatchRecoverySourceView {
    fn from(value: PersistRecoverySource) -> Self {
        match value {
            PersistRecoverySource::Active => Self::Active,
            PersistRecoverySource::Backup => Self::Backup,
            PersistRecoverySource::History => Self::History,
        }
    }
}

/// 跨版本差异条目变更类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchDiffKindView {
    Added,
    Removed,
    Modified,
}

impl ModManifestLockfileDeltaPatchDiffKindView {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 跨版本安全风险跃迁类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaRiskTransitionKind {
    LockLevelDowngraded,
    LockLevelUpgraded,
    ProtectedEntryRemoved,
    ProtectedModUnprotected,
    SignatureRevoked,
    SignatureDowngraded,
    EngineVersionShifted,
}

impl ModManifestLockfileDeltaRiskTransitionKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LockLevelDowngraded => "LockLevelDowngraded",
            Self::LockLevelUpgraded => "LockLevelUpgraded",
            Self::ProtectedEntryRemoved => "ProtectedEntryRemoved",
            Self::ProtectedModUnprotected => "ProtectedModUnprotected",
            Self::SignatureRevoked => "SignatureRevoked",
            Self::SignatureDowngraded => "SignatureDowngraded",
            Self::EngineVersionShifted => "EngineVersionShifted",
        }
    }
}

/// 补丁快照排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaPatchSortOrder {
    #[default]
    SequenceDesc,
    SequenceAsc,
    PatchIdAsc,
    RiskDesc,
    ChangeCountDesc,
}

/// 锁条目变更行排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum ModManifestLockfileDeltaEntrySortOrder {
    #[default]
    ModIdAsc,
    LockLevelDesc,
    OpKindAsc,
    LoadOrderAsc,
}

// ============================================================================
// Pure Severity Classification Functions
// ============================================================================

#[must_use]
pub const fn classify_mod_manifest_lockfile_delta_audit_severity(
    status: ModManifestLockfileDeltaAuditStatusView,
) -> ModManifestLockfileDeltaPatchSeverity {
    match status {
        ModManifestLockfileDeltaAuditStatusView::Approved => {
            ModManifestLockfileDeltaPatchSeverity::Info
        }
        ModManifestLockfileDeltaAuditStatusView::Warning => {
            ModManifestLockfileDeltaPatchSeverity::Warning
        }
        ModManifestLockfileDeltaAuditStatusView::Blocked => {
            ModManifestLockfileDeltaPatchSeverity::Critical
        }
    }
}

#[must_use]
pub const fn classify_mod_manifest_lockfile_delta_approval_severity(
    status: ModManifestLockfileDeltaApprovalStatusView,
) -> ModManifestLockfileDeltaPatchSeverity {
    match status {
        ModManifestLockfileDeltaApprovalStatusView::NotRequired
        | ModManifestLockfileDeltaApprovalStatusView::Approved => {
            ModManifestLockfileDeltaPatchSeverity::Info
        }
        ModManifestLockfileDeltaApprovalStatusView::PendingApproval => {
            ModManifestLockfileDeltaPatchSeverity::Warning
        }
        ModManifestLockfileDeltaApprovalStatusView::Denied => {
            ModManifestLockfileDeltaPatchSeverity::Critical
        }
    }
}

#[must_use]
pub const fn classify_mod_manifest_lockfile_delta_recovery_severity(
    source: Option<ModManifestLockfileDeltaPatchRecoverySourceView>,
    quarantined_count: usize,
) -> ModManifestLockfileDeltaPatchSeverity {
    if quarantined_count > 0 {
        return ModManifestLockfileDeltaPatchSeverity::Critical;
    }
    match source {
        Some(ModManifestLockfileDeltaPatchRecoverySourceView::Active) | None => {
            ModManifestLockfileDeltaPatchSeverity::Info
        }
        Some(
            ModManifestLockfileDeltaPatchRecoverySourceView::Backup
            | ModManifestLockfileDeltaPatchRecoverySourceView::History,
        ) => ModManifestLockfileDeltaPatchSeverity::Warning,
    }
}

#[must_use]
pub const fn classify_mod_manifest_lockfile_delta_rollback_severity(
    readiness: ModManifestLockfileDeltaRollbackReadiness,
) -> ModManifestLockfileDeltaPatchSeverity {
    match readiness {
        ModManifestLockfileDeltaRollbackReadiness::Ready => {
            ModManifestLockfileDeltaPatchSeverity::Info
        }
        ModManifestLockfileDeltaRollbackReadiness::RequiresApproval
        | ModManifestLockfileDeltaRollbackReadiness::Degraded => {
            ModManifestLockfileDeltaPatchSeverity::Warning
        }
        ModManifestLockfileDeltaRollbackReadiness::Unavailable => {
            ModManifestLockfileDeltaPatchSeverity::Critical
        }
    }
}

#[must_use]
pub const fn classify_mod_manifest_lockfile_delta_alert_severity(
    kind: ModManifestLockfileDeltaPatchAlertKind,
) -> ModManifestLockfileDeltaPatchSeverity {
    match kind {
        ModManifestLockfileDeltaPatchAlertKind::TamperedDigest
        | ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryDowngrade
        | ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryRemoval
        | ModManifestLockfileDeltaPatchAlertKind::ProtectedModSetRemoval
        | ModManifestLockfileDeltaPatchAlertKind::RevokedSignatureDetected
        | ModManifestLockfileDeltaPatchAlertKind::BlockedAuditFinding
        | ModManifestLockfileDeltaPatchAlertKind::QuarantinedCorruptFile => {
            ModManifestLockfileDeltaPatchSeverity::Critical
        }
        ModManifestLockfileDeltaPatchAlertKind::UnsignedProtectedEntry
        | ModManifestLockfileDeltaPatchAlertKind::EngineVersionChanged
        | ModManifestLockfileDeltaPatchAlertKind::RecoveryRestoredFromFallback
        | ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot
        | ModManifestLockfileDeltaPatchAlertKind::SequenceGapDetected
        | ModManifestLockfileDeltaPatchAlertKind::RollbackUnavailable => {
            ModManifestLockfileDeltaPatchSeverity::Warning
        }
    }
}

// ============================================================================
// Decoupled Input Types
// ============================================================================

/// 单个 Mod 锁文件条目输入快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileEntryInput {
    pub mod_id: String,
    pub version: String,
    pub load_order: u32,
    pub lock_level: ModManifestLockLevelView,
    pub manifest_blake3_hex: String,
    pub content_blake3_hex: String,
    pub asset_count: usize,
    pub locked_bytes: u64,
    pub source_kind: ModLockfileSourceKindView,
    pub source_uri: String,
    pub signature_status: ModLockfileSignatureStatusView,
    pub min_engine_version: String,
    pub max_engine_version: Option<String>,
    pub dependency_count: usize,
    pub tags: BTreeSet<String>,
}

impl From<&ModManifestLockfileEntry> for ModManifestLockfileEntryInput {
    fn from(entry: &ModManifestLockfileEntry) -> Self {
        let locked_bytes = entry
            .assets
            .values()
            .fold(0u64, |acc, a| acc.saturating_add(a.byte_len));
        Self {
            mod_id: entry.mod_id.as_str().to_owned(),
            version: entry.version.to_string(),
            load_order: entry.load_order,
            lock_level: entry.lock_level.into(),
            manifest_blake3_hex: entry.manifest_blake3_hex.clone(),
            content_blake3_hex: entry.content_blake3_hex.clone(),
            asset_count: entry.assets.len(),
            locked_bytes,
            source_kind: entry.source.source_kind.into(),
            source_uri: entry.source.source_uri.clone(),
            signature_status: entry.source.signature_status.into(),
            min_engine_version: entry.compat.min_engine_version.to_string(),
            max_engine_version: entry
                .compat
                .max_engine_version
                .as_ref()
                .map(ToString::to_string),
            dependency_count: entry.dependencies.len(),
            tags: entry.tags.clone(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistEntryRecord> for ModManifestLockfileEntryInput {
    fn from(entry: &PersistEntryRecord) -> Self {
        let locked_bytes = entry
            .assets
            .values()
            .fold(0u64, |acc, a| acc.saturating_add(a.byte_len));
        Self {
            mod_id: entry.mod_id.clone(),
            version: entry.version.clone(),
            load_order: entry.load_order,
            lock_level: entry.lock_level.into(),
            manifest_blake3_hex: entry.manifest_blake3_hex.clone(),
            content_blake3_hex: entry.content_blake3_hex.clone(),
            asset_count: entry.assets.len(),
            locked_bytes,
            source_kind: entry.source.source_kind.into(),
            source_uri: entry.source.source_uri.clone(),
            signature_status: entry.source.signature_status.into(),
            min_engine_version: entry.compat.min_engine_version.clone(),
            max_engine_version: entry.compat.max_engine_version.clone(),
            dependency_count: entry.dependencies.len(),
            tags: entry.tags.clone(),
        }
    }
}

/// 单个锁条目增量输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileEntryDeltaInput {
    pub mod_id: String,
    pub op: ModManifestLockfileDeltaOpKindView,
    pub before: Option<ModManifestLockfileEntryInput>,
    pub after: Option<ModManifestLockfileEntryInput>,
}

/// 受保护 Mod 集合增量输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileProtectedModDeltaInput {
    pub mod_id: String,
    pub op: ModLockfileProtectedModOpKindView,
}

/// 预检审计发现输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileAuditFindingInput {
    pub code: String,
    pub severity: ModManifestLockfileDeltaPatchSeverity,
    pub target: String,
    pub message: String,
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistAuditFinding> for ModManifestLockfileAuditFindingInput {
    fn from(value: &PersistAuditFinding) -> Self {
        Self {
            code: value.code.clone(),
            severity: value.severity.into(),
            target: value.target.clone(),
            message: value.message.clone(),
        }
    }
}

/// 预检审计汇总输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfilePreflightAuditInput {
    pub status: ModManifestLockfileDeltaAuditStatusView,
    pub findings: Vec<ModManifestLockfileAuditFindingInput>,
}

impl Default for ModManifestLockfilePreflightAuditInput {
    fn default() -> Self {
        Self {
            status: ModManifestLockfileDeltaAuditStatusView::Approved,
            findings: Vec::new(),
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistPreflightAudit> for ModManifestLockfilePreflightAuditInput {
    fn from(value: &PersistPreflightAudit) -> Self {
        Self {
            status: value.verdict.into(),
            findings: value.findings.iter().map(Into::into).collect(),
        }
    }
}

/// 单个 Mod 清单锁文件增量补丁快照输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchSnapshotInput {
    pub patch_id: String,
    pub sequence: u64,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_before: Option<String>,
    pub engine_version_after: Option<String>,
    pub entry_deltas: BTreeMap<String, ModManifestLockfileEntryDeltaInput>,
    pub protected_mod_deltas: BTreeMap<String, ModLockfileProtectedModDeltaInput>,
    pub protected_mod_ids: BTreeSet<String>,
    pub approval_notes: BTreeMap<String, String>,
    pub preflight_audit: ModManifestLockfilePreflightAuditInput,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub payload_digest_verified: bool,
    pub content_digest_verified: bool,
}

impl ModManifestLockfileDeltaPatchSnapshotInput {
    /// 从 `unbound_engine_assets` 增量补丁构造输入，并现场执行双层 BLAKE3 校验。
    #[must_use]
    pub fn from_assets_patch(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        patch: &ModManifestLockfileDeltaPatch,
        protected_mod_ids: BTreeSet<String>,
        approval_notes: BTreeMap<String, String>,
    ) -> Self {
        let mut scratch = Vec::new();
        let computed_payload = patch.compute_payload_digest_blake3_into(&mut scratch);
        let computed_patch = patch.compute_patch_digest_blake3_into(&mut scratch);
        let payload_digest_verified = computed_payload == patch.payload_digest_blake3;
        let content_digest_verified =
            payload_digest_verified && computed_patch == patch.patch_digest_blake3;

        let mut entry_deltas = BTreeMap::new();
        for delta in &patch.entry_deltas {
            let key = delta.mod_id.as_str().to_owned();
            entry_deltas.insert(
                key.clone(),
                ModManifestLockfileEntryDeltaInput {
                    mod_id: key,
                    op: delta.op.into(),
                    before: delta.before.as_ref().map(Into::into),
                    after: delta.after.as_ref().map(Into::into),
                },
            );
        }

        let mut protected_mod_deltas = BTreeMap::new();
        for delta in &patch.protected_mod_deltas {
            let key = delta.mod_id.as_str().to_owned();
            let op = match delta.op {
                ModManifestLockfileDeltaOpKind::Remove => ModLockfileProtectedModOpKindView::Remove,
                ModManifestLockfileDeltaOpKind::Add | ModManifestLockfileDeltaOpKind::Update => {
                    ModLockfileProtectedModOpKindView::Add
                }
            };
            protected_mod_deltas.insert(
                key.clone(),
                ModLockfileProtectedModDeltaInput { mod_id: key, op },
            );
        }

        let (engine_version_before, engine_version_after) = match &patch.engine_version_delta {
            Some(ev) => (Some(ev.before.to_string()), Some(ev.after.to_string())),
            None => (None, None),
        };

        let preflight_audit = derive_preflight_audit(
            engine_version_before.as_deref(),
            engine_version_after.as_deref(),
            &entry_deltas,
            &protected_mod_deltas,
            &protected_mod_ids,
        );

        Self {
            patch_id: patch_id.into(),
            sequence,
            workspace_id: patch.workspace_id.clone(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_snapshot_blake3_hex: encode_hex32(&patch.base_digest_blake3),
            target_snapshot_blake3_hex: encode_hex32(&patch.target_digest_blake3),
            previous_snapshot_blake3_hex: None,
            author: author.into(),
            reason: reason.into(),
            engine_version_before,
            engine_version_after,
            entry_deltas,
            protected_mod_deltas,
            protected_mod_ids,
            approval_notes,
            preflight_audit,
            payload_blake3_hex: patch.payload_digest_hex(),
            content_blake3_hex: patch.patch_digest_hex(),
            payload_digest_verified,
            content_digest_verified,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistPatchSnapshot> for ModManifestLockfileDeltaPatchSnapshotInput {
    fn from(snap: &PersistPatchSnapshot) -> Self {
        let payload_digest_verified = snap
            .compute_payload_blake3_hex()
            .is_ok_and(|actual| actual == snap.payload_blake3_hex);
        let content_digest_verified = payload_digest_verified
            && snap
                .compute_content_blake3_hex()
                .is_ok_and(|actual| actual == snap.content_blake3_hex);

        let entry_deltas = snap
            .entry_deltas
            .iter()
            .map(|(k, v): (&String, &PersistEntryChange)| {
                (
                    k.clone(),
                    ModManifestLockfileEntryDeltaInput {
                        mod_id: v.mod_id.clone(),
                        op: v.kind.into(),
                        before: v.before.as_ref().map(Into::into),
                        after: v.after.as_ref().map(Into::into),
                    },
                )
            })
            .collect();

        let protected_mod_deltas = snap
            .protected_mod_deltas
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    ModLockfileProtectedModDeltaInput {
                        mod_id: v.mod_id.clone(),
                        op: v.kind.into(),
                    },
                )
            })
            .collect();

        let mut protected_mod_ids = BTreeSet::new();
        for (mod_id, delta) in &snap.protected_mod_deltas {
            if delta.kind == PersistProtectedModOpKind::Remove {
                protected_mod_ids.insert(mod_id.clone());
            }
        }
        for (mod_id, delta) in &snap.entry_deltas {
            if delta
                .before
                .as_ref()
                .is_some_and(|b| b.lock_level.is_protected_or_pinned())
            {
                protected_mod_ids.insert(mod_id.clone());
            }
        }

        let (engine_version_before, engine_version_after) = match &snap.engine_version_delta {
            Some(ev) => (Some(ev.before.clone()), Some(ev.after.clone())),
            None => (None, None),
        };

        Self {
            patch_id: snap.patch_id.clone(),
            sequence: snap.sequence,
            workspace_id: snap.workspace_id.clone(),
            base_revision: snap.base_revision,
            target_revision: snap.target_revision,
            base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
            target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
            previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
            author: snap.author.clone(),
            reason: snap.reason.clone(),
            engine_version_before,
            engine_version_after,
            entry_deltas,
            protected_mod_deltas,
            protected_mod_ids,
            approval_notes: snap.approval_notes.clone(),
            preflight_audit: (&snap.preflight_audit).into(),
            payload_blake3_hex: snap.payload_blake3_hex.clone(),
            content_blake3_hex: snap.content_blake3_hex.clone(),
            payload_digest_verified,
            content_digest_verified,
        }
    }
}

/// 隔离损坏文件输入记录。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchQuarantineInput {
    pub original_path: String,
    pub quarantined_path: String,
    pub reason: String,
}

/// 持久化恢复报告输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchRecoveryInput {
    pub removed_temp_files: Vec<String>,
    pub cleaned_backups: Vec<String>,
    pub quarantined_files: Vec<ModManifestLockfileDeltaPatchQuarantineInput>,
    pub pruned_quarantine_files: Vec<String>,
    pub restored_from: Option<ModManifestLockfileDeltaPatchRecoverySourceView>,
    pub active_sequence: Option<u64>,
}

#[cfg(feature = "debug-overlay")]
impl From<&PersistRecoveryReport> for ModManifestLockfileDeltaPatchRecoveryInput {
    fn from(report: &PersistRecoveryReport) -> Self {
        Self {
            removed_temp_files: report.removed_temp_files.clone(),
            cleaned_backups: report.cleaned_backups.clone(),
            quarantined_files: report
                .quarantined_files
                .iter()
                .map(|q| ModManifestLockfileDeltaPatchQuarantineInput {
                    original_path: q.original_path.clone(),
                    quarantined_path: q.quarantined_path.clone(),
                    reason: q.reason.clone(),
                })
                .collect(),
            pruned_quarantine_files: report.pruned_quarantine_files.clone(),
            restored_from: report.restored_from.map(Into::into),
            active_sequence: report.active_sequence,
        }
    }
}

/// 面板顶层输入。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchPanelInput {
    pub active_snapshot: Option<ModManifestLockfileDeltaPatchSnapshotInput>,
    pub history_snapshots: Vec<ModManifestLockfileDeltaPatchSnapshotInput>,
    pub quarantine_files: Vec<String>,
    pub recovery_report: Option<ModManifestLockfileDeltaPatchRecoveryInput>,
}

// ============================================================================
// Filter Model
// ============================================================================

/// 多维确定性过滤器。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchFilter {
    pub workspace_query: Option<String>,
    pub patch_id_query: Option<String>,
    pub mod_id_query: Option<String>,
    pub op_kinds: BTreeSet<ModManifestLockfileDeltaOpKindView>,
    pub lock_levels: BTreeSet<ModManifestLockLevelView>,
    pub signature_statuses: BTreeSet<ModLockfileSignatureStatusView>,
    pub audit_statuses: BTreeSet<ModManifestLockfileDeltaAuditStatusView>,
    pub approval_statuses: BTreeSet<ModManifestLockfileDeltaApprovalStatusView>,
    pub protected_or_pinned_only: bool,
    pub requires_approval_only: bool,
    pub tampered_only: bool,
    pub active_only: bool,
    pub min_sequence: Option<u64>,
    pub max_sequence: Option<u64>,
    pub snapshot_sort: ModManifestLockfileDeltaPatchSortOrder,
    pub entry_sort: ModManifestLockfileDeltaEntrySortOrder,
}

// ============================================================================
// Panel Output Row & Summary Models
// ============================================================================

/// 单个锁条目增量检查行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaEntryRow {
    pub mod_id: String,
    pub op: ModManifestLockfileDeltaOpKindView,
    pub version_before: Option<String>,
    pub version_after: Option<String>,
    pub load_order_before: Option<u32>,
    pub load_order_after: Option<u32>,
    pub lock_level_before: Option<ModManifestLockLevelView>,
    pub lock_level_after: Option<ModManifestLockLevelView>,
    pub signature_status_before: Option<ModLockfileSignatureStatusView>,
    pub signature_status_after: Option<ModLockfileSignatureStatusView>,
    pub source_kind_after: Option<ModLockfileSourceKindView>,
    pub asset_count_before: usize,
    pub asset_count_after: usize,
    pub locked_bytes_before: u64,
    pub locked_bytes_after: u64,
    pub dependency_count_before: usize,
    pub dependency_count_after: usize,
    pub in_protected_mod_set: bool,
    pub is_protected_or_pinned: bool,
    pub is_lock_level_downgrade: bool,
    pub requires_approval: bool,
    pub has_revoked_signature: bool,
    pub tags: BTreeSet<String>,
}

/// 受保护 Mod 集合变更行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileProtectedModDeltaRow {
    pub mod_id: String,
    pub op: ModLockfileProtectedModOpKindView,
    pub requires_approval: bool,
}

/// 预检审计发现行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileAuditFindingRow {
    pub code: String,
    pub severity: ModManifestLockfileDeltaPatchSeverity,
    pub target: String,
    pub message: String,
}

/// 单个增量补丁快照检查行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchSnapshotRow {
    pub patch_id: String,
    pub sequence: u64,
    pub is_active: bool,
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_snapshot_blake3_hex: String,
    pub target_snapshot_blake3_hex: String,
    pub previous_snapshot_blake3_hex: Option<String>,
    pub author: String,
    pub reason: String,
    pub engine_version_before: Option<String>,
    pub engine_version_after: Option<String>,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub total_changes: usize,
    pub protected_or_pinned_affected_count: usize,
    pub approval_required_count: usize,
    pub revoked_signature_count: usize,
    pub audit_status: ModManifestLockfileDeltaAuditStatusView,
    pub approval_status: ModManifestLockfileDeltaApprovalStatusView,
    pub rollback_readiness: ModManifestLockfileDeltaRollbackReadiness,
    pub payload_blake3_hex: String,
    pub content_blake3_hex: String,
    pub payload_digest_verified: bool,
    pub content_digest_verified: bool,
    pub approval_notes: BTreeMap<String, String>,
    pub entry_rows: Vec<ModManifestLockfileDeltaEntryRow>,
    pub protected_mod_rows: Vec<ModLockfileProtectedModDeltaRow>,
    pub audit_findings: Vec<ModManifestLockfileAuditFindingRow>,
}

/// 隔离文件记录行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchQuarantineRow {
    pub file_name: String,
    pub original_path: Option<String>,
    pub reason: Option<String>,
}

/// 面板结构化告警。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchAlert {
    pub kind: ModManifestLockfileDeltaPatchAlertKind,
    pub severity: ModManifestLockfileDeltaPatchSeverity,
    pub target: String,
    pub message: String,
}

/// 面板汇总指标（全整数 `bps`，零浮点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchSummary {
    pub total_snapshots: usize,
    pub visible_snapshots: usize,
    pub active_sequence: Option<u64>,
    pub total_entry_deltas: usize,
    pub visible_entry_deltas: usize,
    pub total_protected_mod_deltas: usize,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed: usize,
    pub protected_mods_added: usize,
    pub protected_mods_removed: usize,
    pub protected_or_pinned_affected_count: usize,
    pub approval_required_count: usize,
    pub revoked_signature_count: usize,
    pub tampered_snapshot_count: usize,
    pub blocked_snapshot_count: usize,
    pub warning_snapshot_count: usize,
    pub approved_snapshot_count: usize,
    pub quarantined_file_count: usize,
    pub alert_count: usize,
    pub critical_alert_count: usize,
    pub warning_alert_count: usize,
    pub info_alert_count: usize,
    pub approval_pass_rate_bps: u32,
    pub protected_impact_bps: u32,
    pub signed_coverage_bps: u32,
    pub integrity_health_bps: u32,
    pub health_status: ModManifestLockfileDeltaPatchHealthStatus,
    pub rollback_readiness: ModManifestLockfileDeltaRollbackReadiness,
}

// ============================================================================
// Cross-Version Diff, Validation Report & Simulation Outcome
// ============================================================================

/// 跨版本锁条目差异行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileEntryDiffRow {
    pub mod_id: String,
    pub diff_kind: ModManifestLockfileDeltaPatchDiffKindView,
    pub from_op: Option<ModManifestLockfileDeltaOpKindView>,
    pub to_op: Option<ModManifestLockfileDeltaOpKindView>,
    pub from_lock_level: Option<ModManifestLockLevelView>,
    pub to_lock_level: Option<ModManifestLockLevelView>,
    pub from_version: Option<String>,
    pub to_version: Option<String>,
}

/// 跨版本受保护 Mod 集合差异行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModLockfileProtectedModDiffRow {
    pub mod_id: String,
    pub diff_kind: ModManifestLockfileDeltaPatchDiffKindView,
    pub from_op: Option<ModLockfileProtectedModOpKindView>,
    pub to_op: Option<ModLockfileProtectedModOpKindView>,
}

/// 跨版本安全风险跃迁行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileRiskTransitionRow {
    pub kind: ModManifestLockfileDeltaRiskTransitionKind,
    pub severity: ModManifestLockfileDeltaPatchSeverity,
    pub subject: String,
    pub detail: String,
}

/// 两个序列补丁之间的确定性跨版本差异。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchVersionDiff {
    pub schema_version: u32,
    pub workspace_id: String,
    pub from_sequence: u64,
    pub to_sequence: u64,
    pub from_patch_id: String,
    pub to_patch_id: String,
    pub entry_diffs: Vec<ModManifestLockfileEntryDiffRow>,
    pub protected_mod_diffs: Vec<ModLockfileProtectedModDiffRow>,
    pub risk_transitions: Vec<ModManifestLockfileRiskTransitionRow>,
    pub diff_digest_blake3_hex: String,
}

impl ModManifestLockfileDeltaPatchVersionDiff {
    #[must_use]
    pub fn compute_diff_digest(&self) -> String {
        let mut buf = Vec::new();
        encode_version_diff_canonical(&mut buf, self);
        domain_blake3_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_DIFF_DIGEST_DOMAIN.as_bytes(),
            &buf,
        )
    }

    pub fn verify_diff_digest(&self) -> Result<(), InspectorError> {
        let actual = self.compute_diff_digest();
        if actual != self.diff_digest_blake3_hex {
            return Err(InspectorError::Serialization {
                format: "blake3",
                message: format!(
                    "version diff digest mismatch: expected {}, computed {actual}",
                    self.diff_digest_blake3_hex
                ),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let diff: Self = deserialize_ron_str(raw)?;
        if diff.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "ron",
                message: format!(
                    "unsupported version diff schema_version {}",
                    diff.schema_version
                ),
            });
        }
        diff.verify_diff_digest()?;
        Ok(diff)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let diff: Self = deserialize_json_str(raw)?;
        if diff.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "json",
                message: format!(
                    "unsupported version diff schema_version {}",
                    diff.schema_version
                ),
            });
        }
        diff.verify_diff_digest()?;
        Ok(diff)
    }
}

/// 验证报告导出对象。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaValidationReport {
    pub schema_version: u32,
    pub panel_state_hash_blake3_hex: String,
    pub passed: bool,
    pub health_status: ModManifestLockfileDeltaPatchHealthStatus,
    pub rollback_readiness: ModManifestLockfileDeltaRollbackReadiness,
    pub summary: ModManifestLockfileDeltaPatchSummary,
    pub alerts: Vec<ModManifestLockfileDeltaPatchAlert>,
    pub report_digest_blake3_hex: String,
}

impl ModManifestLockfileDeltaValidationReport {
    #[must_use]
    pub fn compute_report_digest(&self) -> String {
        let mut buf = Vec::new();
        encode_validation_report_canonical(&mut buf, self);
        domain_blake3_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_REPORT_DIGEST_DOMAIN.as_bytes(),
            &buf,
        )
    }

    pub fn verify_report_digest(&self) -> Result<(), InspectorError> {
        let actual = self.compute_report_digest();
        if actual != self.report_digest_blake3_hex {
            return Err(InspectorError::Serialization {
                format: "blake3",
                message: format!(
                    "validation report digest mismatch: expected {}, computed {actual}",
                    self.report_digest_blake3_hex
                ),
            });
        }
        Ok(())
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<String, InspectorError> {
        let report: Self = deserialize_ron_str(raw)?;
        if report.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "ron",
                message: format!(
                    "unsupported validation report schema_version {}",
                    report.schema_version
                ),
            });
        }
        report.verify_report_digest()?;
        Ok(report.report_digest_blake3_hex)
    }

    pub fn parse_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let report: Self = deserialize_ron_str(raw)?;
        if report.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "ron",
                message: format!(
                    "unsupported validation report schema_version {}",
                    report.schema_version
                ),
            });
        }
        report.verify_report_digest()?;
        Ok(report)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let report: Self = deserialize_json_str(raw)?;
        if report.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "json",
                message: format!(
                    "unsupported validation report schema_version {}",
                    report.schema_version
                ),
            });
        }
        report.verify_report_digest()?;
        Ok(report)
    }
}

/// 零副作用应用与回滚一致性演练结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaSimulationOutcome {
    pub workspace_id: String,
    pub base_revision: u64,
    pub target_revision: u64,
    pub base_digest_blake3_hex: String,
    pub expected_target_digest_blake3_hex: String,
    pub simulated_target_digest_blake3_hex: Option<String>,
    pub patch_digest_blake3_hex: String,
    pub preflight_passed: bool,
    pub apply_succeeded: bool,
    pub idempotent_replay_verified: bool,
    pub rollback_plan_digest_blake3_hex: Option<String>,
    pub rollback_succeeded: bool,
    pub rollback_roundtrip_verified: bool,
    pub protected_gate_triggered: bool,
    pub tamper_detected: bool,
    pub diagnostic_info_count: usize,
    pub diagnostic_warning_count: usize,
    pub diagnostic_error_count: usize,
    pub diagnostics: Vec<ModManifestLockfileAuditFindingRow>,
    pub failure_reason: Option<String>,
}

// ============================================================================
// Panel State Snapshot
// ============================================================================

/// Mod 清单锁文件增量补丁无头检查面板状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModManifestLockfileDeltaPatchPanelSnapshot {
    pub schema_version: u32,
    pub filter: ModManifestLockfileDeltaPatchFilter,
    pub summary: ModManifestLockfileDeltaPatchSummary,
    pub snapshots: Vec<ModManifestLockfileDeltaPatchSnapshotRow>,
    pub quarantine_rows: Vec<ModManifestLockfileDeltaPatchQuarantineRow>,
    pub recovery_source: Option<ModManifestLockfileDeltaPatchRecoverySourceView>,
    pub removed_temp_file_count: usize,
    pub cleaned_backup_count: usize,
    pub alerts: Vec<ModManifestLockfileDeltaPatchAlert>,
    pub state_hash_blake3_hex: String,
}

impl ModManifestLockfileDeltaPatchPanelSnapshot {
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        let mut buf = Vec::new();
        encode_panel_snapshot_canonical(&mut buf, self);
        domain_blake3_hex(
            MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_DIGEST_DOMAIN.as_bytes(),
            &buf,
        )
    }

    pub fn verify_state_hash(&self) -> Result<(), InspectorError> {
        let actual = self.compute_state_hash();
        if actual != self.state_hash_blake3_hex {
            return Err(InspectorError::Serialization {
                format: "blake3",
                message: format!(
                    "panel state hash mismatch: expected {}, computed {actual}",
                    self.state_hash_blake3_hex
                ),
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn export_validation_report(&self) -> ModManifestLockfileDeltaValidationReport {
        let passed = self.summary.critical_alert_count == 0
            && self.summary.tampered_snapshot_count == 0
            && self.summary.blocked_snapshot_count == 0;
        let mut report = ModManifestLockfileDeltaValidationReport {
            schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            panel_state_hash_blake3_hex: self.state_hash_blake3_hex.clone(),
            passed,
            health_status: self.summary.health_status,
            rollback_readiness: self.summary.rollback_readiness,
            summary: self.summary.clone(),
            alerts: self.alerts.clone(),
            report_digest_blake3_hex: String::new(),
        };
        report.report_digest_blake3_hex = report.compute_report_digest();
        report
    }

    /// 在快照副本上应用过滤条件并重新计算汇总指标与状态哈希。
    #[must_use]
    pub fn apply_filter(&self, filter: &ModManifestLockfileDeltaPatchFilter) -> Self {
        let mut filtered_rows = Vec::new();
        for row in &self.snapshots {
            if !snapshot_matches_filter(row, filter) {
                continue;
            }
            let mut cloned = row.clone();
            cloned
                .entry_rows
                .retain(|entry| entry_matches_filter(entry, filter));
            sort_entry_rows(&mut cloned.entry_rows, filter.entry_sort);
            if filter_requires_entry_match(filter) && cloned.entry_rows.is_empty() {
                continue;
            }
            filtered_rows.push(cloned);
        }
        sort_snapshot_rows(&mut filtered_rows, filter.snapshot_sort);

        let total_snapshots = self.summary.total_snapshots;
        let total_entry_deltas = self.summary.total_entry_deltas;
        let total_protected_mod_deltas = self.summary.total_protected_mod_deltas;

        let summary = build_summary(
            total_snapshots,
            total_entry_deltas,
            total_protected_mod_deltas,
            &filtered_rows,
            &self.quarantine_rows,
            &self.alerts,
            self.recovery_source,
        );

        let mut next = Self {
            schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            filter: filter.clone(),
            summary,
            snapshots: filtered_rows,
            quarantine_rows: self.quarantine_rows.clone(),
            recovery_source: self.recovery_source,
            removed_temp_file_count: self.removed_temp_file_count,
            cleaned_backup_count: self.cleaned_backup_count,
            alerts: self.alerts.clone(),
            state_hash_blake3_hex: String::new(),
        };
        next.state_hash_blake3_hex = next.compute_state_hash();
        next
    }

    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_canonical_ron_into(self, out)
    }

    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let snapshot: Self = deserialize_ron_str(raw)?;
        if snapshot.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "ron",
                message: format!(
                    "unsupported panel snapshot schema_version {}",
                    snapshot.schema_version
                ),
            });
        }
        snapshot.verify_state_hash()?;
        Ok(snapshot)
    }

    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_deterministic_json_into(&mut out)?;
        Ok(out)
    }

    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        serialize_deterministic_json_into(self, out)
    }

    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.to_deterministic_json()
    }

    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.to_deterministic_json_into(out)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let snapshot: Self = deserialize_json_str(raw)?;
        if snapshot.schema_version != MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format: "json",
                message: format!(
                    "unsupported panel snapshot schema_version {}",
                    snapshot.schema_version
                ),
            });
        }
        snapshot.verify_state_hash()?;
        Ok(snapshot)
    }

    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let s = &self.summary;
        let _ = writeln!(
            out,
            "[ModManifestLockfileDeltaPatchPanel v{}] health={} rollback={} snapshots={}/{} entries={}/{} protected_affected={} approval_required={} tampered={} alerts={} (crit={} warn={} info={}) bps(approval={} protected={} signed={} integrity={}) hash={}",
            self.schema_version,
            s.health_status.as_str(),
            s.rollback_readiness.as_str(),
            s.visible_snapshots,
            s.total_snapshots,
            s.visible_entry_deltas,
            s.total_entry_deltas,
            s.protected_or_pinned_affected_count,
            s.approval_required_count,
            s.tampered_snapshot_count,
            s.alert_count,
            s.critical_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.approval_pass_rate_bps,
            s.protected_impact_bps,
            s.signed_coverage_bps,
            s.integrity_health_bps,
            &self.state_hash_blake3_hex[..16.min(self.state_hash_blake3_hex.len())],
        );
    }
}

// ============================================================================
// Headless Panel Controller
// ============================================================================

/// Mod 清单锁文件增量补丁无头检查面板控制器。
#[derive(Debug, Clone)]
pub struct ModManifestLockfileDeltaPatchPanel {
    unfiltered: ModManifestLockfileDeltaPatchPanelSnapshot,
    filter: ModManifestLockfileDeltaPatchFilter,
    filtered: ModManifestLockfileDeltaPatchPanelSnapshot,
}

impl ModManifestLockfileDeltaPatchPanel {
    /// 从解耦面板输入构建无头检查面板。
    #[must_use]
    pub fn from_input(input: &ModManifestLockfileDeltaPatchPanelInput) -> Self {
        let unfiltered = build_unfiltered_snapshot(input);
        let filter = ModManifestLockfileDeltaPatchFilter::default();
        let filtered = unfiltered.clone();
        Self {
            unfiltered,
            filter,
            filtered,
        }
    }

    /// 直接从 `unbound_engine_assets` 单个增量补丁构建只读检查面板。
    #[must_use]
    pub fn from_assets_patch(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        patch: &ModManifestLockfileDeltaPatch,
        protected_mod_ids: BTreeSet<String>,
        approval_notes: BTreeMap<String, String>,
    ) -> Self {
        let snap = ModManifestLockfileDeltaPatchSnapshotInput::from_assets_patch(
            patch_id,
            sequence,
            author,
            reason,
            patch,
            protected_mod_ids,
            approval_notes,
        );
        Self::from_input(&ModManifestLockfileDeltaPatchPanelInput {
            active_snapshot: Some(snap),
            history_snapshots: Vec::new(),
            quarantine_files: Vec::new(),
            recovery_report: None,
        })
    }

    /// 只读桥接 `unbound_engine_persist::ModManifestLockfileDeltaPatchStore`（不执行写操作）。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_readonly(store: &PersistPatchStore) -> Result<Self, InspectorError> {
        let input = read_persist_store_readonly(store, None)?;
        Ok(Self::from_input(&input))
    }

    /// 携带既有 `RecoveryReport` 只读桥接 `ModManifestLockfileDeltaPatchStore`。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store_with_recovery_readonly(
        store: &PersistPatchStore,
        recovery: &PersistRecoveryReport,
    ) -> Result<Self, InspectorError> {
        let input = read_persist_store_readonly(store, Some(recovery))?;
        Ok(Self::from_input(&input))
    }

    /// 零副作用演练补丁应用、幂等重放与逆向回滚一致性校验。
    #[must_use]
    pub fn simulate_apply_and_rollback(
        base: &ModManifestLockfileSnapshot,
        patch: &ModManifestLockfileDeltaPatch,
        options: &ModManifestLockfileDeltaPreflightOptions,
    ) -> ModManifestLockfileDeltaSimulationOutcome {
        simulate_mod_manifest_lockfile_delta_apply_and_rollback(base, patch, options)
    }

    pub fn set_filter(&mut self, filter: ModManifestLockfileDeltaPatchFilter) {
        self.filtered = self.unfiltered.apply_filter(&filter);
        self.filter = filter;
    }

    pub fn reset_filter(&mut self) {
        self.filter = ModManifestLockfileDeltaPatchFilter::default();
        self.filtered = self.unfiltered.clone();
    }

    #[must_use]
    pub fn filter(&self) -> &ModManifestLockfileDeltaPatchFilter {
        &self.filter
    }

    #[must_use]
    pub fn unfiltered_snapshot(&self) -> &ModManifestLockfileDeltaPatchPanelSnapshot {
        &self.unfiltered
    }

    #[must_use]
    pub fn snapshot(&self) -> &ModManifestLockfileDeltaPatchPanelSnapshot {
        &self.filtered
    }

    /// 对比面板中两个指定序列的补丁快照，输出确定性跨版本差异与风险跃迁。
    pub fn compare_sequences(
        &self,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<ModManifestLockfileDeltaPatchVersionDiff, InspectorError> {
        let from = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.sequence == from_sequence)
            .ok_or_else(|| {
                InspectorError::Asset(format!(
                    "mod manifest lockfile delta patch sequence {from_sequence} not found"
                ))
            })?;
        let to = self
            .unfiltered
            .snapshots
            .iter()
            .find(|s| s.sequence == to_sequence)
            .ok_or_else(|| {
                InspectorError::Asset(format!(
                    "mod manifest lockfile delta patch sequence {to_sequence} not found"
                ))
            })?;
        Ok(diff_mod_manifest_lockfile_delta_patch_snapshots(from, to))
    }

    #[must_use]
    pub fn export_validation_report(&self) -> ModManifestLockfileDeltaValidationReport {
        self.filtered.export_validation_report()
    }

    pub fn export_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_canonical_ron_into(out)
    }

    pub fn export_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.filtered.to_deterministic_json_into(out)
    }
}

// ============================================================================
// Standalone Simulation & Cross-Version Diff Functions
// ============================================================================

/// 零副作用演练补丁应用、幂等重放与回滚一致性校验（独立入口）。
#[must_use]
pub fn simulate_mod_manifest_lockfile_delta_apply_and_rollback(
    base: &ModManifestLockfileSnapshot,
    patch: &ModManifestLockfileDeltaPatch,
    options: &ModManifestLockfileDeltaPreflightOptions,
) -> ModManifestLockfileDeltaSimulationOutcome {
    let diag_report = diagnose_mod_manifest_lockfile_delta_with_options(base, patch, options);
    let diagnostics: Vec<ModManifestLockfileAuditFindingRow> = diag_report
        .diagnostics
        .iter()
        .map(|d| ModManifestLockfileAuditFindingRow {
            code: d.code.as_str().to_owned(),
            severity: d.severity.into(),
            target: d.subject.clone(),
            message: d.message.clone(),
        })
        .collect();

    let protected_gate_triggered = diag_report.diagnostics.iter().any(|d| {
        matches!(
            d.code,
            ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryDowngradeDenied
                | ModManifestLockfileDeltaDiagnosticCode::ProtectedEntryRemovalDenied
                | ModManifestLockfileDeltaDiagnosticCode::ProtectedModSetRemovalDenied
                | ModManifestLockfileDeltaDiagnosticCode::InvalidApprovalToken
        )
    });

    let tamper_detected = diag_report.diagnostics.iter().any(|d| {
        matches!(
            d.code,
            ModManifestLockfileDeltaDiagnosticCode::SnapshotDigestTampered
                | ModManifestLockfileDeltaDiagnosticCode::PayloadDigestTampered
                | ModManifestLockfileDeltaDiagnosticCode::PatchDigestTampered
                | ModManifestLockfileDeltaDiagnosticCode::TargetDigestMismatch
        )
    });

    let base_digest_blake3_hex = base.snapshot_digest_hex();
    let expected_target_digest_blake3_hex = encode_hex32(&patch.target_digest_blake3);
    let patch_digest_blake3_hex = patch.patch_digest_hex();

    let mut outcome = ModManifestLockfileDeltaSimulationOutcome {
        workspace_id: base.workspace_id.clone(),
        base_revision: base.revision,
        target_revision: patch.target_revision,
        base_digest_blake3_hex,
        expected_target_digest_blake3_hex,
        simulated_target_digest_blake3_hex: None,
        patch_digest_blake3_hex,
        preflight_passed: diag_report.passed,
        apply_succeeded: false,
        idempotent_replay_verified: false,
        rollback_plan_digest_blake3_hex: None,
        rollback_succeeded: false,
        rollback_roundtrip_verified: false,
        protected_gate_triggered,
        tamper_detected,
        diagnostic_info_count: diag_report.summary.info_count,
        diagnostic_warning_count: diag_report.summary.warning_count,
        diagnostic_error_count: diag_report.summary.error_count,
        diagnostics,
        failure_reason: None,
    };

    if !diag_report.passed {
        outcome.failure_reason = Some(format!(
            "preflight rejected with {} error(s)",
            diag_report.summary.error_count
        ));
        return outcome;
    }

    match apply_mod_manifest_lockfile_delta_cloned_with_options(base, patch, options) {
        Ok((applied, _apply_outcome)) => {
            outcome.apply_succeeded = true;
            outcome.simulated_target_digest_blake3_hex = Some(applied.snapshot_digest_hex());

            // 验证幂等重放：在已应用目标上再次应用应作为 idempotent_replay 通过且状态不变。
            if let Ok((replayed, replay_out)) =
                apply_mod_manifest_lockfile_delta_cloned_with_options(&applied, patch, options)
            {
                outcome.idempotent_replay_verified =
                    replay_out.idempotent_replay && replayed == applied;
            }

            // 构造逆向回滚计划并执行零副作用克隆回滚，校验是否 100% 还原基线快照。
            match build_mod_manifest_lockfile_rollback_plan(base, patch) {
                Ok(rollback_plan) => {
                    outcome.rollback_plan_digest_blake3_hex =
                        Some(rollback_plan.rollback_digest_hex());
                    match apply_mod_manifest_lockfile_delta_rollback_cloned(
                        &applied,
                        &rollback_plan,
                    ) {
                        Ok((restored, _rb_out)) => {
                            outcome.rollback_succeeded = true;
                            outcome.rollback_roundtrip_verified = restored == *base
                                && restored.snapshot_digest_blake3 == base.snapshot_digest_blake3;
                            if !outcome.rollback_roundtrip_verified {
                                outcome.failure_reason = Some(String::from(
                                    "rollback succeeded but restored snapshot digest diverged from base",
                                ));
                            }
                        }
                        Err(err) => {
                            outcome.failure_reason =
                                Some(format!("rollback simulation failed: {err}"));
                        }
                    }
                }
                Err(err) => {
                    outcome.failure_reason = Some(format!("rollback plan build failed: {err}"));
                }
            }
        }
        Err(err) => {
            outcome.failure_reason = Some(format!("apply simulation failed: {err}"));
        }
    }

    outcome
}

/// 确定性对比两个补丁快照行，生成差异明细、安全风险跃迁与域分离 BLAKE3 摘要。
#[must_use]
pub fn diff_mod_manifest_lockfile_delta_patch_snapshots(
    from: &ModManifestLockfileDeltaPatchSnapshotRow,
    to: &ModManifestLockfileDeltaPatchSnapshotRow,
) -> ModManifestLockfileDeltaPatchVersionDiff {
    let from_entries: BTreeMap<&str, &ModManifestLockfileDeltaEntryRow> = from
        .entry_rows
        .iter()
        .map(|r| (r.mod_id.as_str(), r))
        .collect();
    let to_entries: BTreeMap<&str, &ModManifestLockfileDeltaEntryRow> = to
        .entry_rows
        .iter()
        .map(|r| (r.mod_id.as_str(), r))
        .collect();

    let mut all_mods = BTreeSet::new();
    for k in from_entries.keys() {
        all_mods.insert(*k);
    }
    for k in to_entries.keys() {
        all_mods.insert(*k);
    }

    let mut entry_diffs = Vec::new();
    let mut risk_transitions = Vec::new();

    if from.engine_version_after != to.engine_version_after {
        risk_transitions.push(ModManifestLockfileRiskTransitionRow {
            kind: ModManifestLockfileDeltaRiskTransitionKind::EngineVersionShifted,
            severity: ModManifestLockfileDeltaPatchSeverity::Warning,
            subject: String::from("engine_version"),
            detail: format!(
                "engine_version_after shifted from {:?} to {:?}",
                from.engine_version_after, to.engine_version_after
            ),
        });
    }

    for mod_id in all_mods {
        match (from_entries.get(mod_id), to_entries.get(mod_id)) {
            (None, Some(after)) => {
                entry_diffs.push(ModManifestLockfileEntryDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Added,
                    from_op: None,
                    to_op: Some(after.op),
                    from_lock_level: None,
                    to_lock_level: after.lock_level_after.or(after.lock_level_before),
                    from_version: None,
                    to_version: after
                        .version_after
                        .clone()
                        .or_else(|| after.version_before.clone()),
                });
                if after.is_lock_level_downgrade {
                    risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                        kind: ModManifestLockfileDeltaRiskTransitionKind::LockLevelDowngraded,
                        severity: if after.is_protected_or_pinned {
                            ModManifestLockfileDeltaPatchSeverity::Critical
                        } else {
                            ModManifestLockfileDeltaPatchSeverity::Warning
                        },
                        subject: mod_id.to_owned(),
                        detail: format!(
                            "lock_level downgraded from {:?} to {:?}",
                            after.lock_level_before, after.lock_level_after
                        ),
                    });
                }
                if after.op == ModManifestLockfileDeltaOpKindView::Remove
                    && after.is_protected_or_pinned
                {
                    risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                        kind: ModManifestLockfileDeltaRiskTransitionKind::ProtectedEntryRemoved,
                        severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                        subject: mod_id.to_owned(),
                        detail: format!("protected/pinned mod '{mod_id}' scheduled for removal"),
                    });
                }
                if after.has_revoked_signature {
                    risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                        kind: ModManifestLockfileDeltaRiskTransitionKind::SignatureRevoked,
                        severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                        subject: mod_id.to_owned(),
                        detail: format!("mod '{mod_id}' carries a revoked signature"),
                    });
                }
            }
            (Some(before), None) => {
                entry_diffs.push(ModManifestLockfileEntryDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Removed,
                    from_op: Some(before.op),
                    to_op: None,
                    from_lock_level: before.lock_level_after.or(before.lock_level_before),
                    to_lock_level: None,
                    from_version: before
                        .version_after
                        .clone()
                        .or_else(|| before.version_before.clone()),
                    to_version: None,
                });
            }
            (Some(before), Some(after)) if before != after => {
                let from_lvl = before.lock_level_after.or(before.lock_level_before);
                let to_lvl = after.lock_level_after.or(after.lock_level_before);
                entry_diffs.push(ModManifestLockfileEntryDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Modified,
                    from_op: Some(before.op),
                    to_op: Some(after.op),
                    from_lock_level: from_lvl,
                    to_lock_level: to_lvl,
                    from_version: before
                        .version_after
                        .clone()
                        .or_else(|| before.version_before.clone()),
                    to_version: after
                        .version_after
                        .clone()
                        .or_else(|| after.version_before.clone()),
                });
                if let (Some(f_l), Some(t_l)) = (from_lvl, to_lvl) {
                    if t_l.security_rank() < f_l.security_rank() {
                        risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                            kind: ModManifestLockfileDeltaRiskTransitionKind::LockLevelDowngraded,
                            severity: if f_l.is_protected_or_pinned() {
                                ModManifestLockfileDeltaPatchSeverity::Critical
                            } else {
                                ModManifestLockfileDeltaPatchSeverity::Warning
                            },
                            subject: mod_id.to_owned(),
                            detail: format!(
                                "lock_level downgraded across patch revisions: {} -> {}",
                                f_l.as_str(),
                                t_l.as_str()
                            ),
                        });
                    } else if t_l.security_rank() > f_l.security_rank() {
                        risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                            kind: ModManifestLockfileDeltaRiskTransitionKind::LockLevelUpgraded,
                            severity: ModManifestLockfileDeltaPatchSeverity::Info,
                            subject: mod_id.to_owned(),
                            detail: format!(
                                "lock_level upgraded across patch revisions: {} -> {}",
                                f_l.as_str(),
                                t_l.as_str()
                            ),
                        });
                    }
                }
                if let (Some(f_sig), Some(t_sig)) =
                    (before.signature_status_after, after.signature_status_after)
                {
                    if t_sig == ModLockfileSignatureStatusView::Revoked
                        && f_sig != ModLockfileSignatureStatusView::Revoked
                    {
                        risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                            kind: ModManifestLockfileDeltaRiskTransitionKind::SignatureRevoked,
                            severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                            subject: mod_id.to_owned(),
                            detail: format!(
                                "signature status transitioned from {} to Revoked",
                                f_sig.as_str()
                            ),
                        });
                    } else if t_sig.trust_rank() < f_sig.trust_rank() {
                        risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                            kind: ModManifestLockfileDeltaRiskTransitionKind::SignatureDowngraded,
                            severity: ModManifestLockfileDeltaPatchSeverity::Warning,
                            subject: mod_id.to_owned(),
                            detail: format!(
                                "signature trust downgraded: {} -> {}",
                                f_sig.as_str(),
                                t_sig.as_str()
                            ),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    let from_prot: BTreeMap<&str, ModLockfileProtectedModOpKindView> = from
        .protected_mod_rows
        .iter()
        .map(|r| (r.mod_id.as_str(), r.op))
        .collect();
    let to_prot: BTreeMap<&str, ModLockfileProtectedModOpKindView> = to
        .protected_mod_rows
        .iter()
        .map(|r| (r.mod_id.as_str(), r.op))
        .collect();

    let mut all_prot = BTreeSet::new();
    for k in from_prot.keys() {
        all_prot.insert(*k);
    }
    for k in to_prot.keys() {
        all_prot.insert(*k);
    }

    let mut protected_mod_diffs = Vec::new();
    for mod_id in all_prot {
        match (from_prot.get(mod_id).copied(), to_prot.get(mod_id).copied()) {
            (None, Some(to_op)) => {
                protected_mod_diffs.push(ModLockfileProtectedModDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Added,
                    from_op: None,
                    to_op: Some(to_op),
                });
                if to_op == ModLockfileProtectedModOpKindView::Remove {
                    risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                        kind: ModManifestLockfileDeltaRiskTransitionKind::ProtectedModUnprotected,
                        severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                        subject: mod_id.to_owned(),
                        detail: format!("mod '{mod_id}' removed from protected_mod_ids"),
                    });
                }
            }
            (Some(from_op), None) => {
                protected_mod_diffs.push(ModLockfileProtectedModDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Removed,
                    from_op: Some(from_op),
                    to_op: None,
                });
            }
            (Some(from_op), Some(to_op)) if from_op != to_op => {
                protected_mod_diffs.push(ModLockfileProtectedModDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModManifestLockfileDeltaPatchDiffKindView::Modified,
                    from_op: Some(from_op),
                    to_op: Some(to_op),
                });
                if to_op == ModLockfileProtectedModOpKindView::Remove {
                    risk_transitions.push(ModManifestLockfileRiskTransitionRow {
                        kind: ModManifestLockfileDeltaRiskTransitionKind::ProtectedModUnprotected,
                        severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                        subject: mod_id.to_owned(),
                        detail: format!(
                            "protected_mod_ids op changed from Add to Remove for '{mod_id}'"
                        ),
                    });
                }
            }
            _ => {}
        }
    }

    entry_diffs.sort();
    protected_mod_diffs.sort();
    risk_transitions.sort();

    let mut diff = ModManifestLockfileDeltaPatchVersionDiff {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        workspace_id: to.workspace_id.clone(),
        from_sequence: from.sequence,
        to_sequence: to.sequence,
        from_patch_id: from.patch_id.clone(),
        to_patch_id: to.patch_id.clone(),
        entry_diffs,
        protected_mod_diffs,
        risk_transitions,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_diff_digest();
    diff
}

// ============================================================================
// Persist Store Read-Only Bridge (debug-overlay)
// ============================================================================

#[cfg(feature = "debug-overlay")]
fn read_persist_store_readonly(
    store: &PersistPatchStore,
    recovery: Option<&PersistRecoveryReport>,
) -> Result<ModManifestLockfileDeltaPatchPanelInput, InspectorError> {
    let active_snapshot = store
        .load_active()
        .map_err(|err| InspectorError::Asset(format!("failed to load active patch: {err}")))?
        .as_ref()
        .map(Into::into);

    let history_summaries = store
        .list_history()
        .map_err(|err| InspectorError::Asset(format!("failed to list patch history: {err}")))?;

    let mut history_snapshots = Vec::with_capacity(history_summaries.len());
    for summary in history_summaries {
        if let Some(doc) = store
            .load_history_sequence(summary.sequence)
            .map_err(|err| {
                InspectorError::Asset(format!(
                    "failed to load history sequence {}: {err}",
                    summary.sequence
                ))
            })?
        {
            history_snapshots.push((&doc).into());
        }
    }

    let quarantine_files = store
        .list_quarantine()
        .map_err(|err| InspectorError::Asset(format!("failed to list quarantine files: {err}")))?;

    Ok(ModManifestLockfileDeltaPatchPanelInput {
        active_snapshot,
        history_snapshots,
        quarantine_files,
        recovery_report: recovery.map(Into::into),
    })
}

// ============================================================================
// Internal Snapshot Construction, Filtering, Sorting & Metrics
// ============================================================================

fn build_unfiltered_snapshot(
    input: &ModManifestLockfileDeltaPatchPanelInput,
) -> ModManifestLockfileDeltaPatchPanelSnapshot {
    let mut snapshots = Vec::new();
    let mut seen_sequences = BTreeSet::new();

    if let Some(active) = &input.active_snapshot {
        seen_sequences.insert(active.sequence);
        snapshots.push(build_snapshot_row(active, true));
    }
    for hist in &input.history_snapshots {
        if seen_sequences.insert(hist.sequence) {
            snapshots.push(build_snapshot_row(hist, false));
        }
    }
    sort_snapshot_rows(
        &mut snapshots,
        ModManifestLockfileDeltaPatchSortOrder::SequenceDesc,
    );

    let quarantine_rows = build_quarantine_rows(input);
    let recovery_source = input.recovery_report.as_ref().and_then(|r| r.restored_from);
    let removed_temp_file_count = input
        .recovery_report
        .as_ref()
        .map_or(0, |r| r.removed_temp_files.len());
    let cleaned_backup_count = input
        .recovery_report
        .as_ref()
        .map_or(0, |r| r.cleaned_backups.len());

    let alerts = build_alerts(&snapshots, &quarantine_rows, recovery_source);

    let total_snapshots = snapshots.len();
    let total_entry_deltas = snapshots.iter().map(|s| s.entry_rows.len()).sum();
    let total_protected_mod_deltas = snapshots.iter().map(|s| s.protected_mod_rows.len()).sum();

    let summary = build_summary(
        total_snapshots,
        total_entry_deltas,
        total_protected_mod_deltas,
        &snapshots,
        &quarantine_rows,
        &alerts,
        recovery_source,
    );

    let mut snap = ModManifestLockfileDeltaPatchPanelSnapshot {
        schema_version: MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        filter: ModManifestLockfileDeltaPatchFilter::default(),
        summary,
        snapshots,
        quarantine_rows,
        recovery_source,
        removed_temp_file_count,
        cleaned_backup_count,
        alerts,
        state_hash_blake3_hex: String::new(),
    };
    snap.state_hash_blake3_hex = snap.compute_state_hash();
    snap
}

fn build_snapshot_row(
    input: &ModManifestLockfileDeltaPatchSnapshotInput,
    is_active: bool,
) -> ModManifestLockfileDeltaPatchSnapshotRow {
    let mut entry_rows = Vec::with_capacity(input.entry_deltas.len());
    let mut entries_added = 0usize;
    let mut entries_updated = 0usize;
    let mut entries_removed = 0usize;
    let mut protected_or_pinned_affected_count = 0usize;
    let mut approval_required_count = 0usize;
    let mut revoked_signature_count = 0usize;

    for (mod_id, delta) in &input.entry_deltas {
        match delta.op {
            ModManifestLockfileDeltaOpKindView::Add => entries_added += 1,
            ModManifestLockfileDeltaOpKindView::Update => entries_updated += 1,
            ModManifestLockfileDeltaOpKindView::Remove => entries_removed += 1,
        }
        let lock_level_before = delta.before.as_ref().map(|b| b.lock_level);
        let lock_level_after = delta.after.as_ref().map(|a| a.lock_level);
        let sig_before = delta.before.as_ref().map(|b| b.signature_status);
        let sig_after = delta.after.as_ref().map(|a| a.signature_status);
        let in_protected_mod_set = input.protected_mod_ids.contains(mod_id);
        let is_protected_or_pinned = in_protected_mod_set
            || lock_level_before.is_some_and(ModManifestLockLevelView::is_protected_or_pinned)
            || lock_level_after.is_some_and(ModManifestLockLevelView::is_protected_or_pinned);
        let is_lock_level_downgrade = match (lock_level_before, lock_level_after) {
            (Some(b), Some(a)) => a.security_rank() < b.security_rank(),
            _ => false,
        };
        let requires_approval = is_protected_or_pinned
            && (delta.op == ModManifestLockfileDeltaOpKindView::Remove || is_lock_level_downgrade);
        let has_revoked_signature = sig_after == Some(ModLockfileSignatureStatusView::Revoked)
            || (sig_after.is_none() && sig_before == Some(ModLockfileSignatureStatusView::Revoked));

        if is_protected_or_pinned {
            protected_or_pinned_affected_count += 1;
        }
        if requires_approval {
            approval_required_count += 1;
        }
        if has_revoked_signature {
            revoked_signature_count += 1;
        }

        let mut tags = BTreeSet::new();
        if let Some(b) = &delta.before {
            tags.extend(b.tags.iter().cloned());
        }
        if let Some(a) = &delta.after {
            tags.extend(a.tags.iter().cloned());
        }

        entry_rows.push(ModManifestLockfileDeltaEntryRow {
            mod_id: mod_id.clone(),
            op: delta.op,
            version_before: delta.before.as_ref().map(|b| b.version.clone()),
            version_after: delta.after.as_ref().map(|a| a.version.clone()),
            load_order_before: delta.before.as_ref().map(|b| b.load_order),
            load_order_after: delta.after.as_ref().map(|a| a.load_order),
            lock_level_before,
            lock_level_after,
            signature_status_before: sig_before,
            signature_status_after: sig_after,
            source_kind_after: delta.after.as_ref().map(|a| a.source_kind),
            asset_count_before: delta.before.as_ref().map_or(0, |b| b.asset_count),
            asset_count_after: delta.after.as_ref().map_or(0, |a| a.asset_count),
            locked_bytes_before: delta.before.as_ref().map_or(0, |b| b.locked_bytes),
            locked_bytes_after: delta.after.as_ref().map_or(0, |a| a.locked_bytes),
            dependency_count_before: delta.before.as_ref().map_or(0, |b| b.dependency_count),
            dependency_count_after: delta.after.as_ref().map_or(0, |a| a.dependency_count),
            in_protected_mod_set,
            is_protected_or_pinned,
            is_lock_level_downgrade,
            requires_approval,
            has_revoked_signature,
            tags,
        });
    }

    let mut protected_mod_rows = Vec::with_capacity(input.protected_mod_deltas.len());
    let mut protected_mods_added = 0usize;
    let mut protected_mods_removed = 0usize;
    for (mod_id, delta) in &input.protected_mod_deltas {
        let requires_approval = delta.op == ModLockfileProtectedModOpKindView::Remove;
        match delta.op {
            ModLockfileProtectedModOpKindView::Add => protected_mods_added += 1,
            ModLockfileProtectedModOpKindView::Remove => {
                protected_mods_removed += 1;
                approval_required_count += 1;
            }
        }
        protected_mod_rows.push(ModLockfileProtectedModDeltaRow {
            mod_id: mod_id.clone(),
            op: delta.op,
            requires_approval,
        });
    }

    let engine_version_changed =
        input.engine_version_before.is_some() || input.engine_version_after.is_some();
    let total_changes = entries_added
        + entries_updated
        + entries_removed
        + protected_mods_added
        + protected_mods_removed
        + usize::from(engine_version_changed);

    let has_valid_approval_token = input
        .approval_notes
        .get("approval_token")
        .is_some_and(|t| is_valid_approval_token(t));
    let approval_explicitly_denied = input
        .approval_notes
        .get("approval_decision")
        .is_some_and(|v| v.eq_ignore_ascii_case("denied") || v.eq_ignore_ascii_case("rejected"));

    let approval_status = if approval_required_count == 0
        && input.preflight_audit.status != ModManifestLockfileDeltaAuditStatusView::Blocked
    {
        ModManifestLockfileDeltaApprovalStatusView::NotRequired
    } else if approval_explicitly_denied {
        ModManifestLockfileDeltaApprovalStatusView::Denied
    } else if has_valid_approval_token {
        ModManifestLockfileDeltaApprovalStatusView::Approved
    } else {
        ModManifestLockfileDeltaApprovalStatusView::PendingApproval
    };

    let rollback_readiness = if !input.payload_digest_verified || !input.content_digest_verified {
        ModManifestLockfileDeltaRollbackReadiness::Unavailable
    } else if input.base_snapshot_blake3_hex.len() != 64
        || input.target_snapshot_blake3_hex.len() != 64
    {
        ModManifestLockfileDeltaRollbackReadiness::Degraded
    } else if approval_status == ModManifestLockfileDeltaApprovalStatusView::PendingApproval
        || approval_status == ModManifestLockfileDeltaApprovalStatusView::Denied
    {
        ModManifestLockfileDeltaRollbackReadiness::RequiresApproval
    } else {
        ModManifestLockfileDeltaRollbackReadiness::Ready
    };

    let mut audit_findings: Vec<ModManifestLockfileAuditFindingRow> = input
        .preflight_audit
        .findings
        .iter()
        .map(|f| ModManifestLockfileAuditFindingRow {
            code: f.code.clone(),
            severity: f.severity,
            target: f.target.clone(),
            message: f.message.clone(),
        })
        .collect();
    audit_findings.sort();

    sort_entry_rows(
        &mut entry_rows,
        ModManifestLockfileDeltaEntrySortOrder::ModIdAsc,
    );

    ModManifestLockfileDeltaPatchSnapshotRow {
        patch_id: input.patch_id.clone(),
        sequence: input.sequence,
        is_active,
        workspace_id: input.workspace_id.clone(),
        base_revision: input.base_revision,
        target_revision: input.target_revision,
        base_snapshot_blake3_hex: input.base_snapshot_blake3_hex.clone(),
        target_snapshot_blake3_hex: input.target_snapshot_blake3_hex.clone(),
        previous_snapshot_blake3_hex: input.previous_snapshot_blake3_hex.clone(),
        author: input.author.clone(),
        reason: input.reason.clone(),
        engine_version_before: input.engine_version_before.clone(),
        engine_version_after: input.engine_version_after.clone(),
        entries_added,
        entries_updated,
        entries_removed,
        protected_mods_added,
        protected_mods_removed,
        total_changes,
        protected_or_pinned_affected_count,
        approval_required_count,
        revoked_signature_count,
        audit_status: input.preflight_audit.status,
        approval_status,
        rollback_readiness,
        payload_blake3_hex: input.payload_blake3_hex.clone(),
        content_blake3_hex: input.content_blake3_hex.clone(),
        payload_digest_verified: input.payload_digest_verified,
        content_digest_verified: input.content_digest_verified,
        approval_notes: input.approval_notes.clone(),
        entry_rows,
        protected_mod_rows,
        audit_findings,
    }
}

fn build_quarantine_rows(
    input: &ModManifestLockfileDeltaPatchPanelInput,
) -> Vec<ModManifestLockfileDeltaPatchQuarantineRow> {
    let mut by_name: BTreeMap<String, ModManifestLockfileDeltaPatchQuarantineRow> = BTreeMap::new();
    for file_name in &input.quarantine_files {
        by_name.insert(
            file_name.clone(),
            ModManifestLockfileDeltaPatchQuarantineRow {
                file_name: file_name.clone(),
                original_path: None,
                reason: None,
            },
        );
    }
    if let Some(recovery) = &input.recovery_report {
        for q in &recovery.quarantined_files {
            let file_name = q
                .quarantined_path
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&q.quarantined_path)
                .to_owned();
            by_name.insert(
                file_name.clone(),
                ModManifestLockfileDeltaPatchQuarantineRow {
                    file_name,
                    original_path: Some(q.original_path.clone()),
                    reason: Some(q.reason.clone()),
                },
            );
        }
    }
    by_name.into_values().collect()
}

fn build_alerts(
    snapshots: &[ModManifestLockfileDeltaPatchSnapshotRow],
    quarantine_rows: &[ModManifestLockfileDeltaPatchQuarantineRow],
    recovery_source: Option<ModManifestLockfileDeltaPatchRecoverySourceView>,
) -> Vec<ModManifestLockfileDeltaPatchAlert> {
    let mut alerts = Vec::new();

    if snapshots.is_empty() {
        alerts.push(ModManifestLockfileDeltaPatchAlert {
            kind: ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot,
            severity: classify_mod_manifest_lockfile_delta_alert_severity(
                ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot,
            ),
            target: String::from("panel"),
            message: String::from("no active or historical mod manifest lockfile delta patch"),
        });
    } else if !snapshots.iter().any(|s| s.is_active) {
        alerts.push(ModManifestLockfileDeltaPatchAlert {
            kind: ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot,
            severity: classify_mod_manifest_lockfile_delta_alert_severity(
                ModManifestLockfileDeltaPatchAlertKind::MissingActiveSnapshot,
            ),
            target: String::from("active_snapshot"),
            message: String::from("active delta patch snapshot is absent; only history exists"),
        });
    }

    if let Some(
        src @ (ModManifestLockfileDeltaPatchRecoverySourceView::Backup
        | ModManifestLockfileDeltaPatchRecoverySourceView::History),
    ) = recovery_source
    {
        alerts.push(ModManifestLockfileDeltaPatchAlert {
            kind: ModManifestLockfileDeltaPatchAlertKind::RecoveryRestoredFromFallback,
            severity: classify_mod_manifest_lockfile_delta_alert_severity(
                ModManifestLockfileDeltaPatchAlertKind::RecoveryRestoredFromFallback,
            ),
            target: String::from("recovery"),
            message: format!(
                "active patch was restored from fallback source {}",
                src.as_str()
            ),
        });
    }

    for q in quarantine_rows {
        alerts.push(ModManifestLockfileDeltaPatchAlert {
            kind: ModManifestLockfileDeltaPatchAlertKind::QuarantinedCorruptFile,
            severity: classify_mod_manifest_lockfile_delta_alert_severity(
                ModManifestLockfileDeltaPatchAlertKind::QuarantinedCorruptFile,
            ),
            target: q.file_name.clone(),
            message: q
                .reason
                .clone()
                .unwrap_or_else(|| format!("quarantined corrupt file {}", q.file_name)),
        });
    }

    let mut sequences: Vec<u64> = snapshots.iter().map(|s| s.sequence).collect();
    sequences.sort_unstable();
    for pair in sequences.windows(2) {
        if pair[1] > pair[0] + 1 {
            alerts.push(ModManifestLockfileDeltaPatchAlert {
                kind: ModManifestLockfileDeltaPatchAlertKind::SequenceGapDetected,
                severity: classify_mod_manifest_lockfile_delta_alert_severity(
                    ModManifestLockfileDeltaPatchAlertKind::SequenceGapDetected,
                ),
                target: format!("seq:{}..{}", pair[0], pair[1]),
                message: format!(
                    "non-contiguous patch sequence gap detected between {} and {}",
                    pair[0], pair[1]
                ),
            });
        }
    }

    for snap in snapshots {
        if !snap.payload_digest_verified || !snap.content_digest_verified {
            alerts.push(ModManifestLockfileDeltaPatchAlert {
                kind: ModManifestLockfileDeltaPatchAlertKind::TamperedDigest,
                severity: classify_mod_manifest_lockfile_delta_alert_severity(
                    ModManifestLockfileDeltaPatchAlertKind::TamperedDigest,
                ),
                target: snap.patch_id.clone(),
                message: format!(
                    "BLAKE3 digest verification failed for patch '{}' (payload_ok={}, content_ok={})",
                    snap.patch_id, snap.payload_digest_verified, snap.content_digest_verified
                ),
            });
        }

        if snap.rollback_readiness == ModManifestLockfileDeltaRollbackReadiness::Unavailable {
            alerts.push(ModManifestLockfileDeltaPatchAlert {
                kind: ModManifestLockfileDeltaPatchAlertKind::RollbackUnavailable,
                severity: classify_mod_manifest_lockfile_delta_alert_severity(
                    ModManifestLockfileDeltaPatchAlertKind::RollbackUnavailable,
                ),
                target: snap.patch_id.clone(),
                message: format!("rollback is unavailable for patch '{}'", snap.patch_id),
            });
        }

        if snap.engine_version_before.is_some() || snap.engine_version_after.is_some() {
            alerts.push(ModManifestLockfileDeltaPatchAlert {
                kind: ModManifestLockfileDeltaPatchAlertKind::EngineVersionChanged,
                severity: classify_mod_manifest_lockfile_delta_alert_severity(
                    ModManifestLockfileDeltaPatchAlertKind::EngineVersionChanged,
                ),
                target: snap.patch_id.clone(),
                message: format!(
                    "engine_version changed from {:?} to {:?}",
                    snap.engine_version_before, snap.engine_version_after
                ),
            });
        }

        if snap.audit_status == ModManifestLockfileDeltaAuditStatusView::Blocked
            && snap.approval_status != ModManifestLockfileDeltaApprovalStatusView::Approved
        {
            alerts.push(ModManifestLockfileDeltaPatchAlert {
                kind: ModManifestLockfileDeltaPatchAlertKind::BlockedAuditFinding,
                severity: classify_mod_manifest_lockfile_delta_alert_severity(
                    ModManifestLockfileDeltaPatchAlertKind::BlockedAuditFinding,
                ),
                target: snap.patch_id.clone(),
                message: format!(
                    "patch '{}' has Blocked preflight verdict without valid approval",
                    snap.patch_id
                ),
            });
        }

        for entry in &snap.entry_rows {
            if entry.is_protected_or_pinned
                && entry.is_lock_level_downgrade
                && snap.approval_status != ModManifestLockfileDeltaApprovalStatusView::Approved
            {
                alerts.push(ModManifestLockfileDeltaPatchAlert {
                    kind: ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryDowngrade,
                    severity: classify_mod_manifest_lockfile_delta_alert_severity(
                        ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryDowngrade,
                    ),
                    target: format!("{}:{}", snap.patch_id, entry.mod_id),
                    message: format!(
                        "protected/pinned mod '{}' downgraded without approval ({:?} -> {:?})",
                        entry.mod_id, entry.lock_level_before, entry.lock_level_after
                    ),
                });
            }
            if entry.is_protected_or_pinned
                && entry.op == ModManifestLockfileDeltaOpKindView::Remove
                && snap.approval_status != ModManifestLockfileDeltaApprovalStatusView::Approved
            {
                alerts.push(ModManifestLockfileDeltaPatchAlert {
                    kind: ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryRemoval,
                    severity: classify_mod_manifest_lockfile_delta_alert_severity(
                        ModManifestLockfileDeltaPatchAlertKind::ProtectedEntryRemoval,
                    ),
                    target: format!("{}:{}", snap.patch_id, entry.mod_id),
                    message: format!(
                        "protected/pinned mod '{}' scheduled for removal without approval",
                        entry.mod_id
                    ),
                });
            }
            if entry.has_revoked_signature {
                alerts.push(ModManifestLockfileDeltaPatchAlert {
                    kind: ModManifestLockfileDeltaPatchAlertKind::RevokedSignatureDetected,
                    severity: classify_mod_manifest_lockfile_delta_alert_severity(
                        ModManifestLockfileDeltaPatchAlertKind::RevokedSignatureDetected,
                    ),
                    target: format!("{}:{}", snap.patch_id, entry.mod_id),
                    message: format!("mod '{}' has Revoked signature status", entry.mod_id),
                });
            }
            if entry.is_protected_or_pinned
                && entry.signature_status_after == Some(ModLockfileSignatureStatusView::Unsigned)
            {
                alerts.push(ModManifestLockfileDeltaPatchAlert {
                    kind: ModManifestLockfileDeltaPatchAlertKind::UnsignedProtectedEntry,
                    severity: classify_mod_manifest_lockfile_delta_alert_severity(
                        ModManifestLockfileDeltaPatchAlertKind::UnsignedProtectedEntry,
                    ),
                    target: format!("{}:{}", snap.patch_id, entry.mod_id),
                    message: format!(
                        "protected/pinned mod '{}' is unsigned after delta",
                        entry.mod_id
                    ),
                });
            }
        }

        for prot in &snap.protected_mod_rows {
            if prot.op == ModLockfileProtectedModOpKindView::Remove
                && snap.approval_status != ModManifestLockfileDeltaApprovalStatusView::Approved
            {
                alerts.push(ModManifestLockfileDeltaPatchAlert {
                    kind: ModManifestLockfileDeltaPatchAlertKind::ProtectedModSetRemoval,
                    severity: classify_mod_manifest_lockfile_delta_alert_severity(
                        ModManifestLockfileDeltaPatchAlertKind::ProtectedModSetRemoval,
                    ),
                    target: format!("{}:{}", snap.patch_id, prot.mod_id),
                    message: format!(
                        "removal of '{}' from protected_mod_ids requires explicit approval",
                        prot.mod_id
                    ),
                });
            }
        }
    }

    alerts.sort();
    alerts.dedup();
    alerts
}

fn build_summary(
    total_snapshots: usize,
    total_entry_deltas: usize,
    total_protected_mod_deltas: usize,
    visible_snapshots: &[ModManifestLockfileDeltaPatchSnapshotRow],
    quarantine_rows: &[ModManifestLockfileDeltaPatchQuarantineRow],
    alerts: &[ModManifestLockfileDeltaPatchAlert],
    recovery_source: Option<ModManifestLockfileDeltaPatchRecoverySourceView>,
) -> ModManifestLockfileDeltaPatchSummary {
    let active_sequence = visible_snapshots
        .iter()
        .find(|s| s.is_active)
        .map(|s| s.sequence);

    let mut visible_entry_deltas = 0usize;
    let mut entries_added = 0usize;
    let mut entries_updated = 0usize;
    let mut entries_removed = 0usize;
    let mut protected_mods_added = 0usize;
    let mut protected_mods_removed = 0usize;
    let mut protected_or_pinned_affected_count = 0usize;
    let mut approval_required_count = 0usize;
    let mut revoked_signature_count = 0usize;
    let mut tampered_snapshot_count = 0usize;
    let mut blocked_snapshot_count = 0usize;
    let mut warning_snapshot_count = 0usize;
    let mut approved_snapshot_count = 0usize;
    let mut signed_entry_count = 0usize;
    let mut entries_with_after_state = 0usize;
    let mut passed_approval_snapshots = 0usize;
    let mut verified_snapshots = 0usize;

    for snap in visible_snapshots {
        visible_entry_deltas += snap.entry_rows.len();
        entries_added += snap.entries_added;
        entries_updated += snap.entries_updated;
        entries_removed += snap.entries_removed;
        protected_mods_added += snap.protected_mods_added;
        protected_mods_removed += snap.protected_mods_removed;
        protected_or_pinned_affected_count += snap.protected_or_pinned_affected_count;
        approval_required_count += snap.approval_required_count;
        revoked_signature_count += snap.revoked_signature_count;

        if snap.payload_digest_verified && snap.content_digest_verified {
            verified_snapshots += 1;
        } else {
            tampered_snapshot_count += 1;
        }

        match snap.audit_status {
            ModManifestLockfileDeltaAuditStatusView::Approved => approved_snapshot_count += 1,
            ModManifestLockfileDeltaAuditStatusView::Warning => warning_snapshot_count += 1,
            ModManifestLockfileDeltaAuditStatusView::Blocked => blocked_snapshot_count += 1,
        }

        if matches!(
            snap.approval_status,
            ModManifestLockfileDeltaApprovalStatusView::NotRequired
                | ModManifestLockfileDeltaApprovalStatusView::Approved
        ) {
            passed_approval_snapshots += 1;
        }

        for entry in &snap.entry_rows {
            if let Some(sig) = entry.signature_status_after {
                entries_with_after_state += 1;
                if sig.is_signed() {
                    signed_entry_count += 1;
                }
            }
        }
    }

    let mut critical_alert_count = 0usize;
    let mut warning_alert_count = 0usize;
    let mut info_alert_count = 0usize;
    for alert in alerts {
        match alert.severity {
            ModManifestLockfileDeltaPatchSeverity::Critical => critical_alert_count += 1,
            ModManifestLockfileDeltaPatchSeverity::Warning => warning_alert_count += 1,
            ModManifestLockfileDeltaPatchSeverity::Info => info_alert_count += 1,
        }
    }

    let approval_pass_rate_bps = ratio_bps(passed_approval_snapshots, visible_snapshots.len());
    let protected_impact_bps = if visible_entry_deltas == 0 {
        0
    } else {
        ratio_bps(protected_or_pinned_affected_count, visible_entry_deltas)
    };
    let signed_coverage_bps = if entries_with_after_state == 0 {
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE
    } else {
        ratio_bps(signed_entry_count, entries_with_after_state)
    };
    let integrity_health_bps = if visible_snapshots.is_empty() {
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE
    } else {
        ratio_bps(verified_snapshots, visible_snapshots.len())
    };

    let recovery_sev = classify_mod_manifest_lockfile_delta_recovery_severity(
        recovery_source,
        quarantine_rows.len(),
    );
    let health_status = if critical_alert_count > 0
        || tampered_snapshot_count > 0
        || recovery_sev == ModManifestLockfileDeltaPatchSeverity::Critical
    {
        ModManifestLockfileDeltaPatchHealthStatus::Critical
    } else if warning_alert_count > 0
        || recovery_sev == ModManifestLockfileDeltaPatchSeverity::Warning
    {
        ModManifestLockfileDeltaPatchHealthStatus::Warning
    } else {
        ModManifestLockfileDeltaPatchHealthStatus::Healthy
    };

    let rollback_readiness = visible_snapshots.iter().find(|s| s.is_active).map_or(
        ModManifestLockfileDeltaRollbackReadiness::Unavailable,
        |s| s.rollback_readiness,
    );

    ModManifestLockfileDeltaPatchSummary {
        total_snapshots,
        visible_snapshots: visible_snapshots.len(),
        active_sequence,
        total_entry_deltas,
        visible_entry_deltas,
        total_protected_mod_deltas,
        entries_added,
        entries_updated,
        entries_removed,
        protected_mods_added,
        protected_mods_removed,
        protected_or_pinned_affected_count,
        approval_required_count,
        revoked_signature_count,
        tampered_snapshot_count,
        blocked_snapshot_count,
        warning_snapshot_count,
        approved_snapshot_count,
        quarantined_file_count: quarantine_rows.len(),
        alert_count: alerts.len(),
        critical_alert_count,
        warning_alert_count,
        info_alert_count,
        approval_pass_rate_bps,
        protected_impact_bps,
        signed_coverage_bps,
        integrity_health_bps,
        health_status,
        rollback_readiness,
    }
}

fn derive_preflight_audit(
    engine_version_before: Option<&str>,
    engine_version_after: Option<&str>,
    entry_deltas: &BTreeMap<String, ModManifestLockfileEntryDeltaInput>,
    protected_mod_deltas: &BTreeMap<String, ModLockfileProtectedModDeltaInput>,
    protected_mod_ids: &BTreeSet<String>,
) -> ModManifestLockfilePreflightAuditInput {
    let mut findings = Vec::new();
    let mut has_blocked = false;
    let mut has_warning = false;

    if let (Some(before), Some(after)) = (engine_version_before, engine_version_after) {
        has_warning = true;
        findings.push(ModManifestLockfileAuditFindingInput {
            code: String::from("ENGINE_VERSION_CHANGED"),
            severity: ModManifestLockfileDeltaPatchSeverity::Warning,
            target: String::from("engine_version"),
            message: format!("engine_version changed from {before} to {after}"),
        });
    }

    for (mod_id, delta) in entry_deltas {
        let in_protected = protected_mod_ids.contains(mod_id);
        match (delta.op, &delta.before, &delta.after) {
            (ModManifestLockfileDeltaOpKindView::Update, Some(before), Some(after)) => {
                if (before.lock_level.is_protected_or_pinned() || in_protected)
                    && after.lock_level.security_rank() < before.lock_level.security_rank()
                {
                    has_blocked = true;
                    findings.push(ModManifestLockfileAuditFindingInput {
                        code: String::from("PROTECTED_ENTRY_DOWNGRADE"),
                        severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                        target: mod_id.clone(),
                        message: format!(
                            "Update downgrades protected/pinned mod '{mod_id}' ({} -> {})",
                            before.lock_level.as_str(),
                            after.lock_level.as_str()
                        ),
                    });
                }
            }
            (ModManifestLockfileDeltaOpKindView::Remove, Some(before), _)
                if before.lock_level.is_protected_or_pinned() || in_protected =>
            {
                has_blocked = true;
                findings.push(ModManifestLockfileAuditFindingInput {
                    code: String::from("PROTECTED_ENTRY_REMOVAL"),
                    severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                    target: mod_id.clone(),
                    message: format!(
                        "Remove targets protected/pinned mod '{mod_id}' (lock_level={})",
                        before.lock_level.as_str()
                    ),
                });
            }
            _ => {}
        }
    }

    for (mod_id, delta) in protected_mod_deltas {
        if delta.op == ModLockfileProtectedModOpKindView::Remove {
            has_blocked = true;
            findings.push(ModManifestLockfileAuditFindingInput {
                code: String::from("PROTECTED_MOD_SET_REMOVAL"),
                severity: ModManifestLockfileDeltaPatchSeverity::Critical,
                target: mod_id.clone(),
                message: format!("Remove protected_mod_ids entry for '{mod_id}'"),
            });
        }
    }

    findings.sort();
    let status = if has_blocked {
        ModManifestLockfileDeltaAuditStatusView::Blocked
    } else if has_warning {
        ModManifestLockfileDeltaAuditStatusView::Warning
    } else {
        ModManifestLockfileDeltaAuditStatusView::Approved
    };
    ModManifestLockfilePreflightAuditInput { status, findings }
}

fn snapshot_matches_filter(
    row: &ModManifestLockfileDeltaPatchSnapshotRow,
    filter: &ModManifestLockfileDeltaPatchFilter,
) -> bool {
    if filter.active_only && !row.is_active {
        return false;
    }
    if filter.tampered_only && row.payload_digest_verified && row.content_digest_verified {
        return false;
    }
    if let Some(min_seq) = filter.min_sequence
        && row.sequence < min_seq
    {
        return false;
    }
    if let Some(max_seq) = filter.max_sequence
        && row.sequence > max_seq
    {
        return false;
    }
    if let Some(ws_q) = &filter.workspace_query
        && !ws_q.is_empty()
        && !row
            .workspace_id
            .to_ascii_lowercase()
            .contains(&ws_q.to_ascii_lowercase())
    {
        return false;
    }
    if let Some(id_q) = &filter.patch_id_query
        && !id_q.is_empty()
        && !row
            .patch_id
            .to_ascii_lowercase()
            .contains(&id_q.to_ascii_lowercase())
    {
        return false;
    }
    if !filter.audit_statuses.is_empty() && !filter.audit_statuses.contains(&row.audit_status) {
        return false;
    }
    if !filter.approval_statuses.is_empty()
        && !filter.approval_statuses.contains(&row.approval_status)
    {
        return false;
    }
    true
}

fn filter_requires_entry_match(filter: &ModManifestLockfileDeltaPatchFilter) -> bool {
    filter.mod_id_query.as_ref().is_some_and(|q| !q.is_empty())
        || !filter.op_kinds.is_empty()
        || !filter.lock_levels.is_empty()
        || !filter.signature_statuses.is_empty()
        || filter.protected_or_pinned_only
        || filter.requires_approval_only
}

fn entry_matches_filter(
    entry: &ModManifestLockfileDeltaEntryRow,
    filter: &ModManifestLockfileDeltaPatchFilter,
) -> bool {
    if let Some(mod_q) = &filter.mod_id_query
        && !mod_q.is_empty()
        && !entry
            .mod_id
            .to_ascii_lowercase()
            .contains(&mod_q.to_ascii_lowercase())
    {
        return false;
    }
    if !filter.op_kinds.is_empty() && !filter.op_kinds.contains(&entry.op) {
        return false;
    }
    if !filter.lock_levels.is_empty() {
        let matched = entry
            .lock_level_after
            .is_some_and(|l| filter.lock_levels.contains(&l))
            || entry
                .lock_level_before
                .is_some_and(|l| filter.lock_levels.contains(&l));
        if !matched {
            return false;
        }
    }
    if !filter.signature_statuses.is_empty() {
        let matched = entry
            .signature_status_after
            .is_some_and(|s| filter.signature_statuses.contains(&s))
            || entry
                .signature_status_before
                .is_some_and(|s| filter.signature_statuses.contains(&s));
        if !matched {
            return false;
        }
    }
    if filter.protected_or_pinned_only && !entry.is_protected_or_pinned {
        return false;
    }
    if filter.requires_approval_only && !entry.requires_approval {
        return false;
    }
    true
}

fn sort_snapshot_rows(
    rows: &mut [ModManifestLockfileDeltaPatchSnapshotRow],
    order: ModManifestLockfileDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModManifestLockfileDeltaPatchSortOrder::SequenceDesc => b
            .sequence
            .cmp(&a.sequence)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModManifestLockfileDeltaPatchSortOrder::SequenceAsc => a
            .sequence
            .cmp(&b.sequence)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModManifestLockfileDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| b.sequence.cmp(&a.sequence)),
        ModManifestLockfileDeltaPatchSortOrder::RiskDesc => b
            .audit_status
            .risk_rank()
            .cmp(&a.audit_status.risk_rank())
            .then_with(|| b.approval_required_count.cmp(&a.approval_required_count))
            .then_with(|| b.sequence.cmp(&a.sequence)),
        ModManifestLockfileDeltaPatchSortOrder::ChangeCountDesc => b
            .total_changes
            .cmp(&a.total_changes)
            .then_with(|| b.sequence.cmp(&a.sequence)),
    });
}

fn sort_entry_rows(
    rows: &mut [ModManifestLockfileDeltaEntryRow],
    order: ModManifestLockfileDeltaEntrySortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModManifestLockfileDeltaEntrySortOrder::ModIdAsc => a.mod_id.cmp(&b.mod_id),
        ModManifestLockfileDeltaEntrySortOrder::LockLevelDesc => {
            let ra = a
                .lock_level_after
                .or(a.lock_level_before)
                .map_or(0, ModManifestLockLevelView::security_rank);
            let rb = b
                .lock_level_after
                .or(b.lock_level_before)
                .map_or(0, ModManifestLockLevelView::security_rank);
            rb.cmp(&ra).then_with(|| a.mod_id.cmp(&b.mod_id))
        }
        ModManifestLockfileDeltaEntrySortOrder::OpKindAsc => {
            a.op.cmp(&b.op).then_with(|| a.mod_id.cmp(&b.mod_id))
        }
        ModManifestLockfileDeltaEntrySortOrder::LoadOrderAsc => {
            let la = a
                .load_order_after
                .or(a.load_order_before)
                .unwrap_or(u32::MAX);
            let lb = b
                .load_order_after
                .or(b.load_order_before)
                .unwrap_or(u32::MAX);
            la.cmp(&lb).then_with(|| a.mod_id.cmp(&b.mod_id))
        }
    });
}

fn ratio_bps(numerator: usize, denominator: usize) -> u32 {
    if denominator == 0 {
        return MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE;
    }
    let scaled = (numerator as u128).saturating_mul(u128::from(
        MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE,
    )) / (denominator as u128);
    u32::try_from(scaled)
        .unwrap_or(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE)
        .min(MOD_MANIFEST_LOCKFILE_DELTA_PATCH_PANEL_BPS_SCALE)
}

fn is_valid_approval_token(token: &str) -> bool {
    token.len() >= MIN_APPROVAL_TOKEN_LEN
        && token.len() <= MAX_APPROVAL_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

// ============================================================================
// Canonical Binary Encoding & Domain-Separated BLAKE3 Helpers
// ============================================================================

fn domain_blake3_hex(domain: &[u8], payload: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&[0u8]);
    hasher.update(&(payload.len() as u64).to_le_bytes());
    hasher.update(payload);
    encode_hex32(hasher.finalize().as_bytes())
}

fn encode_hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn enc_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u64).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn enc_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => {
            out.push(1);
            enc_str(out, v);
        }
        None => out.push(0),
    }
}

fn enc_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn enc_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn enc_usize(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&(v as u64).to_le_bytes());
}

fn enc_opt_u64(out: &mut Vec<u8>, v: Option<u64>) {
    match v {
        Some(n) => {
            out.push(1);
            enc_u64(out, n);
        }
        None => out.push(0),
    }
}

fn enc_opt_u32(out: &mut Vec<u8>, v: Option<u32>) {
    match v {
        Some(n) => {
            out.push(1);
            enc_u32(out, n);
        }
        None => out.push(0),
    }
}

fn encode_summary_canonical(out: &mut Vec<u8>, s: &ModManifestLockfileDeltaPatchSummary) {
    enc_usize(out, s.total_snapshots);
    enc_usize(out, s.visible_snapshots);
    enc_opt_u64(out, s.active_sequence);
    enc_usize(out, s.total_entry_deltas);
    enc_usize(out, s.visible_entry_deltas);
    enc_usize(out, s.total_protected_mod_deltas);
    enc_usize(out, s.entries_added);
    enc_usize(out, s.entries_updated);
    enc_usize(out, s.entries_removed);
    enc_usize(out, s.protected_mods_added);
    enc_usize(out, s.protected_mods_removed);
    enc_usize(out, s.protected_or_pinned_affected_count);
    enc_usize(out, s.approval_required_count);
    enc_usize(out, s.revoked_signature_count);
    enc_usize(out, s.tampered_snapshot_count);
    enc_usize(out, s.blocked_snapshot_count);
    enc_usize(out, s.warning_snapshot_count);
    enc_usize(out, s.approved_snapshot_count);
    enc_usize(out, s.quarantined_file_count);
    enc_usize(out, s.alert_count);
    enc_usize(out, s.critical_alert_count);
    enc_usize(out, s.warning_alert_count);
    enc_usize(out, s.info_alert_count);
    enc_u32(out, s.approval_pass_rate_bps);
    enc_u32(out, s.protected_impact_bps);
    enc_u32(out, s.signed_coverage_bps);
    enc_u32(out, s.integrity_health_bps);
    enc_str(out, s.health_status.as_str());
    enc_str(out, s.rollback_readiness.as_str());
}

fn encode_panel_snapshot_canonical(
    out: &mut Vec<u8>,
    snap: &ModManifestLockfileDeltaPatchPanelSnapshot,
) {
    enc_u32(out, snap.schema_version);
    encode_summary_canonical(out, &snap.summary);
    enc_usize(out, snap.snapshots.len());
    for row in &snap.snapshots {
        enc_str(out, &row.patch_id);
        enc_u64(out, row.sequence);
        out.push(u8::from(row.is_active));
        enc_str(out, &row.workspace_id);
        enc_u64(out, row.base_revision);
        enc_u64(out, row.target_revision);
        enc_str(out, &row.base_snapshot_blake3_hex);
        enc_str(out, &row.target_snapshot_blake3_hex);
        enc_opt_str(out, row.previous_snapshot_blake3_hex.as_deref());
        enc_str(out, &row.author);
        enc_str(out, &row.reason);
        enc_opt_str(out, row.engine_version_before.as_deref());
        enc_opt_str(out, row.engine_version_after.as_deref());
        enc_str(out, row.audit_status.as_str());
        enc_str(out, row.approval_status.as_str());
        enc_str(out, row.rollback_readiness.as_str());
        enc_str(out, &row.payload_blake3_hex);
        enc_str(out, &row.content_blake3_hex);
        out.push(u8::from(row.payload_digest_verified));
        out.push(u8::from(row.content_digest_verified));
        enc_usize(out, row.approval_notes.len());
        for (k, v) in &row.approval_notes {
            enc_str(out, k);
            enc_str(out, v);
        }
        enc_usize(out, row.entry_rows.len());
        for e in &row.entry_rows {
            enc_str(out, &e.mod_id);
            enc_str(out, e.op.as_str());
            enc_opt_str(out, e.version_before.as_deref());
            enc_opt_str(out, e.version_after.as_deref());
            enc_opt_u32(out, e.load_order_before);
            enc_opt_u32(out, e.load_order_after);
            enc_opt_str(
                out,
                e.lock_level_before.map(ModManifestLockLevelView::as_str),
            );
            enc_opt_str(
                out,
                e.lock_level_after.map(ModManifestLockLevelView::as_str),
            );
            enc_opt_str(
                out,
                e.signature_status_before
                    .map(ModLockfileSignatureStatusView::as_str),
            );
            enc_opt_str(
                out,
                e.signature_status_after
                    .map(ModLockfileSignatureStatusView::as_str),
            );
            enc_usize(out, e.asset_count_before);
            enc_usize(out, e.asset_count_after);
            enc_u64(out, e.locked_bytes_before);
            enc_u64(out, e.locked_bytes_after);
            enc_usize(out, e.dependency_count_before);
            enc_usize(out, e.dependency_count_after);
            out.push(u8::from(e.in_protected_mod_set));
            out.push(u8::from(e.is_protected_or_pinned));
            out.push(u8::from(e.is_lock_level_downgrade));
            out.push(u8::from(e.requires_approval));
            out.push(u8::from(e.has_revoked_signature));
            enc_usize(out, e.tags.len());
            for tag in &e.tags {
                enc_str(out, tag);
            }
        }
        enc_usize(out, row.protected_mod_rows.len());
        for p in &row.protected_mod_rows {
            enc_str(out, &p.mod_id);
            enc_str(out, p.op.as_str());
            out.push(u8::from(p.requires_approval));
        }
        enc_usize(out, row.audit_findings.len());
        for f in &row.audit_findings {
            enc_str(out, &f.code);
            enc_str(out, f.severity.as_str());
            enc_str(out, &f.target);
            enc_str(out, &f.message);
        }
    }
    enc_usize(out, snap.quarantine_rows.len());
    for q in &snap.quarantine_rows {
        enc_str(out, &q.file_name);
        enc_opt_str(out, q.original_path.as_deref());
        enc_opt_str(out, q.reason.as_deref());
    }
    enc_opt_str(
        out,
        snap.recovery_source
            .map(ModManifestLockfileDeltaPatchRecoverySourceView::as_str),
    );
    enc_usize(out, snap.removed_temp_file_count);
    enc_usize(out, snap.cleaned_backup_count);
    enc_usize(out, snap.alerts.len());
    for a in &snap.alerts {
        enc_str(out, a.kind.as_str());
        enc_str(out, a.severity.as_str());
        enc_str(out, &a.target);
        enc_str(out, &a.message);
    }
}

fn encode_version_diff_canonical(
    out: &mut Vec<u8>,
    diff: &ModManifestLockfileDeltaPatchVersionDiff,
) {
    enc_u32(out, diff.schema_version);
    enc_str(out, &diff.workspace_id);
    enc_u64(out, diff.from_sequence);
    enc_u64(out, diff.to_sequence);
    enc_str(out, &diff.from_patch_id);
    enc_str(out, &diff.to_patch_id);
    enc_usize(out, diff.entry_diffs.len());
    for e in &diff.entry_diffs {
        enc_str(out, &e.mod_id);
        enc_str(out, e.diff_kind.as_str());
        enc_opt_str(
            out,
            e.from_op.map(ModManifestLockfileDeltaOpKindView::as_str),
        );
        enc_opt_str(out, e.to_op.map(ModManifestLockfileDeltaOpKindView::as_str));
        enc_opt_str(out, e.from_lock_level.map(ModManifestLockLevelView::as_str));
        enc_opt_str(out, e.to_lock_level.map(ModManifestLockLevelView::as_str));
        enc_opt_str(out, e.from_version.as_deref());
        enc_opt_str(out, e.to_version.as_deref());
    }
    enc_usize(out, diff.protected_mod_diffs.len());
    for p in &diff.protected_mod_diffs {
        enc_str(out, &p.mod_id);
        enc_str(out, p.diff_kind.as_str());
        enc_opt_str(
            out,
            p.from_op.map(ModLockfileProtectedModOpKindView::as_str),
        );
        enc_opt_str(out, p.to_op.map(ModLockfileProtectedModOpKindView::as_str));
    }
    enc_usize(out, diff.risk_transitions.len());
    for r in &diff.risk_transitions {
        enc_str(out, r.kind.as_str());
        enc_str(out, r.severity.as_str());
        enc_str(out, &r.subject);
        enc_str(out, &r.detail);
    }
}

fn encode_validation_report_canonical(
    out: &mut Vec<u8>,
    report: &ModManifestLockfileDeltaValidationReport,
) {
    enc_u32(out, report.schema_version);
    enc_str(out, &report.panel_state_hash_blake3_hex);
    out.push(u8::from(report.passed));
    enc_str(out, report.health_status.as_str());
    enc_str(out, report.rollback_readiness.as_str());
    encode_summary_canonical(out, &report.summary);
    enc_usize(out, report.alerts.len());
    for a in &report.alerts {
        enc_str(out, a.kind.as_str());
        enc_str(out, a.severity.as_str());
        enc_str(out, &a.target);
        enc_str(out, &a.message);
    }
}

// ============================================================================
// Canonical LF RON & Deterministic JSON Serialization Helpers
// ============================================================================

fn serialize_canonical_ron_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), InspectorError> {
    let config = ron::ser::PrettyConfig::new()
        .depth_limit(16)
        .struct_names(true)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line(String::from("\n"));
    let raw =
        ron::ser::to_string_pretty(value, config).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
    out.clear();
    for ch in raw.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn deserialize_ron_str<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, InspectorError> {
    let normalized = if raw.contains('\r') {
        std::borrow::Cow::Owned(raw.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    ron::from_str(&normalized).map_err(|err| InspectorError::Serialization {
        format: "ron",
        message: err.to_string(),
    })
}

fn serialize_deterministic_json_into<T: Serialize>(
    value: &T,
    out: &mut String,
) -> Result<(), InspectorError> {
    let raw = serde_json::to_string_pretty(value).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })?;
    out.clear();
    for ch in raw.chars() {
        if ch != '\r' {
            out.push(ch);
        }
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Ok(())
}

fn deserialize_json_str<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, InspectorError> {
    serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
        format: "json",
        message: err.to_string(),
    })
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::mod_manifest::{ModId, ModSemVer};
    use unbound_engine_assets::mod_manifest_lockfile_delta_patch::{
        ModLockfileAssetChecksum, ModLockfileCompatConstraint, ModLockfileSourceRecord,
        plan_mod_manifest_lockfile_delta,
    };

    fn hex_seed(seed: &str) -> String {
        encode_hex32(blake3::hash(seed.as_bytes()).as_bytes())
    }

    fn sample_assets_entry(
        id: &str,
        ver: (u32, u32, u32),
        load_order: u32,
        lock_level: ModManifestLockLevel,
    ) -> ModManifestLockfileEntry {
        let mut assets = BTreeMap::new();
        assets.insert(
            format!("textures/{id}.png"),
            ModLockfileAssetChecksum::from_bytes(format!("bytes:{id}:{ver:?}").as_bytes()),
        );
        ModManifestLockfileEntry {
            mod_id: ModId::parse(id.to_owned()).expect("valid mod id"),
            version: ModSemVer::new(ver.0, ver.1, ver.2),
            load_order,
            lock_level,
            manifest_blake3_hex: hex_seed(&format!("manifest:{id}:{ver:?}")),
            content_blake3_hex: hex_seed(&format!("content:{id}:{ver:?}")),
            assets,
            source: ModLockfileSourceRecord {
                source_kind: ModLockfileSourceKind::OfficialRegistry,
                source_uri: format!("https://mods.unbound.dev/pkg/{id}"),
                signature_status: ModLockfileSignatureStatus::TrustedSignature,
                signer_fingerprint_hex: Some(hex_seed("signer")),
                signature_blake3_hex: Some(hex_seed(&format!("sig:{id}:{ver:?}"))),
            },
            compat: ModLockfileCompatConstraint {
                min_engine_version: ModSemVer::new(0, 1, 0),
                max_engine_version: Some(ModSemVer::new(2, 0, 0)),
            },
            dependencies: Vec::new(),
            tags: BTreeSet::from([String::from("core")]),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn empty_panel_snapshot_is_deterministic_and_roundtrips() {
        let panel = ModManifestLockfileDeltaPatchPanel::from_input(
            &ModManifestLockfileDeltaPatchPanelInput::default(),
        );
        let snap = panel.snapshot();
        assert_eq!(snap.summary.total_snapshots, 0);
        assert_eq!(
            snap.summary.health_status,
            ModManifestLockfileDeltaPatchHealthStatus::Warning
        );
        assert_eq!(
            snap.summary.rollback_readiness,
            ModManifestLockfileDeltaRollbackReadiness::Unavailable
        );
        snap.verify_state_hash().expect("state hash valid");

        let mut buf = String::from("dirty");
        snap.to_canonical_ron_into(&mut buf).expect("ron");
        assert!(buf.ends_with('\n') && !buf.contains('\r'));
        let ron_rt = ModManifestLockfileDeltaPatchPanelSnapshot::from_ron_str(&buf).expect("rt");
        assert_eq!(&ron_rt, snap);

        snap.to_deterministic_json_into(&mut buf).expect("json");
        assert!(buf.ends_with('\n') && !buf.contains('\r'));
        let json_rt = ModManifestLockfileDeltaPatchPanelSnapshot::from_json_str(&buf).expect("rt");
        assert_eq!(&json_rt, snap);
    }

    #[test]
    fn simulate_apply_and_rollback_verifies_idempotency_and_protected_gates() {
        let core = sample_assets_entry("core-lib", (1, 0, 0), 0, ModManifestLockLevel::Protected);
        let ui = sample_assets_entry("ui-pack", (1, 0, 0), 1, ModManifestLockLevel::Standard);

        let base = ModManifestLockfileSnapshot::builder("ws-unit", 1, ModSemVer::new(0, 5, 0))
            .with_entry(core.clone())
            .with_entry(ui)
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("base");

        let mut downgraded_core = core.clone();
        downgraded_core.lock_level = ModManifestLockLevel::Standard;
        let target = ModManifestLockfileSnapshot::builder("ws-unit", 2, ModSemVer::new(0, 5, 0))
            .with_entry(downgraded_core)
            .with_protected_mod(core.mod_id.clone())
            .build()
            .expect("target");

        let patch = plan_mod_manifest_lockfile_delta(&base, &target).expect("plan");

        // 无审批令牌时必须被受保护门控拦截。
        let blocked = ModManifestLockfileDeltaPatchPanel::simulate_apply_and_rollback(
            &base,
            &patch,
            &ModManifestLockfileDeltaPreflightOptions::default(),
        );
        assert!(!blocked.preflight_passed);
        assert!(!blocked.apply_succeeded);
        assert!(blocked.protected_gate_triggered);

        // 持有有效审批令牌时应完成应用、幂等重放与回滚还原验证。
        let opts = ModManifestLockfileDeltaPreflightOptions::default()
            .with_approval_token("APPROVE-SEC-2026-UNIT");
        let ok =
            ModManifestLockfileDeltaPatchPanel::simulate_apply_and_rollback(&base, &patch, &opts);
        assert!(ok.preflight_passed);
        assert!(ok.apply_succeeded);
        assert!(ok.idempotent_replay_verified);
        assert!(ok.rollback_succeeded);
        assert!(ok.rollback_roundtrip_verified);
        assert!(ok.failure_reason.is_none());
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn persist_store_readonly_bridge_unit_roundtrip() {
        use std::path::{Path, PathBuf};
        use std::sync::atomic::{AtomicU64, Ordering};
        use unbound_engine_persist::mod_manifest_lockfile_delta_patch_store::{
            ModManifestLockfileBaselineSnapshot, ModManifestLockfileDeltaAssetChecksum,
            ModManifestLockfileDeltaCompatConstraint, ModManifestLockfileDeltaEntryRecord,
            ModManifestLockfileDeltaLockLevel, ModManifestLockfileDeltaPatchSnapshot,
            ModManifestLockfileDeltaSignatureStatus, ModManifestLockfileDeltaSourceKind,
            ModManifestLockfileDeltaSourceRecord,
        };

        struct TempDirGuard {
            path: PathBuf,
        }

        impl TempDirGuard {
            fn new() -> Self {
                static COUNTER: AtomicU64 = AtomicU64::new(0);
                let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "unbound_engine_inspector_lockfile_unit_bridge_{}_{}",
                    std::process::id(),
                    seq
                ));
                let _ = std::fs::remove_dir_all(&path);
                std::fs::create_dir_all(&path).expect("create temp dir");
                Self { path }
            }

            fn path(&self) -> &Path {
                &self.path
            }
        }

        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }

        let dir = TempDirGuard::new();
        let store = PersistPatchStore::open(dir.path()).expect("open persist store");

        let make_entry = |mod_id: &str, version: &str, load_order: u32| {
            ModManifestLockfileDeltaEntryRecord::new(
                mod_id,
                version,
                load_order,
                ModManifestLockfileDeltaLockLevel::Standard,
                blake3::hash(format!("m:{mod_id}:{version}").as_bytes())
                    .to_hex()
                    .to_string(),
                blake3::hash(format!("c:{mod_id}:{version}").as_bytes())
                    .to_hex()
                    .to_string(),
                ModManifestLockfileDeltaSourceRecord {
                    source_kind: ModManifestLockfileDeltaSourceKind::OfficialRegistry,
                    source_uri: format!("https://mods.unbound.dev/pkg/{mod_id}"),
                    signature_status: ModManifestLockfileDeltaSignatureStatus::TrustedSignature,
                    signer_fingerprint_hex: Some(blake3::hash(b"unit-signer").to_hex().to_string()),
                    signature_blake3_hex: Some(
                        blake3::hash(format!("s:{mod_id}:{version}").as_bytes())
                            .to_hex()
                            .to_string(),
                    ),
                },
                ModManifestLockfileDeltaCompatConstraint {
                    min_engine_version: String::from("0.1.0"),
                    max_engine_version: Some(String::from("2.0.0")),
                },
            )
            .expect("valid persist entry")
            .with_asset(
                format!("assets/{mod_id}.bin"),
                ModManifestLockfileDeltaAssetChecksum::from_bytes(b"unit-bytes"),
            )
        };

        let base = ModManifestLockfileBaselineSnapshot {
            workspace_id: String::from("ws.unit.bridge"),
            revision: 1,
            engine_version: String::from("0.5.0"),
            entries: BTreeMap::from([(String::from("ui-pack"), make_entry("ui-pack", "1.0.0", 0))]),
            protected_mod_ids: BTreeSet::new(),
        };
        let mut target = base.clone();
        target.revision = 2;
        target
            .entries
            .insert(String::from("audio-hd"), make_entry("audio-hd", "0.2.0", 1));

        let snap = ModManifestLockfileDeltaPatchSnapshot::from_baselines(
            "unit-patch-1",
            1,
            "unit-tester",
            "add audio-hd",
            None,
            &base,
            &target,
            BTreeMap::new(),
        )
        .expect("build persist patch snapshot");
        store.save_snapshot(&snap).expect("save snapshot");

        let panel = ModManifestLockfileDeltaPatchPanel::from_persist_store_readonly(&store)
            .expect("readonly bridge");
        assert_eq!(panel.snapshot().summary.total_snapshots, 1);
        assert_eq!(panel.snapshot().summary.active_sequence, Some(1));
        assert!(panel.snapshot().snapshots[0].content_digest_verified);
        panel.snapshot().verify_state_hash().expect("hash valid");
    }
}
