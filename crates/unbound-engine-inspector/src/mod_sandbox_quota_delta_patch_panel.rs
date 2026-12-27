//! Mod 沙箱资源配额增量补丁审计无头检视面板（Spec #293）。
//!
//! 本模块提供纯无头、零浮点、零墙钟、零随机的 Mod 沙箱资源配额增量补丁只读检视模型：
//! - 聚合多版本补丁快照（活跃快照 + 有界历史快照），校验业务载荷 BLAKE3、信封内容 BLAKE3 与
//!   跨版本基线摘要链连续性，识别篡改、漂移与损坏隔离区文件；
//! - 对单条 Mod 配额增量执行整数级硬上限检查（内存/CPU 预算/帧时间片/文件句柄/资产缓存/速率阈值）、
//!   高危提权扩容检测、锁定配额未授权变更检测、内容摘要校验放宽检测及黑名单扩展名移除检测；
//! - 计算确定性万分比指标（`high_risk_exposure_bps`、`ceiling_compliance_bps`）、按配置档案聚合汇总、
//!   多维过滤与稳定排序、跨版本两版快照结构化差异与风险迁移评级；
//! - 输出带域分离 BLAKE3 状态指纹的 [`ModSandboxQuotaDeltaPatchPanelSnapshot`]，支持规范 LF 换行
//!   RON / JSON 严格往返、篡改拒绝与 `*_into(&mut String)` 复用缓冲导出，并提供一键诊断摘要；
//! - 内置上游 `unbound_engine_assets::mod_sandbox_quota_delta_patch` 直接投影桥接，并在
//!   `#[cfg(feature = "debug-overlay")]` 下提供对 `unbound_engine_persist::mod_sandbox_quota_delta_patch_store`
//!   的只读投影桥接（绝不修改磁盘状态或触碰 `overlay.rs`）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use ron::ser::PrettyConfig;
use serde::{Deserialize, Serialize};
use unbound_engine_assets::mod_sandbox_quota::ModSandboxQuotaPreset;
use unbound_engine_assets::mod_sandbox_quota_delta_patch::{
    ModSandboxQuotaDeltaDiagnosticReport, ModSandboxQuotaDeltaDiagnosticSeverity,
    ModSandboxQuotaDeltaPatch, ModSandboxQuotaScalarField, ModSandboxQuotaSetField,
    ModSandboxQuotaSetOpKind,
};

use crate::error::InspectorError;

/// Mod 沙箱资源配额增量补丁检视面板快照模式版本号。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 检视面板快照域分离 BLAKE3 状态指纹前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-sandbox-quota-delta-patch-panel:v1\0";

/// 跨版本补丁差异视图域分离 BLAKE3 摘要前缀。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound-engine-inspector:mod-sandbox-quota-delta-patch-diff:v1\0";

/// 确定性整数万分比标度（`10_000 = 100.00%`）。
pub const MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// 单个 Mod 沙箱内存配额系统硬上限（4 GiB）。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// 单个 Mod 沙箱 CPU 预算系统硬上限（1_000_000 微秒）。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_CPU_BUDGET_US: u64 = 1_000_000;

/// 单个 Mod 沙箱单帧时间片系统硬上限（16_667 微秒）。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FRAME_SLICE_US: u64 = 16_667;

/// 单个 Mod 沙箱文件句柄数系统硬上限。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FILE_HANDLES: u32 = 4096;

/// 单个 Mod 沙箱资产缓存字节数系统硬上限（2 GiB）。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_ASSET_CACHE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// 单个 Mod 沙箱速率阈值系统硬上限（ops/sec）。
pub const MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_RATE_OPS_PER_SEC: u64 = 1_000_000;

/// 检视面板统一严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaPatchSeverity {
    /// 常规信息。
    Info,
    /// 需要关注的告警。
    Warning,
    /// 阻断级安全或完整性问题。
    Blocking,
}

impl ModSandboxQuotaDeltaPatchSeverity {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }

    /// 返回数值严重等级（越大越严重）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Blocking => 2,
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaPatchHealthStatus {
    /// 无告警且无阻断。
    Healthy,
    /// 存在告警但无阻断。
    Warning,
    /// 存在阻断级问题。
    Blocking,
}

impl ModSandboxQuotaDeltaPatchHealthStatus {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Warning => "Warning",
            Self::Blocking => "Blocking",
        }
    }
}

/// Mod 沙箱配额权限档位只读视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaTierView {
    /// 严格受限沙箱。
    Strict,
    /// 标准沙箱。
    Standard,
    /// 自定义配额档位。
    Custom,
    /// 提权高配额档位。
    Elevated,
}

impl ModSandboxQuotaTierView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Standard => "Standard",
            Self::Custom => "Custom",
            Self::Elevated => "Elevated",
        }
    }

    /// 返回权限宽松度排序（越高越宽松）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Strict => 0,
            Self::Standard => 1,
            Self::Custom => 2,
            Self::Elevated => 3,
        }
    }
}

/// Mod 沙箱配额锁定/保护策略只读视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaLockPolicyView {
    /// 未锁定，允许常规增量调整。
    Unlocked,
    /// 锁定配额上限，禁止未经审批放宽上限或删除。
    LockCeiling,
    /// 不可变锁定，禁止未经审批的任何修改或删除。
    Immutable,
}

impl ModSandboxQuotaLockPolicyView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unlocked => "Unlocked",
            Self::LockCeiling => "LockCeiling",
            Self::Immutable => "Immutable",
        }
    }

    /// 返回保护强度排序（越高越严格）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Unlocked => 0,
            Self::LockCeiling => 1,
            Self::Immutable => 2,
        }
    }

    /// 是否处于受保护/锁定状态。
    #[must_use]
    pub const fn is_locked(self) -> bool {
        !matches!(self, Self::Unlocked)
    }
}

/// 增量补丁操作类别只读视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaOpKindView {
    /// 新增 Mod 配额条目。
    Add,
    /// 修改已有 Mod 配额条目。
    Modify,
    /// 移除已有 Mod 配额条目。
    Remove,
}

impl ModSandboxQuotaDeltaOpKindView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Modify => "Modify",
            Self::Remove => "Remove",
        }
    }

    /// 返回稳定排序序号。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Remove => 2,
        }
    }
}

/// 预检审计状态只读视图。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum ModSandboxQuotaDeltaAuditStatusView {
    /// 预检完全通过。
    #[default]
    Clean,
    /// 存在告警项。
    Warning,
    /// 存在阻断违规。
    Blocked,
}

impl ModSandboxQuotaDeltaAuditStatusView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Warning => "Warning",
            Self::Blocked => "Blocked",
        }
    }
}

/// 补丁审批状态只读视图。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum ModSandboxQuotaDeltaApprovalStatusView {
    /// 已审批通过。
    #[default]
    Approved,
    /// 已带特权覆写审批通过（允许受保护/提权放宽）。
    ApprovedWithOverride,
    /// 等待人工安全评审。
    PendingReview,
    /// 已被审批拒绝。
    Rejected,
}

impl ModSandboxQuotaDeltaApprovalStatusView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::ApprovedWithOverride => "ApprovedWithOverride",
            Self::PendingReview => "PendingReview",
            Self::Rejected => "Rejected",
        }
    }
}

/// 持久化存储自愈恢复来源只读视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaPatchRecoverySourceView {
    /// 主文件完好，未触发降级。
    ActiveIntact,
    /// 主文件异常，已从 `.bak` 备份恢复。
    BackupRestored,
    /// 主备均异常，已从历史快照恢复。
    HistoryRestored,
    /// 全部文件不可用，已降级为空状态。
    DegradedToEmpty,
}

impl ModSandboxQuotaDeltaPatchRecoverySourceView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveIntact => "ActiveIntact",
            Self::BackupRestored => "BackupRestored",
            Self::HistoryRestored => "HistoryRestored",
            Self::DegradedToEmpty => "DegradedToEmpty",
        }
    }
}

/// 检视面板告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaPatchAlertKind {
    /// 补丁业务载荷 BLAKE3 摘要校验失败。
    PayloadDigestTampered,
    /// 补丁信封内容 BLAKE3 摘要校验失败。
    ContentDigestTampered,
    /// 补丁基线目录摘要与预期或前驱目标摘要漂移。
    BaselineDigestDrift,
    /// 预检审计状态为 `Blocked`。
    PreflightAuditBlocked,
    /// 预检审计状态为 `Warning`。
    PreflightAuditWarning,
    /// 补丁审批处于待评审或被拒绝状态。
    PatchApprovalPendingOrRejected,
    /// 配额数值超出系统硬上限或帧时间片超过 CPU 预算。
    HardCeilingExceeded,
    /// 未经审批的高危提权或资源配额扩容。
    UnapprovedPrivilegeEscalation,
    /// 未经审批修改或移除锁定/受保护 Mod 沙箱配额。
    LockedQuotaUnauthorizedMutation,
    /// 放宽了资产内容摘要强制校验要求。
    DigestRequirementRelaxed,
    /// 移除了危险文件扩展名黑名单条目。
    DenylistRemoved,
    /// 配置档案标识符发生变更。
    ProfileMetadataChanged,
    /// 持久化存储触发 SafeRecover 降级恢复。
    SafeRecoverFallback,
    /// 存在损坏/篡改文件被隔离至隔离区。
    QuarantinedCorruptArtifact,
    /// 当前检视目录为空，无可用补丁快照。
    EmptyPatchCatalog,
}

impl ModSandboxQuotaDeltaPatchAlertKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PayloadDigestTampered => "PayloadDigestTampered",
            Self::ContentDigestTampered => "ContentDigestTampered",
            Self::BaselineDigestDrift => "BaselineDigestDrift",
            Self::PreflightAuditBlocked => "PreflightAuditBlocked",
            Self::PreflightAuditWarning => "PreflightAuditWarning",
            Self::PatchApprovalPendingOrRejected => "PatchApprovalPendingOrRejected",
            Self::HardCeilingExceeded => "HardCeilingExceeded",
            Self::UnapprovedPrivilegeEscalation => "UnapprovedPrivilegeEscalation",
            Self::LockedQuotaUnauthorizedMutation => "LockedQuotaUnauthorizedMutation",
            Self::DigestRequirementRelaxed => "DigestRequirementRelaxed",
            Self::DenylistRemoved => "DenylistRemoved",
            Self::ProfileMetadataChanged => "ProfileMetadataChanged",
            Self::SafeRecoverFallback => "SafeRecoverFallback",
            Self::QuarantinedCorruptArtifact => "QuarantinedCorruptArtifact",
            Self::EmptyPatchCatalog => "EmptyPatchCatalog",
        }
    }
}

/// 跨版本单条 Mod 配额增量差异类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaDeltaPatchDiffKindView {
    /// 目标版本新增的增量 Mod。
    Added,
    /// 目标版本移除的增量 Mod。
    Removed,
    /// 两版本均存在但内容/风险发生变化。
    Changed,
    /// 两版本完全一致。
    Unchanged,
}

impl ModSandboxQuotaDeltaPatchDiffKindView {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Changed => "Changed",
            Self::Unchanged => "Unchanged",
        }
    }
}

/// 跨版本整体风险迁移类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModSandboxQuotaRiskTransitionKind {
    /// 严重级别与高危计数均无变化。
    Unchanged,
    /// 风险收敛或严重级别下降。
    Improved,
    /// 告警或高危提权数量上升（非新增阻断）。
    Escalated,
    /// 从非阻断升级为阻断，或阻断数量增加。
    NewBlocking,
    /// 阻断状态完全清除。
    BlockingCleared,
}

impl ModSandboxQuotaRiskTransitionKind {
    /// 返回稳定字符串名称。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "Unchanged",
            Self::Improved => "Improved",
            Self::Escalated => "Escalated",
            Self::NewBlocking => "NewBlocking",
            Self::BlockingCleared => "BlockingCleared",
        }
    }
}

/// 快照列表排序策略。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum ModSandboxQuotaDeltaPatchSortOrder {
    /// 按逻辑序号升序。
    #[default]
    SequenceAsc,
    /// 按逻辑序号降序。
    SequenceDesc,
    /// 按最高严重级别降序，其次按逻辑序号降序。
    SeverityDesc,
    /// 按高危提权扩容数降序，其次按逻辑序号降序。
    PrivilegeEscalationsDesc,
    /// 按补丁 ID 字典序升序。
    PatchIdAsc,
}

/// 单个补丁内 Mod 配额增量条目排序策略。
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum ModSandboxQuotaDeltaEntrySortOrder {
    /// 按 `mod_id` 字典序升序。
    #[default]
    ModIdAsc,
    /// 按严重级别降序，其次按 `mod_id` 升序。
    SeverityDesc,
    /// 按锁定保护强度降序，其次按 `mod_id` 升序。
    LockPolicyDesc,
    /// 按内存净增量降序，其次按 `mod_id` 升序。
    MemoryDeltaDesc,
}

/// 将预检审计状态映射为统一严重级别。
#[must_use]
pub const fn classify_sandbox_quota_audit_severity(
    status: ModSandboxQuotaDeltaAuditStatusView,
) -> ModSandboxQuotaDeltaPatchSeverity {
    match status {
        ModSandboxQuotaDeltaAuditStatusView::Clean => ModSandboxQuotaDeltaPatchSeverity::Info,
        ModSandboxQuotaDeltaAuditStatusView::Warning => ModSandboxQuotaDeltaPatchSeverity::Warning,
        ModSandboxQuotaDeltaAuditStatusView::Blocked => ModSandboxQuotaDeltaPatchSeverity::Blocking,
    }
}

/// 将补丁审批状态映射为统一严重级别。
#[must_use]
pub const fn classify_sandbox_quota_approval_severity(
    approval: ModSandboxQuotaDeltaApprovalStatusView,
) -> ModSandboxQuotaDeltaPatchSeverity {
    match approval {
        ModSandboxQuotaDeltaApprovalStatusView::Approved
        | ModSandboxQuotaDeltaApprovalStatusView::ApprovedWithOverride => {
            ModSandboxQuotaDeltaPatchSeverity::Info
        }
        ModSandboxQuotaDeltaApprovalStatusView::PendingReview => {
            ModSandboxQuotaDeltaPatchSeverity::Warning
        }
        ModSandboxQuotaDeltaApprovalStatusView::Rejected => {
            ModSandboxQuotaDeltaPatchSeverity::Blocking
        }
    }
}

/// 将存储自愈恢复来源映射为统一严重级别。
#[must_use]
pub const fn classify_sandbox_quota_recovery_severity(
    source: ModSandboxQuotaDeltaPatchRecoverySourceView,
) -> ModSandboxQuotaDeltaPatchSeverity {
    match source {
        ModSandboxQuotaDeltaPatchRecoverySourceView::ActiveIntact => {
            ModSandboxQuotaDeltaPatchSeverity::Info
        }
        ModSandboxQuotaDeltaPatchRecoverySourceView::BackupRestored
        | ModSandboxQuotaDeltaPatchRecoverySourceView::HistoryRestored => {
            ModSandboxQuotaDeltaPatchSeverity::Warning
        }
        ModSandboxQuotaDeltaPatchRecoverySourceView::DegradedToEmpty => {
            ModSandboxQuotaDeltaPatchSeverity::Blocking
        }
    }
}

/// 将告警类别映射为默认基准严重级别。
#[must_use]
pub const fn classify_sandbox_quota_alert_severity(
    kind: ModSandboxQuotaDeltaPatchAlertKind,
) -> ModSandboxQuotaDeltaPatchSeverity {
    match kind {
        ModSandboxQuotaDeltaPatchAlertKind::PayloadDigestTampered
        | ModSandboxQuotaDeltaPatchAlertKind::ContentDigestTampered
        | ModSandboxQuotaDeltaPatchAlertKind::BaselineDigestDrift
        | ModSandboxQuotaDeltaPatchAlertKind::PreflightAuditBlocked
        | ModSandboxQuotaDeltaPatchAlertKind::HardCeilingExceeded
        | ModSandboxQuotaDeltaPatchAlertKind::UnapprovedPrivilegeEscalation
        | ModSandboxQuotaDeltaPatchAlertKind::LockedQuotaUnauthorizedMutation => {
            ModSandboxQuotaDeltaPatchSeverity::Blocking
        }
        ModSandboxQuotaDeltaPatchAlertKind::PreflightAuditWarning
        | ModSandboxQuotaDeltaPatchAlertKind::PatchApprovalPendingOrRejected
        | ModSandboxQuotaDeltaPatchAlertKind::DigestRequirementRelaxed
        | ModSandboxQuotaDeltaPatchAlertKind::DenylistRemoved
        | ModSandboxQuotaDeltaPatchAlertKind::SafeRecoverFallback
        | ModSandboxQuotaDeltaPatchAlertKind::QuarantinedCorruptArtifact => {
            ModSandboxQuotaDeltaPatchSeverity::Warning
        }
        ModSandboxQuotaDeltaPatchAlertKind::ProfileMetadataChanged
        | ModSandboxQuotaDeltaPatchAlertKind::EmptyPatchCatalog => {
            ModSandboxQuotaDeltaPatchSeverity::Info
        }
    }
}

/// 单个 Mod 沙箱的整数资源配额上限输入视图（零浮点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaLimitsInput {
    /// 内存上限（字节）。
    pub max_memory_bytes: u64,
    /// CPU 每周期预算上限（微秒）。
    pub max_cpu_budget_us: u64,
    /// 单帧时间片上限（微秒）。
    pub max_frame_slice_us: u64,
    /// 文件句柄上限。
    pub max_file_handles: u32,
    /// 资产缓存字节上限。
    pub max_asset_cache_bytes: u64,
    /// 宿主 API / VFS 速率阈值（ops/sec）。
    pub max_rate_ops_per_sec: u64,
    /// 告警阈值万分比（`1..=10_000`）。
    pub warning_threshold_bps: u32,
    /// 是否强制要求资产内容 BLAKE3 摘要。
    pub require_content_digest: bool,
}

impl ModSandboxQuotaLimitsInput {
    /// 构造严格沙箱预设配额。
    #[must_use]
    pub const fn strict_preset() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024,
            max_cpu_budget_us: 20_000,
            max_frame_slice_us: 2_000,
            max_file_handles: 32,
            max_asset_cache_bytes: 32 * 1024 * 1024,
            max_rate_ops_per_sec: 1_000,
            warning_threshold_bps: 7_500,
            require_content_digest: true,
        }
    }

    /// 构造标准沙箱预设配额。
    #[must_use]
    pub const fn standard_preset() -> Self {
        Self {
            max_memory_bytes: 256 * 1024 * 1024,
            max_cpu_budget_us: 80_000,
            max_frame_slice_us: 4_000,
            max_file_handles: 128,
            max_asset_cache_bytes: 128 * 1024 * 1024,
            max_rate_ops_per_sec: 5_000,
            warning_threshold_bps: 8_000,
            require_content_digest: true,
        }
    }

    /// 检查是否违反任意系统硬上限或边界约束，返回全部违规字段说明。
    #[must_use]
    pub fn hard_ceiling_violations(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.max_memory_bytes == 0
            || self.max_memory_bytes > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES
        {
            out.push(format!(
                "max_memory_bytes={} out of 1..={}",
                self.max_memory_bytes, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES
            ));
        }
        if self.max_cpu_budget_us == 0
            || self.max_cpu_budget_us > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_CPU_BUDGET_US
        {
            out.push(format!(
                "max_cpu_budget_us={} out of 1..={}",
                self.max_cpu_budget_us, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_CPU_BUDGET_US
            ));
        }
        if self.max_frame_slice_us == 0
            || self.max_frame_slice_us > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FRAME_SLICE_US
        {
            out.push(format!(
                "max_frame_slice_us={} out of 1..={}",
                self.max_frame_slice_us, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FRAME_SLICE_US
            ));
        }
        if self.max_frame_slice_us > self.max_cpu_budget_us {
            out.push(format!(
                "max_frame_slice_us={} exceeds max_cpu_budget_us={}",
                self.max_frame_slice_us, self.max_cpu_budget_us
            ));
        }
        if self.max_file_handles == 0
            || self.max_file_handles > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FILE_HANDLES
        {
            out.push(format!(
                "max_file_handles={} out of 1..={}",
                self.max_file_handles, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_FILE_HANDLES
            ));
        }
        if self.max_asset_cache_bytes == 0
            || self.max_asset_cache_bytes > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_ASSET_CACHE_BYTES
        {
            out.push(format!(
                "max_asset_cache_bytes={} out of 1..={}",
                self.max_asset_cache_bytes, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_ASSET_CACHE_BYTES
            ));
        }
        if self.max_rate_ops_per_sec == 0
            || self.max_rate_ops_per_sec > MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_RATE_OPS_PER_SEC
        {
            out.push(format!(
                "max_rate_ops_per_sec={} out of 1..={}",
                self.max_rate_ops_per_sec, MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_RATE_OPS_PER_SEC
            ));
        }
        if self.warning_threshold_bps == 0
            || self.warning_threshold_bps > MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE
        {
            out.push(format!(
                "warning_threshold_bps={} out of 1..={}",
                self.warning_threshold_bps, MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE
            ));
        }
        out
    }

    /// 判断 `self` 相对 `base` 是否存在任意资源上限放宽。
    #[must_use]
    pub const fn relaxes_numeric_ceiling_over(&self, base: &Self) -> bool {
        self.max_memory_bytes > base.max_memory_bytes
            || self.max_cpu_budget_us > base.max_cpu_budget_us
            || self.max_frame_slice_us > base.max_frame_slice_us
            || self.max_file_handles > base.max_file_handles
            || self.max_asset_cache_bytes > base.max_asset_cache_bytes
            || self.max_rate_ops_per_sec > base.max_rate_ops_per_sec
            || self.warning_threshold_bps > base.warning_threshold_bps
    }
}

/// 单条 Mod 沙箱配额输入记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaEntryInput {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// 配额权限档位。
    pub tier: ModSandboxQuotaTierView,
    /// 整数资源配额上限。
    pub limits: ModSandboxQuotaLimitsInput,
    /// 锁定/保护策略。
    pub lock_policy: ModSandboxQuotaLockPolicyView,
    /// 允许挂载的虚拟域集合。
    pub allowed_mount_domains: BTreeSet<String>,
    /// 禁止加载的文件扩展名集合。
    pub denied_extensions: BTreeSet<String>,
    /// 可选人工备注。
    pub notes: String,
}

impl ModSandboxQuotaEntryInput {
    /// 该条目是否处于受保护锁定状态。
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.lock_policy.is_locked()
    }
}

/// 单条 Mod 沙箱资源配额增量输入记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaEntryDeltaInput {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// 增量操作类别。
    pub op: ModSandboxQuotaDeltaOpKindView,
    /// 基线配额记录。
    pub base_entry: Option<ModSandboxQuotaEntryInput>,
    /// 目标配额记录。
    pub target_entry: Option<ModSandboxQuotaEntryInput>,
}

/// 单条预检审计发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaAuditFindingInput {
    /// 审计规则编码。
    pub code: String,
    /// 发现严重级别。
    pub severity: ModSandboxQuotaDeltaAuditStatusView,
    /// 关联的 Mod ID（全局发现可为空）。
    pub target_mod_id: String,
    /// 人类可读详情。
    pub detail: String,
}

/// 补丁预检审计与审批输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaPreflightAuditInput {
    /// 预检审计状态。
    pub status: ModSandboxQuotaDeltaAuditStatusView,
    /// 审批状态。
    pub approval_status: ModSandboxQuotaDeltaApprovalStatusView,
    /// 已显式获批执行高危提权扩容的 Mod ID 集合。
    pub approved_escalation_mods: BTreeSet<String>,
    /// 已显式获批修改/移除的锁定 Mod ID 集合。
    pub approved_locked_mods: BTreeSet<String>,
    /// 预检审计发现明细列表。
    pub findings: Vec<ModSandboxQuotaAuditFindingInput>,
}

/// 单个 Mod 沙箱资源配额增量补丁快照输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchSnapshotInput {
    /// 模式版本号。
    pub schema_version: u32,
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 基线配置档案标识符。
    pub base_profile_id: String,
    /// 目标配置档案标识符。
    pub target_profile_id: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 可选外部预期基线目录 BLAKE3 摘要（用于显式基线漂移校验）。
    pub expected_base_catalog_blake3_hex: Option<String>,
    /// Mod 配额增量明细列表。
    pub quota_deltas: Vec<ModSandboxQuotaEntryDeltaInput>,
    /// 预检审计与审批状态。
    pub preflight_audit: ModSandboxQuotaPreflightAuditInput,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据键值映射。
    pub metadata: BTreeMap<String, String>,
    /// 业务载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 存储信封整体内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 可选预期载荷摘要（用于防篡改校验）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 可选预期信封内容摘要（用于防篡改校验）。
    pub expected_content_blake3_hex: Option<String>,
}

/// 隔离区坏文件输入记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchQuarantineInput {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离区路径。
    pub quarantine_path: String,
    /// 隔离原因。
    pub reason: String,
}

/// SafeRecover 自愈恢复报告输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchRecoveryInput {
    /// 恢复来源。
    pub source: ModSandboxQuotaDeltaPatchRecoverySourceView,
    /// 恢复后的快照序号（降级为空时为 `None`）。
    pub recovered_seq: Option<u64>,
    /// 恢复后的补丁标识符。
    pub recovered_patch_id: Option<String>,
    /// 清理的残留临时文件列表。
    pub cleaned_temp_files: Vec<String>,
    /// 被隔离的损坏/篡改文件列表。
    pub quarantined_files: Vec<ModSandboxQuotaDeltaPatchQuarantineInput>,
    /// 因超限裁剪的旧隔离文件列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// Mod 沙箱资源配额增量补丁无头检视面板顶层输入。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchPanelInput {
    /// 当前激活生效的快照逻辑序号。
    pub active_snapshot_seq: Option<u64>,
    /// 全部待检视的补丁快照列表（输入顺序无关，内部规范排序）。
    pub snapshots: Vec<ModSandboxQuotaDeltaPatchSnapshotInput>,
    /// 额外受策略保护的 Mod ID 集合（即使条目未显式标记锁定也视为受保护）。
    pub protected_mods: BTreeSet<String>,
    /// 可选持久化自愈恢复报告。
    pub recovery: Option<ModSandboxQuotaDeltaPatchRecoveryInput>,
    /// 历史快照保留上限配置。
    pub max_history_retention: Option<usize>,
    /// 隔离区坏文件保留上限配置。
    pub max_quarantine_retention: Option<usize>,
    /// 可选自动对比的旧版本逻辑序号。
    pub compare_before_seq: Option<u64>,
    /// 可选自动对比的新版本逻辑序号。
    pub compare_after_seq: Option<u64>,
}

/// 单条 Mod 配额增量审计投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaEntryRow {
    /// 规范化 Mod 唯一标识符。
    pub mod_id: String,
    /// 增量操作类别。
    pub op: ModSandboxQuotaDeltaOpKindView,
    /// 基线权限档位。
    pub base_tier: Option<ModSandboxQuotaTierView>,
    /// 目标权限档位。
    pub target_tier: Option<ModSandboxQuotaTierView>,
    /// 生效的最严格锁定策略。
    pub effective_lock_policy: ModSandboxQuotaLockPolicyView,
    /// 基线内存上限（字节）。
    pub base_memory_bytes: Option<u64>,
    /// 目标内存上限（字节）。
    pub target_memory_bytes: Option<u64>,
    /// 内存上限净变化（字节，有符号整数）。
    pub memory_bytes_delta: i64,
    /// 基线 CPU 预算（微秒）。
    pub base_cpu_budget_us: Option<u64>,
    /// 目标 CPU 预算（微秒）。
    pub target_cpu_budget_us: Option<u64>,
    /// 基线单帧时间片（微秒）。
    pub base_frame_slice_us: Option<u64>,
    /// 目标单帧时间片（微秒）。
    pub target_frame_slice_us: Option<u64>,
    /// 基线文件句柄上限。
    pub base_file_handles: Option<u32>,
    /// 目标文件句柄上限。
    pub target_file_handles: Option<u32>,
    /// 基线资产缓存上限（字节）。
    pub base_asset_cache_bytes: Option<u64>,
    /// 目标资产缓存上限（字节）。
    pub target_asset_cache_bytes: Option<u64>,
    /// 基线速率阈值（ops/sec）。
    pub base_rate_ops_per_sec: Option<u64>,
    /// 目标速率阈值（ops/sec）。
    pub target_rate_ops_per_sec: Option<u64>,
    /// 是否违反系统硬上限。
    pub hard_ceiling_exceeded: bool,
    /// 是否属于高危提权或配额放宽。
    pub privilege_escalated: bool,
    /// 提权扩容是否已获显式审批。
    pub escalation_approved: bool,
    /// 是否未经审批修改/移除锁定或受保护 Mod 配额。
    pub locked_mutation_unauthorized: bool,
    /// 是否放宽了内容摘要强制校验要求。
    pub digest_requirement_relaxed: bool,
    /// 移除的黑名单扩展名数量。
    pub removed_denied_extension_count: usize,
    /// 新增的允许挂载域数量。
    pub added_allowed_domain_count: usize,
    /// 是否属于高危变更条目。
    pub high_risk: bool,
    /// 条目级最终严重级别。
    pub severity: ModSandboxQuotaDeltaPatchSeverity,
}

/// 预检审计发现投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaAuditFindingRow {
    /// 审计规则编码。
    pub code: String,
    /// 原始审计级别。
    pub audit_severity: ModSandboxQuotaDeltaAuditStatusView,
    /// 映射后的面板统一严重级别。
    pub panel_severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 关联的 Mod ID。
    pub target_mod_id: String,
    /// 详情说明。
    pub detail: String,
}

/// 单个补丁快照的完整只读审计视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchSnapshotRow {
    /// 模式版本号。
    pub schema_version: u32,
    /// 逻辑快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁唯一标识符。
    pub patch_id: String,
    /// 是否为当前激活生效快照。
    pub is_active: bool,
    /// 基线配置档案标识符。
    pub base_profile_id: String,
    /// 目标配置档案标识符。
    pub target_profile_id: String,
    /// 基线目录 BLAKE3 摘要。
    pub base_catalog_blake3_hex: String,
    /// 目标目录 BLAKE3 摘要。
    pub target_catalog_blake3_hex: String,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 信封内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 载荷摘要是否校验通过。
    pub payload_digest_valid: bool,
    /// 信封内容摘要是否校验通过。
    pub content_digest_valid: bool,
    /// 基线目录摘要是否发生漂移。
    pub baseline_digest_drifted: bool,
    /// 是否存在任意篡改或基线漂移。
    pub tampered_or_drifted: bool,
    /// 预检审计状态。
    pub audit_status: ModSandboxQuotaDeltaAuditStatusView,
    /// 审批状态。
    pub approval_status: ModSandboxQuotaDeltaApprovalStatusView,
    /// 快照级最高严重级别。
    pub highest_severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 快照内阻断级问题数量。
    pub blocking_issue_count: usize,
    /// 增量条目总数。
    pub total_entry_count: usize,
    /// 高危条目数量。
    pub high_risk_entry_count: usize,
    /// 提权扩容条目数量。
    pub privilege_escalation_count: usize,
    /// 未授权锁定变更条目数量。
    pub unauthorized_locked_mutation_count: usize,
    /// 硬上限超限条目数量。
    pub hard_ceiling_violation_count: usize,
    /// 本补丁净内存配额变化（字节，有符号整数）。
    pub net_memory_bytes_delta: i64,
    /// 高危变更暴露万分比（`0..=10_000`）。
    pub high_risk_exposure_bps: u32,
    /// 硬上限合规万分比（`0..=10_000`）。
    pub ceiling_compliance_bps: u32,
    /// 按操作类别聚合计数。
    pub op_counts: BTreeMap<ModSandboxQuotaDeltaOpKindView, usize>,
    /// 按目标档位聚合计数。
    pub tier_counts: BTreeMap<ModSandboxQuotaTierView, usize>,
    /// 按锁定保护策略聚合计数。
    pub lock_policy_counts: BTreeMap<ModSandboxQuotaLockPolicyView, usize>,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展元数据键值映射。
    pub metadata: BTreeMap<String, String>,
    /// 预检审计发现列表（规范排序）。
    pub findings: Vec<ModSandboxQuotaAuditFindingRow>,
    /// 增量明细列表（受当前过滤与条目排序控制）。
    pub entries: Vec<ModSandboxQuotaDeltaEntryRow>,
}

/// 按目标配置档案聚合的汇总视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaProfileSummaryRow {
    /// 配置档案标识符。
    pub profile_id: String,
    /// 关联快照数量。
    pub snapshot_count: usize,
    /// 累计增量条目数。
    pub total_entry_count: usize,
    /// 累计提权扩容条目数。
    pub privilege_escalation_count: usize,
    /// 累计阻断快照数。
    pub blocking_snapshot_count: usize,
    /// 累计净内存变化（字节）。
    pub net_memory_bytes_delta: i64,
    /// 该档案下最高严重级别。
    pub highest_severity: ModSandboxQuotaDeltaPatchSeverity,
}

/// 检视面板结构化告警条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchAlert {
    /// 严重级别。
    pub severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 告警类别。
    pub kind: ModSandboxQuotaDeltaPatchAlertKind,
    /// 关联快照序号。
    pub snapshot_seq: Option<u64>,
    /// 关联补丁 ID。
    pub patch_id: Option<String>,
    /// 关联配置档案 ID。
    pub profile_id: Option<String>,
    /// 关联 Mod ID。
    pub mod_id: Option<String>,
    /// 人类可读告警说明。
    pub message: String,
}

/// 隔离区坏文件投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchQuarantineRow {
    /// 归一化后的原始文件路径。
    pub original_path: String,
    /// 归一化后的隔离区文件路径。
    pub quarantine_path: String,
    /// 隔离原因。
    pub reason: String,
}

/// SafeRecover 恢复状态投影行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchRecoveryRow {
    /// 恢复来源。
    pub source: ModSandboxQuotaDeltaPatchRecoverySourceView,
    /// 映射后的严重级别。
    pub severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 恢复后的快照序号。
    pub recovered_seq: Option<u64>,
    /// 恢复后的补丁 ID。
    pub recovered_patch_id: Option<String>,
    /// 已清理的临时文件数量。
    pub cleaned_temp_file_count: usize,
    /// 已隔离的坏文件数量。
    pub quarantined_file_count: usize,
    /// 已裁剪的旧隔离文件数量。
    pub pruned_quarantine_file_count: usize,
}

/// 两版补丁间单条 Mod 配额增量的结构化差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaEntryDiffRow {
    /// 规范化 Mod ID。
    pub mod_id: String,
    /// 差异类别。
    pub diff_kind: ModSandboxQuotaDeltaPatchDiffKindView,
    /// 旧版本操作类别。
    pub before_op: Option<ModSandboxQuotaDeltaOpKindView>,
    /// 新版本操作类别。
    pub after_op: Option<ModSandboxQuotaDeltaOpKindView>,
    /// 旧版本严重级别。
    pub before_severity: Option<ModSandboxQuotaDeltaPatchSeverity>,
    /// 新版本严重级别。
    pub after_severity: Option<ModSandboxQuotaDeltaPatchSeverity>,
    /// 旧版本内存净增量（字节）。
    pub before_memory_bytes_delta: i64,
    /// 新版本内存净增量（字节）。
    pub after_memory_bytes_delta: i64,
    /// 旧版本是否提权扩容。
    pub before_privilege_escalated: bool,
    /// 新版本是否提权扩容。
    pub after_privilege_escalated: bool,
}

/// 跨版本风险迁移评级摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaRiskTransitionRow {
    /// 风险迁移类别。
    pub transition: ModSandboxQuotaRiskTransitionKind,
    /// 旧版本最高严重级别。
    pub before_severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 新版本最高严重级别。
    pub after_severity: ModSandboxQuotaDeltaPatchSeverity,
    /// 旧版本阻断数。
    pub before_blocking_count: usize,
    /// 新版本阻断数。
    pub after_blocking_count: usize,
    /// 旧版本提权扩容数。
    pub before_privilege_escalation_count: usize,
    /// 新版本提权扩容数。
    pub after_privilege_escalation_count: usize,
    /// 净内存变化差额（新版本减旧版本，字节）。
    pub net_memory_delta_change_bytes: i64,
}

/// 两版补丁快照的确定性结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchVersionDiff {
    /// 旧版本快照序号。
    pub before_seq: u64,
    /// 旧版本补丁 ID。
    pub before_patch_id: String,
    /// 新版本快照序号。
    pub after_seq: u64,
    /// 新版本补丁 ID。
    pub after_patch_id: String,
    /// 配置档案是否发生变化。
    pub profile_changed: bool,
    /// 风险迁移评级。
    pub risk_transition: ModSandboxQuotaRiskTransitionRow,
    /// 新增增量 Mod 数量。
    pub added_entry_count: usize,
    /// 移除增量 Mod 数量。
    pub removed_entry_count: usize,
    /// 变更增量 Mod 数量。
    pub changed_entry_count: usize,
    /// 未变化增量 Mod 数量。
    pub unchanged_entry_count: usize,
    /// 单条 Mod 差异明细列表（按 `mod_id` 升序）。
    pub entry_diffs: Vec<ModSandboxQuotaDeltaEntryDiffRow>,
    /// 域分离 BLAKE3 差异摘要。
    pub diff_digest_blake3_hex: String,
}

impl ModSandboxQuotaDeltaPatchVersionDiff {
    /// 是否出现风险回归（`Escalated` 或 `NewBlocking`）。
    #[must_use]
    pub const fn has_risk_regression(&self) -> bool {
        matches!(
            self.risk_transition.transition,
            ModSandboxQuotaRiskTransitionKind::Escalated
                | ModSandboxQuotaRiskTransitionKind::NewBlocking
        )
    }

    /// 校验差异报告自身域分离 BLAKE3 摘要是否未被篡改。
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        compute_version_diff_digest_hex(self) == self.diff_digest_blake3_hex
    }
}

/// 面板全局汇总指标。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchSummary {
    /// 面板整体健康状态。
    pub health: ModSandboxQuotaDeltaPatchHealthStatus,
    /// 全部补丁快照数量。
    pub total_snapshot_count: usize,
    /// 当前过滤条件下的可见快照数量。
    pub visible_snapshot_count: usize,
    /// 当前激活快照逻辑序号。
    pub active_snapshot_seq: Option<u64>,
    /// 当前激活快照补丁 ID。
    pub active_patch_id: Option<String>,
    /// 独立目标配置档案数量。
    pub distinct_profile_count: usize,
    /// 独立涉及的 Mod 数量。
    pub distinct_mod_count: usize,
    /// 全部补丁累计增量条目数。
    pub total_delta_entry_count: usize,
    /// 累计高危提权扩容条目数。
    pub total_privilege_escalation_count: usize,
    /// 累计未授权锁定修改条目数。
    pub total_unauthorized_locked_mutation_count: usize,
    /// 累计硬上限超限条目数。
    pub total_hard_ceiling_violation_count: usize,
    /// 存在篡改或基线漂移的快照数。
    pub tampered_or_drifted_snapshot_count: usize,
    /// 存在阻断级问题的快照数。
    pub blocking_snapshot_count: usize,
    /// 隔离区坏文件数量。
    pub quarantined_file_count: usize,
    /// 全局高危变更暴露万分比（`0..=10_000`）。
    pub high_risk_exposure_bps: u32,
    /// 全局硬上限合规万分比（`0..=10_000`）。
    pub ceiling_compliance_bps: u32,
    /// 历史快照最大保留数量配置。
    pub max_history_retention: Option<usize>,
    /// 隔离区坏文件最大保留数量配置。
    pub max_quarantine_retention: Option<usize>,
}

/// 检视面板多维过滤与排序条件。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchFilter {
    /// 按配置档案 ID 子串（大小写不敏感）过滤。
    pub profile_query: Option<String>,
    /// 按 Mod ID 子串（大小写不敏感）过滤。
    pub mod_id_query: Option<String>,
    /// 按补丁 ID 子串（大小写不敏感）过滤。
    pub patch_id_query: Option<String>,
    /// 按标签子串（大小写不敏感）过滤。
    pub tag_query: Option<String>,
    /// 按增量操作类别过滤。
    pub op_filter: Option<ModSandboxQuotaDeltaOpKindView>,
    /// 按权限档位过滤。
    pub tier_filter: Option<ModSandboxQuotaTierView>,
    /// 按锁定保护策略过滤。
    pub lock_policy_filter: Option<ModSandboxQuotaLockPolicyView>,
    /// 最低严重级别阈值过滤。
    pub min_severity: Option<ModSandboxQuotaDeltaPatchSeverity>,
    /// 仅保留阻断级快照。
    pub blocking_only: bool,
    /// 仅保留包含提权扩容的条目/快照。
    pub escalation_only: bool,
    /// 仅保留发生篡改或基线漂移的快照。
    pub tampered_or_drifted_only: bool,
    /// 快照列表排序策略。
    pub snapshot_sort: ModSandboxQuotaDeltaPatchSortOrder,
    /// 条目列表排序策略。
    pub entry_sort: ModSandboxQuotaDeltaEntrySortOrder,
}

impl ModSandboxQuotaDeltaPatchFilter {
    /// 构造默认无过滤条件实例。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断当前是否处于完全无过滤状态（忽略排序方式）。
    #[must_use]
    pub fn is_unfiltered(&self) -> bool {
        self.profile_query.is_none()
            && self.mod_id_query.is_none()
            && self.patch_id_query.is_none()
            && self.tag_query.is_none()
            && self.op_filter.is_none()
            && self.tier_filter.is_none()
            && self.lock_policy_filter.is_none()
            && self.min_severity.is_none()
            && !self.blocking_only
            && !self.escalation_only
            && !self.tampered_or_drifted_only
    }
}

/// Mod 沙箱资源配额增量补丁无头检视面板确定性快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModSandboxQuotaDeltaPatchPanelSnapshot {
    /// 快照模式版本号。
    pub schema_version: u32,
    /// 面板全局汇总指标。
    pub summary: ModSandboxQuotaDeltaPatchSummary,
    /// 当前生效的过滤与排序条件。
    pub active_filter: ModSandboxQuotaDeltaPatchFilter,
    /// 持久化自愈恢复状态视图。
    pub recovery: Option<ModSandboxQuotaDeltaPatchRecoveryRow>,
    /// 隔离区坏文件列表。
    pub quarantined_files: Vec<ModSandboxQuotaDeltaPatchQuarantineRow>,
    /// 按配置档案聚合的汇总列表。
    pub profile_summaries: Vec<ModSandboxQuotaProfileSummaryRow>,
    /// 可见补丁快照列表。
    pub snapshots: Vec<ModSandboxQuotaDeltaPatchSnapshotRow>,
    /// 全局告警列表（按严重级别降序稳定排序）。
    pub alerts: Vec<ModSandboxQuotaDeltaPatchAlert>,
    /// 可选自动生成的跨版本差异报告。
    pub version_diff: Option<ModSandboxQuotaDeltaPatchVersionDiff>,
    /// 域分离 BLAKE3 状态指纹（64 位小写十六进制）。
    pub state_hash_blake3_hex: String,
}

impl ModSandboxQuotaDeltaPatchPanelSnapshot {
    /// 重新计算当前快照的域分离 BLAKE3 状态指纹。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        compute_panel_state_hash_hex(self)
    }

    /// 校验当前快照的状态指纹是否未被篡改。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.schema_version == MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION
            && self.compute_state_hash() == self.state_hash_blake3_hex
            && self
                .version_diff
                .as_ref()
                .is_none_or(ModSandboxQuotaDeltaPatchVersionDiff::verify_digest)
    }

    /// 导出规范 LF 换行 RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 导出规范 LF 换行 RON 文本并复用调用方缓冲。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let pretty = PrettyConfig::new()
            .depth_limit(16)
            .new_line("\n".to_owned())
            .indentor("  ".to_owned())
            .struct_names(true);
        let serialized = ron::ser::to_string_pretty(self, pretty).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        out.push_str(&serialized);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 从 RON 文本反序列化快照并强制校验模式版本与域分离 BLAKE3 状态指纹。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self = ron::from_str(raw).map_err(|err| InspectorError::Serialization {
            format: "ron",
            message: err.to_string(),
        })?;
        parsed.validate_deserialized("ron")?;
        Ok(parsed)
    }

    /// 导出规范紧凑 LF 换行 JSON 文本。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_json_into(&mut out)?;
        Ok(out)
    }

    /// 导出规范紧凑 LF 换行 JSON 文本并复用调用方缓冲。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let serialized =
            serde_json::to_string(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        out.push_str(&serialized);
        out.push('\n');
        Ok(())
    }

    /// 导出规范美化 LF 换行 JSON 文本。
    pub fn to_canonical_json_pretty(&self) -> Result<String, InspectorError> {
        let mut serialized =
            serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        if !serialized.ends_with('\n') {
            serialized.push('\n');
        }
        Ok(serialized)
    }

    /// 从 JSON 文本反序列化快照并强制校验模式版本与域分离 BLAKE3 状态指纹。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.validate_deserialized("json")?;
        Ok(parsed)
    }

    /// 生成确定性单文本一键诊断摘要。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    /// 生成确定性单文本一键诊断摘要并复用调用方缓冲。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let _ = writeln!(
            out,
            "ModSandboxQuotaDeltaPatchPanel v{} | health={} | snapshots={}/{} | active_seq={:?} | active_patch={}",
            self.schema_version,
            self.summary.health.as_str(),
            self.summary.visible_snapshot_count,
            self.summary.total_snapshot_count,
            self.summary.active_snapshot_seq,
            self.summary.active_patch_id.as_deref().unwrap_or("<none>"),
        );
        let _ = writeln!(
            out,
            "profiles={} mods={} entries={} escalations={} locked_unauth={} ceiling_violations={} tampered_or_drifted={} blocking={} quarantine={}",
            self.summary.distinct_profile_count,
            self.summary.distinct_mod_count,
            self.summary.total_delta_entry_count,
            self.summary.total_privilege_escalation_count,
            self.summary.total_unauthorized_locked_mutation_count,
            self.summary.total_hard_ceiling_violation_count,
            self.summary.tampered_or_drifted_snapshot_count,
            self.summary.blocking_snapshot_count,
            self.summary.quarantined_file_count,
        );
        let _ = writeln!(
            out,
            "high_risk_exposure_bps={} ceiling_compliance_bps={} alerts={} state_hash={}",
            self.summary.high_risk_exposure_bps,
            self.summary.ceiling_compliance_bps,
            self.alerts.len(),
            self.state_hash_blake3_hex,
        );
        if let Some(diff) = &self.version_diff {
            let _ = writeln!(
                out,
                "version_diff={}->{} transition={} added={} removed={} changed={} net_mem_delta_change={}B",
                diff.before_seq,
                diff.after_seq,
                diff.risk_transition.transition.as_str(),
                diff.added_entry_count,
                diff.removed_entry_count,
                diff.changed_entry_count,
                diff.risk_transition.net_memory_delta_change_bytes,
            );
        }
    }

    fn validate_deserialized(&self, format: &'static str) -> Result<(), InspectorError> {
        if self.schema_version != MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Serialization {
                format,
                message: format!(
                    "unsupported schema_version {} (expected {})",
                    self.schema_version, MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION
                ),
            });
        }
        if !self.verify_state_hash() {
            return Err(InspectorError::Serialization {
                format,
                message: String::from("panel snapshot state_hash_blake3_hex verification failed"),
            });
        }
        Ok(())
    }
}

/// Mod 沙箱资源配额增量补丁审计无头检视面板状态机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModSandboxQuotaDeltaPatchPanel {
    base_snapshot: ModSandboxQuotaDeltaPatchPanelSnapshot,
    filter: ModSandboxQuotaDeltaPatchFilter,
}

impl ModSandboxQuotaDeltaPatchPanel {
    /// 从结构化检视输入构建无头检视面板。
    #[must_use]
    pub fn from_input(input: &ModSandboxQuotaDeltaPatchPanelInput) -> Self {
        let base_snapshot = build_base_snapshot(input);
        Self {
            base_snapshot,
            filter: ModSandboxQuotaDeltaPatchFilter::new(),
        }
    }

    /// 直接从上游 `unbound_engine_assets::mod_sandbox_quota_delta_patch::ModSandboxQuotaDeltaPatch`
    /// 与可选诊断报告投影构建无头检视面板。
    #[must_use]
    pub fn from_assets_patch(
        snapshot_seq: u64,
        patch_id: impl Into<String>,
        patch: &ModSandboxQuotaDeltaPatch,
        diagnostic: Option<&ModSandboxQuotaDeltaDiagnosticReport>,
        approval_status: ModSandboxQuotaDeltaApprovalStatusView,
    ) -> Self {
        let input = build_input_from_assets_patch(
            snapshot_seq,
            patch_id.into(),
            patch,
            diagnostic,
            approval_status,
        );
        Self::from_input(&input)
    }

    /// 返回当前生效的过滤与排序条件。
    #[must_use]
    pub fn filter(&self) -> &ModSandboxQuotaDeltaPatchFilter {
        &self.filter
    }

    /// 更新当前过滤与排序条件。
    pub fn set_filter(&mut self, filter: ModSandboxQuotaDeltaPatchFilter) {
        self.filter = filter;
    }

    /// 重置为默认无过滤状态。
    pub fn reset_filter(&mut self) {
        self.filter = ModSandboxQuotaDeltaPatchFilter::new();
    }

    /// 返回未经任何过滤的完整基础快照。
    #[must_use]
    pub fn unfiltered_snapshot(&self) -> &ModSandboxQuotaDeltaPatchPanelSnapshot {
        &self.base_snapshot
    }

    /// 按当前过滤与排序条件生成带新状态指纹的只读快照。
    #[must_use]
    pub fn snapshot(&self) -> ModSandboxQuotaDeltaPatchPanelSnapshot {
        if self.filter == self.base_snapshot.active_filter {
            return self.base_snapshot.clone();
        }
        apply_filter(&self.base_snapshot, &self.filter)
    }

    /// 显式对比任意两个已加载快照逻辑序号之间的结构化差异与风险迁移。
    #[must_use]
    pub fn compare_sequences(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<ModSandboxQuotaDeltaPatchVersionDiff> {
        let before = self
            .base_snapshot
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == before_seq)?;
        let after = self
            .base_snapshot
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == after_seq)?;
        Some(diff_mod_sandbox_quota_delta_patch_snapshots(before, after))
    }
}

/// 计算两版 Mod 沙箱资源配额增量补丁快照之间的结构化差异与风险迁移。
#[must_use]
pub fn diff_mod_sandbox_quota_delta_patch_snapshots(
    before: &ModSandboxQuotaDeltaPatchSnapshotRow,
    after: &ModSandboxQuotaDeltaPatchSnapshotRow,
) -> ModSandboxQuotaDeltaPatchVersionDiff {
    let before_map: BTreeMap<&str, &ModSandboxQuotaDeltaEntryRow> = before
        .entries
        .iter()
        .map(|e| (e.mod_id.as_str(), e))
        .collect();
    let after_map: BTreeMap<&str, &ModSandboxQuotaDeltaEntryRow> = after
        .entries
        .iter()
        .map(|e| (e.mod_id.as_str(), e))
        .collect();

    let mut all_mods = BTreeSet::<&str>::new();
    all_mods.extend(before_map.keys().copied());
    all_mods.extend(after_map.keys().copied());

    let mut entry_diffs = Vec::with_capacity(all_mods.len());
    let mut added_entry_count = 0usize;
    let mut removed_entry_count = 0usize;
    let mut changed_entry_count = 0usize;
    let mut unchanged_entry_count = 0usize;

    for mod_id in all_mods {
        let b = before_map.get(mod_id).copied();
        let a = after_map.get(mod_id).copied();
        let diff_kind = match (b, a) {
            (None, Some(_)) => {
                added_entry_count += 1;
                ModSandboxQuotaDeltaPatchDiffKindView::Added
            }
            (Some(_), None) => {
                removed_entry_count += 1;
                ModSandboxQuotaDeltaPatchDiffKindView::Removed
            }
            (Some(be), Some(ae)) => {
                if be == ae {
                    unchanged_entry_count += 1;
                    ModSandboxQuotaDeltaPatchDiffKindView::Unchanged
                } else {
                    changed_entry_count += 1;
                    ModSandboxQuotaDeltaPatchDiffKindView::Changed
                }
            }
            (None, None) => continue,
        };
        entry_diffs.push(ModSandboxQuotaDeltaEntryDiffRow {
            mod_id: mod_id.to_owned(),
            diff_kind,
            before_op: b.map(|e| e.op),
            after_op: a.map(|e| e.op),
            before_severity: b.map(|e| e.severity),
            after_severity: a.map(|e| e.severity),
            before_memory_bytes_delta: b.map_or(0, |e| e.memory_bytes_delta),
            after_memory_bytes_delta: a.map_or(0, |e| e.memory_bytes_delta),
            before_privilege_escalated: b.is_some_and(|e| e.privilege_escalated),
            after_privilege_escalated: a.is_some_and(|e| e.privilege_escalated),
        });
    }

    let transition = classify_risk_transition(before, after);
    let risk_transition = ModSandboxQuotaRiskTransitionRow {
        transition,
        before_severity: before.highest_severity,
        after_severity: after.highest_severity,
        before_blocking_count: before.blocking_issue_count,
        after_blocking_count: after.blocking_issue_count,
        before_privilege_escalation_count: before.privilege_escalation_count,
        after_privilege_escalation_count: after.privilege_escalation_count,
        net_memory_delta_change_bytes: after
            .net_memory_bytes_delta
            .saturating_sub(before.net_memory_bytes_delta),
    };

    let mut diff = ModSandboxQuotaDeltaPatchVersionDiff {
        before_seq: before.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_seq: after.snapshot_seq,
        after_patch_id: after.patch_id.clone(),
        profile_changed: before.target_profile_id != after.target_profile_id
            || before.base_profile_id != after.base_profile_id,
        risk_transition,
        added_entry_count,
        removed_entry_count,
        changed_entry_count,
        unchanged_entry_count,
        entry_diffs,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = compute_version_diff_digest_hex(&diff);
    diff
}

fn classify_risk_transition(
    before: &ModSandboxQuotaDeltaPatchSnapshotRow,
    after: &ModSandboxQuotaDeltaPatchSnapshotRow,
) -> ModSandboxQuotaRiskTransitionKind {
    let before_blocking = before.blocking_issue_count > 0
        || before.highest_severity == ModSandboxQuotaDeltaPatchSeverity::Blocking;
    let after_blocking = after.blocking_issue_count > 0
        || after.highest_severity == ModSandboxQuotaDeltaPatchSeverity::Blocking;

    if !before_blocking && after_blocking {
        ModSandboxQuotaRiskTransitionKind::NewBlocking
    } else if before_blocking && !after_blocking {
        ModSandboxQuotaRiskTransitionKind::BlockingCleared
    } else if after_blocking && after.blocking_issue_count > before.blocking_issue_count {
        ModSandboxQuotaRiskTransitionKind::NewBlocking
    } else if after.highest_severity.rank() > before.highest_severity.rank()
        || after.privilege_escalation_count > before.privilege_escalation_count
        || after.hard_ceiling_violation_count > before.hard_ceiling_violation_count
    {
        ModSandboxQuotaRiskTransitionKind::Escalated
    } else if after.highest_severity.rank() < before.highest_severity.rank()
        || after.blocking_issue_count < before.blocking_issue_count
        || after.privilege_escalation_count < before.privilege_escalation_count
        || after.hard_ceiling_violation_count < before.hard_ceiling_violation_count
    {
        ModSandboxQuotaRiskTransitionKind::Improved
    } else {
        ModSandboxQuotaRiskTransitionKind::Unchanged
    }
}

fn build_base_snapshot(
    input: &ModSandboxQuotaDeltaPatchPanelInput,
) -> ModSandboxQuotaDeltaPatchPanelSnapshot {
    let mut canonical_snapshots: Vec<&ModSandboxQuotaDeltaPatchSnapshotInput> =
        input.snapshots.iter().collect();
    canonical_snapshots.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id))
    });

    let mut alerts = Vec::<ModSandboxQuotaDeltaPatchAlert>::new();
    let mut snapshot_rows =
        Vec::<ModSandboxQuotaDeltaPatchSnapshotRow>::with_capacity(canonical_snapshots.len());
    let mut previous_target_by_profile = BTreeMap::<String, String>::new();
    let mut distinct_profiles = BTreeSet::<String>::new();
    let mut distinct_mods = BTreeSet::<String>::new();

    let mut total_delta_entry_count = 0usize;
    let mut total_high_risk_entries = 0usize;
    let mut total_privilege_escalation_count = 0usize;
    let mut total_unauthorized_locked_mutation_count = 0usize;
    let mut total_hard_ceiling_violation_count = 0usize;
    let mut tampered_or_drifted_snapshot_count = 0usize;
    let mut blocking_snapshot_count = 0usize;
    let mut active_patch_id: Option<String> = None;

    if canonical_snapshots.is_empty() {
        alerts.push(ModSandboxQuotaDeltaPatchAlert {
            severity: ModSandboxQuotaDeltaPatchSeverity::Info,
            kind: ModSandboxQuotaDeltaPatchAlertKind::EmptyPatchCatalog,
            snapshot_seq: None,
            patch_id: None,
            profile_id: None,
            mod_id: None,
            message: String::from("当前无可用 Mod 沙箱资源配额增量补丁快照"),
        });
    }

    for snap in canonical_snapshots {
        let is_active = input.active_snapshot_seq == Some(snap.snapshot_seq);
        if is_active {
            active_patch_id = Some(snap.patch_id.clone());
        }
        distinct_profiles.insert(snap.target_profile_id.clone());

        let payload_digest_valid = snap
            .expected_payload_blake3_hex
            .as_deref()
            .is_none_or(|exp| exp.eq_ignore_ascii_case(&snap.payload_blake3_hex));
        let content_digest_valid = snap
            .expected_content_blake3_hex
            .as_deref()
            .is_none_or(|exp| exp.eq_ignore_ascii_case(&snap.content_blake3_hex));
        let sequential_base_drift = previous_target_by_profile
            .get(&snap.base_profile_id)
            .is_some_and(|prev_target| {
                !prev_target.eq_ignore_ascii_case(&snap.base_catalog_blake3_hex)
            });
        let explicit_base_drift = snap
            .expected_base_catalog_blake3_hex
            .as_deref()
            .is_some_and(|exp| !exp.eq_ignore_ascii_case(&snap.base_catalog_blake3_hex));
        let baseline_digest_drifted = sequential_base_drift || explicit_base_drift;

        previous_target_by_profile.insert(
            snap.target_profile_id.clone(),
            snap.target_catalog_blake3_hex.clone(),
        );

        let tampered_or_drifted =
            !payload_digest_valid || !content_digest_valid || baseline_digest_drifted;
        if tampered_or_drifted {
            tampered_or_drifted_snapshot_count += 1;
        }

        let mut snapshot_blocking_count = 0usize;
        let mut snapshot_highest_sev = ModSandboxQuotaDeltaPatchSeverity::Info;

        if !payload_digest_valid {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                ModSandboxQuotaDeltaPatchSeverity::Blocking,
            );
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                kind: ModSandboxQuotaDeltaPatchAlertKind::PayloadDigestTampered,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                profile_id: Some(snap.target_profile_id.clone()),
                mod_id: None,
                message: format!(
                    "补丁 {} (seq={}) 业务载荷 BLAKE3 摘要校验失败",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }
        if !content_digest_valid {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                ModSandboxQuotaDeltaPatchSeverity::Blocking,
            );
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                kind: ModSandboxQuotaDeltaPatchAlertKind::ContentDigestTampered,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                profile_id: Some(snap.target_profile_id.clone()),
                mod_id: None,
                message: format!(
                    "补丁 {} (seq={}) 信封内容 BLAKE3 摘要校验失败",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }
        if baseline_digest_drifted {
            snapshot_blocking_count += 1;
            snapshot_highest_sev = max_severity(
                snapshot_highest_sev,
                ModSandboxQuotaDeltaPatchSeverity::Blocking,
            );
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                kind: ModSandboxQuotaDeltaPatchAlertKind::BaselineDigestDrift,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                profile_id: Some(snap.target_profile_id.clone()),
                mod_id: None,
                message: format!(
                    "补丁 {} (seq={}) 基线配额目录摘要与预期或前驱目标摘要漂移",
                    snap.patch_id, snap.snapshot_seq
                ),
            });
        }
        if snap.base_profile_id != snap.target_profile_id {
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: ModSandboxQuotaDeltaPatchSeverity::Info,
                kind: ModSandboxQuotaDeltaPatchAlertKind::ProfileMetadataChanged,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                profile_id: Some(snap.target_profile_id.clone()),
                mod_id: None,
                message: format!(
                    "补丁 {} (seq={}) 配置档案变更: {} -> {}",
                    snap.patch_id, snap.snapshot_seq, snap.base_profile_id, snap.target_profile_id
                ),
            });
        }

        match snap.preflight_audit.status {
            ModSandboxQuotaDeltaAuditStatusView::Blocked => {
                snapshot_blocking_count += 1;
                snapshot_highest_sev = max_severity(
                    snapshot_highest_sev,
                    ModSandboxQuotaDeltaPatchSeverity::Blocking,
                );
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::PreflightAuditBlocked,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: None,
                    message: format!(
                        "补丁 {} (seq={}) 预检审计状态为 Blocked",
                        snap.patch_id, snap.snapshot_seq
                    ),
                });
            }
            ModSandboxQuotaDeltaAuditStatusView::Warning => {
                snapshot_highest_sev = max_severity(
                    snapshot_highest_sev,
                    ModSandboxQuotaDeltaPatchSeverity::Warning,
                );
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Warning,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::PreflightAuditWarning,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: None,
                    message: format!(
                        "补丁 {} (seq={}) 预检审计存在告警",
                        snap.patch_id, snap.snapshot_seq
                    ),
                });
            }
            ModSandboxQuotaDeltaAuditStatusView::Clean => {}
        }

        let approval_sev =
            classify_sandbox_quota_approval_severity(snap.preflight_audit.approval_status);
        if matches!(
            snap.preflight_audit.approval_status,
            ModSandboxQuotaDeltaApprovalStatusView::PendingReview
                | ModSandboxQuotaDeltaApprovalStatusView::Rejected
        ) {
            if approval_sev == ModSandboxQuotaDeltaPatchSeverity::Blocking {
                snapshot_blocking_count += 1;
            }
            snapshot_highest_sev = max_severity(snapshot_highest_sev, approval_sev);
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: approval_sev,
                kind: ModSandboxQuotaDeltaPatchAlertKind::PatchApprovalPendingOrRejected,
                snapshot_seq: Some(snap.snapshot_seq),
                patch_id: Some(snap.patch_id.clone()),
                profile_id: Some(snap.target_profile_id.clone()),
                mod_id: None,
                message: format!(
                    "补丁 {} (seq={}) 审批状态为 {}",
                    snap.patch_id,
                    snap.snapshot_seq,
                    snap.preflight_audit.approval_status.as_str()
                ),
            });
        }

        let mut canonical_deltas: Vec<&ModSandboxQuotaEntryDeltaInput> =
            snap.quota_deltas.iter().collect();
        canonical_deltas.sort_by(|a, b| {
            a.mod_id
                .cmp(&b.mod_id)
                .then_with(|| a.op.rank().cmp(&b.op.rank()))
        });

        let mut entry_rows =
            Vec::<ModSandboxQuotaDeltaEntryRow>::with_capacity(canonical_deltas.len());
        let mut op_counts = BTreeMap::<ModSandboxQuotaDeltaOpKindView, usize>::new();
        let mut tier_counts = BTreeMap::<ModSandboxQuotaTierView, usize>::new();
        let mut lock_policy_counts = BTreeMap::<ModSandboxQuotaLockPolicyView, usize>::new();
        let mut snap_high_risk_count = 0usize;
        let mut snap_escalation_count = 0usize;
        let mut snap_locked_unauth_count = 0usize;
        let mut snap_ceiling_violation_count = 0usize;
        let mut snap_net_memory_delta: i64 = 0;

        let override_approved = snap.preflight_audit.approval_status
            == ModSandboxQuotaDeltaApprovalStatusView::ApprovedWithOverride;

        for delta in canonical_deltas {
            distinct_mods.insert(delta.mod_id.clone());
            *op_counts.entry(delta.op).or_insert(0) += 1;

            let base_policy = delta
                .base_entry
                .as_ref()
                .map_or(ModSandboxQuotaLockPolicyView::Unlocked, |e| e.lock_policy);
            let target_policy = delta
                .target_entry
                .as_ref()
                .map_or(ModSandboxQuotaLockPolicyView::Unlocked, |e| e.lock_policy);
            let effective_lock_policy = stronger_lock_policy(base_policy, target_policy);
            *lock_policy_counts.entry(effective_lock_policy).or_insert(0) += 1;

            if let Some(target) = &delta.target_entry {
                *tier_counts.entry(target.tier).or_insert(0) += 1;
            } else if let Some(base) = &delta.base_entry {
                *tier_counts.entry(base.tier).or_insert(0) += 1;
            }

            let base_mem = delta.base_entry.as_ref().map(|e| e.limits.max_memory_bytes);
            let target_mem = delta
                .target_entry
                .as_ref()
                .map(|e| e.limits.max_memory_bytes);
            let memory_bytes_delta =
                (i128::from(target_mem.unwrap_or(0)) - i128::from(base_mem.unwrap_or(0)))
                    .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
            snap_net_memory_delta = snap_net_memory_delta.saturating_add(memory_bytes_delta);

            let ceiling_violations = delta
                .target_entry
                .as_ref()
                .map_or_else(Vec::new, |t| t.limits.hard_ceiling_violations());
            let hard_ceiling_exceeded = !ceiling_violations.is_empty();

            let (
                digest_requirement_relaxed,
                removed_denied_extension_count,
                added_allowed_domain_count,
            ) = match (&delta.base_entry, &delta.target_entry) {
                (Some(b), Some(t)) => {
                    let digest_relaxed =
                        b.limits.require_content_digest && !t.limits.require_content_digest;
                    let removed_denied =
                        b.denied_extensions.difference(&t.denied_extensions).count();
                    let added_domains = t
                        .allowed_mount_domains
                        .difference(&b.allowed_mount_domains)
                        .count();
                    (digest_relaxed, removed_denied, added_domains)
                }
                (None, Some(t)) => (
                    !t.limits.require_content_digest,
                    0,
                    t.allowed_mount_domains.len(),
                ),
                _ => (false, 0, 0),
            };

            let privilege_escalated = detect_privilege_escalation(
                delta,
                digest_requirement_relaxed,
                removed_denied_extension_count,
                added_allowed_domain_count,
            );
            let escalation_approved = override_approved
                || snap
                    .preflight_audit
                    .approved_escalation_mods
                    .contains(&delta.mod_id);

            let is_protected = delta
                .base_entry
                .as_ref()
                .is_some_and(ModSandboxQuotaEntryInput::is_locked)
                || input.protected_mods.contains(&delta.mod_id);
            let locked_approved = override_approved
                || snap
                    .preflight_audit
                    .approved_locked_mods
                    .contains(&delta.mod_id);
            let locked_mutation_unauthorized = if is_protected && !locked_approved {
                match delta.op {
                    ModSandboxQuotaDeltaOpKindView::Remove => true,
                    ModSandboxQuotaDeltaOpKindView::Modify => match base_policy {
                        ModSandboxQuotaLockPolicyView::Immutable => true,
                        ModSandboxQuotaLockPolicyView::LockCeiling => {
                            privilege_escalated
                                || target_policy.rank() < base_policy.rank()
                                || digest_requirement_relaxed
                        }
                        ModSandboxQuotaLockPolicyView::Unlocked => {
                            // 位于 input.protected_mods 中时，提权或放宽均视为未授权变更。
                            privilege_escalated || digest_requirement_relaxed
                        }
                    },
                    ModSandboxQuotaDeltaOpKindView::Add => false,
                }
            } else {
                false
            };

            let mut entry_sev = ModSandboxQuotaDeltaPatchSeverity::Info;

            if hard_ceiling_exceeded {
                snap_ceiling_violation_count += 1;
                snapshot_blocking_count += 1;
                entry_sev = max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Blocking);
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::HardCeilingExceeded,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: Some(delta.mod_id.clone()),
                    message: format!(
                        "补丁 {} 中 Mod `{}` 超出系统硬上限: {}",
                        snap.patch_id,
                        delta.mod_id,
                        ceiling_violations.join("; ")
                    ),
                });
            }

            if locked_mutation_unauthorized {
                snap_locked_unauth_count += 1;
                snapshot_blocking_count += 1;
                entry_sev = max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Blocking);
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::LockedQuotaUnauthorizedMutation,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: Some(delta.mod_id.clone()),
                    message: format!(
                        "补丁 {} 未经审批对受保护/锁定 Mod `{}` 执行 {} 操作 (policy={})",
                        snap.patch_id,
                        delta.mod_id,
                        delta.op.as_str(),
                        effective_lock_policy.as_str()
                    ),
                });
            }

            if privilege_escalated {
                snap_escalation_count += 1;
                if !escalation_approved {
                    snapshot_blocking_count += 1;
                    entry_sev =
                        max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Blocking);
                    alerts.push(ModSandboxQuotaDeltaPatchAlert {
                        severity: ModSandboxQuotaDeltaPatchSeverity::Blocking,
                        kind: ModSandboxQuotaDeltaPatchAlertKind::UnapprovedPrivilegeEscalation,
                        snapshot_seq: Some(snap.snapshot_seq),
                        patch_id: Some(snap.patch_id.clone()),
                        profile_id: Some(snap.target_profile_id.clone()),
                        mod_id: Some(delta.mod_id.clone()),
                        message: format!(
                            "补丁 {} 对 Mod `{}` 执行未经审批的高危提权或配额扩容",
                            snap.patch_id, delta.mod_id
                        ),
                    });
                } else {
                    entry_sev = max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Warning);
                }
            }

            if digest_requirement_relaxed {
                entry_sev = max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Warning);
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Warning,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::DigestRequirementRelaxed,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: Some(delta.mod_id.clone()),
                    message: format!(
                        "补丁 {} 关闭了 Mod `{}` 的资产内容 BLAKE3 摘要强制校验",
                        snap.patch_id, delta.mod_id
                    ),
                });
            }

            if removed_denied_extension_count > 0 {
                entry_sev = max_severity(entry_sev, ModSandboxQuotaDeltaPatchSeverity::Warning);
                alerts.push(ModSandboxQuotaDeltaPatchAlert {
                    severity: ModSandboxQuotaDeltaPatchSeverity::Warning,
                    kind: ModSandboxQuotaDeltaPatchAlertKind::DenylistRemoved,
                    snapshot_seq: Some(snap.snapshot_seq),
                    patch_id: Some(snap.patch_id.clone()),
                    profile_id: Some(snap.target_profile_id.clone()),
                    mod_id: Some(delta.mod_id.clone()),
                    message: format!(
                        "补丁 {} 移除了 Mod `{}` 的 {} 项危险扩展名黑名单",
                        snap.patch_id, delta.mod_id, removed_denied_extension_count
                    ),
                });
            }

            let high_risk = hard_ceiling_exceeded
                || locked_mutation_unauthorized
                || privilege_escalated
                || digest_requirement_relaxed
                || removed_denied_extension_count > 0;
            if high_risk {
                snap_high_risk_count += 1;
            }
            snapshot_highest_sev = max_severity(snapshot_highest_sev, entry_sev);

            entry_rows.push(ModSandboxQuotaDeltaEntryRow {
                mod_id: delta.mod_id.clone(),
                op: delta.op,
                base_tier: delta.base_entry.as_ref().map(|e| e.tier),
                target_tier: delta.target_entry.as_ref().map(|e| e.tier),
                effective_lock_policy,
                base_memory_bytes: base_mem,
                target_memory_bytes: target_mem,
                memory_bytes_delta,
                base_cpu_budget_us: delta
                    .base_entry
                    .as_ref()
                    .map(|e| e.limits.max_cpu_budget_us),
                target_cpu_budget_us: delta
                    .target_entry
                    .as_ref()
                    .map(|e| e.limits.max_cpu_budget_us),
                base_frame_slice_us: delta
                    .base_entry
                    .as_ref()
                    .map(|e| e.limits.max_frame_slice_us),
                target_frame_slice_us: delta
                    .target_entry
                    .as_ref()
                    .map(|e| e.limits.max_frame_slice_us),
                base_file_handles: delta.base_entry.as_ref().map(|e| e.limits.max_file_handles),
                target_file_handles: delta
                    .target_entry
                    .as_ref()
                    .map(|e| e.limits.max_file_handles),
                base_asset_cache_bytes: delta
                    .base_entry
                    .as_ref()
                    .map(|e| e.limits.max_asset_cache_bytes),
                target_asset_cache_bytes: delta
                    .target_entry
                    .as_ref()
                    .map(|e| e.limits.max_asset_cache_bytes),
                base_rate_ops_per_sec: delta
                    .base_entry
                    .as_ref()
                    .map(|e| e.limits.max_rate_ops_per_sec),
                target_rate_ops_per_sec: delta
                    .target_entry
                    .as_ref()
                    .map(|e| e.limits.max_rate_ops_per_sec),
                hard_ceiling_exceeded,
                privilege_escalated,
                escalation_approved,
                locked_mutation_unauthorized,
                digest_requirement_relaxed,
                removed_denied_extension_count,
                added_allowed_domain_count,
                high_risk,
                severity: entry_sev,
            });
        }

        let mut findings: Vec<ModSandboxQuotaAuditFindingRow> = snap
            .preflight_audit
            .findings
            .iter()
            .map(|f| ModSandboxQuotaAuditFindingRow {
                code: f.code.clone(),
                audit_severity: f.severity,
                panel_severity: classify_sandbox_quota_audit_severity(f.severity),
                target_mod_id: f.target_mod_id.clone(),
                detail: f.detail.clone(),
            })
            .collect();
        findings.sort_by(|a, b| {
            b.panel_severity
                .rank()
                .cmp(&a.panel_severity.rank())
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.target_mod_id.cmp(&b.target_mod_id))
                .then_with(|| a.detail.cmp(&b.detail))
        });

        let entry_total = entry_rows.len();
        let high_risk_exposure_bps = ratio_bps(snap_high_risk_count, entry_total, 0);
        let ceiling_compliance_bps = ratio_bps(
            entry_total.saturating_sub(snap_ceiling_violation_count),
            entry_total,
            MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE,
        );

        if snapshot_blocking_count > 0
            || snapshot_highest_sev == ModSandboxQuotaDeltaPatchSeverity::Blocking
        {
            blocking_snapshot_count += 1;
        }

        total_delta_entry_count += entry_total;
        total_high_risk_entries += snap_high_risk_count;
        total_privilege_escalation_count += snap_escalation_count;
        total_unauthorized_locked_mutation_count += snap_locked_unauth_count;
        total_hard_ceiling_violation_count += snap_ceiling_violation_count;

        snapshot_rows.push(ModSandboxQuotaDeltaPatchSnapshotRow {
            schema_version: snap.schema_version,
            snapshot_seq: snap.snapshot_seq,
            logical_patch_version: snap.logical_patch_version,
            patch_id: snap.patch_id.clone(),
            is_active,
            base_profile_id: snap.base_profile_id.clone(),
            target_profile_id: snap.target_profile_id.clone(),
            base_catalog_blake3_hex: snap.base_catalog_blake3_hex.clone(),
            target_catalog_blake3_hex: snap.target_catalog_blake3_hex.clone(),
            payload_blake3_hex: snap.payload_blake3_hex.clone(),
            content_blake3_hex: snap.content_blake3_hex.clone(),
            payload_digest_valid,
            content_digest_valid,
            baseline_digest_drifted,
            tampered_or_drifted,
            audit_status: snap.preflight_audit.status,
            approval_status: snap.preflight_audit.approval_status,
            highest_severity: snapshot_highest_sev,
            blocking_issue_count: snapshot_blocking_count,
            total_entry_count: entry_total,
            high_risk_entry_count: snap_high_risk_count,
            privilege_escalation_count: snap_escalation_count,
            unauthorized_locked_mutation_count: snap_locked_unauth_count,
            hard_ceiling_violation_count: snap_ceiling_violation_count,
            net_memory_bytes_delta: snap_net_memory_delta,
            high_risk_exposure_bps,
            ceiling_compliance_bps,
            op_counts,
            tier_counts,
            lock_policy_counts,
            tags: snap.tags.clone(),
            metadata: snap.metadata.clone(),
            findings,
            entries: entry_rows,
        });
    }

    let mut quarantined_files = Vec::<ModSandboxQuotaDeltaPatchQuarantineRow>::new();
    let recovery = input.recovery.as_ref().map(|rec| {
        let rec_sev = classify_sandbox_quota_recovery_severity(rec.source);
        if rec.source != ModSandboxQuotaDeltaPatchRecoverySourceView::ActiveIntact {
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: rec_sev,
                kind: ModSandboxQuotaDeltaPatchAlertKind::SafeRecoverFallback,
                snapshot_seq: rec.recovered_seq,
                patch_id: rec.recovered_patch_id.clone(),
                profile_id: None,
                mod_id: None,
                message: format!(
                    "持久化存储触发 SafeRecover 降级恢复: source={}",
                    rec.source.as_str()
                ),
            });
        }
        for q in &rec.quarantined_files {
            let norm_orig = normalize_path_slashes_str(&q.original_path);
            let norm_quar = normalize_path_slashes_str(&q.quarantine_path);
            alerts.push(ModSandboxQuotaDeltaPatchAlert {
                severity: ModSandboxQuotaDeltaPatchSeverity::Warning,
                kind: ModSandboxQuotaDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                snapshot_seq: rec.recovered_seq,
                patch_id: rec.recovered_patch_id.clone(),
                profile_id: None,
                mod_id: None,
                message: format!(
                    "损坏文件已隔离: {} -> {} ({})",
                    norm_orig, norm_quar, q.reason
                ),
            });
            quarantined_files.push(ModSandboxQuotaDeltaPatchQuarantineRow {
                original_path: norm_orig,
                quarantine_path: norm_quar,
                reason: q.reason.clone(),
            });
        }
        quarantined_files.sort_by(|a, b| {
            a.original_path
                .cmp(&b.original_path)
                .then_with(|| a.quarantine_path.cmp(&b.quarantine_path))
                .then_with(|| a.reason.cmp(&b.reason))
        });

        ModSandboxQuotaDeltaPatchRecoveryRow {
            source: rec.source,
            severity: rec_sev,
            recovered_seq: rec.recovered_seq,
            recovered_patch_id: rec.recovered_patch_id.clone(),
            cleaned_temp_file_count: rec.cleaned_temp_files.len(),
            quarantined_file_count: rec.quarantined_files.len(),
            pruned_quarantine_file_count: rec.pruned_quarantine_files.len(),
        }
    });

    sort_alerts_canonically(&mut alerts);
    let profile_summaries = build_profile_summaries(&snapshot_rows);

    let version_diff = resolve_auto_version_diff(
        &snapshot_rows,
        input.compare_before_seq,
        input.compare_after_seq,
    );

    let health = derive_health_status(&alerts, blocking_snapshot_count);
    let summary = ModSandboxQuotaDeltaPatchSummary {
        health,
        total_snapshot_count: snapshot_rows.len(),
        visible_snapshot_count: snapshot_rows.len(),
        active_snapshot_seq: input.active_snapshot_seq,
        active_patch_id,
        distinct_profile_count: distinct_profiles.len(),
        distinct_mod_count: distinct_mods.len(),
        total_delta_entry_count,
        total_privilege_escalation_count,
        total_unauthorized_locked_mutation_count,
        total_hard_ceiling_violation_count,
        tampered_or_drifted_snapshot_count,
        blocking_snapshot_count,
        quarantined_file_count: quarantined_files.len(),
        high_risk_exposure_bps: ratio_bps(total_high_risk_entries, total_delta_entry_count, 0),
        ceiling_compliance_bps: ratio_bps(
            total_delta_entry_count.saturating_sub(total_hard_ceiling_violation_count),
            total_delta_entry_count,
            MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE,
        ),
        max_history_retention: input.max_history_retention,
        max_quarantine_retention: input.max_quarantine_retention,
    };

    let mut snap = ModSandboxQuotaDeltaPatchPanelSnapshot {
        schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        summary,
        active_filter: ModSandboxQuotaDeltaPatchFilter::new(),
        recovery,
        quarantined_files,
        profile_summaries,
        snapshots: snapshot_rows,
        alerts,
        version_diff,
        state_hash_blake3_hex: String::new(),
    };
    snap.state_hash_blake3_hex = compute_panel_state_hash_hex(&snap);
    snap
}

fn apply_filter(
    base: &ModSandboxQuotaDeltaPatchPanelSnapshot,
    filter: &ModSandboxQuotaDeltaPatchFilter,
) -> ModSandboxQuotaDeltaPatchPanelSnapshot {
    let profile_needle = filter
        .profile_query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let mod_needle = filter
        .mod_id_query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let patch_needle = filter
        .patch_id_query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    let tag_needle = filter
        .tag_query
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let has_entry_filter = mod_needle.is_some()
        || filter.op_filter.is_some()
        || filter.tier_filter.is_some()
        || filter.lock_policy_filter.is_some()
        || filter.escalation_only;

    let mut visible_snapshots = Vec::new();
    for snap in &base.snapshots {
        if let Some(ref needle) = profile_needle
            && !snap
                .target_profile_id
                .to_ascii_lowercase()
                .contains(needle.as_str())
            && !snap
                .base_profile_id
                .to_ascii_lowercase()
                .contains(needle.as_str())
        {
            continue;
        }
        if let Some(ref needle) = patch_needle
            && !snap.patch_id.to_ascii_lowercase().contains(needle.as_str())
        {
            continue;
        }
        if let Some(ref needle) = tag_needle
            && !snap
                .tags
                .iter()
                .any(|t| t.to_ascii_lowercase().contains(needle.as_str()))
        {
            continue;
        }
        if let Some(min_sev) = filter.min_severity
            && snap.highest_severity.rank() < min_sev.rank()
        {
            continue;
        }
        if filter.blocking_only
            && snap.blocking_issue_count == 0
            && snap.highest_severity != ModSandboxQuotaDeltaPatchSeverity::Blocking
        {
            continue;
        }
        if filter.tampered_or_drifted_only && !snap.tampered_or_drifted {
            continue;
        }

        let mut filtered_entries: Vec<ModSandboxQuotaDeltaEntryRow> = snap
            .entries
            .iter()
            .filter(|e| {
                if let Some(ref needle) = mod_needle
                    && !e.mod_id.to_ascii_lowercase().contains(needle.as_str())
                {
                    return false;
                }
                if let Some(op) = filter.op_filter
                    && e.op != op
                {
                    return false;
                }
                if let Some(tier) = filter.tier_filter
                    && e.target_tier != Some(tier)
                    && e.base_tier != Some(tier)
                {
                    return false;
                }
                if let Some(lp) = filter.lock_policy_filter
                    && e.effective_lock_policy != lp
                {
                    return false;
                }
                !filter.escalation_only || e.privilege_escalated
            })
            .cloned()
            .collect();

        if has_entry_filter && filtered_entries.is_empty() {
            continue;
        }

        sort_entry_rows(&mut filtered_entries, filter.entry_sort);
        let mut row = snap.clone();
        row.entries = filtered_entries;
        visible_snapshots.push(row);
    }

    sort_snapshot_rows(&mut visible_snapshots, filter.snapshot_sort);

    let mut summary = base.summary.clone();
    summary.visible_snapshot_count = visible_snapshots.len();

    let mut out = ModSandboxQuotaDeltaPatchPanelSnapshot {
        schema_version: base.schema_version,
        summary,
        active_filter: filter.clone(),
        recovery: base.recovery.clone(),
        quarantined_files: base.quarantined_files.clone(),
        profile_summaries: base.profile_summaries.clone(),
        snapshots: visible_snapshots,
        alerts: base.alerts.clone(),
        version_diff: base.version_diff.clone(),
        state_hash_blake3_hex: String::new(),
    };
    out.state_hash_blake3_hex = compute_panel_state_hash_hex(&out);
    out
}

fn sort_snapshot_rows(
    rows: &mut [ModSandboxQuotaDeltaPatchSnapshotRow],
    order: ModSandboxQuotaDeltaPatchSortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModSandboxQuotaDeltaPatchSortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModSandboxQuotaDeltaPatchSortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModSandboxQuotaDeltaPatchSortOrder::SeverityDesc => b
            .highest_severity
            .rank()
            .cmp(&a.highest_severity.rank())
            .then_with(|| b.blocking_issue_count.cmp(&a.blocking_issue_count))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModSandboxQuotaDeltaPatchSortOrder::PrivilegeEscalationsDesc => b
            .privilege_escalation_count
            .cmp(&a.privilege_escalation_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModSandboxQuotaDeltaPatchSortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
    });
}

fn sort_entry_rows(
    rows: &mut [ModSandboxQuotaDeltaEntryRow],
    order: ModSandboxQuotaDeltaEntrySortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModSandboxQuotaDeltaEntrySortOrder::ModIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.op.rank().cmp(&b.op.rank())),
        ModSandboxQuotaDeltaEntrySortOrder::SeverityDesc => b
            .severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
        ModSandboxQuotaDeltaEntrySortOrder::LockPolicyDesc => b
            .effective_lock_policy
            .rank()
            .cmp(&a.effective_lock_policy.rank())
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
        ModSandboxQuotaDeltaEntrySortOrder::MemoryDeltaDesc => b
            .memory_bytes_delta
            .cmp(&a.memory_bytes_delta)
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
    });
}

fn build_profile_summaries(
    snapshots: &[ModSandboxQuotaDeltaPatchSnapshotRow],
) -> Vec<ModSandboxQuotaProfileSummaryRow> {
    let mut by_profile = BTreeMap::<String, ModSandboxQuotaProfileSummaryRow>::new();
    for snap in snapshots {
        let row = by_profile
            .entry(snap.target_profile_id.clone())
            .or_insert_with(|| ModSandboxQuotaProfileSummaryRow {
                profile_id: snap.target_profile_id.clone(),
                snapshot_count: 0,
                total_entry_count: 0,
                privilege_escalation_count: 0,
                blocking_snapshot_count: 0,
                net_memory_bytes_delta: 0,
                highest_severity: ModSandboxQuotaDeltaPatchSeverity::Info,
            });
        row.snapshot_count += 1;
        row.total_entry_count += snap.total_entry_count;
        row.privilege_escalation_count += snap.privilege_escalation_count;
        if snap.blocking_issue_count > 0
            || snap.highest_severity == ModSandboxQuotaDeltaPatchSeverity::Blocking
        {
            row.blocking_snapshot_count += 1;
        }
        row.net_memory_bytes_delta = row
            .net_memory_bytes_delta
            .saturating_add(snap.net_memory_bytes_delta);
        row.highest_severity = max_severity(row.highest_severity, snap.highest_severity);
    }
    by_profile.into_values().collect()
}

fn resolve_auto_version_diff(
    snapshots: &[ModSandboxQuotaDeltaPatchSnapshotRow],
    before_seq: Option<u64>,
    after_seq: Option<u64>,
) -> Option<ModSandboxQuotaDeltaPatchVersionDiff> {
    match (before_seq, after_seq) {
        (Some(b), Some(a)) => {
            let before = snapshots.iter().find(|s| s.snapshot_seq == b)?;
            let after = snapshots.iter().find(|s| s.snapshot_seq == a)?;
            Some(diff_mod_sandbox_quota_delta_patch_snapshots(before, after))
        }
        _ if snapshots.len() >= 2 => {
            let before = &snapshots[snapshots.len() - 2];
            let after = &snapshots[snapshots.len() - 1];
            Some(diff_mod_sandbox_quota_delta_patch_snapshots(before, after))
        }
        _ => None,
    }
}

fn detect_privilege_escalation(
    delta: &ModSandboxQuotaEntryDeltaInput,
    digest_requirement_relaxed: bool,
    removed_denied_extension_count: usize,
    added_allowed_domain_count: usize,
) -> bool {
    match delta.op {
        ModSandboxQuotaDeltaOpKindView::Add => delta.target_entry.as_ref().is_some_and(|t| {
            t.tier == ModSandboxQuotaTierView::Elevated || !t.limits.require_content_digest
        }),
        ModSandboxQuotaDeltaOpKindView::Modify => match (&delta.base_entry, &delta.target_entry) {
            (Some(b), Some(t)) => {
                t.tier.rank() > b.tier.rank()
                    || t.limits.relaxes_numeric_ceiling_over(&b.limits)
                    || digest_requirement_relaxed
                    || removed_denied_extension_count > 0
                    || added_allowed_domain_count > 0
            }
            _ => false,
        },
        ModSandboxQuotaDeltaOpKindView::Remove => false,
    }
}

fn build_input_from_assets_patch(
    snapshot_seq: u64,
    patch_id: String,
    patch: &ModSandboxQuotaDeltaPatch,
    diagnostic: Option<&ModSandboxQuotaDeltaDiagnosticReport>,
    approval_status: ModSandboxQuotaDeltaApprovalStatusView,
) -> ModSandboxQuotaDeltaPatchPanelInput {
    let base_tier = map_assets_preset_to_tier(patch.base_preset);
    let target_tier = map_assets_preset_to_tier(patch.target_preset);

    let mut base_limits = match base_tier {
        ModSandboxQuotaTierView::Strict => ModSandboxQuotaLimitsInput::strict_preset(),
        _ => ModSandboxQuotaLimitsInput::standard_preset(),
    };
    let mut target_limits = base_limits;

    for sd in &patch.scalar_deltas {
        match sd.field {
            ModSandboxQuotaScalarField::MaxTotalBytes => {
                if let Ok(v) = sd.base_value.parse::<u64>() {
                    base_limits.max_memory_bytes = v;
                }
                if let Ok(v) = sd.target_value.parse::<u64>() {
                    target_limits.max_memory_bytes = v;
                }
            }
            ModSandboxQuotaScalarField::MaxSingleFileBytes => {
                if let Ok(v) = sd.base_value.parse::<u64>() {
                    base_limits.max_asset_cache_bytes = v;
                }
                if let Ok(v) = sd.target_value.parse::<u64>() {
                    target_limits.max_asset_cache_bytes = v;
                }
            }
            ModSandboxQuotaScalarField::MaxFileCount => {
                if let Ok(v) = sd.base_value.parse::<u32>() {
                    base_limits.max_file_handles = v;
                }
                if let Ok(v) = sd.target_value.parse::<u32>() {
                    target_limits.max_file_handles = v;
                }
            }
            ModSandboxQuotaScalarField::WarningThresholdBps => {
                if let Ok(v) = sd.base_value.parse::<u32>() {
                    base_limits.warning_threshold_bps = v;
                }
                if let Ok(v) = sd.target_value.parse::<u32>() {
                    target_limits.warning_threshold_bps = v;
                }
            }
            ModSandboxQuotaScalarField::RequireContentDigest => {
                if let Ok(v) = sd.base_value.parse::<bool>() {
                    base_limits.require_content_digest = v;
                }
                if let Ok(v) = sd.target_value.parse::<bool>() {
                    target_limits.require_content_digest = v;
                }
            }
            ModSandboxQuotaScalarField::Preset
            | ModSandboxQuotaScalarField::MaxPathDepth
            | ModSandboxQuotaScalarField::MaxOverrideRatioBps => {}
        }
    }

    let mut base_allowed_domains = BTreeSet::new();
    let mut target_allowed_domains = BTreeSet::new();
    let mut base_denied_exts = BTreeSet::new();
    let mut target_denied_exts = BTreeSet::new();

    for set_delta in &patch.set_deltas {
        match (set_delta.field, set_delta.op) {
            (ModSandboxQuotaSetField::AllowedMountDomains, ModSandboxQuotaSetOpKind::Add) => {
                target_allowed_domains.insert(set_delta.value.clone());
            }
            (ModSandboxQuotaSetField::AllowedMountDomains, ModSandboxQuotaSetOpKind::Remove) => {
                base_allowed_domains.insert(set_delta.value.clone());
            }
            (ModSandboxQuotaSetField::DeniedExtensions, ModSandboxQuotaSetOpKind::Add) => {
                target_denied_exts.insert(set_delta.value.clone());
            }
            (ModSandboxQuotaSetField::DeniedExtensions, ModSandboxQuotaSetOpKind::Remove) => {
                base_denied_exts.insert(set_delta.value.clone());
            }
            _ => {}
        }
    }

    let lock_policy = if patch.base_preset == ModSandboxQuotaPreset::Strict {
        ModSandboxQuotaLockPolicyView::LockCeiling
    } else {
        ModSandboxQuotaLockPolicyView::Unlocked
    };

    let policy_mod_id = patch.policy_label.clone();
    let quota_delta = ModSandboxQuotaEntryDeltaInput {
        mod_id: policy_mod_id.clone(),
        op: ModSandboxQuotaDeltaOpKindView::Modify,
        base_entry: Some(ModSandboxQuotaEntryInput {
            mod_id: policy_mod_id.clone(),
            tier: base_tier,
            limits: base_limits,
            lock_policy,
            allowed_mount_domains: base_allowed_domains,
            denied_extensions: base_denied_exts,
            notes: format!("assets-policy:{}", patch.policy_label),
        }),
        target_entry: Some(ModSandboxQuotaEntryInput {
            mod_id: policy_mod_id.clone(),
            tier: target_tier,
            limits: target_limits,
            lock_policy,
            allowed_mount_domains: target_allowed_domains,
            denied_extensions: target_denied_exts,
            notes: format!("assets-policy:{}", patch.policy_label),
        }),
    };

    let mut findings = Vec::new();
    let mut audit_status = ModSandboxQuotaDeltaAuditStatusView::Clean;
    if let Some(report) = diagnostic {
        if report.summary.error_count > 0 {
            audit_status = ModSandboxQuotaDeltaAuditStatusView::Blocked;
        } else if report.summary.warning_count > 0 {
            audit_status = ModSandboxQuotaDeltaAuditStatusView::Warning;
        }
        for d in &report.diagnostics {
            let sev = match d.severity {
                ModSandboxQuotaDeltaDiagnosticSeverity::Info => {
                    ModSandboxQuotaDeltaAuditStatusView::Clean
                }
                ModSandboxQuotaDeltaDiagnosticSeverity::Warning => {
                    ModSandboxQuotaDeltaAuditStatusView::Warning
                }
                ModSandboxQuotaDeltaDiagnosticSeverity::Error => {
                    ModSandboxQuotaDeltaAuditStatusView::Blocked
                }
            };
            findings.push(ModSandboxQuotaAuditFindingInput {
                code: d.code.as_str().to_owned(),
                severity: sev,
                target_mod_id: d.subject.clone(),
                detail: d.detail.clone(),
            });
        }
    }

    let mut scratch = Vec::new();
    let computed_patch_hex = encode_hex_bytes(&patch.compute_digest_blake3_into(&mut scratch));
    let actual_patch_hex = patch.patch_digest_hex();
    let expected_base_hex = diagnostic
        .map(|r| encode_hex_bytes(&r.observed_base_digest_blake3))
        .unwrap_or_else(|| patch.base_policy_digest_hex());

    let mut metadata = BTreeMap::new();
    metadata.insert("source".to_owned(), "assets_delta_patch".to_owned());
    metadata.insert(
        "scalar_changes".to_owned(),
        patch.stats.scalar_changes.to_string(),
    );
    metadata.insert(
        "quota_relaxations".to_owned(),
        patch.stats.quota_relaxations.to_string(),
    );
    metadata.insert(
        "denylist_removals".to_owned(),
        patch.stats.denylist_removals.to_string(),
    );

    let snapshot = ModSandboxQuotaDeltaPatchSnapshotInput {
        schema_version: patch.schema_version,
        snapshot_seq,
        logical_patch_version: patch.logical_patch_version,
        patch_id,
        base_profile_id: patch.policy_label.clone(),
        target_profile_id: patch.policy_label.clone(),
        base_catalog_blake3_hex: patch.base_policy_digest_hex(),
        target_catalog_blake3_hex: patch.target_policy_digest_hex(),
        expected_base_catalog_blake3_hex: Some(expected_base_hex),
        quota_deltas: vec![quota_delta],
        preflight_audit: ModSandboxQuotaPreflightAuditInput {
            status: audit_status,
            approval_status,
            approved_escalation_mods: BTreeSet::new(),
            approved_locked_mods: BTreeSet::new(),
            findings,
        },
        tags: BTreeSet::from([String::from("assets-projection")]),
        metadata,
        payload_blake3_hex: actual_patch_hex.clone(),
        content_blake3_hex: actual_patch_hex,
        expected_payload_blake3_hex: Some(computed_patch_hex.clone()),
        expected_content_blake3_hex: Some(computed_patch_hex),
    };

    ModSandboxQuotaDeltaPatchPanelInput {
        active_snapshot_seq: Some(snapshot_seq),
        snapshots: vec![snapshot],
        protected_mods: BTreeSet::new(),
        recovery: None,
        max_history_retention: None,
        max_quarantine_retention: None,
        compare_before_seq: None,
        compare_after_seq: None,
    }
}

const fn map_assets_preset_to_tier(preset: ModSandboxQuotaPreset) -> ModSandboxQuotaTierView {
    match preset {
        ModSandboxQuotaPreset::Strict => ModSandboxQuotaTierView::Strict,
        ModSandboxQuotaPreset::Standard => ModSandboxQuotaTierView::Standard,
        ModSandboxQuotaPreset::Custom => ModSandboxQuotaTierView::Custom,
        ModSandboxQuotaPreset::Permissive => ModSandboxQuotaTierView::Elevated,
    }
}

const fn max_severity(
    a: ModSandboxQuotaDeltaPatchSeverity,
    b: ModSandboxQuotaDeltaPatchSeverity,
) -> ModSandboxQuotaDeltaPatchSeverity {
    if a.rank() >= b.rank() { a } else { b }
}

const fn stronger_lock_policy(
    a: ModSandboxQuotaLockPolicyView,
    b: ModSandboxQuotaLockPolicyView,
) -> ModSandboxQuotaLockPolicyView {
    if a.rank() >= b.rank() { a } else { b }
}

fn ratio_bps(numerator: usize, denominator: usize, empty_default: u32) -> u32 {
    if denominator == 0 {
        return empty_default;
    }
    let scaled = (numerator as u128)
        .saturating_mul(u128::from(MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE))
        / (denominator as u128);
    u32::try_from(scaled).unwrap_or(MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE)
}

fn derive_health_status(
    alerts: &[ModSandboxQuotaDeltaPatchAlert],
    blocking_snapshot_count: usize,
) -> ModSandboxQuotaDeltaPatchHealthStatus {
    if blocking_snapshot_count > 0
        || alerts
            .iter()
            .any(|a| a.severity == ModSandboxQuotaDeltaPatchSeverity::Blocking)
    {
        ModSandboxQuotaDeltaPatchHealthStatus::Blocking
    } else if alerts
        .iter()
        .any(|a| a.severity == ModSandboxQuotaDeltaPatchSeverity::Warning)
    {
        ModSandboxQuotaDeltaPatchHealthStatus::Warning
    } else {
        ModSandboxQuotaDeltaPatchHealthStatus::Healthy
    }
}

fn sort_alerts_canonically(alerts: &mut [ModSandboxQuotaDeltaPatchAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.profile_id.cmp(&b.profile_id))
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.message.cmp(&b.message))
    });
}

fn normalize_path_slashes_str(raw: &str) -> String {
    raw.replace('\\', "/")
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(LUT[(b >> 4) as usize]));
        out.push(char::from(LUT[(b & 0x0f) as usize]));
    }
    out
}

fn hash_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn hash_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn hash_i64(h: &mut blake3::Hasher, v: i64) {
    h.update(&v.to_le_bytes());
}

fn hash_usize(h: &mut blake3::Hasher, v: usize) {
    hash_u64(h, v as u64);
}

fn hash_bool(h: &mut blake3::Hasher, v: bool) {
    h.update(&[u8::from(v)]);
}

fn hash_str(h: &mut blake3::Hasher, s: &str) {
    hash_usize(h, s.len());
    h.update(s.as_bytes());
}

fn hash_opt_str(h: &mut blake3::Hasher, s: Option<&str>) {
    match s {
        Some(v) => {
            hash_bool(h, true);
            hash_str(h, v);
        }
        None => hash_bool(h, false),
    }
}

fn hash_opt_u64(h: &mut blake3::Hasher, v: Option<u64>) {
    match v {
        Some(x) => {
            hash_bool(h, true);
            hash_u64(h, x);
        }
        None => hash_bool(h, false),
    }
}

fn hash_opt_u32(h: &mut blake3::Hasher, v: Option<u32>) {
    match v {
        Some(x) => {
            hash_bool(h, true);
            hash_u32(h, x);
        }
        None => hash_bool(h, false),
    }
}

fn hash_opt_usize(h: &mut blake3::Hasher, v: Option<usize>) {
    match v {
        Some(x) => {
            hash_bool(h, true);
            hash_usize(h, x);
        }
        None => hash_bool(h, false),
    }
}

fn compute_version_diff_digest_hex(diff: &ModSandboxQuotaDeltaPatchVersionDiff) -> String {
    let mut h = blake3::Hasher::new();
    h.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
    hash_u64(&mut h, diff.before_seq);
    hash_str(&mut h, &diff.before_patch_id);
    hash_u64(&mut h, diff.after_seq);
    hash_str(&mut h, &diff.after_patch_id);
    hash_bool(&mut h, diff.profile_changed);
    hash_str(&mut h, diff.risk_transition.transition.as_str());
    hash_str(&mut h, diff.risk_transition.before_severity.as_str());
    hash_str(&mut h, diff.risk_transition.after_severity.as_str());
    hash_usize(&mut h, diff.risk_transition.before_blocking_count);
    hash_usize(&mut h, diff.risk_transition.after_blocking_count);
    hash_usize(
        &mut h,
        diff.risk_transition.before_privilege_escalation_count,
    );
    hash_usize(
        &mut h,
        diff.risk_transition.after_privilege_escalation_count,
    );
    hash_i64(&mut h, diff.risk_transition.net_memory_delta_change_bytes);
    hash_usize(&mut h, diff.added_entry_count);
    hash_usize(&mut h, diff.removed_entry_count);
    hash_usize(&mut h, diff.changed_entry_count);
    hash_usize(&mut h, diff.unchanged_entry_count);
    hash_usize(&mut h, diff.entry_diffs.len());
    for row in &diff.entry_diffs {
        hash_str(&mut h, &row.mod_id);
        hash_str(&mut h, row.diff_kind.as_str());
        hash_opt_str(
            &mut h,
            row.before_op.map(ModSandboxQuotaDeltaOpKindView::as_str),
        );
        hash_opt_str(
            &mut h,
            row.after_op.map(ModSandboxQuotaDeltaOpKindView::as_str),
        );
        hash_opt_str(
            &mut h,
            row.before_severity
                .map(ModSandboxQuotaDeltaPatchSeverity::as_str),
        );
        hash_opt_str(
            &mut h,
            row.after_severity
                .map(ModSandboxQuotaDeltaPatchSeverity::as_str),
        );
        hash_i64(&mut h, row.before_memory_bytes_delta);
        hash_i64(&mut h, row.after_memory_bytes_delta);
        hash_bool(&mut h, row.before_privilege_escalated);
        hash_bool(&mut h, row.after_privilege_escalated);
    }
    encode_hex_bytes(h.finalize().as_bytes())
}

fn compute_panel_state_hash_hex(snap: &ModSandboxQuotaDeltaPatchPanelSnapshot) -> String {
    let mut h = blake3::Hasher::new();
    h.update(MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
    hash_u32(&mut h, snap.schema_version);

    let s = &snap.summary;
    hash_str(&mut h, s.health.as_str());
    hash_usize(&mut h, s.total_snapshot_count);
    hash_usize(&mut h, s.visible_snapshot_count);
    hash_opt_u64(&mut h, s.active_snapshot_seq);
    hash_opt_str(&mut h, s.active_patch_id.as_deref());
    hash_usize(&mut h, s.distinct_profile_count);
    hash_usize(&mut h, s.distinct_mod_count);
    hash_usize(&mut h, s.total_delta_entry_count);
    hash_usize(&mut h, s.total_privilege_escalation_count);
    hash_usize(&mut h, s.total_unauthorized_locked_mutation_count);
    hash_usize(&mut h, s.total_hard_ceiling_violation_count);
    hash_usize(&mut h, s.tampered_or_drifted_snapshot_count);
    hash_usize(&mut h, s.blocking_snapshot_count);
    hash_usize(&mut h, s.quarantined_file_count);
    hash_u32(&mut h, s.high_risk_exposure_bps);
    hash_u32(&mut h, s.ceiling_compliance_bps);
    hash_opt_usize(&mut h, s.max_history_retention);
    hash_opt_usize(&mut h, s.max_quarantine_retention);

    let f = &snap.active_filter;
    hash_opt_str(&mut h, f.profile_query.as_deref());
    hash_opt_str(&mut h, f.mod_id_query.as_deref());
    hash_opt_str(&mut h, f.patch_id_query.as_deref());
    hash_opt_str(&mut h, f.tag_query.as_deref());
    hash_opt_str(
        &mut h,
        f.op_filter.map(ModSandboxQuotaDeltaOpKindView::as_str),
    );
    hash_opt_str(&mut h, f.tier_filter.map(ModSandboxQuotaTierView::as_str));
    hash_opt_str(
        &mut h,
        f.lock_policy_filter
            .map(ModSandboxQuotaLockPolicyView::as_str),
    );
    hash_opt_str(
        &mut h,
        f.min_severity
            .map(ModSandboxQuotaDeltaPatchSeverity::as_str),
    );
    hash_bool(&mut h, f.blocking_only);
    hash_bool(&mut h, f.escalation_only);
    hash_bool(&mut h, f.tampered_or_drifted_only);
    hash_u32(&mut h, f.snapshot_sort as u32);
    hash_u32(&mut h, f.entry_sort as u32);

    match &snap.recovery {
        Some(rec) => {
            hash_bool(&mut h, true);
            hash_str(&mut h, rec.source.as_str());
            hash_str(&mut h, rec.severity.as_str());
            hash_opt_u64(&mut h, rec.recovered_seq);
            hash_opt_str(&mut h, rec.recovered_patch_id.as_deref());
            hash_usize(&mut h, rec.cleaned_temp_file_count);
            hash_usize(&mut h, rec.quarantined_file_count);
            hash_usize(&mut h, rec.pruned_quarantine_file_count);
        }
        None => hash_bool(&mut h, false),
    }

    hash_usize(&mut h, snap.quarantined_files.len());
    for q in &snap.quarantined_files {
        hash_str(&mut h, &q.original_path);
        hash_str(&mut h, &q.quarantine_path);
        hash_str(&mut h, &q.reason);
    }

    hash_usize(&mut h, snap.profile_summaries.len());
    for ps in &snap.profile_summaries {
        hash_str(&mut h, &ps.profile_id);
        hash_usize(&mut h, ps.snapshot_count);
        hash_usize(&mut h, ps.total_entry_count);
        hash_usize(&mut h, ps.privilege_escalation_count);
        hash_usize(&mut h, ps.blocking_snapshot_count);
        hash_i64(&mut h, ps.net_memory_bytes_delta);
        hash_str(&mut h, ps.highest_severity.as_str());
    }

    hash_usize(&mut h, snap.snapshots.len());
    for row in &snap.snapshots {
        hash_u32(&mut h, row.schema_version);
        hash_u64(&mut h, row.snapshot_seq);
        hash_u64(&mut h, row.logical_patch_version);
        hash_str(&mut h, &row.patch_id);
        hash_bool(&mut h, row.is_active);
        hash_str(&mut h, &row.base_profile_id);
        hash_str(&mut h, &row.target_profile_id);
        hash_str(&mut h, &row.base_catalog_blake3_hex);
        hash_str(&mut h, &row.target_catalog_blake3_hex);
        hash_str(&mut h, &row.payload_blake3_hex);
        hash_str(&mut h, &row.content_blake3_hex);
        hash_bool(&mut h, row.payload_digest_valid);
        hash_bool(&mut h, row.content_digest_valid);
        hash_bool(&mut h, row.baseline_digest_drifted);
        hash_bool(&mut h, row.tampered_or_drifted);
        hash_str(&mut h, row.audit_status.as_str());
        hash_str(&mut h, row.approval_status.as_str());
        hash_str(&mut h, row.highest_severity.as_str());
        hash_usize(&mut h, row.blocking_issue_count);
        hash_usize(&mut h, row.total_entry_count);
        hash_usize(&mut h, row.high_risk_entry_count);
        hash_usize(&mut h, row.privilege_escalation_count);
        hash_usize(&mut h, row.unauthorized_locked_mutation_count);
        hash_usize(&mut h, row.hard_ceiling_violation_count);
        hash_i64(&mut h, row.net_memory_bytes_delta);
        hash_u32(&mut h, row.high_risk_exposure_bps);
        hash_u32(&mut h, row.ceiling_compliance_bps);

        hash_usize(&mut h, row.op_counts.len());
        for (k, v) in &row.op_counts {
            hash_str(&mut h, k.as_str());
            hash_usize(&mut h, *v);
        }
        hash_usize(&mut h, row.tier_counts.len());
        for (k, v) in &row.tier_counts {
            hash_str(&mut h, k.as_str());
            hash_usize(&mut h, *v);
        }
        hash_usize(&mut h, row.lock_policy_counts.len());
        for (k, v) in &row.lock_policy_counts {
            hash_str(&mut h, k.as_str());
            hash_usize(&mut h, *v);
        }
        hash_usize(&mut h, row.tags.len());
        for t in &row.tags {
            hash_str(&mut h, t);
        }
        hash_usize(&mut h, row.metadata.len());
        for (k, v) in &row.metadata {
            hash_str(&mut h, k);
            hash_str(&mut h, v);
        }
        hash_usize(&mut h, row.findings.len());
        for f in &row.findings {
            hash_str(&mut h, &f.code);
            hash_str(&mut h, f.audit_severity.as_str());
            hash_str(&mut h, f.panel_severity.as_str());
            hash_str(&mut h, &f.target_mod_id);
            hash_str(&mut h, &f.detail);
        }
        hash_usize(&mut h, row.entries.len());
        for e in &row.entries {
            hash_str(&mut h, &e.mod_id);
            hash_str(&mut h, e.op.as_str());
            hash_opt_str(&mut h, e.base_tier.map(ModSandboxQuotaTierView::as_str));
            hash_opt_str(&mut h, e.target_tier.map(ModSandboxQuotaTierView::as_str));
            hash_str(&mut h, e.effective_lock_policy.as_str());
            hash_opt_u64(&mut h, e.base_memory_bytes);
            hash_opt_u64(&mut h, e.target_memory_bytes);
            hash_i64(&mut h, e.memory_bytes_delta);
            hash_opt_u64(&mut h, e.base_cpu_budget_us);
            hash_opt_u64(&mut h, e.target_cpu_budget_us);
            hash_opt_u64(&mut h, e.base_frame_slice_us);
            hash_opt_u64(&mut h, e.target_frame_slice_us);
            hash_opt_u32(&mut h, e.base_file_handles);
            hash_opt_u32(&mut h, e.target_file_handles);
            hash_opt_u64(&mut h, e.base_asset_cache_bytes);
            hash_opt_u64(&mut h, e.target_asset_cache_bytes);
            hash_opt_u64(&mut h, e.base_rate_ops_per_sec);
            hash_opt_u64(&mut h, e.target_rate_ops_per_sec);
            hash_bool(&mut h, e.hard_ceiling_exceeded);
            hash_bool(&mut h, e.privilege_escalated);
            hash_bool(&mut h, e.escalation_approved);
            hash_bool(&mut h, e.locked_mutation_unauthorized);
            hash_bool(&mut h, e.digest_requirement_relaxed);
            hash_usize(&mut h, e.removed_denied_extension_count);
            hash_usize(&mut h, e.added_allowed_domain_count);
            hash_bool(&mut h, e.high_risk);
            hash_str(&mut h, e.severity.as_str());
        }
    }

    hash_usize(&mut h, snap.alerts.len());
    for a in &snap.alerts {
        hash_str(&mut h, a.severity.as_str());
        hash_str(&mut h, a.kind.as_str());
        hash_opt_u64(&mut h, a.snapshot_seq);
        hash_opt_str(&mut h, a.patch_id.as_deref());
        hash_opt_str(&mut h, a.profile_id.as_deref());
        hash_opt_str(&mut h, a.mod_id.as_deref());
        hash_str(&mut h, &a.message);
    }

    match &snap.version_diff {
        Some(diff) => {
            hash_bool(&mut h, true);
            hash_str(&mut h, &diff.diff_digest_blake3_hex);
        }
        None => hash_bool(&mut h, false),
    }

    encode_hex_bytes(h.finalize().as_bytes())
}

#[cfg(feature = "debug-overlay")]
mod persist_bridge {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use unbound_engine_persist::mod_sandbox_quota_delta_patch_store::{
        ModSandboxQuotaDeltaAuditFinding, ModSandboxQuotaDeltaAuditStatus,
        ModSandboxQuotaDeltaOpKind, ModSandboxQuotaDeltaPatchQuarantineRecord,
        ModSandboxQuotaDeltaPatchRecoveryReport, ModSandboxQuotaDeltaPatchRecoverySource,
        ModSandboxQuotaDeltaPatchSnapshot, ModSandboxQuotaDeltaPatchStore,
        ModSandboxQuotaDeltaPreflightAudit, ModSandboxQuotaEntry, ModSandboxQuotaEntryDelta,
        ModSandboxQuotaLimits, ModSandboxQuotaLockPolicy, ModSandboxQuotaTier,
    };

    use super::{
        ModSandboxQuotaAuditFindingInput, ModSandboxQuotaDeltaApprovalStatusView,
        ModSandboxQuotaDeltaAuditStatusView, ModSandboxQuotaDeltaOpKindView,
        ModSandboxQuotaDeltaPatchPanel, ModSandboxQuotaDeltaPatchPanelInput,
        ModSandboxQuotaDeltaPatchQuarantineInput, ModSandboxQuotaDeltaPatchRecoveryInput,
        ModSandboxQuotaDeltaPatchRecoverySourceView, ModSandboxQuotaDeltaPatchSnapshotInput,
        ModSandboxQuotaEntryDeltaInput, ModSandboxQuotaEntryInput, ModSandboxQuotaLimitsInput,
        ModSandboxQuotaLockPolicyView, ModSandboxQuotaPreflightAuditInput, ModSandboxQuotaTierView,
        normalize_path_slashes_str,
    };
    use crate::error::InspectorError;

    fn normalize_path_slashes(path: &Path) -> String {
        normalize_path_slashes_str(&path.to_string_lossy())
    }

    impl From<ModSandboxQuotaTier> for ModSandboxQuotaTierView {
        fn from(value: ModSandboxQuotaTier) -> Self {
            match value {
                ModSandboxQuotaTier::Strict => Self::Strict,
                ModSandboxQuotaTier::Standard => Self::Standard,
                ModSandboxQuotaTier::Custom => Self::Custom,
                ModSandboxQuotaTier::Elevated => Self::Elevated,
            }
        }
    }

    impl From<ModSandboxQuotaLockPolicy> for ModSandboxQuotaLockPolicyView {
        fn from(value: ModSandboxQuotaLockPolicy) -> Self {
            match value {
                ModSandboxQuotaLockPolicy::Unlocked => Self::Unlocked,
                ModSandboxQuotaLockPolicy::LockCeiling => Self::LockCeiling,
                ModSandboxQuotaLockPolicy::Immutable => Self::Immutable,
            }
        }
    }

    impl From<ModSandboxQuotaDeltaOpKind> for ModSandboxQuotaDeltaOpKindView {
        fn from(value: ModSandboxQuotaDeltaOpKind) -> Self {
            match value {
                ModSandboxQuotaDeltaOpKind::Add => Self::Add,
                ModSandboxQuotaDeltaOpKind::Modify => Self::Modify,
                ModSandboxQuotaDeltaOpKind::Remove => Self::Remove,
            }
        }
    }

    impl From<ModSandboxQuotaDeltaAuditStatus> for ModSandboxQuotaDeltaAuditStatusView {
        fn from(value: ModSandboxQuotaDeltaAuditStatus) -> Self {
            match value {
                ModSandboxQuotaDeltaAuditStatus::Clean => Self::Clean,
                ModSandboxQuotaDeltaAuditStatus::Warning => Self::Warning,
                ModSandboxQuotaDeltaAuditStatus::Blocked => Self::Blocked,
            }
        }
    }

    impl From<ModSandboxQuotaDeltaPatchRecoverySource> for ModSandboxQuotaDeltaPatchRecoverySourceView {
        fn from(value: ModSandboxQuotaDeltaPatchRecoverySource) -> Self {
            match value {
                ModSandboxQuotaDeltaPatchRecoverySource::ActiveIntact => Self::ActiveIntact,
                ModSandboxQuotaDeltaPatchRecoverySource::BackupRestored => Self::BackupRestored,
                ModSandboxQuotaDeltaPatchRecoverySource::HistoryRestored => Self::HistoryRestored,
                ModSandboxQuotaDeltaPatchRecoverySource::DegradedToEmpty => Self::DegradedToEmpty,
            }
        }
    }

    impl From<&ModSandboxQuotaLimits> for ModSandboxQuotaLimitsInput {
        fn from(value: &ModSandboxQuotaLimits) -> Self {
            Self {
                max_memory_bytes: value.max_memory_bytes,
                max_cpu_budget_us: value.max_cpu_budget_us,
                max_frame_slice_us: value.max_frame_slice_us,
                max_file_handles: value.max_file_handles,
                max_asset_cache_bytes: value.max_asset_cache_bytes,
                max_rate_ops_per_sec: value.max_rate_ops_per_sec,
                warning_threshold_bps: value.warning_threshold_bps,
                require_content_digest: value.require_content_digest,
            }
        }
    }

    impl From<&ModSandboxQuotaEntry> for ModSandboxQuotaEntryInput {
        fn from(value: &ModSandboxQuotaEntry) -> Self {
            Self {
                mod_id: value.mod_id.clone(),
                tier: ModSandboxQuotaTierView::from(value.tier),
                limits: ModSandboxQuotaLimitsInput::from(&value.limits),
                lock_policy: ModSandboxQuotaLockPolicyView::from(value.lock_policy),
                allowed_mount_domains: value.allowed_mount_domains.clone(),
                denied_extensions: value.denied_extensions.clone(),
                notes: value.notes.clone(),
            }
        }
    }

    impl From<&ModSandboxQuotaEntryDelta> for ModSandboxQuotaEntryDeltaInput {
        fn from(value: &ModSandboxQuotaEntryDelta) -> Self {
            Self {
                mod_id: value.mod_id.clone(),
                op: ModSandboxQuotaDeltaOpKindView::from(value.op),
                base_entry: value
                    .base_entry
                    .as_ref()
                    .map(ModSandboxQuotaEntryInput::from),
                target_entry: value
                    .target_entry
                    .as_ref()
                    .map(ModSandboxQuotaEntryInput::from),
            }
        }
    }

    impl From<&ModSandboxQuotaDeltaAuditFinding> for ModSandboxQuotaAuditFindingInput {
        fn from(value: &ModSandboxQuotaDeltaAuditFinding) -> Self {
            Self {
                code: value.code.clone(),
                severity: ModSandboxQuotaDeltaAuditStatusView::from(value.severity),
                target_mod_id: value.target_mod_id.clone(),
                detail: value.detail.clone(),
            }
        }
    }

    fn infer_approval_status(
        audit: &ModSandboxQuotaDeltaPreflightAudit,
    ) -> ModSandboxQuotaDeltaApprovalStatusView {
        match audit.status {
            ModSandboxQuotaDeltaAuditStatus::Clean => {
                ModSandboxQuotaDeltaApprovalStatusView::Approved
            }
            ModSandboxQuotaDeltaAuditStatus::Warning => {
                ModSandboxQuotaDeltaApprovalStatusView::PendingReview
            }
            ModSandboxQuotaDeltaAuditStatus::Blocked => {
                ModSandboxQuotaDeltaApprovalStatusView::Rejected
            }
        }
    }

    impl From<&ModSandboxQuotaDeltaPatchSnapshot> for ModSandboxQuotaDeltaPatchSnapshotInput {
        fn from(value: &ModSandboxQuotaDeltaPatchSnapshot) -> Self {
            let expected_payload = value.compute_payload_blake3_hex();
            let expected_content = value.compute_content_blake3_hex();
            Self {
                schema_version: value.schema_version,
                snapshot_seq: value.snapshot_seq,
                logical_patch_version: value.logical_patch_version,
                patch_id: value.patch_id.clone(),
                base_profile_id: value.base_profile_id.clone(),
                target_profile_id: value.target_profile_id.clone(),
                base_catalog_blake3_hex: value.base_catalog_blake3_hex.clone(),
                target_catalog_blake3_hex: value.target_catalog_blake3_hex.clone(),
                expected_base_catalog_blake3_hex: None,
                quota_deltas: value
                    .quota_deltas
                    .iter()
                    .map(ModSandboxQuotaEntryDeltaInput::from)
                    .collect(),
                preflight_audit: ModSandboxQuotaPreflightAuditInput {
                    status: ModSandboxQuotaDeltaAuditStatusView::from(value.preflight_audit.status),
                    approval_status: infer_approval_status(&value.preflight_audit),
                    approved_escalation_mods: BTreeSet::new(),
                    approved_locked_mods: BTreeSet::new(),
                    findings: value
                        .preflight_audit
                        .findings
                        .iter()
                        .map(ModSandboxQuotaAuditFindingInput::from)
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

    impl From<&ModSandboxQuotaDeltaPatchQuarantineRecord> for ModSandboxQuotaDeltaPatchQuarantineInput {
        fn from(value: &ModSandboxQuotaDeltaPatchQuarantineRecord) -> Self {
            Self {
                original_path: normalize_path_slashes(&value.original_path),
                quarantine_path: normalize_path_slashes(&value.quarantine_path),
                reason: value.reason.clone(),
            }
        }
    }

    impl From<&ModSandboxQuotaDeltaPatchRecoveryReport> for ModSandboxQuotaDeltaPatchRecoveryInput {
        fn from(value: &ModSandboxQuotaDeltaPatchRecoveryReport) -> Self {
            Self {
                source: ModSandboxQuotaDeltaPatchRecoverySourceView::from(value.source),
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
                    .map(ModSandboxQuotaDeltaPatchQuarantineInput::from)
                    .collect(),
                pruned_quarantine_files: value
                    .pruned_quarantine_files
                    .iter()
                    .map(|p| normalize_path_slashes(p))
                    .collect(),
            }
        }
    }

    impl ModSandboxQuotaDeltaPatchPanelInput {
        /// 从持久化 `ModSandboxQuotaDeltaPatchStore` 只读加载全部有效快照与容量元数据（不修改磁盘状态）。
        pub fn from_persist_store_readonly(
            store: &ModSandboxQuotaDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            Self::from_persist_store_with_recovery_readonly(store, None)
        }

        /// 从持久化 `ModSandboxQuotaDeltaPatchStore` 与可选 SafeRecover 报告只读构造检视输入（不修改磁盘状态）。
        pub fn from_persist_store_with_recovery_readonly(
            store: &ModSandboxQuotaDeltaPatchStore,
            recovery: Option<&ModSandboxQuotaDeltaPatchRecoveryReport>,
        ) -> Result<Self, InspectorError> {
            let active = store
                .load_active()
                .map_err(|err| InspectorError::Serialization {
                    format: "mod_sandbox_quota_delta_patch_store",
                    message: err.to_string(),
                })?;
            let history_summaries =
                store
                    .list_history()
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_sandbox_quota_delta_patch_store",
                        message: err.to_string(),
                    })?;

            let mut snapshots_by_seq =
                BTreeMap::<u64, ModSandboxQuotaDeltaPatchSnapshotInput>::new();
            for summary in history_summaries {
                let snap = store
                    .load_history_sequence(summary.snapshot_seq)
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_sandbox_quota_delta_patch_store",
                        message: err.to_string(),
                    })?;
                snapshots_by_seq.insert(
                    snap.snapshot_seq,
                    ModSandboxQuotaDeltaPatchSnapshotInput::from(&snap),
                );
            }

            let active_snapshot_seq = active.as_ref().map(|snap| snap.snapshot_seq);
            if let Some(active_snap) = &active {
                snapshots_by_seq.insert(
                    active_snap.snapshot_seq,
                    ModSandboxQuotaDeltaPatchSnapshotInput::from(active_snap),
                );
            }

            let cfg = store.config();
            Ok(Self {
                active_snapshot_seq,
                snapshots: snapshots_by_seq.into_values().collect(),
                protected_mods: BTreeSet::new(),
                recovery: recovery.map(ModSandboxQuotaDeltaPatchRecoveryInput::from),
                max_history_retention: Some(cfg.max_history),
                max_quarantine_retention: Some(cfg.max_quarantine_files),
                compare_before_seq: None,
                compare_after_seq: None,
            })
        }
    }

    impl ModSandboxQuotaDeltaPatchPanel {
        /// 从持久化 `ModSandboxQuotaDeltaPatchStore` 只读构建无头检视面板。
        pub fn from_persist_store_readonly(
            store: &ModSandboxQuotaDeltaPatchStore,
        ) -> Result<Self, InspectorError> {
            let input = ModSandboxQuotaDeltaPatchPanelInput::from_persist_store_readonly(store)?;
            Ok(Self::from_input(&input))
        }

        /// 从持久化 `ModSandboxQuotaDeltaPatchStore` 与可选 SafeRecover 报告只读构建无头检视面板。
        pub fn from_persist_store_with_recovery_readonly(
            store: &ModSandboxQuotaDeltaPatchStore,
            recovery: Option<&ModSandboxQuotaDeltaPatchRecoveryReport>,
        ) -> Result<Self, InspectorError> {
            let input =
                ModSandboxQuotaDeltaPatchPanelInput::from_persist_store_with_recovery_readonly(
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

    fn make_entry(
        mod_id: &str,
        tier: ModSandboxQuotaTierView,
        limits: ModSandboxQuotaLimitsInput,
        lock_policy: ModSandboxQuotaLockPolicyView,
    ) -> ModSandboxQuotaEntryInput {
        ModSandboxQuotaEntryInput {
            mod_id: mod_id.to_owned(),
            tier,
            limits,
            lock_policy,
            allowed_mount_domains: BTreeSet::from([String::from("mod")]),
            denied_extensions: BTreeSet::from([String::from("exe"), String::from("dll")]),
            notes: String::new(),
        }
    }

    #[test]
    fn empty_input_produces_healthy_empty_catalog_and_valid_hash() {
        let panel = ModSandboxQuotaDeltaPatchPanel::from_input(
            &ModSandboxQuotaDeltaPatchPanelInput::default(),
        );
        let snap = panel.snapshot();
        assert_eq!(
            snap.schema_version,
            MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION
        );
        assert_eq!(
            snap.summary.health,
            ModSandboxQuotaDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(snap.summary.total_snapshot_count, 0);
        assert_eq!(
            snap.summary.ceiling_compliance_bps,
            MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| { a.kind == ModSandboxQuotaDeltaPatchAlertKind::EmptyPatchCatalog })
        );
        assert!(snap.verify_state_hash());
    }

    #[test]
    fn detects_hard_ceiling_locked_mutation_and_escalation() {
        let base_limits = ModSandboxQuotaLimitsInput::strict_preset();
        let mut escalated_limits = base_limits;
        escalated_limits.max_memory_bytes = MOD_SANDBOX_QUOTA_PANEL_HARD_MAX_MEMORY_BYTES + 1;
        escalated_limits.require_content_digest = false;

        let snap_in = ModSandboxQuotaDeltaPatchSnapshotInput {
            schema_version: MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            snapshot_seq: 1,
            logical_patch_version: 1,
            patch_id: String::from("quota-risky-v1"),
            base_profile_id: String::from("strict_prod"),
            target_profile_id: String::from("strict_prod"),
            base_catalog_blake3_hex: hex64('1'),
            target_catalog_blake3_hex: hex64('2'),
            expected_base_catalog_blake3_hex: Some(hex64('1')),
            quota_deltas: vec![ModSandboxQuotaEntryDeltaInput {
                mod_id: String::from("core.combat"),
                op: ModSandboxQuotaDeltaOpKindView::Modify,
                base_entry: Some(make_entry(
                    "core.combat",
                    ModSandboxQuotaTierView::Strict,
                    base_limits,
                    ModSandboxQuotaLockPolicyView::Immutable,
                )),
                target_entry: Some(make_entry(
                    "core.combat",
                    ModSandboxQuotaTierView::Elevated,
                    escalated_limits,
                    ModSandboxQuotaLockPolicyView::Unlocked,
                )),
            }],
            preflight_audit: ModSandboxQuotaPreflightAuditInput::default(),
            tags: BTreeSet::from([String::from("hotfix")]),
            metadata: BTreeMap::new(),
            payload_blake3_hex: hex64('a'),
            content_blake3_hex: hex64('b'),
            expected_payload_blake3_hex: Some(hex64('a')),
            expected_content_blake3_hex: Some(hex64('b')),
        };

        let input = ModSandboxQuotaDeltaPatchPanelInput {
            active_snapshot_seq: Some(1),
            snapshots: vec![snap_in],
            ..ModSandboxQuotaDeltaPatchPanelInput::default()
        };
        let panel = ModSandboxQuotaDeltaPatchPanel::from_input(&input);
        let snap = panel.snapshot();
        assert_eq!(
            snap.summary.health,
            ModSandboxQuotaDeltaPatchHealthStatus::Blocking
        );
        assert_eq!(snap.summary.total_hard_ceiling_violation_count, 1);
        assert_eq!(snap.summary.total_privilege_escalation_count, 1);
        assert_eq!(snap.summary.total_unauthorized_locked_mutation_count, 1);
        assert_eq!(snap.summary.ceiling_compliance_bps, 0);
        assert_eq!(
            snap.summary.high_risk_exposure_bps,
            MOD_SANDBOX_QUOTA_DELTA_PATCH_PANEL_BPS_SCALE
        );
        assert!(snap.verify_state_hash());

        let ron = snap.to_canonical_ron().expect("ron encode");
        assert_eq!(
            ModSandboxQuotaDeltaPatchPanelSnapshot::from_ron_str(&ron).expect("ron decode"),
            snap
        );
        let json = snap.to_canonical_json().expect("json encode");
        assert_eq!(
            ModSandboxQuotaDeltaPatchPanelSnapshot::from_json_str(&json).expect("json decode"),
            snap
        );
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn persist_store_readonly_bridge_projects_snapshots_without_mutation() {
        use unbound_engine_persist::mod_sandbox_quota_delta_patch_store::{
            ModSandboxQuotaCatalogSnapshot, ModSandboxQuotaDeltaPatchSnapshot,
            ModSandboxQuotaDeltaPatchStore, ModSandboxQuotaEntry, ModSandboxQuotaLimits,
            ModSandboxQuotaLockPolicy, ModSandboxQuotaTier,
        };

        let dir = std::env::temp_dir().join(format!(
            "unbound_inspector_quota_delta_patch_panel_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = ModSandboxQuotaDeltaPatchStore::open(&dir).expect("open store");

        let base_entry = ModSandboxQuotaEntry::new(
            "mod.alpha",
            ModSandboxQuotaTier::Strict,
            ModSandboxQuotaLimits::strict_preset(),
            ModSandboxQuotaLockPolicy::Unlocked,
            BTreeSet::from([String::from("mod")]),
            BTreeSet::from([String::from("exe")]),
            "base",
        )
        .expect("base entry");
        let target_entry = ModSandboxQuotaEntry::new(
            "mod.alpha",
            ModSandboxQuotaTier::Standard,
            ModSandboxQuotaLimits::standard_preset(),
            ModSandboxQuotaLockPolicy::Unlocked,
            BTreeSet::from([String::from("mod")]),
            BTreeSet::from([String::from("exe")]),
            "target",
        )
        .expect("target entry");

        let base_cat =
            ModSandboxQuotaCatalogSnapshot::new(1, "default_profile", [base_entry]).expect("base");
        let target_cat = ModSandboxQuotaCatalogSnapshot::new(2, "default_profile", [target_entry])
            .expect("target");
        let patch = ModSandboxQuotaDeltaPatchSnapshot::plan_from_catalogs(
            &base_cat,
            &target_cat,
            1,
            1,
            "patch-store-v1",
            BTreeSet::from([String::from("release")]),
            BTreeMap::new(),
        )
        .expect("plan patch");
        store.save_snapshot(&patch).expect("save snapshot");

        let panel =
            ModSandboxQuotaDeltaPatchPanel::from_persist_store_readonly(&store).expect("project");
        let snap = panel.snapshot();
        assert_eq!(snap.summary.total_snapshot_count, 1);
        assert_eq!(snap.summary.active_snapshot_seq, Some(1));
        assert_eq!(
            snap.summary.active_patch_id.as_deref(),
            Some("patch-store-v1")
        );
        assert!(snap.verify_state_hash());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
