//! Mod 能力权限策略审计无头检视面板（Spec #293 Inspector 轨道）。
//!
//! 本模块提供纯无头、零浮点、零墙钟、输入顺序无关的 Mod 能力权限策略审计投影层：
//! - 消费来自持久化层 `mod_capability_policy_patch_store` 或解耦输入模型的多版本策略快照与恢复报告；
//! - 输出健康概览、高危越权/未审批危险能力/阻断违规/双层 BLAKE3 篡改/隔离恢复告警、多维确定性筛选与稳定排序；
//! - 支持任意两版策略快照的基线与操作集合差异对比及安全风险跃迁诊断；
//! - 提供域分离 BLAKE3 状态哈希、LF 规范 RON/JSON 往返与 `*_into(&mut String)` 缓冲复用；
//! - 在 `#[cfg(feature = "debug-overlay")]` 特性下提供 `ModCapabilityPolicyPatchStore` 只读桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::InspectorError;

/// Mod 能力权限策略审计无头检视面板快照 schema 版本。
pub const MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION: u32 = 1;

/// Mod 能力权限策略审计面板快照 BLAKE3 状态哈希域分隔前缀。
pub const MOD_CAPABILITY_POLICY_PANEL_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-capability-policy-panel.v1";

/// Mod 能力权限策略版本差异 BLAKE3 摘要域分隔前缀。
pub const MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN: &str =
    "unbound-engine.inspector.mod-capability-policy-diff.v1";

/// 基点百分比定点数分母（10_000 = 100.00%）。
pub const MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE: u32 = 10_000;

const DEFAULT_SCRIPT_MAX_OPS_PER_TICK: u64 = 100_000;
const DEFAULT_SCRIPT_MAX_HEAP_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_SCRIPT_MAX_FRAME_BUDGET_US: u64 = 4_000;
const DEFAULT_SCRIPT_MAX_CALL_DEPTH: u32 = 64;

/// 宿主能力 API 检视枚举（与持久化层 `ModCapabilityHostApi` 对齐且解耦）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityHostApiView {
    /// 只读访问虚拟文件系统资产。
    ReadVfsAssets,
    /// 只读访问配置覆盖层。
    ReadConfigOverlay,
    /// 发射玩法事件。
    EmitGameplayEvents,
    /// 查询确定性逻辑时间。
    QueryDeterministicTime,
    /// 查询世界只读快照。
    QueryWorldSnapshot,
    /// 持久化 Mod 专属存档数据。
    PersistModSaveData,
    /// 分发音频提示。
    DispatchAudioCue,
    /// 注册 UI 控件。
    RegisterUiWidget,
    /// 写入虚拟文件系统工作区（危险能力）。
    WriteVfsWorkspace,
    /// 发起外网 HTTP 请求（危险能力）。
    OutboundNetworkHttp,
    /// 动态加载 WASM 模块（危险能力）。
    LoadWasmModule,
    /// 动态加载原生插件（危险能力）。
    LoadNativePlugin,
    /// 跨 Mod 进程间通信（危险能力）。
    CrossModIpc,
    /// 检视引擎遥测数据（危险能力）。
    InspectEngineTelemetry,
}

impl ModCapabilityHostApiView {
    /// 判断该宿主能力是否属于高危权限。
    #[must_use]
    pub const fn is_dangerous(self) -> bool {
        matches!(
            self,
            Self::WriteVfsWorkspace
                | Self::OutboundNetworkHttp
                | Self::LoadWasmModule
                | Self::LoadNativePlugin
                | Self::CrossModIpc
                | Self::InspectEngineTelemetry
        )
    }

    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadVfsAssets => "read_vfs_assets",
            Self::ReadConfigOverlay => "read_config_overlay",
            Self::EmitGameplayEvents => "emit_gameplay_events",
            Self::QueryDeterministicTime => "query_deterministic_time",
            Self::QueryWorldSnapshot => "query_world_snapshot",
            Self::PersistModSaveData => "persist_mod_save_data",
            Self::DispatchAudioCue => "dispatch_audio_cue",
            Self::RegisterUiWidget => "register_ui_widget",
            Self::WriteVfsWorkspace => "write_vfs_workspace",
            Self::OutboundNetworkHttp => "outbound_network_http",
            Self::LoadWasmModule => "load_wasm_module",
            Self::LoadNativePlugin => "load_native_plugin",
            Self::CrossModIpc => "cross_mod_ipc",
            Self::InspectEngineTelemetry => "inspect_engine_telemetry",
        }
    }

    /// 返回稳定排序秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::ReadVfsAssets => 0,
            Self::ReadConfigOverlay => 1,
            Self::EmitGameplayEvents => 2,
            Self::QueryDeterministicTime => 3,
            Self::QueryWorldSnapshot => 4,
            Self::PersistModSaveData => 5,
            Self::DispatchAudioCue => 6,
            Self::RegisterUiWidget => 7,
            Self::WriteVfsWorkspace => 8,
            Self::OutboundNetworkHttp => 9,
            Self::LoadWasmModule => 10,
            Self::LoadNativePlugin => 11,
            Self::CrossModIpc => 12,
            Self::InspectEngineTelemetry => 13,
        }
    }
}

/// 策略补丁操作类型检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPatchOpKindView {
    /// 新增 Mod 策略条目。
    Add,
    /// 移除 Mod 策略条目。
    Remove,
    /// 修改已有 Mod 策略条目。
    Modify,
}

impl ModCapabilityPatchOpKindView {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Modify => "modify",
        }
    }

    /// 返回稳定排序秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Add => 0,
            Self::Modify => 1,
            Self::Remove => 2,
        }
    }
}

/// 集合变更操作类型检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilitySetOpKindView {
    /// 授予权限/范围/域名。
    Grant,
    /// 撤销权限/范围/域名。
    Revoke,
}

impl ModCapabilitySetOpKindView {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
        }
    }

    /// 返回稳定排序秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Grant => 0,
            Self::Revoke => 1,
        }
    }
}

/// 能力策略风险等级检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityRiskLevelView {
    /// 低风险。
    Low,
    /// 升高风险。
    Elevated,
    /// 高风险。
    High,
    /// 已阻断。
    Blocked,
}

impl ModCapabilityRiskLevelView {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Blocked => "blocked",
        }
    }

    /// 返回风险递增秩（越高越严重）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Elevated => 1,
            Self::High => 2,
            Self::Blocked => 3,
        }
    }
}

/// 能力策略审批状态检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityApprovalStatusView {
    /// 已常规审批通过。
    Approved,
    /// 附带显式高危能力审批通过。
    ApprovedWithDangerousGrant,
    /// 待审核。
    PendingReview,
    /// 已拒绝。
    Rejected,
}

impl ModCapabilityApprovalStatusView {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::ApprovedWithDangerousGrant => "approved_with_dangerous_grant",
            Self::PendingReview => "pending_review",
            Self::Rejected => "rejected",
        }
    }

    /// 返回审批风险秩（越高越需关注）。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Approved => 0,
            Self::ApprovedWithDangerousGrant => 1,
            Self::PendingReview => 2,
            Self::Rejected => 3,
        }
    }
}

/// 快照元素差异类型检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyDiffKindView {
    /// 新增。
    Added,
    /// 移除。
    Removed,
    /// 修改。
    Modified,
}

impl ModCapabilityPolicyDiffKindView {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }

    /// 返回稳定排序秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Added => 0,
            Self::Modified => 1,
            Self::Removed => 2,
        }
    }
}

/// 存储容错恢复来源检视枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyRecoverySourceView {
    /// 空存储初始化。
    Empty,
    /// 主快照文件完好。
    PrimaryIntact,
    /// 从备份文件恢复。
    BackupFile,
    /// 从最新有效历史快照回退恢复。
    LatestValidHistory,
    /// 全部损坏后降级为空状态。
    DegradedToEmpty,
}

impl ModCapabilityPolicyRecoverySourceView {
    /// 返回规范字符串标识。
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

    /// 返回风险递增秩。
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
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyHealthStatus {
    /// 健康：无 Error/Critical 告警，活跃策略校验通过。
    Healthy,
    /// 降级：存在 Warning 或 Error 告警，但无阻断级 Critical 故障。
    Degraded,
    /// 不健康：存在 Critical 告警（未审批越权、阻断违规、篡改或降级为空）。
    Unhealthy,
}

impl ModCapabilityPolicyHealthStatus {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
        }
    }

    /// 返回严重度秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Healthy => 0,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        }
    }
}

/// 面板告警严重度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicySeverity {
    /// 信息。
    Info,
    /// 警告。
    Warning,
    /// 错误。
    Error,
    /// 严重阻断。
    Critical,
}

impl ModCapabilityPolicySeverity {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }

    /// 返回严重度秩。
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::Error => 2,
            Self::Critical => 3,
        }
    }
}

/// 策略审计告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyAlertKind {
    /// 存在未获显式审批的高危能力授权（越权风险）。
    UnapprovedDangerousGrant,
    /// 存在阻断级策略违规发现。
    BlockingPolicyViolation,
    /// 预检审计汇总字段与实际补丁操作或违规列表不一致。
    AuditPolicyInconsistency,
    /// 策略补丁审批已被拒绝。
    RejectedPolicyPatch,
    /// 策略补丁仍处于待审核状态。
    PendingPolicyReview,
    /// 策略补丁包含已获批的高危宿主能力授权。
    DangerousCapabilityGranted,
    /// 脚本资源预算相较基线扩大。
    ScriptBudgetExpanded,
    /// 写盘范围或外网域名白名单权限面扩大。
    WriteOrNetworkSurfaceExpanded,
    /// 载荷 BLAKE3 摘要校验不匹配（疑似篡改）。
    PayloadDigestMismatch,
    /// 内容 BLAKE3 摘要校验不匹配（疑似篡改）。
    ContentDigestMismatch,
    /// 存在损坏文件被隔离。
    QuarantinedCorruptedFile,
    /// 活跃快照因全面损坏降级为空。
    ActiveDegradedToEmpty,
    /// 活跃快照从备份文件恢复。
    ActiveRecoveredFromBackup,
    /// 活跃快照从历史版本回退恢复。
    ActiveRecoveredFromHistory,
    /// 清理了残留临时文件或旧备份文件。
    TempFilesCleaned,
    /// 指定的活跃快照序号在输入快照列表中缺失。
    ActiveSnapshotMissing,
    /// 历史快照序号存在断层。
    HistorySequenceGap,
    /// 输入包含重复快照序号。
    DuplicateSnapshotSequence,
    /// 版本差异对比发现风险等级升高。
    RiskEscalatedInDiff,
    /// 版本差异对比发现审批状态退化。
    ApprovalStatusRegressedInDiff,
}

impl ModCapabilityPolicyAlertKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnapprovedDangerousGrant => "unapproved_dangerous_grant",
            Self::BlockingPolicyViolation => "blocking_policy_violation",
            Self::AuditPolicyInconsistency => "audit_policy_inconsistency",
            Self::RejectedPolicyPatch => "rejected_policy_patch",
            Self::PendingPolicyReview => "pending_policy_review",
            Self::DangerousCapabilityGranted => "dangerous_capability_granted",
            Self::ScriptBudgetExpanded => "script_budget_expanded",
            Self::WriteOrNetworkSurfaceExpanded => "write_or_network_surface_expanded",
            Self::PayloadDigestMismatch => "payload_digest_mismatch",
            Self::ContentDigestMismatch => "content_digest_mismatch",
            Self::QuarantinedCorruptedFile => "quarantined_corrupted_file",
            Self::ActiveDegradedToEmpty => "active_degraded_to_empty",
            Self::ActiveRecoveredFromBackup => "active_recovered_from_backup",
            Self::ActiveRecoveredFromHistory => "active_recovered_from_history",
            Self::TempFilesCleaned => "temp_files_cleaned",
            Self::ActiveSnapshotMissing => "active_snapshot_missing",
            Self::HistorySequenceGap => "history_sequence_gap",
            Self::DuplicateSnapshotSequence => "duplicate_snapshot_sequence",
            Self::RiskEscalatedInDiff => "risk_escalated_in_diff",
            Self::ApprovalStatusRegressedInDiff => "approval_status_regressed_in_diff",
        }
    }
}

/// 版本差异中的风险跃迁方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ModCapabilityPolicyRiskTransitionKind {
    /// 风险升高。
    Escalated,
    /// 风险缓解。
    Mitigated,
    /// 风险不变。
    Unchanged,
}

impl ModCapabilityPolicyRiskTransitionKind {
    /// 返回规范字符串标识。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Escalated => "escalated",
            Self::Mitigated => "mitigated",
            Self::Unchanged => "unchanged",
        }
    }
}

/// 快照列表确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModCapabilityPolicySortOrder {
    /// 按快照序号降序（默认，最新在前）。
    #[default]
    SequenceDesc,
    /// 按快照序号升序。
    SequenceAsc,
    /// 按风险等级降序，再按序号降序。
    RiskDesc,
    /// 按高危授权总数降序，再按序号降序。
    DangerousGrantDesc,
    /// 按阻断违规数降序，再按序号降序。
    BlockingCountDesc,
    /// 按补丁 ID 字典序升序，再按序号升序。
    PatchIdAsc,
}

/// 单快照内补丁操作列表确定性排序方式。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum ModCapabilityPolicyOpSortOrder {
    /// 按 `mod_id` 升序（默认）。
    #[default]
    ModIdAsc,
    /// 按操作类型秩升序，再按 `mod_id` 升序。
    OpKindThenModId,
    /// 按高危授权数降序，再按 `mod_id` 升序。
    DangerousGrantDesc,
    /// 按权限面变更项总数降序，再按 `mod_id` 升序。
    SurfaceDeltaDesc,
}

/// 根据能力策略风险等级映射默认严重度。
#[must_use]
pub const fn classify_capability_risk_severity(
    risk: ModCapabilityRiskLevelView,
) -> ModCapabilityPolicySeverity {
    match risk {
        ModCapabilityRiskLevelView::Low => ModCapabilityPolicySeverity::Info,
        ModCapabilityRiskLevelView::Elevated => ModCapabilityPolicySeverity::Warning,
        ModCapabilityRiskLevelView::High => ModCapabilityPolicySeverity::Error,
        ModCapabilityRiskLevelView::Blocked => ModCapabilityPolicySeverity::Critical,
    }
}

/// 根据能力策略审批状态映射默认严重度。
#[must_use]
pub const fn classify_capability_approval_severity(
    status: ModCapabilityApprovalStatusView,
) -> ModCapabilityPolicySeverity {
    match status {
        ModCapabilityApprovalStatusView::Approved => ModCapabilityPolicySeverity::Info,
        ModCapabilityApprovalStatusView::ApprovedWithDangerousGrant
        | ModCapabilityApprovalStatusView::PendingReview => ModCapabilityPolicySeverity::Warning,
        ModCapabilityApprovalStatusView::Rejected => ModCapabilityPolicySeverity::Error,
    }
}

/// 根据存储容错恢复来源映射默认严重度。
#[must_use]
pub const fn classify_capability_recovery_severity(
    source: ModCapabilityPolicyRecoverySourceView,
) -> ModCapabilityPolicySeverity {
    match source {
        ModCapabilityPolicyRecoverySourceView::PrimaryIntact
        | ModCapabilityPolicyRecoverySourceView::Empty => ModCapabilityPolicySeverity::Info,
        ModCapabilityPolicyRecoverySourceView::BackupFile
        | ModCapabilityPolicyRecoverySourceView::LatestValidHistory => {
            ModCapabilityPolicySeverity::Warning
        }
        ModCapabilityPolicyRecoverySourceView::DegradedToEmpty => {
            ModCapabilityPolicySeverity::Critical
        }
    }
}

/// 根据告警类型映射默认严重度。
#[must_use]
pub const fn classify_capability_policy_alert_severity(
    kind: ModCapabilityPolicyAlertKind,
) -> ModCapabilityPolicySeverity {
    match kind {
        ModCapabilityPolicyAlertKind::UnapprovedDangerousGrant
        | ModCapabilityPolicyAlertKind::BlockingPolicyViolation
        | ModCapabilityPolicyAlertKind::PayloadDigestMismatch
        | ModCapabilityPolicyAlertKind::ContentDigestMismatch
        | ModCapabilityPolicyAlertKind::ActiveDegradedToEmpty => {
            ModCapabilityPolicySeverity::Critical
        }
        ModCapabilityPolicyAlertKind::AuditPolicyInconsistency
        | ModCapabilityPolicyAlertKind::RejectedPolicyPatch
        | ModCapabilityPolicyAlertKind::QuarantinedCorruptedFile
        | ModCapabilityPolicyAlertKind::ActiveSnapshotMissing
        | ModCapabilityPolicyAlertKind::DuplicateSnapshotSequence
        | ModCapabilityPolicyAlertKind::ApprovalStatusRegressedInDiff => {
            ModCapabilityPolicySeverity::Error
        }
        ModCapabilityPolicyAlertKind::PendingPolicyReview
        | ModCapabilityPolicyAlertKind::DangerousCapabilityGranted
        | ModCapabilityPolicyAlertKind::ScriptBudgetExpanded
        | ModCapabilityPolicyAlertKind::WriteOrNetworkSurfaceExpanded
        | ModCapabilityPolicyAlertKind::ActiveRecoveredFromBackup
        | ModCapabilityPolicyAlertKind::ActiveRecoveredFromHistory
        | ModCapabilityPolicyAlertKind::HistorySequenceGap
        | ModCapabilityPolicyAlertKind::RiskEscalatedInDiff => ModCapabilityPolicySeverity::Warning,
        ModCapabilityPolicyAlertKind::TempFilesCleaned => ModCapabilityPolicySeverity::Info,
    }
}

/// 脚本执行资源预算输入/视图模型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityScriptBudgetInput {
    /// 单 Tick 最大指令操作数。
    pub max_ops_per_tick: u64,
    /// 最大脚本堆内存（字节）。
    pub max_heap_bytes: u64,
    /// 单帧最大脚本执行耗时预算（微秒）。
    pub max_frame_budget_us: u64,
    /// 最大脚本调用栈深度。
    pub max_call_depth: u32,
}

impl Default for ModCapabilityScriptBudgetInput {
    fn default() -> Self {
        Self {
            max_ops_per_tick: DEFAULT_SCRIPT_MAX_OPS_PER_TICK,
            max_heap_bytes: DEFAULT_SCRIPT_MAX_HEAP_BYTES,
            max_frame_budget_us: DEFAULT_SCRIPT_MAX_FRAME_BUDGET_US,
            max_call_depth: DEFAULT_SCRIPT_MAX_CALL_DEPTH,
        }
    }
}

impl ModCapabilityScriptBudgetInput {
    /// 判断 `next` 是否在任意维度扩大了预算上限。
    #[must_use]
    pub const fn is_expanded_compared_to(self, previous: Self) -> bool {
        self.max_ops_per_tick > previous.max_ops_per_tick
            || self.max_heap_bytes > previous.max_heap_bytes
            || self.max_frame_budget_us > previous.max_frame_budget_us
            || self.max_call_depth > previous.max_call_depth
    }
}

/// 单个 Mod 能力策略基线条目输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBaselineEntryInput {
    /// Mod 唯一标识。
    pub mod_id: String,
    /// 允许读取的虚拟文件系统范围集合。
    pub fs_read_scopes: BTreeSet<String>,
    /// 允许写入的虚拟文件系统范围集合。
    pub fs_write_scopes: BTreeSet<String>,
    /// 允许访问的外网域名白名单集合。
    pub network_domain_allowlist: BTreeSet<String>,
    /// 脚本资源预算。
    pub script_budget: ModCapabilityScriptBudgetInput,
    /// 已授予的宿主能力集合。
    pub host_capabilities: BTreeSet<ModCapabilityHostApiView>,
}

/// 虚拟文件系统范围增量输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityScopeDeltaInput {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKindView,
    /// 范围路径模式。
    pub scope: String,
}

/// 外网域名白名单增量输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityDomainDeltaInput {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKindView,
    /// 域名模式。
    pub domain: String,
}

/// 宿主能力 API 增量输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityHostApiDeltaInput {
    /// 授予或撤销。
    pub op: ModCapabilitySetOpKindView,
    /// 目标宿主能力。
    pub capability: ModCapabilityHostApiView,
}

/// 脚本预算变更增量输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBudgetDeltaInput {
    /// 变更前预算。
    pub previous: ModCapabilityScriptBudgetInput,
    /// 变更后预算。
    pub next: ModCapabilityScriptBudgetInput,
}

/// 单条 Mod 能力策略补丁操作输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPatchOpInput {
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 补丁操作类型。
    pub op_kind: ModCapabilityPatchOpKindView,
    /// 新增条目载荷（`Add` 时有效）。
    pub added_entry: Option<ModCapabilityBaselineEntryInput>,
    /// 移除条目载荷（`Remove` 时有效）。
    pub removed_entry: Option<ModCapabilityBaselineEntryInput>,
    /// 读范围增量列表。
    pub fs_read_deltas: Vec<ModCapabilityScopeDeltaInput>,
    /// 写范围增量列表。
    pub fs_write_deltas: Vec<ModCapabilityScopeDeltaInput>,
    /// 外网域名增量列表。
    pub network_domain_deltas: Vec<ModCapabilityDomainDeltaInput>,
    /// 脚本预算变更增量。
    pub script_budget_delta: Option<ModCapabilityBudgetDeltaInput>,
    /// 宿主能力增量列表。
    pub host_capability_deltas: Vec<ModCapabilityHostApiDeltaInput>,
    /// 变更理由说明。
    pub rationale: String,
}

/// 阻断级策略违规发现输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBlockingFindingInput {
    /// 违规错误码。
    pub code: String,
    /// 关联 Mod ID（若适用）。
    pub mod_id: Option<String>,
    /// 触发违规的策略字段名。
    pub field: String,
    /// 违规详细说明。
    pub detail: String,
}

/// 策略预检审计结果输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPreflightAuditInput {
    /// 审计人/审计流水线标识。
    pub auditor_id: String,
    /// 确定性逻辑审计纪元。
    pub audit_epoch: u64,
    /// 综合风险等级。
    pub overall_risk: ModCapabilityRiskLevelView,
    /// 审批状态。
    pub approval_status: ModCapabilityApprovalStatusView,
    /// 按 Mod ID 显式获批的高危宿主能力集合。
    pub approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApiView>>,
    /// 阻断级违规发现列表。
    pub blocking_findings: Vec<ModCapabilityBlockingFindingInput>,
    /// 非阻断级警告列表。
    pub warnings: Vec<String>,
    /// 申报新增 Mod 数量。
    pub mods_added: u32,
    /// 申报移除 Mod 数量。
    pub mods_removed: u32,
    /// 申报修改 Mod 数量。
    pub mods_modified: u32,
    /// 申报高危能力授权计数。
    pub dangerous_grant_count: u32,
    /// 申报阻断违规计数。
    pub blocking_count: u32,
}

/// 单个版本 Mod 能力策略补丁快照输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicySnapshotInput {
    /// 持久化快照 schema 版本。
    pub schema_version: u32,
    /// 单调递增快照序号。
    pub snapshot_seq: u64,
    /// 逻辑策略补丁版本号。
    pub logical_patch_version: u64,
    /// 策略补丁唯一标识。
    pub patch_id: String,
    /// 基线清单 BLAKE3 十六进制摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单 BLAKE3 十六进制摘要。
    pub target_manifest_blake3_hex: String,
    /// 基线能力策略映射（按 Mod ID 有序）。
    pub baseline_entries: BTreeMap<String, ModCapabilityBaselineEntryInput>,
    /// 策略补丁操作列表。
    pub operations: Vec<ModCapabilityPolicyPatchOpInput>,
    /// 预检审计信息。
    pub preflight_audit: ModCapabilityPreflightAuditInput,
    /// 分类标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展只读元数据。
    pub metadata: BTreeMap<String, String>,
    /// 快照声称的载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 快照声称的内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 可选：独立重算的期望载荷 BLAKE3 摘要（用于篡改校验）。
    pub expected_payload_blake3_hex: Option<String>,
    /// 可选：独立重算的期望内容 BLAKE3 摘要（用于篡改校验）。
    pub expected_content_blake3_hex: Option<String>,
}

/// 损坏隔离文件记录输入。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyQuarantineInput {
    /// 原始文件路径。
    pub original_path: String,
    /// 隔离目标路径。
    pub quarantined_path: String,
    /// 原始损坏文件字节的 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 错误码。
    pub error_code: String,
    /// 隔离原因。
    pub reason: String,
}

/// 存储容错恢复报告输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyRecoveryInput {
    /// 活跃快照恢复来源。
    pub active_recovery_source: ModCapabilityPolicyRecoverySourceView,
    /// 恢复后的活跃快照序号。
    pub active_seq: Option<u64>,
    /// 清理的残留临时文件列表。
    pub removed_temp_files: Vec<String>,
    /// 清理的旧备份文件列表。
    pub cleaned_backups: Vec<String>,
    /// 恢复的历史快照序号列表。
    pub restored_history_sequences: Vec<u64>,
    /// 被隔离的损坏文件记录。
    pub quarantined_files: Vec<ModCapabilityPolicyQuarantineInput>,
    /// 超出保留上限被修剪的隔离文件列表。
    pub pruned_quarantine_files: Vec<String>,
}

/// Mod 能力权限策略审计面板输入聚合模型。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPanelInput {
    /// 当前活跃快照序号（未指定时默认取最高序号快照）。
    pub active_snapshot_seq: Option<u64>,
    /// 参与检视的多版本快照列表（输入顺序无关）。
    pub snapshots: Vec<ModCapabilityPolicySnapshotInput>,
    /// 可选：存储容错恢复报告。
    pub recovery: Option<ModCapabilityPolicyRecoveryInput>,
    /// 可选：历史快照保留上限。
    pub max_history_retention: Option<usize>,
    /// 可选：隔离文件保留上限。
    pub max_quarantine_retention: Option<usize>,
    /// 可选：版本对比基线快照序号。
    pub compare_before_seq: Option<u64>,
    /// 可选：版本对比目标快照序号。
    pub compare_after_seq: Option<u64>,
}

impl ModCapabilityPolicyPanelInput {
    /// 创建空面板输入。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置当前活跃快照序号。
    #[must_use]
    pub const fn with_active_snapshot_seq(mut self, seq: u64) -> Self {
        self.active_snapshot_seq = Some(seq);
        self
    }

    /// 追加单个策略快照。
    #[must_use]
    pub fn with_snapshot(mut self, snapshot: ModCapabilityPolicySnapshotInput) -> Self {
        self.snapshots.push(snapshot);
        self
    }

    /// 批量追加策略快照。
    #[must_use]
    pub fn with_snapshots(
        mut self,
        snapshots: impl IntoIterator<Item = ModCapabilityPolicySnapshotInput>,
    ) -> Self {
        self.snapshots.extend(snapshots);
        self
    }

    /// 设置存储容错恢复报告。
    #[must_use]
    pub fn with_recovery(mut self, recovery: ModCapabilityPolicyRecoveryInput) -> Self {
        self.recovery = Some(recovery);
        self
    }

    /// 设置历史与隔离保留上限元数据。
    #[must_use]
    pub const fn with_retention_limits(
        mut self,
        max_history_retention: usize,
        max_quarantine_retention: usize,
    ) -> Self {
        self.max_history_retention = Some(max_history_retention);
        self.max_quarantine_retention = Some(max_quarantine_retention);
        self
    }

    /// 设置默认版本对比快照序号对 `(before_seq, after_seq)`。
    #[must_use]
    pub const fn with_compare_pair(mut self, before_seq: u64, after_seq: u64) -> Self {
        self.compare_before_seq = Some(before_seq);
        self.compare_after_seq = Some(after_seq);
        self
    }
}

/// 多维确定性筛选与排序条件。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ModCapabilityPolicyFilter {
    /// 补丁 ID 子串筛选（大小写敏感）。
    pub patch_id_contains: Option<String>,
    /// Mod ID 子串筛选（命中基线或操作或违规中的 Mod）。
    pub mod_id_contains: Option<String>,
    /// 审计人 ID 子串筛选。
    pub auditor_id_contains: Option<String>,
    /// 精确标签筛选。
    pub tag: Option<String>,
    /// 最低风险等级筛选。
    pub min_risk_level: Option<ModCapabilityRiskLevelView>,
    /// 审批状态精确筛选。
    pub approval_status: Option<ModCapabilityApprovalStatusView>,
    /// 特定宿主能力筛选（命中基线或操作授予/撤销）。
    pub host_capability: Option<ModCapabilityHostApiView>,
    /// 仅保留包含高危能力授权的快照/操作。
    pub dangerous_grants_only: bool,
    /// 仅保留包含未获批高危能力授权的快照/操作。
    pub unapproved_only: bool,
    /// 仅保留包含阻断级违规的快照。
    pub blocking_only: bool,
    /// 仅保留存在双层摘要校验失败的快照。
    pub digest_mismatch_only: bool,
    /// 仅保留当前活跃快照。
    pub active_only: bool,
    /// 告警列表最低严重度筛选。
    pub min_alert_severity: Option<ModCapabilityPolicySeverity>,
    /// 快照列表排序方式。
    pub snapshot_sort: ModCapabilityPolicySortOrder,
    /// 单快照内补丁操作排序方式。
    pub op_sort: ModCapabilityPolicyOpSortOrder,
}

impl ModCapabilityPolicyFilter {
    /// 创建默认空筛选条件。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 判断是否未启用任何过滤条件且排序为默认。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patch_id_contains.is_none()
            && self.mod_id_contains.is_none()
            && self.auditor_id_contains.is_none()
            && self.tag.is_none()
            && self.min_risk_level.is_none()
            && self.approval_status.is_none()
            && self.host_capability.is_none()
            && !self.dangerous_grants_only
            && !self.unapproved_only
            && !self.blocking_only
            && !self.digest_mismatch_only
            && !self.active_only
            && self.min_alert_severity.is_none()
            && self.snapshot_sort == ModCapabilityPolicySortOrder::default()
            && self.op_sort == ModCapabilityPolicyOpSortOrder::default()
    }

    /// 设置补丁 ID 子串筛选。
    #[must_use]
    pub fn with_patch_id_contains(mut self, needle: impl Into<String>) -> Self {
        self.patch_id_contains = Some(needle.into());
        self
    }

    /// 设置 Mod ID 子串筛选。
    #[must_use]
    pub fn with_mod_id_contains(mut self, needle: impl Into<String>) -> Self {
        self.mod_id_contains = Some(needle.into());
        self
    }

    /// 设置审计人 ID 子串筛选。
    #[must_use]
    pub fn with_auditor_id_contains(mut self, needle: impl Into<String>) -> Self {
        self.auditor_id_contains = Some(needle.into());
        self
    }

    /// 设置标签筛选。
    #[must_use]
    pub fn with_tag(mut self, tag: impl Into<String>) -> Self {
        self.tag = Some(tag.into());
        self
    }

    /// 设置最低风险等级筛选。
    #[must_use]
    pub const fn with_min_risk_level(mut self, risk: ModCapabilityRiskLevelView) -> Self {
        self.min_risk_level = Some(risk);
        self
    }

    /// 设置审批状态筛选。
    #[must_use]
    pub const fn with_approval_status(mut self, status: ModCapabilityApprovalStatusView) -> Self {
        self.approval_status = Some(status);
        self
    }

    /// 设置宿主能力筛选。
    #[must_use]
    pub const fn with_host_capability(mut self, capability: ModCapabilityHostApiView) -> Self {
        self.host_capability = Some(capability);
        self
    }

    /// 设置是否仅保留含高危能力授权的条目。
    #[must_use]
    pub const fn with_dangerous_grants_only(mut self, enabled: bool) -> Self {
        self.dangerous_grants_only = enabled;
        self
    }

    /// 设置是否仅保留含未获批高危能力授权的条目。
    #[must_use]
    pub const fn with_unapproved_only(mut self, enabled: bool) -> Self {
        self.unapproved_only = enabled;
        self
    }

    /// 设置是否仅保留含阻断级违规的快照。
    #[must_use]
    pub const fn with_blocking_only(mut self, enabled: bool) -> Self {
        self.blocking_only = enabled;
        self
    }

    /// 设置是否仅保留摘要不匹配的快照。
    #[must_use]
    pub const fn with_digest_mismatch_only(mut self, enabled: bool) -> Self {
        self.digest_mismatch_only = enabled;
        self
    }

    /// 设置是否仅保留当前活跃快照。
    #[must_use]
    pub const fn with_active_only(mut self, enabled: bool) -> Self {
        self.active_only = enabled;
        self
    }

    /// 设置告警最低严重度筛选。
    #[must_use]
    pub const fn with_min_alert_severity(mut self, severity: ModCapabilityPolicySeverity) -> Self {
        self.min_alert_severity = Some(severity);
        self
    }

    /// 设置快照排序方式。
    #[must_use]
    pub const fn with_snapshot_sort(mut self, sort: ModCapabilityPolicySortOrder) -> Self {
        self.snapshot_sort = sort;
        self
    }

    /// 设置操作排序方式。
    #[must_use]
    pub const fn with_op_sort(mut self, sort: ModCapabilityPolicyOpSortOrder) -> Self {
        self.op_sort = sort;
        self
    }
}

/// 投影后的基线 Mod 能力条目行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBaselineRow {
    /// Mod ID。
    pub mod_id: String,
    /// 允许读取的 VFS 范围。
    pub fs_read_scopes: BTreeSet<String>,
    /// 允许写入的 VFS 范围。
    pub fs_write_scopes: BTreeSet<String>,
    /// 外网域名白名单。
    pub network_domain_allowlist: BTreeSet<String>,
    /// 脚本资源预算。
    pub script_budget: ModCapabilityScriptBudgetInput,
    /// 全部宿主能力。
    pub host_capabilities: BTreeSet<ModCapabilityHostApiView>,
    /// 高危宿主能力子集。
    pub dangerous_capabilities: BTreeSet<ModCapabilityHostApiView>,
    /// 高危宿主能力计数。
    pub dangerous_capability_count: u32,
    /// 是否具备写盘或外网访问能力。
    pub has_write_or_network_access: bool,
}

/// 投影后的单条补丁操作行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyOpRow {
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 操作类型。
    pub op_kind: ModCapabilityPatchOpKindView,
    /// 新增/授予的读范围。
    pub fs_read_grants: BTreeSet<String>,
    /// 撤销的读范围。
    pub fs_read_revokes: BTreeSet<String>,
    /// 新增/授予的写范围。
    pub fs_write_grants: BTreeSet<String>,
    /// 撤销的写范围。
    pub fs_write_revokes: BTreeSet<String>,
    /// 新增/授予的外网域名。
    pub network_domain_grants: BTreeSet<String>,
    /// 撤销的外网域名。
    pub network_domain_revokes: BTreeSet<String>,
    /// 新增/授予的宿主能力。
    pub host_api_grants: BTreeSet<ModCapabilityHostApiView>,
    /// 撤销的宿主能力。
    pub host_api_revokes: BTreeSet<ModCapabilityHostApiView>,
    /// 本操作授予的高危宿主能力集合。
    pub dangerous_grants: BTreeSet<ModCapabilityHostApiView>,
    /// 本操作中未在预检审批列表中的高危宿主能力集合。
    pub unapproved_dangerous_grants: BTreeSet<ModCapabilityHostApiView>,
    /// 脚本预算变更增量。
    pub budget_delta: Option<ModCapabilityBudgetDeltaInput>,
    /// 脚本预算是否在任意维度扩大。
    pub budget_expanded: bool,
    /// 本操作涉及的权限面变更总项数。
    pub surface_delta_count: u32,
    /// 变更理由。
    pub rationale: String,
}

/// 投影后的阻断级策略违规行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBlockingFindingRow {
    /// 错误码。
    pub code: String,
    /// 关联 Mod ID。
    pub mod_id: Option<String>,
    /// 字段名。
    pub field: String,
    /// 违规详情。
    pub detail: String,
}

/// 投影后的单版本策略快照行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicySnapshotRow {
    /// 持久化 schema 版本。
    pub schema_version: u32,
    /// 快照序号。
    pub snapshot_seq: u64,
    /// 逻辑补丁版本号。
    pub logical_patch_version: u64,
    /// 补丁 ID。
    pub patch_id: String,
    /// 是否为当前活跃快照。
    pub is_active: bool,
    /// 基线清单摘要。
    pub base_manifest_blake3_hex: String,
    /// 目标清单摘要。
    pub target_manifest_blake3_hex: String,
    /// 审计人 ID。
    pub auditor_id: String,
    /// 逻辑审计纪元。
    pub audit_epoch: u64,
    /// 综合风险等级。
    pub overall_risk: ModCapabilityRiskLevelView,
    /// 审批状态。
    pub approval_status: ModCapabilityApprovalStatusView,
    /// 基线 Mod 数量。
    pub baseline_mod_count: u32,
    /// 补丁操作数量。
    pub operation_count: u32,
    /// 新增 Mod 计数。
    pub mods_added: u32,
    /// 移除 Mod 计数。
    pub mods_removed: u32,
    /// 修改 Mod 计数。
    pub mods_modified: u32,
    /// 实际高危能力授权计数。
    pub dangerous_grant_count: u32,
    /// 未获批高危能力授权计数。
    pub unapproved_dangerous_grant_count: u32,
    /// 阻断级违规计数。
    pub blocking_count: u32,
    /// 非阻断警告计数。
    pub warning_count: u32,
    /// 脚本预算扩大操作计数。
    pub budget_expanded_op_count: u32,
    /// 写盘或外网权限面扩大操作计数。
    pub write_or_network_expanded_op_count: u32,
    /// 载荷 BLAKE3 摘要校验结果（未提供期望摘要时视为 `true`）。
    pub payload_digest_verified: bool,
    /// 内容 BLAKE3 摘要校验结果（未提供期望摘要时视为 `true`）。
    pub content_digest_verified: bool,
    /// 载荷 BLAKE3 摘要。
    pub payload_blake3_hex: String,
    /// 内容 BLAKE3 摘要。
    pub content_blake3_hex: String,
    /// 标签集合。
    pub tags: BTreeSet<String>,
    /// 扩展只读元数据。
    pub metadata: BTreeMap<String, String>,
    /// 基线条目行列表（按 `mod_id` 升序）。
    pub baseline_entries: Vec<ModCapabilityBaselineRow>,
    /// 补丁操作行列表（按当前 `op_sort` 有序）。
    pub operations: Vec<ModCapabilityPolicyOpRow>,
    /// 阻断级违规行列表（确定性排序）。
    pub blocking_findings: Vec<ModCapabilityBlockingFindingRow>,
    /// 非阻断级警告列表（确定性排序）。
    pub warnings: Vec<String>,
}

/// 投影后的损坏隔离文件行。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyQuarantineRow {
    /// 原始路径。
    pub original_path: String,
    /// 隔离路径。
    pub quarantined_path: String,
    /// 原始损坏文件 BLAKE3 摘要。
    pub raw_blake3_hex: String,
    /// 错误码。
    pub error_code: String,
    /// 隔离原因。
    pub reason: String,
}

/// 投影后的策略审计告警条目。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyAlert {
    /// 告警严重度。
    pub severity: ModCapabilityPolicySeverity,
    /// 告警类型。
    pub kind: ModCapabilityPolicyAlertKind,
    /// 关联快照序号（若适用）。
    pub snapshot_seq: Option<u64>,
    /// 关联补丁 ID（若适用）。
    pub patch_id: Option<String>,
    /// 关联 Mod ID（若适用）。
    pub mod_id: Option<String>,
    /// 确定性告警说明。
    pub detail: String,
}

/// 面板全局健康与风险概览。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicySummary {
    /// 全局健康状态。
    pub health: ModCapabilityPolicyHealthStatus,
    /// 总快照数（筛选前）。
    pub total_snapshot_count: u32,
    /// 筛选后可见快照数。
    pub visible_snapshot_count: u32,
    /// 当前活跃快照序号。
    pub active_snapshot_seq: Option<u64>,
    /// 当前活跃快照补丁 ID。
    pub active_patch_id: Option<String>,
    /// 当前活跃快照综合风险等级。
    pub active_overall_risk: Option<ModCapabilityRiskLevelView>,
    /// 当前活跃快照审批状态。
    pub active_approval_status: Option<ModCapabilityApprovalStatusView>,
    /// 全部快照累计补丁操作数。
    pub total_operation_count: u32,
    /// 全部快照累计高危能力授权数。
    pub total_dangerous_grant_count: u32,
    /// 全部快照累计未获批高危能力授权数。
    pub total_unapproved_dangerous_grant_count: u32,
    /// 全部快照累计阻断级违规数。
    pub total_blocking_finding_count: u32,
    /// 全部快照存在摘要校验不匹配的快照数。
    pub digest_mismatch_snapshot_count: u32,
    /// 已审批通过（`Approved` 或 `ApprovedWithDangerousGrant`）快照占比（基点 0..=10_000）。
    pub approved_snapshot_bps: u32,
    /// 双层摘要全部通过校验的快照占比（基点 0..=10_000）。
    pub digest_verified_bps: u32,
    /// 含高危能力授权的操作占比（基点 0..=10_000）。
    pub dangerous_grant_op_bps: u32,
    /// 恢复来源（未提供恢复报告时为 `None`）。
    pub recovery_source: Option<ModCapabilityPolicyRecoverySourceView>,
    /// 损坏隔离文件数量。
    pub quarantined_file_count: u32,
    /// 最小快照序号。
    pub oldest_snapshot_seq: Option<u64>,
    /// 最大快照序号。
    pub latest_snapshot_seq: Option<u64>,
    /// 历史保留上限（若已知）。
    pub max_history_retention: Option<usize>,
    /// 隔离文件保留上限（若已知）。
    pub max_quarantine_retention: Option<usize>,
    /// Critical 告警数。
    pub critical_alert_count: u32,
    /// Error 告警数。
    pub error_alert_count: u32,
    /// Warning 告警数。
    pub warning_alert_count: u32,
    /// Info 告警数。
    pub info_alert_count: u32,
}

/// 两版快照间基线 Mod 策略差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityBaselineDiffRow {
    /// Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub diff_kind: ModCapabilityPolicyDiffKindView,
    /// 新增授予的宿主能力。
    pub added_capabilities: BTreeSet<ModCapabilityHostApiView>,
    /// 移除的宿主能力。
    pub removed_capabilities: BTreeSet<ModCapabilityHostApiView>,
    /// 新增授予的高危宿主能力。
    pub added_dangerous_capabilities: BTreeSet<ModCapabilityHostApiView>,
    /// 新增写范围。
    pub added_fs_write_scopes: BTreeSet<String>,
    /// 新增外网域名。
    pub added_network_domains: BTreeSet<String>,
    /// 脚本预算是否发生变化。
    pub budget_changed: bool,
    /// 脚本预算是否扩大。
    pub budget_expanded: bool,
}

/// 两版快照间补丁操作差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyOpDiffRow {
    /// 目标 Mod ID。
    pub mod_id: String,
    /// 差异类型。
    pub diff_kind: ModCapabilityPolicyDiffKindView,
    /// 变更前操作类型。
    pub before_op_kind: Option<ModCapabilityPatchOpKindView>,
    /// 变更后操作类型。
    pub after_op_kind: Option<ModCapabilityPatchOpKindView>,
    /// 变更前高危授权数。
    pub before_dangerous_grant_count: u32,
    /// 变更后高危授权数。
    pub after_dangerous_grant_count: u32,
    /// 变更前未获批高危授权数。
    pub before_unapproved_count: u32,
    /// 变更后未获批高危授权数。
    pub after_unapproved_count: u32,
}

/// 两版快照间风险与审批跃迁行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityRiskTransitionRow {
    /// 变更前风险等级。
    pub before_risk: ModCapabilityRiskLevelView,
    /// 变更后风险等级。
    pub after_risk: ModCapabilityRiskLevelView,
    /// 风险跃迁方向。
    pub risk_transition: ModCapabilityPolicyRiskTransitionKind,
    /// 变更前审批状态。
    pub before_approval: ModCapabilityApprovalStatusView,
    /// 变更后审批状态。
    pub after_approval: ModCapabilityApprovalStatusView,
    /// 审批状态是否退化（如 `Approved` -> `PendingReview`/`Rejected`）。
    pub approval_regressed: bool,
}

/// 任意两版 Mod 能力权限策略快照的确定性差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyVersionDiff {
    /// 基线快照序号。
    pub before_seq: u64,
    /// 目标快照序号。
    pub after_seq: u64,
    /// 基线补丁 ID。
    pub before_patch_id: String,
    /// 目标补丁 ID。
    pub after_patch_id: String,
    /// 逻辑补丁版本号差值（`after - before`）。
    pub logical_version_delta: i64,
    /// 基线与目标高危授权数量差值。
    pub dangerous_grant_delta: i64,
    /// 基线与目标未获批高危授权数量差值。
    pub unapproved_dangerous_grant_delta: i64,
    /// 基线与目标阻断级违规数量差值。
    pub blocking_count_delta: i64,
    /// 风险与审批状态跃迁。
    pub risk_transition: ModCapabilityRiskTransitionRow,
    /// 基线条目差异列表（按 `mod_id` 升序）。
    pub baseline_diffs: Vec<ModCapabilityBaselineDiffRow>,
    /// 补丁操作差异列表（按 `mod_id` 升序）。
    pub operation_diffs: Vec<ModCapabilityPolicyOpDiffRow>,
    /// 新增标签集合。
    pub added_tags: BTreeSet<String>,
    /// 移除标签集合。
    pub removed_tags: BTreeSet<String>,
    /// 域分离 BLAKE3 差异摘要。
    pub diff_digest_blake3_hex: String,
}

impl ModCapabilityPolicyVersionDiff {
    /// 判断两版快照在策略内容、标签与风险审批上是否完全无差异。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.baseline_diffs.is_empty()
            && self.operation_diffs.is_empty()
            && self.added_tags.is_empty()
            && self.removed_tags.is_empty()
            && self.risk_transition.before_risk == self.risk_transition.after_risk
            && self.risk_transition.before_approval == self.risk_transition.after_approval
            && self.dangerous_grant_delta == 0
            && self.unapproved_dangerous_grant_delta == 0
            && self.blocking_count_delta == 0
    }

    /// 判断本次版本演进是否引入了安全退化（风险升高、审批退化、未获批高危或阻断违规增加）。
    #[must_use]
    pub const fn has_security_regression(&self) -> bool {
        matches!(
            self.risk_transition.risk_transition,
            ModCapabilityPolicyRiskTransitionKind::Escalated
        ) || self.risk_transition.approval_regressed
            || self.unapproved_dangerous_grant_delta > 0
            || self.blocking_count_delta > 0
    }
}

/// 面板确定性投影快照（支持防篡改校验与 RON/JSON 规范往返）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModCapabilityPolicyPanelSnapshot {
    /// 面板快照 schema 版本。
    pub schema_version: u32,
    /// 全局健康与风险概览。
    pub summary: ModCapabilityPolicySummary,
    /// 筛选并稳定排序后的快照行列表。
    pub snapshots: Vec<ModCapabilityPolicySnapshotRow>,
    /// 损坏隔离文件行列表（确定性排序）。
    pub quarantined_files: Vec<ModCapabilityPolicyQuarantineRow>,
    /// 筛选并稳定排序后的告警列表。
    pub alerts: Vec<ModCapabilityPolicyAlert>,
    /// 可选：两版策略快照差异报告。
    pub version_diff: Option<ModCapabilityPolicyVersionDiff>,
    /// 当前生效的筛选条件。
    pub applied_filter: ModCapabilityPolicyFilter,
    /// 域分离 BLAKE3 状态哈希（用于防篡改与跨输入顺序一致性验证）。
    pub state_hash_blake3_hex: String,
}

impl ModCapabilityPolicyPanelSnapshot {
    /// 将本快照的状态哈希重算并写入复用缓冲 `out`。
    pub fn compute_state_hash_into(&self, out: &mut String) {
        out.clear();
        let digest = compute_panel_snapshot_hash(self);
        out.push_str(&digest);
    }

    /// 计算本快照的域分离 BLAKE3 状态哈希。
    #[must_use]
    pub fn compute_state_hash(&self) -> String {
        let mut out = String::with_capacity(64);
        self.compute_state_hash_into(&mut out);
        out
    }

    /// 校验当前快照的 `state_hash_blake3_hex` 是否未被篡改。
    #[must_use]
    pub fn verify_state_hash(&self) -> bool {
        self.schema_version == MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION
            && self.state_hash_blake3_hex == self.compute_state_hash()
    }

    /// 按新的筛选/排序条件生成派生快照并重算状态哈希。
    #[must_use]
    pub fn filtered(&self, filter: &ModCapabilityPolicyFilter) -> Self {
        let mut snapshots: Vec<ModCapabilityPolicySnapshotRow> = self
            .snapshots
            .iter()
            .filter(|row| snapshot_matches_filter(row, filter))
            .map(|row| filter_snapshot_operations(row, filter))
            .collect();
        sort_snapshot_rows(&mut snapshots, filter.snapshot_sort);

        let mut alerts: Vec<ModCapabilityPolicyAlert> = self
            .alerts
            .iter()
            .filter(|alert| alert_matches_filter(alert, filter))
            .cloned()
            .collect();
        sort_alerts(&mut alerts);

        let mut summary = self.summary.clone();
        summary.visible_snapshot_count = saturating_usize_to_u32(snapshots.len());

        let mut derived = Self {
            schema_version: self.schema_version,
            summary,
            snapshots,
            quarantined_files: self.quarantined_files.clone(),
            alerts,
            version_diff: self.version_diff.clone(),
            applied_filter: filter.clone(),
            state_hash_blake3_hex: String::new(),
        };
        derived.state_hash_blake3_hex = derived.compute_state_hash();
        derived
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

    /// 从 RON 字符串解析快照并强制校验 schema 版本与状态哈希。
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

    /// 从 JSON 字符串解析快照并强制校验 schema 版本与状态哈希。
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
            "[ModCapabilityPolicyPanel] health={} snapshots={}/{} active_seq={} risk={} approval={}",
            s.health.as_str(),
            s.visible_snapshot_count,
            s.total_snapshot_count,
            s.active_snapshot_seq
                .map_or_else(|| "none".to_owned(), |seq| seq.to_string()),
            s.active_overall_risk
                .map_or("none", ModCapabilityRiskLevelView::as_str),
            s.active_approval_status
                .map_or("none", ModCapabilityApprovalStatusView::as_str),
        );
        let _ = writeln!(
            out,
            "ops={} dangerous_grants={} unapproved={} blocking={} digest_mismatch={} quarantined={}",
            s.total_operation_count,
            s.total_dangerous_grant_count,
            s.total_unapproved_dangerous_grant_count,
            s.total_blocking_finding_count,
            s.digest_mismatch_snapshot_count,
            s.quarantined_file_count,
        );
        let _ = writeln!(
            out,
            "alerts: critical={} error={} warning={} info={} | approved_bps={} verified_bps={}",
            s.critical_alert_count,
            s.error_alert_count,
            s.warning_alert_count,
            s.info_alert_count,
            s.approved_snapshot_bps,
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
                diff.risk_transition.before_risk.as_str(),
                diff.risk_transition.after_risk.as_str(),
                diff.risk_transition.risk_transition.as_str(),
                diff.has_security_regression(),
                diff.baseline_diffs.len(),
                diff.operation_diffs.len(),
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

/// 有状态的 Mod 能力权限策略审计无头检视面板。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModCapabilityPolicyPanel {
    unfiltered_snapshot: ModCapabilityPolicyPanelSnapshot,
    active_filter: ModCapabilityPolicyFilter,
    filtered_snapshot: ModCapabilityPolicyPanelSnapshot,
}

impl ModCapabilityPolicyPanel {
    /// 直接将输入投影为无头检视快照。
    #[must_use]
    pub fn project(
        input: &ModCapabilityPolicyPanelInput,
        filter: &ModCapabilityPolicyFilter,
    ) -> ModCapabilityPolicyPanelSnapshot {
        let unfiltered = project_unfiltered_snapshot(input);
        if filter.is_empty() {
            unfiltered
        } else {
            unfiltered.filtered(filter)
        }
    }

    /// 从输入模型构建检视面板（默认空筛选条件）。
    #[must_use]
    pub fn from_input(input: &ModCapabilityPolicyPanelInput) -> Self {
        let unfiltered_snapshot = project_unfiltered_snapshot(input);
        let active_filter = ModCapabilityPolicyFilter::default();
        let filtered_snapshot = unfiltered_snapshot.clone();
        Self {
            unfiltered_snapshot,
            active_filter,
            filtered_snapshot,
        }
    }

    /// 返回当前筛选后的面板快照引用。
    #[must_use]
    pub const fn snapshot(&self) -> &ModCapabilityPolicyPanelSnapshot {
        &self.filtered_snapshot
    }

    /// 返回未筛选的全量面板快照引用。
    #[must_use]
    pub const fn unfiltered_snapshot(&self) -> &ModCapabilityPolicyPanelSnapshot {
        &self.unfiltered_snapshot
    }

    /// 返回当前生效的筛选条件引用。
    #[must_use]
    pub const fn filter(&self) -> &ModCapabilityPolicyFilter {
        &self.active_filter
    }

    /// 应用新的多维筛选与排序条件并返回更新后的快照引用。
    pub fn apply_filter(
        &mut self,
        filter: ModCapabilityPolicyFilter,
    ) -> &ModCapabilityPolicyPanelSnapshot {
        self.active_filter = filter;
        self.filtered_snapshot = if self.active_filter.is_empty() {
            self.unfiltered_snapshot.clone()
        } else {
            self.unfiltered_snapshot.filtered(&self.active_filter)
        };
        &self.filtered_snapshot
    }

    /// 重置筛选条件为默认并返回全量快照引用。
    pub fn reset_filter(&mut self) -> &ModCapabilityPolicyPanelSnapshot {
        self.apply_filter(ModCapabilityPolicyFilter::default())
    }

    /// 按快照序号对比任意两版策略快照。
    #[must_use]
    pub fn compare_versions(
        &self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<ModCapabilityPolicyVersionDiff> {
        let before = self
            .unfiltered_snapshot
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == before_seq)?;
        let after = self
            .unfiltered_snapshot
            .snapshots
            .iter()
            .find(|s| s.snapshot_seq == after_seq)?;
        Some(diff_mod_capability_policy_snapshots(before, after))
    }

    /// 按补丁 ID 对比任意两版策略快照。
    #[must_use]
    pub fn compare_patch_ids(
        &self,
        before_patch_id: &str,
        after_patch_id: &str,
    ) -> Option<ModCapabilityPolicyVersionDiff> {
        let before = self
            .unfiltered_snapshot
            .snapshots
            .iter()
            .find(|s| s.patch_id == before_patch_id)?;
        let after = self
            .unfiltered_snapshot
            .snapshots
            .iter()
            .find(|s| s.patch_id == after_patch_id)?;
        Some(diff_mod_capability_policy_snapshots(before, after))
    }

    /// 设置面板当前绑定的对比版本对，并同步更新版本差异、差异告警与状态哈希。
    pub fn set_compare_pair(
        &mut self,
        before_seq: u64,
        after_seq: u64,
    ) -> Option<&ModCapabilityPolicyVersionDiff> {
        let diff = self.compare_versions(before_seq, after_seq)?;
        self.unfiltered_snapshot.alerts.retain(|alert| {
            !matches!(
                alert.kind,
                ModCapabilityPolicyAlertKind::RiskEscalatedInDiff
                    | ModCapabilityPolicyAlertKind::ApprovalStatusRegressedInDiff
            )
        });
        append_diff_alerts(&diff, &mut self.unfiltered_snapshot.alerts);
        sort_alerts(&mut self.unfiltered_snapshot.alerts);
        refresh_summary_alert_counts_and_health(
            &mut self.unfiltered_snapshot.summary,
            &self.unfiltered_snapshot.alerts,
        );
        self.unfiltered_snapshot.version_diff = Some(diff);
        self.unfiltered_snapshot.state_hash_blake3_hex =
            self.unfiltered_snapshot.compute_state_hash();
        self.filtered_snapshot = if self.active_filter.is_empty() {
            self.unfiltered_snapshot.clone()
        } else {
            self.unfiltered_snapshot.filtered(&self.active_filter)
        };
        self.filtered_snapshot.version_diff.as_ref()
    }

    /// 导出当前筛选快照的规范 LF RON（复用缓冲）。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.filtered_snapshot.to_canonical_ron_into(out)
    }

    /// 导出当前筛选快照的规范 LF RON。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        self.filtered_snapshot.to_canonical_ron()
    }

    /// 导出当前筛选快照的确定性美化 LF JSON（复用缓冲）。
    pub fn to_deterministic_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.filtered_snapshot.to_deterministic_json_into(out)
    }

    /// 导出当前筛选快照的确定性美化 LF JSON。
    pub fn to_deterministic_json(&self) -> Result<String, InspectorError> {
        self.filtered_snapshot.to_deterministic_json()
    }

    /// 导出当前筛选快照的规范紧凑 JSON（复用缓冲）。
    pub fn to_canonical_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        self.filtered_snapshot.to_canonical_json_into(out)
    }

    /// 导出当前筛选快照的规范紧凑 JSON。
    pub fn to_canonical_json(&self) -> Result<String, InspectorError> {
        self.filtered_snapshot.to_canonical_json()
    }

    /// 生成当前筛选快照的一键诊断摘要（复用缓冲）。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        self.filtered_snapshot
            .one_click_diagnostic_summary_into(out);
    }

    /// 导出当前筛选快照的一键诊断摘要。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        self.filtered_snapshot.one_click_diagnostic_summary()
    }
}

/// 独立对比任意两版投影策略快照，返回确定性版本差异报告。
#[must_use]
pub fn diff_mod_capability_policy_snapshots(
    before: &ModCapabilityPolicySnapshotRow,
    after: &ModCapabilityPolicySnapshotRow,
) -> ModCapabilityPolicyVersionDiff {
    let before_baselines: BTreeMap<&str, &ModCapabilityBaselineRow> = before
        .baseline_entries
        .iter()
        .map(|entry| (entry.mod_id.as_str(), entry))
        .collect();
    let after_baselines: BTreeMap<&str, &ModCapabilityBaselineRow> = after
        .baseline_entries
        .iter()
        .map(|entry| (entry.mod_id.as_str(), entry))
        .collect();

    let mut all_baseline_mods = BTreeSet::new();
    for mod_id in before_baselines.keys().chain(after_baselines.keys()) {
        all_baseline_mods.insert(*mod_id);
    }

    let mut baseline_diffs = Vec::new();
    for mod_id in all_baseline_mods {
        match (before_baselines.get(mod_id), after_baselines.get(mod_id)) {
            (None, Some(after_row)) => {
                baseline_diffs.push(ModCapabilityBaselineDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Added,
                    added_capabilities: after_row.host_capabilities.clone(),
                    removed_capabilities: BTreeSet::new(),
                    added_dangerous_capabilities: after_row.dangerous_capabilities.clone(),
                    added_fs_write_scopes: after_row.fs_write_scopes.clone(),
                    added_network_domains: after_row.network_domain_allowlist.clone(),
                    budget_changed: false,
                    budget_expanded: false,
                });
            }
            (Some(before_row), None) => {
                baseline_diffs.push(ModCapabilityBaselineDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Removed,
                    added_capabilities: BTreeSet::new(),
                    removed_capabilities: before_row.host_capabilities.clone(),
                    added_dangerous_capabilities: BTreeSet::new(),
                    added_fs_write_scopes: BTreeSet::new(),
                    added_network_domains: BTreeSet::new(),
                    budget_changed: false,
                    budget_expanded: false,
                });
            }
            (Some(before_row), Some(after_row)) if before_row != after_row => {
                let added_capabilities: BTreeSet<ModCapabilityHostApiView> = after_row
                    .host_capabilities
                    .difference(&before_row.host_capabilities)
                    .copied()
                    .collect();
                let removed_capabilities: BTreeSet<ModCapabilityHostApiView> = before_row
                    .host_capabilities
                    .difference(&after_row.host_capabilities)
                    .copied()
                    .collect();
                let added_dangerous_capabilities: BTreeSet<ModCapabilityHostApiView> =
                    added_capabilities
                        .iter()
                        .copied()
                        .filter(|cap| cap.is_dangerous())
                        .collect();
                let added_fs_write_scopes: BTreeSet<String> = after_row
                    .fs_write_scopes
                    .difference(&before_row.fs_write_scopes)
                    .cloned()
                    .collect();
                let added_network_domains: BTreeSet<String> = after_row
                    .network_domain_allowlist
                    .difference(&before_row.network_domain_allowlist)
                    .cloned()
                    .collect();
                let budget_changed = before_row.script_budget != after_row.script_budget;
                let budget_expanded = after_row
                    .script_budget
                    .is_expanded_compared_to(before_row.script_budget);
                baseline_diffs.push(ModCapabilityBaselineDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Modified,
                    added_capabilities,
                    removed_capabilities,
                    added_dangerous_capabilities,
                    added_fs_write_scopes,
                    added_network_domains,
                    budget_changed,
                    budget_expanded,
                });
            }
            _ => {}
        }
    }

    let before_ops: BTreeMap<&str, &ModCapabilityPolicyOpRow> = before
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();
    let after_ops: BTreeMap<&str, &ModCapabilityPolicyOpRow> = after
        .operations
        .iter()
        .map(|op| (op.mod_id.as_str(), op))
        .collect();

    let mut all_op_mods = BTreeSet::new();
    for mod_id in before_ops.keys().chain(after_ops.keys()) {
        all_op_mods.insert(*mod_id);
    }

    let mut operation_diffs = Vec::new();
    for mod_id in all_op_mods {
        match (before_ops.get(mod_id), after_ops.get(mod_id)) {
            (None, Some(after_op)) => {
                operation_diffs.push(ModCapabilityPolicyOpDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Added,
                    before_op_kind: None,
                    after_op_kind: Some(after_op.op_kind),
                    before_dangerous_grant_count: 0,
                    after_dangerous_grant_count: saturating_usize_to_u32(
                        after_op.dangerous_grants.len(),
                    ),
                    before_unapproved_count: 0,
                    after_unapproved_count: saturating_usize_to_u32(
                        after_op.unapproved_dangerous_grants.len(),
                    ),
                });
            }
            (Some(before_op), None) => {
                operation_diffs.push(ModCapabilityPolicyOpDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Removed,
                    before_op_kind: Some(before_op.op_kind),
                    after_op_kind: None,
                    before_dangerous_grant_count: saturating_usize_to_u32(
                        before_op.dangerous_grants.len(),
                    ),
                    after_dangerous_grant_count: 0,
                    before_unapproved_count: saturating_usize_to_u32(
                        before_op.unapproved_dangerous_grants.len(),
                    ),
                    after_unapproved_count: 0,
                });
            }
            (Some(before_op), Some(after_op)) if before_op != after_op => {
                operation_diffs.push(ModCapabilityPolicyOpDiffRow {
                    mod_id: mod_id.to_owned(),
                    diff_kind: ModCapabilityPolicyDiffKindView::Modified,
                    before_op_kind: Some(before_op.op_kind),
                    after_op_kind: Some(after_op.op_kind),
                    before_dangerous_grant_count: saturating_usize_to_u32(
                        before_op.dangerous_grants.len(),
                    ),
                    after_dangerous_grant_count: saturating_usize_to_u32(
                        after_op.dangerous_grants.len(),
                    ),
                    before_unapproved_count: saturating_usize_to_u32(
                        before_op.unapproved_dangerous_grants.len(),
                    ),
                    after_unapproved_count: saturating_usize_to_u32(
                        after_op.unapproved_dangerous_grants.len(),
                    ),
                });
            }
            _ => {}
        }
    }

    let risk_dir = match after.overall_risk.rank().cmp(&before.overall_risk.rank()) {
        std::cmp::Ordering::Greater => ModCapabilityPolicyRiskTransitionKind::Escalated,
        std::cmp::Ordering::Less => ModCapabilityPolicyRiskTransitionKind::Mitigated,
        std::cmp::Ordering::Equal => ModCapabilityPolicyRiskTransitionKind::Unchanged,
    };
    let approval_regressed = after.approval_status.rank() > before.approval_status.rank();

    let added_tags: BTreeSet<String> = after.tags.difference(&before.tags).cloned().collect();
    let removed_tags: BTreeSet<String> = before.tags.difference(&after.tags).cloned().collect();

    let mut diff = ModCapabilityPolicyVersionDiff {
        before_seq: before.snapshot_seq,
        after_seq: after.snapshot_seq,
        before_patch_id: before.patch_id.clone(),
        after_patch_id: after.patch_id.clone(),
        logical_version_delta: saturating_u64_diff_i64(
            after.logical_patch_version,
            before.logical_patch_version,
        ),
        dangerous_grant_delta: i64::from(after.dangerous_grant_count)
            - i64::from(before.dangerous_grant_count),
        unapproved_dangerous_grant_delta: i64::from(after.unapproved_dangerous_grant_count)
            - i64::from(before.unapproved_dangerous_grant_count),
        blocking_count_delta: i64::from(after.blocking_count) - i64::from(before.blocking_count),
        risk_transition: ModCapabilityRiskTransitionRow {
            before_risk: before.overall_risk,
            after_risk: after.overall_risk,
            risk_transition: risk_dir,
            before_approval: before.approval_status,
            after_approval: after.approval_status,
            approval_regressed,
        },
        baseline_diffs,
        operation_diffs,
        added_tags,
        removed_tags,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = compute_version_diff_hash(&diff);
    diff
}

fn project_unfiltered_snapshot(
    input: &ModCapabilityPolicyPanelInput,
) -> ModCapabilityPolicyPanelSnapshot {
    let mut alerts = Vec::new();
    let mut seen_seqs = BTreeMap::<u64, u32>::new();
    for snap in &input.snapshots {
        let count = seen_seqs.entry(snap.snapshot_seq).or_insert(0);
        *count = count.saturating_add(1);
    }
    for (&seq, &count) in &seen_seqs {
        if count > 1 {
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::DuplicateSnapshotSequence,
                Some(seq),
                None,
                None,
                format!("duplicate snapshot sequence {seq} appeared {count} times"),
            ));
        }
    }

    let mut canonical_inputs: Vec<&ModCapabilityPolicySnapshotInput> =
        input.snapshots.iter().collect();
    canonical_inputs.sort_by(|a, b| {
        a.snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.content_blake3_hex.cmp(&b.content_blake3_hex))
    });

    let effective_active_seq = input.active_snapshot_seq.or_else(|| {
        canonical_inputs
            .last()
            .map(|snapshot| snapshot.snapshot_seq)
    });

    if let Some(requested_active) = input.active_snapshot_seq
        && !canonical_inputs
            .iter()
            .any(|snap| snap.snapshot_seq == requested_active)
    {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::ActiveSnapshotMissing,
            Some(requested_active),
            None,
            None,
            format!("active snapshot sequence {requested_active} not found in snapshot set"),
        ));
    }

    let mut snapshot_rows = Vec::with_capacity(canonical_inputs.len());
    for snap in &canonical_inputs {
        let is_active = effective_active_seq == Some(snap.snapshot_seq);
        let row = project_snapshot_row(snap, is_active, &mut alerts);
        snapshot_rows.push(row);
    }

    // 检查历史序号断层（仅针对去重后的升序序号）。
    let unique_seqs: Vec<u64> = seen_seqs.keys().copied().collect();
    for pair in unique_seqs.windows(2) {
        if pair[1] > pair[0].saturating_add(1) {
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::HistorySequenceGap,
                Some(pair[1]),
                None,
                None,
                format!(
                    "snapshot history sequence gap detected between {} and {}",
                    pair[0], pair[1]
                ),
            ));
        }
    }

    // 处理存储容错恢复报告与隔离记录。
    let mut quarantined_files = Vec::new();
    let recovery_source = input.recovery.as_ref().map(|recovery| {
        for q in &recovery.quarantined_files {
            quarantined_files.push(ModCapabilityPolicyQuarantineRow {
                original_path: q.original_path.clone(),
                quarantined_path: q.quarantined_path.clone(),
                raw_blake3_hex: q.raw_blake3_hex.clone(),
                error_code: q.error_code.clone(),
                reason: q.reason.clone(),
            });
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::QuarantinedCorruptedFile,
                recovery.active_seq,
                None,
                None,
                format!(
                    "quarantined corrupted policy file {} ({})",
                    q.original_path, q.error_code
                ),
            ));
        }
        match recovery.active_recovery_source {
            ModCapabilityPolicyRecoverySourceView::DegradedToEmpty => {
                alerts.push(make_alert(
                    ModCapabilityPolicyAlertKind::ActiveDegradedToEmpty,
                    recovery.active_seq,
                    None,
                    None,
                    "active policy store degraded to empty after corruption".to_owned(),
                ));
            }
            ModCapabilityPolicyRecoverySourceView::BackupFile => {
                alerts.push(make_alert(
                    ModCapabilityPolicyAlertKind::ActiveRecoveredFromBackup,
                    recovery.active_seq,
                    None,
                    None,
                    "active policy snapshot recovered from backup file".to_owned(),
                ));
            }
            ModCapabilityPolicyRecoverySourceView::LatestValidHistory => {
                alerts.push(make_alert(
                    ModCapabilityPolicyAlertKind::ActiveRecoveredFromHistory,
                    recovery.active_seq,
                    None,
                    None,
                    "active policy snapshot recovered from latest valid history".to_owned(),
                ));
            }
            ModCapabilityPolicyRecoverySourceView::Empty
            | ModCapabilityPolicyRecoverySourceView::PrimaryIntact => {}
        }
        let cleaned_count = recovery
            .removed_temp_files
            .len()
            .saturating_add(recovery.cleaned_backups.len());
        if cleaned_count > 0 {
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::TempFilesCleaned,
                recovery.active_seq,
                None,
                None,
                format!(
                    "cleaned {} stale temp/backup file(s) during recovery",
                    cleaned_count
                ),
            ));
        }
        recovery.active_recovery_source
    });
    quarantined_files.sort();

    // 默认排序：SequenceDesc。
    sort_snapshot_rows(&mut snapshot_rows, ModCapabilityPolicySortOrder::default());

    // 可选版本差异计算（显式指定 compare pair，或存在 >=2 版本时自动对比前序与最新）。
    let version_diff = resolve_initial_version_diff(input, &snapshot_rows);
    if let Some(diff) = &version_diff {
        append_diff_alerts(diff, &mut alerts);
    }

    sort_alerts(&mut alerts);

    let total_snapshot_count = saturating_usize_to_u32(snapshot_rows.len());
    let active_row = snapshot_rows.iter().find(|row| row.is_active);
    let total_operation_count: u32 = snapshot_rows
        .iter()
        .fold(0_u32, |acc, row| acc.saturating_add(row.operation_count));
    let total_dangerous_grant_count: u32 = snapshot_rows.iter().fold(0_u32, |acc, row| {
        acc.saturating_add(row.dangerous_grant_count)
    });
    let total_unapproved_dangerous_grant_count: u32 =
        snapshot_rows.iter().fold(0_u32, |acc, row| {
            acc.saturating_add(row.unapproved_dangerous_grant_count)
        });
    let total_blocking_finding_count: u32 = snapshot_rows
        .iter()
        .fold(0_u32, |acc, row| acc.saturating_add(row.blocking_count));
    let digest_mismatch_snapshot_count = saturating_usize_to_u32(
        snapshot_rows
            .iter()
            .filter(|row| !row.payload_digest_verified || !row.content_digest_verified)
            .count(),
    );
    let approved_snapshot_count = saturating_usize_to_u32(
        snapshot_rows
            .iter()
            .filter(|row| {
                matches!(
                    row.approval_status,
                    ModCapabilityApprovalStatusView::Approved
                        | ModCapabilityApprovalStatusView::ApprovedWithDangerousGrant
                )
            })
            .count(),
    );
    let verified_snapshot_count =
        total_snapshot_count.saturating_sub(digest_mismatch_snapshot_count);
    let dangerous_op_count = saturating_usize_to_u32(
        snapshot_rows
            .iter()
            .flat_map(|row| row.operations.iter())
            .filter(|op| !op.dangerous_grants.is_empty())
            .count(),
    );

    let mut summary = ModCapabilityPolicySummary {
        health: ModCapabilityPolicyHealthStatus::Healthy,
        total_snapshot_count,
        visible_snapshot_count: total_snapshot_count,
        active_snapshot_seq: active_row.map(|row| row.snapshot_seq),
        active_patch_id: active_row.map(|row| row.patch_id.clone()),
        active_overall_risk: active_row.map(|row| row.overall_risk),
        active_approval_status: active_row.map(|row| row.approval_status),
        total_operation_count,
        total_dangerous_grant_count,
        total_unapproved_dangerous_grant_count,
        total_blocking_finding_count,
        digest_mismatch_snapshot_count,
        approved_snapshot_bps: compute_bps(approved_snapshot_count, total_snapshot_count),
        digest_verified_bps: compute_bps(verified_snapshot_count, total_snapshot_count),
        dangerous_grant_op_bps: compute_bps(dangerous_op_count, total_operation_count),
        recovery_source,
        quarantined_file_count: saturating_usize_to_u32(quarantined_files.len()),
        oldest_snapshot_seq: unique_seqs.first().copied(),
        latest_snapshot_seq: unique_seqs.last().copied(),
        max_history_retention: input.max_history_retention,
        max_quarantine_retention: input.max_quarantine_retention,
        critical_alert_count: 0,
        error_alert_count: 0,
        warning_alert_count: 0,
        info_alert_count: 0,
    };
    refresh_summary_alert_counts_and_health(&mut summary, &alerts);

    let mut snapshot = ModCapabilityPolicyPanelSnapshot {
        schema_version: MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION,
        summary,
        snapshots: snapshot_rows,
        quarantined_files,
        alerts,
        version_diff,
        applied_filter: ModCapabilityPolicyFilter::default(),
        state_hash_blake3_hex: String::new(),
    };
    snapshot.state_hash_blake3_hex = snapshot.compute_state_hash();
    snapshot
}

fn project_snapshot_row(
    snap: &ModCapabilityPolicySnapshotInput,
    is_active: bool,
    alerts: &mut Vec<ModCapabilityPolicyAlert>,
) -> ModCapabilityPolicySnapshotRow {
    let baseline_entries: Vec<ModCapabilityBaselineRow> = snap
        .baseline_entries
        .values()
        .map(|entry| {
            let dangerous_capabilities: BTreeSet<ModCapabilityHostApiView> = entry
                .host_capabilities
                .iter()
                .copied()
                .filter(|cap| cap.is_dangerous())
                .collect();
            let dangerous_capability_count = saturating_usize_to_u32(dangerous_capabilities.len());
            let has_write_or_network_access = !entry.fs_write_scopes.is_empty()
                || !entry.network_domain_allowlist.is_empty()
                || entry
                    .host_capabilities
                    .contains(&ModCapabilityHostApiView::WriteVfsWorkspace)
                || entry
                    .host_capabilities
                    .contains(&ModCapabilityHostApiView::OutboundNetworkHttp);
            ModCapabilityBaselineRow {
                mod_id: entry.mod_id.clone(),
                fs_read_scopes: entry.fs_read_scopes.clone(),
                fs_write_scopes: entry.fs_write_scopes.clone(),
                network_domain_allowlist: entry.network_domain_allowlist.clone(),
                script_budget: entry.script_budget,
                host_capabilities: entry.host_capabilities.clone(),
                dangerous_capabilities,
                dangerous_capability_count,
                has_write_or_network_access,
            }
        })
        .collect();

    let mut operations = Vec::with_capacity(snap.operations.len());
    let mut actual_mods_added = 0_u32;
    let mut actual_mods_removed = 0_u32;
    let mut actual_mods_modified = 0_u32;
    let mut actual_dangerous_grants = 0_u32;
    let mut actual_unapproved_dangerous_grants = 0_u32;
    let mut budget_expanded_op_count = 0_u32;
    let mut write_or_network_expanded_op_count = 0_u32;

    for op in &snap.operations {
        match op.op_kind {
            ModCapabilityPatchOpKindView::Add => {
                actual_mods_added = actual_mods_added.saturating_add(1);
            }
            ModCapabilityPatchOpKindView::Remove => {
                actual_mods_removed = actual_mods_removed.saturating_add(1);
            }
            ModCapabilityPatchOpKindView::Modify => {
                actual_mods_modified = actual_mods_modified.saturating_add(1);
            }
        }

        let mut fs_read_grants = BTreeSet::new();
        let mut fs_read_revokes = BTreeSet::new();
        let mut fs_write_grants = BTreeSet::new();
        let mut fs_write_revokes = BTreeSet::new();
        let mut network_domain_grants = BTreeSet::new();
        let mut network_domain_revokes = BTreeSet::new();
        let mut host_api_grants = BTreeSet::new();
        let mut host_api_revokes = BTreeSet::new();

        if let Some(added) = &op.added_entry {
            fs_read_grants.extend(added.fs_read_scopes.iter().cloned());
            fs_write_grants.extend(added.fs_write_scopes.iter().cloned());
            network_domain_grants.extend(added.network_domain_allowlist.iter().cloned());
            host_api_grants.extend(added.host_capabilities.iter().copied());
        }
        if let Some(removed) = &op.removed_entry {
            fs_read_revokes.extend(removed.fs_read_scopes.iter().cloned());
            fs_write_revokes.extend(removed.fs_write_scopes.iter().cloned());
            network_domain_revokes.extend(removed.network_domain_allowlist.iter().cloned());
            host_api_revokes.extend(removed.host_capabilities.iter().copied());
        }
        for delta in &op.fs_read_deltas {
            match delta.op {
                ModCapabilitySetOpKindView::Grant => {
                    fs_read_grants.insert(delta.scope.clone());
                }
                ModCapabilitySetOpKindView::Revoke => {
                    fs_read_revokes.insert(delta.scope.clone());
                }
            }
        }
        for delta in &op.fs_write_deltas {
            match delta.op {
                ModCapabilitySetOpKindView::Grant => {
                    fs_write_grants.insert(delta.scope.clone());
                }
                ModCapabilitySetOpKindView::Revoke => {
                    fs_write_revokes.insert(delta.scope.clone());
                }
            }
        }
        for delta in &op.network_domain_deltas {
            match delta.op {
                ModCapabilitySetOpKindView::Grant => {
                    network_domain_grants.insert(delta.domain.clone());
                }
                ModCapabilitySetOpKindView::Revoke => {
                    network_domain_revokes.insert(delta.domain.clone());
                }
            }
        }
        for delta in &op.host_capability_deltas {
            match delta.op {
                ModCapabilitySetOpKindView::Grant => {
                    host_api_grants.insert(delta.capability);
                }
                ModCapabilitySetOpKindView::Revoke => {
                    host_api_revokes.insert(delta.capability);
                }
            }
        }

        let dangerous_grants: BTreeSet<ModCapabilityHostApiView> = host_api_grants
            .iter()
            .copied()
            .filter(|cap| cap.is_dangerous())
            .collect();
        let approved_for_mod = snap
            .preflight_audit
            .approved_dangerous_grants
            .get(&op.mod_id);
        let unapproved_dangerous_grants: BTreeSet<ModCapabilityHostApiView> = dangerous_grants
            .iter()
            .copied()
            .filter(|cap| !approved_for_mod.is_some_and(|set| set.contains(cap)))
            .collect();

        let budget_expanded = op
            .script_budget_delta
            .is_some_and(|delta| delta.next.is_expanded_compared_to(delta.previous));
        let write_or_network_expanded =
            !fs_write_grants.is_empty() || !network_domain_grants.is_empty();

        actual_dangerous_grants =
            actual_dangerous_grants.saturating_add(saturating_usize_to_u32(dangerous_grants.len()));
        actual_unapproved_dangerous_grants = actual_unapproved_dangerous_grants
            .saturating_add(saturating_usize_to_u32(unapproved_dangerous_grants.len()));
        if budget_expanded {
            budget_expanded_op_count = budget_expanded_op_count.saturating_add(1);
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::ScriptBudgetExpanded,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                Some(&op.mod_id),
                format!("mod '{}' expanded script execution budget", op.mod_id),
            ));
        }
        if write_or_network_expanded {
            write_or_network_expanded_op_count =
                write_or_network_expanded_op_count.saturating_add(1);
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::WriteOrNetworkSurfaceExpanded,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                Some(&op.mod_id),
                format!(
                    "mod '{}' granted {} fs-write scope(s) and {} network domain(s)",
                    op.mod_id,
                    fs_write_grants.len(),
                    network_domain_grants.len()
                ),
            ));
        }
        if !unapproved_dangerous_grants.is_empty() {
            let caps: Vec<&'static str> = unapproved_dangerous_grants
                .iter()
                .map(|cap| cap.as_str())
                .collect();
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::UnapprovedDangerousGrant,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                Some(&op.mod_id),
                format!(
                    "mod '{}' requests unapproved dangerous capabilities: {}",
                    op.mod_id,
                    caps.join(", ")
                ),
            ));
        } else if !dangerous_grants.is_empty() {
            let caps: Vec<&'static str> = dangerous_grants.iter().map(|cap| cap.as_str()).collect();
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::DangerousCapabilityGranted,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                Some(&op.mod_id),
                format!(
                    "mod '{}' granted approved dangerous capabilities: {}",
                    op.mod_id,
                    caps.join(", ")
                ),
            ));
        }

        let surface_delta_count = saturating_usize_to_u32(
            fs_read_grants
                .len()
                .saturating_add(fs_read_revokes.len())
                .saturating_add(fs_write_grants.len())
                .saturating_add(fs_write_revokes.len())
                .saturating_add(network_domain_grants.len())
                .saturating_add(network_domain_revokes.len())
                .saturating_add(host_api_grants.len())
                .saturating_add(host_api_revokes.len())
                .saturating_add(usize::from(op.script_budget_delta.is_some())),
        );

        operations.push(ModCapabilityPolicyOpRow {
            mod_id: op.mod_id.clone(),
            op_kind: op.op_kind,
            fs_read_grants,
            fs_read_revokes,
            fs_write_grants,
            fs_write_revokes,
            network_domain_grants,
            network_domain_revokes,
            host_api_grants,
            host_api_revokes,
            dangerous_grants,
            unapproved_dangerous_grants,
            budget_delta: op.script_budget_delta,
            budget_expanded,
            surface_delta_count,
            rationale: op.rationale.clone(),
        });
    }
    sort_op_rows(&mut operations, ModCapabilityPolicyOpSortOrder::default());

    let mut blocking_findings: Vec<ModCapabilityBlockingFindingRow> = snap
        .preflight_audit
        .blocking_findings
        .iter()
        .map(|finding| ModCapabilityBlockingFindingRow {
            code: finding.code.clone(),
            mod_id: finding.mod_id.clone(),
            field: finding.field.clone(),
            detail: finding.detail.clone(),
        })
        .collect();
    blocking_findings.sort();

    for finding in &blocking_findings {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::BlockingPolicyViolation,
            Some(snap.snapshot_seq),
            Some(&snap.patch_id),
            finding.mod_id.as_deref(),
            format!("[{}] {}: {}", finding.code, finding.field, finding.detail),
        ));
    }

    let mut warnings = snap.preflight_audit.warnings.clone();
    warnings.sort();

    let actual_blocking_count = saturating_usize_to_u32(blocking_findings.len());
    if snap.preflight_audit.blocking_count != actual_blocking_count
        || snap.preflight_audit.dangerous_grant_count != actual_dangerous_grants
        || snap.preflight_audit.mods_added != actual_mods_added
        || snap.preflight_audit.mods_removed != actual_mods_removed
        || snap.preflight_audit.mods_modified != actual_mods_modified
    {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::AuditPolicyInconsistency,
            Some(snap.snapshot_seq),
            Some(&snap.patch_id),
            None,
            format!(
                "preflight audit counts inconsistent (reported blocking={} dangerous={} vs actual blocking={} dangerous={})",
                snap.preflight_audit.blocking_count,
                snap.preflight_audit.dangerous_grant_count,
                actual_blocking_count,
                actual_dangerous_grants,
            ),
        ));
    }

    match snap.preflight_audit.approval_status {
        ModCapabilityApprovalStatusView::Rejected => {
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::RejectedPolicyPatch,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                None,
                format!(
                    "policy patch '{}' approval status is rejected",
                    snap.patch_id
                ),
            ));
        }
        ModCapabilityApprovalStatusView::PendingReview => {
            alerts.push(make_alert(
                ModCapabilityPolicyAlertKind::PendingPolicyReview,
                Some(snap.snapshot_seq),
                Some(&snap.patch_id),
                None,
                format!(
                    "policy patch '{}' is still pending security review",
                    snap.patch_id
                ),
            ));
        }
        ModCapabilityApprovalStatusView::Approved
        | ModCapabilityApprovalStatusView::ApprovedWithDangerousGrant => {}
    }

    let payload_digest_verified = snap
        .expected_payload_blake3_hex
        .as_deref()
        .is_none_or(|expected| expected == snap.payload_blake3_hex);
    if !payload_digest_verified {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::PayloadDigestMismatch,
            Some(snap.snapshot_seq),
            Some(&snap.patch_id),
            None,
            format!(
                "payload BLAKE3 digest mismatch on snapshot seq {}",
                snap.snapshot_seq
            ),
        ));
    }

    let content_digest_verified = snap
        .expected_content_blake3_hex
        .as_deref()
        .is_none_or(|expected| expected == snap.content_blake3_hex);
    if !content_digest_verified {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::ContentDigestMismatch,
            Some(snap.snapshot_seq),
            Some(&snap.patch_id),
            None,
            format!(
                "content BLAKE3 digest mismatch on snapshot seq {}",
                snap.snapshot_seq
            ),
        ));
    }

    ModCapabilityPolicySnapshotRow {
        schema_version: snap.schema_version,
        snapshot_seq: snap.snapshot_seq,
        logical_patch_version: snap.logical_patch_version,
        patch_id: snap.patch_id.clone(),
        is_active,
        base_manifest_blake3_hex: snap.base_manifest_blake3_hex.clone(),
        target_manifest_blake3_hex: snap.target_manifest_blake3_hex.clone(),
        auditor_id: snap.preflight_audit.auditor_id.clone(),
        audit_epoch: snap.preflight_audit.audit_epoch,
        overall_risk: snap.preflight_audit.overall_risk,
        approval_status: snap.preflight_audit.approval_status,
        baseline_mod_count: saturating_usize_to_u32(baseline_entries.len()),
        operation_count: saturating_usize_to_u32(operations.len()),
        mods_added: actual_mods_added,
        mods_removed: actual_mods_removed,
        mods_modified: actual_mods_modified,
        dangerous_grant_count: actual_dangerous_grants,
        unapproved_dangerous_grant_count: actual_unapproved_dangerous_grants,
        blocking_count: actual_blocking_count,
        warning_count: saturating_usize_to_u32(warnings.len()),
        budget_expanded_op_count,
        write_or_network_expanded_op_count,
        payload_digest_verified,
        content_digest_verified,
        payload_blake3_hex: snap.payload_blake3_hex.clone(),
        content_blake3_hex: snap.content_blake3_hex.clone(),
        tags: snap.tags.clone(),
        metadata: snap.metadata.clone(),
        baseline_entries,
        operations,
        blocking_findings,
        warnings,
    }
}

fn resolve_initial_version_diff(
    input: &ModCapabilityPolicyPanelInput,
    rows: &[ModCapabilityPolicySnapshotRow],
) -> Option<ModCapabilityPolicyVersionDiff> {
    if let (Some(before_seq), Some(after_seq)) = (input.compare_before_seq, input.compare_after_seq)
    {
        let before = rows.iter().find(|r| r.snapshot_seq == before_seq)?;
        let after = rows.iter().find(|r| r.snapshot_seq == after_seq)?;
        return Some(diff_mod_capability_policy_snapshots(before, after));
    }
    if rows.len() >= 2 {
        // `rows` 当前按 SequenceDesc 排列：rows[0] 为最新，rows[1] 为上一版。
        return Some(diff_mod_capability_policy_snapshots(&rows[1], &rows[0]));
    }
    None
}

fn append_diff_alerts(
    diff: &ModCapabilityPolicyVersionDiff,
    alerts: &mut Vec<ModCapabilityPolicyAlert>,
) {
    if matches!(
        diff.risk_transition.risk_transition,
        ModCapabilityPolicyRiskTransitionKind::Escalated
    ) {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::RiskEscalatedInDiff,
            Some(diff.after_seq),
            Some(&diff.after_patch_id),
            None,
            format!(
                "risk escalated from {} (seq {}) to {} (seq {})",
                diff.risk_transition.before_risk.as_str(),
                diff.before_seq,
                diff.risk_transition.after_risk.as_str(),
                diff.after_seq,
            ),
        ));
    }
    if diff.risk_transition.approval_regressed {
        alerts.push(make_alert(
            ModCapabilityPolicyAlertKind::ApprovalStatusRegressedInDiff,
            Some(diff.after_seq),
            Some(&diff.after_patch_id),
            None,
            format!(
                "approval status regressed from {} (seq {}) to {} (seq {})",
                diff.risk_transition.before_approval.as_str(),
                diff.before_seq,
                diff.risk_transition.after_approval.as_str(),
                diff.after_seq,
            ),
        ));
    }
}

fn make_alert(
    kind: ModCapabilityPolicyAlertKind,
    snapshot_seq: Option<u64>,
    patch_id: Option<&str>,
    mod_id: Option<&str>,
    detail: String,
) -> ModCapabilityPolicyAlert {
    ModCapabilityPolicyAlert {
        severity: classify_capability_policy_alert_severity(kind),
        kind,
        snapshot_seq,
        patch_id: patch_id.map(str::to_owned),
        mod_id: mod_id.map(str::to_owned),
        detail,
    }
}

fn refresh_summary_alert_counts_and_health(
    summary: &mut ModCapabilityPolicySummary,
    alerts: &[ModCapabilityPolicyAlert],
) {
    let mut critical = 0_u32;
    let mut error = 0_u32;
    let mut warning = 0_u32;
    let mut info = 0_u32;
    for alert in alerts {
        match alert.severity {
            ModCapabilityPolicySeverity::Critical => critical = critical.saturating_add(1),
            ModCapabilityPolicySeverity::Error => error = error.saturating_add(1),
            ModCapabilityPolicySeverity::Warning => warning = warning.saturating_add(1),
            ModCapabilityPolicySeverity::Info => info = info.saturating_add(1),
        }
    }
    summary.critical_alert_count = critical;
    summary.error_alert_count = error;
    summary.warning_alert_count = warning;
    summary.info_alert_count = info;
    summary.health = if critical > 0 {
        ModCapabilityPolicyHealthStatus::Unhealthy
    } else if error > 0 || warning > 0 {
        ModCapabilityPolicyHealthStatus::Degraded
    } else {
        ModCapabilityPolicyHealthStatus::Healthy
    };
}

fn snapshot_matches_filter(
    row: &ModCapabilityPolicySnapshotRow,
    filter: &ModCapabilityPolicyFilter,
) -> bool {
    if filter.active_only && !row.is_active {
        return false;
    }
    if let Some(needle) = &filter.patch_id_contains
        && !row.patch_id.contains(needle.as_str())
    {
        return false;
    }
    if let Some(needle) = &filter.auditor_id_contains
        && !row.auditor_id.contains(needle.as_str())
    {
        return false;
    }
    if let Some(tag) = &filter.tag
        && !row.tags.contains(tag.as_str())
    {
        return false;
    }
    if let Some(min_risk) = filter.min_risk_level
        && row.overall_risk.rank() < min_risk.rank()
    {
        return false;
    }
    if let Some(status) = filter.approval_status
        && row.approval_status != status
    {
        return false;
    }
    if filter.dangerous_grants_only && row.dangerous_grant_count == 0 {
        return false;
    }
    if filter.unapproved_only && row.unapproved_dangerous_grant_count == 0 {
        return false;
    }
    if filter.blocking_only && row.blocking_count == 0 {
        return false;
    }
    if filter.digest_mismatch_only && row.payload_digest_verified && row.content_digest_verified {
        return false;
    }
    if let Some(needle) = &filter.mod_id_contains {
        let hit_baseline = row
            .baseline_entries
            .iter()
            .any(|b| b.mod_id.contains(needle.as_str()));
        let hit_ops = row
            .operations
            .iter()
            .any(|op| op.mod_id.contains(needle.as_str()));
        let hit_findings = row.blocking_findings.iter().any(|f| {
            f.mod_id
                .as_deref()
                .is_some_and(|m| m.contains(needle.as_str()))
        });
        if !hit_baseline && !hit_ops && !hit_findings {
            return false;
        }
    }
    if let Some(cap) = filter.host_capability {
        let hit_baseline = row
            .baseline_entries
            .iter()
            .any(|b| b.host_capabilities.contains(&cap));
        let hit_ops = row
            .operations
            .iter()
            .any(|op| op.host_api_grants.contains(&cap) || op.host_api_revokes.contains(&cap));
        if !hit_baseline && !hit_ops {
            return false;
        }
    }
    true
}

fn filter_snapshot_operations(
    row: &ModCapabilityPolicySnapshotRow,
    filter: &ModCapabilityPolicyFilter,
) -> ModCapabilityPolicySnapshotRow {
    let mut next = row.clone();
    next.operations.retain(|op| {
        if let Some(needle) = &filter.mod_id_contains
            && !op.mod_id.contains(needle.as_str())
        {
            return false;
        }
        if let Some(cap) = filter.host_capability
            && !op.host_api_grants.contains(&cap)
            && !op.host_api_revokes.contains(&cap)
        {
            return false;
        }
        if filter.dangerous_grants_only && op.dangerous_grants.is_empty() {
            return false;
        }
        if filter.unapproved_only && op.unapproved_dangerous_grants.is_empty() {
            return false;
        }
        true
    });
    sort_op_rows(&mut next.operations, filter.op_sort);
    next
}

fn alert_matches_filter(
    alert: &ModCapabilityPolicyAlert,
    filter: &ModCapabilityPolicyFilter,
) -> bool {
    if let Some(min_sev) = filter.min_alert_severity
        && alert.severity.rank() < min_sev.rank()
    {
        return false;
    }
    if let Some(needle) = &filter.patch_id_contains
        && let Some(patch_id) = &alert.patch_id
        && !patch_id.contains(needle.as_str())
    {
        return false;
    }
    if let Some(needle) = &filter.mod_id_contains
        && let Some(mod_id) = &alert.mod_id
        && !mod_id.contains(needle.as_str())
    {
        return false;
    }
    true
}

fn sort_snapshot_rows(
    rows: &mut [ModCapabilityPolicySnapshotRow],
    order: ModCapabilityPolicySortOrder,
) {
    rows.sort_by(|a, b| match order {
        ModCapabilityPolicySortOrder::SequenceDesc => b
            .snapshot_seq
            .cmp(&a.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModCapabilityPolicySortOrder::SequenceAsc => a
            .snapshot_seq
            .cmp(&b.snapshot_seq)
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModCapabilityPolicySortOrder::RiskDesc => b
            .overall_risk
            .rank()
            .cmp(&a.overall_risk.rank())
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModCapabilityPolicySortOrder::DangerousGrantDesc => b
            .dangerous_grant_count
            .cmp(&a.dangerous_grant_count)
            .then_with(|| {
                b.unapproved_dangerous_grant_count
                    .cmp(&a.unapproved_dangerous_grant_count)
            })
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModCapabilityPolicySortOrder::BlockingCountDesc => b
            .blocking_count
            .cmp(&a.blocking_count)
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id)),
        ModCapabilityPolicySortOrder::PatchIdAsc => a
            .patch_id
            .cmp(&b.patch_id)
            .then_with(|| a.snapshot_seq.cmp(&b.snapshot_seq)),
    });
}

fn sort_op_rows(ops: &mut [ModCapabilityPolicyOpRow], order: ModCapabilityPolicyOpSortOrder) {
    ops.sort_by(|a, b| match order {
        ModCapabilityPolicyOpSortOrder::ModIdAsc => a
            .mod_id
            .cmp(&b.mod_id)
            .then_with(|| a.op_kind.rank().cmp(&b.op_kind.rank()))
            .then_with(|| a.rationale.cmp(&b.rationale)),
        ModCapabilityPolicyOpSortOrder::OpKindThenModId => a
            .op_kind
            .rank()
            .cmp(&b.op_kind.rank())
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.rationale.cmp(&b.rationale)),
        ModCapabilityPolicyOpSortOrder::DangerousGrantDesc => b
            .dangerous_grants
            .len()
            .cmp(&a.dangerous_grants.len())
            .then_with(|| {
                b.unapproved_dangerous_grants
                    .len()
                    .cmp(&a.unapproved_dangerous_grants.len())
            })
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
        ModCapabilityPolicyOpSortOrder::SurfaceDeltaDesc => b
            .surface_delta_count
            .cmp(&a.surface_delta_count)
            .then_with(|| a.mod_id.cmp(&b.mod_id)),
    });
}

fn sort_alerts(alerts: &mut [ModCapabilityPolicyAlert]) {
    alerts.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| b.snapshot_seq.cmp(&a.snapshot_seq))
            .then_with(|| a.patch_id.cmp(&b.patch_id))
            .then_with(|| a.mod_id.cmp(&b.mod_id))
            .then_with(|| a.detail.cmp(&b.detail))
    });
}

fn compute_bps(numerator: u32, denominator: u32) -> u32 {
    if denominator == 0 {
        return MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE;
    }
    let scaled = u64::from(numerator)
        .saturating_mul(u64::from(MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE))
        / u64::from(denominator);
    u32::try_from(scaled).unwrap_or(MOD_CAPABILITY_POLICY_PANEL_BPS_SCALE)
}

fn saturating_usize_to_u32(val: usize) -> u32 {
    u32::try_from(val).unwrap_or(u32::MAX)
}

fn saturating_u64_diff_i64(after: u64, before: u64) -> i64 {
    if after >= before {
        i64::try_from(after - before).unwrap_or(i64::MAX)
    } else {
        let magnitude = before - after;
        i64::try_from(magnitude).map_or(i64::MIN, |v| -v)
    }
}

fn push_normalized_lf(out: &mut String, text: &str) {
    if !text.contains('\r') {
        out.push_str(text);
        return;
    }
    for segment in text.split('\r') {
        out.push_str(segment);
    }
}

fn validate_deserialized_snapshot(
    snapshot: &ModCapabilityPolicyPanelSnapshot,
    format: &'static str,
) -> Result<(), InspectorError> {
    if snapshot.schema_version != MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION {
        return Err(InspectorError::Serialization {
            format,
            message: format!(
                "unsupported mod capability policy panel schema_version {}, expected {}",
                snapshot.schema_version, MOD_CAPABILITY_POLICY_PANEL_SCHEMA_VERSION
            ),
        });
    }
    if !snapshot.verify_state_hash() {
        return Err(InspectorError::Serialization {
            format,
            message: "mod capability policy panel state_hash_blake3_hex verification failed"
                .to_owned(),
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
        Some(v) => {
            hasher.update(&[1]);
            hash_str(hasher, v);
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

fn hash_str_set(hasher: &mut blake3::Hasher, set: &BTreeSet<String>) {
    hasher.update(&(set.len() as u64).to_le_bytes());
    for item in set {
        hash_str(hasher, item);
    }
}

fn hash_cap_set(hasher: &mut blake3::Hasher, set: &BTreeSet<ModCapabilityHostApiView>) {
    hasher.update(&(set.len() as u64).to_le_bytes());
    for cap in set {
        hasher.update(&[cap.rank()]);
    }
}

fn hash_budget(hasher: &mut blake3::Hasher, budget: ModCapabilityScriptBudgetInput) {
    hasher.update(&budget.max_ops_per_tick.to_le_bytes());
    hasher.update(&budget.max_heap_bytes.to_le_bytes());
    hasher.update(&budget.max_frame_budget_us.to_le_bytes());
    hasher.update(&budget.max_call_depth.to_le_bytes());
}

fn compute_version_diff_hash(diff: &ModCapabilityPolicyVersionDiff) -> String {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, MOD_CAPABILITY_POLICY_DIFF_DIGEST_DOMAIN);
    h.update(&diff.before_seq.to_le_bytes());
    h.update(&diff.after_seq.to_le_bytes());
    hash_str(&mut h, &diff.before_patch_id);
    hash_str(&mut h, &diff.after_patch_id);
    h.update(&diff.logical_version_delta.to_le_bytes());
    h.update(&diff.dangerous_grant_delta.to_le_bytes());
    h.update(&diff.unapproved_dangerous_grant_delta.to_le_bytes());
    h.update(&diff.blocking_count_delta.to_le_bytes());
    h.update(&[
        diff.risk_transition.before_risk.rank(),
        diff.risk_transition.after_risk.rank(),
        diff.risk_transition.before_approval.rank(),
        diff.risk_transition.after_approval.rank(),
        u8::from(diff.risk_transition.approval_regressed),
    ]);
    hash_str(&mut h, diff.risk_transition.risk_transition.as_str());

    h.update(&(diff.baseline_diffs.len() as u64).to_le_bytes());
    for row in &diff.baseline_diffs {
        hash_str(&mut h, &row.mod_id);
        h.update(&[row.diff_kind.rank()]);
        hash_cap_set(&mut h, &row.added_capabilities);
        hash_cap_set(&mut h, &row.removed_capabilities);
        hash_cap_set(&mut h, &row.added_dangerous_capabilities);
        hash_str_set(&mut h, &row.added_fs_write_scopes);
        hash_str_set(&mut h, &row.added_network_domains);
        h.update(&[u8::from(row.budget_changed), u8::from(row.budget_expanded)]);
    }

    h.update(&(diff.operation_diffs.len() as u64).to_le_bytes());
    for row in &diff.operation_diffs {
        hash_str(&mut h, &row.mod_id);
        h.update(&[row.diff_kind.rank()]);
        h.update(&[row
            .before_op_kind
            .map_or(u8::MAX, ModCapabilityPatchOpKindView::rank)]);
        h.update(&[row
            .after_op_kind
            .map_or(u8::MAX, ModCapabilityPatchOpKindView::rank)]);
        h.update(&row.before_dangerous_grant_count.to_le_bytes());
        h.update(&row.after_dangerous_grant_count.to_le_bytes());
        h.update(&row.before_unapproved_count.to_le_bytes());
        h.update(&row.after_unapproved_count.to_le_bytes());
    }

    hash_str_set(&mut h, &diff.added_tags);
    hash_str_set(&mut h, &diff.removed_tags);
    h.finalize().to_hex().to_string()
}

fn compute_panel_snapshot_hash(snapshot: &ModCapabilityPolicyPanelSnapshot) -> String {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, MOD_CAPABILITY_POLICY_PANEL_DIGEST_DOMAIN);
    h.update(&snapshot.schema_version.to_le_bytes());

    let s = &snapshot.summary;
    h.update(&[s.health.rank()]);
    h.update(&s.total_snapshot_count.to_le_bytes());
    h.update(&s.visible_snapshot_count.to_le_bytes());
    hash_opt_u64(&mut h, s.active_snapshot_seq);
    hash_opt_str(&mut h, s.active_patch_id.as_deref());
    h.update(&[s
        .active_overall_risk
        .map_or(u8::MAX, ModCapabilityRiskLevelView::rank)]);
    h.update(&[s
        .active_approval_status
        .map_or(u8::MAX, ModCapabilityApprovalStatusView::rank)]);
    h.update(&s.total_operation_count.to_le_bytes());
    h.update(&s.total_dangerous_grant_count.to_le_bytes());
    h.update(&s.total_unapproved_dangerous_grant_count.to_le_bytes());
    h.update(&s.total_blocking_finding_count.to_le_bytes());
    h.update(&s.digest_mismatch_snapshot_count.to_le_bytes());
    h.update(&s.approved_snapshot_bps.to_le_bytes());
    h.update(&s.digest_verified_bps.to_le_bytes());
    h.update(&s.dangerous_grant_op_bps.to_le_bytes());
    h.update(&[s
        .recovery_source
        .map_or(u8::MAX, ModCapabilityPolicyRecoverySourceView::rank)]);
    h.update(&s.quarantined_file_count.to_le_bytes());
    hash_opt_u64(&mut h, s.oldest_snapshot_seq);
    hash_opt_u64(&mut h, s.latest_snapshot_seq);
    hash_opt_u64(&mut h, s.max_history_retention.map(|v| v as u64));
    hash_opt_u64(&mut h, s.max_quarantine_retention.map(|v| v as u64));
    h.update(&s.critical_alert_count.to_le_bytes());
    h.update(&s.error_alert_count.to_le_bytes());
    h.update(&s.warning_alert_count.to_le_bytes());
    h.update(&s.info_alert_count.to_le_bytes());

    h.update(&(snapshot.snapshots.len() as u64).to_le_bytes());
    for row in &snapshot.snapshots {
        h.update(&row.schema_version.to_le_bytes());
        h.update(&row.snapshot_seq.to_le_bytes());
        h.update(&row.logical_patch_version.to_le_bytes());
        hash_str(&mut h, &row.patch_id);
        h.update(&[u8::from(row.is_active)]);
        hash_str(&mut h, &row.base_manifest_blake3_hex);
        hash_str(&mut h, &row.target_manifest_blake3_hex);
        hash_str(&mut h, &row.auditor_id);
        h.update(&row.audit_epoch.to_le_bytes());
        h.update(&[row.overall_risk.rank(), row.approval_status.rank()]);
        h.update(&row.baseline_mod_count.to_le_bytes());
        h.update(&row.operation_count.to_le_bytes());
        h.update(&row.mods_added.to_le_bytes());
        h.update(&row.mods_removed.to_le_bytes());
        h.update(&row.mods_modified.to_le_bytes());
        h.update(&row.dangerous_grant_count.to_le_bytes());
        h.update(&row.unapproved_dangerous_grant_count.to_le_bytes());
        h.update(&row.blocking_count.to_le_bytes());
        h.update(&row.warning_count.to_le_bytes());
        h.update(&row.budget_expanded_op_count.to_le_bytes());
        h.update(&row.write_or_network_expanded_op_count.to_le_bytes());
        h.update(&[
            u8::from(row.payload_digest_verified),
            u8::from(row.content_digest_verified),
        ]);
        hash_str(&mut h, &row.payload_blake3_hex);
        hash_str(&mut h, &row.content_blake3_hex);
        hash_str_set(&mut h, &row.tags);
        h.update(&(row.metadata.len() as u64).to_le_bytes());
        for (k, v) in &row.metadata {
            hash_str(&mut h, k);
            hash_str(&mut h, v);
        }
        h.update(&(row.baseline_entries.len() as u64).to_le_bytes());
        for b in &row.baseline_entries {
            hash_str(&mut h, &b.mod_id);
            hash_str_set(&mut h, &b.fs_read_scopes);
            hash_str_set(&mut h, &b.fs_write_scopes);
            hash_str_set(&mut h, &b.network_domain_allowlist);
            hash_budget(&mut h, b.script_budget);
            hash_cap_set(&mut h, &b.host_capabilities);
            hash_cap_set(&mut h, &b.dangerous_capabilities);
            h.update(&b.dangerous_capability_count.to_le_bytes());
            h.update(&[u8::from(b.has_write_or_network_access)]);
        }
        h.update(&(row.operations.len() as u64).to_le_bytes());
        for op in &row.operations {
            hash_str(&mut h, &op.mod_id);
            h.update(&[op.op_kind.rank()]);
            hash_str_set(&mut h, &op.fs_read_grants);
            hash_str_set(&mut h, &op.fs_read_revokes);
            hash_str_set(&mut h, &op.fs_write_grants);
            hash_str_set(&mut h, &op.fs_write_revokes);
            hash_str_set(&mut h, &op.network_domain_grants);
            hash_str_set(&mut h, &op.network_domain_revokes);
            hash_cap_set(&mut h, &op.host_api_grants);
            hash_cap_set(&mut h, &op.host_api_revokes);
            hash_cap_set(&mut h, &op.dangerous_grants);
            hash_cap_set(&mut h, &op.unapproved_dangerous_grants);
            match op.budget_delta {
                Some(delta) => {
                    h.update(&[1]);
                    hash_budget(&mut h, delta.previous);
                    hash_budget(&mut h, delta.next);
                }
                None => {
                    h.update(&[0]);
                }
            }
            h.update(&[u8::from(op.budget_expanded)]);
            h.update(&op.surface_delta_count.to_le_bytes());
            hash_str(&mut h, &op.rationale);
        }
        h.update(&(row.blocking_findings.len() as u64).to_le_bytes());
        for finding in &row.blocking_findings {
            hash_str(&mut h, &finding.code);
            hash_opt_str(&mut h, finding.mod_id.as_deref());
            hash_str(&mut h, &finding.field);
            hash_str(&mut h, &finding.detail);
        }
        h.update(&(row.warnings.len() as u64).to_le_bytes());
        for warning in &row.warnings {
            hash_str(&mut h, warning);
        }
    }

    h.update(&(snapshot.quarantined_files.len() as u64).to_le_bytes());
    for q in &snapshot.quarantined_files {
        hash_str(&mut h, &q.original_path);
        hash_str(&mut h, &q.quarantined_path);
        hash_str(&mut h, &q.raw_blake3_hex);
        hash_str(&mut h, &q.error_code);
        hash_str(&mut h, &q.reason);
    }

    h.update(&(snapshot.alerts.len() as u64).to_le_bytes());
    for alert in &snapshot.alerts {
        h.update(&[alert.severity.rank()]);
        hash_str(&mut h, alert.kind.as_str());
        hash_opt_u64(&mut h, alert.snapshot_seq);
        hash_opt_str(&mut h, alert.patch_id.as_deref());
        hash_opt_str(&mut h, alert.mod_id.as_deref());
        hash_str(&mut h, &alert.detail);
    }

    match &snapshot.version_diff {
        Some(diff) => {
            h.update(&[1]);
            hash_str(&mut h, &diff.diff_digest_blake3_hex);
        }
        None => {
            h.update(&[0]);
        }
    }

    let f = &snapshot.applied_filter;
    hash_opt_str(&mut h, f.patch_id_contains.as_deref());
    hash_opt_str(&mut h, f.mod_id_contains.as_deref());
    hash_opt_str(&mut h, f.auditor_id_contains.as_deref());
    hash_opt_str(&mut h, f.tag.as_deref());
    h.update(&[f
        .min_risk_level
        .map_or(u8::MAX, ModCapabilityRiskLevelView::rank)]);
    h.update(&[f
        .approval_status
        .map_or(u8::MAX, ModCapabilityApprovalStatusView::rank)]);
    h.update(&[f
        .host_capability
        .map_or(u8::MAX, ModCapabilityHostApiView::rank)]);
    h.update(&[
        u8::from(f.dangerous_grants_only),
        u8::from(f.unapproved_only),
        u8::from(f.blocking_only),
        u8::from(f.digest_mismatch_only),
        u8::from(f.active_only),
        f.min_alert_severity
            .map_or(u8::MAX, ModCapabilityPolicySeverity::rank),
    ]);
    hash_str(&mut h, snapshot_sort_label(f.snapshot_sort));
    hash_str(&mut h, op_sort_label(f.op_sort));

    h.finalize().to_hex().to_string()
}

const fn snapshot_sort_label(sort: ModCapabilityPolicySortOrder) -> &'static str {
    match sort {
        ModCapabilityPolicySortOrder::SequenceDesc => "sequence_desc",
        ModCapabilityPolicySortOrder::SequenceAsc => "sequence_asc",
        ModCapabilityPolicySortOrder::RiskDesc => "risk_desc",
        ModCapabilityPolicySortOrder::DangerousGrantDesc => "dangerous_grant_desc",
        ModCapabilityPolicySortOrder::BlockingCountDesc => "blocking_count_desc",
        ModCapabilityPolicySortOrder::PatchIdAsc => "patch_id_asc",
    }
}

const fn op_sort_label(sort: ModCapabilityPolicyOpSortOrder) -> &'static str {
    match sort {
        ModCapabilityPolicyOpSortOrder::ModIdAsc => "mod_id_asc",
        ModCapabilityPolicyOpSortOrder::OpKindThenModId => "op_kind_then_mod_id",
        ModCapabilityPolicyOpSortOrder::DangerousGrantDesc => "dangerous_grant_desc",
        ModCapabilityPolicyOpSortOrder::SurfaceDeltaDesc => "surface_delta_desc",
    }
}

#[cfg(feature = "debug-overlay")]
mod persist_bridge {
    use std::collections::{BTreeMap, BTreeSet};

    use unbound_engine_persist::{
        ModCapabilityApprovalStatus, ModCapabilityBlockingFinding, ModCapabilityHostApi,
        ModCapabilityPatchOpKind, ModCapabilityPolicyBaselineEntry, ModCapabilityPolicyPatchOp,
        ModCapabilityPolicyPatchQuarantineRecord, ModCapabilityPolicyPatchRecoveryReport,
        ModCapabilityPolicyPatchRecoverySource, ModCapabilityPolicyPatchSnapshot,
        ModCapabilityPolicyPatchStore, ModCapabilityPreflightAudit, ModCapabilityRiskLevel,
        ModCapabilityScriptBudget, ModCapabilitySetOpKind,
    };

    use super::{
        ModCapabilityApprovalStatusView, ModCapabilityBaselineEntryInput,
        ModCapabilityBlockingFindingInput, ModCapabilityBudgetDeltaInput,
        ModCapabilityDomainDeltaInput, ModCapabilityHostApiDeltaInput, ModCapabilityHostApiView,
        ModCapabilityPatchOpKindView, ModCapabilityPolicyPanel, ModCapabilityPolicyPanelInput,
        ModCapabilityPolicyPatchOpInput, ModCapabilityPolicyQuarantineInput,
        ModCapabilityPolicyRecoveryInput, ModCapabilityPolicyRecoverySourceView,
        ModCapabilityPolicySnapshotInput, ModCapabilityPreflightAuditInput,
        ModCapabilityRiskLevelView, ModCapabilityScopeDeltaInput, ModCapabilityScriptBudgetInput,
        ModCapabilitySetOpKindView,
    };
    use crate::error::InspectorError;

    impl From<ModCapabilityHostApi> for ModCapabilityHostApiView {
        fn from(value: ModCapabilityHostApi) -> Self {
            match value {
                ModCapabilityHostApi::ReadVfsAssets => Self::ReadVfsAssets,
                ModCapabilityHostApi::ReadConfigOverlay => Self::ReadConfigOverlay,
                ModCapabilityHostApi::EmitGameplayEvents => Self::EmitGameplayEvents,
                ModCapabilityHostApi::QueryDeterministicTime => Self::QueryDeterministicTime,
                ModCapabilityHostApi::QueryWorldSnapshot => Self::QueryWorldSnapshot,
                ModCapabilityHostApi::PersistModSaveData => Self::PersistModSaveData,
                ModCapabilityHostApi::DispatchAudioCue => Self::DispatchAudioCue,
                ModCapabilityHostApi::RegisterUiWidget => Self::RegisterUiWidget,
                ModCapabilityHostApi::WriteVfsWorkspace => Self::WriteVfsWorkspace,
                ModCapabilityHostApi::OutboundNetworkHttp => Self::OutboundNetworkHttp,
                ModCapabilityHostApi::LoadWasmModule => Self::LoadWasmModule,
                ModCapabilityHostApi::LoadNativePlugin => Self::LoadNativePlugin,
                ModCapabilityHostApi::CrossModIpc => Self::CrossModIpc,
                ModCapabilityHostApi::InspectEngineTelemetry => Self::InspectEngineTelemetry,
            }
        }
    }

    impl From<ModCapabilityPatchOpKind> for ModCapabilityPatchOpKindView {
        fn from(value: ModCapabilityPatchOpKind) -> Self {
            match value {
                ModCapabilityPatchOpKind::Add => Self::Add,
                ModCapabilityPatchOpKind::Remove => Self::Remove,
                ModCapabilityPatchOpKind::Modify => Self::Modify,
            }
        }
    }

    impl From<ModCapabilitySetOpKind> for ModCapabilitySetOpKindView {
        fn from(value: ModCapabilitySetOpKind) -> Self {
            match value {
                ModCapabilitySetOpKind::Grant => Self::Grant,
                ModCapabilitySetOpKind::Revoke => Self::Revoke,
            }
        }
    }

    impl From<ModCapabilityRiskLevel> for ModCapabilityRiskLevelView {
        fn from(value: ModCapabilityRiskLevel) -> Self {
            match value {
                ModCapabilityRiskLevel::Low => Self::Low,
                ModCapabilityRiskLevel::Elevated => Self::Elevated,
                ModCapabilityRiskLevel::High => Self::High,
                ModCapabilityRiskLevel::Blocked => Self::Blocked,
            }
        }
    }

    impl From<ModCapabilityApprovalStatus> for ModCapabilityApprovalStatusView {
        fn from(value: ModCapabilityApprovalStatus) -> Self {
            match value {
                ModCapabilityApprovalStatus::Approved => Self::Approved,
                ModCapabilityApprovalStatus::ApprovedWithDangerousGrant => {
                    Self::ApprovedWithDangerousGrant
                }
                ModCapabilityApprovalStatus::PendingReview => Self::PendingReview,
                ModCapabilityApprovalStatus::Rejected => Self::Rejected,
            }
        }
    }

    impl From<ModCapabilityPolicyPatchRecoverySource> for ModCapabilityPolicyRecoverySourceView {
        fn from(value: ModCapabilityPolicyPatchRecoverySource) -> Self {
            match value {
                ModCapabilityPolicyPatchRecoverySource::Empty => Self::Empty,
                ModCapabilityPolicyPatchRecoverySource::PrimaryIntact => Self::PrimaryIntact,
                ModCapabilityPolicyPatchRecoverySource::BackupFile => Self::BackupFile,
                ModCapabilityPolicyPatchRecoverySource::LatestValidHistory => {
                    Self::LatestValidHistory
                }
                ModCapabilityPolicyPatchRecoverySource::DegradedToEmpty => Self::DegradedToEmpty,
            }
        }
    }

    impl From<&ModCapabilityScriptBudget> for ModCapabilityScriptBudgetInput {
        fn from(value: &ModCapabilityScriptBudget) -> Self {
            Self {
                max_ops_per_tick: value.max_ops_per_tick,
                max_heap_bytes: value.max_heap_bytes,
                max_frame_budget_us: value.max_frame_budget_us,
                max_call_depth: value.max_call_depth,
            }
        }
    }

    impl From<&ModCapabilityPolicyBaselineEntry> for ModCapabilityBaselineEntryInput {
        fn from(value: &ModCapabilityPolicyBaselineEntry) -> Self {
            Self {
                mod_id: value.mod_id.clone(),
                fs_read_scopes: value.fs_read_scopes.clone(),
                fs_write_scopes: value.fs_write_scopes.clone(),
                network_domain_allowlist: value.network_domain_allowlist.clone(),
                script_budget: ModCapabilityScriptBudgetInput::from(&value.script_budget),
                host_capabilities: value
                    .host_capabilities
                    .iter()
                    .copied()
                    .map(ModCapabilityHostApiView::from)
                    .collect(),
            }
        }
    }

    impl From<&ModCapabilityPolicyPatchOp> for ModCapabilityPolicyPatchOpInput {
        fn from(value: &ModCapabilityPolicyPatchOp) -> Self {
            Self {
                mod_id: value.mod_id.clone(),
                op_kind: ModCapabilityPatchOpKindView::from(value.op_kind),
                added_entry: value
                    .added_entry
                    .as_ref()
                    .map(ModCapabilityBaselineEntryInput::from),
                removed_entry: value
                    .removed_entry
                    .as_ref()
                    .map(ModCapabilityBaselineEntryInput::from),
                fs_read_deltas: value
                    .fs_read_deltas
                    .iter()
                    .map(|d| ModCapabilityScopeDeltaInput {
                        op: ModCapabilitySetOpKindView::from(d.op),
                        scope: d.scope.clone(),
                    })
                    .collect(),
                fs_write_deltas: value
                    .fs_write_deltas
                    .iter()
                    .map(|d| ModCapabilityScopeDeltaInput {
                        op: ModCapabilitySetOpKindView::from(d.op),
                        scope: d.scope.clone(),
                    })
                    .collect(),
                network_domain_deltas: value
                    .network_domain_deltas
                    .iter()
                    .map(|d| ModCapabilityDomainDeltaInput {
                        op: ModCapabilitySetOpKindView::from(d.op),
                        domain: d.domain.clone(),
                    })
                    .collect(),
                script_budget_delta: value.script_budget_delta.as_ref().map(|d| {
                    ModCapabilityBudgetDeltaInput {
                        previous: ModCapabilityScriptBudgetInput::from(&d.previous),
                        next: ModCapabilityScriptBudgetInput::from(&d.next),
                    }
                }),
                host_capability_deltas: value
                    .host_capability_deltas
                    .iter()
                    .map(|d| ModCapabilityHostApiDeltaInput {
                        op: ModCapabilitySetOpKindView::from(d.op),
                        capability: ModCapabilityHostApiView::from(d.capability),
                    })
                    .collect(),
                rationale: value.rationale.clone(),
            }
        }
    }

    impl From<&ModCapabilityBlockingFinding> for ModCapabilityBlockingFindingInput {
        fn from(value: &ModCapabilityBlockingFinding) -> Self {
            Self {
                code: value.code.clone(),
                mod_id: value.mod_id.clone(),
                field: value.field.clone(),
                detail: value.detail.clone(),
            }
        }
    }

    impl From<&ModCapabilityPreflightAudit> for ModCapabilityPreflightAuditInput {
        fn from(value: &ModCapabilityPreflightAudit) -> Self {
            let approved_dangerous_grants: BTreeMap<String, BTreeSet<ModCapabilityHostApiView>> =
                value
                    .approved_dangerous_grants
                    .iter()
                    .map(|(mod_id, caps)| {
                        (
                            mod_id.clone(),
                            caps.iter()
                                .copied()
                                .map(ModCapabilityHostApiView::from)
                                .collect(),
                        )
                    })
                    .collect();
            Self {
                auditor_id: value.auditor_id.clone(),
                audit_epoch: value.audit_epoch,
                overall_risk: ModCapabilityRiskLevelView::from(value.overall_risk),
                approval_status: ModCapabilityApprovalStatusView::from(value.approval_status),
                approved_dangerous_grants,
                blocking_findings: value
                    .blocking_findings
                    .iter()
                    .map(ModCapabilityBlockingFindingInput::from)
                    .collect(),
                warnings: value.warnings.clone(),
                mods_added: value.mods_added,
                mods_removed: value.mods_removed,
                mods_modified: value.mods_modified,
                dangerous_grant_count: value.dangerous_grant_count,
                blocking_count: value.blocking_count,
            }
        }
    }

    impl From<&ModCapabilityPolicyPatchSnapshot> for ModCapabilityPolicySnapshotInput {
        fn from(value: &ModCapabilityPolicyPatchSnapshot) -> Self {
            let expected_payload = value.compute_payload_blake3_hex();
            let expected_content = value.compute_content_blake3_hex();
            Self {
                schema_version: value.schema_version,
                snapshot_seq: value.snapshot_seq,
                logical_patch_version: value.logical_patch_version,
                patch_id: value.patch_id.clone(),
                base_manifest_blake3_hex: value.base_manifest_blake3_hex.clone(),
                target_manifest_blake3_hex: value.target_manifest_blake3_hex.clone(),
                baseline_entries: value
                    .baseline_entries
                    .iter()
                    .map(|(k, v)| (k.clone(), ModCapabilityBaselineEntryInput::from(v)))
                    .collect(),
                operations: value
                    .operations
                    .iter()
                    .map(ModCapabilityPolicyPatchOpInput::from)
                    .collect(),
                preflight_audit: ModCapabilityPreflightAuditInput::from(&value.preflight_audit),
                tags: value.tags.clone(),
                metadata: value.metadata.clone(),
                payload_blake3_hex: value.payload_blake3_hex.clone(),
                content_blake3_hex: value.content_blake3_hex.clone(),
                expected_payload_blake3_hex: Some(expected_payload),
                expected_content_blake3_hex: Some(expected_content),
            }
        }
    }

    impl From<&ModCapabilityPolicyPatchQuarantineRecord> for ModCapabilityPolicyQuarantineInput {
        fn from(value: &ModCapabilityPolicyPatchQuarantineRecord) -> Self {
            Self {
                original_path: value.original_path.clone(),
                quarantined_path: value.quarantined_path.clone(),
                raw_blake3_hex: value.raw_blake3_hex.clone(),
                error_code: value.error_code.to_owned(),
                reason: value.reason.clone(),
            }
        }
    }

    impl From<&ModCapabilityPolicyPatchRecoveryReport> for ModCapabilityPolicyRecoveryInput {
        fn from(value: &ModCapabilityPolicyPatchRecoveryReport) -> Self {
            Self {
                active_recovery_source: ModCapabilityPolicyRecoverySourceView::from(
                    value.active_recovery_source,
                ),
                active_seq: value.active_seq,
                removed_temp_files: value.removed_temp_files.clone(),
                cleaned_backups: value.cleaned_backups.clone(),
                restored_history_sequences: value.restored_history_sequences.clone(),
                quarantined_files: value
                    .quarantined_files
                    .iter()
                    .map(ModCapabilityPolicyQuarantineInput::from)
                    .collect(),
                pruned_quarantine_files: value.pruned_quarantine_files.clone(),
            }
        }
    }

    impl ModCapabilityPolicyPanelInput {
        /// 从持久化 `ModCapabilityPolicyPatchStore` 只读加载全部有效快照与保留上限元数据。
        pub fn from_persist_store_readonly(
            store: &ModCapabilityPolicyPatchStore,
        ) -> Result<Self, InspectorError> {
            let active = store
                .load_active()
                .map_err(|err| InspectorError::Serialization {
                    format: "mod_capability_policy_patch_store",
                    message: err.to_string(),
                })?;
            let history_summaries =
                store
                    .list_history()
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_capability_policy_patch_store",
                        message: err.to_string(),
                    })?;

            let mut snapshots_by_seq = BTreeMap::<u64, ModCapabilityPolicySnapshotInput>::new();
            for summary in history_summaries {
                let snap = store
                    .load_history_sequence(summary.snapshot_seq)
                    .map_err(|err| InspectorError::Serialization {
                        format: "mod_capability_policy_patch_store",
                        message: err.to_string(),
                    })?;
                snapshots_by_seq.insert(
                    snap.snapshot_seq,
                    ModCapabilityPolicySnapshotInput::from(&snap),
                );
            }

            let active_snapshot_seq = active.as_ref().map(|snap| snap.snapshot_seq);
            if let Some(active_snap) = &active {
                snapshots_by_seq.insert(
                    active_snap.snapshot_seq,
                    ModCapabilityPolicySnapshotInput::from(active_snap),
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

    impl ModCapabilityPolicyPanel {
        /// 从持久化 `ModCapabilityPolicyPatchStore` 只读构建无头检视面板。
        pub fn from_persist_store_readonly(
            store: &ModCapabilityPolicyPatchStore,
        ) -> Result<Self, InspectorError> {
            let input = ModCapabilityPolicyPanelInput::from_persist_store_readonly(store)?;
            Ok(Self::from_input(&input))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_baseline_entry(
        mod_id: &str,
        caps: &[ModCapabilityHostApiView],
    ) -> ModCapabilityBaselineEntryInput {
        ModCapabilityBaselineEntryInput {
            mod_id: mod_id.to_owned(),
            fs_read_scopes: BTreeSet::from(["assets/mods/".to_owned()]),
            fs_write_scopes: BTreeSet::new(),
            network_domain_allowlist: BTreeSet::new(),
            script_budget: ModCapabilityScriptBudgetInput::default(),
            host_capabilities: caps.iter().copied().collect(),
        }
    }

    fn sample_clean_snapshot(seq: u64, patch_id: &str) -> ModCapabilityPolicySnapshotInput {
        let mut baseline = BTreeMap::new();
        baseline.insert(
            "mod.alpha".to_owned(),
            sample_baseline_entry("mod.alpha", &[ModCapabilityHostApiView::ReadVfsAssets]),
        );
        ModCapabilityPolicySnapshotInput {
            schema_version: 1,
            snapshot_seq: seq,
            logical_patch_version: seq,
            patch_id: patch_id.to_owned(),
            base_manifest_blake3_hex: "aa".repeat(32),
            target_manifest_blake3_hex: "bb".repeat(32),
            baseline_entries: baseline,
            operations: vec![ModCapabilityPolicyPatchOpInput {
                mod_id: "mod.alpha".to_owned(),
                op_kind: ModCapabilityPatchOpKindView::Modify,
                added_entry: None,
                removed_entry: None,
                fs_read_deltas: vec![ModCapabilityScopeDeltaInput {
                    op: ModCapabilitySetOpKindView::Grant,
                    scope: "assets/i18n/".to_owned(),
                }],
                fs_write_deltas: Vec::new(),
                network_domain_deltas: Vec::new(),
                script_budget_delta: None,
                host_capability_deltas: vec![ModCapabilityHostApiDeltaInput {
                    op: ModCapabilitySetOpKindView::Grant,
                    capability: ModCapabilityHostApiView::EmitGameplayEvents,
                }],
                rationale: "enable gameplay event hooks".to_owned(),
            }],
            preflight_audit: ModCapabilityPreflightAuditInput {
                auditor_id: "sec-bot".to_owned(),
                audit_epoch: seq * 10,
                overall_risk: ModCapabilityRiskLevelView::Low,
                approval_status: ModCapabilityApprovalStatusView::Approved,
                approved_dangerous_grants: BTreeMap::new(),
                blocking_findings: Vec::new(),
                warnings: Vec::new(),
                mods_added: 0,
                mods_removed: 0,
                mods_modified: 1,
                dangerous_grant_count: 0,
                blocking_count: 0,
            },
            tags: BTreeSet::from(["release".to_owned()]),
            metadata: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
            payload_blake3_hex: "cc".repeat(32),
            content_blake3_hex: "dd".repeat(32),
            expected_payload_blake3_hex: Some("cc".repeat(32)),
            expected_content_blake3_hex: Some("dd".repeat(32)),
        }
    }

    #[test]
    fn unit_healthy_projection_and_ron_json_roundtrip_with_tamper_detection() {
        let input = ModCapabilityPolicyPanelInput::new()
            .with_snapshot(sample_clean_snapshot(1, "cap-v1"))
            .with_active_snapshot_seq(1)
            .with_retention_limits(16, 8);
        let panel = ModCapabilityPolicyPanel::from_input(&input);
        let snap = panel.snapshot();

        assert_eq!(
            snap.summary.health,
            ModCapabilityPolicyHealthStatus::Healthy
        );
        assert_eq!(snap.summary.total_snapshot_count, 1);
        assert_eq!(snap.summary.approved_snapshot_bps, 10_000);
        assert_eq!(snap.summary.digest_verified_bps, 10_000);
        assert!(snap.verify_state_hash());

        let mut ron_buf = String::from("dirty");
        panel.to_canonical_ron_into(&mut ron_buf).expect("ron into");
        assert!(!ron_buf.contains('\r'));
        assert_eq!(
            ModCapabilityPolicyPanelSnapshot::from_ron_str(&ron_buf).expect("from ron"),
            *snap
        );

        let mut json_buf = String::from("dirty");
        panel
            .to_deterministic_json_into(&mut json_buf)
            .expect("json into");
        assert!(!json_buf.contains('\r'));
        assert_eq!(
            ModCapabilityPolicyPanelSnapshot::from_json_str(&json_buf).expect("from json"),
            *snap
        );

        let mut tampered = snap.clone();
        tampered.summary.total_dangerous_grant_count = 99;
        assert!(!tampered.verify_state_hash());
        let tampered_json = serde_json::to_string(&tampered).expect("serialize tampered");
        assert!(ModCapabilityPolicyPanelSnapshot::from_json_str(&tampered_json).is_err());
    }

    #[test]
    fn unit_unapproved_dangerous_grant_blocking_and_digest_mismatch_alerts() {
        let mut risky = sample_clean_snapshot(2, "cap-v2-risky");
        risky.operations.push(ModCapabilityPolicyPatchOpInput {
            mod_id: "mod.rogue".to_owned(),
            op_kind: ModCapabilityPatchOpKindView::Add,
            added_entry: Some(sample_baseline_entry(
                "mod.rogue",
                &[ModCapabilityHostApiView::LoadNativePlugin],
            )),
            removed_entry: None,
            fs_read_deltas: Vec::new(),
            fs_write_deltas: vec![ModCapabilityScopeDeltaInput {
                op: ModCapabilitySetOpKindView::Grant,
                scope: "workspace/cache/".to_owned(),
            }],
            network_domain_deltas: vec![ModCapabilityDomainDeltaInput {
                op: ModCapabilitySetOpKindView::Grant,
                domain: "api.example.invalid".to_owned(),
            }],
            script_budget_delta: Some(ModCapabilityBudgetDeltaInput {
                previous: ModCapabilityScriptBudgetInput::default(),
                next: ModCapabilityScriptBudgetInput {
                    max_ops_per_tick: 250_000,
                    ..ModCapabilityScriptBudgetInput::default()
                },
            }),
            host_capability_deltas: Vec::new(),
            rationale: "native plugin experiment".to_owned(),
        });
        risky.preflight_audit.overall_risk = ModCapabilityRiskLevelView::Blocked;
        risky.preflight_audit.approval_status = ModCapabilityApprovalStatusView::Rejected;
        risky
            .preflight_audit
            .blocking_findings
            .push(ModCapabilityBlockingFindingInput {
                code: "E_CAP_UNAPPROVED_NATIVE".to_owned(),
                mod_id: Some("mod.rogue".to_owned()),
                field: "host_capabilities".to_owned(),
                detail: "native plugin requires explicit approval".to_owned(),
            });
        risky.preflight_audit.mods_added = 1;
        risky.preflight_audit.dangerous_grant_count = 1;
        risky.preflight_audit.blocking_count = 1;
        risky.expected_content_blake3_hex = Some("ff".repeat(32));

        let input = ModCapabilityPolicyPanelInput::new()
            .with_snapshot(sample_clean_snapshot(1, "cap-v1"))
            .with_snapshot(risky)
            .with_active_snapshot_seq(2);
        let panel = ModCapabilityPolicyPanel::from_input(&input);
        let snap = panel.snapshot();

        assert_eq!(
            snap.summary.health,
            ModCapabilityPolicyHealthStatus::Unhealthy
        );
        assert_eq!(snap.summary.total_unapproved_dangerous_grant_count, 1);
        assert_eq!(snap.summary.digest_mismatch_snapshot_count, 1);
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == ModCapabilityPolicyAlertKind::UnapprovedDangerousGrant)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == ModCapabilityPolicyAlertKind::BlockingPolicyViolation)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == ModCapabilityPolicyAlertKind::ContentDigestMismatch)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == ModCapabilityPolicyAlertKind::ScriptBudgetExpanded)
        );
        assert!(
            snap.alerts
                .iter()
                .any(|a| a.kind == ModCapabilityPolicyAlertKind::WriteOrNetworkSurfaceExpanded)
        );
        assert!(
            snap.version_diff
                .as_ref()
                .expect("auto diff")
                .has_security_regression()
        );
    }

    #[test]
    fn unit_input_order_independence_for_state_hash_and_ron() {
        let s1 = sample_clean_snapshot(1, "cap-v1");
        let s2 = sample_clean_snapshot(2, "cap-v2");
        let s3 = sample_clean_snapshot(3, "cap-v3");

        let forward = ModCapabilityPolicyPanelInput::new()
            .with_snapshots([s1.clone(), s2.clone(), s3.clone()])
            .with_active_snapshot_seq(3);
        let reversed = ModCapabilityPolicyPanelInput::new()
            .with_snapshots([s3, s1, s2])
            .with_active_snapshot_seq(3);

        let p_forward = ModCapabilityPolicyPanel::from_input(&forward);
        let p_reversed = ModCapabilityPolicyPanel::from_input(&reversed);
        assert_eq!(
            p_forward.snapshot().state_hash_blake3_hex,
            p_reversed.snapshot().state_hash_blake3_hex
        );
        assert_eq!(
            p_forward.to_canonical_ron().expect("ron forward"),
            p_reversed.to_canonical_ron().expect("ron reversed")
        );
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn unit_debug_overlay_readonly_persist_store_bridge() {
        use std::collections::BTreeMap;
        use unbound_engine_persist::{
            ModCapabilityApprovalStatus, ModCapabilityHostApi, ModCapabilityPolicyBaselineEntry,
            ModCapabilityPolicyPatchOp, ModCapabilityPolicyPatchSnapshot,
            ModCapabilityPolicyPatchStore, ModCapabilityPolicyPatchStoreConfig,
            ModCapabilityPreflightAudit, ModCapabilityScriptBudget,
        };

        let temp_dir =
            std::env::temp_dir().join(format!("unbound_mod_cap_panel_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let store = ModCapabilityPolicyPatchStore::with_config(
            &temp_dir,
            ModCapabilityPolicyPatchStoreConfig {
                max_history: 12,
                max_quarantine_files: 6,
            },
        )
        .expect("init store");

        let entry = ModCapabilityPolicyBaselineEntry {
            mod_id: "mod.bridge".to_owned(),
            fs_read_scopes: BTreeSet::from(["assets/bridge".to_owned()]),
            fs_write_scopes: BTreeSet::new(),
            network_domain_allowlist: BTreeSet::new(),
            script_budget: ModCapabilityScriptBudget::default(),
            host_capabilities: BTreeSet::from([ModCapabilityHostApi::ReadVfsAssets]),
        };
        let op = ModCapabilityPolicyPatchOp::add(entry, "register bridge mod");
        let audit = ModCapabilityPreflightAudit::from_operations(
            "ci-auditor",
            100,
            std::slice::from_ref(&op),
            BTreeMap::new(),
            Vec::new(),
            Vec::new(),
            ModCapabilityApprovalStatus::Approved,
        )
        .expect("build audit");
        let snap = ModCapabilityPolicyPatchSnapshot::with_metadata(
            1,
            1,
            "patch-bridge-1",
            "11".repeat(32),
            "22".repeat(32),
            BTreeMap::new(),
            vec![op],
            audit,
            BTreeSet::from(["bridge".to_owned()]),
            BTreeMap::new(),
        )
        .expect("build snapshot");
        store.save_snapshot(&snap).expect("save snapshot");

        let panel =
            ModCapabilityPolicyPanel::from_persist_store_readonly(&store).expect("readonly bridge");
        assert_eq!(panel.snapshot().summary.total_snapshot_count, 1);
        assert_eq!(panel.snapshot().summary.active_snapshot_seq, Some(1));
        assert_eq!(panel.snapshot().summary.max_history_retention, Some(12));
        assert_eq!(panel.snapshot().summary.max_quarantine_retention, Some(6));
        assert!(panel.snapshot().snapshots[0].payload_digest_verified);
        assert!(panel.snapshot().snapshots[0].content_digest_verified);
        assert!(panel.snapshot().verify_state_hash());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
