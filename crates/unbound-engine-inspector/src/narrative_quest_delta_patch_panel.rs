//! 叙事任务增量补丁无头检查面板（Spec #297 Inspector 轨道）。
//!
//! 本模块提供面向叙事任务图集合增量补丁的纯只读诊断、审计、安全门禁、
//! 跨版本差异比对、零副作用应用/回滚预演与防篡改规范导出视图模型：
//! - **严格零新增依赖与跨平台确定性**：全量使用 `BTreeMap` / `BTreeSet`、
//!   整数基点（bps，`10_000 = 100.00%`）、零浮点、零墙钟、严格 `#[serde(deny_unknown_fields)]`；
//! - **多维确定性筛选与稳定排序**：支持按任务 ID、阶段 ID、目标 ID、分支/转移 ID、
//!   补丁操作类型、主线/里程碑受保护标记、严重度与策略违规级别稳定过滤与排序；
//! - **安全与叙事完整性门禁**：覆盖基线摘要漂移、载荷/内容摘要篡改、修订号/Schema 纪元回退、
//!   未授权修改或删除受保护主线任务与受保护里程碑阶段、未授权主线保护策略变更、
//!   悬空前置/阶段引用、任务图拓扑不变量违规、非法任务状态回退（如终态退回非终态或保护降级）、
//!   SafeRecover 降级恢复与损坏隔离产物检测；
//! - **零副作用模拟预演与规范导出**：提供 [`simulate_apply_and_rollback`] 在克隆基线上完成
//!   应用与逆向回滚闭环预演，提供规范 LF RON 与确定性 JSON 导出（含 `*_into` 缓冲复用）、
//!   域分离 BLAKE3 防篡改指纹校验、一键诊断摘要及独立校验报告导出；
//! - **双轨只读桥接**：默认对接 `unbound_engine_assets::narrative_quest_delta_patch`（PR #581），
//!   并在 `#[cfg(feature = "debug-overlay")]` 下提供对
//!   `unbound_engine_persist::narrative_quest_delta_patch_store`（PR #592）的只读桥接。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use unbound_engine_assets::narrative_quest_delta_patch::{
    NARRATIVE_QUEST_DELTA_SCHEMA_VERSION, NarrativeQuestDeltaDiagnosticCode,
    NarrativeQuestDeltaDiagnosticSeverity, NarrativeQuestDeltaOpKind, NarrativeQuestDeltaPatch,
    NarrativeQuestDeltaPreflightOptions, NarrativeQuestDeltaRollbackPlan,
    NarrativeQuestGraphDeltaOp, NarrativeQuestProtectedDeltaOp, NarrativeQuestSetSnapshot,
    QuestGraphRecord, QuestProtectionPolicy, QuestStage, QuestStageKind,
    apply_narrative_quest_delta_cloned_with_options, apply_narrative_quest_delta_rollback_cloned,
    diagnose_narrative_quest_delta_with_options,
};

#[cfg(feature = "debug-overlay")]
use unbound_engine_persist::narrative_quest_delta_patch_store::{
    NarrativeQuestDeltaAuditSeverity as PersistAuditSeverity,
    NarrativeQuestDeltaOpKind as PersistDeltaOpKind,
    NarrativeQuestDeltaPatchRecoveryReport as PersistRecoveryReport,
    NarrativeQuestDeltaPatchRecoverySource as PersistRecoverySource,
    NarrativeQuestDeltaPatchSnapshot as PersistPatchSnapshot,
    NarrativeQuestDeltaPatchStore as PersistPatchStore,
    NarrativeQuestDeltaPreflightVerdict as PersistPreflightVerdict,
    NarrativeQuestDeltaProtectionPolicy as PersistProtectionPolicy,
    NarrativeQuestDeltaStageKind as PersistStageKind,
    NarrativeQuestProtectedDeltaOp as PersistProtectedDeltaOp,
};

use crate::InspectorError;

/// 叙事任务增量补丁检查面板快照 Schema 版本号。
pub const NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION: u32 = 1;

/// 面板快照 BLAKE3 域分离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_PANEL_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.inspector.narrative_quest_delta_patch_panel.v1\0";

/// 跨版本差异报告 BLAKE3 域分离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.inspector.narrative_quest_delta_patch_diff.v1\0";

/// 独立校验报告 BLAKE3 域分离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_REPORT_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.inspector.narrative_quest_delta_patch_report.v1\0";

/// 零副作用应用/回滚预演结果 BLAKE3 域分离前缀。
pub const NARRATIVE_QUEST_DELTA_PATCH_SIMULATION_DIGEST_DOMAIN: &[u8] =
    b"unbound_engine.inspector.narrative_quest_delta_patch_simulation.v1\0";

/// 整数基点缩放常数（`10_000 = 100.00%`）。
pub const NARRATIVE_QUEST_DELTA_PATCH_PANEL_BPS_SCALE: u32 = 10_000;

/// 规范 RON 序列化格式化配置（LF 换行、稳定缩进）。
fn canonical_ron_config() -> ron::ser::PrettyConfig {
    ron::ser::PrettyConfig::new()
        .depth_limit(64)
        .separate_tuple_members(true)
        .enumerate_arrays(false)
        .new_line("\n".to_owned())
        .indentor("  ".to_owned())
}

fn normalize_lf(input: &str) -> String {
    input.replace("\r\n", "\n")
}

fn hash_str(hasher: &mut blake3::Hasher, value: &str) {
    let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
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

fn hash_u32(hasher: &mut blake3::Hasher, value: u32) {
    hasher.update(&value.to_le_bytes());
}

fn hash_u64(hasher: &mut blake3::Hasher, value: u64) {
    hasher.update(&value.to_le_bytes());
}

fn hash_bool(hasher: &mut blake3::Hasher, value: bool) {
    hasher.update(&[u8::from(value)]);
}

fn hash_str_set(hasher: &mut blake3::Hasher, values: &BTreeSet<String>) {
    let len = u64::try_from(values.len()).unwrap_or(u64::MAX);
    hasher.update(&len.to_le_bytes());
    for item in values {
        hash_str(hasher, item);
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn ratio_bps(numerator: u64, denominator: u64) -> u32 {
    if denominator == 0 {
        return 0;
    }
    let scaled = numerator.saturating_mul(u64::from(NARRATIVE_QUEST_DELTA_PATCH_PANEL_BPS_SCALE));
    let bps = scaled / denominator;
    u32::try_from(bps).unwrap_or(NARRATIVE_QUEST_DELTA_PATCH_PANEL_BPS_SCALE)
}

/// 面板严重级别（按轻重升序排列）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchSeverity {
    /// 信息级别。
    Info,
    /// 告警级别（需关注或需审批）。
    Warning,
    /// 阻断/高危错误级别。
    Critical,
}

impl NarrativeQuestDeltaPatchSeverity {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Info",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

/// 面板整体健康状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchHealthStatus {
    /// 无高危与告警问题，补丁链完整。
    Healthy,
    /// 存在告警或需显式审批的受保护变更，但未触发阻断门禁。
    Degraded,
    /// 触发安全或叙事完整性阻断门禁，禁止直接应用。
    Critical,
}

impl NarrativeQuestDeltaPatchHealthStatus {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Degraded => "Degraded",
            Self::Critical => "Critical",
        }
    }
}

/// 策略违规级别（用于确定性筛选与排序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestPolicyViolationLevel {
    /// 无策略违规。
    None,
    /// 仅提示性建议。
    Advisory,
    /// 触及受保护主线/里程碑策略，需显式审批。
    ApprovalRequired,
    /// 阻断性策略或完整性违规。
    Blocking,
}

impl NarrativeQuestPolicyViolationLevel {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Advisory => "Advisory",
            Self::ApprovalRequired => "ApprovalRequired",
            Self::Blocking => "Blocking",
        }
    }
}

/// 任务保护级别视图（对齐上游 `QuestProtectionPolicy`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestProtectionPolicyView {
    /// 普通任务。
    Standard,
    /// 锁定任务。
    Locked,
    /// 主线核心任务。
    MainlineCore,
}

impl NarrativeQuestProtectionPolicyView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "Standard",
            Self::Locked => "Locked",
            Self::MainlineCore => "MainlineCore",
        }
    }

    /// 是否属于受保护策略（`Locked` 或 `MainlineCore`）。
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Locked | Self::MainlineCore)
    }

    /// 返回保护严格度等级（数值越大越严格）。
    #[must_use]
    pub const fn strictness_rank(self) -> u8 {
        match self {
            Self::Standard => 1,
            Self::Locked => 2,
            Self::MainlineCore => 3,
        }
    }
}

impl From<QuestProtectionPolicy> for NarrativeQuestProtectionPolicyView {
    fn from(value: QuestProtectionPolicy) -> Self {
        match value {
            QuestProtectionPolicy::Standard => Self::Standard,
            QuestProtectionPolicy::Locked => Self::Locked,
            QuestProtectionPolicy::MainlineCore => Self::MainlineCore,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectionPolicy> for NarrativeQuestProtectionPolicyView {
    fn from(value: PersistProtectionPolicy) -> Self {
        match value {
            PersistProtectionPolicy::Standard => Self::Standard,
            PersistProtectionPolicy::Locked => Self::Locked,
            PersistProtectionPolicy::MainlineCore => Self::MainlineCore,
        }
    }
}

/// 任务阶段类型视图（对齐上游 `QuestStageKind`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestStageKindView {
    /// 起始阶段。
    Start,
    /// 进行中阶段。
    Active,
    /// 检查点阶段。
    Checkpoint,
    /// 分支阶段。
    Branch,
    /// 完成终态。
    Completed,
    /// 失败终态。
    Failed,
    /// 放弃终态。
    Abandoned,
}

impl NarrativeQuestStageKindView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Active => "Active",
            Self::Checkpoint => "Checkpoint",
            Self::Branch => "Branch",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
            Self::Abandoned => "Abandoned",
        }
    }

    /// 判断是否为终态阶段。
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Abandoned)
    }
}

impl From<QuestStageKind> for NarrativeQuestStageKindView {
    fn from(value: QuestStageKind) -> Self {
        match value {
            QuestStageKind::Start => Self::Start,
            QuestStageKind::Active => Self::Active,
            QuestStageKind::Checkpoint => Self::Checkpoint,
            QuestStageKind::Branch => Self::Branch,
            QuestStageKind::Completed => Self::Completed,
            QuestStageKind::Failed => Self::Failed,
            QuestStageKind::Abandoned => Self::Abandoned,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistStageKind> for NarrativeQuestStageKindView {
    fn from(value: PersistStageKind) -> Self {
        match value {
            PersistStageKind::Start => Self::Start,
            PersistStageKind::Active => Self::Active,
            PersistStageKind::Checkpoint => Self::Checkpoint,
            PersistStageKind::Branch => Self::Branch,
            PersistStageKind::Completed => Self::Completed,
            PersistStageKind::Failed => Self::Failed,
            PersistStageKind::Abandoned => Self::Abandoned,
        }
    }
}

/// 增量补丁操作类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaOpKindView {
    /// 新增。
    Add,
    /// 更新。
    Update,
    /// 移除。
    Remove,
}

impl NarrativeQuestDeltaOpKindView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Update => "Update",
            Self::Remove => "Remove",
        }
    }
}

impl From<NarrativeQuestDeltaOpKind> for NarrativeQuestDeltaOpKindView {
    fn from(value: NarrativeQuestDeltaOpKind) -> Self {
        match value {
            NarrativeQuestDeltaOpKind::Add => Self::Add,
            NarrativeQuestDeltaOpKind::Update => Self::Update,
            NarrativeQuestDeltaOpKind::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistDeltaOpKind> for NarrativeQuestDeltaOpKindView {
    fn from(value: PersistDeltaOpKind) -> Self {
        match value {
            PersistDeltaOpKind::Add => Self::Add,
            PersistDeltaOpKind::Update => Self::Update,
            PersistDeltaOpKind::Remove => Self::Remove,
        }
    }
}

/// 受保护主线集合操作类型视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestProtectedDeltaOpView {
    /// 加入受保护主线集合。
    Add,
    /// 移出受保护主线集合。
    Remove,
}

impl NarrativeQuestProtectedDeltaOpView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "Add",
            Self::Remove => "Remove",
        }
    }
}

impl From<NarrativeQuestProtectedDeltaOp> for NarrativeQuestProtectedDeltaOpView {
    fn from(value: NarrativeQuestProtectedDeltaOp) -> Self {
        match value {
            NarrativeQuestProtectedDeltaOp::Add => Self::Add,
            NarrativeQuestProtectedDeltaOp::Remove => Self::Remove,
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistProtectedDeltaOp> for NarrativeQuestProtectedDeltaOpView {
    fn from(value: PersistProtectedDeltaOp) -> Self {
        match value {
            PersistProtectedDeltaOp::Add => Self::Add,
            PersistProtectedDeltaOp::Remove => Self::Remove,
        }
    }
}

/// 预检审计结论视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaAuditStatusView {
    /// 通过（无审批要求与阻断问题）。
    Clean,
    /// 需要显式审批。
    RequiresApproval,
    /// 被阻断。
    Blocked,
}

impl NarrativeQuestDeltaAuditStatusView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::RequiresApproval => "RequiresApproval",
            Self::Blocked => "Blocked",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistPreflightVerdict> for NarrativeQuestDeltaAuditStatusView {
    fn from(value: PersistPreflightVerdict) -> Self {
        match value {
            PersistPreflightVerdict::Clean => Self::Clean,
            PersistPreflightVerdict::RequiresApproval => Self::RequiresApproval,
            PersistPreflightVerdict::Blocked => Self::Blocked,
        }
    }
}

/// SafeRecover 恢复来源视图。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaRecoverySourceView {
    /// 活跃文件完好。
    Active,
    /// 从 `.bak` 备份降级恢复。
    Backup,
    /// 从历史环降级恢复。
    History,
    /// 存储为空。
    Empty,
}

impl NarrativeQuestDeltaRecoverySourceView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Backup => "Backup",
            Self::History => "History",
            Self::Empty => "Empty",
        }
    }
}

#[cfg(feature = "debug-overlay")]
impl From<PersistRecoverySource> for NarrativeQuestDeltaRecoverySourceView {
    fn from(value: PersistRecoverySource) -> Self {
        match value {
            PersistRecoverySource::Active => Self::Active,
            PersistRecoverySource::Backup => Self::Backup,
            PersistRecoverySource::History => Self::History,
            PersistRecoverySource::Empty => Self::Empty,
        }
    }
}

/// 回滚就绪度状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaRollbackReadiness {
    /// 已校验回滚计划且逆向闭环就绪。
    Ready,
    /// 未提供回滚计划或仅存在轻量元数据。
    Unverified,
    /// 回滚计划缺失、摘要损坏或校验失败。
    Unavailable,
}

impl NarrativeQuestDeltaRollbackReadiness {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::Unverified => "Unverified",
            Self::Unavailable => "Unavailable",
        }
    }
}

/// 面板安全与叙事完整性告警类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchAlertKind {
    /// 基线摘要漂移。
    BaselineDigestDrift,
    /// 载荷摘要篡改或不一致。
    PayloadDigestTampered,
    /// 内容/封装摘要篡改或不一致。
    ContentDigestTampered,
    /// 修订号或逻辑序号回退。
    RevisionRegression,
    /// Schema 纪元回退或不受支持。
    SchemaEpochRegression,
    /// 未授权修改或移除受保护主线任务。
    ProtectedMainlineMutationDenied,
    /// 未授权修改或移除受保护里程碑/阶段。
    ProtectedMilestoneMutationDenied,
    /// 未授权变更受保护主线策略集合。
    ProtectedMainlinePolicyMutationDenied,
    /// 悬空前置任务或阶段引用。
    DanglingPrerequisiteOrStageRef,
    /// 任务图拓扑不变量违规（不可达、死胡同、无出口环或矛盾标记）。
    QuestGraphTopologyViolation,
    /// 非法任务状态回退（终态退回非终态或保护级别降级）。
    IllegalQuestStateRegression,
    /// SafeRecover 降级恢复生效（从 Backup / History 恢复）。
    SafeRecoverFallbackActive,
    /// 隔离区存在 SafeRecover 损坏隔离产物。
    QuarantinedCorruptArtifact,
    /// 审计发现阻断项。
    AuditFindingBlocking,
    /// 审计发现告警项。
    AuditFindingWarning,
    /// 回滚就绪度降级或回滚计划损坏。
    RollbackReadinessDegraded,
}

impl NarrativeQuestDeltaPatchAlertKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineDigestDrift => "BaselineDigestDrift",
            Self::PayloadDigestTampered => "PayloadDigestTampered",
            Self::ContentDigestTampered => "ContentDigestTampered",
            Self::RevisionRegression => "RevisionRegression",
            Self::SchemaEpochRegression => "SchemaEpochRegression",
            Self::ProtectedMainlineMutationDenied => "ProtectedMainlineMutationDenied",
            Self::ProtectedMilestoneMutationDenied => "ProtectedMilestoneMutationDenied",
            Self::ProtectedMainlinePolicyMutationDenied => "ProtectedMainlinePolicyMutationDenied",
            Self::DanglingPrerequisiteOrStageRef => "DanglingPrerequisiteOrStageRef",
            Self::QuestGraphTopologyViolation => "QuestGraphTopologyViolation",
            Self::IllegalQuestStateRegression => "IllegalQuestStateRegression",
            Self::SafeRecoverFallbackActive => "SafeRecoverFallbackActive",
            Self::QuarantinedCorruptArtifact => "QuarantinedCorruptArtifact",
            Self::AuditFindingBlocking => "AuditFindingBlocking",
            Self::AuditFindingWarning => "AuditFindingWarning",
            Self::RollbackReadinessDegraded => "RollbackReadinessDegraded",
        }
    }
}

/// 分类告警类别对应的默认严重级别。
#[must_use]
pub const fn classify_narrative_quest_delta_alert_severity(
    kind: NarrativeQuestDeltaPatchAlertKind,
) -> NarrativeQuestDeltaPatchSeverity {
    match kind {
        NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift
        | NarrativeQuestDeltaPatchAlertKind::PayloadDigestTampered
        | NarrativeQuestDeltaPatchAlertKind::ContentDigestTampered
        | NarrativeQuestDeltaPatchAlertKind::RevisionRegression
        | NarrativeQuestDeltaPatchAlertKind::SchemaEpochRegression
        | NarrativeQuestDeltaPatchAlertKind::ProtectedMainlineMutationDenied
        | NarrativeQuestDeltaPatchAlertKind::ProtectedMilestoneMutationDenied
        | NarrativeQuestDeltaPatchAlertKind::ProtectedMainlinePolicyMutationDenied
        | NarrativeQuestDeltaPatchAlertKind::DanglingPrerequisiteOrStageRef
        | NarrativeQuestDeltaPatchAlertKind::QuestGraphTopologyViolation
        | NarrativeQuestDeltaPatchAlertKind::IllegalQuestStateRegression
        | NarrativeQuestDeltaPatchAlertKind::AuditFindingBlocking => {
            NarrativeQuestDeltaPatchSeverity::Critical
        }
        NarrativeQuestDeltaPatchAlertKind::SafeRecoverFallbackActive
        | NarrativeQuestDeltaPatchAlertKind::QuarantinedCorruptArtifact
        | NarrativeQuestDeltaPatchAlertKind::AuditFindingWarning
        | NarrativeQuestDeltaPatchAlertKind::RollbackReadinessDegraded => {
            NarrativeQuestDeltaPatchSeverity::Warning
        }
    }
}

/// 分类审计状态对应的默认严重级别。
#[must_use]
pub const fn classify_narrative_quest_audit_severity(
    status: NarrativeQuestDeltaAuditStatusView,
) -> NarrativeQuestDeltaPatchSeverity {
    match status {
        NarrativeQuestDeltaAuditStatusView::Clean => NarrativeQuestDeltaPatchSeverity::Info,
        NarrativeQuestDeltaAuditStatusView::RequiresApproval => {
            NarrativeQuestDeltaPatchSeverity::Warning
        }
        NarrativeQuestDeltaAuditStatusView::Blocked => NarrativeQuestDeltaPatchSeverity::Critical,
    }
}

/// 分类恢复来源对应的默认严重级别。
#[must_use]
pub const fn classify_narrative_quest_recovery_severity(
    source: NarrativeQuestDeltaRecoverySourceView,
) -> NarrativeQuestDeltaPatchSeverity {
    match source {
        NarrativeQuestDeltaRecoverySourceView::Active
        | NarrativeQuestDeltaRecoverySourceView::Empty => NarrativeQuestDeltaPatchSeverity::Info,
        NarrativeQuestDeltaRecoverySourceView::Backup
        | NarrativeQuestDeltaRecoverySourceView::History => {
            NarrativeQuestDeltaPatchSeverity::Warning
        }
    }
}

/// 分类告警类别对应的策略违规级别。
#[must_use]
pub const fn classify_narrative_quest_policy_violation_level(
    kind: NarrativeQuestDeltaPatchAlertKind,
) -> NarrativeQuestPolicyViolationLevel {
    match kind {
        NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift
        | NarrativeQuestDeltaPatchAlertKind::PayloadDigestTampered
        | NarrativeQuestDeltaPatchAlertKind::ContentDigestTampered
        | NarrativeQuestDeltaPatchAlertKind::RevisionRegression
        | NarrativeQuestDeltaPatchAlertKind::SchemaEpochRegression
        | NarrativeQuestDeltaPatchAlertKind::DanglingPrerequisiteOrStageRef
        | NarrativeQuestDeltaPatchAlertKind::QuestGraphTopologyViolation
        | NarrativeQuestDeltaPatchAlertKind::IllegalQuestStateRegression
        | NarrativeQuestDeltaPatchAlertKind::AuditFindingBlocking => {
            NarrativeQuestPolicyViolationLevel::Blocking
        }
        NarrativeQuestDeltaPatchAlertKind::ProtectedMainlineMutationDenied
        | NarrativeQuestDeltaPatchAlertKind::ProtectedMilestoneMutationDenied
        | NarrativeQuestDeltaPatchAlertKind::ProtectedMainlinePolicyMutationDenied => {
            NarrativeQuestPolicyViolationLevel::ApprovalRequired
        }
        NarrativeQuestDeltaPatchAlertKind::SafeRecoverFallbackActive
        | NarrativeQuestDeltaPatchAlertKind::QuarantinedCorruptArtifact
        | NarrativeQuestDeltaPatchAlertKind::AuditFindingWarning
        | NarrativeQuestDeltaPatchAlertKind::RollbackReadinessDegraded => {
            NarrativeQuestPolicyViolationLevel::Advisory
        }
    }
}

/// 跨版本差异项类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchDiffKindView {
    /// 新增。
    Added,
    /// 移除。
    Removed,
    /// 修改。
    Modified,
}

impl NarrativeQuestDeltaPatchDiffKindView {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "Added",
            Self::Removed => "Removed",
            Self::Modified => "Modified",
        }
    }
}

/// 跨版本风险跃迁分级。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaRiskTransitionKind {
    /// 风险升级（如从 Healthy -> Degraded/Critical 或低违规升至高违规）。
    Escalated,
    /// 风险缓解（如从 Critical/Degraded 降至 Healthy 或阻断减少）。
    Mitigated,
    /// 持续高危（前后版本均处于 Critical 或持续存在受保护未授权变更）。
    SustainedCritical,
    /// 新引入受保护主线或里程碑门禁风险。
    ProtectionRiskIntroduced,
    /// 已消除受保护主线或里程碑门禁风险。
    ProtectionRiskResolved,
    /// 修订号或 Schema 纪元发生回退。
    VersionOrEpochRegressed,
    /// 保持低风险平稳演进。
    Stable,
}

impl NarrativeQuestDeltaRiskTransitionKind {
    /// 返回规范字符串表示。
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Escalated => "Escalated",
            Self::Mitigated => "Mitigated",
            Self::SustainedCritical => "SustainedCritical",
            Self::ProtectionRiskIntroduced => "ProtectionRiskIntroduced",
            Self::ProtectionRiskResolved => "ProtectionRiskResolved",
            Self::VersionOrEpochRegressed => "VersionOrEpochRegressed",
            Self::Stable => "Stable",
        }
    }
}

/// 变更条目排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaEntrySortOrder {
    /// 按任务标识字典序升序。
    #[default]
    QuestIdAsc,
    /// 按严重度降序，其次策略违规级别降序，最后任务标识升序。
    SeverityDesc,
    /// 按策略违规级别降序，其次受保护标记优先，最后任务标识升序。
    PolicyViolationDesc,
    /// 按操作类型（Remove -> Update -> Add）与任务标识升序。
    OpKindPriority,
    /// 受保护主线/里程碑优先，其次任务标识升序。
    ProtectedFirst,
}

/// 快照列表排序规则。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(deny_unknown_fields)]
pub enum NarrativeQuestDeltaPatchSortOrder {
    /// 按逻辑序号升序。
    #[default]
    SequenceAsc,
    /// 按逻辑序号降序。
    SequenceDesc,
    /// 按严重度/告警数降序，其次序号降序。
    SeverityDesc,
    /// 按目标修订号降序。
    TargetRevisionDesc,
}

/// 阶段摘要输入（用于构建阶段/目标/分支级别的可检索诊断行）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestStageDeltaInput {
    /// 阶段唯一标识。
    pub stage_id: String,
    /// 变更前阶段类型（新增阶段时为 `None`）。
    pub before_kind: Option<NarrativeQuestStageKindView>,
    /// 变更后阶段类型（移除阶段时为 `None`）。
    pub after_kind: Option<NarrativeQuestStageKindView>,
    /// 是否为受保护里程碑阶段（变更前或变更后任一侧受保护均为 `true`）。
    pub protected_milestone: bool,
    /// 是否发生受保护里程碑移除或降级。
    pub protected_milestone_mutated: bool,
    /// 涉及的目标 ID 集合。
    pub objective_ids: BTreeSet<String>,
    /// 涉及的分支/转移 ID 集合。
    pub transition_ids: BTreeSet<String>,
    /// 悬空的目标阶段引用集合。
    pub dangling_target_stage_ids: BTreeSet<String>,
}

/// 单条任务增量输入模型。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaEntryInput {
    /// 任务唯一标识。
    pub quest_id: String,
    /// 操作类型（Add / Update / Remove）。
    pub op: NarrativeQuestDeltaOpKindView,
    /// 变更前保护策略（新增时为 `None`）。
    pub before_protection: Option<NarrativeQuestProtectionPolicyView>,
    /// 变更后保护策略（移除时为 `None`）。
    pub after_protection: Option<NarrativeQuestProtectionPolicyView>,
    /// 是否位于受保护主线任务集合中（变更前或变更后）。
    pub protected_mainline: bool,
    /// 受保护变更是否已获显式审批。
    pub approved: bool,
    /// 被移除或降级的受保护里程碑/阶段 ID 集合。
    pub removed_protected_stage_ids: BTreeSet<String>,
    /// 悬空的前置任务 ID 集合。
    pub dangling_prerequisite_quest_ids: BTreeSet<String>,
    /// 是否存在图拓扑违规（不可达/死胡同/无出口环/矛盾标记）。
    pub has_topology_violation: bool,
    /// 阶段级详情列表。
    pub stages: Vec<NarrativeQuestStageDeltaInput>,
    /// 变更前阶段总数。
    pub before_stage_count: u32,
    /// 变更后阶段总数。
    pub after_stage_count: u32,
}

/// 受保护主线策略集合变更输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestProtectedPolicyDeltaInput {
    /// 任务唯一标识。
    pub quest_id: String,
    /// 增删操作类型。
    pub op: NarrativeQuestProtectedDeltaOpView,
    /// 是否已获显式审批。
    pub approved: bool,
}

/// 预检审计发现输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestAuditFindingInput {
    /// 规范发现码。
    pub code: String,
    /// 严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 策略违规级别。
    pub policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 关联目标键（可选）。
    pub target_key: Option<String>,
    /// 可读说明。
    pub message: String,
}

/// 单个增量补丁快照输入（对应单次提交或历史序列中的一个版本）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchSnapshotInput {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 逻辑序列号（递增，基线/单补丁可为 1）。
    pub sequence: u64,
    /// Schema 纪元/版本号。
    pub schema_version: u32,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 补丁声明的基线快照摘要（十六进制）。
    pub base_snapshot_blake3_hex: String,
    /// 补丁声明的目标快照摘要（十六进制）。
    pub target_snapshot_blake3_hex: String,
    /// 前驱快照摘要（链式历史校验用，可选）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 声明的业务载荷摘要（十六进制）。
    pub declared_payload_blake3_hex: String,
    /// 实际重算的业务载荷摘要（十六进制，为空时跳过比对）。
    pub computed_payload_blake3_hex: Option<String>,
    /// 声明的封装/内容摘要（十六进制）。
    pub declared_content_blake3_hex: String,
    /// 实际重算的封装/内容摘要（十六进制，为空时跳过比对）。
    pub computed_content_blake3_hex: Option<String>,
    /// 提交作者。
    pub author: String,
    /// 变更说明原因。
    pub reason: String,
    /// 默认语言区域是否变更。
    pub default_locale_changed: bool,
    /// 默认语言区域变更前值（可选）。
    pub default_locale_before: Option<String>,
    /// 默认语言区域变更后值（可选）。
    pub default_locale_after: Option<String>,
    /// 预检审计结论。
    pub audit_status: NarrativeQuestDeltaAuditStatusView,
    /// 回滚就绪度。
    pub rollback_readiness: NarrativeQuestDeltaRollbackReadiness,
    /// 回滚计划摘要（可选）。
    pub rollback_digest_blake3_hex: Option<String>,
    /// 审批备注集合。
    pub approval_notes: BTreeSet<String>,
    /// 任务增量变更列表。
    pub quest_entries: Vec<NarrativeQuestDeltaEntryInput>,
    /// 受保护主线策略变更列表。
    pub protected_policy_deltas: Vec<NarrativeQuestProtectedPolicyDeltaInput>,
    /// 审计发现列表。
    pub audit_findings: Vec<NarrativeQuestAuditFindingInput>,
}

/// SafeRecover 恢复报告输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaRecoveryInput {
    /// 恢复数据来源。
    pub source: NarrativeQuestDeltaRecoverySourceView,
    /// 清理的残留临时文件数量。
    pub cleaned_temp_files: u64,
    /// 本次移入隔离区的损坏文件数量。
    pub quarantined_file_count: u64,
    /// 因上限裁剪移除的旧隔离文件数量。
    pub pruned_quarantine_files: u64,
}

/// 隔离区损坏文件记录输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaQuarantineInput {
    /// 隔离文件名。
    pub file_name: String,
    /// 文件字节大小。
    pub byte_len: u64,
}

/// 构建面板的顶层输入模型。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchPanelInput {
    /// 期望工作区标识（可选，用于检测跨工作区漂移）。
    pub expected_workspace_id: Option<String>,
    /// 期望当前基线快照 BLAKE3 摘要（可选，用于检测基线漂移）。
    pub expected_baseline_digest_hex: Option<String>,
    /// 期望最小 Schema 纪元（默认 `NARRATIVE_QUEST_DELTA_SCHEMA_VERSION`）。
    pub expected_schema_version: Option<u32>,
    /// 当前活跃补丁快照（可选）。
    pub active_snapshot: Option<NarrativeQuestDeltaPatchSnapshotInput>,
    /// 历史补丁快照列表（输入顺序不敏感，内部按 `sequence` 确定性重排）。
    pub history_snapshots: Vec<NarrativeQuestDeltaPatchSnapshotInput>,
    /// SafeRecover 恢复上下文（可选）。
    pub recovery: Option<NarrativeQuestDeltaRecoveryInput>,
    /// 隔离区损坏文件列表（输入顺序不敏感）。
    pub quarantine_records: Vec<NarrativeQuestDeltaQuarantineInput>,
}

/// 单条任务增量诊断视图行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaEntryRow {
    /// 所属补丁标识。
    pub patch_id: String,
    /// 所属补丁逻辑序号。
    pub sequence: u64,
    /// 任务唯一标识。
    pub quest_id: String,
    /// 补丁操作类型。
    pub op: NarrativeQuestDeltaOpKindView,
    /// 变更前保护策略。
    pub before_protection: Option<NarrativeQuestProtectionPolicyView>,
    /// 变更后保护策略。
    pub after_protection: Option<NarrativeQuestProtectionPolicyView>,
    /// 是否属于受保护主线任务。
    pub protected_mainline: bool,
    /// 是否涉及受保护里程碑阶段。
    pub touches_protected_milestone: bool,
    /// 受保护变更是否已获审批。
    pub approved: bool,
    /// 是否发生非法状态回退（终态回退非终态或保护降级）。
    pub has_illegal_state_regression: bool,
    /// 是否存在悬空前置或悬空阶段引用。
    pub has_dangling_reference: bool,
    /// 是否存在图拓扑违规。
    pub has_topology_violation: bool,
    /// 变更前阶段数。
    pub before_stage_count: u32,
    /// 变更后阶段数。
    pub after_stage_count: u32,
    /// 涉及的阶段 ID 集合。
    pub stage_ids: BTreeSet<String>,
    /// 涉及的目标 ID 集合。
    pub objective_ids: BTreeSet<String>,
    /// 涉及的分支/转移 ID 集合。
    pub transition_ids: BTreeSet<String>,
    /// 被移除或降级的受保护里程碑阶段 ID 集合。
    pub removed_protected_stage_ids: BTreeSet<String>,
    /// 悬空前置任务 ID 集合。
    pub dangling_prerequisite_quest_ids: BTreeSet<String>,
    /// 悬空目标阶段 ID 集合。
    pub dangling_target_stage_ids: BTreeSet<String>,
    /// 综合严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 策略违规级别。
    pub policy_violation: NarrativeQuestPolicyViolationLevel,
}

/// 单条审计发现视图行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestAuditFindingRow {
    /// 所属补丁标识。
    pub patch_id: String,
    /// 所属补丁逻辑序号。
    pub sequence: u64,
    /// 规范发现码。
    pub code: String,
    /// 严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 策略违规级别。
    pub policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 关联目标键（可选）。
    pub target_key: Option<String>,
    /// 可读说明。
    pub message: String,
}

/// 单个补丁快照视图行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchSnapshotRow {
    /// 补丁唯一标识。
    pub patch_id: String,
    /// 逻辑序号。
    pub sequence: u64,
    /// 是否为当前活跃快照。
    pub is_active: bool,
    /// Schema 纪元/版本号。
    pub schema_version: u32,
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 基线快照摘要。
    pub base_snapshot_blake3_hex: String,
    /// 目标快照摘要。
    pub target_snapshot_blake3_hex: String,
    /// 前驱快照摘要（可选）。
    pub previous_snapshot_blake3_hex: Option<String>,
    /// 载荷摘要。
    pub payload_blake3_hex: String,
    /// 封装/内容摘要。
    pub content_blake3_hex: String,
    /// 作者。
    pub author: String,
    /// 变更说明原因。
    pub reason: String,
    /// 预检审计状态。
    pub audit_status: NarrativeQuestDeltaAuditStatusView,
    /// 回滚就绪度。
    pub rollback_readiness: NarrativeQuestDeltaRollbackReadiness,
    /// 最高严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 最高策略违规级别。
    pub policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 新增任务数。
    pub added_quests: u32,
    /// 更新任务数。
    pub updated_quests: u32,
    /// 移除任务数。
    pub removed_quests: u32,
    /// 受保护主线策略变更数。
    pub protected_policy_changes: u32,
    /// 触及受保护主线/里程碑的任务变更数。
    pub protected_quest_mutations: u32,
    /// 该快照触发的告警数量。
    pub alert_count: u32,
    /// 该快照触发的阻断告警数量。
    pub critical_alert_count: u32,
}

/// 面板诊断告警行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchAlert {
    /// 告警类别。
    pub kind: NarrativeQuestDeltaPatchAlertKind,
    /// 严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 策略违规级别。
    pub policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 关联补丁标识（可选）。
    pub patch_id: Option<String>,
    /// 关联任务或阶段标识（可选）。
    pub target_key: Option<String>,
    /// 人类可读诊断说明。
    pub message: String,
}

/// 隔离区损坏产物视图行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaQuarantineRow {
    /// 隔离文件名。
    pub file_name: String,
    /// 字节大小。
    pub byte_len: u64,
}

/// SafeRecover 恢复摘要视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaRecoveryRow {
    /// 恢复来源。
    pub source: NarrativeQuestDeltaRecoverySourceView,
    /// 恢复严重级别。
    pub severity: NarrativeQuestDeltaPatchSeverity,
    /// 清理的残留临时文件数。
    pub cleaned_temp_files: u64,
    /// 本次隔离的损坏文件数。
    pub quarantined_file_count: u64,
    /// 裁剪的旧隔离文件数。
    pub pruned_quarantine_files: u64,
}

/// 面板汇总指标（全整数与 bps 统计，零浮点）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchSummary {
    /// 综合健康状态。
    pub health_status: NarrativeQuestDeltaPatchHealthStatus,
    /// 最高严重级别。
    pub highest_severity: NarrativeQuestDeltaPatchSeverity,
    /// 最高策略违规级别。
    pub highest_policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 纳入检查的补丁快照总数。
    pub total_snapshots: u32,
    /// 活跃补丁标识（若有）。
    pub active_patch_id: Option<String>,
    /// 活跃补丁序号（若有）。
    pub active_sequence: Option<u64>,
    /// 任务增量变更条目总数。
    pub total_quest_entries: u32,
    /// 新增任务条目数。
    pub added_quest_entries: u32,
    /// 更新任务条目数。
    pub updated_quest_entries: u32,
    /// 移除任务条目数。
    pub removed_quest_entries: u32,
    /// 涉及受保护主线任务的变更条目数。
    pub protected_mainline_entries: u32,
    /// 涉及受保护里程碑阶段的变更条目数。
    pub protected_milestone_entries: u32,
    /// 受保护条目占比（bps，0..=10_000）。
    pub protected_entry_ratio_bps: u32,
    /// 审计通过（Clean）的快照占比（bps，0..=10_000）。
    pub clean_snapshot_ratio_bps: u32,
    /// 回滚就绪（Ready）的快照占比（bps，0..=10_000）。
    pub rollback_ready_ratio_bps: u32,
    /// 告警总数。
    pub total_alerts: u32,
    /// 阻断（Critical）告警总数。
    pub critical_alerts: u32,
    /// 告警（Warning）告警总数。
    pub warning_alerts: u32,
    /// 信息（Info）告警总数。
    pub info_alerts: u32,
    /// 策略阻断（Blocking）告警数。
    pub blocking_policy_violations: u32,
    /// 需审批（ApprovalRequired）告警数。
    pub approval_required_violations: u32,
    /// 隔离区损坏产物数量。
    pub quarantine_artifact_count: u32,
    /// 隔离区损坏产物总字节数。
    pub quarantine_total_bytes: u64,
    /// 按操作类型聚合的条目计数。
    pub op_kind_counts: BTreeMap<String, u32>,
    /// 按告警类别聚合的告警计数。
    pub alert_kind_counts: BTreeMap<String, u32>,
}

/// 多维确定性筛选器。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchFilter {
    /// 按补丁标识精确匹配。
    pub patch_id: Option<String>,
    /// 按任务标识精确匹配或前缀匹配（包含子串匹配优先按精确/包含）。
    pub quest_id_contains: Option<String>,
    /// 按阶段标识精确匹配。
    pub stage_id: Option<String>,
    /// 按目标标识精确匹配。
    pub objective_id: Option<String>,
    /// 按分支/转移标识精确匹配。
    pub transition_id: Option<String>,
    /// 按操作类型筛选。
    pub op_kind: Option<NarrativeQuestDeltaOpKindView>,
    /// 按任务保护级别筛选（匹配变更前或变更后）。
    pub protection_policy: Option<NarrativeQuestProtectionPolicyView>,
    /// 仅保留涉及受保护主线任务的条目。
    pub only_protected_mainline: bool,
    /// 仅保留涉及受保护里程碑阶段的条目。
    pub only_protected_milestone: bool,
    /// 仅保留未获审批的受保护变更条目。
    pub only_unapproved_protected: bool,
    /// 最低严重级别阈值。
    pub min_severity: Option<NarrativeQuestDeltaPatchSeverity>,
    /// 最低策略违规级别阈值。
    pub min_policy_violation: Option<NarrativeQuestPolicyViolationLevel>,
    /// 仅保留存在告警的快照。
    pub only_snapshots_with_alerts: bool,
    /// 变更条目排序方式。
    pub entry_sort_order: NarrativeQuestDeltaEntrySortOrder,
    /// 快照列表排序方式。
    pub snapshot_sort_order: NarrativeQuestDeltaPatchSortOrder,
}

/// 单条任务在跨版本间的结构化差异行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaEntryDiffRow {
    /// 任务唯一标识。
    pub quest_id: String,
    /// 差异类型（Added / Removed / Modified）。
    pub diff_kind: NarrativeQuestDeltaPatchDiffKindView,
    /// 基准版本操作类型（新增时为 `None`）。
    pub from_op: Option<NarrativeQuestDeltaOpKindView>,
    /// 目标版本操作类型（移除时为 `None`）。
    pub to_op: Option<NarrativeQuestDeltaOpKindView>,
    /// 基准版本严重级别。
    pub from_severity: Option<NarrativeQuestDeltaPatchSeverity>,
    /// 目标版本严重级别。
    pub to_severity: Option<NarrativeQuestDeltaPatchSeverity>,
    /// 基准版本策略违规级别。
    pub from_policy_violation: Option<NarrativeQuestPolicyViolationLevel>,
    /// 目标版本策略违规级别。
    pub to_policy_violation: Option<NarrativeQuestPolicyViolationLevel>,
    /// 风险跃迁分级。
    pub risk_transition: NarrativeQuestDeltaRiskTransitionKind,
    /// 差异摘要说明。
    pub detail: String,
}

/// 跨版本风险跃迁明细行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaRiskTransitionRow {
    /// 维度名称（如 `overall_health`、`protected_mainline`、`revision_monotonicity`、`quest:<id>`）。
    pub dimension: String,
    /// 风险跃迁分级。
    pub transition: NarrativeQuestDeltaRiskTransitionKind,
    /// 基准版本状态描述。
    pub from_state: String,
    /// 目标版本状态描述。
    pub to_state: String,
    /// 跃迁原因说明。
    pub reason: String,
}

/// 跨版本（或历史序列间）结构化差异报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchVersionDiff {
    /// 差异报告 Schema 版本。
    pub schema_version: u32,
    /// 基准版本补丁标识。
    pub from_patch_id: String,
    /// 基准版本逻辑序号。
    pub from_sequence: u64,
    /// 基准版本目标修订号。
    pub from_target_revision: u64,
    /// 基准版本 Schema 纪元。
    pub from_schema_version: u32,
    /// 目标版本补丁标识。
    pub to_patch_id: String,
    /// 目标版本逻辑序号。
    pub to_sequence: u64,
    /// 目标版本目标修订号。
    pub to_target_revision: u64,
    /// 目标版本 Schema 纪元。
    pub to_schema_version: u32,
    /// 综合风险跃迁分级。
    pub overall_risk_transition: NarrativeQuestDeltaRiskTransitionKind,
    /// 是否检测到修订号或 Schema 纪元回退。
    pub version_or_epoch_regressed: bool,
    /// 是否存在基线/前驱链断裂。
    pub chain_continuity_broken: bool,
    /// 严重度变化（有符号差值：目标阻断告警数 - 基准阻断告警数）。
    pub critical_alert_delta: i64,
    /// 告警总数变化。
    pub total_alert_delta: i64,
    /// 受保护条目变更数。
    pub protected_entry_delta: i64,
    /// 任务级差异明细列表。
    pub quest_diffs: Vec<NarrativeQuestDeltaEntryDiffRow>,
    /// 风险跃迁明细列表。
    pub risk_transitions: Vec<NarrativeQuestDeltaRiskTransitionRow>,
    /// 域分离 BLAKE3 防篡改摘要（十六进制）。
    pub diff_digest_blake3_hex: String,
}

impl NarrativeQuestDeltaPatchVersionDiff {
    /// 重算差异报告的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_digest_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_DIFF_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.from_patch_id);
        hash_u64(&mut hasher, self.from_sequence);
        hash_u64(&mut hasher, self.from_target_revision);
        hash_u32(&mut hasher, self.from_schema_version);
        hash_str(&mut hasher, &self.to_patch_id);
        hash_u64(&mut hasher, self.to_sequence);
        hash_u64(&mut hasher, self.to_target_revision);
        hash_u32(&mut hasher, self.to_schema_version);
        hash_str(&mut hasher, self.overall_risk_transition.as_str());
        hash_bool(&mut hasher, self.version_or_epoch_regressed);
        hash_bool(&mut hasher, self.chain_continuity_broken);
        hasher.update(&self.critical_alert_delta.to_le_bytes());
        hasher.update(&self.total_alert_delta.to_le_bytes());
        hasher.update(&self.protected_entry_delta.to_le_bytes());
        hash_u64(
            &mut hasher,
            u64::try_from(self.quest_diffs.len()).unwrap_or(u64::MAX),
        );
        for row in &self.quest_diffs {
            hash_str(&mut hasher, &row.quest_id);
            hash_str(&mut hasher, row.diff_kind.as_str());
            hash_opt_str(
                &mut hasher,
                row.from_op.map(NarrativeQuestDeltaOpKindView::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.to_op.map(NarrativeQuestDeltaOpKindView::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.from_severity
                    .map(NarrativeQuestDeltaPatchSeverity::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.to_severity
                    .map(NarrativeQuestDeltaPatchSeverity::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.from_policy_violation
                    .map(NarrativeQuestPolicyViolationLevel::as_str),
            );
            hash_opt_str(
                &mut hasher,
                row.to_policy_violation
                    .map(NarrativeQuestPolicyViolationLevel::as_str),
            );
            hash_str(&mut hasher, row.risk_transition.as_str());
            hash_str(&mut hasher, &row.detail);
        }
        hash_u64(
            &mut hasher,
            u64::try_from(self.risk_transitions.len()).unwrap_or(u64::MAX),
        );
        for rt in &self.risk_transitions {
            hash_str(&mut hasher, &rt.dimension);
            hash_str(&mut hasher, rt.transition.as_str());
            hash_str(&mut hasher, &rt.from_state);
            hash_str(&mut hasher, &rt.to_state);
            hash_str(&mut hasher, &rt.reason);
        }
        encode_hex_32(hasher.finalize().as_bytes())
    }

    /// 校验差异报告 Schema 版本与防篡改摘要。
    pub fn verify_integrity(&self) -> Result<(), InspectorError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Asset(format!(
                "不支持的叙事任务增量差异报告 Schema 版本：期望 {}，实际 {}",
                NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION, self.schema_version
            )));
        }
        let expected = self.compute_digest_blake3_hex();
        if self.diff_digest_blake3_hex != expected {
            return Err(InspectorError::Asset(format!(
                "叙事任务增量差异报告 BLAKE3 摘要校验失败：期望 {expected}，实际 {}",
                self.diff_digest_blake3_hex
            )));
        }
        Ok(())
    }

    /// 导出为规范 LF RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 导出为规范美化 JSON 文本。
    pub fn to_pretty_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_pretty_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范美化 JSON 文本。
    pub fn to_pretty_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded =
            serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 从规范 RON 文本反序列化并执行防篡改完整性校验。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            ron::from_str(&normalize_lf(raw)).map_err(|err| InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }

    /// 从 JSON 文本反序列化并执行防篡改完整性校验。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }
}

/// 零副作用应用与逆向回滚闭环预演结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaSimulationOutcome {
    /// 工作区标识。
    pub workspace_id: String,
    /// 基线修订号。
    pub base_revision: u64,
    /// 目标修订号。
    pub target_revision: u64,
    /// 预演前基线快照摘要。
    pub baseline_digest_blake3_hex: String,
    /// 补丁封装摘要。
    pub patch_digest_blake3_hex: String,
    /// 克隆基线应用补丁是否成功。
    pub apply_succeeded: bool,
    /// 应用是否为幂等空操作。
    pub idempotent_noop: bool,
    /// 逆向回滚是否成功。
    pub rollback_succeeded: bool,
    /// 回滚后快照摘要是否与原始基线完全一致。
    pub roundtrip_digest_matched: bool,
    /// 原始基线与补丁在预演前后是否保持零副作用不变。
    pub zero_side_effect_verified: bool,
    /// 应用后的快照摘要（成功时为 `Some`）。
    pub applied_snapshot_digest_hex: Option<String>,
    /// 回滚恢复后的快照摘要（成功时为 `Some`）。
    pub restored_snapshot_digest_hex: Option<String>,
    /// 回滚计划摘要（成功时为 `Some`）。
    pub rollback_digest_hex: Option<String>,
    /// 预检诊断总条数。
    pub diagnostic_count: u32,
    /// 预检错误条数。
    pub error_count: u32,
    /// 预检告警条数。
    pub warning_count: u32,
    /// 确定性排序的预检诊断码集合。
    pub diagnostic_codes: BTreeSet<String>,
    /// 失败原因说明（失败时为 `Some`）。
    pub failure_reason: Option<String>,
    /// 域分离 BLAKE3 防篡改摘要（十六进制）。
    pub simulation_digest_blake3_hex: String,
}

impl NarrativeQuestDeltaSimulationOutcome {
    /// 重算预演结果的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_digest_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_SIMULATION_DIGEST_DOMAIN);
        hash_str(&mut hasher, &self.workspace_id);
        hash_u64(&mut hasher, self.base_revision);
        hash_u64(&mut hasher, self.target_revision);
        hash_str(&mut hasher, &self.baseline_digest_blake3_hex);
        hash_str(&mut hasher, &self.patch_digest_blake3_hex);
        hash_bool(&mut hasher, self.apply_succeeded);
        hash_bool(&mut hasher, self.idempotent_noop);
        hash_bool(&mut hasher, self.rollback_succeeded);
        hash_bool(&mut hasher, self.roundtrip_digest_matched);
        hash_bool(&mut hasher, self.zero_side_effect_verified);
        hash_opt_str(&mut hasher, self.applied_snapshot_digest_hex.as_deref());
        hash_opt_str(&mut hasher, self.restored_snapshot_digest_hex.as_deref());
        hash_opt_str(&mut hasher, self.rollback_digest_hex.as_deref());
        hash_u32(&mut hasher, self.diagnostic_count);
        hash_u32(&mut hasher, self.error_count);
        hash_u32(&mut hasher, self.warning_count);
        hash_str_set(&mut hasher, &self.diagnostic_codes);
        hash_opt_str(&mut hasher, self.failure_reason.as_deref());
        encode_hex_32(hasher.finalize().as_bytes())
    }

    /// 校验预演结果防篡改摘要。
    pub fn verify_integrity(&self) -> Result<(), InspectorError> {
        let expected = self.compute_digest_blake3_hex();
        if self.simulation_digest_blake3_hex != expected {
            return Err(InspectorError::Asset(format!(
                "叙事任务增量预演结果 BLAKE3 摘要校验失败：期望 {expected}，实际 {}",
                self.simulation_digest_blake3_hex
            )));
        }
        Ok(())
    }
}

/// 在克隆基线快照上执行零副作用应用与逆向回滚闭环预演。
///
/// 该函数严格不修改传入的 `baseline` 与 `patch`，并在内部校验预演前后的摘要一致性，
/// 确保应用失败（如受保护主线/里程碑门禁阻断或摘要漂移）时仍返回结构化预演诊断结果。
#[must_use]
pub fn simulate_apply_and_rollback(
    baseline: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> NarrativeQuestDeltaSimulationOutcome {
    let baseline_before_hex = baseline.snapshot_digest_hex();
    let patch_before_hex = patch.patch_digest_hex();

    let preflight_report = diagnose_narrative_quest_delta_with_options(baseline, patch, options);
    let mut diagnostic_codes = BTreeSet::new();
    for diag in &preflight_report.diagnostics {
        diagnostic_codes.insert(diag.code.as_str().to_owned());
    }
    let diagnostic_count = u32::try_from(preflight_report.diagnostics.len()).unwrap_or(u32::MAX);
    let error_count = preflight_report.summary.error_count;
    let warning_count = preflight_report.summary.warning_count;

    let cloned_baseline = baseline.clone();
    let (
        apply_succeeded,
        idempotent_noop,
        rollback_succeeded,
        roundtrip_digest_matched,
        applied_snapshot_digest_hex,
        restored_snapshot_digest_hex,
        rollback_digest_hex,
        failure_reason,
    ) = match apply_narrative_quest_delta_cloned_with_options(&cloned_baseline, patch, options) {
        Ok(outcome) => {
            let applied_hex = outcome.applied_snapshot.snapshot_digest_hex();
            let rollback_hex = outcome.rollback_plan.rollback_digest_hex();
            match apply_narrative_quest_delta_rollback_cloned(
                &outcome.applied_snapshot,
                &outcome.rollback_plan,
            ) {
                Ok((restored, _verify_report)) => {
                    let restored_hex = restored.snapshot_digest_hex();
                    let matched = restored_hex == baseline_before_hex
                        && restored.snapshot_digest_blake3 == baseline.snapshot_digest_blake3;
                    let reason = if matched {
                        None
                    } else {
                        Some(format!(
                            "逆向回滚后基线摘要不一致：期望 {baseline_before_hex}，实际 {restored_hex}"
                        ))
                    };
                    (
                        true,
                        outcome.idempotent_noop,
                        true,
                        matched,
                        Some(applied_hex),
                        Some(restored_hex),
                        Some(rollback_hex),
                        reason,
                    )
                }
                Err(err) => (
                    true,
                    outcome.idempotent_noop,
                    false,
                    false,
                    Some(applied_hex),
                    None,
                    Some(rollback_hex),
                    Some(format!("逆向回滚失败：{err}")),
                ),
            }
        }
        Err(err) => (
            false,
            false,
            false,
            false,
            None,
            None,
            None,
            Some(format!("预演应用被阻断：{err}")),
        ),
    };

    let zero_side_effect_verified = baseline.snapshot_digest_hex() == baseline_before_hex
        && patch.patch_digest_hex() == patch_before_hex;

    let mut result = NarrativeQuestDeltaSimulationOutcome {
        workspace_id: baseline.workspace_id.clone(),
        base_revision: patch.base_revision,
        target_revision: patch.target_revision,
        baseline_digest_blake3_hex: baseline_before_hex,
        patch_digest_blake3_hex: patch_before_hex,
        apply_succeeded,
        idempotent_noop,
        rollback_succeeded,
        roundtrip_digest_matched,
        zero_side_effect_verified,
        applied_snapshot_digest_hex,
        restored_snapshot_digest_hex,
        rollback_digest_hex,
        diagnostic_count,
        error_count,
        warning_count,
        diagnostic_codes,
        failure_reason,
        simulation_digest_blake3_hex: String::new(),
    };
    result.simulation_digest_blake3_hex = result.compute_digest_blake3_hex();
    result
}

/// 独立校验报告（用于 CI 审计归档、自动化发布门禁与防篡改传递）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaValidationReport {
    /// 报告 Schema 版本号。
    pub schema_version: u32,
    /// 关联面板快照摘要。
    pub panel_digest_blake3_hex: String,
    /// 校验是否通过（无 Critical 告警且无 Blocking 策略违规）。
    pub passed: bool,
    /// 综合健康状态。
    pub health_status: NarrativeQuestDeltaPatchHealthStatus,
    /// 最高严重级别。
    pub highest_severity: NarrativeQuestDeltaPatchSeverity,
    /// 最高策略违规级别。
    pub highest_policy_violation: NarrativeQuestPolicyViolationLevel,
    /// 活跃补丁标识（若有）。
    pub active_patch_id: Option<String>,
    /// 阻断告警数量。
    pub critical_alert_count: u32,
    /// 警告数量。
    pub warning_alert_count: u32,
    /// 需审批受保护违规数。
    pub approval_required_count: u32,
    /// 隔离区损坏产物数。
    pub quarantine_artifact_count: u32,
    /// 告警明细（确定性排序）。
    pub alerts: Vec<NarrativeQuestDeltaPatchAlert>,
    /// 一键可读诊断摘要文本。
    pub one_click_summary: String,
    /// 域分离 BLAKE3 防篡改摘要（十六进制）。
    pub report_digest_blake3_hex: String,
}

impl NarrativeQuestDeltaValidationReport {
    /// 重算校验报告的域分离 BLAKE3 摘要。
    #[must_use]
    pub fn compute_digest_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_REPORT_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_str(&mut hasher, &self.panel_digest_blake3_hex);
        hash_bool(&mut hasher, self.passed);
        hash_str(&mut hasher, self.health_status.as_str());
        hash_str(&mut hasher, self.highest_severity.as_str());
        hash_str(&mut hasher, self.highest_policy_violation.as_str());
        hash_opt_str(&mut hasher, self.active_patch_id.as_deref());
        hash_u32(&mut hasher, self.critical_alert_count);
        hash_u32(&mut hasher, self.warning_alert_count);
        hash_u32(&mut hasher, self.approval_required_count);
        hash_u32(&mut hasher, self.quarantine_artifact_count);
        hash_u64(
            &mut hasher,
            u64::try_from(self.alerts.len()).unwrap_or(u64::MAX),
        );
        for alert in &self.alerts {
            hash_alert(&mut hasher, alert);
        }
        hash_str(&mut hasher, &self.one_click_summary);
        encode_hex_32(hasher.finalize().as_bytes())
    }

    /// 校验独立校验报告 Schema 版本与防篡改摘要。
    pub fn verify_integrity(&self) -> Result<(), InspectorError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Asset(format!(
                "不支持的叙事任务增量校验报告 Schema 版本：期望 {}，实际 {}",
                NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION, self.schema_version
            )));
        }
        let expected = self.compute_digest_blake3_hex();
        if self.report_digest_blake3_hex != expected {
            return Err(InspectorError::Asset(format!(
                "叙事任务增量校验报告 BLAKE3 摘要校验失败：期望 {expected}，实际 {}",
                self.report_digest_blake3_hex
            )));
        }
        Ok(())
    }

    /// 导出为规范 LF RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 导出为规范美化 JSON 文本。
    pub fn to_pretty_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_pretty_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范美化 JSON 文本。
    pub fn to_pretty_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded =
            serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 导出为紧凑确定性 JSON 文本。
    pub fn to_compact_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_compact_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为紧凑确定性 JSON 文本。
    pub fn to_compact_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded = serde_json::to_string(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
        out.push_str(&encoded);
        Ok(())
    }

    /// 从规范 RON 文本反序列化并校验防篡改摘要。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            ron::from_str(&normalize_lf(raw)).map_err(|err| InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }

    /// 从 JSON 文本反序列化并校验防篡改摘要。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }
}

/// 叙事任务增量补丁无头检查面板完整确定性快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrativeQuestDeltaPatchPanelSnapshot {
    /// 面板快照 Schema 版本号。
    pub schema_version: u32,
    /// 汇总统计。
    pub summary: NarrativeQuestDeltaPatchSummary,
    /// 补丁快照视图列表（按逻辑序号升序稳定排列）。
    pub snapshots: Vec<NarrativeQuestDeltaPatchSnapshotRow>,
    /// 任务增量变更条目列表（确定性排序）。
    pub entries: Vec<NarrativeQuestDeltaEntryRow>,
    /// 审计发现列表（确定性排序）。
    pub audit_findings: Vec<NarrativeQuestAuditFindingRow>,
    /// 安全与叙事完整性告警列表（确定性排序）。
    pub alerts: Vec<NarrativeQuestDeltaPatchAlert>,
    /// SafeRecover 恢复摘要（若有）。
    pub recovery: Option<NarrativeQuestDeltaRecoveryRow>,
    /// 隔离区损坏产物列表（按文件名确定性排序）。
    pub quarantine_records: Vec<NarrativeQuestDeltaQuarantineRow>,
    /// 域分离 BLAKE3 防篡改指纹（十六进制）。
    pub panel_digest_blake3_hex: String,
}

impl NarrativeQuestDeltaPatchPanelSnapshot {
    /// 重算面板快照的域分离 BLAKE3 防篡改摘要。
    #[must_use]
    pub fn compute_digest_blake3_hex(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(NARRATIVE_QUEST_DELTA_PATCH_PANEL_DIGEST_DOMAIN);
        hash_u32(&mut hasher, self.schema_version);
        hash_summary(&mut hasher, &self.summary);
        hash_u64(
            &mut hasher,
            u64::try_from(self.snapshots.len()).unwrap_or(u64::MAX),
        );
        for row in &self.snapshots {
            hash_snapshot_row(&mut hasher, row);
        }
        hash_u64(
            &mut hasher,
            u64::try_from(self.entries.len()).unwrap_or(u64::MAX),
        );
        for row in &self.entries {
            hash_entry_row(&mut hasher, row);
        }
        hash_u64(
            &mut hasher,
            u64::try_from(self.audit_findings.len()).unwrap_or(u64::MAX),
        );
        for row in &self.audit_findings {
            hash_audit_finding_row(&mut hasher, row);
        }
        hash_u64(
            &mut hasher,
            u64::try_from(self.alerts.len()).unwrap_or(u64::MAX),
        );
        for alert in &self.alerts {
            hash_alert(&mut hasher, alert);
        }
        match &self.recovery {
            Some(rec) => {
                hasher.update(&[1]);
                hash_str(&mut hasher, rec.source.as_str());
                hash_str(&mut hasher, rec.severity.as_str());
                hash_u64(&mut hasher, rec.cleaned_temp_files);
                hash_u64(&mut hasher, rec.quarantined_file_count);
                hash_u64(&mut hasher, rec.pruned_quarantine_files);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        hash_u64(
            &mut hasher,
            u64::try_from(self.quarantine_records.len()).unwrap_or(u64::MAX),
        );
        for q in &self.quarantine_records {
            hash_str(&mut hasher, &q.file_name);
            hash_u64(&mut hasher, q.byte_len);
        }
        encode_hex_32(hasher.finalize().as_bytes())
    }

    /// 校验面板快照 Schema 版本与防篡改摘要。
    pub fn verify_integrity(&self) -> Result<(), InspectorError> {
        if self.schema_version != NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION {
            return Err(InspectorError::Asset(format!(
                "不支持的叙事任务增量检查面板 Schema 版本：期望 {}，实际 {}",
                NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION, self.schema_version
            )));
        }
        let expected = self.compute_digest_blake3_hex();
        if self.panel_digest_blake3_hex != expected {
            return Err(InspectorError::Asset(format!(
                "叙事任务增量检查面板 BLAKE3 摘要校验失败：期望 {expected}，实际 {}",
                self.panel_digest_blake3_hex
            )));
        }
        Ok(())
    }

    /// 导出为规范 LF RON 文本。
    pub fn to_canonical_ron(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_canonical_ron_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范 LF RON 文本。
    pub fn to_canonical_ron_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded = ron::ser::to_string_pretty(self, canonical_ron_config()).map_err(|err| {
            InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            }
        })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 导出为规范美化 JSON 文本。
    pub fn to_pretty_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_pretty_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为规范美化 JSON 文本。
    pub fn to_pretty_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded =
            serde_json::to_string_pretty(self).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        out.push_str(&normalize_lf(&encoded));
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(())
    }

    /// 导出为紧凑确定性 JSON 文本。
    pub fn to_compact_json(&self) -> Result<String, InspectorError> {
        let mut out = String::new();
        self.to_compact_json_into(&mut out)?;
        Ok(out)
    }

    /// 复用缓冲区导出为紧凑确定性 JSON 文本。
    pub fn to_compact_json_into(&self, out: &mut String) -> Result<(), InspectorError> {
        out.clear();
        let encoded = serde_json::to_string(self).map_err(|err| InspectorError::Serialization {
            format: "json",
            message: err.to_string(),
        })?;
        out.push_str(&encoded);
        Ok(())
    }

    /// 从规范 RON 文本反序列化并校验防篡改指纹。
    pub fn from_ron_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            ron::from_str(&normalize_lf(raw)).map_err(|err| InspectorError::Serialization {
                format: "ron",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }

    /// 从 JSON 文本反序列化并校验防篡改指纹。
    pub fn from_json_str(raw: &str) -> Result<Self, InspectorError> {
        let parsed: Self =
            serde_json::from_str(raw).map_err(|err| InspectorError::Serialization {
                format: "json",
                message: err.to_string(),
            })?;
        parsed.verify_integrity()?;
        Ok(parsed)
    }
}

/// 叙事任务增量补丁无头检查面板。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NarrativeQuestDeltaPatchPanel {
    snapshot: NarrativeQuestDeltaPatchPanelSnapshot,
}

impl NarrativeQuestDeltaPatchPanel {
    /// 从通用确定性输入构建无头检查面板。
    #[must_use]
    pub fn from_input(input: &NarrativeQuestDeltaPatchPanelInput) -> Self {
        let expected_schema = input
            .expected_schema_version
            .unwrap_or(NARRATIVE_QUEST_DELTA_SCHEMA_VERSION);

        // 按 (sequence, patch_id) 合并活跃与历史快照，确保排列不变性。
        let mut merged_by_key: BTreeMap<
            (u64, String),
            (bool, &NarrativeQuestDeltaPatchSnapshotInput),
        > = BTreeMap::new();
        for hist in &input.history_snapshots {
            merged_by_key.insert((hist.sequence, hist.patch_id.clone()), (false, hist));
        }
        if let Some(active) = &input.active_snapshot {
            merged_by_key.insert((active.sequence, active.patch_id.clone()), (true, active));
        }

        let mut snapshots = Vec::with_capacity(merged_by_key.len());
        let mut entries = Vec::new();
        let mut audit_findings = Vec::new();
        let mut alerts = Vec::new();

        let mut prev_seq_and_rev: Option<(u64, u64, u32, String, String)> = None;

        for ((_seq, _id), (is_active, snap)) in &merged_by_key {
            let mut snap_alerts = Vec::new();

            // 1. Schema 纪元校验
            if snap.schema_version < expected_schema || snap.schema_version != expected_schema {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::SchemaEpochRegression,
                    Some(&snap.patch_id),
                    None,
                    format!(
                        "补丁 `{}` Schema 纪元异常：期望 {}，实际 {}",
                        snap.patch_id, expected_schema, snap.schema_version
                    ),
                ));
            }

            // 2. 工作区校验
            if let Some(expected_ws) = &input.expected_workspace_id
                && snap.workspace_id != *expected_ws
            {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift,
                    Some(&snap.patch_id),
                    Some(&snap.workspace_id),
                    format!(
                        "工作区标识漂移：期望 `{expected_ws}`，实际 `{}`",
                        snap.workspace_id
                    ),
                ));
            }

            // 3. 活跃快照基线摘要漂移检测
            if *is_active
                && let Some(expected_base) = &input.expected_baseline_digest_hex
                && snap.base_snapshot_blake3_hex != *expected_base
            {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift,
                    Some(&snap.patch_id),
                    Some(&snap.base_snapshot_blake3_hex),
                    format!(
                        "活跃补丁 `{}` 基线摘要漂移：期望 {expected_base}，实际 {}",
                        snap.patch_id, snap.base_snapshot_blake3_hex
                    ),
                ));
            }

            // 4. 修订号单调性与历史序列演进检测
            if snap.target_revision < snap.base_revision || snap.base_revision == 0 {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::RevisionRegression,
                    Some(&snap.patch_id),
                    None,
                    format!(
                        "补丁 `{}` 修订号非法或回退：base_revision={}，target_revision={}",
                        snap.patch_id, snap.base_revision, snap.target_revision
                    ),
                ));
            }
            if let Some((prev_seq, prev_target_rev, prev_schema, prev_patch_id, prev_content_hex)) =
                &prev_seq_and_rev
            {
                if snap.target_revision < *prev_target_rev {
                    snap_alerts.push(make_alert(
                        NarrativeQuestDeltaPatchAlertKind::RevisionRegression,
                        Some(&snap.patch_id),
                        Some(prev_patch_id),
                        format!(
                            "序列 #{} (`{}`) 目标修订号 {} 回退低于前驱序列 #{} (`{}`) 的 {}",
                            snap.sequence,
                            snap.patch_id,
                            snap.target_revision,
                            prev_seq,
                            prev_patch_id,
                            prev_target_rev
                        ),
                    ));
                }
                if snap.schema_version < *prev_schema {
                    snap_alerts.push(make_alert(
                        NarrativeQuestDeltaPatchAlertKind::SchemaEpochRegression,
                        Some(&snap.patch_id),
                        Some(prev_patch_id),
                        format!(
                            "序列 #{} (`{}`) Schema 纪元 {} 回退低于前驱序列 #{} 的 {}",
                            snap.sequence,
                            snap.patch_id,
                            snap.schema_version,
                            prev_seq,
                            prev_schema
                        ),
                    ));
                }
                if let Some(declared_prev) = &snap.previous_snapshot_blake3_hex
                    && declared_prev != prev_content_hex
                {
                    snap_alerts.push(make_alert(
                        NarrativeQuestDeltaPatchAlertKind::BaselineDigestDrift,
                        Some(&snap.patch_id),
                        Some(prev_patch_id),
                        format!(
                            "序列 #{} (`{}`) 前驱摘要链断裂：声明 {}，前驱实际 {}",
                            snap.sequence, snap.patch_id, declared_prev, prev_content_hex
                        ),
                    ));
                }
            }

            // 5. 载荷与内容防篡改摘要校验
            if let Some(computed_payload) = &snap.computed_payload_blake3_hex
                && *computed_payload != snap.declared_payload_blake3_hex
            {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::PayloadDigestTampered,
                    Some(&snap.patch_id),
                    None,
                    format!(
                        "补丁 `{}` 载荷 BLAKE3 摘要篡改：声明 {}，重算 {}",
                        snap.patch_id, snap.declared_payload_blake3_hex, computed_payload
                    ),
                ));
            }
            if let Some(computed_content) = &snap.computed_content_blake3_hex
                && *computed_content != snap.declared_content_blake3_hex
            {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::ContentDigestTampered,
                    Some(&snap.patch_id),
                    None,
                    format!(
                        "补丁 `{}` 封装内容 BLAKE3 摘要篡改：声明 {}，重算 {}",
                        snap.patch_id, snap.declared_content_blake3_hex, computed_content
                    ),
                ));
            }

            // 6. 回滚就绪度检查
            if snap.rollback_readiness == NarrativeQuestDeltaRollbackReadiness::Unavailable {
                snap_alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::RollbackReadinessDegraded,
                    Some(&snap.patch_id),
                    None,
                    format!("补丁 `{}` 回滚计划不可用或校验失败", snap.patch_id),
                ));
            }

            // 7. 逐条任务增量变更检查（按 quest_id 确定性排序）
            let mut sorted_quest_entries: Vec<&NarrativeQuestDeltaEntryInput> =
                snap.quest_entries.iter().collect();
            sorted_quest_entries.sort_by(|a, b| a.quest_id.cmp(&b.quest_id));

            let mut added_quests = 0_u32;
            let mut updated_quests = 0_u32;
            let mut removed_quests = 0_u32;
            let mut protected_quest_mutations = 0_u32;

            for entry in sorted_quest_entries {
                match entry.op {
                    NarrativeQuestDeltaOpKindView::Add => {
                        added_quests = added_quests.saturating_add(1);
                    }
                    NarrativeQuestDeltaOpKindView::Update => {
                        updated_quests = updated_quests.saturating_add(1);
                    }
                    NarrativeQuestDeltaOpKindView::Remove => {
                        removed_quests = removed_quests.saturating_add(1);
                    }
                }

                let mut stage_ids = BTreeSet::new();
                let mut objective_ids = BTreeSet::new();
                let mut transition_ids = BTreeSet::new();
                let mut dangling_target_stage_ids = BTreeSet::new();
                let mut touches_protected_milestone = !entry.removed_protected_stage_ids.is_empty();
                let mut mutated_protected_milestone = !entry.removed_protected_stage_ids.is_empty();
                let mut illegal_terminal_regression = false;

                for st in &entry.stages {
                    stage_ids.insert(st.stage_id.clone());
                    for obj in &st.objective_ids {
                        objective_ids.insert(obj.clone());
                    }
                    for tr in &st.transition_ids {
                        transition_ids.insert(tr.clone());
                    }
                    for dt in &st.dangling_target_stage_ids {
                        dangling_target_stage_ids.insert(dt.clone());
                    }
                    if st.protected_milestone {
                        touches_protected_milestone = true;
                    }
                    if st.protected_milestone_mutated {
                        mutated_protected_milestone = true;
                    }
                    if let (Some(before_k), Some(after_k)) = (st.before_kind, st.after_kind)
                        && before_k.is_terminal()
                        && !after_k.is_terminal()
                    {
                        illegal_terminal_regression = true;
                    }
                }

                let protection_downgraded = match (entry.before_protection, entry.after_protection)
                {
                    (Some(before_p), Some(after_p)) => {
                        after_p.strictness_rank() < before_p.strictness_rank()
                    }
                    _ => false,
                };
                let has_illegal_state_regression =
                    illegal_terminal_regression || protection_downgraded;
                let has_dangling_reference = !entry.dangling_prerequisite_quest_ids.is_empty()
                    || !dangling_target_stage_ids.is_empty();

                let is_protected_quest = entry.protected_mainline
                    || entry
                        .before_protection
                        .is_some_and(NarrativeQuestProtectionPolicyView::is_protected)
                    || entry
                        .after_protection
                        .is_some_and(NarrativeQuestProtectionPolicyView::is_protected);
                if is_protected_quest || touches_protected_milestone {
                    protected_quest_mutations = protected_quest_mutations.saturating_add(1);
                }

                let mut entry_severity = NarrativeQuestDeltaPatchSeverity::Info;
                let mut entry_policy = NarrativeQuestPolicyViolationLevel::None;

                // 受保护主线任务未授权变更/移除门禁
                if is_protected_quest
                    && !entry.approved
                    && matches!(
                        entry.op,
                        NarrativeQuestDeltaOpKindView::Update
                            | NarrativeQuestDeltaOpKindView::Remove
                    )
                {
                    let alert = make_alert(
                        NarrativeQuestDeltaPatchAlertKind::ProtectedMainlineMutationDenied,
                        Some(&snap.patch_id),
                        Some(&entry.quest_id),
                        format!(
                            "受保护主线/锁定任务 `{}` 执行未授权 `{}` 操作",
                            entry.quest_id,
                            entry.op.as_str()
                        ),
                    );
                    entry_severity = entry_severity.max(alert.severity);
                    entry_policy = entry_policy.max(alert.policy_violation);
                    snap_alerts.push(alert);
                }

                // 受保护里程碑未授权变更/移除门禁
                if mutated_protected_milestone && !entry.approved {
                    let alert = make_alert(
                        NarrativeQuestDeltaPatchAlertKind::ProtectedMilestoneMutationDenied,
                        Some(&snap.patch_id),
                        Some(&entry.quest_id),
                        format!(
                            "任务 `{}` 存在未授权的受保护里程碑阶段移除或降级（共 {} 个阶段）",
                            entry.quest_id,
                            entry.removed_protected_stage_ids.len().max(1)
                        ),
                    );
                    entry_severity = entry_severity.max(alert.severity);
                    entry_policy = entry_policy.max(alert.policy_violation);
                    snap_alerts.push(alert);
                }

                // 悬空引用门禁
                if has_dangling_reference {
                    let alert = make_alert(
                        NarrativeQuestDeltaPatchAlertKind::DanglingPrerequisiteOrStageRef,
                        Some(&snap.patch_id),
                        Some(&entry.quest_id),
                        format!(
                            "任务 `{}` 存在悬空前置任务（{} 个）或悬空阶段转移（{} 个）引用",
                            entry.quest_id,
                            entry.dangling_prerequisite_quest_ids.len(),
                            dangling_target_stage_ids.len()
                        ),
                    );
                    entry_severity = entry_severity.max(alert.severity);
                    entry_policy = entry_policy.max(alert.policy_violation);
                    snap_alerts.push(alert);
                }

                // 图拓扑不变量门禁
                if entry.has_topology_violation {
                    let alert = make_alert(
                        NarrativeQuestDeltaPatchAlertKind::QuestGraphTopologyViolation,
                        Some(&snap.patch_id),
                        Some(&entry.quest_id),
                        format!(
                            "任务 `{}` 违反图拓扑不变量（不可达阶段、死胡同、无出口环或矛盾标记）",
                            entry.quest_id
                        ),
                    );
                    entry_severity = entry_severity.max(alert.severity);
                    entry_policy = entry_policy.max(alert.policy_violation);
                    snap_alerts.push(alert);
                }

                // 非法任务状态回退门禁（终态回退非终态或保护降级）
                if has_illegal_state_regression && !entry.approved {
                    let alert = make_alert(
                        NarrativeQuestDeltaPatchAlertKind::IllegalQuestStateRegression,
                        Some(&snap.patch_id),
                        Some(&entry.quest_id),
                        format!(
                            "任务 `{}` 检测到非法状态回退（终态退回非终态或保护策略降级）",
                            entry.quest_id
                        ),
                    );
                    entry_severity = entry_severity.max(alert.severity);
                    entry_policy = entry_policy.max(alert.policy_violation);
                    snap_alerts.push(alert);
                }

                entries.push(NarrativeQuestDeltaEntryRow {
                    patch_id: snap.patch_id.clone(),
                    sequence: snap.sequence,
                    quest_id: entry.quest_id.clone(),
                    op: entry.op,
                    before_protection: entry.before_protection,
                    after_protection: entry.after_protection,
                    protected_mainline: is_protected_quest,
                    touches_protected_milestone,
                    approved: entry.approved,
                    has_illegal_state_regression,
                    has_dangling_reference,
                    has_topology_violation: entry.has_topology_violation,
                    before_stage_count: entry.before_stage_count,
                    after_stage_count: entry.after_stage_count,
                    stage_ids,
                    objective_ids,
                    transition_ids,
                    removed_protected_stage_ids: entry.removed_protected_stage_ids.clone(),
                    dangling_prerequisite_quest_ids: entry.dangling_prerequisite_quest_ids.clone(),
                    dangling_target_stage_ids,
                    severity: entry_severity,
                    policy_violation: entry_policy,
                });
            }

            // 8. 受保护主线策略集合变更检查
            let mut sorted_policy_deltas: Vec<&NarrativeQuestProtectedPolicyDeltaInput> =
                snap.protected_policy_deltas.iter().collect();
            sorted_policy_deltas.sort_by(|a, b| a.quest_id.cmp(&b.quest_id));
            for pol in &sorted_policy_deltas {
                if !pol.approved {
                    snap_alerts.push(make_alert(
                        NarrativeQuestDeltaPatchAlertKind::ProtectedMainlinePolicyMutationDenied,
                        Some(&snap.patch_id),
                        Some(&pol.quest_id),
                        format!(
                            "受保护主线策略集合对任务 `{}` 执行未授权 `{}` 操作",
                            pol.quest_id,
                            pol.op.as_str()
                        ),
                    ));
                }
            }

            // 9. 审计发现归档与告警映射
            for finding in &snap.audit_findings {
                audit_findings.push(NarrativeQuestAuditFindingRow {
                    patch_id: snap.patch_id.clone(),
                    sequence: snap.sequence,
                    code: finding.code.clone(),
                    severity: finding.severity,
                    policy_violation: finding.policy_violation,
                    target_key: finding.target_key.clone(),
                    message: finding.message.clone(),
                });
                match finding.severity {
                    NarrativeQuestDeltaPatchSeverity::Critical => {
                        snap_alerts.push(NarrativeQuestDeltaPatchAlert {
                            kind: NarrativeQuestDeltaPatchAlertKind::AuditFindingBlocking,
                            severity: NarrativeQuestDeltaPatchSeverity::Critical,
                            policy_violation: finding
                                .policy_violation
                                .max(NarrativeQuestPolicyViolationLevel::Blocking),
                            patch_id: Some(snap.patch_id.clone()),
                            target_key: finding.target_key.clone(),
                            message: format!("[{}] {}", finding.code, finding.message),
                        });
                    }
                    NarrativeQuestDeltaPatchSeverity::Warning => {
                        snap_alerts.push(NarrativeQuestDeltaPatchAlert {
                            kind: NarrativeQuestDeltaPatchAlertKind::AuditFindingWarning,
                            severity: NarrativeQuestDeltaPatchSeverity::Warning,
                            policy_violation: finding
                                .policy_violation
                                .max(NarrativeQuestPolicyViolationLevel::Advisory),
                            patch_id: Some(snap.patch_id.clone()),
                            target_key: finding.target_key.clone(),
                            message: format!("[{}] {}", finding.code, finding.message),
                        });
                    }
                    NarrativeQuestDeltaPatchSeverity::Info => {}
                }
            }

            let snap_critical_count = u32::try_from(
                snap_alerts
                    .iter()
                    .filter(|a| a.severity == NarrativeQuestDeltaPatchSeverity::Critical)
                    .count(),
            )
            .unwrap_or(u32::MAX);
            let snap_severity = snap_alerts
                .iter()
                .map(|a| a.severity)
                .max()
                .unwrap_or_else(|| classify_narrative_quest_audit_severity(snap.audit_status));
            let snap_policy = snap_alerts
                .iter()
                .map(|a| a.policy_violation)
                .max()
                .unwrap_or(NarrativeQuestPolicyViolationLevel::None);

            snapshots.push(NarrativeQuestDeltaPatchSnapshotRow {
                patch_id: snap.patch_id.clone(),
                sequence: snap.sequence,
                is_active: *is_active,
                schema_version: snap.schema_version,
                workspace_id: snap.workspace_id.clone(),
                base_revision: snap.base_revision,
                target_revision: snap.target_revision,
                base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
                target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
                previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
                payload_blake3_hex: snap.declared_payload_blake3_hex.clone(),
                content_blake3_hex: snap.declared_content_blake3_hex.clone(),
                author: snap.author.clone(),
                reason: snap.reason.clone(),
                audit_status: snap.audit_status,
                rollback_readiness: snap.rollback_readiness,
                severity: snap_severity,
                policy_violation: snap_policy,
                added_quests,
                updated_quests,
                removed_quests,
                protected_policy_changes: u32::try_from(sorted_policy_deltas.len())
                    .unwrap_or(u32::MAX),
                protected_quest_mutations,
                alert_count: u32::try_from(snap_alerts.len()).unwrap_or(u32::MAX),
                critical_alert_count: snap_critical_count,
            });

            alerts.extend(snap_alerts);

            prev_seq_and_rev = Some((
                snap.sequence,
                snap.target_revision,
                snap.schema_version,
                snap.patch_id.clone(),
                snap.declared_content_blake3_hex.clone(),
            ));
        }

        // 10. SafeRecover 与损坏隔离产物检测
        let recovery = input.recovery.as_ref().map(|rec| {
            let sev = classify_narrative_quest_recovery_severity(rec.source);
            if matches!(
                rec.source,
                NarrativeQuestDeltaRecoverySourceView::Backup
                    | NarrativeQuestDeltaRecoverySourceView::History
            ) {
                alerts.push(make_alert(
                    NarrativeQuestDeltaPatchAlertKind::SafeRecoverFallbackActive,
                    None,
                    None,
                    format!(
                        "SafeRecover 降级恢复生效（来源：{}，清理临时文件 {} 个，本次隔离 {} 个）",
                        rec.source.as_str(),
                        rec.cleaned_temp_files,
                        rec.quarantined_file_count
                    ),
                ));
            }
            NarrativeQuestDeltaRecoveryRow {
                source: rec.source,
                severity: sev,
                cleaned_temp_files: rec.cleaned_temp_files,
                quarantined_file_count: rec.quarantined_file_count,
                pruned_quarantine_files: rec.pruned_quarantine_files,
            }
        });

        let mut quarantine_records: Vec<NarrativeQuestDeltaQuarantineRow> = input
            .quarantine_records
            .iter()
            .map(|q| NarrativeQuestDeltaQuarantineRow {
                file_name: q.file_name.clone(),
                byte_len: q.byte_len,
            })
            .collect();
        quarantine_records.sort_by(|a, b| {
            a.file_name
                .cmp(&b.file_name)
                .then_with(|| a.byte_len.cmp(&b.byte_len))
        });

        for q in &quarantine_records {
            alerts.push(make_alert(
                NarrativeQuestDeltaPatchAlertKind::QuarantinedCorruptArtifact,
                None,
                Some(&q.file_name),
                format!(
                    "检测到 SafeRecover 隔离区损坏产物 `{}`（{} 字节）",
                    q.file_name, q.byte_len
                ),
            ));
        }

        // 确定性排序所有表
        entries.sort_by(|a, b| {
            a.sequence
                .cmp(&b.sequence)
                .then_with(|| a.patch_id.cmp(&b.patch_id))
                .then_with(|| a.quest_id.cmp(&b.quest_id))
        });
        audit_findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.sequence.cmp(&b.sequence))
                .then_with(|| a.code.cmp(&b.code))
                .then_with(|| a.target_key.cmp(&b.target_key))
                .then_with(|| a.message.cmp(&b.message))
        });
        alerts.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.policy_violation.cmp(&a.policy_violation))
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.patch_id.cmp(&b.patch_id))
                .then_with(|| a.target_key.cmp(&b.target_key))
                .then_with(|| a.message.cmp(&b.message))
        });

        let summary = build_summary(&snapshots, &entries, &alerts, &quarantine_records);

        let mut panel_snapshot = NarrativeQuestDeltaPatchPanelSnapshot {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            summary,
            snapshots,
            entries,
            audit_findings,
            alerts,
            recovery,
            quarantine_records,
            panel_digest_blake3_hex: String::new(),
        };
        panel_snapshot.panel_digest_blake3_hex = panel_snapshot.compute_digest_blake3_hex();
        Self {
            snapshot: panel_snapshot,
        }
    }

    /// 直接从 `unbound_engine_assets::narrative_quest_delta_patch` 构造只读检查面板。
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn from_assets_patch(
        patch_id: impl Into<String>,
        sequence: u64,
        author: impl Into<String>,
        reason: impl Into<String>,
        baseline: &NarrativeQuestSetSnapshot,
        patch: &NarrativeQuestDeltaPatch,
        rollback_plan: Option<&NarrativeQuestDeltaRollbackPlan>,
        options: &NarrativeQuestDeltaPreflightOptions,
    ) -> Self {
        let diag_report = diagnose_narrative_quest_delta_with_options(baseline, patch, options);
        let mut scratch = Vec::new();
        let computed_payload =
            encode_hex_32(&patch.compute_payload_digest_blake3_into(&mut scratch));
        let computed_content = encode_hex_32(&patch.compute_patch_digest_blake3_into(&mut scratch));

        let mut quest_entries = Vec::with_capacity(patch.quest_deltas.len());
        let mut sorted_deltas: Vec<_> = patch.quest_deltas.iter().collect();
        sorted_deltas.sort_by(|a, b| a.quest_id.cmp(&b.quest_id));

        for delta in sorted_deltas {
            let (op_kind, before_q, after_q) = match &delta.op {
                NarrativeQuestGraphDeltaOp::Add { after } => (
                    NarrativeQuestDeltaOpKindView::Add,
                    None,
                    Some(after.as_ref()),
                ),
                NarrativeQuestGraphDeltaOp::Update { before, after } => (
                    NarrativeQuestDeltaOpKindView::Update,
                    Some(before.as_ref()),
                    Some(after.as_ref()),
                ),
                NarrativeQuestGraphDeltaOp::Remove { before } => (
                    NarrativeQuestDeltaOpKindView::Remove,
                    Some(before.as_ref()),
                    None,
                ),
            };

            let before_protection =
                before_q.map(|q| NarrativeQuestProtectionPolicyView::from(q.protection));
            let after_protection =
                after_q.map(|q| NarrativeQuestProtectionPolicyView::from(q.protection));
            let protected_mainline = baseline
                .protected_mainline_quest_ids
                .contains(&delta.quest_id)
                || before_protection.is_some_and(NarrativeQuestProtectionPolicyView::is_protected)
                || after_protection.is_some_and(NarrativeQuestProtectionPolicyView::is_protected);

            let removed_protected_stage_ids =
                compute_removed_protected_stages_assets(before_q, after_q);
            let approved = is_quest_approved_in_options(
                &delta.quest_id,
                &removed_protected_stage_ids,
                options,
            );

            let dangling_prerequisite_quest_ids =
                collect_dangling_prereqs_assets(baseline, patch, after_q);
            let has_topology_violation = diag_report.diagnostics.iter().any(|d| {
                d.target_key.as_deref().is_some_and(|tk| {
                    tk == delta.quest_id.as_str()
                        || tk.starts_with(&format!("{}::", delta.quest_id))
                }) && matches!(
                    d.code,
                    NarrativeQuestDeltaDiagnosticCode::MissingEntryStage
                        | NarrativeQuestDeltaDiagnosticCode::UnreachableStage
                        | NarrativeQuestDeltaDiagnosticCode::NonTerminalDeadEnd
                        | NarrativeQuestDeltaDiagnosticCode::NoExitStronglyConnectedCycle
                        | NarrativeQuestDeltaDiagnosticCode::ContradictoryFlagCondition
                )
            });

            let stages = build_stage_inputs_assets(before_q, after_q, &removed_protected_stage_ids);

            quest_entries.push(NarrativeQuestDeltaEntryInput {
                quest_id: delta.quest_id.clone(),
                op: op_kind,
                before_protection,
                after_protection,
                protected_mainline,
                approved,
                removed_protected_stage_ids,
                dangling_prerequisite_quest_ids,
                has_topology_violation,
                stages,
                before_stage_count: before_q
                    .map_or(0, |q| u32::try_from(q.stages.len()).unwrap_or(u32::MAX)),
                after_stage_count: after_q
                    .map_or(0, |q| u32::try_from(q.stages.len()).unwrap_or(u32::MAX)),
            });
        }

        let protected_policy_deltas = patch
            .protected_mainline_quest_deltas
            .iter()
            .map(|d| NarrativeQuestProtectedPolicyDeltaInput {
                quest_id: d.quest_id.clone(),
                op: NarrativeQuestProtectedDeltaOpView::from(d.op),
                approved: options.allow_protected_mainline_policy_change,
            })
            .collect();

        let audit_findings = diag_report
            .diagnostics
            .iter()
            .map(|d| {
                let severity = match d.severity {
                    NarrativeQuestDeltaDiagnosticSeverity::Info => {
                        NarrativeQuestDeltaPatchSeverity::Info
                    }
                    NarrativeQuestDeltaDiagnosticSeverity::Warning => {
                        NarrativeQuestDeltaPatchSeverity::Warning
                    }
                    NarrativeQuestDeltaDiagnosticSeverity::Error => {
                        NarrativeQuestDeltaPatchSeverity::Critical
                    }
                };
                let policy_violation = match d.code {
                    NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied
                    | NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied
                    | NarrativeQuestDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied => {
                        NarrativeQuestPolicyViolationLevel::ApprovalRequired
                    }
                    _ if severity == NarrativeQuestDeltaPatchSeverity::Critical => {
                        NarrativeQuestPolicyViolationLevel::Blocking
                    }
                    _ if severity == NarrativeQuestDeltaPatchSeverity::Warning => {
                        NarrativeQuestPolicyViolationLevel::Advisory
                    }
                    _ => NarrativeQuestPolicyViolationLevel::None,
                };
                NarrativeQuestAuditFindingInput {
                    code: d.code.as_str().to_owned(),
                    severity,
                    policy_violation,
                    target_key: d.target_key.clone(),
                    message: d.message.clone(),
                }
            })
            .collect();

        let audit_status = if diag_report.passed {
            NarrativeQuestDeltaAuditStatusView::Clean
        } else if diag_report.diagnostics.iter().any(|d| {
            matches!(
                d.code,
                NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied
                    | NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied
                    | NarrativeQuestDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied
            )
        }) && diag_report.diagnostics.iter().all(|d| {
            d.severity != NarrativeQuestDeltaDiagnosticSeverity::Error
                || matches!(
                    d.code,
                    NarrativeQuestDeltaDiagnosticCode::LockedQuestMutationDenied
                        | NarrativeQuestDeltaDiagnosticCode::ProtectedStageMutationDenied
                        | NarrativeQuestDeltaDiagnosticCode::ProtectedMainlinePolicyMutationDenied
                )
        }) {
            NarrativeQuestDeltaAuditStatusView::RequiresApproval
        } else {
            NarrativeQuestDeltaAuditStatusView::Blocked
        };

        let (rollback_readiness, rollback_digest_blake3_hex) = match rollback_plan {
            Some(plan) => {
                if plan.verify_self_digest() && plan.validate_integrity().is_ok() {
                    (
                        NarrativeQuestDeltaRollbackReadiness::Ready,
                        Some(plan.rollback_digest_hex()),
                    )
                } else {
                    (
                        NarrativeQuestDeltaRollbackReadiness::Unavailable,
                        Some(plan.rollback_digest_hex()),
                    )
                }
            }
            None => (NarrativeQuestDeltaRollbackReadiness::Unverified, None),
        };

        let snapshot_input = NarrativeQuestDeltaPatchSnapshotInput {
            patch_id: patch_id.into(),
            sequence,
            schema_version: patch.schema_version,
            workspace_id: patch.workspace_id.clone(),
            base_revision: patch.base_revision,
            target_revision: patch.target_revision,
            base_snapshot_blake3_hex: encode_hex_32(&patch.base_digest_blake3),
            target_snapshot_blake3_hex: encode_hex_32(&patch.target_digest_blake3),
            previous_snapshot_blake3_hex: None,
            declared_payload_blake3_hex: patch.payload_digest_hex(),
            computed_payload_blake3_hex: Some(computed_payload),
            declared_content_blake3_hex: patch.patch_digest_hex(),
            computed_content_blake3_hex: Some(computed_content),
            author: author.into(),
            reason: reason.into(),
            default_locale_changed: patch.default_locale_delta.is_some(),
            default_locale_before: patch
                .default_locale_delta
                .as_ref()
                .map(|d| d.before.clone()),
            default_locale_after: patch.default_locale_delta.as_ref().map(|d| d.after.clone()),
            audit_status,
            rollback_readiness,
            rollback_digest_blake3_hex,
            approval_notes: BTreeSet::new(),
            quest_entries,
            protected_policy_deltas,
            audit_findings,
        };

        Self::from_input(&NarrativeQuestDeltaPatchPanelInput {
            expected_workspace_id: Some(baseline.workspace_id.clone()),
            expected_baseline_digest_hex: Some(baseline.snapshot_digest_hex()),
            expected_schema_version: Some(NARRATIVE_QUEST_DELTA_SCHEMA_VERSION),
            active_snapshot: Some(snapshot_input),
            history_snapshots: Vec::new(),
            recovery: None,
            quarantine_records: Vec::new(),
        })
    }

    /// 只读桥接 `unbound_engine_persist::narrative_quest_delta_patch_store`（仅 `debug-overlay` 特性可用）。
    ///
    /// 该方法严格只读（仅调用 `load_active`、`list_history`、`load_history_sequence` 与 `list_quarantine`），
    /// 不向磁盘写入或修改任何文件。
    #[cfg(feature = "debug-overlay")]
    pub fn from_persist_store(
        store: &PersistPatchStore,
        expected_workspace_id: Option<&str>,
        expected_baseline_digest_hex: Option<&str>,
        recovery_report: Option<&PersistRecoveryReport>,
    ) -> Result<Self, InspectorError> {
        let active_opt = store
            .load_active()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let history_summaries = store
            .list_history()
            .map_err(|err| InspectorError::Asset(err.to_string()))?;

        let mut history_snapshots = Vec::with_capacity(history_summaries.len());
        for summary in &history_summaries {
            let snap = store
                .load_history_sequence(summary.sequence)
                .map_err(|err| InspectorError::Asset(err.to_string()))?;
            history_snapshots.push(convert_persist_snapshot_to_input(&snap));
        }

        let active_snapshot = active_opt.as_ref().map(convert_persist_snapshot_to_input);
        let quarantine_records = store
            .list_quarantine()
            .map_err(|err| InspectorError::Asset(err.to_string()))?
            .into_iter()
            .map(|q| NarrativeQuestDeltaQuarantineInput {
                file_name: q.file_name,
                byte_len: q.byte_len,
            })
            .collect();

        let recovery = recovery_report.map(|rep| NarrativeQuestDeltaRecoveryInput {
            source: NarrativeQuestDeltaRecoverySourceView::from(rep.source),
            cleaned_temp_files: u64::try_from(rep.cleaned_temp_files).unwrap_or(u64::MAX),
            quarantined_file_count: u64::try_from(rep.quarantined_files.len()).unwrap_or(u64::MAX),
            pruned_quarantine_files: u64::try_from(rep.pruned_quarantine_files).unwrap_or(u64::MAX),
        });

        Ok(Self::from_input(&NarrativeQuestDeltaPatchPanelInput {
            expected_workspace_id: expected_workspace_id.map(str::to_owned),
            expected_baseline_digest_hex: expected_baseline_digest_hex.map(str::to_owned),
            expected_schema_version: Some(NARRATIVE_QUEST_DELTA_SCHEMA_VERSION),
            active_snapshot,
            history_snapshots,
            recovery,
            quarantine_records,
        }))
    }

    /// 直接对持久化存储中的任意两个历史序号执行只读跨版本差异比对（仅 `debug-overlay` 特性可用）。
    #[cfg(feature = "debug-overlay")]
    pub fn diff_persist_store_sequences(
        store: &PersistPatchStore,
        from_sequence: u64,
        to_sequence: u64,
    ) -> Result<NarrativeQuestDeltaPatchVersionDiff, InspectorError> {
        let from_snap = store
            .load_history_sequence(from_sequence)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;
        let to_snap = store
            .load_history_sequence(to_sequence)
            .map_err(|err| InspectorError::Asset(err.to_string()))?;

        let from_panel = Self::from_input(&NarrativeQuestDeltaPatchPanelInput {
            expected_workspace_id: Some(from_snap.workspace_id.clone()),
            expected_baseline_digest_hex: None,
            expected_schema_version: Some(NARRATIVE_QUEST_DELTA_SCHEMA_VERSION),
            active_snapshot: Some(convert_persist_snapshot_to_input(&from_snap)),
            history_snapshots: Vec::new(),
            recovery: None,
            quarantine_records: Vec::new(),
        });
        let to_panel = Self::from_input(&NarrativeQuestDeltaPatchPanelInput {
            expected_workspace_id: Some(to_snap.workspace_id.clone()),
            expected_baseline_digest_hex: None,
            expected_schema_version: Some(NARRATIVE_QUEST_DELTA_SCHEMA_VERSION),
            active_snapshot: Some(convert_persist_snapshot_to_input(&to_snap)),
            history_snapshots: Vec::new(),
            recovery: None,
            quarantine_records: Vec::new(),
        });

        diff_narrative_quest_delta_patch_snapshots(from_panel.snapshot(), to_panel.snapshot())
    }

    /// 返回不可变面板快照引用。
    #[must_use]
    pub const fn snapshot(&self) -> &NarrativeQuestDeltaPatchPanelSnapshot {
        &self.snapshot
    }

    /// 返回汇总统计引用。
    #[must_use]
    pub const fn summary(&self) -> &NarrativeQuestDeltaPatchSummary {
        &self.snapshot.summary
    }

    /// 返回告警列表切片。
    #[must_use]
    pub fn alerts(&self) -> &[NarrativeQuestDeltaPatchAlert] {
        &self.snapshot.alerts
    }

    /// 按筛选器执行任务增量条目的确定性筛选与稳定排序。
    #[must_use]
    pub fn filter_entries(
        &self,
        filter: &NarrativeQuestDeltaPatchFilter,
    ) -> Vec<&NarrativeQuestDeltaEntryRow> {
        let mut matched: Vec<&NarrativeQuestDeltaEntryRow> = self
            .snapshot
            .entries
            .iter()
            .filter(|row| {
                if let Some(pid) = &filter.patch_id
                    && &row.patch_id != pid
                {
                    return false;
                }
                if let Some(q_sub) = &filter.quest_id_contains
                    && !row.quest_id.contains(q_sub.as_str())
                {
                    return false;
                }
                if let Some(stage_id) = &filter.stage_id
                    && !row.stage_ids.contains(stage_id)
                {
                    return false;
                }
                if let Some(obj_id) = &filter.objective_id
                    && !row.objective_ids.contains(obj_id)
                {
                    return false;
                }
                if let Some(tr_id) = &filter.transition_id
                    && !row.transition_ids.contains(tr_id)
                {
                    return false;
                }
                if let Some(op) = filter.op_kind
                    && row.op != op
                {
                    return false;
                }
                if let Some(pol) = filter.protection_policy
                    && row.before_protection != Some(pol)
                    && row.after_protection != Some(pol)
                {
                    return false;
                }
                if filter.only_protected_mainline && !row.protected_mainline {
                    return false;
                }
                if filter.only_protected_milestone && !row.touches_protected_milestone {
                    return false;
                }
                if filter.only_unapproved_protected
                    && (!(row.protected_mainline || row.touches_protected_milestone)
                        || row.approved)
                {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && row.severity < min_sev
                {
                    return false;
                }
                if let Some(min_pol) = filter.min_policy_violation
                    && row.policy_violation < min_pol
                {
                    return false;
                }
                true
            })
            .collect();

        match filter.entry_sort_order {
            NarrativeQuestDeltaEntrySortOrder::QuestIdAsc => {
                matched.sort_by(|a, b| {
                    a.quest_id
                        .cmp(&b.quest_id)
                        .then_with(|| a.sequence.cmp(&b.sequence))
                        .then_with(|| a.patch_id.cmp(&b.patch_id))
                });
            }
            NarrativeQuestDeltaEntrySortOrder::SeverityDesc => {
                matched.sort_by(|a, b| {
                    b.severity
                        .cmp(&a.severity)
                        .then_with(|| b.policy_violation.cmp(&a.policy_violation))
                        .then_with(|| a.quest_id.cmp(&b.quest_id))
                        .then_with(|| a.sequence.cmp(&b.sequence))
                });
            }
            NarrativeQuestDeltaEntrySortOrder::PolicyViolationDesc => {
                matched.sort_by(|a, b| {
                    b.policy_violation
                        .cmp(&a.policy_violation)
                        .then_with(|| b.protected_mainline.cmp(&a.protected_mainline))
                        .then_with(|| {
                            b.touches_protected_milestone
                                .cmp(&a.touches_protected_milestone)
                        })
                        .then_with(|| a.quest_id.cmp(&b.quest_id))
                        .then_with(|| a.sequence.cmp(&b.sequence))
                });
            }
            NarrativeQuestDeltaEntrySortOrder::OpKindPriority => {
                matched.sort_by(|a, b| {
                    op_priority_rank(a.op)
                        .cmp(&op_priority_rank(b.op))
                        .then_with(|| a.quest_id.cmp(&b.quest_id))
                        .then_with(|| a.sequence.cmp(&b.sequence))
                });
            }
            NarrativeQuestDeltaEntrySortOrder::ProtectedFirst => {
                matched.sort_by(|a, b| {
                    b.protected_mainline
                        .cmp(&a.protected_mainline)
                        .then_with(|| {
                            b.touches_protected_milestone
                                .cmp(&a.touches_protected_milestone)
                        })
                        .then_with(|| b.severity.cmp(&a.severity))
                        .then_with(|| a.quest_id.cmp(&b.quest_id))
                        .then_with(|| a.sequence.cmp(&b.sequence))
                });
            }
        }
        matched
    }

    /// 按筛选器执行补丁快照列表的确定性筛选与稳定排序。
    #[must_use]
    pub fn filter_snapshots(
        &self,
        filter: &NarrativeQuestDeltaPatchFilter,
    ) -> Vec<&NarrativeQuestDeltaPatchSnapshotRow> {
        let mut matched: Vec<&NarrativeQuestDeltaPatchSnapshotRow> = self
            .snapshot
            .snapshots
            .iter()
            .filter(|row| {
                if let Some(pid) = &filter.patch_id
                    && &row.patch_id != pid
                {
                    return false;
                }
                if filter.only_snapshots_with_alerts && row.alert_count == 0 {
                    return false;
                }
                if let Some(min_sev) = filter.min_severity
                    && row.severity < min_sev
                {
                    return false;
                }
                if let Some(min_pol) = filter.min_policy_violation
                    && row.policy_violation < min_pol
                {
                    return false;
                }
                true
            })
            .collect();

        match filter.snapshot_sort_order {
            NarrativeQuestDeltaPatchSortOrder::SequenceAsc => {
                matched.sort_by(|a, b| {
                    a.sequence
                        .cmp(&b.sequence)
                        .then_with(|| a.patch_id.cmp(&b.patch_id))
                });
            }
            NarrativeQuestDeltaPatchSortOrder::SequenceDesc => {
                matched.sort_by(|a, b| {
                    b.sequence
                        .cmp(&a.sequence)
                        .then_with(|| a.patch_id.cmp(&b.patch_id))
                });
            }
            NarrativeQuestDeltaPatchSortOrder::SeverityDesc => {
                matched.sort_by(|a, b| {
                    b.severity
                        .cmp(&a.severity)
                        .then_with(|| b.critical_alert_count.cmp(&a.critical_alert_count))
                        .then_with(|| b.sequence.cmp(&a.sequence))
                        .then_with(|| a.patch_id.cmp(&b.patch_id))
                });
            }
            NarrativeQuestDeltaPatchSortOrder::TargetRevisionDesc => {
                matched.sort_by(|a, b| {
                    b.target_revision
                        .cmp(&a.target_revision)
                        .then_with(|| b.sequence.cmp(&a.sequence))
                        .then_with(|| a.patch_id.cmp(&b.patch_id))
                });
            }
        }
        matched
    }

    /// 对当前面板内相邻历史序列生成确定性差异链。
    pub fn diff_adjacent_history(
        &self,
    ) -> Result<Vec<NarrativeQuestDeltaPatchVersionDiff>, InspectorError> {
        if self.snapshot.snapshots.len() < 2 {
            return Ok(Vec::new());
        }
        let mut diffs = Vec::with_capacity(self.snapshot.snapshots.len() - 1);
        for pair in self.snapshot.snapshots.windows(2) {
            let from_row = &pair[0];
            let to_row = &pair[1];
            let from_entries: Vec<&NarrativeQuestDeltaEntryRow> = self
                .snapshot
                .entries
                .iter()
                .filter(|e| e.sequence == from_row.sequence && e.patch_id == from_row.patch_id)
                .collect();
            let to_entries: Vec<&NarrativeQuestDeltaEntryRow> = self
                .snapshot
                .entries
                .iter()
                .filter(|e| e.sequence == to_row.sequence && e.patch_id == to_row.patch_id)
                .collect();
            diffs.push(build_version_diff_from_rows(
                from_row,
                &from_entries,
                to_row,
                &to_entries,
            ));
        }
        Ok(diffs)
    }

    /// 生成一键诊断摘要文本。
    #[must_use]
    pub fn one_click_diagnostic_summary(&self) -> String {
        let mut out = String::new();
        self.one_click_diagnostic_summary_into(&mut out);
        out
    }

    /// 复用缓冲区生成一键诊断摘要文本。
    pub fn one_click_diagnostic_summary_into(&self, out: &mut String) {
        out.clear();
        let s = &self.snapshot.summary;
        let _ = writeln!(
            out,
            "[NarrativeQuestDeltaPatchPanel v{}] health={} severity={} policy={}",
            self.snapshot.schema_version,
            s.health_status.as_str(),
            s.highest_severity.as_str(),
            s.highest_policy_violation.as_str()
        );
        let _ = writeln!(
            out,
            "snapshots={} active={} entries={} (add={} update={} remove={}) protected_mainline={} protected_milestone={} protected_bps={}",
            s.total_snapshots,
            s.active_patch_id.as_deref().unwrap_or("<none>"),
            s.total_quest_entries,
            s.added_quest_entries,
            s.updated_quest_entries,
            s.removed_quest_entries,
            s.protected_mainline_entries,
            s.protected_milestone_entries,
            s.protected_entry_ratio_bps
        );
        let _ = writeln!(
            out,
            "alerts={} (critical={} warning={} info={}) blocking_policy={} approval_required={} quarantine={} ({} bytes)",
            s.total_alerts,
            s.critical_alerts,
            s.warning_alerts,
            s.info_alerts,
            s.blocking_policy_violations,
            s.approval_required_violations,
            s.quarantine_artifact_count,
            s.quarantine_total_bytes
        );
        let _ = writeln!(
            out,
            "panel_digest_blake3={}",
            self.snapshot.panel_digest_blake3_hex
        );
    }

    /// 导出独立防篡改校验报告。
    #[must_use]
    pub fn export_validation_report(&self) -> NarrativeQuestDeltaValidationReport {
        let s = &self.snapshot.summary;
        let passed = s.critical_alerts == 0 && s.blocking_policy_violations == 0;
        let mut report = NarrativeQuestDeltaValidationReport {
            schema_version: NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION,
            panel_digest_blake3_hex: self.snapshot.panel_digest_blake3_hex.clone(),
            passed,
            health_status: s.health_status,
            highest_severity: s.highest_severity,
            highest_policy_violation: s.highest_policy_violation,
            active_patch_id: s.active_patch_id.clone(),
            critical_alert_count: s.critical_alerts,
            warning_alert_count: s.warning_alerts,
            approval_required_count: s.approval_required_violations,
            quarantine_artifact_count: s.quarantine_artifact_count,
            alerts: self.snapshot.alerts.clone(),
            one_click_summary: self.one_click_diagnostic_summary(),
            report_digest_blake3_hex: String::new(),
        };
        report.report_digest_blake3_hex = report.compute_digest_blake3_hex();
        report
    }
}

/// 跨版本比对两份面板快照的活跃/最新补丁，输出结构化差异与风险跃迁分级。
pub fn diff_narrative_quest_delta_patch_snapshots(
    from: &NarrativeQuestDeltaPatchPanelSnapshot,
    to: &NarrativeQuestDeltaPatchPanelSnapshot,
) -> Result<NarrativeQuestDeltaPatchVersionDiff, InspectorError> {
    from.verify_integrity()?;
    to.verify_integrity()?;

    let from_row = from
        .snapshots
        .iter()
        .find(|s| s.is_active)
        .or_else(|| from.snapshots.last())
        .ok_or_else(|| InspectorError::Asset("基准面板快照不含任何补丁版本".to_owned()))?;
    let to_row = to
        .snapshots
        .iter()
        .find(|s| s.is_active)
        .or_else(|| to.snapshots.last())
        .ok_or_else(|| InspectorError::Asset("目标面板快照不含任何补丁版本".to_owned()))?;

    let from_entries: Vec<&NarrativeQuestDeltaEntryRow> = from
        .entries
        .iter()
        .filter(|e| e.sequence == from_row.sequence && e.patch_id == from_row.patch_id)
        .collect();
    let to_entries: Vec<&NarrativeQuestDeltaEntryRow> = to
        .entries
        .iter()
        .filter(|e| e.sequence == to_row.sequence && e.patch_id == to_row.patch_id)
        .collect();

    Ok(build_version_diff_from_rows(
        from_row,
        &from_entries,
        to_row,
        &to_entries,
    ))
}

fn build_version_diff_from_rows(
    from_row: &NarrativeQuestDeltaPatchSnapshotRow,
    from_entries: &[&NarrativeQuestDeltaEntryRow],
    to_row: &NarrativeQuestDeltaPatchSnapshotRow,
    to_entries: &[&NarrativeQuestDeltaEntryRow],
) -> NarrativeQuestDeltaPatchVersionDiff {
    let from_map: BTreeMap<&str, &NarrativeQuestDeltaEntryRow> = from_entries
        .iter()
        .map(|e| (e.quest_id.as_str(), *e))
        .collect();
    let to_map: BTreeMap<&str, &NarrativeQuestDeltaEntryRow> = to_entries
        .iter()
        .map(|e| (e.quest_id.as_str(), *e))
        .collect();

    let mut all_quest_ids = BTreeSet::new();
    for k in from_map.keys() {
        all_quest_ids.insert(*k);
    }
    for k in to_map.keys() {
        all_quest_ids.insert(*k);
    }

    let mut quest_diffs = Vec::new();
    let mut risk_transitions = Vec::new();

    for quest_id in all_quest_ids {
        match (from_map.get(quest_id), to_map.get(quest_id)) {
            (None, Some(to_e)) => {
                let transition = if to_e.policy_violation
                    >= NarrativeQuestPolicyViolationLevel::ApprovalRequired
                {
                    NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskIntroduced
                } else if to_e.severity > NarrativeQuestDeltaPatchSeverity::Info {
                    NarrativeQuestDeltaRiskTransitionKind::Escalated
                } else {
                    NarrativeQuestDeltaRiskTransitionKind::Stable
                };
                quest_diffs.push(NarrativeQuestDeltaEntryDiffRow {
                    quest_id: quest_id.to_owned(),
                    diff_kind: NarrativeQuestDeltaPatchDiffKindView::Added,
                    from_op: None,
                    to_op: Some(to_e.op),
                    from_severity: None,
                    to_severity: Some(to_e.severity),
                    from_policy_violation: None,
                    to_policy_violation: Some(to_e.policy_violation),
                    risk_transition: transition,
                    detail: format!(
                        "新增任务增量 `{}`（op={}，severity={}，policy={}）",
                        quest_id,
                        to_e.op.as_str(),
                        to_e.severity.as_str(),
                        to_e.policy_violation.as_str()
                    ),
                });
                if transition != NarrativeQuestDeltaRiskTransitionKind::Stable {
                    risk_transitions.push(NarrativeQuestDeltaRiskTransitionRow {
                        dimension: format!("quest:{quest_id}"),
                        transition,
                        from_state: "absent".to_owned(),
                        to_state: format!(
                            "{}/{}",
                            to_e.severity.as_str(),
                            to_e.policy_violation.as_str()
                        ),
                        reason: format!("目标版本新增带风险任务变更 `{quest_id}`"),
                    });
                }
            }
            (Some(from_e), None) => {
                let transition = if from_e.policy_violation
                    >= NarrativeQuestPolicyViolationLevel::ApprovalRequired
                {
                    NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskResolved
                } else if from_e.severity > NarrativeQuestDeltaPatchSeverity::Info {
                    NarrativeQuestDeltaRiskTransitionKind::Mitigated
                } else {
                    NarrativeQuestDeltaRiskTransitionKind::Stable
                };
                quest_diffs.push(NarrativeQuestDeltaEntryDiffRow {
                    quest_id: quest_id.to_owned(),
                    diff_kind: NarrativeQuestDeltaPatchDiffKindView::Removed,
                    from_op: Some(from_e.op),
                    to_op: None,
                    from_severity: Some(from_e.severity),
                    to_severity: None,
                    from_policy_violation: Some(from_e.policy_violation),
                    to_policy_violation: None,
                    risk_transition: transition,
                    detail: format!(
                        "移除任务增量 `{}`（原 op={}，原 severity={}）",
                        quest_id,
                        from_e.op.as_str(),
                        from_e.severity.as_str()
                    ),
                });
                if transition != NarrativeQuestDeltaRiskTransitionKind::Stable {
                    risk_transitions.push(NarrativeQuestDeltaRiskTransitionRow {
                        dimension: format!("quest:{quest_id}"),
                        transition,
                        from_state: format!(
                            "{}/{}",
                            from_e.severity.as_str(),
                            from_e.policy_violation.as_str()
                        ),
                        to_state: "absent".to_owned(),
                        reason: format!("目标版本移除了原高风险任务变更 `{quest_id}`"),
                    });
                }
            }
            (Some(from_e), Some(to_e)) => {
                let changed = from_e.op != to_e.op
                    || from_e.severity != to_e.severity
                    || from_e.policy_violation != to_e.policy_violation
                    || from_e.protected_mainline != to_e.protected_mainline
                    || from_e.touches_protected_milestone != to_e.touches_protected_milestone
                    || from_e.approved != to_e.approved
                    || from_e.before_stage_count != to_e.before_stage_count
                    || from_e.after_stage_count != to_e.after_stage_count;
                if changed {
                    let transition = classify_entry_risk_transition(from_e, to_e);
                    quest_diffs.push(NarrativeQuestDeltaEntryDiffRow {
                        quest_id: quest_id.to_owned(),
                        diff_kind: NarrativeQuestDeltaPatchDiffKindView::Modified,
                        from_op: Some(from_e.op),
                        to_op: Some(to_e.op),
                        from_severity: Some(from_e.severity),
                        to_severity: Some(to_e.severity),
                        from_policy_violation: Some(from_e.policy_violation),
                        to_policy_violation: Some(to_e.policy_violation),
                        risk_transition: transition,
                        detail: format!(
                            "任务 `{}` 变更：op {}->{}，severity {}->{}，policy {}->{}",
                            quest_id,
                            from_e.op.as_str(),
                            to_e.op.as_str(),
                            from_e.severity.as_str(),
                            to_e.severity.as_str(),
                            from_e.policy_violation.as_str(),
                            to_e.policy_violation.as_str()
                        ),
                    });
                    if transition != NarrativeQuestDeltaRiskTransitionKind::Stable {
                        risk_transitions.push(NarrativeQuestDeltaRiskTransitionRow {
                            dimension: format!("quest:{quest_id}"),
                            transition,
                            from_state: format!(
                                "{}/{}",
                                from_e.severity.as_str(),
                                from_e.policy_violation.as_str()
                            ),
                            to_state: format!(
                                "{}/{}",
                                to_e.severity.as_str(),
                                to_e.policy_violation.as_str()
                            ),
                            reason: format!("任务 `{quest_id}` 风险态势变化"),
                        });
                    }
                }
            }
            (None, None) => {}
        }
    }

    let version_or_epoch_regressed = to_row.target_revision < from_row.target_revision
        || to_row.schema_version < from_row.schema_version
        || to_row.sequence < from_row.sequence;
    if version_or_epoch_regressed {
        risk_transitions.push(NarrativeQuestDeltaRiskTransitionRow {
            dimension: "version_and_schema_epoch".to_owned(),
            transition: NarrativeQuestDeltaRiskTransitionKind::VersionOrEpochRegressed,
            from_state: format!(
                "seq={} rev={} schema={}",
                from_row.sequence, from_row.target_revision, from_row.schema_version
            ),
            to_state: format!(
                "seq={} rev={} schema={}",
                to_row.sequence, to_row.target_revision, to_row.schema_version
            ),
            reason: "检测到逻辑序号、目标修订号或 Schema 纪元回退".to_owned(),
        });
    }

    let chain_continuity_broken = to_row
        .previous_snapshot_blake3_hex
        .as_deref()
        .is_some_and(|prev| prev != from_row.content_blake3_hex);
    if chain_continuity_broken {
        risk_transitions.push(NarrativeQuestDeltaRiskTransitionRow {
            dimension: "snapshot_chain_continuity".to_owned(),
            transition: NarrativeQuestDeltaRiskTransitionKind::Escalated,
            from_state: from_row.content_blake3_hex.clone(),
            to_state: to_row
                .previous_snapshot_blake3_hex
                .clone()
                .unwrap_or_else(|| "<none>".to_owned()),
            reason: "目标快照声明的 previous_snapshot_blake3_hex 与基准内容摘要不匹配".to_owned(),
        });
    }

    let critical_alert_delta =
        i64::from(to_row.critical_alert_count) - i64::from(from_row.critical_alert_count);
    let total_alert_delta = i64::from(to_row.alert_count) - i64::from(from_row.alert_count);
    let protected_entry_delta =
        i64::from(to_row.protected_quest_mutations) - i64::from(from_row.protected_quest_mutations);

    let overall_risk_transition = if version_or_epoch_regressed {
        NarrativeQuestDeltaRiskTransitionKind::VersionOrEpochRegressed
    } else if to_row.severity > from_row.severity
        || critical_alert_delta > 0
        || chain_continuity_broken
    {
        NarrativeQuestDeltaRiskTransitionKind::Escalated
    } else if to_row.severity == NarrativeQuestDeltaPatchSeverity::Critical
        && from_row.severity == NarrativeQuestDeltaPatchSeverity::Critical
    {
        NarrativeQuestDeltaRiskTransitionKind::SustainedCritical
    } else if to_row.severity < from_row.severity || critical_alert_delta < 0 {
        NarrativeQuestDeltaRiskTransitionKind::Mitigated
    } else if to_row.policy_violation > from_row.policy_violation {
        NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskIntroduced
    } else if to_row.policy_violation < from_row.policy_violation {
        NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskResolved
    } else {
        NarrativeQuestDeltaRiskTransitionKind::Stable
    };

    risk_transitions.sort_by(|a, b| {
        a.dimension
            .cmp(&b.dimension)
            .then_with(|| a.transition.cmp(&b.transition))
    });

    let mut diff = NarrativeQuestDeltaPatchVersionDiff {
        schema_version: NARRATIVE_QUEST_DELTA_PATCH_PANEL_SCHEMA_VERSION,
        from_patch_id: from_row.patch_id.clone(),
        from_sequence: from_row.sequence,
        from_target_revision: from_row.target_revision,
        from_schema_version: from_row.schema_version,
        to_patch_id: to_row.patch_id.clone(),
        to_sequence: to_row.sequence,
        to_target_revision: to_row.target_revision,
        to_schema_version: to_row.schema_version,
        overall_risk_transition,
        version_or_epoch_regressed,
        chain_continuity_broken,
        critical_alert_delta,
        total_alert_delta,
        protected_entry_delta,
        quest_diffs,
        risk_transitions,
        diff_digest_blake3_hex: String::new(),
    };
    diff.diff_digest_blake3_hex = diff.compute_digest_blake3_hex();
    diff
}

fn classify_entry_risk_transition(
    from_e: &NarrativeQuestDeltaEntryRow,
    to_e: &NarrativeQuestDeltaEntryRow,
) -> NarrativeQuestDeltaRiskTransitionKind {
    if to_e.severity > from_e.severity {
        NarrativeQuestDeltaRiskTransitionKind::Escalated
    } else if to_e.severity < from_e.severity {
        NarrativeQuestDeltaRiskTransitionKind::Mitigated
    } else if to_e.severity == NarrativeQuestDeltaPatchSeverity::Critical {
        NarrativeQuestDeltaRiskTransitionKind::SustainedCritical
    } else if to_e.policy_violation > from_e.policy_violation {
        NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskIntroduced
    } else if to_e.policy_violation < from_e.policy_violation {
        NarrativeQuestDeltaRiskTransitionKind::ProtectionRiskResolved
    } else {
        NarrativeQuestDeltaRiskTransitionKind::Stable
    }
}

fn op_priority_rank(op: NarrativeQuestDeltaOpKindView) -> u8 {
    match op {
        NarrativeQuestDeltaOpKindView::Remove => 0,
        NarrativeQuestDeltaOpKindView::Update => 1,
        NarrativeQuestDeltaOpKindView::Add => 2,
    }
}

fn make_alert(
    kind: NarrativeQuestDeltaPatchAlertKind,
    patch_id: Option<&str>,
    target_key: Option<&str>,
    message: String,
) -> NarrativeQuestDeltaPatchAlert {
    NarrativeQuestDeltaPatchAlert {
        kind,
        severity: classify_narrative_quest_delta_alert_severity(kind),
        policy_violation: classify_narrative_quest_policy_violation_level(kind),
        patch_id: patch_id.map(str::to_owned),
        target_key: target_key.map(str::to_owned),
        message,
    }
}

fn build_summary(
    snapshots: &[NarrativeQuestDeltaPatchSnapshotRow],
    entries: &[NarrativeQuestDeltaEntryRow],
    alerts: &[NarrativeQuestDeltaPatchAlert],
    quarantine_records: &[NarrativeQuestDeltaQuarantineRow],
) -> NarrativeQuestDeltaPatchSummary {
    let mut added_quest_entries = 0_u32;
    let mut updated_quest_entries = 0_u32;
    let mut removed_quest_entries = 0_u32;
    let mut protected_mainline_entries = 0_u32;
    let mut protected_milestone_entries = 0_u32;
    let mut op_kind_counts = BTreeMap::new();

    for e in entries {
        match e.op {
            NarrativeQuestDeltaOpKindView::Add => {
                added_quest_entries = added_quest_entries.saturating_add(1);
            }
            NarrativeQuestDeltaOpKindView::Update => {
                updated_quest_entries = updated_quest_entries.saturating_add(1);
            }
            NarrativeQuestDeltaOpKindView::Remove => {
                removed_quest_entries = removed_quest_entries.saturating_add(1);
            }
        }
        if e.protected_mainline {
            protected_mainline_entries = protected_mainline_entries.saturating_add(1);
        }
        if e.touches_protected_milestone {
            protected_milestone_entries = protected_milestone_entries.saturating_add(1);
        }
        *op_kind_counts
            .entry(e.op.as_str().to_owned())
            .or_insert(0_u32) += 1;
    }

    let mut critical_alerts = 0_u32;
    let mut warning_alerts = 0_u32;
    let mut info_alerts = 0_u32;
    let mut blocking_policy_violations = 0_u32;
    let mut approval_required_violations = 0_u32;
    let mut alert_kind_counts = BTreeMap::new();

    for a in alerts {
        match a.severity {
            NarrativeQuestDeltaPatchSeverity::Critical => {
                critical_alerts = critical_alerts.saturating_add(1);
            }
            NarrativeQuestDeltaPatchSeverity::Warning => {
                warning_alerts = warning_alerts.saturating_add(1);
            }
            NarrativeQuestDeltaPatchSeverity::Info => {
                info_alerts = info_alerts.saturating_add(1);
            }
        }
        match a.policy_violation {
            NarrativeQuestPolicyViolationLevel::Blocking => {
                blocking_policy_violations = blocking_policy_violations.saturating_add(1);
            }
            NarrativeQuestPolicyViolationLevel::ApprovalRequired => {
                approval_required_violations = approval_required_violations.saturating_add(1);
            }
            NarrativeQuestPolicyViolationLevel::Advisory
            | NarrativeQuestPolicyViolationLevel::None => {}
        }
        *alert_kind_counts
            .entry(a.kind.as_str().to_owned())
            .or_insert(0_u32) += 1;
    }

    let highest_severity = alerts
        .iter()
        .map(|a| a.severity)
        .chain(snapshots.iter().map(|s| s.severity))
        .max()
        .unwrap_or(NarrativeQuestDeltaPatchSeverity::Info);

    let highest_policy_violation = alerts
        .iter()
        .map(|a| a.policy_violation)
        .chain(snapshots.iter().map(|s| s.policy_violation))
        .max()
        .unwrap_or(NarrativeQuestPolicyViolationLevel::None);

    let health_status = if critical_alerts > 0 || blocking_policy_violations > 0 {
        NarrativeQuestDeltaPatchHealthStatus::Critical
    } else if warning_alerts > 0
        || approval_required_violations > 0
        || !quarantine_records.is_empty()
    {
        NarrativeQuestDeltaPatchHealthStatus::Degraded
    } else {
        NarrativeQuestDeltaPatchHealthStatus::Healthy
    };

    let active_row = snapshots.iter().find(|s| s.is_active);
    let protected_any_count = u64::try_from(
        entries
            .iter()
            .filter(|e| e.protected_mainline || e.touches_protected_milestone)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let total_entries_u64 = u64::try_from(entries.len()).unwrap_or(u64::MAX);
    let total_snaps_u64 = u64::try_from(snapshots.len()).unwrap_or(u64::MAX);
    let clean_snaps_u64 = u64::try_from(
        snapshots
            .iter()
            .filter(|s| s.audit_status == NarrativeQuestDeltaAuditStatusView::Clean)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let ready_snaps_u64 = u64::try_from(
        snapshots
            .iter()
            .filter(|s| s.rollback_readiness == NarrativeQuestDeltaRollbackReadiness::Ready)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let quarantine_total_bytes = quarantine_records
        .iter()
        .fold(0_u64, |acc, q| acc.saturating_add(q.byte_len));

    NarrativeQuestDeltaPatchSummary {
        health_status,
        highest_severity,
        highest_policy_violation,
        total_snapshots: u32::try_from(snapshots.len()).unwrap_or(u32::MAX),
        active_patch_id: active_row.map(|r| r.patch_id.clone()),
        active_sequence: active_row.map(|r| r.sequence),
        total_quest_entries: u32::try_from(entries.len()).unwrap_or(u32::MAX),
        added_quest_entries,
        updated_quest_entries,
        removed_quest_entries,
        protected_mainline_entries,
        protected_milestone_entries,
        protected_entry_ratio_bps: ratio_bps(protected_any_count, total_entries_u64),
        clean_snapshot_ratio_bps: ratio_bps(clean_snaps_u64, total_snaps_u64),
        rollback_ready_ratio_bps: ratio_bps(ready_snaps_u64, total_snaps_u64),
        total_alerts: u32::try_from(alerts.len()).unwrap_or(u32::MAX),
        critical_alerts,
        warning_alerts,
        info_alerts,
        blocking_policy_violations,
        approval_required_violations,
        quarantine_artifact_count: u32::try_from(quarantine_records.len()).unwrap_or(u32::MAX),
        quarantine_total_bytes,
        op_kind_counts,
        alert_kind_counts,
    }
}

fn compute_removed_protected_stages_assets(
    before_q: Option<&QuestGraphRecord>,
    after_q: Option<&QuestGraphRecord>,
) -> BTreeSet<String> {
    let mut removed = BTreeSet::new();
    let Some(before) = before_q else {
        return removed;
    };
    let before_protected = before.effective_protected_stages();
    match after_q {
        None => {
            for s in before_protected {
                removed.insert(s);
            }
        }
        Some(after) => {
            let after_protected = after.effective_protected_stages();
            for stage_id in before_protected {
                if !after.stages.contains_key(&stage_id) || !after_protected.contains(&stage_id) {
                    removed.insert(stage_id);
                }
            }
        }
    }
    removed
}

fn is_quest_approved_in_options(
    quest_id: &str,
    removed_protected_stage_ids: &BTreeSet<String>,
    options: &NarrativeQuestDeltaPreflightOptions,
) -> bool {
    let quest_ok =
        options.allow_locked_quest_mutation || options.approved_locked_quest_ids.contains(quest_id);
    let stages_ok = removed_protected_stage_ids.is_empty()
        || options.allow_protected_stage_mutation
        || removed_protected_stage_ids.iter().all(|sid| {
            options.approved_protected_stage_ids.contains(sid)
                || options
                    .approved_protected_stage_ids
                    .contains(&format!("{quest_id}::{sid}"))
        });
    quest_ok && stages_ok
}

fn collect_dangling_prereqs_assets(
    baseline: &NarrativeQuestSetSnapshot,
    patch: &NarrativeQuestDeltaPatch,
    after_q: Option<&QuestGraphRecord>,
) -> BTreeSet<String> {
    let mut dangling = BTreeSet::new();
    let Some(after) = after_q else {
        return dangling;
    };
    let mut candidate_quests: BTreeSet<&str> = baseline.quests.keys().map(String::as_str).collect();
    for delta in &patch.quest_deltas {
        match &delta.op {
            NarrativeQuestGraphDeltaOp::Add { .. } | NarrativeQuestGraphDeltaOp::Update { .. } => {
                candidate_quests.insert(delta.quest_id.as_str());
            }
            NarrativeQuestGraphDeltaOp::Remove { .. } => {
                candidate_quests.remove(delta.quest_id.as_str());
            }
        }
    }
    for prereq in &after.prerequisite_quest_ids {
        if !candidate_quests.contains(prereq.as_str()) {
            dangling.insert(prereq.clone());
        }
    }
    dangling
}

fn build_stage_inputs_assets(
    before_q: Option<&QuestGraphRecord>,
    after_q: Option<&QuestGraphRecord>,
    removed_protected_stage_ids: &BTreeSet<String>,
) -> Vec<NarrativeQuestStageDeltaInput> {
    let mut all_stage_ids = BTreeSet::new();
    if let Some(b) = before_q {
        for sid in b.stages.keys() {
            all_stage_ids.insert(sid.clone());
        }
    }
    if let Some(a) = after_q {
        for sid in a.stages.keys() {
            all_stage_ids.insert(sid.clone());
        }
    }
    let before_protected = before_q
        .map(QuestGraphRecord::effective_protected_stages)
        .unwrap_or_default();
    let after_protected = after_q
        .map(QuestGraphRecord::effective_protected_stages)
        .unwrap_or_default();

    let mut out = Vec::with_capacity(all_stage_ids.len());
    for stage_id in all_stage_ids {
        let before_st: Option<&QuestStage> = before_q.and_then(|q| q.stages.get(&stage_id));
        let after_st: Option<&QuestStage> = after_q.and_then(|q| q.stages.get(&stage_id));

        let mut objective_ids = BTreeSet::new();
        let mut transition_ids = BTreeSet::new();
        let mut dangling_target_stage_ids = BTreeSet::new();

        for st in [before_st, after_st].into_iter().flatten() {
            for obj in &st.objectives {
                objective_ids.insert(obj.objective_id.clone());
            }
            for tr in &st.transitions {
                transition_ids.insert(tr.transition_id.clone());
            }
        }
        if let (Some(a_q), Some(a_st)) = (after_q, after_st) {
            for tr in &a_st.transitions {
                if !a_q.stages.contains_key(&tr.target_stage_id) {
                    dangling_target_stage_ids.insert(tr.target_stage_id.clone());
                }
            }
        }

        let protected_milestone =
            before_protected.contains(&stage_id) || after_protected.contains(&stage_id);
        let protected_milestone_mutated = removed_protected_stage_ids.contains(&stage_id);

        out.push(NarrativeQuestStageDeltaInput {
            stage_id,
            before_kind: before_st.map(|s| NarrativeQuestStageKindView::from(s.kind)),
            after_kind: after_st.map(|s| NarrativeQuestStageKindView::from(s.kind)),
            protected_milestone,
            protected_milestone_mutated,
            objective_ids,
            transition_ids,
            dangling_target_stage_ids,
        });
    }
    out
}

#[cfg(feature = "debug-overlay")]
fn convert_persist_snapshot_to_input(
    snap: &PersistPatchSnapshot,
) -> NarrativeQuestDeltaPatchSnapshotInput {
    let computed_payload = snap.compute_payload_blake3_hex();
    let computed_content = snap.compute_content_blake3_hex();
    let has_approval_notes = !snap.approval_notes.is_empty();

    let mut quest_entries = Vec::with_capacity(snap.quest_deltas.len());
    for (quest_id, change) in &snap.quest_deltas {
        let before_protection = change
            .before_protection
            .map(NarrativeQuestProtectionPolicyView::from);
        let after_protection = change
            .after
            .as_ref()
            .map(|q| NarrativeQuestProtectionPolicyView::from(q.protection));
        let protected_mainline = before_protection
            .is_some_and(NarrativeQuestProtectionPolicyView::is_protected)
            || after_protection.is_some_and(NarrativeQuestProtectionPolicyView::is_protected)
            || snap.protected_mainline_quest_deltas.contains_key(quest_id);

        let mut stages = Vec::new();
        let after_stage_count = if let Some(after_q) = &change.after {
            let eff_prot = after_q.effective_protected_stages();
            for (sid, st) in &after_q.stages {
                let mut objective_ids = BTreeSet::new();
                for obj in &st.objectives {
                    objective_ids.insert(obj.objective_id.clone());
                }
                let mut transition_ids = BTreeSet::new();
                let mut dangling_target_stage_ids = BTreeSet::new();
                for tr in &st.transitions {
                    transition_ids.insert(tr.transition_id.clone());
                    if !after_q.stages.contains_key(&tr.target_stage_id) {
                        dangling_target_stage_ids.insert(tr.target_stage_id.clone());
                    }
                }
                stages.push(NarrativeQuestStageDeltaInput {
                    stage_id: sid.clone(),
                    before_kind: None,
                    after_kind: Some(NarrativeQuestStageKindView::from(st.kind)),
                    protected_milestone: eff_prot.contains(sid),
                    protected_milestone_mutated: change.removed_protected_stage_ids.contains(sid),
                    objective_ids,
                    transition_ids,
                    dangling_target_stage_ids,
                });
            }
            u32::try_from(after_q.stages.len()).unwrap_or(u32::MAX)
        } else {
            0
        };

        for removed_sid in &change.removed_protected_stage_ids {
            if !stages.iter().any(|s| &s.stage_id == removed_sid) {
                stages.push(NarrativeQuestStageDeltaInput {
                    stage_id: removed_sid.clone(),
                    before_kind: None,
                    after_kind: None,
                    protected_milestone: true,
                    protected_milestone_mutated: true,
                    objective_ids: BTreeSet::new(),
                    transition_ids: BTreeSet::new(),
                    dangling_target_stage_ids: BTreeSet::new(),
                });
            }
        }

        quest_entries.push(NarrativeQuestDeltaEntryInput {
            quest_id: quest_id.clone(),
            op: NarrativeQuestDeltaOpKindView::from(change.op),
            before_protection,
            after_protection,
            protected_mainline,
            approved: has_approval_notes && !snap.preflight_audit.requires_approval,
            removed_protected_stage_ids: change.removed_protected_stage_ids.clone(),
            dangling_prerequisite_quest_ids: BTreeSet::new(),
            has_topology_violation: false,
            stages,
            before_stage_count: 0,
            after_stage_count,
        });
    }

    let protected_policy_deltas = snap
        .protected_mainline_quest_deltas
        .iter()
        .map(|(quest_id, op)| NarrativeQuestProtectedPolicyDeltaInput {
            quest_id: quest_id.clone(),
            op: NarrativeQuestProtectedDeltaOpView::from(*op),
            approved: has_approval_notes && !snap.preflight_audit.requires_approval,
        })
        .collect();

    let audit_findings = snap
        .preflight_audit
        .findings
        .iter()
        .map(|f| {
            let severity = match f.severity {
                PersistAuditSeverity::Info => NarrativeQuestDeltaPatchSeverity::Info,
                PersistAuditSeverity::Warning => NarrativeQuestDeltaPatchSeverity::Warning,
                PersistAuditSeverity::Blocking => NarrativeQuestDeltaPatchSeverity::Critical,
            };
            let policy_violation = match f.severity {
                PersistAuditSeverity::Info => NarrativeQuestPolicyViolationLevel::None,
                PersistAuditSeverity::Warning => {
                    NarrativeQuestPolicyViolationLevel::ApprovalRequired
                }
                PersistAuditSeverity::Blocking => NarrativeQuestPolicyViolationLevel::Blocking,
            };
            NarrativeQuestAuditFindingInput {
                code: f.code.clone(),
                severity,
                policy_violation,
                target_key: f.target_key.clone(),
                message: f.message.clone(),
            }
        })
        .collect();

    NarrativeQuestDeltaPatchSnapshotInput {
        patch_id: snap.patch_id.clone(),
        sequence: snap.sequence,
        schema_version: snap.schema_version,
        workspace_id: snap.workspace_id.clone(),
        base_revision: snap.base_revision,
        target_revision: snap.target_revision,
        base_snapshot_blake3_hex: snap.base_snapshot_blake3_hex.clone(),
        target_snapshot_blake3_hex: snap.target_snapshot_blake3_hex.clone(),
        previous_snapshot_blake3_hex: snap.previous_snapshot_blake3_hex.clone(),
        declared_payload_blake3_hex: snap.payload_blake3_hex.clone(),
        computed_payload_blake3_hex: Some(computed_payload),
        declared_content_blake3_hex: snap.content_blake3_hex.clone(),
        computed_content_blake3_hex: Some(computed_content),
        author: snap.author.clone(),
        reason: snap.reason.clone(),
        default_locale_changed: snap.default_locale_delta.is_some(),
        default_locale_before: snap.default_locale_delta.as_ref().map(|d| d.before.clone()),
        default_locale_after: snap.default_locale_delta.as_ref().map(|d| d.after.clone()),
        audit_status: NarrativeQuestDeltaAuditStatusView::from(snap.preflight_audit.verdict),
        rollback_readiness: NarrativeQuestDeltaRollbackReadiness::Unverified,
        rollback_digest_blake3_hex: None,
        approval_notes: snap
            .approval_notes
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect(),
        quest_entries,
        protected_policy_deltas,
        audit_findings,
    }
}

fn hash_summary(hasher: &mut blake3::Hasher, s: &NarrativeQuestDeltaPatchSummary) {
    hash_str(hasher, s.health_status.as_str());
    hash_str(hasher, s.highest_severity.as_str());
    hash_str(hasher, s.highest_policy_violation.as_str());
    hash_u32(hasher, s.total_snapshots);
    hash_opt_str(hasher, s.active_patch_id.as_deref());
    match s.active_sequence {
        Some(seq) => {
            hasher.update(&[1]);
            hash_u64(hasher, seq);
        }
        None => {
            hasher.update(&[0]);
        }
    }
    hash_u32(hasher, s.total_quest_entries);
    hash_u32(hasher, s.added_quest_entries);
    hash_u32(hasher, s.updated_quest_entries);
    hash_u32(hasher, s.removed_quest_entries);
    hash_u32(hasher, s.protected_mainline_entries);
    hash_u32(hasher, s.protected_milestone_entries);
    hash_u32(hasher, s.protected_entry_ratio_bps);
    hash_u32(hasher, s.clean_snapshot_ratio_bps);
    hash_u32(hasher, s.rollback_ready_ratio_bps);
    hash_u32(hasher, s.total_alerts);
    hash_u32(hasher, s.critical_alerts);
    hash_u32(hasher, s.warning_alerts);
    hash_u32(hasher, s.info_alerts);
    hash_u32(hasher, s.blocking_policy_violations);
    hash_u32(hasher, s.approval_required_violations);
    hash_u32(hasher, s.quarantine_artifact_count);
    hash_u64(hasher, s.quarantine_total_bytes);
    hash_u64(
        hasher,
        u64::try_from(s.op_kind_counts.len()).unwrap_or(u64::MAX),
    );
    for (k, v) in &s.op_kind_counts {
        hash_str(hasher, k);
        hash_u32(hasher, *v);
    }
    hash_u64(
        hasher,
        u64::try_from(s.alert_kind_counts.len()).unwrap_or(u64::MAX),
    );
    for (k, v) in &s.alert_kind_counts {
        hash_str(hasher, k);
        hash_u32(hasher, *v);
    }
}

fn hash_snapshot_row(hasher: &mut blake3::Hasher, r: &NarrativeQuestDeltaPatchSnapshotRow) {
    hash_str(hasher, &r.patch_id);
    hash_u64(hasher, r.sequence);
    hash_bool(hasher, r.is_active);
    hash_u32(hasher, r.schema_version);
    hash_str(hasher, &r.workspace_id);
    hash_u64(hasher, r.base_revision);
    hash_u64(hasher, r.target_revision);
    hash_str(hasher, &r.base_snapshot_blake3_hex);
    hash_str(hasher, &r.target_snapshot_blake3_hex);
    hash_opt_str(hasher, r.previous_snapshot_blake3_hex.as_deref());
    hash_str(hasher, &r.payload_blake3_hex);
    hash_str(hasher, &r.content_blake3_hex);
    hash_str(hasher, &r.author);
    hash_str(hasher, &r.reason);
    hash_str(hasher, r.audit_status.as_str());
    hash_str(hasher, r.rollback_readiness.as_str());
    hash_str(hasher, r.severity.as_str());
    hash_str(hasher, r.policy_violation.as_str());
    hash_u32(hasher, r.added_quests);
    hash_u32(hasher, r.updated_quests);
    hash_u32(hasher, r.removed_quests);
    hash_u32(hasher, r.protected_policy_changes);
    hash_u32(hasher, r.protected_quest_mutations);
    hash_u32(hasher, r.alert_count);
    hash_u32(hasher, r.critical_alert_count);
}

fn hash_entry_row(hasher: &mut blake3::Hasher, r: &NarrativeQuestDeltaEntryRow) {
    hash_str(hasher, &r.patch_id);
    hash_u64(hasher, r.sequence);
    hash_str(hasher, &r.quest_id);
    hash_str(hasher, r.op.as_str());
    hash_opt_str(
        hasher,
        r.before_protection
            .map(NarrativeQuestProtectionPolicyView::as_str),
    );
    hash_opt_str(
        hasher,
        r.after_protection
            .map(NarrativeQuestProtectionPolicyView::as_str),
    );
    hash_bool(hasher, r.protected_mainline);
    hash_bool(hasher, r.touches_protected_milestone);
    hash_bool(hasher, r.approved);
    hash_bool(hasher, r.has_illegal_state_regression);
    hash_bool(hasher, r.has_dangling_reference);
    hash_bool(hasher, r.has_topology_violation);
    hash_u32(hasher, r.before_stage_count);
    hash_u32(hasher, r.after_stage_count);
    hash_str_set(hasher, &r.stage_ids);
    hash_str_set(hasher, &r.objective_ids);
    hash_str_set(hasher, &r.transition_ids);
    hash_str_set(hasher, &r.removed_protected_stage_ids);
    hash_str_set(hasher, &r.dangling_prerequisite_quest_ids);
    hash_str_set(hasher, &r.dangling_target_stage_ids);
    hash_str(hasher, r.severity.as_str());
    hash_str(hasher, r.policy_violation.as_str());
}

fn hash_audit_finding_row(hasher: &mut blake3::Hasher, r: &NarrativeQuestAuditFindingRow) {
    hash_str(hasher, &r.patch_id);
    hash_u64(hasher, r.sequence);
    hash_str(hasher, &r.code);
    hash_str(hasher, r.severity.as_str());
    hash_str(hasher, r.policy_violation.as_str());
    hash_opt_str(hasher, r.target_key.as_deref());
    hash_str(hasher, &r.message);
}

fn hash_alert(hasher: &mut blake3::Hasher, a: &NarrativeQuestDeltaPatchAlert) {
    hash_str(hasher, a.kind.as_str());
    hash_str(hasher, a.severity.as_str());
    hash_str(hasher, a.policy_violation.as_str());
    hash_opt_str(hasher, a.patch_id.as_deref());
    hash_opt_str(hasher, a.target_key.as_deref());
    hash_str(hasher, &a.message);
}

#[cfg(test)]
mod tests {
    use super::*;
    use unbound_engine_assets::narrative_quest_delta_patch::{
        QuestObjective, QuestStage, QuestTransition, plan_narrative_quest_delta_with_rollback,
    };

    fn sample_quest(
        quest_id: &str,
        protection: QuestProtectionPolicy,
        milestone_protected: bool,
    ) -> QuestGraphRecord {
        let mut stages = BTreeMap::new();
        stages.insert(
            "stage_start".to_owned(),
            QuestStage {
                stage_id: "stage_start".to_owned(),
                kind: QuestStageKind::Start,
                title_loc_key: format!("quest.{quest_id}.start.title"),
                journal_loc_key: format!("quest.{quest_id}.start.journal"),
                objectives: vec![QuestObjective {
                    objective_id: "obj_talk".to_owned(),
                    label_loc_key: format!("quest.{quest_id}.obj_talk"),
                    required_count: 1,
                    optional: false,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                }],
                transitions: vec![QuestTransition {
                    transition_id: "tr_to_mid".to_owned(),
                    target_stage_id: "stage_milestone".to_owned(),
                    priority: 10,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::new(),
                    clear_flags: BTreeSet::new(),
                    reward_tags: BTreeSet::new(),
                }],
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
                protected_milestone: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        stages.insert(
            "stage_milestone".to_owned(),
            QuestStage {
                stage_id: "stage_milestone".to_owned(),
                kind: QuestStageKind::Checkpoint,
                title_loc_key: format!("quest.{quest_id}.milestone.title"),
                journal_loc_key: format!("quest.{quest_id}.milestone.journal"),
                objectives: vec![QuestObjective {
                    objective_id: "obj_boss".to_owned(),
                    label_loc_key: format!("quest.{quest_id}.obj_boss"),
                    required_count: 1,
                    optional: false,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                }],
                transitions: vec![QuestTransition {
                    transition_id: "tr_finish".to_owned(),
                    target_stage_id: "stage_done".to_owned(),
                    priority: 1,
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::new(),
                    clear_flags: BTreeSet::new(),
                    reward_tags: BTreeSet::new(),
                }],
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
                protected_milestone: milestone_protected,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );
        stages.insert(
            "stage_done".to_owned(),
            QuestStage {
                stage_id: "stage_done".to_owned(),
                kind: QuestStageKind::Completed,
                title_loc_key: format!("quest.{quest_id}.done.title"),
                journal_loc_key: format!("quest.{quest_id}.done.journal"),
                objectives: Vec::new(),
                transitions: Vec::new(),
                required_flags: BTreeSet::new(),
                forbidden_flags: BTreeSet::new(),
                set_flags: BTreeSet::new(),
                clear_flags: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
                protected_milestone: false,
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
            },
        );

        let mut protected_stage_ids = BTreeSet::new();
        if milestone_protected {
            protected_stage_ids.insert("stage_milestone".to_owned());
        }

        QuestGraphRecord {
            quest_id: quest_id.to_owned(),
            title_loc_key: format!("quest.{quest_id}.title"),
            summary_loc_key: format!("quest.{quest_id}.summary"),
            protection,
            entry_stage_id: "stage_start".to_owned(),
            protected_stage_ids,
            prerequisite_quest_ids: BTreeSet::new(),
            reward_tags: BTreeSet::new(),
            tags: BTreeSet::new(),
            metadata: BTreeMap::new(),
            stages,
        }
    }

    fn build_baseline_and_side_quest_patch() -> (
        NarrativeQuestSetSnapshot,
        NarrativeQuestDeltaPatch,
        NarrativeQuestDeltaRollbackPlan,
    ) {
        let base = NarrativeQuestSetSnapshot::builder("ws-narrative-quest", 1)
            .default_locale("zh-CN")
            .quest(sample_quest(
                "q_main_01",
                QuestProtectionPolicy::MainlineCore,
                true,
            ))
            .quest(sample_quest(
                "q_side_01",
                QuestProtectionPolicy::Standard,
                false,
            ))
            .protected_mainline_quest("q_main_01")
            .build()
            .expect("baseline must build");

        let target = NarrativeQuestSetSnapshot::builder("ws-narrative-quest", 2)
            .default_locale("zh-CN")
            .quest(sample_quest(
                "q_main_01",
                QuestProtectionPolicy::MainlineCore,
                true,
            ))
            .quest(sample_quest(
                "q_side_01",
                QuestProtectionPolicy::Standard,
                false,
            ))
            .quest(sample_quest(
                "q_side_02",
                QuestProtectionPolicy::Standard,
                false,
            ))
            .protected_mainline_quest("q_main_01")
            .build()
            .expect("target must build");

        let (patch, rollback) =
            plan_narrative_quest_delta_with_rollback(&base, &target).expect("plan must succeed");
        (base, patch, rollback)
    }

    #[test]
    fn assets_bridge_healthy_flow_and_roundtrip_exports() {
        let (base, patch, rollback) = build_baseline_and_side_quest_patch();
        let panel = NarrativeQuestDeltaPatchPanel::from_assets_patch(
            "patch-quest-001",
            1,
            "narrative_designer",
            "新增支线任务 q_side_02",
            &base,
            &patch,
            Some(&rollback),
            &NarrativeQuestDeltaPreflightOptions::default(),
        );

        assert_eq!(
            panel.summary().health_status,
            NarrativeQuestDeltaPatchHealthStatus::Healthy
        );
        assert_eq!(panel.summary().total_quest_entries, 1);
        assert_eq!(panel.summary().added_quest_entries, 1);
        assert_eq!(panel.summary().rollback_ready_ratio_bps, 10_000);
        assert!(panel.alerts().is_empty());

        let mut ron_buf = String::from("stale");
        panel
            .snapshot()
            .to_canonical_ron_into(&mut ron_buf)
            .expect("ron export");
        assert!(!ron_buf.contains('\r'));
        let decoded_ron =
            NarrativeQuestDeltaPatchPanelSnapshot::from_ron_str(&ron_buf).expect("ron decode");
        assert_eq!(&decoded_ron, panel.snapshot());

        let mut json_buf = String::from("stale");
        panel
            .snapshot()
            .to_pretty_json_into(&mut json_buf)
            .expect("json export");
        let decoded_json =
            NarrativeQuestDeltaPatchPanelSnapshot::from_json_str(&json_buf).expect("json decode");
        assert_eq!(&decoded_json, panel.snapshot());

        let report = panel.export_validation_report();
        assert!(report.passed);
        report.verify_integrity().expect("report digest valid");
        let report_json = report.to_compact_json().expect("compact json");
        let decoded_report =
            NarrativeQuestDeltaValidationReport::from_json_str(&report_json).expect("decode");
        assert_eq!(decoded_report, report);
    }

    #[test]
    fn simulation_zero_side_effect_apply_and_rollback_roundtrip() {
        let (base, patch, _rollback) = build_baseline_and_side_quest_patch();
        let base_before = base.clone();
        let patch_before = patch.clone();

        let sim = simulate_apply_and_rollback(
            &base,
            &patch,
            &NarrativeQuestDeltaPreflightOptions::default(),
        );
        assert!(sim.apply_succeeded);
        assert!(sim.rollback_succeeded);
        assert!(sim.roundtrip_digest_matched);
        assert!(sim.zero_side_effect_verified);
        assert!(sim.failure_reason.is_none());
        sim.verify_integrity().expect("sim digest valid");
        assert_eq!(base, base_before);
        assert_eq!(patch, patch_before);
    }

    #[test]
    fn protected_mainline_and_milestone_mutation_blocked_without_approval() {
        let base = NarrativeQuestSetSnapshot::builder("ws-narrative-quest", 1)
            .default_locale("zh-CN")
            .quest(sample_quest(
                "q_main_01",
                QuestProtectionPolicy::MainlineCore,
                true,
            ))
            .protected_mainline_quest("q_main_01")
            .build()
            .expect("baseline");

        let mut modified_main = sample_quest("q_main_01", QuestProtectionPolicy::Standard, false);
        modified_main.stages.remove("stage_milestone");
        if let Some(start) = modified_main.stages.get_mut("stage_start") {
            start.transitions[0].target_stage_id = "stage_done".to_owned();
        }
        let target = NarrativeQuestSetSnapshot::builder("ws-narrative-quest", 2)
            .default_locale("zh-CN")
            .quest(modified_main)
            .protected_mainline_quest("q_main_01")
            .build()
            .expect("target");

        let (patch, rollback) =
            plan_narrative_quest_delta_with_rollback(&base, &target).expect("plan");

        let panel = NarrativeQuestDeltaPatchPanel::from_assets_patch(
            "patch-mainline-unapproved",
            2,
            "modder",
            "未授权修改主线并移除里程碑",
            &base,
            &patch,
            Some(&rollback),
            &NarrativeQuestDeltaPreflightOptions::default(),
        );

        assert_eq!(
            panel.summary().health_status,
            NarrativeQuestDeltaPatchHealthStatus::Critical
        );
        assert!(panel.alerts().iter().any(|a| {
            a.kind == NarrativeQuestDeltaPatchAlertKind::ProtectedMainlineMutationDenied
        }));
        assert!(panel.alerts().iter().any(|a| {
            a.kind == NarrativeQuestDeltaPatchAlertKind::ProtectedMilestoneMutationDenied
        }));
        assert!(
            panel.alerts().iter().any(|a| {
                a.kind == NarrativeQuestDeltaPatchAlertKind::IllegalQuestStateRegression
            })
        );

        let sim = simulate_apply_and_rollback(
            &base,
            &patch,
            &NarrativeQuestDeltaPreflightOptions::default(),
        );
        assert!(!sim.apply_succeeded);
        assert!(sim.zero_side_effect_verified);
        assert!(sim.failure_reason.is_some());
    }

    #[test]
    fn tamper_rejection_on_panel_snapshot_and_validation_report() {
        let (base, patch, rollback) = build_baseline_and_side_quest_patch();
        let panel = NarrativeQuestDeltaPatchPanel::from_assets_patch(
            "patch-tamper-check",
            1,
            "qa",
            "防篡改测试",
            &base,
            &patch,
            Some(&rollback),
            &NarrativeQuestDeltaPreflightOptions::default(),
        );

        let mut tampered_snapshot = panel.snapshot().clone();
        tampered_snapshot.summary.added_quest_entries = 99;
        assert!(tampered_snapshot.verify_integrity().is_err());

        let mut tampered_report = panel.export_validation_report();
        tampered_report.passed = false;
        assert!(tampered_report.verify_integrity().is_err());
    }

    #[cfg(feature = "debug-overlay")]
    #[test]
    fn persist_store_readonly_bridge_and_cross_sequence_diff() {
        use std::fs;
        use unbound_engine_persist::narrative_quest_delta_patch_store::{
            NarrativeQuestDeltaGraphRecord, NarrativeQuestDeltaObjective,
            NarrativeQuestDeltaPatchBuildParams, NarrativeQuestDeltaPatchStoreConfig,
            NarrativeQuestDeltaStage, NarrativeQuestDeltaTransition,
            NarrativeQuestSetBaselineSnapshot,
        };

        let temp_dir = std::env::temp_dir().join(format!(
            "unbound_inspector_nq_delta_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        let store = PersistPatchStore::open_with_config(
            &temp_dir,
            NarrativeQuestDeltaPatchStoreConfig::default(),
        )
        .expect("open store");

        let make_persist_quest = |quest_id: &str, policy: PersistProtectionPolicy| {
            let mut stages = BTreeMap::new();
            stages.insert(
                "s_start".to_owned(),
                NarrativeQuestDeltaStage {
                    stage_id: "s_start".to_owned(),
                    kind: PersistStageKind::Start,
                    title_loc_key: format!("q.{quest_id}.start"),
                    journal_loc_key: format!("q.{quest_id}.start.j"),
                    objectives: vec![
                        NarrativeQuestDeltaObjective::new("o_1", format!("q.{quest_id}.o1"), 1)
                            .expect("obj"),
                    ],
                    transitions: vec![
                        NarrativeQuestDeltaTransition::new("t_done", "s_done", 1).expect("tr"),
                    ],
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::new(),
                    clear_flags: BTreeSet::new(),
                    reward_tags: BTreeSet::new(),
                    protected_milestone: false,
                    tags: BTreeSet::new(),
                    metadata: BTreeMap::new(),
                },
            );
            stages.insert(
                "s_done".to_owned(),
                NarrativeQuestDeltaStage {
                    stage_id: "s_done".to_owned(),
                    kind: PersistStageKind::Completed,
                    title_loc_key: format!("q.{quest_id}.done"),
                    journal_loc_key: format!("q.{quest_id}.done.j"),
                    objectives: Vec::new(),
                    transitions: Vec::new(),
                    required_flags: BTreeSet::new(),
                    forbidden_flags: BTreeSet::new(),
                    set_flags: BTreeSet::new(),
                    clear_flags: BTreeSet::new(),
                    reward_tags: BTreeSet::new(),
                    protected_milestone: false,
                    tags: BTreeSet::new(),
                    metadata: BTreeMap::new(),
                },
            );
            NarrativeQuestDeltaGraphRecord {
                quest_id: quest_id.to_owned(),
                title_loc_key: format!("q.{quest_id}.title"),
                summary_loc_key: format!("q.{quest_id}.summary"),
                protection: policy,
                entry_stage_id: "s_start".to_owned(),
                protected_stage_ids: BTreeSet::new(),
                prerequisite_quest_ids: BTreeSet::new(),
                reward_tags: BTreeSet::new(),
                tags: BTreeSet::new(),
                metadata: BTreeMap::new(),
                stages,
            }
        };

        let mut base_quests = BTreeMap::new();
        base_quests.insert(
            "q_main".to_owned(),
            make_persist_quest("q_main", PersistProtectionPolicy::MainlineCore),
        );
        let mut protected_ids = BTreeSet::new();
        protected_ids.insert("q_main".to_owned());
        let base_v1 = NarrativeQuestSetBaselineSnapshot {
            workspace_id: "ws-persist-bridge".to_owned(),
            revision: 1,
            default_locale: "zh-CN".to_owned(),
            quests: base_quests.clone(),
            protected_mainline_quest_ids: protected_ids.clone(),
        };

        let mut v2_quests = base_quests.clone();
        v2_quests.insert(
            "q_side_a".to_owned(),
            make_persist_quest("q_side_a", PersistProtectionPolicy::Standard),
        );
        let target_v2 = NarrativeQuestSetBaselineSnapshot {
            workspace_id: "ws-persist-bridge".to_owned(),
            revision: 2,
            default_locale: "zh-CN".to_owned(),
            quests: v2_quests.clone(),
            protected_mainline_quest_ids: protected_ids.clone(),
        };

        let snap1 = PersistPatchSnapshot::from_baselines(
            &NarrativeQuestDeltaPatchBuildParams {
                patch_id: "patch-seq-1",
                sequence: 1,
                author: "designer",
                reason: "add side quest a",
                previous_snapshot_blake3_hex: None,
                approval_notes: BTreeMap::new(),
            },
            &base_v1,
            &target_v2,
        )
        .expect("snap1");
        let save1 = store.save_snapshot(&snap1).expect("save1");

        let mut v3_quests = v2_quests;
        v3_quests.insert(
            "q_side_b".to_owned(),
            make_persist_quest("q_side_b", PersistProtectionPolicy::Standard),
        );
        let target_v3 = NarrativeQuestSetBaselineSnapshot {
            workspace_id: "ws-persist-bridge".to_owned(),
            revision: 3,
            default_locale: "zh-CN".to_owned(),
            quests: v3_quests,
            protected_mainline_quest_ids: protected_ids,
        };
        let snap2 = PersistPatchSnapshot::from_baselines(
            &NarrativeQuestDeltaPatchBuildParams {
                patch_id: "patch-seq-2",
                sequence: 2,
                author: "designer",
                reason: "add side quest b",
                previous_snapshot_blake3_hex: Some(&save1.content_blake3_hex),
                approval_notes: BTreeMap::new(),
            },
            &target_v2,
            &target_v3,
        )
        .expect("snap2");
        store.save_snapshot(&snap2).expect("save2");

        let panel = NarrativeQuestDeltaPatchPanel::from_persist_store(
            &store,
            Some("ws-persist-bridge"),
            Some(&target_v2.compute_blake3_hex()),
            None,
        )
        .expect("readonly bridge");
        assert_eq!(panel.summary().total_snapshots, 2);
        assert_eq!(
            panel.summary().active_patch_id.as_deref(),
            Some("patch-seq-2")
        );
        assert_eq!(
            panel.summary().health_status,
            NarrativeQuestDeltaPatchHealthStatus::Healthy
        );

        let diff = NarrativeQuestDeltaPatchPanel::diff_persist_store_sequences(&store, 1, 2)
            .expect("diff seq 1->2");
        assert_eq!(diff.from_sequence, 1);
        assert_eq!(diff.to_sequence, 2);
        assert!(!diff.version_or_epoch_regressed);
        assert!(!diff.chain_continuity_broken);
        diff.verify_integrity().expect("diff digest valid");

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
